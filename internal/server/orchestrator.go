package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
)

const jobConcurrency = 3

type targetMeta struct {
	SSID string
	Band string
}

// passwordAlphabet avoids visually ambiguous characters.
const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

func generatePassword(length int) (string, error) {
	if length <= 0 {
		length = 20
	}
	out := make([]byte, 0, length)
	max := big.NewInt(int64(len(passwordAlphabet)))
	for len(out) < length {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out = append(out, passwordAlphabet[n.Int64()])
	}
	return string(out), nil
}

func jobStatus(results []store.DeviceResult) string {
	success, failed := 0, 0
	for _, r := range results {
		switch r.Status {
		case "success":
			success++
		case "failed":
			failed++
		}
	}
	switch {
	case len(results) > 0 && success == len(results):
		return "success"
	case len(results) > 0 && failed == len(results):
		return "failed"
	default:
		return "partial"
	}
}

// runDeviceChange applies either a single new password to the selected enabled
// APs on the device (newKey != "") or the supplied per-interface rollback keys.
// onlySSIDs nil means every enabled, password-protected AP; otherwise only
// interfaces whose SSID name is in the set are targeted.
func (s *Server) runDeviceChange(ctx context.Context, dev store.Device, rollbackKeys map[string]string, newKey string, onlySSIDs map[string]bool) store.DeviceResult {
	res := store.DeviceResult{
		DeviceID:   dev.ID,
		DeviceName: dev.Name,
		BaseURL:    dev.BaseURL,
		Status:     "failed",
	}
	fail := func(msg string) store.DeviceResult {
		res.Status = "failed"
		res.Message = msg
		res.FinishedAt = time.Now().UTC()
		return res
	}

	// Serialize with refreshes (and other jobs) on the same device so only one
	// local management session is used at a time.
	unlock := s.lockDevice(dev.ID)
	defer unlock()

	d, ok := s.registry.Get(dev.DriverID)
	if !ok {
		return fail("driver is not available: " + dev.DriverID)
	}
	creds := driver.Credentials{Username: dev.Username, Password: dev.Password}

	openCtx, cancel := context.WithTimeout(ctx, s.openTimeout)
	sess, err := d.Open(openCtx, dev.BaseURL, creds)
	cancel()
	if err != nil {
		return fail("could not log in: " + err.Error())
	}

	snapCtx, cancel := context.WithTimeout(ctx, s.callTimeout)
	baseline, err := sess.Snapshot(snapCtx)
	cancel()
	if err != nil {
		closeCtx, cc := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sess.Close(closeCtx)
		cc()
		return fail("could not read WiFi configuration: " + err.Error())
	}

	desired := make(map[string]string)
	if rollbackKeys != nil {
		for id, key := range rollbackKeys {
			desired[id] = key
		}
	} else {
		for _, iface := range baseline.Interfaces {
			if !iface.CanChangeKey {
				continue
			}
			if onlySSIDs != nil && !onlySSIDs[iface.SSID] {
				continue
			}
			desired[iface.ID] = newKey
		}
	}
	if len(desired) == 0 {
		closeCtx, cc := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sess.Close(closeCtx)
		cc()
		if rollbackKeys != nil {
			return fail("no stored interfaces are available to roll back")
		}
		if onlySSIDs != nil {
			return fail("none of the selected SSIDs are enabled, password-protected WiFi networks on this device")
		}
		return fail("no enabled, password-protected WiFi APs were found on this device")
	}

	targets := make(map[string]targetMeta, len(desired))
	nonTargets := make(map[string]driver.WiFiInterface)
	baselineByID := make(map[string]driver.WiFiInterface, len(baseline.Interfaces))
	for _, iface := range baseline.Interfaces {
		baselineByID[iface.ID] = iface
		if _, isTarget := desired[iface.ID]; isTarget {
			targets[iface.ID] = targetMeta{SSID: iface.SSID, Band: iface.Band}
		} else {
			nonTargets[iface.ID] = iface
		}
	}

	applyCtx, cancel := context.WithTimeout(ctx, s.callTimeout)
	applied, applyErr := sess.ApplyAPKeys(applyCtx, desired)
	cancel()
	closeCtx, cc := context.WithTimeout(context.Background(), 3*time.Second)
	_ = sess.Close(closeCtx)
	cc()

	uncertain := applied.Uncertain || errors.Is(applyErr, driver.ErrOutcomeUnknown)
	if applyErr != nil && !uncertain {
		return fail("router rejected the change: " + applyErr.Error())
	}

	changes := applied.Changes
	if len(changes) == 0 {
		// Defensive fallback: normally the driver returns the old keys.
		for id, key := range desired {
			if iface, ok := baselineByID[id]; ok {
				changes = append(changes, driver.KeyChange{
					InterfaceID: id, IfName: iface.IfName, Band: iface.Band,
					SSID: iface.SSID, OldKey: iface.CurrentKey, NewKey: key,
				})
			}
		}
	}
	res.Changes = changes

	// Let the radios restart, then poll until the device confirms the new keys
	// and unchanged unrelated settings.
	initialDelay := s.initialDelay
	if applied.AlreadyDone {
		initialDelay = 250 * time.Millisecond
	}
	if !sleepCtx(ctx, initialDelay) {
		res.Status = "unverified"
		res.Message = "verification was cancelled before it started"
		res.FinishedAt = time.Now().UTC()
		return res
	}

	// A saved radio configuration can trigger a second, delayed restart (for
	// example when a WDS bridge re-negotiates its link). Require two matching
	// read-backs separated by a settling period so a brief mid-restart response
	// is not reported as final success. Already-satisfied passwords do not write
	// anything, so a single read-back is enough for them.
	requiredStability := s.stabilityInterval
	if applied.AlreadyDone {
		requiredStability = 0
	}
	verified, lastMismatch, lastErr := s.verifyDeviceUntilStable(
		ctx, d, dev, creds, baseline, targets, desired, baselineByID, nonTargets, requiredStability,
	)

	// If verification failed, retry the write exactly once for this device
	// (using the same desired keys), then verify one final time. This catches
	// devices that occasionally drop or ignore the first write without
	// creating an endless apply/verify loop.
	reapplied := false
	retryErr := ""
	if !verified && ctx.Err() == nil {
		reapplied = true
		retryErr = s.retryDeviceChange(ctx, d, dev, creds, desired)
		if sleepCtx(ctx, initialDelay) {
			verified, lastMismatch, lastErr = s.verifyDeviceUntilStable(
				ctx, d, dev, creds, baseline, targets, desired, baselineByID, nonTargets, requiredStability,
			)
		}
	}

	if verified {
		res.Status = "success"
		switch {
		case applied.AlreadyDone:
			res.Message = fmt.Sprintf("All %d targeted WiFi network(s) already used this password; verified.", len(desired))
		case rollbackKeys != nil:
			res.Message = fmt.Sprintf("Previous password restored and verified on %d WiFi network(s).", len(desired))
		case uncertain:
			res.Message = fmt.Sprintf("Save response was interrupted, but the new password was verified on %d WiFi network(s).", len(desired))
		default:
			res.Message = fmt.Sprintf("New password verified on %d WiFi network(s).", len(desired))
		}
		res.FinishedAt = time.Now().UTC()
		return res
	}

	res.Status = "unverified"
	res.FinishedAt = time.Now().UTC()
	retryNote := ""
	if reapplied {
		if retryErr != "" {
			retryNote = " (one re-apply attempt failed: " + retryErr + ")"
		} else {
			retryNote = " (one re-apply attempt was made)"
		}
	}
	switch {
	case lastMismatch != "":
		res.Message = "Device is reachable, but read-back verification failed: " + lastMismatch + retryNote
	case uncertain:
		if lastErr == "" {
			lastErr = "no response"
		}
		res.Message = fmt.Sprintf("Save response was lost and the device did not confirm the change within %s: %s%s", s.verifyTimeout, lastErr, retryNote)
	default:
		if lastErr == "" {
			lastErr = "no confirmation from device"
		}
		res.Message = fmt.Sprintf("Device did not come back for verification within %s: %s%s", s.verifyTimeout, lastErr, retryNote)
	}
	res.Message = strings.TrimSpace(res.Message)
	return res
}

// verifyDeviceUntilStable polls until every targeted interface has the desired
// key and all unrelated settings remain unchanged for requiredStability. It
// returns the verification result plus the last mismatch or connection error.
func (s *Server) verifyDeviceUntilStable(
	ctx context.Context,
	d driver.Driver,
	dev store.Device,
	creds driver.Credentials,
	baseline driver.Snapshot,
	targets map[string]targetMeta,
	desired map[string]string,
	baselineByID map[string]driver.WiFiInterface,
	nonTargets map[string]driver.WiFiInterface,
	requiredStability time.Duration,
) (bool, string, string) {
	deadline := time.Now().Add(s.verifyTimeout)
	lastErr := ""
	lastMismatch := ""
	var stableSince time.Time
	for {
		attemptCtx, ac := context.WithTimeout(ctx, s.openTimeout+s.callTimeout)
		vsess, verr := d.Open(attemptCtx, dev.BaseURL, creds)
		good := false
		if verr == nil {
			vsnap, serr := vsess.Snapshot(attemptCtx)
			closeCtx2, cc2 := context.WithTimeout(context.Background(), 2*time.Second)
			_ = vsess.Close(closeCtx2)
			cc2()
			if serr == nil {
				ok, mismatch := verifySnapshot(baseline, vsnap, targets, desired, baselineByID, nonTargets)
				if ok {
					good = true
					lastMismatch = ""
					lastErr = ""
					if stableSince.IsZero() {
						stableSince = time.Now()
					}
					if time.Since(stableSince) >= requiredStability {
						ac()
						return true, "", ""
					}
				} else {
					lastMismatch = mismatch
					lastErr = ""
				}
			} else {
				lastErr = serr.Error()
			}
		} else {
			lastErr = verr.Error()
		}
		ac()
		if !good {
			stableSince = time.Time{}
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return false, lastMismatch, lastErr
		}
		wait := s.pollInterval
		if !stableSince.IsZero() && requiredStability > 0 {
			if remaining := requiredStability - time.Since(stableSince); remaining > 0 && remaining < wait {
				wait = remaining
			}
		}
		if !sleepCtx(ctx, wait) {
			return false, lastMismatch, lastErr
		}
	}
}

// retryDeviceChange performs the single allowed re-apply attempt for a device
// whose first change could not be verified. It returns a non-empty error
// description only for a definitive failure (not an uncertain write).
func (s *Server) retryDeviceChange(
	ctx context.Context,
	d driver.Driver,
	dev store.Device,
	creds driver.Credentials,
	desired map[string]string,
) string {
	openCtx, cancelOpen := context.WithTimeout(ctx, s.openTimeout)
	sess, err := d.Open(openCtx, dev.BaseURL, creds)
	cancelOpen()
	if err != nil {
		return "could not log in: " + err.Error()
	}
	applyCtx, cancelApply := context.WithTimeout(ctx, s.callTimeout)
	retryRes, applyErr := sess.ApplyAPKeys(applyCtx, desired)
	cancelApply()
	closeCtx, cancelClose := context.WithTimeout(context.Background(), 3*time.Second)
	_ = sess.Close(closeCtx)
	cancelClose()
	if applyErr != nil && !retryRes.Uncertain && !errors.Is(applyErr, driver.ErrOutcomeUnknown) {
		return applyErr.Error()
	}
	return ""
}

// verifySnapshot checks that every targeted interface has its desired key and
// that unrelated interfaces, SSID names, work mode and bridge uplink are
// unchanged. Keys are intentionally never included in mismatch messages.
func verifySnapshot(
	baseline driver.Snapshot,
	got driver.Snapshot,
	targets map[string]targetMeta,
	desired map[string]string,
	baselineByID map[string]driver.WiFiInterface,
	nonTargets map[string]driver.WiFiInterface,
) (bool, string) {
	if got.Info.WorkMode != baseline.Info.WorkMode {
		return false, "work mode changed"
	}
	if got.Info.Combined != baseline.Info.Combined {
		return false, "Smart Connect / unified WiFi mode changed"
	}
	if got.Info.UplinkSSID != baseline.Info.UplinkSSID {
		return false, "uplink SSID changed"
	}
	if got.Info.UplinkKey != baseline.Info.UplinkKey {
		return false, "uplink credentials changed"
	}
	gotByID := make(map[string]driver.WiFiInterface, len(got.Interfaces))
	for _, iface := range got.Interfaces {
		gotByID[iface.ID] = iface
	}
	for id := range targets {
		base, existed := baselineByID[id]
		now, ok := gotByID[id]
		if !ok {
			return false, fmt.Sprintf("interface %s is missing after save", id)
		}
		if !now.Enabled {
			return false, fmt.Sprintf("interface %s is disabled after save", id)
		}
		if existed && now.SSID != base.SSID {
			return false, fmt.Sprintf("SSID on %s changed unexpectedly", id)
		}
		if now.CurrentKey != desired[id] {
			return false, fmt.Sprintf("saved password on %s (%s) does not match the requested password", id, now.SSID)
		}
	}
	for id, base := range nonTargets {
		now, ok := gotByID[id]
		if !ok {
			return false, fmt.Sprintf("unrelated interface %s disappeared after save", id)
		}
		if now.CurrentKey != base.CurrentKey || now.Enabled != base.Enabled || now.SSID != base.SSID || now.Security != base.Security {
			return false, fmt.Sprintf("unrelated interface %s (%s) changed unexpectedly", id, base.SSID)
		}
	}
	return true, ""
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// runJob executes device changes with bounded concurrency.
func (s *Server) runJob(ctx context.Context, job store.Job, devices []store.Device, perDeviceKeys []map[string]string, newKeys []string, onlySSIDs map[string]bool) store.Job {
	results := make([]store.DeviceResult, len(devices))
	sem := make(chan struct{}, jobConcurrency)
	var wg sync.WaitGroup
	for i := range devices {
		i := i
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			deviceCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			var rollbackKeys map[string]string
			if i < len(perDeviceKeys) {
				rollbackKeys = perDeviceKeys[i]
			}
			var newKey string
			if i < len(newKeys) {
				newKey = newKeys[i]
			}
			results[i] = s.runDeviceChange(deviceCtx, devices[i], rollbackKeys, newKey, onlySSIDs)
		}()
	}
	wg.Wait()
	job.Devices = results
	job.Status = jobStatus(results)
	fin := time.Now().UTC()
	job.FinishedAt = &fin
	return job
}
