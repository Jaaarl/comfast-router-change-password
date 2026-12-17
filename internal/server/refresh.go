package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"wifirotate/internal/store"
)

// refreshAllTimeout bounds one automatic "refresh every saved device" pass.
// It is intentionally below the HTTP server's 3-minute WriteTimeout.
const refreshAllTimeout = 150 * time.Second

// deviceRefreshState serializes full refresh passes and operations on the same
// device. Per-device locking avoids two login sessions racing on one router
// (TP-Link only allows a single local management session at a time).
type deviceRefreshState struct {
	allMu   sync.Mutex
	mu      sync.Mutex
	devices map[string]*sync.Mutex
}

func newDeviceRefreshState() *deviceRefreshState {
	return &deviceRefreshState{devices: make(map[string]*sync.Mutex)}
}

func (s *Server) lockDevice(id string) func() {
	s.refresh.mu.Lock()
	mu := s.refresh.devices[id]
	if mu == nil {
		mu = &sync.Mutex{}
		s.refresh.devices[id] = mu
	}
	s.refresh.mu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// refreshDevice logs into one saved router, updates its stored info/AP
// snapshot and LastSeen, and returns the updated device. A failed probe stores
// the failure in LastError without changing the previous snapshot/LastSeen.
func (s *Server) refreshDevice(ctx context.Context, dev store.Device) (store.Device, error) {
	unlock := s.lockDevice(dev.ID)
	defer unlock()

	latest, ok := s.store.GetDevice(dev.ID)
	if !ok {
		return dev, fmt.Errorf("device has been removed")
	}
	dev = latest
	if err := ctx.Err(); err != nil {
		msg := "refresh skipped: " + err.Error()
		dev.LastError = msg
		_ = s.store.SaveDevice(dev)
		return dev, errors.New(msg)
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.openTimeout+s.callTimeout+5*time.Second)
	defer cancel()
	// Always use the driver already identified when the device was added;
	// auto-detection is only for adding new devices. Re-running COMFAST
	// detection against a saved TP-Link router is unnecessary and can upset
	// the router's busy single-session web server.
	fresh, err := s.probeDevice(probeCtx, dev.BaseURL, dev.Username, dev.Password, dev.DriverID)
	if err != nil {
		msg := err.Error()
		if ctx.Err() != nil {
			msg = "refresh canceled or timed out: " + ctx.Err().Error()
		}
		dev.LastError = msg
		_ = s.store.SaveDevice(dev)
		return dev, errors.New(msg)
	}
	dev.Info = fresh.Info
	dev.Interfaces = fresh.Interfaces
	dev.LastSeen = fresh.LastSeen
	dev.LastError = ""
	if err := s.store.SaveDevice(dev); err != nil {
		return dev, fmt.Errorf("could not save refreshed device: %w", err)
	}
	return dev, nil
}

// refreshAllDevices refreshes every saved device with bounded concurrency.
// It returns the current device list and the number of devices whose refresh
// failed/was skipped. Full passes are serialized so two triggers (for example
// login and a Telegram /change) do not log into the same router together.
func (s *Server) refreshAllDevices(ctx context.Context) ([]store.Device, int) {
	s.refresh.allMu.Lock()
	defer s.refresh.allMu.Unlock()

	devices := s.store.ListDevices()
	if len(devices) == 0 {
		return devices, 0
	}
	errs := make([]error, len(devices))
	sem := make(chan struct{}, jobConcurrency)
	var wg sync.WaitGroup
	for i := range devices {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				// Do not wait for a device lock after the refresh pass has
				// already timed out; simply count this device as failed.
				errs[i] = errors.New("refresh skipped: " + ctx.Err().Error())
				return
			}
			_, err := s.refreshDevice(ctx, devices[i])
			errs[i] = err
		}()
	}
	wg.Wait()
	failed := 0
	for _, err := range errs {
		if err != nil {
			failed++
		}
	}
	return s.store.ListDevices(), failed
}

// markDeviceSeenAfterJob updates timestamps after a verified change job without
// replacing a fresher snapshot written by a concurrent refresh.
func (s *Server) markDeviceSeenAfterJob(id string, finished time.Time) {
	unlock := s.lockDevice(id)
	defer unlock()
	dev, ok := s.store.GetDevice(id)
	if !ok {
		return
	}
	if finished.After(dev.LastSeen) {
		dev.LastSeen = finished
	}
	dev.LastError = ""
	_ = s.store.SaveDevice(dev)
}
