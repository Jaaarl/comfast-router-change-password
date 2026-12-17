package server

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
)

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

func badRequest(msg string) *apiError {
	return &apiError{Status: http.StatusBadRequest, Msg: msg}
}

func internalError(msg string) *apiError {
	return &apiError{Status: http.StatusInternalServerError, Msg: msg}
}

// changeParams describes a password-change request. It is shared by the HTTP
// API and the Telegram bot so both use identical validation, targeting,
// verification, persistence and notification behaviour.
type changeParams struct {
	DeviceIDs []string
	Mode      string
	Password  string
	SSIDs     []string // nil = every enabled password-protected SSID; non-nil = only those exact names
}

// executeChange validates and runs a change job synchronously.
func (s *Server) executeChange(req changeParams) (store.Job, *apiError) {
	switch req.Mode {
	case "custom", "shared", "unique":
	default:
		return store.Job{}, badRequest("mode must be custom, shared or unique")
	}
	// Optional SSID filter: omitted means every enabled, password-protected
	// WiFi network on the selected devices (legacy one-click-all behaviour).
	// When provided, only networks whose SSID matches a listed name are changed.
	var onlySSIDs map[string]bool
	var targetSSIDs []string
	if req.SSIDs != nil {
		if len(req.SSIDs) == 0 {
			return store.Job{}, badRequest("Select at least one SSID to change")
		}
		if len(req.SSIDs) > 64 {
			return store.Job{}, badRequest("Too many SSIDs selected")
		}
		onlySSIDs = make(map[string]bool, len(req.SSIDs))
		for _, ssid := range req.SSIDs {
			if ssid == "" {
				return store.Job{}, badRequest("SSID name cannot be empty")
			}
			if len(ssid) > 32 {
				return store.Job{}, badRequest("SSID name is too long (max 32 bytes)")
			}
			if !onlySSIDs[ssid] {
				onlySSIDs[ssid] = true
				targetSSIDs = append(targetSSIDs, ssid)
			}
		}
	}
	seen := make(map[string]bool)
	var devices []store.Device
	for _, id := range req.DeviceIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		dev, ok := s.store.GetDevice(id)
		if !ok {
			return store.Job{}, badRequest("Unknown device: " + id)
		}
		devices = append(devices, dev)
	}
	if len(devices) == 0 {
		return store.Job{}, badRequest("Select at least one device")
	}
	if len(devices) > maxDevices {
		return store.Job{}, badRequest(fmt.Sprintf("Too many devices in one job (max %d)", maxDevices))
	}

	newKeys := make([]string, len(devices))
	switch req.Mode {
	case "custom":
		if err := driver.ValidatePSK(req.Password); err != nil {
			return store.Job{}, badRequest(err.Error())
		}
		for i := range newKeys {
			newKeys[i] = req.Password
		}
	case "shared":
		pw, err := generatePassword(20)
		if err != nil {
			return store.Job{}, internalError("Could not generate password")
		}
		for i := range newKeys {
			newKeys[i] = pw
		}
	case "unique":
		for i := range newKeys {
			pw, err := generatePassword(20)
			if err != nil {
				return store.Job{}, internalError("Could not generate password")
			}
			newKeys[i] = pw
		}
	}

	now := time.Now().UTC()
	job := store.Job{ID: store.NewID(), Kind: "change", Mode: req.Mode, Status: "running", CreatedAt: now, TargetSSIDs: targetSSIDs}
	for _, d := range devices {
		job.Devices = append(job.Devices, store.DeviceResult{
			DeviceID: d.ID, DeviceName: d.Name, BaseURL: d.BaseURL, Status: "running", Message: "Waiting for worker…",
		})
	}
	if err := s.store.AddJob(job); err != nil {
		return store.Job{}, internalError("Could not create job: " + err.Error())
	}
	job = s.runJob(context.Background(), job, devices, nil, newKeys, onlySSIDs)
	if err := s.store.UpdateJob(job); err != nil {
		return store.Job{}, internalError("Job finished, but its result could not be saved: " + err.Error())
	}
	// Refresh stored timestamps for devices that verified successfully.
	for _, res := range job.Devices {
		if res.Status != "success" {
			continue
		}
		if dev, ok := s.store.GetDevice(res.DeviceID); ok {
			dev.LastSeen = res.FinishedAt
			dev.LastError = ""
			_ = s.store.SaveDevice(dev)
		}
	}
	s.notifyTelegramJob(job)
	return job, nil
}
