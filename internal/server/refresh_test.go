package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRefreshAllDevicesAPI(t *testing.T) {
	a := newTestApp(t)
	devID := a.setupAndAddDevice()

	// CSRF is required for the refresh-all mutation.
	a.doJSON("POST", "/api/devices/refresh-all", map[string]any{}, false, http.StatusForbidden)

	// Simulate a stale stored snapshot/timestamp/error.
	dev, ok := a.st.GetDevice(devID)
	if !ok {
		t.Fatal("device missing from store")
	}
	oldSeen := time.Now().UTC().Add(-2 * time.Hour)
	dev.LastSeen = oldSeen
	dev.LastError = "old stale error"
	if err := a.st.SaveDevice(dev); err != nil {
		t.Fatalf("SaveDevice: %v", err)
	}

	// Change the router's actual SSID behind the app's back.
	a.dev.mu.Lock()
	for i := range a.dev.interfaces {
		if a.dev.interfaces[i].ID == "wlan0" {
			a.dev.interfaces[i].SSID = "HomeNetFresh"
		}
	}
	beforeOpens := a.dev.openCalls
	a.dev.mu.Unlock()

	status, raw := a.request("POST", "/api/devices/refresh-all", map[string]any{}, true)
	if status != http.StatusOK {
		t.Fatalf("refresh-all: status %d body=%s", status, raw)
	}
	if strings.Contains(string(raw), "routerpw") || strings.Contains(string(raw), "old-wifi-key") || strings.Contains(string(raw), "uplink-secret") {
		t.Fatalf("refresh-all response leaked secrets: %s", raw)
	}
	var out struct {
		Devices []map[string]any `json:"devices"`
		Failed  int              `json:"failed"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("refresh-all invalid JSON: %v body=%s", err, raw)
	}
	if out.Failed != 0 || len(out.Devices) != 1 {
		t.Fatalf("refresh-all result mismatch: failed=%d devices=%d body=%s", out.Failed, len(out.Devices), raw)
	}
	devObj := out.Devices[0]
	if _, hasErr := devObj["last_error"]; hasErr {
		t.Fatalf("successful refresh still has last_error: %+v", devObj)
	}
	seenStr, _ := devObj["last_seen"].(string)
	seen, err := time.Parse(time.RFC3339Nano, seenStr)
	if err != nil || !seen.After(oldSeen) {
		t.Fatalf("last_seen was not refreshed: old=%v new=%q err=%v", oldSeen, seenStr, err)
	}
	ifaces, _ := devObj["interfaces"].([]any)
	foundFresh := false
	for _, item := range ifaces {
		m, _ := item.(map[string]any)
		if m["ssid"] == "HomeNetFresh" {
			foundFresh = true
		}
	}
	if !foundFresh {
		t.Fatalf("refresh-all response did not include updated SSID: %s", raw)
	}

	a.dev.mu.Lock()
	afterOpens := a.dev.openCalls
	a.dev.mu.Unlock()
	if afterOpens <= beforeOpens {
		t.Fatalf("router was not probed: openCalls %d -> %d", beforeOpens, afterOpens)
	}
	stored, _ := a.st.GetDevice(devID)
	if stored.LastError != "" || !stored.LastSeen.After(oldSeen) {
		t.Fatalf("stored device not refreshed: lastSeen=%v lastError=%q", stored.LastSeen, stored.LastError)
	}
	foundFresh = false
	for _, iface := range stored.Interfaces {
		if iface.ID == "wlan0" && iface.SSID == "HomeNetFresh" {
			foundFresh = true
		}
	}
	if !foundFresh {
		t.Fatalf("stored device snapshot not updated: %+v", stored.Interfaces)
	}

	// One unreachable device: the endpoint still returns 200 with failed=1,
	// preserves the previous LastSeen/snapshot and records the probe error.
	prevSeen := stored.LastSeen
	a.dev.mu.Lock()
	a.dev.failNextOpens = 1
	a.dev.mu.Unlock()
	out2 := a.doJSON("POST", "/api/devices/refresh-all", map[string]any{}, true, http.StatusOK)
	if out2["failed"] != float64(1) {
		t.Fatalf("offline refresh failed count = %v, want 1: %+v", out2["failed"], out2)
	}
	stored, _ = a.st.GetDevice(devID)
	if !strings.Contains(stored.LastError, "temporarily unreachable") {
		t.Fatalf("offline refresh did not record last_error: %q", stored.LastError)
	}
	if !stored.LastSeen.Equal(prevSeen) {
		t.Fatalf("failed refresh changed last_seen: prev=%v now=%v", prevSeen, stored.LastSeen)
	}
	foundFresh = false
	for _, iface := range stored.Interfaces {
		if iface.ID == "wlan0" && iface.SSID == "HomeNetFresh" {
			foundFresh = true
		}
	}
	if !foundFresh {
		t.Fatal("failed refresh replaced the previous snapshot")
	}

	// A later successful refresh clears the error and advances LastSeen.
	time.Sleep(5 * time.Millisecond)
	out3 := a.doJSON("POST", "/api/devices/refresh-all", map[string]any{}, true, http.StatusOK)
	if out3["failed"] != float64(0) {
		t.Fatalf("recovered refresh failed count = %v, want 0: %+v", out3["failed"], out3)
	}
	stored, _ = a.st.GetDevice(devID)
	if stored.LastError != "" || !stored.LastSeen.After(prevSeen) {
		t.Fatalf("recovered refresh did not clear error/advance last_seen: lastSeen=%v lastError=%q", stored.LastSeen, stored.LastError)
	}
}
