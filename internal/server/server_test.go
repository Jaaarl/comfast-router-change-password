package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
)

// ---- fake driver -----------------------------------------------------------

type fakeDeviceState struct {
	mu             sync.Mutex
	interfaces     []driver.WiFiInterface
	uplinkKey      string
	workMode       string
	combine        bool
	applyCalls     int
	applyAttempts  int
	applyNoopCount int
	lastApplied    map[string]string
	openCalls      int
	flapAfterApply bool
	flapOnSnapshot bool
	failNextOpens  int
}

type fakeDriver struct{ dev *fakeDeviceState }

func (d *fakeDriver) ID() string   { return "fake" }
func (d *fakeDriver) Name() string { return "Fake test driver" }

func (d *fakeDriver) Open(_ context.Context, baseURL string, creds driver.Credentials) (driver.Session, error) {
	if creds.Username != "admin" || creds.Password != "routerpw" {
		return nil, errors.New("fake: bad credentials")
	}
	d.dev.mu.Lock()
	if d.dev.failNextOpens > 0 {
		d.dev.failNextOpens--
		d.dev.mu.Unlock()
		return nil, errors.New("fake: temporarily unreachable")
	}
	d.dev.openCalls++
	d.dev.mu.Unlock()
	return &fakeSession{dev: d.dev, baseURL: baseURL}, nil
}

type fakeSession struct {
	dev     *fakeDeviceState
	baseURL string
}

func (s *fakeSession) Info(context.Context) (driver.DeviceInfo, error) {
	return driver.DeviceInfo{
		DriverID: "fake", Vendor: "FakeCo", Model: "FX-1", Firmware: "1.0",
		WorkMode: "wds", ModeLabel: "WDS Bridge", UplinkSSID: "Upstream",
		Combined: s.dev.combine,
	}, nil
}

func (s *fakeSession) Snapshot(context.Context) (driver.Snapshot, error) {
	s.dev.mu.Lock()
	defer s.dev.mu.Unlock()
	if s.dev.flapOnSnapshot {
		// Simulate a radio settling flap: the first read-back succeeds, then the
		// device briefly disappears before becoming stable again.
		s.dev.flapOnSnapshot = false
		s.dev.failNextOpens = 2
	}
	snap := driver.Snapshot{
		Info: driver.DeviceInfo{
			DriverID: "fake", Vendor: "FakeCo", Model: "FX-1", Firmware: "1.0",
			WorkMode: s.dev.workMode, ModeLabel: "WDS Bridge", UplinkSSID: "Upstream",
			UplinkKey: s.dev.uplinkKey, Combined: s.dev.combine,
		},
		Combine:    s.dev.combine,
		Interfaces: append([]driver.WiFiInterface(nil), s.dev.interfaces...),
	}
	return snap, nil
}

func (s *fakeSession) ApplyAPKeys(_ context.Context, keys map[string]string) (driver.ApplyResult, error) {
	s.dev.mu.Lock()
	defer s.dev.mu.Unlock()
	s.dev.applyAttempts++
	if s.dev.lastApplied == nil {
		s.dev.lastApplied = map[string]string{}
	}
	var changes []driver.KeyChange
	for i := range s.dev.interfaces {
		iface := &s.dev.interfaces[i]
		newKey, ok := keys[iface.ID]
		if !ok {
			continue
		}
		if !iface.CanChangeKey {
			return driver.ApplyResult{}, errors.New("fake: interface not changeable")
		}
		changes = append(changes, driver.KeyChange{
			InterfaceID: iface.ID, IfName: iface.IfName, Band: iface.Band,
			SSID: iface.SSID, OldKey: iface.CurrentKey, NewKey: newKey,
		})
	}
	if len(changes) != len(keys) {
		return driver.ApplyResult{}, errors.New("fake: unknown interface")
	}
	if s.dev.applyNoopCount > 0 {
		// Simulate a device that acknowledges a save without committing it.
		s.dev.applyNoopCount--
		return driver.ApplyResult{Changes: changes}, nil
	}
	changed := 0
	for i := range s.dev.interfaces {
		iface := &s.dev.interfaces[i]
		newKey, ok := keys[iface.ID]
		if !ok {
			continue
		}
		if iface.CurrentKey != newKey {
			changed++
		}
		iface.CurrentKey = newKey
		s.dev.lastApplied[iface.ID] = newKey
	}
	if changed > 0 {
		s.dev.applyCalls++
		if s.dev.flapAfterApply {
			s.dev.flapAfterApply = false
			s.dev.flapOnSnapshot = true
		}
	}
	return driver.ApplyResult{Changes: changes, AlreadyDone: changed == 0}, nil
}

func (s *fakeSession) Close(context.Context) error { return nil }

func newFakeState() *fakeDeviceState {
	return &fakeDeviceState{
		workMode:  "wds",
		uplinkKey: "uplink-secret",
		interfaces: []driver.WiFiInterface{
			{ID: "wlan0", Radio: "radio0", Band: "2.4 GHz", SSID: "HomeNet", Enabled: true, Security: "psk2", IfName: "wlan0", Role: "ap", CanChangeKey: true, CurrentKey: "old-wifi-key"},
			{ID: "wlan8", Radio: "radio1", Band: "5 GHz", SSID: "HomeNet", Enabled: true, Security: "psk2", IfName: "wlan8", Role: "ap", CanChangeKey: true, CurrentKey: "old-wifi-key"},
			{ID: "wlan_admin_2g", Radio: "radio0", Band: "2.4 GHz", SSID: "ADMIN", Enabled: false, Hidden: true, Security: "psk2", IfName: "wlan_admin_2g", Role: "ap", CanChangeKey: false, CurrentKey: "admin-key"},
		},
	}
}

// ---- test harness ----------------------------------------------------------

type testApp struct {
	t      *testing.T
	app    *Server
	srv    *httptest.Server
	client *http.Client
	csrf   string
	dev    *fakeDeviceState
	st     *store.Store
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	dev := newFakeState()
	reg := driver.NewRegistry()
	reg.Register(&fakeDriver{dev: dev})
	s := New(st, reg)
	s.initialDelay = 10 * time.Millisecond
	s.pollInterval = 15 * time.Millisecond
	s.stabilityInterval = 30 * time.Millisecond
	s.verifyTimeout = 800 * time.Millisecond
	s.openTimeout = 2 * time.Second
	s.callTimeout = 2 * time.Second
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &testApp{t: t, app: s, srv: ts, client: &http.Client{Jar: jar, Timeout: 10 * time.Second}, dev: dev, st: st}
}

func (a *testApp) request(method, path string, body any, csrf bool) (int, []byte) {
	a.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.srv.URL+path, rdr)
	if err != nil {
		a.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf && a.csrf != "" {
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func (a *testApp) doJSON(method, path string, body any, csrf bool, wantStatus int) map[string]any {
	a.t.Helper()
	status, raw := a.request(method, path, body, csrf)
	if status != wantStatus {
		a.t.Fatalf("%s %s: status %d, want %d; body=%s", method, path, status, wantStatus, raw)
	}
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			a.t.Fatalf("%s %s: invalid JSON: %v; body=%s", method, path, err, raw)
		}
	}
	return out
}

func (a *testApp) setupAndAddDevice() string {
	a.t.Helper()
	out := a.doJSON("POST", "/api/setup", map[string]any{"password": "test-app-password"}, false, 200)
	a.csrf, _ = out["csrf"].(string)
	if a.csrf == "" {
		a.t.Fatal("setup did not return csrf")
	}
	status, raw := a.request("POST", "/api/devices", map[string]any{
		"name": "Fake AP", "url": "http://192.168.0.205", "username": "admin", "password": "routerpw",
	}, true)
	if status != 201 {
		a.t.Fatalf("add device: status %d body=%s", status, raw)
	}
	if strings.Contains(string(raw), "routerpw") || strings.Contains(string(raw), "old-wifi-key") || strings.Contains(string(raw), "uplink-secret") {
		a.t.Fatalf("add device response leaked secrets: %s", raw)
	}
	var devOut struct {
		Device struct {
			ID string `json:"id"`
		} `json:"device"`
	}
	if err := json.Unmarshal(raw, &devOut); err != nil || devOut.Device.ID == "" {
		a.t.Fatalf("bad add device response: %s", raw)
	}
	return devOut.Device.ID
}

// ---- tests -----------------------------------------------------------------

func TestFullFlowSetupChangeVerifyRollback(t *testing.T) {
	a := newTestApp(t)

	status := a.doJSON("GET", "/api/status", nil, false, 200)
	if status["setup_required"] != true {
		t.Fatalf("expected setup_required, got %+v", status)
	}
	devID := a.setupAndAddDevice()

	// Static UI is served.
	code, raw := a.request("GET", "/", nil, true)
	if code != 200 || !strings.Contains(string(raw), "WiFi Rotator") {
		t.Fatalf("static index failed: code=%d body=%s", code, raw[:min(len(raw), 200)])
	}

	// CSRF is enforced on mutations.
	a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry"}, false, 403)

	// Invalid key is rejected before touching the device.
	a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": "short"}, true, 400)
	if a.dev.applyCalls != 0 {
		t.Fatal("invalid key must not call driver")
	}

	// Apply a custom password.
	out := a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry"}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "success" || job["kind"] != "change" {
		t.Fatalf("unexpected job: %+v", job)
	}
	jobID := job["id"].(string)
	results := job["devices"].([]any)
	res0 := results[0].(map[string]any)
	changes := res0["changes"].([]any)
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", changes)
	}
	for _, c := range changes {
		cm := c.(map[string]any)
		if cm["old_key"] != "old-wifi-key" || cm["new_key"] != "MangoBerry" {
			t.Fatalf("unexpected change: %+v", cm)
		}
	}
	// Driver state updated for enabled APs only; admin SSID and uplink untouched.
	for _, iface := range a.dev.interfaces {
		switch iface.ID {
		case "wlan0", "wlan8":
			if iface.CurrentKey != "MangoBerry" {
				t.Fatalf("%s not updated: %+v", iface.ID, iface)
			}
		case "wlan_admin_2g":
			if iface.CurrentKey != "admin-key" {
				t.Fatalf("admin interface changed: %+v", iface)
			}
		}
	}
	if a.dev.uplinkKey != "uplink-secret" {
		t.Fatal("uplink key changed")
	}
	if a.dev.applyCalls != 1 {
		t.Fatalf("expected 1 apply, got %d", a.dev.applyCalls)
	}

	// History contains the job and does not leak secrets before authentication.
	jobs := a.doJSON("GET", "/api/jobs", nil, false, 200)
	if len(jobs["jobs"].([]any)) != 1 {
		t.Fatalf("expected 1 job: %+v", jobs)
	}

	// Rollback restores old keys.
	rb := a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 200)
	rbJob := rb["job"].(map[string]any)
	if rbJob["status"] != "success" || rbJob["kind"] != "rollback" {
		t.Fatalf("unexpected rollback job: %+v", rbJob)
	}
	if a.dev.interfaces[0].CurrentKey != "old-wifi-key" || a.dev.interfaces[1].CurrentKey != "old-wifi-key" {
		t.Fatalf("rollback did not restore keys: %+v", a.dev.interfaces)
	}
	// Second rollback is refused.
	a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 409)

	// Auth: logout then access is denied; login works again.
	a.doJSON("POST", "/api/logout", map[string]any{}, true, 200)
	a.doJSON("GET", "/api/devices", nil, false, 401)
	a.doJSON("POST", "/api/login", map[string]any{"password": "wrong"}, false, 401)
	login := a.doJSON("POST", "/api/login", map[string]any{"password": "test-app-password"}, false, 200)
	a.csrf = login["csrf"].(string)
	devs := a.doJSON("GET", "/api/devices", nil, false, 200)
	if len(devs["devices"].([]any)) != 1 {
		t.Fatalf("expected 1 device after login: %+v", devs)
	}
}

func TestUniqueModeAndAlreadySatisfied(t *testing.T) {
	a := newTestApp(t)
	devID := a.setupAndAddDevice()

	// Add a second fake device by manipulating store is not possible through the
	// single fake driver URL; just check unique mode returns a 20-char key.
	out := a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "unique"}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("unique mode failed: %+v", job)
	}
	first := job["devices"].([]any)[0].(map[string]any)["changes"].([]any)[0].(map[string]any)["new_key"].(string)
	if len(first) != 20 {
		t.Fatalf("expected 20-char generated key, got %q", first)
	}
	// Same key again via custom must verify without writing again.
	calls := a.dev.applyCalls
	out = a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": first}, true, 200)
	job = out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("idempotent change failed: %+v", job)
	}
	if a.dev.applyCalls != calls {
		t.Fatalf("expected no additional apply for already-satisfied password; calls %d -> %d", calls, a.dev.applyCalls)
	}
}

func TestCombinedModeChangeAndRollbackSucceed(t *testing.T) {
	a := newTestApp(t)
	a.dev.combine = true
	devID := a.setupAndAddDevice()

	out := a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry"}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("combined mode change failed: %+v", job)
	}
	res := job["devices"].([]any)[0].(map[string]any)
	if res["status"] != "success" || len(res["changes"].([]any)) != 2 {
		t.Fatalf("unexpected combined result: %+v", res)
	}
	for _, iface := range a.dev.interfaces {
		if (iface.ID == "wlan0" || iface.ID == "wlan8") && iface.CurrentKey != "MangoBerry" {
			t.Fatalf("%s not updated in combined mode", iface.ID)
		}
	}
	// Rollback restores both bands while leaving the admin interface untouched.
	rb := a.doJSON("POST", "/api/jobs/"+job["id"].(string)+"/rollback", map[string]any{}, true, 200)
	rbJob := rb["job"].(map[string]any)
	if rbJob["status"] != "success" {
		t.Fatalf("combined rollback failed: %+v", rbJob)
	}
	if a.dev.interfaces[0].CurrentKey != "old-wifi-key" || a.dev.interfaces[1].CurrentKey != "old-wifi-key" || a.dev.interfaces[2].CurrentKey != "admin-key" {
		t.Fatalf("rollback state wrong: %+v", a.dev.interfaces)
	}
}

func TestPostSaveFlapRequiresStableReadBack(t *testing.T) {
	a := newTestApp(t)
	a.dev.flapAfterApply = true
	devID := a.setupAndAddDevice()

	start := time.Now()
	out := a.doJSON("POST", "/api/change", map[string]any{"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry"}, true, 200)
	elapsed := time.Since(start)
	job := out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("job should succeed after flap clears: %+v", job)
	}
	// initial delay (10ms) + stability checks (2 x 30ms) + two failed opens
	// (15ms poll each) puts a correct run comfortably above 60ms.
	if elapsed < 60*time.Millisecond {
		t.Fatalf("job finished in %s; expected stability checks to absorb the post-save flap", elapsed)
	}
	if a.dev.flapOnSnapshot {
		t.Fatal("fake flap was never triggered")
	}
}

func TestVerificationRetriesApplyOnceAndSucceeds(t *testing.T) {
	a := newTestApp(t)
	a.app.verifyTimeout = 150 * time.Millisecond
	// The first save is acknowledged but does not commit; the one allowed
	// re-apply should commit and pass verification.
	a.dev.applyNoopCount = 1
	devID := a.setupAndAddDevice()

	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "MerryBerry",
	}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("retry should have verified the change: %+v", job)
	}
	if a.dev.applyAttempts != 2 {
		t.Fatalf("apply attempts = %d, want 2 (initial + one re-apply)", a.dev.applyAttempts)
	}
	for _, iface := range a.dev.interfaces {
		if (iface.ID == "wlan0" || iface.ID == "wlan8") && iface.CurrentKey != "MerryBerry" {
			t.Fatalf("%s was not updated after re-apply: %+v", iface.ID, iface)
		}
	}
}

func TestVerificationReapplyHappensOnlyOnce(t *testing.T) {
	a := newTestApp(t)
	a.app.verifyTimeout = 120 * time.Millisecond
	// Every save is acknowledged without committing. Verification must not
	// enter an endless re-apply loop; it should try exactly once more.
	a.dev.applyNoopCount = 10
	devID := a.setupAndAddDevice()

	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "MerryBerry",
	}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "partial" {
		t.Fatalf("job status = %v, want partial for unverified device: %+v", job["status"], job)
	}
	res := job["devices"].([]any)[0].(map[string]any)
	if res["status"] != "unverified" {
		t.Fatalf("device status = %v, want unverified", res["status"])
	}
	msg, _ := res["message"].(string)
	if !strings.Contains(msg, "read-back verification failed") || !strings.Contains(msg, "one re-apply attempt was made") {
		t.Fatalf("unverified message does not explain the failure and retry: %q", msg)
	}
	if a.dev.applyAttempts != 2 {
		t.Fatalf("apply attempts = %d, want exactly 2 (initial + one re-apply)", a.dev.applyAttempts)
	}
}

func TestSSIDTargetedChangeOnlyTouchesSelectedSSID(t *testing.T) {
	a := newTestApp(t)
	a.dev.interfaces = append(a.dev.interfaces, driver.WiFiInterface{
		ID: "wlan_guest", Radio: "radio0", Band: "2.4 GHz", SSID: "GuestNet",
		Enabled: true, Security: "psk2", IfName: "wlan_guest", Role: "ap",
		CanChangeKey: true, CurrentKey: "guest-old-key",
	})
	devID := a.setupAndAddDevice()
	keyByID := func() map[string]string {
		out := map[string]string{}
		for _, iface := range a.dev.interfaces {
			out[iface.ID] = iface.CurrentKey
		}
		return out
	}

	// Empty explicit selection is rejected.
	a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry", "ssids": []string{},
	}, true, 400)

	// Selecting only GuestNet changes only that interface.
	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry", "ssids": []string{"GuestNet"},
	}, true, 200)
	job := out["job"].(map[string]any)
	if job["status"] != "success" {
		t.Fatalf("targeted guest change failed: %+v", job)
	}
	targets, _ := job["target_ssids"].([]any)
	if len(targets) != 1 || targets[0] != "GuestNet" {
		t.Fatalf("job target_ssids not recorded: %+v", job)
	}
	res := job["devices"].([]any)[0].(map[string]any)
	changes := res["changes"].([]any)
	if len(changes) != 1 || changes[0].(map[string]any)["interface_id"] != "wlan_guest" {
		t.Fatalf("expected only wlan_guest change, got %+v", changes)
	}
	keys := keyByID()
	if keys["wlan_guest"] != "MangoBerry" || keys["wlan0"] != "old-wifi-key" || keys["wlan8"] != "old-wifi-key" || keys["wlan_admin_2g"] != "admin-key" {
		t.Fatalf("unselected interfaces changed: %+v", keys)
	}
	jobID := job["id"].(string)

	// Rollback restores only the guest network.
	rb := a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 200)
	if rb["job"].(map[string]any)["status"] != "success" {
		t.Fatalf("targeted rollback failed: %+v", rb)
	}
	keys = keyByID()
	if keys["wlan_guest"] != "guest-old-key" || keys["wlan0"] != "old-wifi-key" || keys["wlan8"] != "old-wifi-key" {
		t.Fatalf("targeted rollback wrong: %+v", keys)
	}

	// Selecting a non-existent SSID fails without touching any interface.
	before := keyByID()
	out2 := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "MangoBerry", "ssids": []string{"NoSuchSSID"},
	}, true, 200)
	job2 := out2["job"].(map[string]any)
	if job2["status"] != "failed" {
		t.Fatalf("expected failed job for unmatched SSID: %+v", job2)
	}
	msg, _ := job2["devices"].([]any)[0].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "selected SSIDs") {
		t.Fatalf("unexpected unmatched-SSID message: %q", msg)
	}
	if fmt.Sprint(keyByID()) != fmt.Sprint(before) {
		t.Fatalf("unmatched SSID request changed interfaces: %+v -> %+v", before, keyByID())
	}

	// Selecting "HomeNet" targets both host bands (wlan0 + wlan8) but not the guest.
	out3 := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{devID}, "mode": "custom", "password": "HomeOnlyPass1", "ssids": []string{"HomeNet"},
	}, true, 200)
	res3 := out3["job"].(map[string]any)["devices"].([]any)[0].(map[string]any)
	changes3 := res3["changes"].([]any)
	if len(changes3) != 2 {
		t.Fatalf("expected both host bands targeted, got %+v", changes3)
	}
	keys = keyByID()
	if keys["wlan0"] != "HomeOnlyPass1" || keys["wlan8"] != "HomeOnlyPass1" || keys["wlan_guest"] != "guest-old-key" {
		t.Fatalf("HomeNet targeting wrong: %+v", keys)
	}
}

func TestDeviceResponseSecretsAreNotExposed(t *testing.T) {
	a := newTestApp(t)
	a.setupAndAddDevice()
	status, raw := a.request("GET", "/api/devices", nil, false)
	if status != 200 {
		t.Fatalf("devices status %d", status)
	}
	for _, s := range []string{"routerpw", "old-wifi-key", "admin-key", "uplink-secret"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("devices API leaked secret %q: %s", s, raw)
		}
	}
}
