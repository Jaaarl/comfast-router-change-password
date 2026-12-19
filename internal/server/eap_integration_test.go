package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/comfast"
	"wifirotate/internal/drivers/eap"
	"wifirotate/internal/drivers/openwrt"
	"wifirotate/internal/drivers/tplink"
	"wifirotate/internal/eapemu"
	"wifirotate/internal/store"
)

func TestTPLinkEAP110OutdoorEndToEnd(t *testing.T) {
	cfg := eapemu.DefaultConfig()
	cfg.Username = "admin"
	cfg.Password = "routerpw"
	emu, err := eapemu.New(cfg)
	if err != nil {
		t.Fatalf("eapemu.New: %v", err)
	}
	emuSrv := httptest.NewServer(emu.Handler())
	defer emuSrv.Close()

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	reg := driver.NewRegistry()
	reg.Register(comfast.New())
	reg.Register(tplink.New())
	reg.Register(openwrt.New())
	reg.Register(eap.New())
	s := New(st, reg)
	s.initialDelay = 10 * time.Millisecond
	s.pollInterval = 15 * time.Millisecond
	s.stabilityInterval = 30 * time.Millisecond
	s.verifyTimeout = 2 * time.Second
	s.openTimeout = 2 * time.Second
	s.callTimeout = 2 * time.Second
	appSrv := httptest.NewServer(s.Handler())
	defer appSrv.Close()
	jar, _ := cookiejar.New(nil)
	a := &testApp{t: t, srv: appSrv, client: &http.Client{Jar: jar, Timeout: 15 * time.Second}, st: st}

	setup := a.doJSON("POST", "/api/setup", map[string]any{"password": "test-app-password"}, false, 200)
	a.csrf, _ = setup["csrf"].(string)

	status, raw := a.request("POST", "/api/devices", map[string]any{
		"name": "EAP110 Outdoor", "url": emuSrv.URL + "/", "username": "admin", "password": "routerpw",
	}, true)
	if status != http.StatusCreated {
		t.Fatalf("add EAP emulator: HTTP %d body=%s", status, raw)
	}
	for _, secret := range []string{"routerpw", "guestoldpass", "homeoldpass"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("add-device response leaked %q: %s", secret, raw)
		}
	}
	var addResp struct {
		Device struct {
			ID       string `json:"id"`
			DriverID string `json:"driver_id"`
			Info     struct {
				Vendor   string `json:"vendor"`
				Model    string `json:"model"`
				Firmware string `json:"firmware"`
				Board    string `json:"board"`
				LANIP    string `json:"lan_ip"`
				WorkMode string `json:"work_mode"`
				Combined bool   `json:"combined"`
			} `json:"info"`
			Interfaces []struct {
				ID           string `json:"id"`
				Band         string `json:"band"`
				SSID         string `json:"ssid"`
				Enabled      bool   `json:"enabled"`
				CanChangeKey bool   `json:"can_change_key"`
				Security     string `json:"security"`
			} `json:"interfaces"`
		} `json:"device"`
	}
	if err := json.Unmarshal(raw, &addResp); err != nil {
		t.Fatalf("decode add response: %v", err)
	}
	dev := addResp.Device
	if dev.DriverID != eap.DriverID || dev.Info.Vendor != "TP-Link" || dev.Info.Model != "EAP110-Outdoor" ||
		!strings.Contains(dev.Info.Firmware, "5.0.7") || dev.Info.Board != "3.0" || dev.Info.LANIP != "192.168.0.210" ||
		dev.Info.WorkMode != "accessPoint" || dev.Info.Combined {
		t.Fatalf("auto-detection picked wrong driver/info: %+v", dev)
	}
	if len(dev.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %+v", dev.Interfaces)
	}
	if dev.Interfaces[0].ID != "radio0-ssid1" || dev.Interfaces[0].SSID != "GuestNet" || dev.Interfaces[0].Band != "2.4 GHz" ||
		!dev.Interfaces[0].Enabled || !dev.Interfaces[0].CanChangeKey || dev.Interfaces[0].Security != "wpa/wpa2-psk" {
		t.Fatalf("unexpected guest interface: %+v", dev.Interfaces[0])
	}
	if dev.Interfaces[1].ID != "radio0-ssid2" || dev.Interfaces[1].SSID != "HomeNet" || !dev.Interfaces[1].CanChangeKey {
		t.Fatalf("unexpected home interface: %+v", dev.Interfaces[1])
	}

	initial := emu.State().Radios

	// Per-SSID change: select only GuestNet.
	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{dev.ID}, "mode": "custom", "password": "GuestOnlyPass1", "ssids": []string{"GuestNet"},
	}, true, 200)
	job, _ := out["job"].(map[string]any)
	if job == nil || job["status"] != "success" {
		t.Fatalf("EAP guest change failed: %+v", out)
	}
	jobID, _ := job["id"].(string)
	res0 := job["devices"].([]any)[0].(map[string]any)
	changes, _ := res0["changes"].([]any)
	if len(changes) != 1 {
		t.Fatalf("expected one targeted interface change, got %+v", changes)
	}
	ch := changes[0].(map[string]any)
	if ch["interface_id"] != "radio0-ssid1" || ch["ssid"] != "GuestNet" || ch["band"] != "2.4 GHz" {
		t.Fatalf("unexpected recorded change: %+v", ch)
	}
	stt := emu.State()
	if stt.UpdateCalls != 1 || stt.Radios[0].SSIDs[0].PSKKey != "GuestOnlyPass1" || stt.Radios[0].SSIDs[1].PSKKey != "homeoldpass" {
		t.Fatalf("targeted EAP change wrong: %+v", stt)
	}
	gotGuest := stt.Radios[0].SSIDs[0]
	gotGuest.PSKKey = "guestoldpass"
	if !reflect.DeepEqual(stt.Radios[0].SSIDs[1], initial[0].SSIDs[1]) || !reflect.DeepEqual([]eapemu.SSID{gotGuest}, []eapemu.SSID{initial[0].SSIDs[0]}) {
		t.Fatalf("unrelated EAP SSID fields changed: %+v", stt.Radios)
	}

	// Roll back the guest SSID and verify all fields return to baseline.
	rbOut := a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 200)
	rbJob, _ := rbOut["job"].(map[string]any)
	if rbJob == nil || rbJob["status"] != "success" || rbJob["kind"] != "rollback" {
		t.Fatalf("EAP rollback failed: %+v", rbOut)
	}
	final := emu.State()
	if !reflect.DeepEqual(final.Radios, initial) {
		t.Fatalf("EAP rollback did not restore config:\ngot  %#v\nwant %#v", final.Radios, initial)
	}
	if final.UpdateCalls != 2 || final.LogoutCount < 4 {
		t.Fatalf("unexpected EAP counters after rollback: %+v", final)
	}

	// Auto-refresh via the saved driver works.
	ref := a.doJSON("POST", "/api/devices/refresh-all", map[string]any{}, true, http.StatusOK)
	if ref["failed"] != float64(0) {
		t.Fatalf("EAP refresh-all failed: %+v", ref)
	}
	rd := ref["devices"].([]any)[0].(map[string]any)
	if rd["driver_id"] != eap.DriverID || rd["last_error"] != nil {
		t.Fatalf("unexpected refreshed EAP device: %+v", rd)
	}
}
