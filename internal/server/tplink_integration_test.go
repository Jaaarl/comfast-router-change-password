package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/comfast"
	"wifirotate/internal/drivers/tplink"
	"wifirotate/internal/store"
	"wifirotate/internal/tplinkemu"
)

// TestTPLinkArcherA6V4EndToEnd exercises the real TP-Link driver through the
// full app HTTP API against the protocol emulator, in both Smart Connect modes
// and with COMFAST registered first to exercise auto-detection.
func TestTPLinkArcherA6V4EndToEnd(t *testing.T) {
	for _, smart := range []bool{true, false} {
		name := "smart_connect_off"
		if smart {
			name = "smart_connect_on"
		}
		t.Run(name, func(t *testing.T) {
			cfg := tplinkemu.DefaultConfig()
			cfg.Password = "routerpw"
			cfg.SmartConnect = smart
			cfg.SSID2G = "TestWiFi"
			cfg.WiFiPassword2G = "firstoldpass"
			if smart {
				cfg.SSID5G = cfg.SSID2G
				cfg.WiFiPassword5G = cfg.WiFiPassword2G
			} else {
				cfg.SSID5G = "TestWiFi_5G"
				cfg.WiFiPassword5G = "secondoldpass"
			}
			emu, err := tplinkemu.New(cfg)
			if err != nil {
				t.Fatalf("tplinkemu.New: %v", err)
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
				"name": "TP-Link Archer A6 Emulator", "url": emuSrv.URL, "username": "admin", "password": "routerpw",
			}, true)
			if status != 201 {
				t.Fatalf("add TP-Link emulator: HTTP %d body=%s", status, raw)
			}
			for _, secret := range []string{"routerpw", "firstoldpass", "secondoldpass", "current_key"} {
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
						Combined bool   `json:"combined"`
					} `json:"info"`
					Interfaces []struct {
						ID           string `json:"id"`
						Band         string `json:"band"`
						SSID         string `json:"ssid"`
						Enabled      bool   `json:"enabled"`
						CanChangeKey bool   `json:"can_change_key"`
					} `json:"interfaces"`
				} `json:"device"`
			}
			if err := json.Unmarshal(raw, &addResp); err != nil {
				t.Fatalf("decode add response: %v", err)
			}
			dev := addResp.Device
			if dev.DriverID != tplink.DriverID || dev.Info.Vendor != "TP-Link" || dev.Info.Model != "Archer A6" || !strings.Contains(dev.Info.Firmware, "1.13.6") {
				t.Fatalf("auto-detection picked wrong driver/info: %+v", dev)
			}
			if dev.Info.Combined != smart {
				t.Fatalf("combined flag mismatch: got %v want %v", dev.Info.Combined, smart)
			}
			if len(dev.Interfaces) != 2 || dev.Interfaces[0].ID != "host_2g" || dev.Interfaces[1].ID != "host_5g" || !dev.Interfaces[0].Enabled || !dev.Interfaces[1].Enabled || !dev.Interfaces[0].CanChangeKey {
				t.Fatalf("unexpected interfaces: %+v", dev.Interfaces)
			}
			wantSSID5 := "TestWiFi_5G"
			if smart {
				wantSSID5 = "TestWiFi"
			}
			if dev.Interfaces[0].SSID != "TestWiFi" || dev.Interfaces[1].SSID != wantSSID5 {
				t.Fatalf("unexpected SSIDs: %+v", dev.Interfaces)
			}

			// One-click change on both host networks.
			out := a.doJSON("POST", "/api/change", map[string]any{
				"device_ids": []string{dev.ID}, "mode": "custom", "password": "MangoBerry",
			}, true, 200)
			job := out["job"].(map[string]any)
			if job["status"] != "success" {
				t.Fatalf("TP-Link change job failed: %+v", job)
			}
			res0 := job["devices"].([]any)[0].(map[string]any)
			changes := res0["changes"].([]any)
			if len(changes) != 2 {
				t.Fatalf("expected two band changes, got %+v", changes)
			}
			stt := emu.State()
			if stt.SmartConnect != smart {
				t.Fatalf("Smart Connect state changed: got %v want %v", stt.SmartConnect, smart)
			}
			if stt.Bands[0].Key != "MangoBerry" || stt.Bands[1].Key != "MangoBerry" || stt.Bands[0].SSID != "TestWiFi" || stt.Bands[1].SSID != wantSSID5 {
				t.Fatalf("emulated router state wrong after change: %+v", stt)
			}

			// Rollback restores the original per-band keys and keeps Smart Connect.
			rb := a.doJSON("POST", "/api/jobs/"+job["id"].(string)+"/rollback", map[string]any{}, true, 200)
			rbJob := rb["job"].(map[string]any)
			if rbJob["status"] != "success" {
				t.Fatalf("TP-Link rollback failed: %+v", rbJob)
			}
			stt = emu.State()
			want5 := "firstoldpass"
			if !smart {
				want5 = "secondoldpass"
			}
			if stt.Bands[0].Key != "firstoldpass" || stt.Bands[1].Key != want5 || stt.SmartConnect != smart {
				t.Fatalf("rollback did not restore state: %+v", stt)
			}
		})
	}
}
