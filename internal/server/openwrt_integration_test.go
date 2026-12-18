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
	"wifirotate/internal/drivers/openwrt"
	"wifirotate/internal/drivers/tplink"
	"wifirotate/internal/openwrtemu"
	"wifirotate/internal/store"
)

func TestOpenWrtComfastCFE314NV2EndToEnd(t *testing.T) {
	cfg := openwrtemu.DefaultConfig()
	cfg.Username = "root"
	cfg.Password = "routerpw"
	cfg.Interfaces = []openwrtemu.InterfaceConfig{
		{Name: "default_radio0", Device: "radio0", Mode: "ap", Network: "lan", SSID: "OpenWrt", Encryption: "none", Disabled: true},
		{Name: "wifinet1", Device: "radio0", Mode: "ap", Network: "lan", SSID: "lagoland", Encryption: "psk2+ccmp", Key: "firstoldpass"},
		{Name: "wifinet2", Device: "radio0", Mode: "ap", Network: "lan", SSID: "lagoland cctv", Encryption: "psk2+ccmp", Key: "secondoldpass"},
	}
	emu, err := openwrtemu.New(cfg)
	if err != nil {
		t.Fatalf("openwrtemu.New: %v", err)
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

	// The user enters the full LuCI admin URL; the driver should normalize it.
	status, raw := a.request("POST", "/api/devices", map[string]any{
		"name": "COMFAST CF-E314N v2", "url": emuSrv.URL + "/cgi-bin/luci/admin/system/admin",
		"username": "root", "password": "routerpw",
	}, true)
	if status != http.StatusCreated {
		t.Fatalf("add OpenWrt emulator: HTTP %d body=%s", status, raw)
	}
	for _, secret := range []string{"routerpw", "firstoldpass", "secondoldpass", "uplinksecret"} {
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
				IfName       string `json:"ifname"`
			} `json:"interfaces"`
		} `json:"device"`
	}
	if err := json.Unmarshal(raw, &addResp); err != nil {
		t.Fatalf("decode add response: %v", err)
	}
	dev := addResp.Device
	if dev.DriverID != openwrt.DriverID || dev.Info.Vendor != "COMFAST" || dev.Info.Model != "CF-E314N v2" ||
		!strings.Contains(dev.Info.Firmware, "OpenWrt 25.12.0") || dev.Info.Combined {
		t.Fatalf("auto-detection picked wrong driver/info: %+v", dev)
	}
	if len(dev.Interfaces) != 3 {
		t.Fatalf("expected 3 interfaces, got %+v", dev.Interfaces)
	}
	if dev.Interfaces[0].ID != "default_radio0" || dev.Interfaces[0].Enabled || dev.Interfaces[0].CanChangeKey {
		t.Fatalf("disabled open SSID should not be selectable: %+v", dev.Interfaces[0])
	}
	if dev.Interfaces[1].ID != "wifinet1" || dev.Interfaces[1].SSID != "lagoland" || dev.Interfaces[1].Band != "2.4 GHz" ||
		!dev.Interfaces[1].Enabled || !dev.Interfaces[1].CanChangeKey || dev.Interfaces[1].IfName != "phy0-ap0" {
		t.Fatalf("unexpected host interface: %+v", dev.Interfaces[1])
	}
	if dev.Interfaces[2].ID != "wifinet2" || dev.Interfaces[2].SSID != "lagoland cctv" || !dev.Interfaces[2].CanChangeKey {
		t.Fatalf("unexpected guest interface: %+v", dev.Interfaces[2])
	}

	initialSections := emu.State().Sections

	// Per-SSID change: select only the CCTV guest SSID.
	out := a.doJSON("POST", "/api/change", map[string]any{
		"device_ids": []string{dev.ID}, "mode": "custom", "password": "GuestOnlyPass1", "ssids": []string{"lagoland cctv"},
	}, true, 200)
	job, _ := out["job"].(map[string]any)
	if job == nil || job["status"] != "success" {
		t.Fatalf("OpenWrt guest change failed: %+v", out)
	}
	jobID, _ := job["id"].(string)
	res0 := job["devices"].([]any)[0].(map[string]any)
	changes, _ := res0["changes"].([]any)
	if len(changes) != 1 {
		t.Fatalf("expected exactly one interface change, got %+v", changes)
	}
	ch := changes[0].(map[string]any)
	if ch["interface_id"] != "wifinet2" || ch["ssid"] != "lagoland cctv" || ch["band"] != "2.4 GHz" {
		t.Fatalf("unexpected recorded change: %+v", ch)
	}
	stt := emu.State()
	if stt.Sections["wifinet2"]["key"] != "GuestOnlyPass1" || stt.Sections["wifinet1"]["key"] != "firstoldpass" {
		t.Fatalf("targeted OpenWrt change modified wrong keys: %+v", stt.Sections)
	}
	gotHost := stt.Sections["wifinet1"]
	if !reflect.DeepEqual(gotHost, initialSections["wifinet1"]) || !reflect.DeepEqual(stt.Sections["default_radio0"], initialSections["default_radio0"]) || !reflect.DeepEqual(stt.Sections["radio0"], initialSections["radio0"]) {
		t.Fatalf("unrelated OpenWrt config changed: %+v", stt.Sections)
	}
	if stt.SetCalls != 1 || stt.ApplyCalls != 1 || stt.ConfirmCalls != 1 {
		t.Fatalf("unexpected uci write counts: %+v", stt)
	}

	// Roll back the guest SSID and verify all fields return to the baseline.
	rbOut := a.doJSON("POST", "/api/jobs/"+jobID+"/rollback", map[string]any{}, true, 200)
	rbJob, _ := rbOut["job"].(map[string]any)
	if rbJob == nil || rbJob["status"] != "success" || rbJob["kind"] != "rollback" {
		t.Fatalf("OpenWrt rollback failed: %+v", rbOut)
	}
	final := emu.State()
	if !reflect.DeepEqual(final.Sections, initialSections) {
		t.Fatalf("OpenWrt rollback did not restore config:\ngot  %#v\nwant %#v", final.Sections, initialSections)
	}
	if final.SetCalls != 2 || final.ApplyCalls != 2 || final.ConfirmCalls != 2 {
		t.Fatalf("unexpected uci write counts after rollback: %+v", final)
	}

	// Auto-refresh via the saved driver still works and sees restored SSIDs.
	ref := a.doJSON("POST", "/api/devices/refresh-all", map[string]any{}, true, http.StatusOK)
	if ref["failed"] != float64(0) {
		t.Fatalf("OpenWrt refresh-all failed: %+v", ref)
	}
	refDevs, _ := ref["devices"].([]any)
	if len(refDevs) != 1 {
		t.Fatalf("expected one refreshed device: %+v", ref)
	}
	rd := refDevs[0].(map[string]any)
	if rd["driver_id"] != openwrt.DriverID || rd["last_error"] != nil {
		t.Fatalf("unexpected refreshed OpenWrt device: %+v", rd)
	}
}
