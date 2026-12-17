package comfast

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"wifirotate/internal/driver"
)

const (
	testSessionCookie = "COMFAST_SESSIONID=fake-session"
	testOldKey        = "OldHomePass1"
	testNewKey        = "MangoBerry"
	testAdminKey      = "adminpass"
	testUplinkKey     = "upstreamsecret"
)

type fakeRouter struct {
	mu       sync.Mutex
	cfg      map[string]any
	setCalls int
	lastSet  map[string]any
	failSet  bool
	dropSet  bool
	validSID string
}

func newFakeRouter(combine bool) *fakeRouter {
	adminDisabled := "1"
	cfg := map[string]any{
		"radios": []any{
			map[string]any{
				"disabled": "", "shortgi": "1", "frag": "2346", "rts": "2347",
				"txpower_level": 1000, "txpower": "100", "channel": "auto",
				"htmode": "HT40", "hwmode": "11bgn", "type": "mtkwifi",
				"country": "CN", "distance": "", "no_ht80_with_11a": 0,
			},
			map[string]any{
				"disabled": "", "shortgi": "1", "frag": "2346", "rts": "2347",
				"txpower_level": 1000, "txpower": "100", "channel": "149",
				"htmode": "VHT80", "hwmode": "11ac", "type": "mtkwifi",
				"country": "CN", "distance": "", "no_ht80_with_11a": 0,
			},
		},
		"vlan": []any{map[string]any{"interface": "lan"}},
		"combine_wifi": map[string]any{
			"have_combine": "1",
			"enable":       map[bool]string{true: "1", false: "0"}[combine],
		},
		"wan": map[string]any{
			"proto": "dhcp", "ipaddr": "", "netmask": "", "gateway": "", "dns": "",
			"username": "", "password": "", "demand": "", "service": "", "mtu": "1500",
			"apn": "", "apn_detect": "", "workmode": "wds",
		},
		"lan": map[string]any{
			"ipaddr": "192.168.0.205", "netmask": "255.255.255.0", "gateway": "",
			"start": "100", "limit": "150", "leasetime": "86400", "domain": "COMFAST", "ignore": "1",
		},
		"wwan": map[string]any{
			"ssid": "UpstreamAP", "mesh_id": "", "encryption": "psk2",
			"key": testUplinkKey, "bssid": "aa:bb:cc:dd:ee:ff", "device": "radio1",
		},
	}
	// 8 slots for radio0, 8 slots for radio1.
	makeEmpty := func(mac string) map[string]any {
		return map[string]any{
			"macaddr": mac, "device": "", "disabled": "1", "hidden": "", "wmm": "",
			"isolate": "", "maxassoc": "", "wds": "", "ifname": "", "mode": "",
			"ssid": "", "mesh_id": "", "encryption": "", "key": "", "key1": "", "key2": "",
			"key3": "", "key4": "", "network": "lan", "wpa_group_rekey": "0",
			"wpa_pair_rekey": "0", "wpa_master_rekey": "0", "disassoc_low_ack": "0",
		}
	}
	makeAP := func(radio, ifname, mac, ssid, key string) map[string]any {
		return map[string]any{
			"macaddr": mac, "device": radio, "disabled": "0", "hidden": "0", "wmm": "1",
			"isolate": "0", "maxassoc": "256", "wds": "0", "ifname": ifname, "mode": "ap",
			"ssid": ssid, "mesh_id": "", "encryption": "psk2", "key": key, "key1": "",
			"key2": "", "key3": "", "key4": "", "network": "lan", "wpa_group_rekey": "",
			"wpa_pair_rekey": "", "wpa_master_rekey": "", "disassoc_low_ack": "",
		}
	}
	makeAdmin := func(radio, ifname, mac, ssid string) map[string]any {
		m := makeEmpty(mac)
		m["device"] = radio
		m["disabled"] = adminDisabled
		m["hidden"] = "1"
		m["maxassoc"] = "3"
		m["wds"] = "1"
		m["ifname"] = ifname
		m["mode"] = "ap"
		m["ssid"] = ssid
		m["encryption"] = "psk2"
		m["key"] = testAdminKey
		return m
	}
	wifis := []any{}
	wifis = append(wifis, makeAP("radio0", "wlan0", "mac-0", "TestHome", testOldKey))
	for i := 1; i <= 6; i++ {
		wifis = append(wifis, makeEmpty("mac-empty-"+string(rune('0'+i))))
	}
	wifis = append(wifis, makeAdmin("radio0", "wlan_admin_2g", "mac-7", "COMFAST_ADMIN_2G"))
	wifis = append(wifis, makeAP("radio1", "wlan8", "mac-8", "TestHome", testOldKey))
	for i := 1; i <= 6; i++ {
		wifis = append(wifis, makeEmpty("mac-empty2-"+string(rune('0'+i))))
	}
	wifis = append(wifis, makeAdmin("radio1", "wlan_admin_5g", "mac-15", "COMFAST_ADMIN_5G"))
	cfg["wifis"] = wifis
	return &fakeRouter{cfg: cfg, validSID: testSessionCookie}
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	writeJSON := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	path := r.URL.Path
	switch {
	case path == "/cgi-bin/system-status" && r.URL.Query().Get("section") == "language":
		writeJSON(map[string]any{"language": map[string]any{"language": "en"}, "errCode": 0, "errMsg": "OK"})
	case path == "/cgi-bin/system-status" && r.URL.Query().Get("section") == "first_login":
		writeJSON(map[string]any{"system": map[string]any{"first_login": "0"}, "errCode": 0, "errMsg": "OK"})
	case path == "/cgi-bin/login":
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded; charset=UTF-8" {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		var creds map[string]string
		body, _ := io.ReadAll(r.Body)
		if json.Unmarshal(body, &creds) != nil || creds["username"] != "admin" || creds["password"] != "secret" {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		cookieVal := strings.TrimPrefix(f.validSID, "COMFAST_SESSIONID=")
		http.SetCookie(w, &http.Cookie{Name: "COMFAST_SESSIONID", Value: cookieVal, Path: "/"})
		writeJSON(map[string]any{"errCode": 0, "errMsg": "OK"})
	case path == "/cgi-bin/logout":
		writeJSON(map[string]any{"errCode": 0, "errMsg": "OK"})
	case strings.HasPrefix(path, "/cgi-bin/"):
		c, err := r.Cookie("COMFAST_SESSIONID")
		if err != nil || "COMFAST_SESSIONID="+c.Value != f.validSID {
			writeJSON(map[string]any{"errCode": -32002, "errMsg": "Access denied", "configDone": false})
			return
		}
		section := r.URL.Query().Get("section")
		method := r.URL.Query().Get("method")
		switch {
		case path == "/cgi-bin/mbox-config" && method == "GET" && section == "firmware_version_get":
			writeJSON(map[string]any{
				"firmware": map[string]any{
					"version": "CF-EW72V2-V2.6.0.1", "board_name": "COMFAST CF-A560V2",
					"uptime": 123, "maketime": " SMP Tue Mar 2 00:47:59 2021\n", "macaddr": "8c:3d:16:05:e6:d5",
				},
				"errCode": 0, "errMsg": "OK",
			})
		case path == "/cgi-bin/mbox-config" && method == "GET" && section == "guide_config":
			f.cfg["errCode"] = 0
			f.cfg["errMsg"] = "OK"
			f.cfg["configDone"] = false
			writeJSON(f.cfg)
		case path == "/cgi-bin/mbox-config" && method == "SET" && section == "guide_config":
			f.setCalls++
			if f.dropSet {
				hj, ok := w.(http.Hijacker)
				if ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						conn.Close()
						return
					}
				}
			}
			if f.failSet {
				writeJSON(map[string]any{"errCode": -1, "errMsg": "invalid config"})
				return
			}
			var payload map[string]any
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &payload); err != nil {
				writeJSON(map[string]any{"errCode": -1, "errMsg": "bad json"})
				return
			}
			f.lastSet = payload
			// Apply the changed keys so a follow-up GET can verify.
			if ws, ok := payload["wifis"].([]any); ok {
				for _, item := range ws {
					m, _ := item.(map[string]any)
					if m == nil {
						continue
					}
					// Mirror by slot index into our stored config.
					_ = m
				}
				// Slot order is stable, so copy keys/encryption/enabled into current cfg.
				cur, _ := f.cfg["wifis"].([]any)
				for i := range ws {
					nm, _ := ws[i].(map[string]any)
					om, _ := cur[i].(map[string]any)
					if nm == nil || om == nil {
						continue
					}
					for _, k := range []string{"key", "encryption", "disabled", "hidden", "wds", "ssid", "ifname", "mode", "device"} {
						om[k] = nm[k]
					}
				}
			}
			writeJSON(map[string]any{"errCode": 0, "errMsg": "OK", "configDone": false})
		default:
			writeJSON(map[string]any{"errCode": -32601, "errMsg": "Method not found"})
		}
	default:
		http.NotFound(w, r)
	}
}

func openTestSession(t *testing.T, f *fakeRouter) (*session, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	s, err := New().Open(context.Background(), srv.URL, driver.Credentials{Username: "admin", Password: "secret"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s.(*session), srv
}

func TestLoginAndInfo(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	info, err := s.Info(context.Background())
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.DriverID != DriverID || info.Model != "CF-EW72V2" || info.Firmware != "CF-EW72V2-V2.6.0.1" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if info.WorkMode != "wds" || info.ModeLabel != "WDS Bridge" || info.UplinkSSID != "UpstreamAP" || info.UplinkKey != testUplinkKey {
		t.Fatalf("unexpected mode/uplink info: %+v", info)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestOpenRejectsBadPassword(t *testing.T) {
	f := newFakeRouter(false)
	srv := httptest.NewServer(f)
	defer srv.Close()
	_, err := New().Open(context.Background(), srv.URL, driver.Credentials{Username: "admin", Password: "wrong"})
	if err == nil || !strings.Contains(err.Error(), "login rejected") {
		t.Fatalf("expected login rejection, got %v", err)
	}
}

func TestSnapshot(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	snap, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Combine {
		t.Fatal("combine should be false")
	}
	if len(snap.Interfaces) != 4 {
		t.Fatalf("expected 4 AP interfaces, got %+v", snap.Interfaces)
	}
	byID := map[string]driver.WiFiInterface{}
	for _, iface := range snap.Interfaces {
		byID[iface.ID] = iface
	}
	w0 := byID["wlan0"]
	if w0.Band != "2.4 GHz" || !w0.Enabled || !w0.CanChangeKey || w0.SSID != "TestHome" || w0.CurrentKey != testOldKey {
		t.Fatalf("unexpected wlan0: %+v", w0)
	}
	w8 := byID["wlan8"]
	if w8.Band != "5 GHz" || !w8.Enabled || !w8.CanChangeKey {
		t.Fatalf("unexpected wlan8: %+v", w8)
	}
	adm := byID["wlan_admin_2g"]
	if adm.Enabled || adm.CanChangeKey || !adm.Hidden || adm.CurrentKey != testAdminKey {
		t.Fatalf("unexpected admin interface: %+v", adm)
	}
	if snap.Info.UplinkKey != testUplinkKey || snap.Info.WorkMode != "wds" {
		t.Fatalf("unexpected snapshot info: %+v", snap.Info)
	}
}

func TestApplyChangesOnlyTargetKeys(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	res, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey, "wlan8": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone {
		t.Fatalf("unexpected result flags: %+v", res)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", res.Changes)
	}
	for _, c := range res.Changes {
		if c.OldKey != testOldKey || c.NewKey != testNewKey || c.SSID != "TestHome" {
			t.Fatalf("unexpected change: %+v", c)
		}
	}
	if f.setCalls != 1 {
		t.Fatalf("expected exactly one save, got %d", f.setCalls)
	}
	payload := f.lastSet
	// Non-WiFi sections must be preserved verbatim.
	wwan := asMap(payload["wwan"])
	if field(wwan, "key") != testUplinkKey || field(wwan, "ssid") != "UpstreamAP" {
		t.Fatalf("uplink config changed: %+v", wwan)
	}
	lan := asMap(payload["lan"])
	if field(lan, "ipaddr") != "192.168.0.205" {
		t.Fatalf("lan config changed: %+v", lan)
	}
	if _, exists := payload["errCode"]; exists {
		t.Fatal("transient errCode should not be echoed in save payload")
	}
	radios := asSlice(payload["radios"])
	if len(radios) != 2 {
		t.Fatalf("expected 2 radios, got %d", len(radios))
	}
	if _, exists := asMap(radios[0])["txpower"]; exists {
		t.Fatal("legacy txpower field should be removed from radio payload")
	}
	wifis := asSlice(payload["wifis"])
	if len(wifis) != 16 {
		t.Fatalf("expected 16 wifi slots, got %d", len(wifis))
	}
	slot := func(i int) map[string]any { return asMap(wifis[i]) }
	if field(slot(0), "key") != testNewKey || field(slot(0), "ssid") != "TestHome" || field(slot(0), "ifname") != "wlan0" {
		t.Fatalf("slot 0 wrong: %+v", slot(0))
	}
	if field(slot(8), "key") != testNewKey || field(slot(8), "ifname") != "wlan8" || field(slot(8), "device") != "radio1" {
		t.Fatalf("slot 8 wrong: %+v", slot(8))
	}
	if field(slot(7), "key") != testAdminKey || field(slot(7), "disabled") != "1" || field(slot(7), "hidden") != "1" {
		t.Fatalf("admin slot 7 was altered: %+v", slot(7))
	}
	if field(slot(15), "key") != testAdminKey || field(slot(15), "ifname") != "wlan_admin_5g" {
		t.Fatalf("admin slot 15 was altered: %+v", slot(15))
	}
	if field(slot(1), "device") != "" || field(slot(1), "disabled") != "1" || field(slot(1), "ifname") != "" {
		t.Fatalf("empty slot 1 malformed: %+v", slot(1))
	}
	if _, exists := slot(0)["macaddr"]; exists {
		t.Fatal("stale macaddr should not be sent in rebuilt wifi slot")
	}

	// Read-back reflects the new key.
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after apply: %v", err)
	}
	for _, iface := range snap.Interfaces {
		switch iface.ID {
		case "wlan0", "wlan8":
			if iface.CurrentKey != testNewKey {
				t.Fatalf("%s not updated: %+v", iface.ID, iface)
			}
		case "wlan_admin_2g", "wlan_admin_5g":
			if iface.CurrentKey != testAdminKey {
				t.Fatalf("%s key changed: %+v", iface.ID, iface)
			}
		}
	}

	// Re-applying the same key must not trigger another write.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey, "wlan8": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys second time: %v", err)
	}
	if !res2.AlreadyDone || f.setCalls != 1 {
		t.Fatalf("expected idempotent no-op, result=%+v calls=%d", res2, f.setCalls)
	}
}

func TestApplyValidationDoesNotWrite(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	cases := []struct {
		name string
		keys map[string]string
	}{
		{"short key", map[string]string{"wlan0": "short"}},
		{"non ascii", map[string]string{"wlan0": "MangoBerry\u00e9"}},
		{"management interface", map[string]string{"wlan_admin_2g": testNewKey}},
		{"unknown interface", map[string]string{"wlan99": testNewKey}},
		{"empty", map[string]string{}},
	}
	for _, tc := range cases {
		if _, err := s.ApplyAPKeys(ctx, tc.keys); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
	if f.setCalls != 0 {
		t.Fatalf("validation failures must not write; calls=%d", f.setCalls)
	}
}

func TestSeparateModeTargetsOnlyRequestedInterface(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	res, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys single 2.4G: %v", err)
	}
	if res.Uncertain || len(res.Changes) != 1 || res.Changes[0].InterfaceID != "wlan0" {
		t.Fatalf("expected only wlan0 change, got %+v", res)
	}
	if f.setCalls != 1 {
		t.Fatalf("expected one save, got %d", f.setCalls)
	}
	wifis := asSlice(f.lastSet["wifis"])
	if field(asMap(wifis[0]), "key") != testNewKey {
		t.Fatalf("selected 2.4G interface not updated: %+v", wifis[0])
	}
	if field(asMap(wifis[8]), "key") != testOldKey {
		t.Fatalf("unselected 5G interface changed: %+v", wifis[8])
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	for _, iface := range snap.Interfaces {
		switch iface.ID {
		case "wlan0":
			if iface.CurrentKey != testNewKey {
				t.Fatalf("wlan0 read-back wrong: %+v", iface)
			}
		case "wlan8":
			if iface.CurrentKey != testOldKey {
				t.Fatalf("wlan8 should stay unchanged: %+v", iface)
			}
		}
	}
}

func TestCombinedModePreservedAndChangesBothBands(t *testing.T) {
	f := newFakeRouter(true)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	info, err := s.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if !info.Combined {
		t.Fatal("Info.Combined should be true in combined mode")
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snap.Combine || !snap.Info.Combined {
		t.Fatal("expected combine=true")
	}
	if len(snap.Interfaces) != 4 {
		t.Fatalf("expected 4 AP interfaces, got %+v", snap.Interfaces)
	}

	res, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey, "wlan8": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys in combined mode: %v", err)
	}
	if res.Uncertain || res.AlreadyDone || len(res.Changes) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if f.setCalls != 1 {
		t.Fatalf("expected one save, got %d", f.setCalls)
	}
	payload := f.lastSet
	comb := asMap(payload["combine_wifi"])
	if field(comb, "enable") != "1" {
		t.Fatalf("combined mode was not preserved in save payload: %+v", payload["combine_wifi"])
	}
	if field(asMap(payload["wan"]), "workmode") != "wds" {
		t.Fatalf("work mode changed: %+v", payload["wan"])
	}
	if field(asMap(payload["wwan"]), "key") != testUplinkKey {
		t.Fatal("uplink key changed")
	}
	if _, exists := payload["errCode"]; exists {
		t.Fatal("transient fields must not be sent")
	}
	wifis := asSlice(payload["wifis"])
	if len(wifis) != 16 {
		t.Fatalf("expected 16 slots, got %d", len(wifis))
	}
	for _, i := range []int{0, 8} {
		w := asMap(wifis[i])
		if field(w, "key") != testNewKey || field(w, "encryption") != "psk2" || field(w, "disabled") != "0" || field(w, "ssid") != "TestHome" {
			t.Fatalf("combined active slot %d wrong: %+v", i, w)
		}
	}
	for _, i := range []int{7, 15} {
		w := asMap(wifis[i])
		if field(w, "key") != testAdminKey || field(w, "disabled") != "1" || field(w, "hidden") != "1" {
			t.Fatalf("admin slot %d wrong: %+v", i, w)
		}
	}
	if field(asMap(wifis[1]), "device") != "" || field(asMap(wifis[1]), "disabled") != "1" {
		t.Fatalf("empty slot 1 malformed: %+v", wifis[1])
	}

	// Verify read-back and idempotency.
	snap, err = s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after apply: %v", err)
	}
	for _, iface := range snap.Interfaces {
		switch iface.ID {
		case "wlan0", "wlan8":
			if iface.CurrentKey != testNewKey {
				t.Fatalf("%s not updated", iface.ID)
			}
		case "wlan_admin_2g", "wlan_admin_5g":
			if iface.CurrentKey != testAdminKey {
				t.Fatalf("%s key changed", iface.ID)
			}
		}
	}
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey, "wlan8": testNewKey})
	if err != nil {
		t.Fatalf("second ApplyAPKeys: %v", err)
	}
	if !res2.AlreadyDone || f.setCalls != 1 {
		t.Fatalf("expected idempotent no-op, res=%+v calls=%d", res2, f.setCalls)
	}
}

func TestCombinedModeSingleBandRequestSynchronizesAllBands(t *testing.T) {
	f := newFakeRouter(true)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	// Requesting only wlan0 must still update wlan8, because the router exposes
	// one unified SSID/password across both radios in combined mode.
	res, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone {
		t.Fatalf("unexpected flags: %+v", res)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected both bands in changes, got %+v", res.Changes)
	}
	seen := map[string]bool{}
	for _, c := range res.Changes {
		seen[c.InterfaceID] = true
		if c.OldKey != testOldKey || c.NewKey != testNewKey {
			t.Fatalf("unexpected change: %+v", c)
		}
	}
	if !seen["wlan0"] || !seen["wlan8"] {
		t.Fatalf("expected wlan0 and wlan8 in changes, got %+v", res.Changes)
	}
	wifis := asSlice(f.lastSet["wifis"])
	if field(asMap(wifis[0]), "key") != testNewKey || field(asMap(wifis[8]), "key") != testNewKey {
		t.Fatalf("both bands must share the new key: slot0=%+v slot8=%+v", wifis[0], wifis[8])
	}
	if field(asMap(f.lastSet["combine_wifi"]), "enable") != "1" {
		t.Fatal("combined flag must stay enabled")
	}
	// Re-requesting by the other band's interface name is now a no-op.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"wlan8": testNewKey})
	if err != nil {
		t.Fatalf("second ApplyAPKeys: %v", err)
	}
	if !res2.AlreadyDone || len(res2.Changes) != 2 || f.setCalls != 1 {
		t.Fatalf("expected idempotent result, res=%+v calls=%d", res2, f.setCalls)
	}
}

func TestCombinedModeValidationBeforeWrite(t *testing.T) {
	f := newFakeRouter(true)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	cases := []struct {
		name string
		keys map[string]string
	}{
		{"conflicting band passwords", map[string]string{"wlan0": testNewKey, "wlan8": "OtherBerry1"}},
		{"management interface", map[string]string{"wlan_admin_2g": testNewKey}},
		{"unknown interface", map[string]string{"wlan99": testNewKey}},
		{"short key", map[string]string{"wlan0": "short"}},
	}
	for _, tc := range cases {
		if _, err := s.ApplyAPKeys(ctx, tc.keys); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
	if f.setCalls != 0 {
		t.Fatalf("validation failures must not write; calls=%d", f.setCalls)
	}
}

func TestCombinedModeRollbackRestoresBothBands(t *testing.T) {
	f := newFakeRouter(true)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	res, err := s.ApplyAPKeys(ctx, map[string]string{"wlan0": testNewKey, "wlan8": testNewKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	rollbackKeys := map[string]string{}
	for _, c := range res.Changes {
		rollbackKeys[c.InterfaceID] = c.OldKey
	}
	if len(rollbackKeys) != 2 {
		t.Fatalf("rollback keys incomplete: %+v", rollbackKeys)
	}
	res2, err := s.ApplyAPKeys(ctx, rollbackKeys)
	if err != nil {
		t.Fatalf("rollback ApplyAPKeys: %v", err)
	}
	if res2.AlreadyDone || f.setCalls != 2 {
		t.Fatalf("rollback did not write: res=%+v calls=%d", res2, f.setCalls)
	}
	wifis := asSlice(f.lastSet["wifis"])
	if field(asMap(wifis[0]), "key") != testOldKey || field(asMap(wifis[8]), "key") != testOldKey {
		t.Fatal("rollback did not restore both band keys")
	}
	if field(asMap(f.lastSet["combine_wifi"]), "enable") != "1" {
		t.Fatal("rollback must keep combined mode enabled")
	}
}

func TestSaveErrorAndUncertainOutcome(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	ctx := context.Background()
	keys := map[string]string{"wlan0": testNewKey, "wlan8": testNewKey}

	f.failSet = true
	res, err := s.ApplyAPKeys(ctx, keys)
	if err == nil || res.Uncertain || errors.Is(err, driver.ErrOutcomeUnknown) {
		t.Fatalf("expected definite error, res=%+v err=%v", res, err)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected old keys returned for diagnostics, got %+v", res.Changes)
	}

	f.failSet = false
	f.dropSet = true
	res, err = s.ApplyAPKeys(ctx, keys)
	if err == nil || !res.Uncertain || !errors.Is(err, driver.ErrOutcomeUnknown) {
		t.Fatalf("expected uncertain outcome, res=%+v err=%v", res, err)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("expected changes on uncertain outcome, got %+v", res.Changes)
	}
}

func TestReloginOnExpiredSession(t *testing.T) {
	f := newFakeRouter(false)
	s, _ := openTestSession(t, f)
	// Force the server to reject the current cookie; the driver should log in
	// again and retry the read once.
	f.mu.Lock()
	f.validSID = "COMFAST_SESSIONID=rotated"
	f.mu.Unlock()
	snap, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot after session expiry: %v", err)
	}
	if len(snap.Interfaces) != 4 {
		t.Fatalf("unexpected snapshot: %+v", snap.Interfaces)
	}
}
