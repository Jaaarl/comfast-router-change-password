package openwrt_test

import (
	"context"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/openwrt"
	"wifirotate/internal/openwrtemu"
)

func newTestServer(t *testing.T, cfg openwrtemu.Config) (*openwrtemu.Emulator, *httptest.Server) {
	t.Helper()
	emu, err := openwrtemu.New(cfg)
	if err != nil {
		t.Fatalf("openwrtemu.New: %v", err)
	}
	srv := httptest.NewServer(emu.Handler())
	t.Cleanup(srv.Close)
	return emu, srv
}

func findInterface(snap driver.Snapshot, id string) (driver.WiFiInterface, bool) {
	for _, iface := range snap.Interfaces {
		if iface.ID == id {
			return iface, true
		}
	}
	return driver.WiFiInterface{}, false
}

func TestOpenInfoSnapshotAndFullLuCIURL(t *testing.T) {
	emu, srv := newTestServer(t, openwrtemu.DefaultConfig())
	ctx := context.Background()
	// The user may paste the full LuCI admin URL into the device URL field.
	sess, err := openwrt.New().Open(ctx, srv.URL+"/cgi-bin/luci/admin/system/admin", driver.Credentials{Username: "root", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	info, err := sess.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.DriverID != openwrt.DriverID || info.Vendor != "COMFAST" || info.Model != "CF-E314N v2" ||
		!strings.Contains(info.Firmware, "OpenWrt 25.12.0") || info.WorkMode != "openwrt" || info.Combined {
		t.Fatalf("unexpected device info: %+v", info)
	}

	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Interfaces) != 3 {
		t.Fatalf("expected 3 AP interfaces, got %+v", snap.Interfaces)
	}
	disabled, _ := findInterface(snap, "default_radio0")
	if disabled.Enabled || disabled.CanChangeKey || disabled.SSID != "OpenWrt" || disabled.Security != "open" || disabled.Band != "2.4 GHz" {
		t.Fatalf("unexpected disabled open interface: %+v", disabled)
	}
	host, _ := findInterface(snap, "wifinet1")
	if !host.Enabled || !host.CanChangeKey || host.SSID != "TestWiFi" || host.CurrentKey != "firstwifi" ||
		host.Band != "2.4 GHz" || host.Radio != "radio0" || host.Security != "psk2+ccmp" ||
		host.IfName != "phy0-ap0" || host.Role != "ap" {
		t.Fatalf("unexpected host interface: %+v", host)
	}
	guest, _ := findInterface(snap, "wifinet2")
	if !guest.Enabled || !guest.CanChangeKey || guest.SSID != "TestGuest" || guest.CurrentKey != "guestwifi" || guest.IfName != "phy0-ap1" {
		t.Fatalf("unexpected guest interface: %+v", guest)
	}

	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st := emu.State()
	if st.LoginCount != 1 || st.LogoutCount != 1 {
		t.Fatalf("login/logout counts = %d/%d, want 1/1", st.LoginCount, st.LogoutCount)
	}
}

func TestWrongPasswordRejected(t *testing.T) {
	_, srv := newTestServer(t, openwrtemu.DefaultConfig())
	_, err := openwrt.New().Open(context.Background(), srv.URL, driver.Credentials{Username: "root", Password: "wrong-password"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "password") {
		t.Fatalf("expected password rejection, got %v", err)
	}
	if _, err := openwrt.New().Open(context.Background(), srv.URL, driver.Credentials{Username: "", Password: "routerpw"}); err == nil {
		t.Fatal("expected empty username rejection")
	}
}

func TestTargetedChangeAlreadyDoneAndRollback(t *testing.T) {
	cfg := openwrtemu.DefaultConfig()
	// Add a station uplink interface that must be preserved and reported as uplink.
	cfg.Interfaces = append(cfg.Interfaces, openwrtemu.InterfaceConfig{
		Name: "uplink_sta", Device: "radio0", Mode: "sta", Network: "wan",
		SSID: "UpstreamAP", Encryption: "psk2", Key: "uplinksecret",
	})
	emu, srv := newTestServer(t, cfg)
	ctx := context.Background()

	initial := emu.State().Sections
	openSession := func() driver.Session {
		t.Helper()
		s, err := openwrt.New().Open(ctx, srv.URL, driver.Credentials{Username: "root", Password: "routerpw"})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return s
	}

	sess := openSession()
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Info.UplinkSSID != "UpstreamAP" || snap.Info.UplinkKey != "uplinksecret" {
		t.Fatalf("uplink metadata not reported: %+v", snap.Info)
	}
	if _, ok := findInterface(snap, "uplink_sta"); ok {
		t.Fatal("station uplink must not be exposed as an AP interface")
	}

	// Use a password with internal, leading and trailing spaces plus '&'.
	newKey := "  Space&Pass 1  "
	res, err := sess.ApplyAPKeys(ctx, map[string]string{"wifinet1": newKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone || len(res.Changes) != 1 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	ch := res.Changes[0]
	if ch.InterfaceID != "wifinet1" || ch.IfName != "phy0-ap0" || ch.Band != "2.4 GHz" ||
		ch.SSID != "TestWiFi" || ch.OldKey != "firstwifi" || ch.NewKey != newKey {
		t.Fatalf("unexpected recorded change: %+v", ch)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st := emu.State()
	if st.SetCalls != 1 || st.ApplyCalls != 1 || st.ConfirmCalls != 1 {
		t.Fatalf("uci call counts = set %d apply %d confirm %d, want 1/1/1", st.SetCalls, st.ApplyCalls, st.ConfirmCalls)
	}
	if st.LogoutCount != 1 {
		t.Fatalf("logout count = %d, want 1", st.LogoutCount)
	}
	if st.Sections["wifinet1"]["key"] != newKey {
		t.Fatalf("host key = %q, want %q", st.Sections["wifinet1"]["key"], newKey)
	}
	// Every field except key must remain unchanged.
	gotHost := cloneMap(st.Sections["wifinet1"])
	gotHost["key"] = "firstwifi"
	if !reflect.DeepEqual(gotHost, initial["wifinet1"]) {
		t.Fatalf("host interface non-key fields changed:\ngot  %#v\nwant %#v", gotHost, initial["wifinet1"])
	}
	for _, section := range []string{"default_radio0", "wifinet2", "uplink_sta", "radio0"} {
		if !reflect.DeepEqual(st.Sections[section], initial[section]) {
			t.Fatalf("unrelated section %s changed:\ngot  %#v\nwant %#v", section, st.Sections[section], initial[section])
		}
	}

	// A fresh login sees the new key, leaves other SSIDs intact, and an
	// idempotent apply does not call uci set/apply again.
	sess2 := openSession()
	snap2, err := sess2.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after change: %v", err)
	}
	h2, _ := findInterface(snap2, "wifinet1")
	g2, _ := findInterface(snap2, "wifinet2")
	if h2.CurrentKey != newKey || g2.CurrentKey != "guestwifi" || !g2.Enabled || !g2.CanChangeKey {
		t.Fatalf("unexpected snapshot after change: host=%+v guest=%+v", h2, g2)
	}
	again, err := sess2.ApplyAPKeys(ctx, map[string]string{"wifinet1": newKey})
	if err != nil {
		t.Fatalf("idempotent ApplyAPKeys: %v", err)
	}
	if !again.AlreadyDone || again.Uncertain || len(again.Changes) != 1 {
		t.Fatalf("unexpected idempotent result: %+v", again)
	}
	st = emu.State()
	if st.SetCalls != 1 || st.ApplyCalls != 1 || st.ConfirmCalls != 1 {
		t.Fatalf("idempotent apply unexpectedly staged/committed: set %d apply %d confirm %d", st.SetCalls, st.ApplyCalls, st.ConfirmCalls)
	}

	// Roll back just wifinet1.
	rb, err := sess2.ApplyAPKeys(ctx, map[string]string{"wifinet1": "firstwifi"})
	if err != nil {
		t.Fatalf("rollback ApplyAPKeys: %v", err)
	}
	if rb.AlreadyDone || rb.Uncertain || len(rb.Changes) != 1 || rb.Changes[0].OldKey != newKey || rb.Changes[0].NewKey != "firstwifi" {
		t.Fatalf("unexpected rollback result: %+v", rb)
	}
	if err := sess2.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	final := emu.State()
	if final.SetCalls != 2 || final.ApplyCalls != 2 || final.ConfirmCalls != 2 || final.LogoutCount != 2 {
		t.Fatalf("final counters wrong: %+v", final)
	}
	if !reflect.DeepEqual(final.Sections, initial) {
		t.Fatalf("rollback did not restore every wireless field:\ngot  %#v\nwant %#v", final.Sections, initial)
	}
}

func TestApplyValidationBeforeWrite(t *testing.T) {
	emu, srv := newTestServer(t, openwrtemu.DefaultConfig())
	ctx := context.Background()
	sess, err := openwrt.New().Open(ctx, srv.URL, driver.Credentials{Username: "root", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close(ctx)

	cases := []struct {
		name string
		keys map[string]string
		want string
	}{
		{name: "empty", keys: map[string]string{}, want: "no interfaces"},
		{name: "disabled open", keys: map[string]string{"default_radio0": "NewPass123"}, want: "not an enabled"},
		{name: "unknown", keys: map[string]string{"missing": "NewPass123"}, want: "not a supported"},
		{name: "short key", keys: map[string]string{"wifinet1": "short"}, want: "8 to 63"},
		{name: "valid rejected by one invalid", keys: map[string]string{"wifinet1": "ValidPass123", "default_radio0": "ValidPass123"}, want: "not an enabled"},
	}
	for _, tc := range cases {
		_, err := sess.ApplyAPKeys(ctx, tc.keys)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
		}
	}
	st := emu.State()
	if st.SetCalls != 0 || st.ApplyCalls != 0 || st.ConfirmCalls != 0 {
		t.Fatalf("validation failure wrote configuration: set %d apply %d confirm %d", st.SetCalls, st.ApplyCalls, st.ConfirmCalls)
	}
	if st.Sections["wifinet1"]["key"] != "firstwifi" || st.Sections["wifinet2"]["key"] != "guestwifi" {
		t.Fatalf("validation failure changed keys: %+v", st.Sections)
	}
}

func TestEncryptionModesRadioDisabledAndDualBand(t *testing.T) {
	cfg := openwrtemu.DefaultConfig()
	cfg.Radios = []openwrtemu.RadioConfig{
		{Name: "radio0", Band: "2g", Channel: "6", HTMode: "HT20"},
		{Name: "radio1", Band: "5g", Channel: "36", HTMode: "VHT80"},
		{Name: "radio2", Band: "2g", Channel: "11", HTMode: "HT20", Disabled: true},
	}
	cfg.Interfaces = []openwrtemu.InterfaceConfig{
		{Name: "wpa2_5g", Device: "radio1", Mode: "ap", Network: "lan", SSID: "DualBand", Encryption: "psk2+ccmp", Key: "firstwifi"},
		{Name: "sae_5g", Device: "radio1", Mode: "ap", Network: "lan", SSID: "WPA3Net", Encryption: "sae", Key: "secondwifi"},
		{Name: "open_2g", Device: "radio0", Mode: "ap", Network: "lan", SSID: "OpenNet", Encryption: "none"},
		{Name: "radio_off", Device: "radio2", Mode: "ap", Network: "lan", SSID: "RadioOff", Encryption: "psk2", Key: "thirdwifi"},
		{Name: "hidden_psk", Device: "radio0", Mode: "ap", Network: "lan", SSID: "HiddenNet", Encryption: "psk-mixed", Key: "fourthwifi", Hidden: true},
	}
	emu, srv := newTestServer(t, cfg)
	ctx := context.Background()
	sess, err := openwrt.New().Open(ctx, srv.URL, driver.Credentials{Username: "root", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close(ctx)
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Interfaces) != 5 {
		t.Fatalf("expected 5 interfaces, got %+v", snap.Interfaces)
	}
	checks := map[string]struct {
		enabled, can, hidden bool
		band, security       string
	}{
		"wpa2_5g":    {true, true, false, "5 GHz", "psk2+ccmp"},
		"sae_5g":     {true, true, false, "5 GHz", "sae"},
		"open_2g":    {true, false, false, "2.4 GHz", "open"},
		"radio_off":  {false, false, false, "2.4 GHz", "psk2"},
		"hidden_psk": {true, true, true, "2.4 GHz", "psk-mixed"},
	}
	for id, want := range checks {
		iface, ok := findInterface(snap, id)
		if !ok {
			t.Fatalf("missing interface %s", id)
		}
		if iface.Enabled != want.enabled || iface.CanChangeKey != want.can || iface.Hidden != want.hidden ||
			iface.Band != want.band || iface.Security != want.security {
			t.Fatalf("interface %s mismatch: got %+v want %+v", id, iface, want)
		}
	}

	// Guest/5GHz-only change updates only that interface.
	res, err := sess.ApplyAPKeys(ctx, map[string]string{"sae_5g": "NewWPA3Pass1"})
	if err != nil {
		t.Fatalf("ApplyAPKeys 5GHz: %v", err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Band != "5 GHz" || res.Changes[0].SSID != "WPA3Net" {
		t.Fatalf("unexpected 5GHz change: %+v", res)
	}
	st := emu.State()
	if st.Sections["sae_5g"]["key"] != "NewWPA3Pass1" || st.Sections["wpa2_5g"]["key"] != "firstwifi" || st.Sections["open_2g"]["key"] != "" {
		t.Fatalf("targeted change modified wrong sections: %+v", st.Sections)
	}
}

func cloneMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}
