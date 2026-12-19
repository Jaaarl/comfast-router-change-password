package eap_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/eap"
	"wifirotate/internal/eapemu"
)

func newTestEnv(t *testing.T, cfg eapemu.Config) (*eapemu.Emulator, *httptest.Server) {
	t.Helper()
	emu, err := eapemu.New(cfg)
	if err != nil {
		t.Fatalf("eapemu.New: %v", err)
	}
	srv := httptest.NewServer(emu.Handler())
	t.Cleanup(srv.Close)
	return emu, srv
}

func findIface(snap driver.Snapshot, id string) (driver.WiFiInterface, bool) {
	for _, iface := range snap.Interfaces {
		if iface.ID == id {
			return iface, true
		}
	}
	return driver.WiFiInterface{}, false
}

func TestOpenInfoSnapshotAndLogout(t *testing.T) {
	emu, srv := newTestEnv(t, eapemu.DefaultConfig())
	ctx := context.Background()
	sess, err := eap.New().Open(ctx, srv.URL+"/", driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	info, err := sess.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.DriverID != eap.DriverID || info.Vendor != "TP-Link" || info.Model != "EAP110-Outdoor" ||
		!strings.Contains(info.Firmware, "5.0.7") || info.Board != "3.0" || info.LANIP != "192.168.0.210" ||
		info.WorkMode != "accessPoint" || info.ModeLabel != "Access Point" || info.Combined {
		t.Fatalf("unexpected info: %+v", info)
	}
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %+v", snap.Interfaces)
	}
	guest, _ := findIface(snap, "radio0-ssid1")
	if guest.SSID != "GuestNet" || guest.Band != "2.4 GHz" || guest.Radio != "radio0" ||
		!guest.Enabled || !guest.CanChangeKey || guest.Hidden || guest.Security != "wpa/wpa2-psk" || guest.CurrentKey != "guestoldpass" {
		t.Fatalf("unexpected guest interface: %+v", guest)
	}
	home, _ := findIface(snap, "radio0-ssid2")
	if home.SSID != "HomeNet" || home.CurrentKey != "homeoldpass" || !home.CanChangeKey {
		t.Fatalf("unexpected home interface: %+v", home)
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
	_, srv := newTestEnv(t, eapemu.DefaultConfig())
	_, err := eap.New().Open(context.Background(), srv.URL, driver.Credentials{Username: "admin", Password: "wrong-password"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "password") {
		t.Fatalf("expected password rejection, got %v", err)
	}
	if _, err := eap.New().Open(context.Background(), srv.URL, driver.Credentials{Username: "", Password: "routerpw"}); err == nil {
		t.Fatal("expected empty username rejection")
	}
}

func TestTargetedChangeAlreadyDoneAndRollback(t *testing.T) {
	emu, srv := newTestEnv(t, eapemu.DefaultConfig())
	ctx := context.Background()
	initial := emu.State().Radios
	newKey := "  Cafe&Pass 1  "

	openSession := func() driver.Session {
		t.Helper()
		s, err := eap.New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return s
	}
	sess := openSession()
	res, err := sess.ApplyAPKeys(ctx, map[string]string{"radio0-ssid1": newKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone || len(res.Changes) != 1 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	ch := res.Changes[0]
	if ch.InterfaceID != "radio0-ssid1" || ch.Band != "2.4 GHz" || ch.SSID != "GuestNet" ||
		ch.OldKey != "guestoldpass" || ch.NewKey != newKey {
		t.Fatalf("unexpected recorded change: %+v", ch)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st := emu.State()
	if st.UpdateCalls != 1 || st.LastUpdate == nil {
		t.Fatalf("update calls = %d last=%+v", st.UpdateCalls, st.LastUpdate)
	}
	upd := st.LastUpdate
	if upd.RadioID != 0 || upd.Index != 0 || upd.Key != "1" {
		t.Fatalf("unexpected update target: %+v", upd)
	}
	var oldJSON map[string]any
	if err := json.Unmarshal([]byte(upd.OldJSON), &oldJSON); err != nil {
		t.Fatalf("old JSON invalid: %v", err)
	}
	if oldJSON["ssidname"] != "GuestNet" || oldJSON["psk_key"] != "guestoldpass" || oldJSON["key"] != float64(1) || oldJSON["limit"] != false {
		t.Fatalf("unexpected old JSON payload: %#v", oldJSON)
	}
	wantNewKeys := map[string]bool{
		"ssidname": true, "ssidbcast": true, "securityMode": true, "radioID": true,
		"psk_version": true, "psk_cipher": true, "psk_key": true, "psk_key_update": true,
		"wpa_version": true, "guest": true, "limit": true, "limit_download_unit": true, "limit_upload_unit": true,
	}
	if len(upd.NewFields) != len(wantNewKeys) {
		t.Fatalf("new form field count = %d, want %d: %#v", len(upd.NewFields), len(wantNewKeys), upd.NewFields)
	}
	for k := range wantNewKeys {
		if _, ok := upd.NewFields[k]; !ok {
			t.Fatalf("new form missing %q: %#v", k, upd.NewFields)
		}
	}
	for k := range upd.NewFields {
		if !wantNewKeys[k] {
			t.Fatalf("new form has unexpected field %q: %#v", k, upd.NewFields)
		}
	}
	wantField := map[string]string{
		"ssidname": "GuestNet", "ssidbcast": "1", "securityMode": "3", "radioID": "0",
		"psk_version": "3", "psk_cipher": "3", "psk_key": newKey, "psk_key_update": "0",
		"wpa_version": "3", "guest": "0", "limit": "", "limit_download_unit": "0", "limit_upload_unit": "0",
	}
	for k, want := range wantField {
		if got := upd.NewFields[k]; got != want {
			t.Fatalf("new field %s = %#v, want %q", k, got, want)
		}
	}

	// Only the target SSID key changed; everything else is identical.
	gotRadios := emu.State().Radios
	got := gotRadios[0].SSIDs
	if got[0].PSKKey != newKey || got[1].PSKKey != "homeoldpass" {
		t.Fatalf("wrong SSID keys after change: %+v", got)
	}
	gotCopy := append([]eapemu.SSID(nil), got...)
	gotCopy[0].PSKKey = "guestoldpass"
	if !reflect.DeepEqual(gotCopy, initial[0].SSIDs) {
		t.Fatalf("non-key fields changed:\ngot  %#v\nwant %#v", gotCopy, initial[0].SSIDs)
	}

	// Fresh login sees the new key; an identical apply is idempotent.
	sess2 := openSession()
	snap, err := sess2.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after change: %v", err)
	}
	g2, _ := findIface(snap, "radio0-ssid1")
	h2, _ := findIface(snap, "radio0-ssid2")
	if g2.CurrentKey != newKey || h2.CurrentKey != "homeoldpass" {
		t.Fatalf("unexpected snapshot after change: guest=%+v home=%+v", g2, h2)
	}
	again, err := sess2.ApplyAPKeys(ctx, map[string]string{"radio0-ssid1": newKey})
	if err != nil {
		t.Fatalf("idempotent ApplyAPKeys: %v", err)
	}
	if !again.AlreadyDone || again.Uncertain || len(again.Changes) != 1 {
		t.Fatalf("unexpected idempotent result: %+v", again)
	}
	if emu.State().UpdateCalls != 1 {
		t.Fatalf("idempotent apply sent another update: %d", emu.State().UpdateCalls)
	}

	// Roll back the guest key.
	rb, err := sess2.ApplyAPKeys(ctx, map[string]string{"radio0-ssid1": "guestoldpass"})
	if err != nil {
		t.Fatalf("rollback ApplyAPKeys: %v", err)
	}
	if rb.AlreadyDone || rb.Uncertain || len(rb.Changes) != 1 || rb.Changes[0].OldKey != newKey || rb.Changes[0].NewKey != "guestoldpass" {
		t.Fatalf("unexpected rollback result: %+v", rb)
	}
	_ = sess2.Close(ctx)
	final := emu.State()
	if final.UpdateCalls != 2 || final.LogoutCount != 2 {
		t.Fatalf("final counters wrong: updates=%d logouts=%d", final.UpdateCalls, final.LogoutCount)
	}
	if !reflect.DeepEqual(final.Radios, initial) {
		t.Fatalf("rollback did not restore all SSID fields:\ngot  %#v\nwant %#v", final.Radios, initial)
	}
}

func TestMultipleTargetsInOneApply(t *testing.T) {
	emu, srv := newTestEnv(t, eapemu.DefaultConfig())
	ctx := context.Background()
	sess, err := eap.New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close(ctx)
	res, err := sess.ApplyAPKeys(ctx, map[string]string{"radio0-ssid1": "SharedPass1", "radio0-ssid2": "SharedPass1"})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone || len(res.Changes) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	st := emu.State()
	if st.UpdateCalls != 2 || st.Radios[0].SSIDs[0].PSKKey != "SharedPass1" || st.Radios[0].SSIDs[1].PSKKey != "SharedPass1" {
		t.Fatalf("multi-target apply did not update both rows: %+v", st)
	}
	if st.LastUpdate.Index != 1 || st.LastUpdate.Key != "2" || st.LastUpdate.NewFields["ssidname"] != "HomeNet" {
		t.Fatalf("second update targeted wrong row: %+v", st.LastUpdate)
	}
}

func TestApplyValidationBeforeWrite(t *testing.T) {
	cfg := eapemu.DefaultConfig()
	cfg.Radios[0].SSIDs = append(cfg.Radios[0].SSIDs,
		eapemu.SSID{Key: 3, SSIDName: "OpenNet", SSIDBcast: 1, SecurityMode: 0, PSKKey: ""},
		eapemu.SSID{Key: 4, SSIDName: "WepNet", SSIDBcast: 1, SecurityMode: 1, PSKKey: "1234567890"},
		eapemu.SSID{Key: 5, SSIDName: "EntNet", SSIDBcast: 1, SecurityMode: 2, PSKKey: "entkey"},
	)
	emu, srv := newTestEnv(t, cfg)
	ctx := context.Background()
	sess, err := eap.New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close(ctx)
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	open, _ := findIface(snap, "radio0-ssid3")
	wep, _ := findIface(snap, "radio0-ssid4")
	ent, _ := findIface(snap, "radio0-ssid5")
	if !open.Enabled || open.CanChangeKey || open.Security != "open" {
		t.Fatalf("open network classification wrong: %+v", open)
	}
	if !wep.Enabled || wep.CanChangeKey || wep.Security != "wep" {
		t.Fatalf("WEP classification wrong: %+v", wep)
	}
	if !ent.Enabled || ent.CanChangeKey || ent.Security != "wpa-enterprise" {
		t.Fatalf("enterprise classification wrong: %+v", ent)
	}

	cases := []struct {
		name string
		keys map[string]string
		want string
	}{
		{name: "empty", keys: map[string]string{}, want: "no interfaces"},
		{name: "unknown", keys: map[string]string{"radio0-ssid99": "NewPass123"}, want: "not a supported"},
		{name: "open", keys: map[string]string{"radio0-ssid3": "NewPass123"}, want: "not an enabled"},
		{name: "wep", keys: map[string]string{"radio0-ssid4": "NewPass123"}, want: "not an enabled"},
		{name: "enterprise", keys: map[string]string{"radio0-ssid5": "NewPass123"}, want: "not an enabled"},
		{name: "short", keys: map[string]string{"radio0-ssid1": "short"}, want: "8 to 63"},
		{name: "one invalid blocks all", keys: map[string]string{"radio0-ssid1": "ValidPass123", "radio0-ssid3": "ValidPass123"}, want: "not an enabled"},
	}
	for _, tc := range cases {
		_, err := sess.ApplyAPKeys(ctx, tc.keys)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.want, err)
		}
	}
	if emu.State().UpdateCalls != 0 {
		t.Fatalf("validation failure sent update requests: %d", emu.State().UpdateCalls)
	}
}

func TestRadioStatusDualBandHiddenAndRateLimit(t *testing.T) {
	cfg := eapemu.DefaultConfig()
	cfg.MultiRadio = true
	cfg.Radios = []eapemu.Radio{
		{ID: 0, Status: "off", SSIDs: []eapemu.SSID{
			{Key: 1, SSIDName: "OffRadio", SSIDBcast: 1, SecurityMode: 3, PSKVersion: 3, PSKCipher: 3, PSKKey: "oldradio1", WPAVersion: 3, WPACipher: 3},
		}},
		{ID: 1, Status: "on", SSIDs: []eapemu.SSID{
			{Key: 1, SSIDName: "FiveG", SSIDBcast: 0, SecurityMode: 3, PSKVersion: 3, PSKCipher: 3, PSKKey: "oldpass5g", WPAVersion: 3, WPACipher: 3,
				Limit: true, LimitDownload: 500, LimitDownloadUnit: 0, LimitUpload: 100, LimitUploadUnit: 1},
		}},
	}
	emu, srv := newTestEnv(t, cfg)
	ctx := context.Background()
	sess, err := eap.New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer sess.Close(ctx)
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Interfaces) != 2 {
		t.Fatalf("expected 2 interfaces, got %+v", snap.Interfaces)
	}
	off, _ := findIface(snap, "radio0-ssid1")
	if off.Enabled || off.CanChangeKey || off.Band != "2.4 GHz" {
		t.Fatalf("radio-off interface wrong: %+v", off)
	}
	five, _ := findIface(snap, "radio1-ssid1")
	if !five.Enabled || !five.CanChangeKey || !five.Hidden || five.Band != "5 GHz" || five.Radio != "radio1" {
		t.Fatalf("5GHz interface wrong: %+v", five)
	}
	res, err := sess.ApplyAPKeys(ctx, map[string]string{"radio1-ssid1": "NewFiveGPass1"})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Band != "5 GHz" || res.Changes[0].SSID != "FiveG" {
		t.Fatalf("unexpected 5GHz change: %+v", res)
	}
	st := emu.State()
	if st.UpdateCalls != 1 || st.LastUpdate.RadioID != 1 || st.LastUpdate.Index != 0 {
		t.Fatalf("unexpected update target: %+v", st.LastUpdate)
	}
	for k, want := range map[string]string{
		"limit": "true", "limit_download": "500", "limit_download_unit": "0",
		"limit_upload": "100", "limit_upload_unit": "1", "radioID": "1", "psk_key": "NewFiveGPass1",
	} {
		if got := st.LastUpdate.NewFields[k]; got != want {
			t.Fatalf("rate-limit update field %s = %#v, want %q", k, got, want)
		}
	}
	if !st.Radios[1].SSIDs[0].Limit || st.Radios[1].SSIDs[0].LimitDownload != 500 || st.Radios[1].SSIDs[0].LimitUpload != 100 ||
		st.Radios[1].SSIDs[0].LimitDownloadUnit != 0 || st.Radios[1].SSIDs[0].LimitUploadUnit != 1 || st.Radios[1].SSIDs[0].SSIDBcast != 0 {
		t.Fatalf("rate-limit/hidden settings not preserved: %+v", st.Radios[1].SSIDs[0])
	}
	if st.Radios[0].SSIDs[0].PSKKey != "oldradio1" || st.Radios[0].SSIDs[0].SSIDName != "OffRadio" {
		t.Fatalf("off-radio SSID was unexpectedly modified: %+v", st.Radios[0].SSIDs[0])
	}
}
