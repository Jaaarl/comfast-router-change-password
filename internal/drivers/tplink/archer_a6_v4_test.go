package tplink_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/tplink"
	"wifirotate/internal/tplinkemu"
)

const (
	oldKey = "tplinkpassword"
	newKey = "MangoBerry"
)

type testEnv struct {
	t   *testing.T
	emu *tplinkemu.Emulator
	srv *httptest.Server
	drv *tplink.Driver
}

func newTestEnv(t *testing.T, cfg tplinkemu.Config) *testEnv {
	t.Helper()
	emu, err := tplinkemu.New(cfg)
	if err != nil {
		t.Fatalf("tplinkemu.New: %v", err)
	}
	srv := httptest.NewServer(emu.Handler())
	t.Cleanup(srv.Close)
	return &testEnv{t: t, emu: emu, srv: srv, drv: tplink.New()}
}

func baseConfig() tplinkemu.Config {
	cfg := tplinkemu.DefaultConfig()
	cfg.Password = "routerpw"
	return cfg
}

func (e *testEnv) open() driver.Session {
	e.t.Helper()
	s, err := e.drv.Open(context.Background(), e.srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		e.t.Fatalf("Open: %v", err)
	}
	return s
}

func TestOpenInfoSnapshotSmartConnectOn(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	s := env.open()
	defer s.Close(context.Background())
	ctx := context.Background()

	info, err := s.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.DriverID != tplink.DriverID || info.Vendor != "TP-Link" {
		t.Fatalf("unexpected identity: %+v", info)
	}
	if info.Model != "Archer A6" || info.Board != "Archer A6 4.0" || !strings.Contains(info.Firmware, "1.13.6") {
		t.Fatalf("unexpected firmware info: %+v", info)
	}
	if !info.Combined {
		t.Fatal("Smart Connect should be reported as Combined/Unified")
	}

	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snap.Combine || len(snap.Interfaces) != 6 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	i2, i5 := snap.Interfaces[0], snap.Interfaces[1]
	if snap.Interfaces[2].ID != "guest_2g" || snap.Interfaces[2].Enabled || snap.Interfaces[4].ID != "iot_2g" || snap.Interfaces[4].Enabled {
		t.Fatalf("disabled guest/IoT slots should be listed but not enabled: %+v", snap.Interfaces[2:])
	}
	if i2.ID != "host_2g" || i2.Band != "2.4 GHz" || i2.SSID != "TestWiFi" || i2.CurrentKey != oldKey || !i2.Enabled || !i2.CanChangeKey || i2.Security != "wpa2-psk" {
		t.Fatalf("unexpected 2.4G interface: %+v", i2)
	}
	if i5.ID != "host_5g" || i5.Band != "5 GHz" || i5.SSID != "TestWiFi" || i5.CurrentKey != oldKey || !i5.Enabled || !i5.CanChangeKey {
		t.Fatalf("unexpected 5G interface: %+v", i5)
	}
}

func TestHostEnabledWhenMBSSIDBEnabledIsZero(t *testing.T) {
	// On real Archer A6 firmware, disabling and re-enabling the router WiFi
	// can leave the host MBSSID blocks with bEnabled=0 while bEnable=1 and the
	// radio basic block bEnabled=1 (WiFi is actually on).
	cfg := baseConfig()
	cfg.HostMBSSIDBEnabledZero = true
	cfg.Guest2GEnabled = true
	env := newTestEnv(t, cfg)
	s := env.open()
	defer s.Close(context.Background())
	ctx := context.Background()

	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	host2, host5 := snap.Interfaces[0], snap.Interfaces[1]
	if !host2.Enabled || !host2.CanChangeKey || !host5.Enabled || !host5.CanChangeKey {
		t.Fatalf("enabled host WiFi was misread as disabled: 2g=%+v 5g=%+v", host2, host5)
	}
	if !snap.Interfaces[2].Enabled || !snap.Interfaces[2].CanChangeKey {
		t.Fatalf("enabled guest 2.4 GHz was misread as disabled: %+v", snap.Interfaces[2])
	}
	if snap.Interfaces[3].Enabled {
		t.Fatalf("disabled guest 5 GHz (bEnable=0) was misread as enabled: %+v", snap.Interfaces[3])
	}

	res, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey, "host_5g": newKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys on enabled host with bEnabled=0 failed: %v", err)
	}
	if res.Uncertain || len(res.Changes) != 2 {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	snap2, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after change: %v", err)
	}
	if !snap2.Interfaces[0].Enabled || snap2.Interfaces[0].CurrentKey != newKey || !snap2.Interfaces[1].Enabled || snap2.Interfaces[1].CurrentKey != newKey {
		t.Fatalf("host state wrong after change: %+v %+v", snap2.Interfaces[0], snap2.Interfaces[1])
	}
}

func TestOpenRejectsBadPasswordAndWrongModel(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	_, err := env.drv.Open(context.Background(), env.srv.URL, driver.Credentials{Username: "admin", Password: "wrong"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "password") {
		t.Fatalf("expected password rejection, got %v", err)
	}

	cfg := baseConfig()
	cfg.Model = "Archer A7"
	cfg.HardwareVersion = "Archer A7 5.0"
	other := newTestEnv(t, cfg)
	_, err = other.drv.Open(context.Background(), other.srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err == nil || !strings.Contains(err.Error(), "not a supported Archer A6") {
		t.Fatalf("expected unsupported-model rejection, got %v", err)
	}
}

func TestSmartConnectChangeAndRollback(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	s := env.open()
	ctx := context.Background()

	res, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey, "host_5g": newKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if res.Uncertain || res.AlreadyDone || len(res.Changes) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	for _, c := range res.Changes {
		if c.OldKey != oldKey || c.NewKey != newKey {
			t.Fatalf("unexpected change: %+v", c)
		}
	}
	st := env.emu.State()
	if !st.SmartConnect {
		t.Fatal("Smart Connect must stay enabled")
	}
	for i := 0; i < 2; i++ {
		if st.Bands[i].Key != newKey || st.Bands[i].SSID != "TestWiFi" || st.Bands[i].SecurityType != "2" || !st.Bands[i].Enabled {
			t.Fatalf("band %d state wrong: %+v", i, st.Bands[i])
		}
	}
	if st.WriteCounts != [2]int{1, 1} {
		t.Fatalf("expected one write per band, got %v", st.WriteCounts)
	}

	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snap.Info.Combined || snap.Interfaces[0].CurrentKey != newKey || snap.Interfaces[1].CurrentKey != newKey {
		t.Fatalf("read-back mismatch: %+v", snap)
	}

	// Re-applying the same password is a no-op.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey, "host_5g": newKey})
	if err != nil {
		t.Fatalf("second ApplyAPKeys: %v", err)
	}
	if !res2.AlreadyDone || len(res2.Changes) != 2 {
		t.Fatalf("expected idempotent result: %+v", res2)
	}
	if env.emu.State().WriteCounts != [2]int{1, 1} {
		t.Fatal("idempotent apply must not write")
	}

	// Rollback restores both bands and keeps Smart Connect on.
	rollback := map[string]string{}
	for _, c := range res.Changes {
		rollback[c.InterfaceID] = c.OldKey
	}
	res3, err := s.ApplyAPKeys(ctx, rollback)
	if err != nil {
		t.Fatalf("rollback apply: %v", err)
	}
	if res3.AlreadyDone || res3.Uncertain {
		t.Fatalf("unexpected rollback result: %+v", res3)
	}
	st = env.emu.State()
	if !st.SmartConnect || st.Bands[0].Key != oldKey || st.Bands[1].Key != oldKey {
		t.Fatalf("rollback failed: %+v", st)
	}
	if st.WriteCounts != [2]int{2, 2} {
		t.Fatalf("unexpected write counts after rollback: %v", st.WriteCounts)
	}
}

func TestSmartConnectSingleBandRequestPropagatesAndRejectsConflicts(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	s := env.open()
	ctx := context.Background()

	// Requesting one host band under Smart Connect updates both bands and
	// reports both changes so rollback stays complete.
	res, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey})
	if err != nil {
		t.Fatalf("ApplyAPKeys single band: %v", err)
	}
	if len(res.Changes) != 2 || res.Uncertain || res.AlreadyDone {
		t.Fatalf("unexpected result: %+v", res)
	}
	st := env.emu.State()
	if st.Bands[0].Key != newKey || st.Bands[1].Key != newKey || st.WriteCounts != [2]int{1, 1} {
		t.Fatalf("both bands should be updated: %+v", st)
	}

	// Conflicting keys cannot be applied while unified.
	if _, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": "FirstKey123", "host_5g": "SecondKey456"}); err == nil {
		t.Fatal("expected conflicting password error")
	}
	st = env.emu.State()
	if st.Bands[0].Key != newKey || st.Bands[1].Key != newKey || st.WriteCounts != [2]int{1, 1} {
		t.Fatal("conflicting request must not write")
	}
	// Already satisfied when requested through the other band only.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"host_5g": newKey})
	if err != nil || !res2.AlreadyDone || len(res2.Changes) != 2 {
		t.Fatalf("expected idempotent result, res=%+v err=%v", res2, err)
	}
}

func TestSmartConnectOffIndependentBands(t *testing.T) {
	cfg := baseConfig()
	cfg.SmartConnect = false
	cfg.SSID2G = "Home 2.4"
	cfg.SSID5G = "Home 5"
	cfg.WiFiPassword2G = "firstoldpass"
	cfg.WiFiPassword5G = "secondoldpass"
	env := newTestEnv(t, cfg)
	s := env.open()
	defer s.Close(context.Background())
	ctx := context.Background()

	info, err := s.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.Combined {
		t.Fatal("Smart Connect off must report Combined=false")
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Combine || snap.Interfaces[0].SSID != "Home 2.4" || snap.Interfaces[1].SSID != "Home 5" || snap.Interfaces[0].CurrentKey != "firstoldpass" || snap.Interfaces[1].CurrentKey != "secondoldpass" {
		t.Fatalf("unexpected non-smart snapshot: %+v", snap.Interfaces)
	}

	res, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": "NewPass24", "host_5g": "NewPass50"})
	if err != nil {
		t.Fatalf("ApplyAPKeys: %v", err)
	}
	if len(res.Changes) != 2 || res.Uncertain {
		t.Fatalf("unexpected result: %+v", res)
	}
	st := env.emu.State()
	if st.SmartConnect {
		t.Fatal("driver must not enable Smart Connect")
	}
	if st.Bands[0].Key != "NewPass24" || st.Bands[1].Key != "NewPass50" || st.Bands[0].SSID != "Home 2.4" || st.Bands[1].SSID != "Home 5" {
		t.Fatalf("unexpected non-smart state: %+v", st)
	}
	if st.WriteCounts != [2]int{1, 1} {
		t.Fatalf("unexpected write counts: %v", st.WriteCounts)
	}

	// Partial request in non-smart mode writes only the requested band.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": "Only24Change"})
	if err != nil {
		t.Fatalf("ApplyAPKeys partial: %v", err)
	}
	if len(res2.Changes) != 1 || res2.Changes[0].InterfaceID != "host_2g" {
		t.Fatalf("unexpected partial changes: %+v", res2.Changes)
	}
	st = env.emu.State()
	if st.Bands[0].Key != "Only24Change" || st.Bands[1].Key != "NewPass50" || st.WriteCounts != [2]int{2, 1} {
		t.Fatalf("partial non-smart apply wrong: %+v", st)
	}
}

func TestGuestSSIDCanBeTargetedIndependently(t *testing.T) {
	cfg := baseConfig()
	cfg.Guest2GEnabled = true
	cfg.GuestSSID2G = "Cafe Guest"
	cfg.GuestKey2G = "guestoldpass"
	env := newTestEnv(t, cfg)
	s := env.open()
	defer s.Close(context.Background())
	ctx := context.Background()

	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Interfaces) != 6 || !snap.Combine {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	var guest, guest5 driver.WiFiInterface
	for _, iface := range snap.Interfaces {
		switch iface.ID {
		case "guest_2g":
			guest = iface
		case "guest_5g":
			guest5 = iface
		}
	}
	if !guest.Enabled || !guest.CanChangeKey || guest.SSID != "Cafe Guest" || guest.CurrentKey != "guestoldpass" {
		t.Fatalf("guest interface wrong: %+v", guest)
	}
	if guest5.Enabled || guest5.CanChangeKey {
		t.Fatalf("disabled 5G guest should not be changeable: %+v", guest5)
	}

	// Target only the guest 2.4 GHz SSID while Smart Connect is on: host bands
	// must not be touched.
	newGuestKey := "Guest Pass&1"
	res, err := s.ApplyAPKeys(ctx, map[string]string{"guest_2g": newGuestKey})
	if err != nil {
		t.Fatalf("guest-only ApplyAPKeys: %v", err)
	}
	if res.Uncertain || len(res.Changes) != 1 || res.Changes[0].InterfaceID != "guest_2g" || res.Changes[0].SSID != "Cafe Guest" {
		t.Fatalf("unexpected guest changes: %+v", res)
	}
	st := env.emu.State()
	if st.Slots["33|1,2,0"].Key != newGuestKey || st.Slots["33|1,1,0"].Key != oldKey || st.Slots["33|2,1,0"].Key != oldKey {
		t.Fatalf("guest-only change leaked into host: %+v", st.Slots)
	}
	if !st.SmartConnect {
		t.Fatal("Smart Connect must stay enabled")
	}

	// Targeting the unified host SSID updates both host bands but must leave
	// the guest network untouched, even though Smart Connect is enabled.
	res2, err := s.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey})
	if err != nil {
		t.Fatalf("host-only ApplyAPKeys: %v", err)
	}
	if len(res2.Changes) != 2 {
		t.Fatalf("expected both host bands in changes: %+v", res2.Changes)
	}
	st = env.emu.State()
	if st.Slots["33|1,1,0"].Key != newKey || st.Slots["33|2,1,0"].Key != newKey || st.Slots["33|1,2,0"].Key != newGuestKey {
		t.Fatalf("host change leaked into guest network: %+v", st.Slots)
	}
	if st.Slots["33|1,2,0"].SSID != "Cafe Guest" || st.Slots["33|1,1,0"].SSID != "TestWiFi" {
		t.Fatalf("SSIDs changed unexpectedly: %+v", st.Slots)
	}
}

func TestValidationBeforeWrite(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	s := env.open()
	defer s.Close(context.Background())
	ctx := context.Background()
	cases := []struct {
		name string
		keys map[string]string
	}{
		{"short", map[string]string{"host_2g": "short"}},
		{"non-ascii", map[string]string{"host_2g": "MangoBerry\u00e9"}},
		{"unknown interface", map[string]string{"wlan0": newKey}},
		{"empty", map[string]string{}},
	}
	for _, tc := range cases {
		if _, err := s.ApplyAPKeys(ctx, tc.keys); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
	if env.emu.State().WriteCounts != [2]int{0, 0} {
		t.Fatal("validation failures must not write")
	}

	// Disabled 5 GHz host network in non-smart mode: targeting it is rejected
	// before any write.
	cfg := baseConfig()
	cfg.SmartConnect = false
	cfg.SSID2G = "Home 2.4"
	cfg.SSID5G = "Home 5"
	cfg.Enable5G = false
	env2 := newTestEnv(t, cfg)
	s2 := env2.open()
	defer s2.Close(context.Background())
	snap, err := s2.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot disabled 5G: %v", err)
	}
	if snap.Interfaces[1].Enabled || snap.Interfaces[1].CanChangeKey {
		t.Fatalf("5G should be disabled: %+v", snap.Interfaces[1])
	}
	if _, err := s2.ApplyAPKeys(ctx, map[string]string{"host_2g": newKey, "host_5g": newKey}); err == nil {
		t.Fatal("expected disabled-band error")
	}
	if env2.emu.State().WriteCounts != [2]int{0, 0} {
		t.Fatal("disabled-band validation must happen before any write")
	}
}

func TestSpecialCharacterKeyAndSSID(t *testing.T) {
	cfg := baseConfig()
	cfg.SSID2G = "Cafe & Home"
	cfg.SSID5G = "Cafe & Home"
	env := newTestEnv(t, cfg)
	s := env.open()
	defer s.Close(context.Background())
	key := "P@ss&w0rd=+ space?"
	res, err := s.ApplyAPKeys(context.Background(), map[string]string{"host_2g": key, "host_5g": key})
	if err != nil {
		t.Fatalf("ApplyAPKeys special chars: %v", err)
	}
	if len(res.Changes) != 2 {
		t.Fatalf("unexpected changes: %+v", res.Changes)
	}
	st := env.emu.State()
	for i := 0; i < 2; i++ {
		if st.Bands[i].Key != key || st.Bands[i].SSID != "Cafe & Home" {
			t.Fatalf("band %d mangled special values: %+v", i, st.Bands[i])
		}
	}
}

func TestWriteFailuresAndPartialOutcome(t *testing.T) {
	// Second band (5 GHz) fails with HTTP 500 after 2.4 GHz was written.
	env := newTestEnv(t, baseConfig())
	s := env.open()
	defer s.Close(context.Background())
	env.emu.SetWriteFailure(1, 500)
	res, err := s.ApplyAPKeys(context.Background(), map[string]string{"host_2g": newKey, "host_5g": newKey})
	if err == nil || !errors.Is(err, driver.ErrOutcomeUnknown) || !res.Uncertain || len(res.Changes) != 2 {
		t.Fatalf("expected uncertain partial result, res=%+v err=%v", res, err)
	}
	st := env.emu.State()
	if st.Bands[0].Key != newKey || st.Bands[1].Key != oldKey || st.WriteCounts != [2]int{1, 0} {
		t.Fatalf("unexpected partial state: %+v", st)
	}

	// First band (2.4 GHz) fails with HTTP 403: definite failure, no changes.
	env2 := newTestEnv(t, baseConfig())
	s2 := env2.open()
	defer s2.Close(context.Background())
	env2.emu.SetWriteFailure(0, 403)
	res2, err := s2.ApplyAPKeys(context.Background(), map[string]string{"host_2g": newKey, "host_5g": newKey})
	if err == nil || res2.Uncertain || errors.Is(err, driver.ErrOutcomeUnknown) {
		t.Fatalf("expected definite first-band failure, res=%+v err=%v", res2, err)
	}
	st = env2.emu.State()
	if st.Bands[0].Key != oldKey || st.Bands[1].Key != oldKey || st.WriteCounts != [2]int{0, 0} {
		t.Fatalf("no band should change on first-band failure: %+v", st)
	}
}

func TestReopenAfterLogoutRotatesChallenge(t *testing.T) {
	env := newTestEnv(t, baseConfig())
	s := env.open()
	ctx := context.Background()
	if _, err := s.Snapshot(ctx); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2 := env.open()
	defer s2.Close(ctx)
	if _, err := s2.Snapshot(ctx); err != nil {
		t.Fatalf("Snapshot after re-login: %v", err)
	}
}
