package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wifirotate/internal/driver"
)

func TestStoreEncryptsSecretsAtRest(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if s.AuthConfigured() {
		t.Fatal("fresh store should not have auth configured")
	}
	if err := s.SetAppPassword("correct horse battery"); err != nil {
		t.Fatalf("SetAppPassword: %v", err)
	}
	if s.AuthConfigured() == false || !s.VerifyAppPassword("correct horse battery") || s.VerifyAppPassword("wrong") {
		t.Fatal("password verification mismatch")
	}
	if err := s.SetAppPassword("again"); err == nil {
		t.Fatal("expected second setup to fail")
	}

	dev := Device{
		ID: "dev1", Name: "Test AP", BaseURL: "http://192.168.0.205",
		DriverID: "comfast-shpack", Username: "admin", Password: "router-admin-secret",
		Info: driver.DeviceInfo{DriverID: "comfast-shpack", Model: "CF-EW72V2", UplinkKey: "uplink-secret"},
		Interfaces: []driver.WiFiInterface{
			{ID: "wlan0", SSID: "Home", Enabled: true, CurrentKey: "current-wifi-secret"},
		},
		CreatedAt: time.Now().UTC(),
	}
	if err := s.SaveDevice(dev); err != nil {
		t.Fatalf("SaveDevice: %v", err)
	}
	job := Job{
		ID: "job1", Kind: "change", Mode: "custom", Status: "success",
		CreatedAt: time.Now().UTC(),
		Devices: []DeviceResult{{
			DeviceID: "dev1", DeviceName: "Test AP", Status: "success",
			Changes: []driver.KeyChange{{InterfaceID: "wlan0", SSID: "Home", OldKey: "old-wifi-secret", NewKey: "new-wifi-secret"}},
		}},
	}
	if err := s.AddJob(job); err != nil {
		t.Fatalf("AddJob: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, storeFile))
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	for _, secret := range []string{"router-admin-secret", "uplink-secret", "current-wifi-secret", "old-wifi-secret", "new-wifi-secret", "correct horse battery"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("store file contains plaintext secret %q", secret)
		}
	}
	keyRaw, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil || len(keyRaw) != 32 {
		t.Fatalf("master key missing or wrong size: %v len=%d", err, len(keyRaw))
	}

	// Reload and verify decrypted values are available internally.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !s2.VerifyAppPassword("correct horse battery") {
		t.Fatal("reloaded password verification failed")
	}
	got, ok := s2.GetDevice("dev1")
	if !ok {
		t.Fatal("device not found after reload")
	}
	if got.Password != "router-admin-secret" {
		t.Fatalf("device password not restored: %q", got.Password)
	}
	if got.Info.UplinkKey != "" || got.Interfaces[0].CurrentKey != "" {
		t.Fatal("internal-only secrets must not be stored in device snapshot")
	}
	j, ok := s2.GetJob("job1")
	if !ok || len(j.Devices) != 1 || len(j.Devices[0].Changes) != 1 {
		t.Fatalf("job not restored: %+v", j)
	}
	c := j.Devices[0].Changes[0]
	if c.OldKey != "old-wifi-secret" || c.NewKey != "new-wifi-secret" {
		t.Fatalf("job keys not restored: %+v", c)
	}
	if jobs := s2.ListJobs(10); len(jobs) != 1 || jobs[0].ID != "job1" {
		t.Fatalf("ListJobs: %+v", jobs)
	}
}

func TestTelegramSettingsEncryptionAndRuntime(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	token := "123456789:AAFakeTelegramBotTokenForStoreTests_abcdef"
	err = s.SaveTelegramSettings(TelegramSettings{
		Enabled: true, BotToken: token, GroupChatID: "-1001234567890",
		NotifyGroup: true, AllowedUserIDs: []string{"111", "222"},
	})
	if err != nil {
		t.Fatalf("SaveTelegramSettings: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, storeFile))
	if strings.Contains(string(raw), token) {
		t.Fatal("store file contains plaintext Telegram bot token")
	}
	if !strings.Contains(string(raw), "-1001234567890") {
		t.Fatal("group chat ID should persist")
	}
	got := s.GetTelegramSettings()
	if !got.Enabled || got.BotToken != token || got.GroupChatID != "-1001234567890" || !got.NotifyGroup || len(got.AllowedUserIDs) != 2 {
		t.Fatalf("settings mismatch: %+v", got)
	}
	if err := s.UpdateTelegramBotUsername("test_bot"); err != nil {
		t.Fatalf("UpdateTelegramBotUsername: %v", err)
	}
	if err := s.AdvanceTelegramUpdateID(500); err != nil {
		t.Fatalf("AdvanceTelegramUpdateID: %v", err)
	}
	if err := s.AdvanceTelegramUpdateID(400); err != nil {
		t.Fatalf("Advance backwards: %v", err)
	}
	if err := s.SetTelegramLastGroupMessage("-1001234567890", 777); err != nil {
		t.Fatalf("SetTelegramLastGroupMessage: %v", err)
	}

	// Blank token keeps the saved token and runtime state.
	if err := s.SaveTelegramSettings(TelegramSettings{
		Enabled: true, GroupChatID: "-100999", NotifyGroup: false, AllowedUserIDs: []string{"333"},
	}); err != nil {
		t.Fatalf("save with blank token: %v", err)
	}
	got = s.GetTelegramSettings()
	if got.BotToken != token || got.BotUsername != "test_bot" || got.LastUpdateID != 500 || got.GroupChatID != "-100999" || got.LastGroupMessageID != 777 || got.LastGroupMessageChat != "-1001234567890" {
		t.Fatalf("blank-token save changed token/runtime: %+v", got)
	}

	// Reopen and verify everything decrypts/loads.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got = s2.GetTelegramSettings()
	if got.BotToken != token || got.BotUsername != "test_bot" || got.LastUpdateID != 500 || len(got.AllowedUserIDs) != 1 || got.AllowedUserIDs[0] != "333" || got.LastGroupMessageID != 777 || got.LastGroupMessageChat != "-1001234567890" {
		t.Fatalf("reloaded Telegram settings mismatch: %+v", got)
	}

	// Changing the token resets bot runtime state.
	newToken := "987654321:AAOtherFakeTelegramBotTokenForStoreTests_xyz"
	if err := s2.SaveTelegramSettings(TelegramSettings{Enabled: false, BotToken: newToken}); err != nil {
		t.Fatalf("change token: %v", err)
	}
	got = s2.GetTelegramSettings()
	if got.BotToken != newToken || got.BotUsername != "" || got.LastUpdateID != 0 || got.LastGroupMessageID != 0 || got.LastGroupMessageChat != "" {
		t.Fatalf("token change did not reset runtime: %+v", got)
	}
}

func TestStoreRefusesMissingMasterKey(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.SaveDevice(Device{ID: "d1", Name: "AP", Password: "pw"}); err != nil {
		t.Fatalf("SaveDevice: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("expected error when master key is missing")
	}
}

func TestDeleteAndUpdateDevice(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.SaveDevice(Device{ID: "d1", Name: "One", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveDevice(Device{ID: "d1", Name: "One renamed", Password: "pw2"}); err != nil {
		t.Fatal(err)
	}
	if list := s.ListDevices(); len(list) != 1 || list[0].Name != "One renamed" || list[0].Password != "pw2" {
		t.Fatalf("update failed: %+v", list)
	}
	if err := s.DeleteDevice("d1"); err != nil {
		t.Fatal(err)
	}
	if len(s.ListDevices()) != 0 {
		t.Fatal("device not deleted")
	}
	if err := s.DeleteDevice("missing"); err == nil {
		t.Fatal("expected error deleting missing device")
	}
}
