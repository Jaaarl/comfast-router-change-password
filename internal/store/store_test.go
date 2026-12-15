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
