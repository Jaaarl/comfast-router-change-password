// Package store implements the small encrypted JSON datastore used by the app.
// It intentionally has no external dependencies so it stays light on a 1 GB
// ARM board. Secrets are encrypted with AES-256-GCM before being written.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wifirotate/internal/driver"
)

const (
	storeFile        = "store.json"
	keyFile          = "master.key"
	pbkdf2Iter       = 210000
	maxStoredJobs    = 100
	aadDeviceSecret  = "wifirotate:device-password"
	aadOldKey        = "wifirotate:job-old-key"
	aadNewKey        = "wifirotate:job-new-key"
	aadTelegramToken = "wifirotate:telegram-token"
)

// Device is a configured managed router/AP. Password is decrypted in memory and
// never serialized by the HTTP layer.
type Device struct {
	ID         string                 `json:"id"`
	Name       string                 `json:"name"`
	BaseURL    string                 `json:"base_url"`
	DriverID   string                 `json:"driver_id"`
	Username   string                 `json:"username"`
	Password   string                 `json:"-"`
	Info       driver.DeviceInfo      `json:"info"`
	Interfaces []driver.WiFiInterface `json:"interfaces"`
	LastSeen   time.Time              `json:"last_seen"`
	LastError  string                 `json:"last_error,omitempty"`
	CreatedAt  time.Time              `json:"created_at"`
}

// DeviceResult is one device's outcome inside a job.
type DeviceResult struct {
	DeviceID   string             `json:"device_id"`
	DeviceName string             `json:"device_name"`
	BaseURL    string             `json:"base_url"`
	Status     string             `json:"status"` // success | failed | unverified | skipped
	Message    string             `json:"message"`
	Changes    []driver.KeyChange `json:"changes,omitempty"`
	FinishedAt time.Time          `json:"finished_at"`
}

// Job is a change or rollback run.
type Job struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`   // change | rollback
	Mode        string         `json:"mode"`   // custom | shared | unique | rollback
	Status      string         `json:"status"` // running | success | partial | failed
	CreatedAt   time.Time      `json:"created_at"`
	FinishedAt  *time.Time     `json:"finished_at,omitempty"`
	SourceJobID string         `json:"source_job_id,omitempty"`
	TargetSSIDs []string       `json:"target_ssids,omitempty"`
	RolledBack  bool           `json:"rolled_back,omitempty"`
	Devices     []DeviceResult `json:"devices"`
}

type authDisk struct {
	Salt       string    `json:"salt"`
	Hash       string    `json:"hash"`
	Iterations int       `json:"iterations"`
	CreatedAt  time.Time `json:"created_at"`
}

type diskStore struct {
	Auth     *authDisk    `json:"auth,omitempty"`
	Devices  []diskDevice `json:"devices"`
	Jobs     []diskJob    `json:"jobs"`
	Telegram diskTelegram `json:"telegram"`
}

type diskDevice struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	BaseURL     string                 `json:"base_url"`
	DriverID    string                 `json:"driver_id"`
	Username    string                 `json:"username"`
	PasswordEnc string                 `json:"password_enc"`
	Info        driver.DeviceInfo      `json:"info"`
	Interfaces  []driver.WiFiInterface `json:"interfaces"`
	LastSeen    time.Time              `json:"last_seen"`
	LastError   string                 `json:"last_error,omitempty"`
	CreatedAt   time.Time              `json:"created_at"`
}

type diskChange struct {
	InterfaceID string `json:"interface_id"`
	IfName      string `json:"ifname"`
	Band        string `json:"band"`
	SSID        string `json:"ssid"`
	OldKeyEnc   string `json:"old_key_enc"`
	NewKeyEnc   string `json:"new_key_enc"`
}

type diskResult struct {
	DeviceID   string       `json:"device_id"`
	DeviceName string       `json:"device_name"`
	BaseURL    string       `json:"base_url"`
	Status     string       `json:"status"`
	Message    string       `json:"message"`
	Changes    []diskChange `json:"changes,omitempty"`
	FinishedAt time.Time    `json:"finished_at"`
}

type diskJob struct {
	ID          string       `json:"id"`
	Kind        string       `json:"kind"`
	Mode        string       `json:"mode"`
	Status      string       `json:"status"`
	CreatedAt   time.Time    `json:"created_at"`
	FinishedAt  *time.Time   `json:"finished_at,omitempty"`
	SourceJobID string       `json:"source_job_id,omitempty"`
	TargetSSIDs []string     `json:"target_ssids,omitempty"`
	RolledBack  bool         `json:"rolled_back,omitempty"`
	Devices     []diskResult `json:"devices"`
}

type Store struct {
	mu       sync.Mutex
	dir      string
	path     string
	keyPath  string
	key      []byte
	auth     *authDisk
	devices  []*Device
	jobs     []*Job
	telegram TelegramSettings
}

// NewID returns a random 16-character hex identifier.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Open loads or initializes the datastore directory.
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("data directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	s := &Store{
		dir:     dir,
		path:    filepath.Join(dir, storeFile),
		keyPath: filepath.Join(dir, keyFile),
	}
	_, statErr := os.Stat(s.path)
	storeExists := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("inspect store: %w", statErr)
	}

	key, err := os.ReadFile(s.keyPath)
	switch {
	case err == nil:
		if len(key) != 32 {
			return nil, fmt.Errorf("invalid master key in %s", s.keyPath)
		}
		s.key = key
	case os.IsNotExist(err):
		if storeExists {
			return nil, fmt.Errorf("master key %s is missing while store.json exists; refusing to start", s.keyPath)
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(s.keyPath, key, 0o600); err != nil {
			return nil, fmt.Errorf("write master key: %w", err)
		}
		s.key = key
	default:
		return nil, fmt.Errorf("read master key: %w", err)
	}

	if !storeExists {
		return s, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read store: %w", err)
	}
	var ds diskStore
	if err := json.Unmarshal(raw, &ds); err != nil {
		return nil, fmt.Errorf("parse store: %w", err)
	}
	if err := s.loadDisk(&ds); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) seal(plain, aad string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, []byte(plain), []byte(aad))
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return base64.StdEncoding.EncodeToString(out), nil
}

func (s *Store) open(enc, aad string) (string, error) {
	if enc == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("encrypted secret is truncated")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

func (s *Store) loadDisk(ds *diskStore) error {
	s.auth = ds.Auth
	for _, dd := range ds.Devices {
		pw, err := s.open(dd.PasswordEnc, aadDeviceSecret)
		if err != nil {
			return fmt.Errorf("device %s: %w", dd.ID, err)
		}
		d := &Device{
			ID: dd.ID, Name: dd.Name, BaseURL: dd.BaseURL, DriverID: dd.DriverID,
			Username: dd.Username, Password: pw, Info: dd.Info,
			Interfaces: append([]driver.WiFiInterface(nil), dd.Interfaces...),
			LastSeen:   dd.LastSeen, LastError: dd.LastError, CreatedAt: dd.CreatedAt,
		}
		d.Info.UplinkKey = ""
		for i := range d.Interfaces {
			d.Interfaces[i].CurrentKey = ""
		}
		s.devices = append(s.devices, d)
	}
	for _, dj := range ds.Jobs {
		j := &Job{
			ID: dj.ID, Kind: dj.Kind, Mode: dj.Mode, Status: dj.Status,
			CreatedAt: dj.CreatedAt, FinishedAt: dj.FinishedAt,
			SourceJobID: dj.SourceJobID, TargetSSIDs: append([]string(nil), dj.TargetSSIDs...),
			RolledBack: dj.RolledBack,
		}
		for _, dr := range dj.Devices {
			res := DeviceResult{
				DeviceID: dr.DeviceID, DeviceName: dr.DeviceName, BaseURL: dr.BaseURL,
				Status: dr.Status, Message: dr.Message, FinishedAt: dr.FinishedAt,
			}
			for _, dc := range dr.Changes {
				oldKey, err := s.open(dc.OldKeyEnc, aadOldKey)
				if err != nil {
					return fmt.Errorf("job %s: %w", dj.ID, err)
				}
				newKey, err := s.open(dc.NewKeyEnc, aadNewKey)
				if err != nil {
					return fmt.Errorf("job %s: %w", dj.ID, err)
				}
				res.Changes = append(res.Changes, driver.KeyChange{
					InterfaceID: dc.InterfaceID, IfName: dc.IfName, Band: dc.Band,
					SSID: dc.SSID, OldKey: oldKey, NewKey: newKey,
				})
			}
			j.Devices = append(j.Devices, res)
		}
		s.jobs = append(s.jobs, j)
	}
	token := ""
	if ds.Telegram.BotTokenEnc != "" {
		var err error
		token, err = s.open(ds.Telegram.BotTokenEnc, aadTelegramToken)
		if err != nil {
			return fmt.Errorf("telegram token: %w", err)
		}
	}
	s.telegram = TelegramSettings{
		Enabled:              ds.Telegram.Enabled,
		BotToken:             token,
		GroupChatID:          ds.Telegram.GroupChatID,
		NotifyGroup:          ds.Telegram.NotifyGroup,
		AllowedUserIDs:       append([]string(nil), ds.Telegram.AllowedUserIDs...),
		BotUsername:          ds.Telegram.BotUsername,
		LastUpdateID:         ds.Telegram.LastUpdateID,
		LastGroupMessageID:   ds.Telegram.LastGroupMessageID,
		LastGroupMessageChat: ds.Telegram.LastGroupMessageChat,
	}
	return nil
}

func (s *Store) persistLocked() error {
	ds := diskStore{Auth: s.auth}
	telegramTokenEnc, err := s.seal(s.telegram.BotToken, aadTelegramToken)
	if err != nil {
		return err
	}
	ds.Telegram = diskTelegram{
		Enabled:              s.telegram.Enabled,
		BotTokenEnc:          telegramTokenEnc,
		GroupChatID:          s.telegram.GroupChatID,
		NotifyGroup:          s.telegram.NotifyGroup,
		AllowedUserIDs:       append([]string(nil), s.telegram.AllowedUserIDs...),
		BotUsername:          s.telegram.BotUsername,
		LastUpdateID:         s.telegram.LastUpdateID,
		LastGroupMessageID:   s.telegram.LastGroupMessageID,
		LastGroupMessageChat: s.telegram.LastGroupMessageChat,
	}
	for _, d := range s.devices {
		pwEnc, err := s.seal(d.Password, aadDeviceSecret)
		if err != nil {
			return err
		}
		info := d.Info
		info.UplinkKey = ""
		ifaces := make([]driver.WiFiInterface, len(d.Interfaces))
		copy(ifaces, d.Interfaces)
		for i := range ifaces {
			ifaces[i].CurrentKey = ""
		}
		ds.Devices = append(ds.Devices, diskDevice{
			ID: d.ID, Name: d.Name, BaseURL: d.BaseURL, DriverID: d.DriverID,
			Username: d.Username, PasswordEnc: pwEnc, Info: info, Interfaces: ifaces,
			LastSeen: d.LastSeen, LastError: d.LastError, CreatedAt: d.CreatedAt,
		})
	}
	for _, j := range s.jobs {
		dj := diskJob{
			ID: j.ID, Kind: j.Kind, Mode: j.Mode, Status: j.Status,
			CreatedAt: j.CreatedAt, FinishedAt: j.FinishedAt,
			SourceJobID: j.SourceJobID, TargetSSIDs: append([]string(nil), j.TargetSSIDs...),
			RolledBack: j.RolledBack,
		}
		for _, r := range j.Devices {
			dr := diskResult{
				DeviceID: r.DeviceID, DeviceName: r.DeviceName, BaseURL: r.BaseURL,
				Status: r.Status, Message: r.Message, FinishedAt: r.FinishedAt,
			}
			for _, c := range r.Changes {
				oldEnc, err := s.seal(c.OldKey, aadOldKey)
				if err != nil {
					return err
				}
				newEnc, err := s.seal(c.NewKey, aadNewKey)
				if err != nil {
					return err
				}
				dr.Changes = append(dr.Changes, diskChange{
					InterfaceID: c.InterfaceID, IfName: c.IfName, Band: c.Band,
					SSID: c.SSID, OldKeyEnc: oldEnc, NewKeyEnc: newEnc,
				})
			}
			dj.Devices = append(dj.Devices, dr)
		}
		ds.Jobs = append(ds.Jobs, dj)
	}
	raw, err := json.MarshalIndent(&ds, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "store-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		// Not supported on all filesystems; the directory is already private.
		_ = err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace store: %w", err)
	}
	return nil
}

// ---- App authentication ----

func (s *Store) AuthConfigured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth != nil
}

// SetAppPassword configures the app login password once.
func (s *Store) SetAppPassword(password string) error {
	if len(password) < 8 {
		return errors.New("app password must be at least 8 characters")
	}
	if len(password) > 256 {
		return errors.New("app password is too long")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth != nil {
		return errors.New("app password is already configured")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	hash, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iter, 32)
	if err != nil {
		return err
	}
	s.auth = &authDisk{
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Hash:       base64.StdEncoding.EncodeToString(hash),
		Iterations: pbkdf2Iter,
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.persistLocked(); err != nil {
		s.auth = nil
		return err
	}
	return nil
}

// VerifyAppPassword checks a login attempt in constant time.
func (s *Store) VerifyAppPassword(password string) bool {
	s.mu.Lock()
	a := s.auth
	s.mu.Unlock()
	if a == nil {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(a.Salt)
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(a.Hash)
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, a.Iterations, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---- Devices ----

func cloneDevice(d *Device) Device {
	c := *d
	c.Interfaces = append([]driver.WiFiInterface(nil), d.Interfaces...)
	c.Info.UplinkKey = ""
	for i := range c.Interfaces {
		c.Interfaces[i].CurrentKey = ""
	}
	return c
}

func (s *Store) SaveDevice(d Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d.Info.UplinkKey = ""
	for i := range d.Interfaces {
		d.Interfaces[i].CurrentKey = ""
	}
	if d.ID == "" {
		d.ID = NewID()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	found := false
	for i, existing := range s.devices {
		if existing.ID == d.ID {
			cp := d
			s.devices[i] = &cp
			found = true
			break
		}
	}
	if !found {
		cp := d
		s.devices = append(s.devices, &cp)
	}
	if err := s.persistLocked(); err != nil {
		return err
	}
	return nil
}

func (s *Store) DeleteDevice(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.devices {
		if d.ID == id {
			s.devices = append(s.devices[:i], s.devices[i+1:]...)
			return s.persistLocked()
		}
	}
	return os.ErrNotExist
}

func (s *Store) GetDevice(id string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.ID == id {
			return cloneDevice(d), true
		}
	}
	return Device{}, false
}

func (s *Store) ListDevices() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, cloneDevice(d))
	}
	return out
}

// ---- Jobs ----

func cloneJob(j *Job) Job {
	c := *j
	if j.FinishedAt != nil {
		t := *j.FinishedAt
		c.FinishedAt = &t
	}
	c.TargetSSIDs = append([]string(nil), j.TargetSSIDs...)
	c.Devices = make([]DeviceResult, len(j.Devices))
	for i, d := range j.Devices {
		c.Devices[i] = d
		c.Devices[i].Changes = append([]driver.KeyChange(nil), d.Changes...)
	}
	return c
}

func (s *Store) AddJob(j Job) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j.ID == "" {
		j.ID = NewID()
	}
	cp := j
	s.jobs = append(s.jobs, &cp)
	if len(s.jobs) > maxStoredJobs {
		s.jobs = s.jobs[len(s.jobs)-maxStoredJobs:]
	}
	return s.persistLocked()
}

func (s *Store) UpdateJob(j Job) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, existing := range s.jobs {
		if existing.ID == j.ID {
			cp := j
			s.jobs[i] = &cp
			return s.persistLocked()
		}
	}
	return os.ErrNotExist
}

func (s *Store) GetJob(id string) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == id {
			return cloneJob(j), true
		}
	}
	return Job{}, false
}

// ListJobs returns jobs newest first, up to limit (<=0 means all).
func (s *Store) ListJobs(limit int) []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.jobs)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Job, 0, n)
	for i := len(s.jobs) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, cloneJob(s.jobs[i]))
	}
	return out
}
