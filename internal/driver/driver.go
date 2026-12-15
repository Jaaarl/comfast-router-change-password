// Package driver defines the vendor-neutral contract used by the rest of the
// application to talk to routers and access points.
package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// ErrOutcomeUnknown means a write request may have reached the device, but the
// final outcome could not be read back (for example the connection dropped
// while the radios were restarting). Callers must verify the device before
// retrying or rolling back.
var ErrOutcomeUnknown = errors.New("device outcome unknown")

// Credentials are the management credentials for a device.
type Credentials struct {
	Username string
	Password string
}

// DeviceInfo describes a router/access point.
type DeviceInfo struct {
	DriverID   string `json:"driver_id"`
	Vendor     string `json:"vendor"`
	Model      string `json:"model"`
	Firmware   string `json:"firmware"`
	Board      string `json:"board,omitempty"`
	WorkMode   string `json:"work_mode"`
	ModeLabel  string `json:"mode_label"`
	LANIP      string `json:"lan_ip,omitempty"`
	UplinkSSID string `json:"uplink_ssid,omitempty"`
	Combined   bool   `json:"combined"`

	// UplinkKey is only used to verify that a WiFi password rotation did not
	// alter a bridge/repeater uplink. It is never returned by the HTTP API.
	UplinkKey string `json:"-"`
}

// WiFiInterface is one wireless AP interface on a device. CurrentKey is used
// internally for backups and verification and is never serialized to clients.
type WiFiInterface struct {
	ID           string `json:"id"`
	Radio        string `json:"radio"`
	Band         string `json:"band"`
	SSID         string `json:"ssid"`
	Enabled      bool   `json:"enabled"`
	Hidden       bool   `json:"hidden"`
	Security     string `json:"security"`
	IfName       string `json:"ifname"`
	Role         string `json:"role"`
	CanChangeKey bool   `json:"can_change_key"`
	CurrentKey   string `json:"-"`
}

// Snapshot is a read-only view of a device plus internal secrets needed for
// planning and verification.
type Snapshot struct {
	Info       DeviceInfo
	Interfaces []WiFiInterface
	Combine    bool
}

// KeyChange records one interface password change.
type KeyChange struct {
	InterfaceID string `json:"interface_id"`
	IfName      string `json:"ifname"`
	Band        string `json:"band"`
	SSID        string `json:"ssid"`
	OldKey      string `json:"old_key"`
	NewKey      string `json:"new_key"`
}

// ApplyResult reports what an ApplyAPKeys call did.
type ApplyResult struct {
	AlreadyDone bool
	Uncertain   bool
	Changes     []KeyChange
}

// Session is an authenticated management session for one device.
type Session interface {
	Info(ctx context.Context) (DeviceInfo, error)
	Snapshot(ctx context.Context) (Snapshot, error)
	// ApplyAPKeys changes the keys of the given enabled AP interfaces. It
	// validates every requested interface before sending a write, preserves
	// all unrelated configuration, and returns the old keys in Changes.
	ApplyAPKeys(ctx context.Context, keys map[string]string) (ApplyResult, error)
	Close(ctx context.Context) error
}

// Driver opens sessions for one device family/API.
type Driver interface {
	ID() string
	Name() string
	Open(ctx context.Context, baseURL string, creds Credentials) (Session, error)
}

// Registry holds the known drivers. Only one driver exists today; the registry
// is the extension point for additional brands/families.
type Registry struct {
	mu      sync.RWMutex
	drivers []Driver
	byID    map[string]Driver
}

func NewRegistry() *Registry {
	return &Registry{byID: make(map[string]Driver)}
}

func (r *Registry) Register(d Driver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drivers = append(r.drivers, d)
	r.byID[d.ID()] = d
}

func (r *Registry) Get(id string) (Driver, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.byID[id]
	return d, ok
}

func (r *Registry) All() []Driver {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Driver, len(r.drivers))
	copy(out, r.drivers)
	return out
}

// OpenAuto tries each registered driver in order and returns the first session
// that can authenticate. Driver errors are joined into one message.
func (r *Registry) OpenAuto(ctx context.Context, baseURL string, creds Credentials) (Driver, Session, error) {
	var errs []string
	for _, d := range r.All() {
		s, err := d.Open(ctx, baseURL, creds)
		if err == nil {
			return d, s, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", d.ID(), err))
		if ctx.Err() != nil {
			break
		}
	}
	if len(errs) == 0 {
		return nil, nil, errors.New("no drivers are registered")
	}
	return nil, nil, errors.New(strings.Join(errs, "; "))
}

// ValidatePSK checks a WPA/WPA2/WPA3 passphrase. Printable ASCII, 8..63 chars.
func ValidatePSK(key string) error {
	if len(key) < 8 || len(key) > 63 {
		return errors.New("WiFi password must be 8 to 63 characters long")
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] > 0x7e {
			return errors.New("WiFi password may only contain printable ASCII characters")
		}
	}
	return nil
}
