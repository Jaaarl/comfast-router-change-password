// Package comfast implements a driver for COMFAST access points that use the
// "SHpack" web UI / JSON CGI API (verified against the CF-EW72V2, firmware
// CF-EW72V2-V2.6.0.1).
package comfast

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"time"

	"wifirotate/internal/driver"
)

const (
	DriverID = "comfast-shpack"
	maxBody  = 2 << 20
)

type Driver struct{}

func New() *Driver { return &Driver{} }

func (d *Driver) ID() string { return DriverID }

func (d *Driver) Name() string { return "COMFAST (SHpack web UI)" }

func (d *Driver) Open(ctx context.Context, baseURL string, creds driver.Credentials) (driver.Session, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, errors.New("device URL is empty")
	}
	if creds.Username == "" {
		creds.Username = "admin"
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy:               nil, // management traffic must go directly to the LAN device
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
	}
	s := &session{
		base:      base,
		creds:     creds,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Jar:       jar,
			Timeout:   15 * time.Second,
		},
	}
	if err := s.login(ctx); err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	return s, nil
}

type session struct {
	base      string
	creds     driver.Credentials
	client    *http.Client
	transport *http.Transport
	loggedIn  bool
}

type cgiResponse struct {
	status  int
	raw     []byte
	errCode *int
	errMsg  string
}

func (r *cgiResponse) errorf(what string) error {
	if r.errCode != nil {
		return fmt.Errorf("%s: router error %d: %s", what, *r.errCode, r.errMsg)
	}
	return fmt.Errorf("%s: unexpected HTTP %d response from router", what, r.status)
}

func (r *cgiResponse) authDenied() bool {
	return r.status == http.StatusUnauthorized || r.status == http.StatusForbidden ||
		(r.errCode != nil && *r.errCode == -32002)
}

func (r *cgiResponse) ok() bool {
	return r.status == http.StatusOK && r.errCode != nil && *r.errCode == 0
}

// postRaw sends a POST with an exact Content-Type. The COMFAST CGI endpoints are
// picky: AJAX calls use the firmware's spelling "appliation/json", while the
// login request is sent by the web UI as form-urlencoded with a raw JSON body.
func (s *session) postRaw(ctx context.Context, path, referer, contentType string, body []byte) (*cgiResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux armv7l) WiFiRotate/1.0")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Origin", s.base)
	req.Header.Set("Referer", s.base+referer)
	req.Header.Set("Content-Type", contentType)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBody {
		return nil, errors.New("router response too large")
	}
	out := &cgiResponse{status: resp.StatusCode, raw: raw}
	var envelope struct {
		ErrCode *int   `json:"errCode"`
		ErrMsg  string `json:"errMsg"`
	}
	if json.Unmarshal(raw, &envelope) == nil {
		out.errCode = envelope.ErrCode
		out.errMsg = envelope.ErrMsg
	}
	return out, nil
}

func (s *session) postCGI(ctx context.Context, path string, payload any, referer string) (*cgiResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return s.postRaw(ctx, path, referer, "appliation/json", body)
}

func (s *session) login(ctx context.Context) error {
	// The web UI's login page primes the CGI session with these two reads
	// before posting credentials.
	if r, err := s.postRaw(ctx, "/cgi-bin/system-status?method=GET&section=language", "/computer/login.html", "appliation/json", []byte("{}")); err != nil {
		return fmt.Errorf("cannot reach router: %w", err)
	} else if r.status != http.StatusOK {
		return fmt.Errorf("router initialization failed (HTTP %d)", r.status)
	}
	if r, err := s.postRaw(ctx, "/cgi-bin/system-status?method=GET&section=first_login", "/computer/login.html", "appliation/json", []byte("{}")); err != nil {
		return fmt.Errorf("cannot reach router: %w", err)
	} else if r.status != http.StatusOK {
		return fmt.Errorf("router initialization failed (HTTP %d)", r.status)
	}

	creds, _ := json.Marshal(map[string]string{
		"username": s.creds.Username,
		"password": s.creds.Password,
	})
	r, err := s.postRaw(ctx, "/cgi-bin/login", "/computer/login.html", "application/x-www-form-urlencoded; charset=UTF-8", creds)
	if err != nil {
		return fmt.Errorf("login request failed: %w", err)
	}
	if r.status != http.StatusOK {
		return fmt.Errorf("login rejected by router (HTTP %d); check the admin username/password, or sign out of the router's web UI", r.status)
	}
	if r.errCode == nil {
		return errors.New("login rejected: unexpected router response")
	}
	if *r.errCode != 0 {
		return fmt.Errorf("login failed: %s (code %d)", r.errMsg, *r.errCode)
	}
	s.loggedIn = true
	return nil
}

// getSection performs an authenticated GET-equivalent POST on system-status or
// mbox-config. It transparently logs in again once if the session expired.
func (s *session) getSection(ctx context.Context, endpoint, section string) ([]byte, error) {
	path := fmt.Sprintf("/cgi-bin/%s?method=GET&section=%s", endpoint, section)
	for attempt := 0; attempt < 2; attempt++ {
		if !s.loggedIn {
			if err := s.login(ctx); err != nil {
				return nil, err
			}
		}
		r, err := s.postCGI(ctx, path, map[string]any{}, "/computer/index.html")
		if err != nil {
			return nil, fmt.Errorf("router request failed: %w", err)
		}
		if r.ok() {
			return r.raw, nil
		}
		if r.authDenied() && attempt == 0 {
			s.loggedIn = false
			continue
		}
		return nil, r.errorf("reading " + section)
	}
	return nil, errors.New("router session could not be established")
}

func decodeObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid JSON from router: %w", err)
	}
	return m, nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "1"
		}
		return "0"
	default:
		return ""
	}
}

func field(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	return asString(m[key])
}

func (s *session) getConfig(ctx context.Context) (map[string]any, error) {
	raw, err := s.getSection(ctx, "mbox-config", "guide_config")
	if err != nil {
		return nil, err
	}
	return decodeObject(raw)
}

func (s *session) Info(ctx context.Context) (driver.DeviceInfo, error) {
	cfg, err := s.getConfig(ctx)
	if err != nil {
		return driver.DeviceInfo{}, err
	}
	var fw map[string]any
	if raw, err := s.getSection(ctx, "mbox-config", "firmware_version_get"); err == nil {
		if obj, err := decodeObject(raw); err == nil {
			fw = asMap(obj["firmware"])
		}
	}
	return infoFromConfig(cfg, fw), nil
}

func infoFromConfig(cfg map[string]any, fw map[string]any) driver.DeviceInfo {
	info := driver.DeviceInfo{
		DriverID: DriverID,
		Vendor:   "COMFAST",
	}
	version := field(fw, "version")
	info.Firmware = version
	info.Board = field(fw, "board_name")
	if idx := strings.Index(version, "-V"); idx > 0 {
		info.Model = version[:idx]
	} else {
		info.Model = version
	}
	wan := asMap(cfg["wan"])
	lan := asMap(cfg["lan"])
	wwan := asMap(cfg["wwan"])
	info.WorkMode = field(wan, "workmode")
	info.ModeLabel = modeLabel(info.WorkMode)
	info.LANIP = field(lan, "ipaddr")
	info.Combined = field(asMap(cfg["combine_wifi"]), "enable") == "1"
	if wwan != nil {
		info.UplinkSSID = field(wwan, "ssid")
		info.UplinkKey = field(wwan, "key")
	}
	return info
}

func modeLabel(mode string) string {
	switch strings.ToLower(mode) {
	case "router":
		return "Router"
	case "ap":
		return "Access Point"
	case "wds":
		return "WDS Bridge"
	case "wisp":
		return "WISP Repeater"
	case "mesh":
		return "Mesh"
	case "":
		return "Unknown"
	default:
		return mode
	}
}

type parsedConfig struct {
	radios []map[string]any
	wifis  []map[string]any
	per    int
}

func parseConfig(cfg map[string]any) (*parsedConfig, error) {
	rs := asSlice(cfg["radios"])
	ws := asSlice(cfg["wifis"])
	if len(rs) == 0 {
		return nil, errors.New("router config has no radios")
	}
	if len(ws) == 0 || len(ws)%len(rs) != 0 {
		return nil, errors.New("unexpected WiFi table layout in router config")
	}
	p := &parsedConfig{per: len(ws) / len(rs)}
	for _, r := range rs {
		m := asMap(r)
		if m == nil {
			return nil, errors.New("unexpected radio entry in router config")
		}
		p.radios = append(p.radios, m)
	}
	for _, w := range ws {
		m := asMap(w)
		if m == nil {
			return nil, errors.New("unexpected WiFi entry in router config")
		}
		p.wifis = append(p.wifis, m)
	}
	return p, nil
}

func bandForRadio(r map[string]any) string {
	hw := strings.ToLower(field(r, "hwmode"))
	if strings.Contains(hw, "a") {
		return "5 GHz"
	}
	if hw == "" {
		return "WiFi"
	}
	return "2.4 GHz"
}

// isAPEntry mirrors the condition used by the router's wifi.js to decide which
// wifi slots are rendered as access points.
func isAPEntry(y map[string]any) bool {
	if y == nil {
		return false
	}
	dev := field(y, "device")
	enc := field(y, "encryption")
	ssid := field(y, "ssid")
	mesh := field(y, "mesh_id")
	ifname := field(y, "ifname")
	if dev == "" || enc == "" || (ssid == "" && mesh == "") || strings.Contains(ifname, "vif-sta0") {
		return false
	}
	return true
}

func isChangeableAP(y map[string]any) bool {
	if !isAPEntry(y) || field(y, "mode") != "ap" || field(y, "disabled") != "0" {
		return false
	}
	enc := strings.ToLower(field(y, "encryption"))
	key := field(y, "key")
	if key == "" {
		return false
	}
	switch enc {
	case "none", "wep", "wep-open", "wep-shared":
		return false
	}
	return true
}

func (s *session) Snapshot(ctx context.Context) (driver.Snapshot, error) {
	cfg, err := s.getConfig(ctx)
	if err != nil {
		return driver.Snapshot{}, err
	}
	p, err := parseConfig(cfg)
	if err != nil {
		return driver.Snapshot{}, err
	}
	snap := driver.Snapshot{
		Info:    infoFromConfig(cfg, nil),
		Combine: field(asMap(cfg["combine_wifi"]), "enable") == "1",
	}
	// Snapshot.Info keeps firmware empty when Info was not called first; the
	// caller merges richer firmware metadata from Info().
	for n, radio := range p.radios {
		radioName := "radio" + strconv.Itoa(n)
		band := bandForRadio(radio)
		for x := 0; x < p.per; x++ {
			y := p.wifis[n*p.per+x]
			if !isAPEntry(y) {
				continue
			}
			ifname := field(y, "ifname")
			if ifname == "" {
				continue
			}
			snap.Interfaces = append(snap.Interfaces, driver.WiFiInterface{
				ID:           ifname,
				Radio:        radioName,
				Band:         band,
				SSID:         field(y, "ssid"),
				Enabled:      field(y, "disabled") == "0",
				Hidden:       field(y, "hidden") == "1",
				Security:     field(y, "encryption"),
				IfName:       ifname,
				Role:         "ap",
				CanChangeKey: isChangeableAP(y),
				CurrentKey:   field(y, "key"),
			})
		}
	}
	return snap, nil
}

// buildSeparatePayload reproduces the payload built by the router's own WiFi
// page (wifi.js config_get) for non-combined (separate band) mode. It preserves
// all existing values except the requested AP keys.
func buildSeparatePayload(cfg map[string]any, newKeys map[string]string) (map[string]any, []driver.KeyChange, int, error) {
	p, err := parseConfig(cfg)
	if err != nil {
		return nil, nil, 0, err
	}
	if p.per < 2 {
		return nil, nil, 0, errors.New("unexpected WiFi slot layout: need at least one AP slot and the admin slot")
	}
	radioCount := len(p.radios)

	// Locate the requested interfaces and validate everything before any write.
	type location struct {
		radio, slot int
		wifi        map[string]any
	}
	located := make(map[string]location)
	for n, radio := range p.radios {
		_ = radio
		// Only regular AP slots are eligible (the last slot in each group is
		// the hidden management SSID controlled by the firmware).
		for x := 0; x < p.per-1; x++ {
			y := p.wifis[n*p.per+x]
			if !isAPEntry(y) {
				continue
			}
			id := field(y, "ifname")
			if id != "" {
				located[id] = location{radio: n, slot: x, wifi: y}
			}
		}
	}

	changes := make([]driver.KeyChange, 0, len(newKeys))
	changedCount := 0
	// Iterate in router order for deterministic change lists.
	seen := make(map[string]bool)
	for n := 0; n < radioCount; n++ {
		band := bandForRadio(p.radios[n])
		for x := 0; x < p.per-1; x++ {
			y := p.wifis[n*p.per+x]
			if !isAPEntry(y) {
				continue
			}
			id := field(y, "ifname")
			newKey, ok := newKeys[id]
			if !ok || seen[id] {
				continue
			}
			seen[id] = true
			loc, ok := located[id]
			if !ok || loc.radio != n || loc.slot != x {
				return nil, nil, 0, fmt.Errorf("interface %q could not be located consistently", id)
			}
			if !isChangeableAP(y) {
				return nil, nil, 0, fmt.Errorf("interface %q is not an enabled password-protected access point", id)
			}
			if err := driver.ValidatePSK(newKey); err != nil {
				return nil, nil, 0, fmt.Errorf("interface %q: %w", id, err)
			}
			oldKey := field(y, "key")
			if oldKey != newKey {
				changedCount++
			}
			changes = append(changes, driver.KeyChange{
				InterfaceID: id,
				IfName:      id,
				Band:        band,
				SSID:        field(y, "ssid"),
				OldKey:      oldKey,
				NewKey:      newKey,
			})
		}
	}
	if len(seen) != len(newKeys) {
		for id := range newKeys {
			if !seen[id] {
				return nil, nil, 0, fmt.Errorf("interface %q is not an enabled password-protected access point", id)
			}
		}
	}

	// Top-level config is copied as-is minus transient envelope fields.
	payload := make(map[string]any, len(cfg))
	for k, v := range cfg {
		switch k {
		case "errCode", "errMsg", "configDone", "radios", "wifis", "combine_wifi":
			continue
		}
		payload[k] = v
	}

	// Radios: the web UI deletes the legacy "txpower" field before saving.
	newRadios := make([]any, 0, radioCount)
	for _, radio := range p.radios {
		rc := make(map[string]any, len(radio))
		for k, v := range radio {
			if k == "txpower" {
				continue
			}
			rc[k] = v
		}
		newRadios = append(newRadios, rc)
	}
	payload["radios"] = newRadios

	// WiFi table, grouped per radio, matching the 8-slots-per-radio layout used
	// by the router web UI.
	newWifis := make([]any, 0, len(p.wifis))
	hasWWAN := cfg["wwan"] != nil
	for n := 0; n < radioCount; n++ {
		// Radio-level settings in the UI come from the first regular AP slot.
		var firstAP map[string]any
		for x := 0; x < p.per-1; x++ {
			y := p.wifis[n*p.per+x]
			if isAPEntry(y) {
				firstAP = y
				break
			}
		}
		radioWMM := "0"
		radioIsolate := "0"
		radioWDS := "0"
		radioMax := ""
		radioRekey := "1" // rekey enabled, matches the UI default for psk2
		if firstAP != nil {
			radioWMM = norm01(field(firstAP, "wmm"))
			radioIsolate = norm01(field(firstAP, "isolate"))
			radioWDS = norm01(field(firstAP, "wds"))
			radioMax = field(firstAP, "maxassoc")
			if field(firstAP, "wpa_group_rekey") == "0" {
				radioRekey = "0"
			}
		}
		adminFlag := "5g"
		if bandForRadio(p.radios[n]) == "2.4 GHz" {
			adminFlag = "2g"
		}
		for x := 0; x < p.per; x++ {
			y := p.wifis[n*p.per+x]
			listed := isAPEntry(y)
			isLast := x == p.per-1
			switch {
			case isLast && listed:
				// Hidden management SSID: preserved, never targeted.
				key := field(y, "key")
				enc := field(y, "encryption")
				if key == "" {
					enc = "none"
				} else if enc == "" || enc == "none" {
					enc = "psk2"
				}
				disabled := field(y, "disabled")
				if disabled != "0" {
					disabled = "1"
				}
				if hasWWAN {
					// The web UI forces the management SSID off while an uplink exists.
					disabled = "1"
				}
				ifname := field(y, "ifname")
				if ifname == "" {
					ifname = "wlan_admin_" + adminFlag
				}
				newWifis = append(newWifis, map[string]any{
					"encryption":       enc,
					"key":              key,
					"device":           "radio" + strconv.Itoa(n),
					"network":          "lan",
					"mode":             "ap",
					"wpa_group_rekey":  "0",
					"wpa_pair_rekey":   "0",
					"wpa_master_rekey": "0",
					"disassoc_low_ack": "0",
					"hidden":           "1",
					"wmm":              "",
					"mesh_id":          "",
					"ssid":             field(y, "ssid"),
					"disabled":         disabled,
					"isolate":          "",
					"maxassoc":         "3",
					"wds":              "1",
					"ifname":           ifname,
				})
			case !isLast && listed:
				id := field(y, "ifname")
				key := field(y, "key")
				if nk, ok := newKeys[id]; ok {
					key = nk
				}
				enc := field(y, "encryption")
				if key == "" {
					enc = "none"
				} else if enc == "" || enc == "none" {
					enc = "psk2"
				}
				ssid := field(y, "ssid")
				disabled := field(y, "disabled")
				if disabled != "0" {
					disabled = "1"
				}
				if ssid == "" {
					disabled = "1"
				}
				network := field(y, "network")
				if network == "" {
					network = "lan"
				}
				iface := map[string]any{
					"encryption": enc,
					"key":        key,
					"device":     "radio" + strconv.Itoa(n),
					"network":    network,
					"mode":       "ap",
					"hidden":     norm01(field(y, "hidden")),
					"wmm":        radioWMM,
					"mesh_id":    "",
					"ssid":       ssid,
					"disabled":   disabled,
					"isolate":    radioIsolate,
					"maxassoc":   radioMax,
					"wds":        radioWDS,
					"ifname":     "wlan" + strconv.Itoa(8*n+x),
				}
				if radioRekey == "0" {
					iface["wpa_group_rekey"] = "0"
					iface["wpa_pair_rekey"] = "0"
					iface["wpa_master_rekey"] = "0"
					iface["disassoc_low_ack"] = "0"
				}
				newWifis = append(newWifis, iface)
			default:
				// Empty slot, exactly as the web UI serializes a disabled slot.
				newWifis = append(newWifis, map[string]any{
					"encryption":       "",
					"key":              "",
					"device":           "",
					"network":          "",
					"mode":             "",
					"wpa_group_rekey":  "0",
					"wpa_pair_rekey":   "0",
					"wpa_master_rekey": "0",
					"disassoc_low_ack": "0",
					"hidden":           "",
					"wmm":              "",
					"mesh_id":          "",
					"ssid":             "",
					"disabled":         "1",
					"isolate":          "",
					"maxassoc":         "",
					"wds":              "",
					"ifname":           "",
				})
			}
		}
	}
	payload["wifis"] = newWifis
	payload["combine_wifi"] = map[string]any{"enable": "0"}
	return payload, changes, changedCount, nil
}

// buildSavePayload selects the payload layout that matches the router's current
// WiFi mode and returns the built payload, the interfaces affected and how many
// interface keys actually differ from the requested ones.
func buildSavePayload(cfg map[string]any, newKeys map[string]string) (map[string]any, []driver.KeyChange, int, error) {
	if len(newKeys) == 0 {
		return nil, nil, 0, errors.New("no interfaces requested")
	}
	p, err := parseConfig(cfg)
	if err != nil {
		return nil, nil, 0, err
	}
	if p.per < 2 {
		return nil, nil, 0, errors.New("unexpected WiFi slot layout: need at least one AP slot and the admin slot")
	}
	if field(asMap(cfg["combine_wifi"]), "enable") == "1" {
		return buildCombinedPayload(cfg, p, newKeys)
	}
	return buildSeparatePayload(cfg, newKeys)
}

type combinedMember struct {
	radio int
	slot  int
	wifi  map[string]any
	id    string
}

// buildCombinedPayload reproduces wifi.js configCombine for unified 2.4/5 GHz
// mode. In that mode the router web UI shows a single shared SSID list (taken
// from radio0) and applies it to every radio with the combined radio-level
// options, so both bands always receive the same SSID and password. The
// combined flag is preserved as enabled.
func buildCombinedPayload(cfg map[string]any, p *parsedConfig, newKeys map[string]string) (map[string]any, []driver.KeyChange, int, error) {
	radioCount := len(p.radios)

	// The shared combined SSID list lives in contiguous radio0 slots starting
	// at slot 0. Refuse unusual layouts rather than silently reshuffling SSIDs.
	var slots []int
	seenEmpty := false
	for x := 0; x < p.per-1; x++ {
		if isAPEntry(p.wifis[x]) {
			if seenEmpty {
				return nil, nil, 0, errors.New("combined WiFi mode uses an unexpected non-contiguous SSID layout")
			}
			slots = append(slots, x)
		} else {
			seenEmpty = true
		}
	}
	if len(slots) == 0 {
		return nil, nil, 0, errors.New("no combined WiFi SSIDs are configured on this router")
	}

	// Every radio must expose the same set of combined slots so we can target
	// interfaces by name and report accurate old keys for rollback.
	members := make([][]combinedMember, len(slots))
	idToSlot := make(map[string]int)
	for i, x := range slots {
		for n := 0; n < radioCount; n++ {
			y := p.wifis[n*p.per+x]
			if !isAPEntry(y) {
				return nil, nil, 0, fmt.Errorf("combined WiFi layout is inconsistent: radio%d slot %d has no AP interface", n, x)
			}
			id := field(y, "ifname")
			if id == "" {
				return nil, nil, 0, fmt.Errorf("combined WiFi layout is inconsistent: radio%d slot %d has no interface name", n, x)
			}
			if _, dup := idToSlot[id]; dup {
				return nil, nil, 0, fmt.Errorf("combined WiFi layout is inconsistent: duplicate interface name %q", id)
			}
			idToSlot[id] = i
			members[i] = append(members[i], combinedMember{radio: n, slot: x, wifi: y, id: id})
		}
	}

	for id := range newKeys {
		if _, ok := idToSlot[id]; !ok {
			return nil, nil, 0, fmt.Errorf("interface %q is not an enabled password-protected access point in combined mode", id)
		}
	}

	// Resolve one password per logical combined SSID. Supplying different
	// passwords for different bands of the same unified SSID is ambiguous and
	// rejected before any write.
	desiredKey := make([]string, len(slots))
	targeted := make([]bool, len(slots))
	for i := range slots {
		for _, mem := range members[i] {
			nk, ok := newKeys[mem.id]
			if !ok {
				continue
			}
			if !isChangeableAP(mem.wifi) {
				return nil, nil, 0, fmt.Errorf("interface %q is not an enabled password-protected access point", mem.id)
			}
			if err := driver.ValidatePSK(nk); err != nil {
				return nil, nil, 0, fmt.Errorf("interface %q: %w", mem.id, err)
			}
			if targeted[i] && desiredKey[i] != nk {
				return nil, nil, 0, errors.New("combined 2.4/5 GHz mode uses one shared password for both bands; conflicting passwords were supplied")
			}
			desiredKey[i] = nk
			targeted[i] = true
		}
	}
	for i := range slots {
		if !targeted[i] {
			continue
		}
		// A unified SSID is written to every band, so every member must be an
		// enabled, password-protected AP before we touch the shared slot.
		for _, mem := range members[i] {
			if !isChangeableAP(mem.wifi) {
				return nil, nil, 0, fmt.Errorf("interface %q is not an enabled password-protected access point", mem.id)
			}
		}
	}

	// Report changes in router table order (radio-major), including every band
	// of each targeted unified SSID even if only one band's interface name was
	// requested. This keeps rollback complete.
	changes := make([]driver.KeyChange, 0, len(newKeys))
	changedCount := 0
	for n := 0; n < radioCount; n++ {
		band := bandForRadio(p.radios[n])
		for i := range slots {
			if !targeted[i] {
				continue
			}
			mem := members[i][n]
			oldKey := field(mem.wifi, "key")
			if oldKey != desiredKey[i] {
				changedCount++
			}
			changes = append(changes, driver.KeyChange{
				InterfaceID: mem.id,
				IfName:      mem.id,
				Band:        band,
				SSID:        field(mem.wifi, "ssid"),
				OldKey:      oldKey,
				NewKey:      desiredKey[i],
			})
		}
	}

	payload := make(map[string]any, len(cfg))
	for k, v := range cfg {
		switch k {
		case "errCode", "errMsg", "configDone", "radios", "wifis", "combine_wifi":
			continue
		}
		payload[k] = v
	}
	newRadios := make([]any, 0, radioCount)
	for _, radio := range p.radios {
		rc := make(map[string]any, len(radio))
		for k, v := range radio {
			if k == "txpower" {
				continue
			}
			rc[k] = v
		}
		newRadios = append(newRadios, rc)
	}
	payload["radios"] = newRadios

	// Combined radio-level options are shared across all radios and were
	// initialised by the router UI from radio0's first AP slot.
	firstAP := p.wifis[slots[0]]
	radioWMM := norm01(field(firstAP, "wmm"))
	radioIsolate := norm01(field(firstAP, "isolate"))
	radioWDS := norm01(field(firstAP, "wds"))
	radioMax := field(firstAP, "maxassoc")
	radioRekey := "1"
	if field(firstAP, "wpa_group_rekey") == "0" {
		radioRekey = "0"
	}

	hasWWAN := cfg["wwan"] != nil
	newWifis := make([]any, 0, len(p.wifis))
	for n := 0; n < radioCount; n++ {
		adminFlag := "5g"
		if bandForRadio(p.radios[n]) == "2.4 GHz" {
			adminFlag = "2g"
		}
		for x := 0; x < p.per; x++ {
			isLast := x == p.per-1
			switch {
			case isLast:
				y := p.wifis[n*p.per+x]
				if isAPEntry(y) {
					newWifis = append(newWifis, combinedAdminSlot(n, adminFlag, y, hasWWAN))
				} else {
					newWifis = append(newWifis, combinedDisabledSlot())
				}
			case x < len(slots):
				// Every radio gets the shared SSID list entry from radio0; only
				// the key differs when this slot was requested.
				anchor := p.wifis[slots[x]]
				key := field(anchor, "key")
				if targeted[x] {
					key = desiredKey[x]
				}
				newWifis = append(newWifis, combinedAPSlot(n, x, anchor, key, radioWMM, radioIsolate, radioWDS, radioMax, radioRekey))
			default:
				newWifis = append(newWifis, combinedDisabledSlot())
			}
		}
	}
	payload["wifis"] = newWifis
	payload["combine_wifi"] = map[string]any{"enable": "1"}
	return payload, changes, changedCount, nil
}

func combinedDisabledSlot() map[string]any {
	return map[string]any{
		"encryption":       "",
		"key":              "",
		"device":           "",
		"network":          "",
		"mode":             "",
		"wpa_group_rekey":  "0",
		"wpa_pair_rekey":   "0",
		"wpa_master_rekey": "0",
		"disassoc_low_ack": "0",
		"hidden":           "",
		"wmm":              "",
		"mesh_id":          "",
		"ssid":             "",
		"disabled":         "1",
		"isolate":          "",
		"maxassoc":         "",
		"wds":              "",
		"ifname":           "",
	}
}

func combinedAdminSlot(n int, adminFlag string, y map[string]any, hasWWAN bool) map[string]any {
	key := field(y, "key")
	enc := field(y, "encryption")
	if key == "" {
		enc = "none"
	} else if enc == "" || enc == "none" {
		enc = "psk2"
	}
	disabled := field(y, "disabled")
	if disabled != "0" {
		disabled = "1"
	}
	if hasWWAN {
		// The web UI forces the management SSID off while an uplink exists.
		disabled = "1"
	}
	ifname := field(y, "ifname")
	if ifname == "" {
		ifname = "wlan_admin_" + adminFlag
	}
	return map[string]any{
		"encryption":       enc,
		"key":              key,
		"device":           "radio" + strconv.Itoa(n),
		"network":          "lan",
		"mode":             "ap",
		"wpa_group_rekey":  "0",
		"wpa_pair_rekey":   "0",
		"wpa_master_rekey": "0",
		"disassoc_low_ack": "0",
		"hidden":           "1",
		"wmm":              "",
		"mesh_id":          "",
		"ssid":             field(y, "ssid"),
		"disabled":         disabled,
		"isolate":          "",
		"maxassoc":         "3",
		"wds":              "1",
		"ifname":           ifname,
	}
}

func combinedAPSlot(n, x int, src map[string]any, key, wmm, isolate, wds, maxassoc, rekey string) map[string]any {
	enc := field(src, "encryption")
	if key == "" {
		enc = "none"
	} else if enc == "" || enc == "none" {
		enc = "psk2"
	}
	ssid := field(src, "ssid")
	disabled := field(src, "disabled")
	if disabled != "0" {
		disabled = "1"
	}
	if ssid == "" {
		disabled = "1"
	}
	network := field(src, "network")
	if network == "" {
		network = "lan"
	}
	iface := map[string]any{
		"encryption": enc,
		"key":        key,
		"device":     "radio" + strconv.Itoa(n),
		"network":    network,
		"mode":       "ap",
		"hidden":     norm01(field(src, "hidden")),
		"wmm":        wmm,
		"mesh_id":    "",
		"ssid":       ssid,
		"disabled":   disabled,
		"isolate":    isolate,
		"maxassoc":   maxassoc,
		"wds":        wds,
		"ifname":     "wlan" + strconv.Itoa(8*n+x),
	}
	if rekey == "0" {
		iface["wpa_group_rekey"] = "0"
		iface["wpa_pair_rekey"] = "0"
		iface["wpa_master_rekey"] = "0"
		iface["disassoc_low_ack"] = "0"
	}
	return iface
}

func norm01(s string) string {
	if s == "1" {
		return "1"
	}
	return "0"
}

func (s *session) ApplyAPKeys(ctx context.Context, keys map[string]string) (driver.ApplyResult, error) {
	cfg, err := s.getConfig(ctx)
	if err != nil {
		return driver.ApplyResult{}, err
	}
	payload, changes, changedCount, err := buildSavePayload(cfg, keys)
	if err != nil {
		return driver.ApplyResult{Changes: changes}, err
	}
	if changedCount == 0 {
		return driver.ApplyResult{AlreadyDone: true, Changes: changes}, nil
	}

	path := "/cgi-bin/mbox-config?method=SET&section=guide_config"
	var r *cgiResponse
	for attempt := 0; attempt < 2; attempt++ {
		r, err = s.postCGI(ctx, path, payload, "/computer/wifi.html")
		if err != nil {
			return driver.ApplyResult{Uncertain: true, Changes: changes}, fmt.Errorf("%w: %v", driver.ErrOutcomeUnknown, err)
		}
		if r.authDenied() && attempt == 0 {
			s.loggedIn = false
			if lerr := s.login(ctx); lerr != nil {
				return driver.ApplyResult{Uncertain: true, Changes: changes}, fmt.Errorf("%w: re-login before save failed: %v", driver.ErrOutcomeUnknown, lerr)
			}
			continue
		}
		break
	}
	if r == nil {
		return driver.ApplyResult{Uncertain: true, Changes: changes}, fmt.Errorf("%w: no response to save request", driver.ErrOutcomeUnknown)
	}
	if r.ok() {
		return driver.ApplyResult{Changes: changes}, nil
	}
	if r.status >= 500 || (r.status == http.StatusOK && r.errCode == nil) {
		return driver.ApplyResult{Uncertain: true, Changes: changes}, fmt.Errorf("%w: %s", driver.ErrOutcomeUnknown, r.errorf("saving WiFi config").Error())
	}
	return driver.ApplyResult{Changes: changes}, r.errorf("saving WiFi config")
}

func (s *session) Close(ctx context.Context) error {
	defer s.transport.CloseIdleConnections()
	if s.loggedIn {
		s.loggedIn = false
		r, err := s.postCGI(ctx, "/cgi-bin/logout", map[string]any{}, "/computer/index.html")
		if err != nil {
			return nil // best effort; the router expires idle sessions itself
		}
		if r.errCode != nil && *r.errCode != 0 && !r.authDenied() {
			return r.errorf("logout")
		}
	}
	return nil
}
