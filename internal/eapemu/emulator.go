// Package eapemu implements a small in-memory emulator of the legacy
// standalone TP-Link EAP web UI (/data/*.json endpoints) used by EAP110 and
// similar access points. It supports MD5-hashed login, session cookies,
// device/sysmod/basic status reads and wireless.ssids load/update operations.
package eapemu

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// SSID models one wireless SSID row returned by /data/wireless.ssids.json.
type SSID struct {
	Key               int
	SSIDName          string
	SSIDBcast         int
	Guest             int
	SecurityMode      int
	PSKVersion        int
	PSKCipher         int
	PSKKey            string
	Limit             bool
	LimitDownload     int
	LimitDownloadUnit int
	LimitUpload       int
	LimitUploadUnit   int
	WPAVersion        int
	WPACipher         int
}

// Radio models one radio and its SSIDs.
type Radio struct {
	ID     int
	Status string // "on" or "off"
	SSIDs  []SSID
}

// Config describes an emulated standalone TP-Link EAP.
type Config struct {
	Username        string
	Password        string // plain web password; emulator hashes with MD5 for login
	DeviceName      string
	Model           string
	FirmwareVersion string
	HardwareVersion string
	MAC             string
	IP              string
	MultiRadio      bool
	Radios          []Radio
}

// DefaultConfig returns a synthetic EAP110-Outdoor with two WPA/WPA2-PSK SSIDs.
func DefaultConfig() Config {
	return Config{
		Username:        "admin",
		Password:        "routerpw",
		DeviceName:      "EAP110-Outdoor-E4-FA-C4-4B-94-D0",
		Model:           "EAP110-Outdoor",
		FirmwareVersion: "5.0.7 Build 20230410 Rel. 69645(5553)",
		HardwareVersion: "3.0",
		MAC:             "E4-FA-C4-4B-94-D0",
		IP:              "192.168.0.210",
		Radios: []Radio{{
			ID: 0, Status: "on",
			SSIDs: []SSID{
				{Key: 1, SSIDName: "GuestNet", SSIDBcast: 1, SecurityMode: 3, PSKVersion: 3, PSKCipher: 3, PSKKey: "guestoldpass", WPAVersion: 3, WPACipher: 3},
				{Key: 2, SSIDName: "HomeNet", SSIDBcast: 1, SecurityMode: 3, PSKVersion: 3, PSKCipher: 3, PSKKey: "homeoldpass", WPAVersion: 3, WPACipher: 3, LimitDownloadUnit: 1, LimitUploadUnit: 1},
			},
		}},
	}
}

// UpdateRecord describes the last wireless.ssids.json operation=update request.
type UpdateRecord struct {
	RadioID   int
	Index     int
	Key       string
	OldJSON   string
	NewJSON   string
	NewFields map[string]any
}

// State is a snapshot of emulated radios and call counters.
type State struct {
	Radios      []Radio
	LoginCount  int
	LogoutCount int
	LoadCalls   int
	UpdateCalls int
	LastUpdate  *UpdateRecord
}

// Emulator is an in-memory standalone EAP HTTP web UI.
type Emulator struct {
	mu          sync.Mutex
	cfg         Config
	radios      map[int]*Radio
	sessions    map[string]bool
	sessionSeq  int
	loginCount  int
	logoutCount int
	loadCalls   int
	updateCalls int
	lastUpdate  *UpdateRecord
}

// New validates cfg and creates an emulator.
func New(cfg Config) (*Emulator, error) {
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("eapemu: username and password are required")
	}
	if len(cfg.Radios) == 0 {
		return nil, fmt.Errorf("eapemu: at least one radio is required")
	}
	if cfg.Model == "" {
		cfg.Model = "EAP110-Outdoor"
	}
	if cfg.DeviceName == "" {
		cfg.DeviceName = cfg.Model + "-E4-FA-C4-4B-94-D0"
	}
	if cfg.FirmwareVersion == "" {
		cfg.FirmwareVersion = "5.0.7 Build 20230410 Rel. 69645(5553)"
	}
	if cfg.HardwareVersion == "" {
		cfg.HardwareVersion = "3.0"
	}
	if cfg.MAC == "" {
		cfg.MAC = "E4-FA-C4-4B-94-D0"
	}
	if cfg.IP == "" {
		cfg.IP = "192.168.0.210"
	}
	e := &Emulator{
		cfg:      cfg,
		radios:   make(map[int]*Radio),
		sessions: make(map[string]bool),
	}
	for _, r := range cfg.Radios {
		rr := r
		rr.SSIDs = append([]SSID(nil), r.SSIDs...)
		if rr.Status == "" {
			rr.Status = "on"
		}
		for i := range rr.SSIDs {
			if rr.SSIDs[i].Key == 0 {
				rr.SSIDs[i].Key = i + 1
			}
		}
		e.radios[r.ID] = &rr
	}
	return e, nil
}

// State returns a deep copy of the emulated state and counters.
func (e *Emulator) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := State{
		LoginCount: e.loginCount, LogoutCount: e.logoutCount,
		LoadCalls: e.loadCalls, UpdateCalls: e.updateCalls,
	}
	radios := make([]Radio, 0, len(e.radios))
	for _, r := range e.radios {
		cp := *r
		cp.SSIDs = append([]SSID(nil), r.SSIDs...)
		radios = append(radios, cp)
	}
	for i := 1; i < len(radios); i++ {
		for j := i; j > 0 && radios[j].ID < radios[j-1].ID; j-- {
			radios[j], radios[j-1] = radios[j-1], radios[j]
		}
	}
	out.Radios = radios
	if e.lastUpdate != nil {
		u := *e.lastUpdate
		u.NewFields = cloneMap(e.lastUpdate.NewFields)
		out.LastUpdate = &u
	}
	return out
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// Handler returns the emulator HTTP handler.
func (e *Emulator) Handler() http.Handler {
	return http.HandlerFunc(e.serveHTTP)
}

func (e *Emulator) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/":
		e.handleLogin(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/logout.html":
		e.handleLogout(w, r)
	case r.URL.Path == "/data/sysmod.json":
		e.handleSysmod(w, r)
	case r.URL.Path == "/data/status.device.json":
		e.handleStatusDevice(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/data/wireless.basic.json":
		e.handleWirelessBasic(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/data/wireless.ssids.json":
		e.handleWirelessSSIDs(w, r)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center></body></html>")
	}
}

func md5Upper(s string) string {
	sum := md5.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func (e *Emulator) handleLogin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := r.FormValue("username")
	pass := r.FormValue("password")
	e.mu.Lock()
	ok := user == e.cfg.Username && strings.EqualFold(pass, md5Upper(e.cfg.Password))
	if ok {
		e.sessionSeq++
		sid := fmt.Sprintf("%032x", e.sessionSeq)
		e.sessions[sid] = true
		e.loginCount++
		e.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: sid, Path: "/", HttpOnly: true})
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		return
	}
	e.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "deleted", Path: "/", HttpOnly: true, MaxAge: -1})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<html><head><title>Login</title></head><body>Login failed</body></html>")
}

func (e *Emulator) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("JSESSIONID"); err == nil {
		e.mu.Lock()
		if e.sessions[c.Value] {
			delete(e.sessions, c.Value)
			e.logoutCount++
		}
		e.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "deleted", Path: "/", HttpOnly: true, MaxAge: -1})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<html><head><title>Login</title></head><body>Logged out</body></html>")
}

func (e *Emulator) authed(r *http.Request) bool {
	c, err := r.Cookie("JSESSIONID")
	if err != nil || c.Value == "" || c.Value == "deleted" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sessions[c.Value]
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (e *Emulator) timeoutResponse(w http.ResponseWriter) {
	writeJSON(w, map[string]any{
		"success": true, "timeout": true, "version": "1.00", "mode": "accessPoint",
		"status": -1, "ip": "192.168.1.33", "username": e.cfg.Username,
		"firstLogin": false, "devInfo": e.cfg.Model,
	})
}

func (e *Emulator) handleSysmod(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !e.authed(r) {
		e.timeoutResponse(w)
		return
	}
	multi := 0
	if e.cfg.MultiRadio {
		multi = 1
	}
	writeJSON(w, map[string]any{
		"success": true, "timeout": "false", "error": 0,
		"data": map[string]any{
			"multiRadio": multi, "wlanMode": 0, "maxSta": 100, "radioMode2G": 52,
			"radioMode5G": map[bool]int{true: 52, false: 0}[e.cfg.MultiRadio], "supportWpa3": 0,
			"support_cbc": 0, "factoryStatus": false, "support_repeater": 1, "support_channelLimit": 0,
		},
	})
}

func (e *Emulator) handleStatusDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !e.authed(r) {
		e.timeoutResponse(w)
		return
	}
	if r.URL.Query().Get("operation") != "" && r.URL.Query().Get("operation") != "read" && r.URL.Query().Get("operation") != "load" {
		http.Error(w, "bad operation", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{
		"error": 0, "success": true, "timeout": "false",
		"data": map[string]any{
			"deviceName": e.cfg.DeviceName, "deviceModel": e.cfg.Model,
			"firmwareVersion": e.cfg.FirmwareVersion, "hardwareVersion": e.cfg.HardwareVersion,
			"mac": e.cfg.MAC, "ip": e.cfg.IP, "subnetMask": "255.255.255.0",
			"lan_port_list": []map[string]any{{"status": "100Mbps - FD", "name": "LAN Port"}},
			"time":          "2023-01-01 01:30:55", "uptime": "0 days 01:30:57", "cpu": 2, "memory": 62,
		},
	})
}

func (e *Emulator) handleWirelessBasic(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if !e.authed(r) || r.FormValue("operation") != "read" {
		e.timeoutResponse(w)
		return
	}
	rid, err := strconv.Atoi(strings.TrimSpace(r.FormValue("radioID")))
	if err != nil {
		http.Error(w, "bad radioID", http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	radio := e.radios[rid]
	status := "off"
	if radio != nil {
		status = radio.Status
	}
	e.mu.Unlock()
	if radio == nil {
		writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 1, "data": map[string]any{}})
		return
	}
	writeJSON(w, map[string]any{
		"success": true, "timeout": false, "error": 0,
		"data": map[string]any{
			"status": status, "wirelessmode": 4, "chwidth": 4, "channel": 0,
			"txpower": 22, "regionCode": 841, "radioID": rid, "minPower": 4,
		},
	})
}

func ssidRowJSON(s SSID) map[string]any {
	if s.WPAVersion == 0 {
		s.WPAVersion = 3
	}
	if s.WPACipher == 0 {
		s.WPACipher = 3
	}
	return map[string]any{
		"ssidname": s.SSIDName, "vlanid": 0, "ssidbcast": s.SSIDBcast, "guest": s.Guest,
		"portal": 0, "key": s.Key, "limit": s.Limit, "limit_download": s.LimitDownload,
		"limit_download_unit": s.LimitDownloadUnit, "limit_upload": s.LimitUpload,
		"limit_upload_unit": s.LimitUploadUnit, "securityMode": s.SecurityMode,
		"psk_version": s.PSKVersion, "psk_cipher": s.PSKCipher, "psk_key": s.PSKKey,
		"psk_key_update": 0, "wpa_version": s.WPAVersion, "wpa_cipher": s.WPACipher,
		"server": "0.0.0.0", "port": 0, "wpa_key": "", "wpa_key_update": 0,
		"acct_enable": 0, "acct_server": "0.0.0.0", "acct_port": 0, "acct_key": "",
		"acct_update_enable": 0, "acct_update_interval": 600,
	}
}

func (e *Emulator) handleWirelessSSIDs(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if !e.authed(r) || (r.Header.Get("X-Requested-With") == "" && r.Header.Get("Referer") == "") {
		e.timeoutResponse(w)
		return
	}
	op := r.FormValue("operation")
	rid, err := strconv.Atoi(strings.TrimSpace(r.FormValue("radioID")))
	if err != nil {
		http.Error(w, "bad radioID", http.StatusBadRequest)
		return
	}
	switch op {
	case "load":
		e.mu.Lock()
		radio := e.radios[rid]
		var rows []map[string]any
		if radio != nil {
			for _, s := range radio.SSIDs {
				rows = append(rows, ssidRowJSON(s))
			}
		}
		e.loadCalls++
		e.mu.Unlock()
		if radio == nil {
			writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 1, "data": []any{}})
			return
		}
		writeJSON(w, map[string]any{
			"success": true, "timeout": false, "error": 0, "data": rows,
			"others": map[string]any{"max_rules": 8},
		})
	case "update":
		e.handleSSIDUpdate(w, r, rid)
	default:
		writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 1})
	}
}

func (e *Emulator) handleSSIDUpdate(w http.ResponseWriter, r *http.Request, rid int) {
	index, err1 := strconv.Atoi(strings.TrimSpace(r.FormValue("index")))
	key := strings.TrimSpace(r.FormValue("key"))
	oldJSON := r.FormValue("old")
	newJSON := r.FormValue("new")
	var oldRow, newFields map[string]any
	if err1 != nil || key == "" || json.Unmarshal([]byte(oldJSON), &oldRow) != nil || json.Unmarshal([]byte(newJSON), &newFields) != nil {
		writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 1})
		return
	}
	allowed := map[string]bool{
		"ssidname": true, "ssidbcast": true, "securityMode": true, "radioID": true,
		"psk_version": true, "psk_cipher": true, "psk_key": true, "psk_key_update": true,
		"wpa_version": true, "guest": true, "limit": true, "limit_download": true,
		"limit_download_unit": true, "limit_upload": true, "limit_upload_unit": true,
	}
	for k := range newFields {
		if !allowed[k] {
			writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 2, "data": "unexpected field " + k})
			return
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	radio := e.radios[rid]
	if radio == nil || index < 0 || index >= len(radio.SSIDs) {
		writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 3})
		return
	}
	row := &radio.SSIDs[index]
	if strconv.Itoa(row.Key) != key || fmt.Sprint(oldRow["key"]) != key {
		writeJSON(w, map[string]any{"success": false, "timeout": false, "error": 4})
		return
	}
	if v, ok := newFields["ssidname"]; ok {
		row.SSIDName = fmt.Sprint(v)
	}
	if v, ok := newFields["ssidbcast"]; ok {
		row.SSIDBcast, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["securityMode"]; ok {
		row.SecurityMode, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["psk_version"]; ok {
		row.PSKVersion, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["psk_cipher"]; ok {
		row.PSKCipher, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["psk_key"]; ok {
		row.PSKKey = fmt.Sprint(v)
	}
	if v, ok := newFields["wpa_version"]; ok {
		row.WPAVersion, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["guest"]; ok {
		row.Guest, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["limit"]; ok {
		sv := fmt.Sprint(v)
		row.Limit = sv != "" && sv != "0" && !strings.EqualFold(sv, "false")
	}
	if v, ok := newFields["limit_download"]; ok {
		row.LimitDownload, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["limit_download_unit"]; ok {
		row.LimitDownloadUnit, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["limit_upload"]; ok {
		row.LimitUpload, _ = strconv.Atoi(fmt.Sprint(v))
	}
	if v, ok := newFields["limit_upload_unit"]; ok {
		row.LimitUploadUnit, _ = strconv.Atoi(fmt.Sprint(v))
	}
	e.updateCalls++
	e.lastUpdate = &UpdateRecord{RadioID: rid, Index: index, Key: key, OldJSON: oldJSON, NewJSON: newJSON, NewFields: newFields}
	writeJSON(w, map[string]any{"success": true, "timeout": false, "error": 0})
}
