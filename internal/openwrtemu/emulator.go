// Package openwrtemu implements a small in-process OpenWrt LuCI/ubus emulator
// used to test the OpenWrt driver without physical hardware. It supports the
// modern LuCI login form, ubus JSON-RPC system.board and luci-rpc methods, and
// the rpcd uci get/set/revert/apply/confirm workflow for the wireless config.
package openwrtemu

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// RadioConfig describes one UCI wifi-device section.
type RadioConfig struct {
	Name     string
	Band     string // "2g", "5g", "6g"
	Channel  string
	HTMode   string
	Path     string
	Disabled bool
}

// InterfaceConfig describes one UCI wifi-iface section.
type InterfaceConfig struct {
	Name       string
	Device     string
	Mode       string // "ap", "sta", ...
	Network    string
	SSID       string
	Encryption string
	Key        string
	Disabled   bool
	Hidden     bool
}

// Config describes an emulated OpenWrt router.
type Config struct {
	Username   string
	Password   string
	Model      string
	BoardName  string
	System     string
	Hostname   string
	Firmware   string // release.description
	Radios     []RadioConfig
	Interfaces []InterfaceConfig
}

// DefaultConfig returns a synthetic COMFAST CF-E314N v2 running OpenWrt LuCI.
func DefaultConfig() Config {
	return Config{
		Username:  "root",
		Password:  "routerpw",
		Model:     "COMFAST CF-E314N v2",
		BoardName: "comfast,cf-e314n-v2",
		System:    "Qualcomm Atheros QCA9533 ver 2 rev 0",
		Hostname:  "OpenWrt",
		Firmware:  "OpenWrt 25.12.0 r32713-test",
		Radios: []RadioConfig{{
			Name: "radio0", Band: "2g", Channel: "9", HTMode: "HT20", Path: "platform/ahb/18100000.wmac",
		}},
		Interfaces: []InterfaceConfig{
			{Name: "default_radio0", Device: "radio0", Mode: "ap", Network: "lan", SSID: "OpenWrt", Encryption: "none", Disabled: true},
			{Name: "wifinet1", Device: "radio0", Mode: "ap", Network: "lan", SSID: "TestWiFi", Encryption: "psk2+ccmp", Key: "firstwifi"},
			{Name: "wifinet2", Device: "radio0", Mode: "ap", Network: "lan", SSID: "TestGuest", Encryption: "psk2+ccmp", Key: "guestwifi"},
		},
	}
}

type uciSection struct {
	Type   string
	Fields map[string]string
}

type emuSession struct {
	delta       map[string]map[string]string
	applyActive bool
}

// State is a snapshot of committed emulator state and call counters.
type State struct {
	Sections     map[string]map[string]string
	SetCalls     int
	ApplyCalls   int
	ConfirmCalls int
	LoginCount   int
	LogoutCount  int
}

// Emulator is an in-memory OpenWrt LuCI/ubus HTTP server.
type Emulator struct {
	cfg Config

	mu         sync.Mutex
	order      []string
	sections   map[string]*uciSection
	sessions   map[string]*emuSession
	sessionSeq int
	setCalls   int
	applyCalls int
	confirm    int
	login      int
	logout     int
}

// New validates cfg and creates an emulator.
func New(cfg Config) (*Emulator, error) {
	if cfg.Username == "" || cfg.Password == "" {
		return nil, fmt.Errorf("openwrtemu: username and password are required")
	}
	if len(cfg.Radios) == 0 {
		return nil, fmt.Errorf("openwrtemu: at least one radio is required")
	}
	if cfg.Firmware == "" {
		cfg.Firmware = "OpenWrt 25.12.0 r32713-test"
	}
	if cfg.Model == "" {
		cfg.Model = "COMFAST CF-E314N v2"
	}
	if cfg.BoardName == "" {
		cfg.BoardName = "comfast,cf-e314n-v2"
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "OpenWrt"
	}
	if cfg.System == "" {
		cfg.System = "Qualcomm Atheros QCA9533 ver 2 rev 0"
	}
	e := &Emulator{
		cfg:      cfg,
		sections: make(map[string]*uciSection),
		sessions: make(map[string]*emuSession),
	}
	radioNames := make(map[string]bool, len(cfg.Radios))
	for _, r := range cfg.Radios {
		if r.Name == "" {
			return nil, fmt.Errorf("openwrtemu: radio name is required")
		}
		if radioNames[r.Name] {
			return nil, fmt.Errorf("openwrtemu: duplicate radio %q", r.Name)
		}
		radioNames[r.Name] = true
		fields := map[string]string{
			"type": "mac80211", "band": r.Band, "channel": r.Channel, "htmode": r.HTMode,
			"path": r.Path, "cell_density": "0", "txpower": "25",
		}
		if r.Disabled {
			fields["disabled"] = "1"
		}
		e.addSection(r.Name, "wifi-device", fields)
	}
	for _, in := range cfg.Interfaces {
		if in.Name == "" {
			return nil, fmt.Errorf("openwrtemu: interface name is required")
		}
		if !radioNames[in.Device] {
			return nil, fmt.Errorf("openwrtemu: interface %s references unknown radio %s", in.Name, in.Device)
		}
		mode := in.Mode
		if mode == "" {
			mode = "ap"
		}
		enc := in.Encryption
		if enc == "" {
			enc = "none"
		}
		fields := map[string]string{
			"device": in.Device, "mode": mode, "network": in.Network,
			"ssid": in.SSID, "encryption": enc,
		}
		if in.Key != "" {
			fields["key"] = in.Key
		}
		if in.Disabled {
			fields["disabled"] = "1"
		}
		if in.Hidden {
			fields["hidden"] = "1"
		}
		e.addSection(in.Name, "wifi-iface", fields)
	}
	return e, nil
}

func (e *Emulator) addSection(name, typ string, fields map[string]string) {
	if fields == nil {
		fields = map[string]string{}
	}
	e.order = append(e.order, name)
	e.sections[name] = &uciSection{Type: typ, Fields: cloneFields(fields)}
}

func cloneFields(src map[string]string) map[string]string {
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneSections(src map[string]*uciSection) map[string]*uciSection {
	out := make(map[string]*uciSection, len(src))
	for name, sec := range src {
		out[name] = &uciSection{Type: sec.Type, Fields: cloneFields(sec.Fields)}
	}
	return out
}

// State returns a copy of the committed UCI wireless sections and call counters.
func (e *Emulator) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	sections := make(map[string]map[string]string, len(e.sections))
	for name, sec := range e.sections {
		sections[name] = cloneFields(sec.Fields)
	}
	return State{
		Sections: sections, SetCalls: e.setCalls, ApplyCalls: e.applyCalls,
		ConfirmCalls: e.confirm, LoginCount: e.login, LogoutCount: e.logout,
	}
}

// Handler returns the emulator HTTP handler.
func (e *Emulator) Handler() http.Handler {
	return http.HandlerFunc(e.serveHTTP)
}

func (e *Emulator) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/cgi-bin/luci/":
		e.handleLogin(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/cgi-bin/luci/admin/logout":
		e.handleLogout(w, r)
	case r.Method == http.MethodPost && (r.URL.Path == "/ubus/" || r.URL.Path == "/ubus"):
		e.handleUbus(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (e *Emulator) handleLogin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := r.FormValue("luci_username")
	pass := r.FormValue("luci_password")
	e.mu.Lock()
	if user != e.cfg.Username || pass != e.cfg.Password {
		e.mu.Unlock()
		w.Header().Set("Content-Type", "text/html;charset=UTF-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html><body>Invalid username or password</body></html>")
		return
	}
	e.sessionSeq++
	sid := fmt.Sprintf("%032x", e.sessionSeq)
	e.sessions[sid] = &emuSession{delta: map[string]map[string]string{}}
	e.login++
	e.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "sysauth_http", Value: sid, Path: "/cgi-bin/luci/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	w.Header().Set("Location", "/cgi-bin/luci/")
	w.WriteHeader(http.StatusFound)
}

func (e *Emulator) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sysauth_http"); err == nil {
		e.mu.Lock()
		if _, ok := e.sessions[c.Value]; ok {
			delete(e.sessions, c.Value)
			e.logout++
		}
		e.mu.Unlock()
	}
	w.Header().Set("Location", "/cgi-bin/luci/")
	w.WriteHeader(http.StatusFound)
}

type rpcRequest struct {
	JSONRPC string            `json:"jsonrpc"`
	ID      json.RawMessage   `json:"id"`
	Method  string            `json:"method"`
	Params  []json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  []any           `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, code int, payload any) {
	if len(id) == 0 {
		id = json.RawMessage("1")
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: id}
	if payload == nil {
		resp.Result = []any{code}
	} else {
		resp.Result = []any{code, payload}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("1")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message},
	})
}

func (e *Emulator) handleUbus(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeRPCError(w, nil, -32700, "Parse error")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPCError(w, nil, -32700, "Parse error")
		return
	}
	if req.Method != "call" || len(req.Params) < 4 {
		writeRPC(w, req.ID, 3, nil)
		return
	}
	var sid, object, method string
	if json.Unmarshal(req.Params[0], &sid) != nil || json.Unmarshal(req.Params[1], &object) != nil || json.Unmarshal(req.Params[2], &method) != nil {
		writeRPC(w, req.ID, 2, nil)
		return
	}
	paramRaw := req.Params[3]

	e.mu.Lock()
	sess, ok := e.sessions[sid]
	if !ok {
		e.mu.Unlock()
		writeRPCError(w, req.ID, -32002, "Access denied")
		return
	}
	e.handleUbusLocked(w, req.ID, sess, object, method, paramRaw)
	e.mu.Unlock()
}

// handleUbusLocked dispatches one authenticated ubus call. The caller holds
// e.mu while this runs so state and session deltas are serialized.
func (e *Emulator) handleUbusLocked(w http.ResponseWriter, id json.RawMessage, sess *emuSession, object, method string, paramRaw json.RawMessage) {
	switch object + "." + method {
	case "system.board":
		writeRPCLocked(w, id, 0, map[string]any{
			"kernel": "6.12.71", "hostname": e.cfg.Hostname, "system": e.cfg.System,
			"model": e.cfg.Model, "board_name": e.cfg.BoardName,
			"release": map[string]any{
				"distribution": "OpenWrt", "version": "25.12.0", "revision": "r32713-test",
				"description": e.cfg.Firmware, "target": "ath79/generic",
			},
		})
	case "uci.get":
		var p struct {
			Config string `json:"config"`
		}
		_ = json.Unmarshal(paramRaw, &p)
		if p.Config != "wireless" {
			writeRPCLocked(w, id, 4, nil)
			return
		}
		writeRPCLocked(w, id, 0, map[string]any{"values": e.valuesLocked(sess)})
	case "uci.set":
		var p struct {
			Config  string         `json:"config"`
			Section string         `json:"section"`
			Values  map[string]any `json:"values"`
		}
		_ = json.Unmarshal(paramRaw, &p)
		if p.Config != "wireless" || p.Section == "" {
			writeRPCLocked(w, id, 2, nil)
			return
		}
		if _, ok := e.sections[p.Section]; !ok {
			writeRPCLocked(w, id, 4, nil)
			return
		}
		if sess.delta[p.Section] == nil {
			sess.delta[p.Section] = map[string]string{}
		}
		for k, v := range p.Values {
			sess.delta[p.Section][k] = scalarString(v)
		}
		e.setCalls++
		writeRPCLocked(w, id, 0, nil)
	case "uci.revert":
		sess.delta = map[string]map[string]string{}
		writeRPCLocked(w, id, 0, nil)
	case "uci.apply":
		var p struct {
			Rollback bool `json:"rollback"`
			Timeout  int  `json:"timeout"`
		}
		_ = json.Unmarshal(paramRaw, &p)
		for section, fields := range sess.delta {
			sec, ok := e.sections[section]
			if !ok {
				writeRPCLocked(w, id, 4, nil)
				return
			}
			for k, v := range fields {
				sec.Fields[k] = v
			}
		}
		sess.delta = map[string]map[string]string{}
		sess.applyActive = p.Rollback
		e.applyCalls++
		writeRPCLocked(w, id, 0, nil)
	case "uci.confirm":
		if !sess.applyActive {
			writeRPCLocked(w, id, 5, nil)
			return
		}
		sess.applyActive = false
		e.confirm++
		writeRPCLocked(w, id, 0, nil)
	case "luci-rpc.getWirelessDevices":
		writeRPCLocked(w, id, 0, e.wirelessDevicesLocked())
	default:
		writeRPCLocked(w, id, 3, nil)
	}
}

// writeRPCLocked encodes a JSON-RPC response without touching e.mu; the caller
// holds e.mu to keep the emulator state serialized.
func writeRPCLocked(w http.ResponseWriter, id json.RawMessage, code int, payload any) {
	if len(id) == 0 {
		id = json.RawMessage("1")
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: id}
	if payload == nil {
		resp.Result = []any{code}
	} else {
		resp.Result = []any{code, payload}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "1"
		}
		return "0"
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return fmt.Sprint(x)
	}
}

func (e *Emulator) valuesLocked(sess *emuSession) map[string]map[string]any {
	values := make(map[string]map[string]any, len(e.order))
	for idx, name := range e.order {
		sec := e.sections[name]
		item := map[string]any{
			".anonymous": false,
			".type":      sec.Type,
			".name":      name,
			".index":     idx,
		}
		for k, v := range sec.Fields {
			item[k] = v
		}
		if delta := sess.delta[name]; delta != nil {
			for k, v := range delta {
				item[k] = v
			}
		}
		values[name] = item
	}
	return values
}

func (e *Emulator) wirelessDevicesLocked() map[string]any {
	radios := map[string]any{}
	radioIdx := 0
	for _, name := range e.order {
		sec := e.sections[name]
		if sec.Type != "wifi-device" {
			continue
		}
		idx := 0
		interfaces := []map[string]any{}
		for _, iname := range e.order {
			isec := e.sections[iname]
			if isec.Type != "wifi-iface" || isec.Fields["device"] != name {
				continue
			}
			ifname := ""
			if !truthy(isec.Fields["disabled"]) && !truthy(sec.Fields["disabled"]) {
				ifname = fmt.Sprintf("phy%d-ap%d", radioIdx, idx)
				idx++
			}
			interfaces = append(interfaces, map[string]any{
				"section": iname, "ifname": ifname,
				"config": map[string]any{
					"device": name, "mode": isec.Fields["mode"], "ssid": isec.Fields["ssid"],
					"encryption": isec.Fields["encryption"], "key": isec.Fields["key"],
				},
			})
		}
		radios[name] = map[string]any{
			"up": true, "pending": false, "autostart": true,
			"disabled":   truthy(sec.Fields["disabled"]),
			"interfaces": interfaces,
		}
		radioIdx++
	}
	return radios
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	}
	return false
}
