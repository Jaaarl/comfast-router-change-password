// Package openwrt implements an OpenWrt LuCI/ubus driver for wireless AP
// configuration and WiFi password changes.
//
// It targets modern OpenWrt releases using the JavaScript LuCI (login form at
// /cgi-bin/luci/ plus /ubus JSON-RPC) and the rpcd uci get/set/apply/confirm
// API. It was verified live against a COMFAST CF-E314N v2 running OpenWrt
// 25.12.0 with multiple AP SSIDs on a single 2.4 GHz radio.
package openwrt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"wifirotate/internal/driver"
)

const (
	DriverID = "openwrt-luci"

	maxBody            = 2 << 20
	uciConfig          = "wireless"
	uciRollbackTimeout = 10
	browserUA          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

type Driver struct{}

func New() *Driver { return &Driver{} }

func (d *Driver) ID() string { return DriverID }

func (d *Driver) Name() string { return "OpenWrt LuCI" }

// normalizeRoot strips a pasted LuCI admin path such as
// http://192.168.1.201/cgi-bin/luci/admin/system/admin back to the router root.
func normalizeRoot(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("device URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", errors.New("enter a valid router URL such as http://192.168.1.201")
	}
	path := u.Path
	if idx := strings.Index(strings.ToLower(path), "/cgi-bin/luci"); idx >= 0 {
		path = strings.TrimRight(path[:idx], "/")
	}
	u.Path = strings.TrimRight(path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func (d *Driver) Open(ctx context.Context, baseURL string, creds driver.Credentials) (driver.Session, error) {
	root, err := normalizeRoot(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(creds.Username) == "" {
		return nil, errors.New("router admin username is required")
	}
	if creds.Password == "" {
		return nil, errors.New("router admin password is required")
	}
	tr := &http.Transport{
		Proxy:               nil, // management traffic must go directly to the LAN device
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	s := &session{
		base:      root,
		username:  creds.Username,
		password:  creds.Password,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if err := s.login(ctx); err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	if err := s.loadBoard(ctx); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Close(closeCtx)
		cancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("OpenWrt login succeeded, but device info could not be read: %w", err)
	}
	return s, nil
}

type boardRelease struct {
	Distribution string `json:"distribution"`
	Version      string `json:"version"`
	Revision     string `json:"revision"`
	Target       string `json:"target"`
	Description  string `json:"description"`
}

type boardPayload struct {
	Kernel    string       `json:"kernel"`
	Hostname  string       `json:"hostname"`
	System    string       `json:"system"`
	Model     string       `json:"model"`
	BoardName string       `json:"board_name"`
	Release   boardRelease `json:"release"`
}

type session struct {
	base      string
	username  string
	password  string
	sid       string
	client    *http.Client
	transport *http.Transport
	board     boardPayload
}

func (s *session) login(ctx context.Context) error {
	form := url.Values{}
	form.Set("luci_username", s.username)
	form.Set("luci_password", s.password)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/cgi-bin/luci/", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", s.base+"/cgi-bin/luci/")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach router: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	var sid string
	for _, c := range resp.Cookies() {
		if c.Name == "sysauth_http" && c.Value != "" {
			sid = c.Value
			break
		}
	}
	if sid == "" {
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return errors.New("login failed: incorrect OpenWrt username or password")
		case resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500:
			return fmt.Errorf("OpenWrt LuCI login failed: router returned HTTP %d (busy or unavailable)", resp.StatusCode)
		default:
			return fmt.Errorf("OpenWrt LuCI login failed: unsupported response (HTTP %d); expected a LuCI session cookie", resp.StatusCode)
		}
	}
	s.sid = sid
	return nil
}

func (s *session) loadBoard(ctx context.Context) error {
	var b boardPayload
	if err := s.call(ctx, "system", "board", map[string]any{}, &b); err != nil {
		return err
	}
	if strings.TrimSpace(b.Model) == "" && strings.TrimSpace(b.Release.Distribution) == "" && strings.TrimSpace(b.System) == "" {
		return errors.New("router did not identify as an OpenWrt system")
	}
	s.board = b
	return nil
}

func ubusStatusText(code int) string {
	switch code {
	case 0:
		return "success"
	case 1:
		return "invalid command"
	case 2:
		return "invalid argument"
	case 3:
		return "method not found"
	case 4:
		return "not found"
	case 5:
		return "no data"
	case 6:
		return "permission denied"
	case 7:
		return "timeout"
	case 8:
		return "not supported"
	case 9:
		return "unknown error"
	case 10:
		return "connection failed"
	default:
		return "error"
	}
}

type ubusError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *session) call(ctx context.Context, object, method string, params any, out any) error {
	if s.sid == "" {
		return errors.New("not logged in")
	}
	if params == nil {
		params = map[string]any{}
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "call",
		"params":  []any{s.sid, object, method, params},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/ubus/", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "sysauth_http", Value: s.sid})
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("OpenWrt ubus request failed: %w", err)
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("OpenWrt ubus response could not be read: %w", err)
	}
	if len(rawBody) > maxBody {
		return errors.New("OpenWrt ubus response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenWrt ubus %s.%s returned HTTP %d", object, method, resp.StatusCode)
	}
	var rpc struct {
		Result []json.RawMessage `json:"result"`
		Error  *ubusError        `json:"error"`
	}
	if err := json.Unmarshal(rawBody, &rpc); err != nil {
		return fmt.Errorf("OpenWrt ubus %s.%s returned unexpected response", object, method)
	}
	if rpc.Error != nil {
		return fmt.Errorf("OpenWrt ubus %s.%s failed: %s", object, method, rpc.Error.Message)
	}
	if len(rpc.Result) == 0 {
		return fmt.Errorf("OpenWrt ubus %s.%s returned an empty result", object, method)
	}
	var status int
	if err := json.Unmarshal(rpc.Result[0], &status); err != nil {
		return fmt.Errorf("OpenWrt ubus %s.%s returned an unexpected status", object, method)
	}
	if status != 0 {
		return fmt.Errorf("OpenWrt ubus %s.%s failed: %s (code %d)", object, method, ubusStatusText(status), status)
	}
	if out != nil && len(rpc.Result) > 1 && len(rpc.Result[1]) > 0 {
		if err := json.Unmarshal(rpc.Result[1], out); err != nil {
			return fmt.Errorf("OpenWrt ubus %s.%s returned an unexpected result: %w", object, method, err)
		}
	}
	return nil
}

func (s *session) Close(ctx context.Context) error {
	defer s.transport.CloseIdleConnections()
	if s.sid != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/cgi-bin/luci/admin/logout", nil)
		if err == nil {
			req.Header.Set("User-Agent", browserUA)
			req.AddCookie(&http.Cookie{Name: "sysauth_http", Value: s.sid})
			if resp, err := s.client.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
			}
		}
		s.sid = ""
	}
	return nil
}

func (s *session) infoFromBoard() driver.DeviceInfo {
	modelFull := strings.TrimSpace(s.board.Model)
	if modelFull == "" {
		modelFull = strings.TrimSpace(s.board.System)
	}
	vendor := "OpenWrt"
	model := modelFull
	fields := strings.Fields(modelFull)
	if len(fields) >= 2 && strings.EqualFold(fields[0], "comfast") {
		vendor = "COMFAST"
		model = strings.Join(fields[1:], " ")
	}
	fw := strings.TrimSpace(s.board.Release.Description)
	if fw == "" {
		fw = strings.TrimSpace(s.board.Release.Version)
	}
	if fw == "" {
		fw = strings.TrimSpace(s.board.Kernel)
	}
	board := strings.TrimSpace(s.board.BoardName)
	if board == "" {
		board = strings.TrimSpace(s.board.System)
	}
	return driver.DeviceInfo{
		DriverID:  DriverID,
		Vendor:    vendor,
		Model:     model,
		Firmware:  fw,
		Board:     board,
		WorkMode:  "openwrt",
		ModeLabel: "Router / AP",
		Combined:  false,
	}
}

type wirelessState struct {
	interfaces []driver.WiFiInterface
	uplinkSSID string
	uplinkKey  string
}

type uciSection struct {
	name     string
	typ      string
	fields   map[string]any
	index    int
	hasIndex bool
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
	case json.Number:
		return x.String()
	case []any:
		if len(x) > 0 {
			return scalarString(x[0])
		}
		return ""
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func scalarInt(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

func fieldString(fields map[string]any, key string) string {
	if fields == nil {
		return ""
	}
	return scalarString(fields[key])
}

func uciBool(v any) bool {
	switch strings.ToLower(strings.TrimSpace(scalarString(v))) {
	case "1", "true", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}

func sortedSections(values map[string]map[string]any) []uciSection {
	out := make([]uciSection, 0, len(values))
	for name, fields := range values {
		item := uciSection{
			name:   name,
			typ:    strings.TrimSpace(scalarString(fields[".type"])),
			fields: fields,
		}
		if idx, ok := scalarInt(fields[".index"]); ok {
			item.index = idx
			item.hasIndex = true
		}
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].hasIndex != out[j].hasIndex {
			return out[i].hasIndex
		}
		if out[i].hasIndex && out[i].index != out[j].index {
			return out[i].index < out[j].index
		}
		return out[i].name < out[j].name
	})
	return out
}

func radioBand(radio map[string]any) string {
	if radio == nil {
		return "WiFi"
	}
	switch strings.ToLower(strings.TrimSpace(fieldString(radio, "band"))) {
	case "2g":
		return "2.4 GHz"
	case "5g":
		return "5 GHz"
	case "6g":
		return "6 GHz"
	}
	hw := strings.ToLower(strings.TrimSpace(fieldString(radio, "hwmode")))
	if strings.Contains(hw, "11a") {
		return "5 GHz"
	}
	if strings.Contains(hw, "11g") || strings.Contains(hw, "11b") {
		return "2.4 GHz"
	}
	if ch, err := strconv.Atoi(strings.TrimSpace(fieldString(radio, "channel"))); err == nil {
		if ch <= 14 {
			return "2.4 GHz"
		}
		return "5 GHz"
	}
	return "WiFi"
}

func isOpenWrtPSK(encryption string) bool {
	enc := strings.ToLower(strings.TrimSpace(encryption))
	if enc == "" || enc == "none" {
		return false
	}
	for _, raw := range strings.Split(enc, "+") {
		token := strings.TrimSpace(raw)
		switch {
		case token == "psk", token == "psk2", token == "psk-mixed",
			token == "sae", token == "sae-mixed", token == "sae-ext",
			strings.HasPrefix(token, "psk-"):
			return true
		}
	}
	return false
}

func openWrtSecurityLabel(encryption string) string {
	enc := strings.ToLower(strings.TrimSpace(encryption))
	if enc == "" || enc == "none" {
		return "open"
	}
	return enc
}

func (s *session) getWirelessUCI(ctx context.Context) (map[string]map[string]any, error) {
	var payload struct {
		Values map[string]map[string]any `json:"values"`
	}
	if err := s.call(ctx, "uci", "get", map[string]any{"config": uciConfig}, &payload); err != nil {
		return nil, err
	}
	if payload.Values == nil {
		return map[string]map[string]any{}, nil
	}
	return payload.Values, nil
}

func (s *session) wirelessIfNames(ctx context.Context) map[string]string {
	type wdInterface struct {
		Section string `json:"section"`
		IfName  string `json:"ifname"`
	}
	type wdRadio struct {
		Interfaces []wdInterface `json:"interfaces"`
	}
	var payload map[string]wdRadio
	out := map[string]string{}
	if err := s.call(ctx, "luci-rpc", "getWirelessDevices", map[string]any{}, &payload); err != nil {
		return out
	}
	for _, radio := range payload {
		for _, iface := range radio.Interfaces {
			if iface.Section != "" && iface.IfName != "" {
				out[iface.Section] = iface.IfName
			}
		}
	}
	return out
}

func (s *session) readWireless(ctx context.Context) (*wirelessState, error) {
	values, err := s.getWirelessUCI(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not read OpenWrt wireless configuration: %w", err)
	}
	entries := sortedSections(values)
	radios := make(map[string]map[string]any)
	for _, e := range entries {
		if e.typ == "wifi-device" {
			radios[e.name] = e.fields
		}
	}
	ifnames := s.wirelessIfNames(ctx)
	st := &wirelessState{}
	for _, e := range entries {
		if e.typ != "wifi-iface" {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(fieldString(e.fields, "mode")))
		dev := strings.TrimSpace(fieldString(e.fields, "device"))
		radio := radios[dev]
		radioDisabled := radio != nil && uciBool(radio["disabled"])
		enabled := !uciBool(e.fields["disabled"]) && !radioDisabled
		ssid := fieldString(e.fields, "ssid")
		enc := fieldString(e.fields, "encryption")
		key := fieldString(e.fields, "key")
		if mode != "ap" {
			if mode == "sta" && enabled && ssid != "" && st.uplinkSSID == "" {
				st.uplinkSSID = ssid
				st.uplinkKey = key
			}
			continue
		}
		iface := driver.WiFiInterface{
			ID:           e.name,
			Radio:        dev,
			Band:         radioBand(radio),
			SSID:         ssid,
			Enabled:      enabled,
			Hidden:       uciBool(e.fields["hidden"]),
			Security:     openWrtSecurityLabel(enc),
			IfName:       ifnames[e.name],
			Role:         "ap",
			CanChangeKey: enabled && ssid != "" && key != "" && isOpenWrtPSK(enc),
			CurrentKey:   key,
		}
		st.interfaces = append(st.interfaces, iface)
	}
	return st, nil
}

func (s *session) Info(ctx context.Context) (driver.DeviceInfo, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return driver.DeviceInfo{}, err
	}
	return snap.Info, nil
}

func (s *session) Snapshot(ctx context.Context) (driver.Snapshot, error) {
	st, err := s.readWireless(ctx)
	if err != nil {
		return driver.Snapshot{}, err
	}
	info := s.infoFromBoard()
	info.UplinkSSID = st.uplinkSSID
	info.UplinkKey = st.uplinkKey
	return driver.Snapshot{Info: info, Interfaces: st.interfaces}, nil
}

func (s *session) confirmApply(ctx context.Context) error {
	deadline := time.Now().Add(8 * time.Second)
	var lastErr error
	for {
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.call(callCtx, "uci", "confirm", map[string]any{}, nil)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil || time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return lastErr
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (s *session) revertStaged() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.call(ctx, "uci", "revert", map[string]any{"config": uciConfig}, nil)
}

func (s *session) ApplyAPKeys(ctx context.Context, keys map[string]string) (driver.ApplyResult, error) {
	if len(keys) == 0 {
		return driver.ApplyResult{}, errors.New("no interfaces requested")
	}
	st, err := s.readWireless(ctx)
	if err != nil {
		return driver.ApplyResult{}, err
	}
	byID := make(map[string]driver.WiFiInterface, len(st.interfaces))
	for _, iface := range st.interfaces {
		byID[iface.ID] = iface
	}
	valid := make(map[string]string, len(keys))
	for id, newKey := range keys {
		iface, ok := byID[id]
		if !ok {
			return driver.ApplyResult{}, fmt.Errorf("interface %q is not a supported wireless interface", id)
		}
		if !iface.CanChangeKey {
			return driver.ApplyResult{}, fmt.Errorf("interface %q is not an enabled password-protected access point", id)
		}
		if err := driver.ValidatePSK(newKey); err != nil {
			return driver.ApplyResult{}, fmt.Errorf("interface %q: %w", id, err)
		}
		valid[id] = newKey
	}

	changes := make([]driver.KeyChange, 0, len(valid))
	var staged []string
	for _, iface := range st.interfaces {
		newKey, ok := valid[iface.ID]
		if !ok {
			continue
		}
		changes = append(changes, driver.KeyChange{
			InterfaceID: iface.ID,
			IfName:      iface.IfName,
			Band:        iface.Band,
			SSID:        iface.SSID,
			OldKey:      iface.CurrentKey,
			NewKey:      newKey,
		})
		if iface.CurrentKey != newKey {
			staged = append(staged, iface.ID)
		}
	}
	if len(staged) == 0 {
		return driver.ApplyResult{AlreadyDone: true, Changes: changes}, nil
	}

	for _, id := range staged {
		params := map[string]any{
			"config":  uciConfig,
			"section": id,
			"values":  map[string]any{"key": valid[id]},
		}
		if err := s.call(ctx, "uci", "set", params, nil); err != nil {
			s.revertStaged()
			return driver.ApplyResult{}, fmt.Errorf("could not stage wireless key update: %w", err)
		}
	}

	if err := s.call(ctx, "uci", "apply", map[string]any{
		"rollback": true,
		"timeout":  uciRollbackTimeout,
	}, nil); err != nil {
		return driver.ApplyResult{Uncertain: true, Changes: changes},
			fmt.Errorf("%w: OpenWrt apply failed: %v", driver.ErrOutcomeUnknown, err)
	}
	if err := s.confirmApply(ctx); err != nil {
		return driver.ApplyResult{Uncertain: true, Changes: changes},
			fmt.Errorf("%w: OpenWrt apply could not be confirmed: %v", driver.ErrOutcomeUnknown, err)
	}
	return driver.ApplyResult{Changes: changes}, nil
}
