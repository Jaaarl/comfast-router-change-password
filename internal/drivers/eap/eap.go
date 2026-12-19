// Package eap implements a driver for standalone TP-Link EAP access points
// using the legacy /data/*.json web API (for example EAP110-Outdoor).
//
// The standalone web UI logs in with an uppercase MD5 of the admin password
// and a JSESSIONID cookie, then reads/writes SSID settings as form-encoded
// JSON strings through /data/wireless.ssids.json.
package eap

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"wifirotate/internal/driver"
)

const (
	DriverID        = "tplink-eap"
	maxBody         = 2 << 20
	browserUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	wirelessReferer = "/pages/userrpm/wirelessSettings_access.html"
	deviceReferer   = "/pages/userrpm/status.device.html"
)

type Driver struct{}

func New() *Driver { return &Driver{} }

func (d *Driver) ID() string { return DriverID }

func (d *Driver) Name() string { return "TP-Link EAP (standalone)" }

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
		return "", errors.New("enter a valid router URL such as http://192.168.0.210")
	}
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func (d *Driver) Open(ctx context.Context, baseURL string, creds driver.Credentials) (driver.Session, error) {
	base, err := normalizeRoot(baseURL)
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
		base:      base,
		username:  creds.Username,
		password:  creds.Password,
		transport: tr,
		client: &http.Client{
			Transport: tr,
			Timeout:   20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if err := s.login(ctx); err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	if _, err := s.getDevice(ctx); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Close(closeCtx)
		cancel()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("TP-Link EAP login succeeded, but device info could not be read: %w", err)
	}
	return s, nil
}

type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	s := strings.Trim(strings.TrimSpace(string(data)), `"`)
	switch strings.ToLower(s) {
	case "true", "1", "yes", "on":
		*b = true
	case "false", "0", "no", "off", "", "null":
		*b = false
	default:
		return fmt.Errorf("unexpected boolean value %q", s)
	}
	return nil
}

type envelope struct {
	Success flexBool        `json:"success"`
	Timeout flexBool        `json:"timeout"`
	Error   int             `json:"error"`
	Data    json.RawMessage `json:"data"`
}

type session struct {
	base      string
	username  string
	password  string
	sid       string
	client    *http.Client
	transport *http.Transport
	device    *eapDevice
	sysmod    *eapSysmod
}

type eapDevice struct {
	DeviceName      string `json:"deviceName"`
	DeviceModel     string `json:"deviceModel"`
	FirmwareVersion string `json:"firmwareVersion"`
	HardwareVersion string `json:"hardwareVersion"`
	MAC             string `json:"mac"`
	IP              string `json:"ip"`
}

type eapSysmod struct {
	MultiRadio  int `json:"multiRadio"`
	RadioMode5G int `json:"radioMode5G"`
	WlanMode    int `json:"wlanMode"`
}

type eapBasic struct {
	Status   string `json:"status"`
	RadioID  int    `json:"radioID"`
	TxPower  int    `json:"txpower"`
	Region   int    `json:"regionCode"`
	MinPower int    `json:"minPower"`
}

func md5Upper(s string) string {
	sum := md5.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func (s *session) login(ctx context.Context) error {
	form := encodeFormPairs([]formPair{
		{key: "username", value: s.username},
		{key: "password", value: md5Upper(s.password)},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/", strings.NewReader(form))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", s.base+"/")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach router: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	var sid string
	for _, c := range resp.Cookies() {
		if c.Name == "JSESSIONID" && c.Value != "" && c.Value != "deleted" {
			sid = c.Value
			break
		}
	}
	if sid == "" {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return errors.New("login failed: incorrect TP-Link EAP username or password")
		}
		if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500 {
			return fmt.Errorf("TP-Link EAP login failed: router returned HTTP %d (busy or unavailable)", resp.StatusCode)
		}
		return errors.New("login failed: incorrect TP-Link EAP username or password")
	}
	s.sid = sid
	return nil
}

type formPair struct{ key, value string }

func encodeFormPairs(pairs []formPair) string {
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = url.QueryEscape(p.key) + "=" + url.QueryEscape(p.value)
	}
	return strings.Join(parts, "&")
}

func (s *session) request(ctx context.Context, method, path string, query url.Values, body, referer string) (json.RawMessage, error) {
	if s.sid == "" {
		return nil, errors.New("not logged in")
	}
	u := s.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if method == http.MethodPost {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Referer", s.base+referer)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	}
	req.AddCookie(&http.Cookie{Name: "JSESSIONID", Value: s.sid})
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("TP-Link EAP request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("TP-Link EAP response could not be read: %w", err)
	}
	if len(raw) > maxBody {
		return nil, errors.New("TP-Link EAP response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("TP-Link EAP %s returned HTTP %d", path, resp.StatusCode)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("TP-Link EAP %s returned an unexpected response", path)
	}
	if bool(env.Timeout) {
		return nil, errors.New("TP-Link EAP session expired or request was rejected (timeout)")
	}
	if !bool(env.Success) {
		return nil, fmt.Errorf("TP-Link EAP %s rejected the request (error %d)", path, env.Error)
	}
	return env.Data, nil
}

func (s *session) Close(ctx context.Context) error {
	defer s.transport.CloseIdleConnections()
	if s.sid != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/logout.html", nil)
		if err == nil {
			req.Header.Set("User-Agent", browserUA)
			req.Header.Set("Referer", s.base+"/")
			req.AddCookie(&http.Cookie{Name: "JSESSIONID", Value: s.sid})
			if resp, err := s.client.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
			}
		}
		s.sid = ""
	}
	return nil
}

func (s *session) getDevice(ctx context.Context) (*eapDevice, error) {
	if s.device != nil {
		return s.device, nil
	}
	raw, err := s.request(ctx, http.MethodGet, "/data/status.device.json",
		url.Values{"operation": {"read"}}, "", deviceReferer)
	if err != nil {
		return nil, err
	}
	var d eapDevice
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, errors.New("TP-Link EAP device info response could not be parsed")
	}
	if strings.TrimSpace(d.DeviceModel) == "" {
		return nil, errors.New("TP-Link EAP device did not report a model")
	}
	s.device = &d
	return s.device, nil
}

func (s *session) getSysmod(ctx context.Context) (*eapSysmod, error) {
	if s.sysmod != nil {
		return s.sysmod, nil
	}
	raw, err := s.request(ctx, http.MethodGet, "/data/sysmod.json", nil, "", "/")
	if err != nil {
		return nil, err
	}
	var sm eapSysmod
	if err := json.Unmarshal(raw, &sm); err != nil {
		return nil, errors.New("TP-Link EAP system mode response could not be parsed")
	}
	s.sysmod = &sm
	return s.sysmod, nil
}

func (s *session) getBasic(ctx context.Context, radioID int) (*eapBasic, error) {
	body := encodeFormPairs([]formPair{
		{key: "operation", value: "read"},
		{key: "radioID", value: strconv.Itoa(radioID)},
	})
	raw, err := s.request(ctx, http.MethodPost, "/data/wireless.basic.json", nil, body, wirelessReferer)
	if err != nil {
		return nil, err
	}
	var b eapBasic
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, errors.New("TP-Link EAP wireless status response could not be parsed")
	}
	return &b, nil
}

type eapRow struct {
	RadioID int
	Index   int
	Key     string
	Fields  map[string]any
	Iface   driver.WiFiInterface
}

type wirelessState struct {
	info       driver.DeviceInfo
	interfaces []driver.WiFiInterface
	rows       []eapRow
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
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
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
	case int:
		return x, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		return n, err == nil
	default:
		return 0, false
	}
}

func scalarBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		l := strings.ToLower(strings.TrimSpace(x))
		return l == "1" || l == "true" || l == "yes" || l == "on"
	default:
		return false
	}
}

func rowString(fields map[string]any, key string) string {
	if fields == nil {
		return ""
	}
	return scalarString(fields[key])
}

func securityLabel(secMode, pskVersion int) string {
	switch secMode {
	case 0:
		return "open"
	case 1:
		return "wep"
	case 2:
		return "wpa-enterprise"
	case 3:
		switch pskVersion {
		case 1:
			return "wpa-psk"
		case 2:
			return "wpa2-psk"
		case 3:
			return "wpa/wpa2-psk"
		case 4:
			return "wpa2/wpa3-psk"
		default:
			return "wpa-personal"
		}
	default:
		return fmt.Sprintf("security-%d", secMode)
	}
}

func radioBand(radioID int) string {
	switch radioID {
	case 0:
		return "2.4 GHz"
	case 1:
		return "5 GHz"
	default:
		return "WiFi"
	}
}

func (s *session) loadSSIDRows(ctx context.Context, radioID int) ([]eapRow, error) {
	body := encodeFormPairs([]formPair{
		{key: "operation", value: "load"},
		{key: "radioID", value: strconv.Itoa(radioID)},
	})
	raw, err := s.request(ctx, http.MethodPost, "/data/wireless.ssids.json", nil, body, wirelessReferer)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var rawRows []json.RawMessage
	if err := json.Unmarshal(raw, &rawRows); err != nil {
		return nil, errors.New("TP-Link EAP wireless SSID response could not be parsed")
	}
	rows := make([]eapRow, 0, len(rawRows))
	for i, rawRow := range rawRows {
		var fields map[string]any
		if err := json.Unmarshal(rawRow, &fields); err != nil {
			return nil, errors.New("TP-Link EAP wireless SSID row could not be parsed")
		}
		key := rowString(fields, "key")
		if key == "" {
			key = strconv.Itoa(i + 1)
		}
		rows = append(rows, eapRow{RadioID: radioID, Index: i, Key: key, Fields: fields})
	}
	return rows, nil
}

func (s *session) readWireless(ctx context.Context) (*wirelessState, error) {
	dev, err := s.getDevice(ctx)
	if err != nil {
		return nil, err
	}
	sm, err := s.getSysmod(ctx)
	if err != nil {
		return nil, err
	}
	radioIDs := []int{0}
	if sm.MultiRadio != 0 || sm.RadioMode5G > 0 {
		radioIDs = append(radioIDs, 1)
	}
	info := driver.DeviceInfo{
		DriverID:  DriverID,
		Vendor:    "TP-Link",
		Model:     strings.TrimSpace(dev.DeviceModel),
		Firmware:  strings.TrimSpace(dev.FirmwareVersion),
		Board:     strings.TrimSpace(dev.HardwareVersion),
		LANIP:     strings.TrimSpace(dev.IP),
		WorkMode:  "accessPoint",
		ModeLabel: "Access Point",
		Combined:  false,
	}
	st := &wirelessState{info: info}
	for _, rid := range radioIDs {
		basic, err := s.getBasic(ctx, rid)
		if err != nil {
			return nil, err
		}
		rows, err := s.loadSSIDRows(ctx, rid)
		if err != nil {
			return nil, err
		}
		radioOn := strings.EqualFold(strings.TrimSpace(basic.Status), "on")
		for i := range rows {
			row := &rows[i]
			ssid := rowString(row.Fields, "ssidname")
			encKey := rowString(row.Fields, "psk_key")
			secMode, _ := scalarInt(row.Fields["securityMode"])
			pskVer, _ := scalarInt(row.Fields["psk_version"])
			enabled := radioOn && ssid != ""
			bcast, hasBcast := scalarInt(row.Fields["ssidbcast"])
			hidden := hasBcast && bcast == 0
			id := fmt.Sprintf("radio%d-ssid%s", rid, row.Key)
			iface := driver.WiFiInterface{
				ID:           id,
				Radio:        fmt.Sprintf("radio%d", rid),
				Band:         radioBand(rid),
				SSID:         ssid,
				Enabled:      enabled,
				Hidden:       hidden,
				Security:     securityLabel(secMode, pskVer),
				Role:         "ap",
				CanChangeKey: enabled && secMode == 3 && encKey != "",
				CurrentKey:   encKey,
			}
			row.Iface = iface
			st.interfaces = append(st.interfaces, iface)
			st.rows = append(st.rows, *row)
		}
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
	return driver.Snapshot{Info: st.info, Interfaces: st.interfaces}, nil
}

type eapOldRow struct {
	SSIDName          any `json:"ssidname"`
	VLANID            any `json:"vlanid"`
	SSIDBcast         any `json:"ssidbcast"`
	SecurityMode      any `json:"securityMode"`
	Portal            any `json:"portal"`
	Guest             any `json:"guest"`
	Limit             any `json:"limit"`
	LimitDownload     any `json:"limit_download"`
	LimitDownloadUnit any `json:"limit_download_unit"`
	LimitUpload       any `json:"limit_upload"`
	LimitUploadUnit   any `json:"limit_upload_unit"`
	PSKVersion        any `json:"psk_version"`
	PSKCipher         any `json:"psk_cipher"`
	PSKKey            any `json:"psk_key"`
	PSKKeyUpdate      any `json:"psk_key_update"`
	WPAVersion        any `json:"wpa_version"`
	WPACipher         any `json:"wpa_cipher"`
	Server            any `json:"server"`
	Port              any `json:"port"`
	WPAKey            any `json:"wpa_key"`
	AcctServer        any `json:"acct_server"`
	AcctPort          any `json:"acct_port"`
	AcctKey           any `json:"acct_key"`
	AcctUpdateEnable  any `json:"acct_update_enable"`
	AcctUpdateIntvl   any `json:"acct_update_interval"`
	AcctEnable        any `json:"acct_enable"`
	WPAKeyUpdate      any `json:"wpa_key_update"`
	Key               any `json:"key"`
}

type eapNewForm struct {
	SSIDName          string `json:"ssidname"`
	SSIDBcast         string `json:"ssidbcast"`
	SecurityMode      string `json:"securityMode"`
	RadioID           string `json:"radioID"`
	PSKVersion        string `json:"psk_version"`
	PSKCipher         string `json:"psk_cipher"`
	PSKKey            string `json:"psk_key"`
	PSKKeyUpdate      string `json:"psk_key_update"`
	WPAVersion        string `json:"wpa_version"`
	Guest             string `json:"guest"`
	Limit             string `json:"limit"`
	LimitDownload     string `json:"limit_download,omitempty"`
	LimitDownloadUnit string `json:"limit_download_unit"`
	LimitUpload       string `json:"limit_upload,omitempty"`
	LimitUploadUnit   string `json:"limit_upload_unit"`
}

func buildOldJSON(fields map[string]any) (string, error) {
	old := eapOldRow{
		SSIDName: fields["ssidname"], VLANID: fields["vlanid"], SSIDBcast: fields["ssidbcast"],
		SecurityMode: fields["securityMode"], Portal: fields["portal"], Guest: fields["guest"],
		Limit: fields["limit"], LimitDownload: fields["limit_download"],
		LimitDownloadUnit: fields["limit_download_unit"], LimitUpload: fields["limit_upload"],
		LimitUploadUnit: fields["limit_upload_unit"], PSKVersion: fields["psk_version"],
		PSKCipher: fields["psk_cipher"], PSKKey: fields["psk_key"], PSKKeyUpdate: fields["psk_key_update"],
		WPAVersion: fields["wpa_version"], WPACipher: fields["wpa_cipher"],
		Server: fields["server"], Port: fields["port"], WPAKey: fields["wpa_key"],
		AcctServer: fields["acct_server"], AcctPort: fields["acct_port"], AcctKey: fields["acct_key"],
		AcctUpdateEnable: fields["acct_update_enable"], AcctUpdateIntvl: fields["acct_update_interval"],
		AcctEnable: fields["acct_enable"], WPAKeyUpdate: fields["wpa_key_update"], Key: fields["key"],
	}
	b, err := json.Marshal(old)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func buildNewJSON(fields map[string]any, radioID int, newKey string) (string, error) {
	limitOn := scalarBool(fields["limit"])
	form := eapNewForm{
		SSIDName:          rowString(fields, "ssidname"),
		SSIDBcast:         rowString(fields, "ssidbcast"),
		SecurityMode:      rowString(fields, "securityMode"),
		RadioID:           strconv.Itoa(radioID),
		PSKVersion:        rowString(fields, "psk_version"),
		PSKCipher:         rowString(fields, "psk_cipher"),
		PSKKey:            newKey,
		PSKKeyUpdate:      rowString(fields, "psk_key_update"),
		WPAVersion:        rowString(fields, "wpa_version"),
		Guest:             rowString(fields, "guest"),
		Limit:             "",
		LimitDownloadUnit: rowString(fields, "limit_download_unit"),
		LimitUploadUnit:   rowString(fields, "limit_upload_unit"),
	}
	if limitOn {
		form.Limit = "true"
		form.LimitDownload = rowString(fields, "limit_download")
		form.LimitUpload = rowString(fields, "limit_upload")
	}
	b, err := json.Marshal(form)
	if err != nil {
		return "", err
	}
	return string(b), nil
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

	type pendingUpdate struct {
		row    eapRow
		newKey string
	}
	changes := make([]driver.KeyChange, 0, len(valid))
	var pending []pendingUpdate
	for _, row := range st.rows {
		newKey, ok := valid[row.Iface.ID]
		if !ok {
			continue
		}
		changes = append(changes, driver.KeyChange{
			InterfaceID: row.Iface.ID,
			IfName:      row.Iface.IfName,
			Band:        row.Iface.Band,
			SSID:        row.Iface.SSID,
			OldKey:      row.Iface.CurrentKey,
			NewKey:      newKey,
		})
		if row.Iface.CurrentKey != newKey {
			pending = append(pending, pendingUpdate{row: row, newKey: newKey})
		}
	}
	if len(pending) == 0 {
		return driver.ApplyResult{AlreadyDone: true, Changes: changes}, nil
	}

	for _, upd := range pending {
		oldJSON, err := buildOldJSON(upd.row.Fields)
		if err != nil {
			return driver.ApplyResult{}, fmt.Errorf("could not encode existing SSID settings: %w", err)
		}
		newJSON, err := buildNewJSON(upd.row.Fields, upd.row.RadioID, upd.newKey)
		if err != nil {
			return driver.ApplyResult{}, fmt.Errorf("could not encode SSID update: %w", err)
		}
		body := encodeFormPairs([]formPair{
			{key: "operation", value: "update"},
			{key: "index", value: strconv.Itoa(upd.row.Index)},
			{key: "key", value: upd.row.Key},
			{key: "old", value: oldJSON},
			{key: "new", value: newJSON},
			{key: "radioID", value: strconv.Itoa(upd.row.RadioID)},
		})
		if _, err := s.request(ctx, http.MethodPost, "/data/wireless.ssids.json", nil, body, wirelessReferer); err != nil {
			return driver.ApplyResult{Uncertain: true, Changes: changes},
				fmt.Errorf("%w: TP-Link EAP SSID update failed: %v", driver.ErrOutcomeUnknown, err)
		}
	}
	return driver.ApplyResult{Changes: changes}, nil
}
