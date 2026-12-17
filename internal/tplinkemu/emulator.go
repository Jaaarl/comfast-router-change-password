// Package tplinkemu implements a protocol-level emulator of a TP-Link Archer A6
// V4 running the SU/MER encrypted RPC API used by firmware 1.12/1.13. It
// mirrors the live router protocol (login challenge token, AES key exchange,
// signed encrypted RPC frames and block read/write) so the TP-Link driver can
// be tested without physical hardware.
package tplinkemu

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
)

const (
	suAlphabet = "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW"
	suKey      = "RDpbLfCPsJZ7fiv"

	smartConnectBlock = "54|1,0,0"
	deviceBlock       = "0|1,0,0"
	mbssid2G          = "33|1,1,0"
	mbssid5G          = "33|2,1,0"
	mbssidGuest2G     = "33|1,2,0"
	mbssidGuest5G     = "33|2,2,0"
	mbssidIoT2G       = "33|1,9,0"
	mbssidIoT5G       = "33|2,9,0"
	basic2G           = "32|1,0,0"
	basic5G           = "32|2,0,0"
	challengeChars    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+[]{}<>?,.:;"
)

// Config controls the emulated router. Use DefaultConfig and override fields.
type Config struct {
	Password        string
	Model           string
	ModelVer        string
	HardwareVersion string
	FirmwareVersion string
	SmartConnect    bool
	SSID2G          string
	SSID5G          string
	WiFiPassword2G  string
	WiFiPassword5G  string
	Enable2G        bool
	Enable5G        bool
	// HostMBSSIDBEnabledZero simulates Archer firmware leaving the host
	// MBSSID blocks' bEnabled field at 0 while the host WiFi stays enabled
	// (host enablement comes from bEnable + radio basic bEnabled).
	HostMBSSIDBEnabledZero bool

	// Guest and IoT BSSIDs default to disabled; tests/CLI can enable them and
	// override their synthetic SSIDs/keys.
	Guest2GEnabled bool
	Guest5GEnabled bool
	IoT2GEnabled   bool
	IoT5GEnabled   bool
	GuestSSID2G    string
	GuestSSID5G    string
	GuestKey2G     string
	GuestKey5G     string
	IoTSSID2G      string
	IoTSSID5G      string
	IoTKey2G       string
	IoTKey5G       string
}

// DefaultConfig returns a synthetic Archer A6 V4 with Smart Connect enabled.
// The WiFi values are placeholders for local testing, not real credentials.
func DefaultConfig() Config {
	return Config{
		Password:        "admin",
		Model:           "Archer A6",
		ModelVer:        "4.0",
		HardwareVersion: "Archer A6 4.0",
		FirmwareVersion: "1.13.6 Build 240430 Rel.54880n(5553)",
		SmartConnect:    true,
		SSID2G:          "TestWiFi",
		SSID5G:          "TestWiFi",
		WiFiPassword2G:  "tplinkpassword",
		WiFiPassword5G:  "tplinkpassword",
		Enable2G:        true,
		Enable5G:        true,
		GuestSSID2G:     "TestGuest",
		GuestSSID5G:     "TestGuest_5G",
		GuestKey2G:      "guestpassword",
		GuestKey5G:      "guestpassword",
		IoTSSID2G:       "TestIoT",
		IoTSSID5G:       "TestIoT_5G",
		IoTKey2G:        "iotpassword",
		IoTKey5G:        "iotpassword",
	}
}

// BandState is a decoded view of one host radio for test assertions.
type BandState struct {
	SSID         string
	Key          string
	SecurityType string
	Enabled      bool
	Hidden       bool
}

// State is a decoded snapshot of the emulator for test assertions.
type State struct {
	SmartConnect bool
	Bands        [2]BandState         // host 2.4 GHz / 5 GHz (kept for convenience)
	Slots        map[string]BandState // MBSSID block key ("33|b,slot,0") -> state
	WriteCounts  [2]int
}

type Emulator struct {
	mu           sync.Mutex
	cfg          Config
	rsaKey       *rsa.PrivateKey
	seq          int64
	challengeKey string
	encryptedPwd string
	loggedIn     bool
	aesReady     bool
	aesKey       string
	aesIV        string
	blocks       map[string][]string // block key -> raw field lines (values URL-encoded)
	writeCounts  [2]int
	writeFailure [2]int // simulated HTTP status, 0 = none
}

// New creates an emulator. Empty string fields fall back to defaults.
func New(cfg Config) (*Emulator, error) {
	def := DefaultConfig()
	if cfg.Password == "" {
		cfg.Password = def.Password
	}
	if cfg.Model == "" {
		cfg.Model = def.Model
	}
	if cfg.ModelVer == "" {
		cfg.ModelVer = def.ModelVer
	}
	if cfg.HardwareVersion == "" {
		cfg.HardwareVersion = def.HardwareVersion
	}
	if cfg.FirmwareVersion == "" {
		cfg.FirmwareVersion = def.FirmwareVersion
	}
	if cfg.SSID2G == "" {
		cfg.SSID2G = def.SSID2G
	}
	if cfg.SSID5G == "" {
		if cfg.SmartConnect {
			cfg.SSID5G = cfg.SSID2G
		} else {
			cfg.SSID5G = def.SSID5G
		}
	}
	if cfg.WiFiPassword2G == "" {
		cfg.WiFiPassword2G = def.WiFiPassword2G
	}
	if cfg.WiFiPassword5G == "" {
		cfg.WiFiPassword5G = def.WiFiPassword5G
	}
	if cfg.GuestSSID2G == "" {
		cfg.GuestSSID2G = def.GuestSSID2G
	}
	if cfg.GuestSSID5G == "" {
		cfg.GuestSSID5G = def.GuestSSID5G
	}
	if cfg.GuestKey2G == "" {
		cfg.GuestKey2G = def.GuestKey2G
	}
	if cfg.GuestKey5G == "" {
		cfg.GuestKey5G = def.GuestKey5G
	}
	if cfg.IoTSSID2G == "" {
		cfg.IoTSSID2G = def.IoTSSID2G
	}
	if cfg.IoTSSID5G == "" {
		cfg.IoTSSID5G = def.IoTSSID5G
	}
	if cfg.IoTKey2G == "" {
		cfg.IoTKey2G = def.IoTKey2G
	}
	if cfg.IoTKey5G == "" {
		cfg.IoTKey5G = def.IoTKey5G
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}
	seqBytes := make([]byte, 4)
	if _, err := rand.Read(seqBytes); err != nil {
		return nil, err
	}
	seq := int64(200000000 + (uint32(seqBytes[0])<<24|uint32(seqBytes[1])<<16|uint32(seqBytes[2])<<8|uint32(seqBytes[3]))%800000000)
	e := &Emulator{
		cfg:          cfg,
		rsaKey:       key,
		seq:          seq,
		encryptedPwd: tpEncrypt(cfg.Password, suKey, suAlphabet),
		blocks:       make(map[string][]string),
	}
	if err := e.rotateChallengeLocked(); err != nil {
		return nil, err
	}
	e.initBlocksLocked()
	return e, nil
}

// Handler returns the HTTP handler for the emulated router.
func (e *Emulator) Handler() http.Handler { return http.HandlerFunc(e.serveHTTP) }

// SetWriteFailure makes writes for band 0 (2.4 GHz) or 1 (5 GHz) fail with the
// given HTTP status. Pass 0 to clear.
func (e *Emulator) SetWriteFailure(band, status int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if band >= 0 && band < 2 {
		e.writeFailure[band] = status
	}
}

// State returns a decoded copy of the current emulator state.
func (e *Emulator) State() State {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := State{
		SmartConnect: e.blockFieldLocked(smartConnectBlock, "enable") == "1",
		WriteCounts:  e.writeCounts,
		Slots:        make(map[string]BandState, 6),
	}
	basicForBand := func(band int) string {
		if band == 0 {
			return basic2G
		}
		return basic5G
	}
	for _, entry := range []struct {
		key  string
		band int
	}{
		{mbssid2G, 0}, {mbssid5G, 1},
		{mbssidGuest2G, 0}, {mbssidGuest5G, 1},
		{mbssidIoT2G, 0}, {mbssidIoT5G, 1},
	} {
		radioEnabled := e.blockFieldLocked(basicForBand(entry.band), "bEnabled") == "1"
		slot := BandState{
			SSID:         e.blockFieldLocked(entry.key, "cSsid"),
			Key:          e.blockFieldLocked(entry.key, "cPskSecret"),
			SecurityType: e.blockFieldLocked(entry.key, "SecurityType"),
			Hidden:       e.blockFieldLocked(entry.key, "bBcastSsid") == "0",
			Enabled:      e.blockFieldLocked(entry.key, "bEnable") == "1" && radioEnabled,
		}
		st.Slots[entry.key] = slot
		if entry.key == mbssid2G {
			st.Bands[0] = slot
		}
		if entry.key == mbssid5G {
			st.Bands[1] = slot
		}
	}
	return st
}

// ---- crypto helpers ----

func tpEncrypt(first, second, alphabet string) string {
	t := utf16.Encode([]rune(first))
	r := utf16.Encode([]rune(second))
	alpha := utf16.Encode([]rune(alphabet))
	h, a, p := len(t), len(r), len(alpha)
	c := h
	if a > c {
		c = a
	}
	out := make([]uint16, 0, c)
	for y := 0; y < c; y++ {
		i, s := 187, 187
		switch {
		case h <= y:
			s = int(r[y])
		case a <= y:
			i = int(t[y])
		default:
			i = int(t[y])
			s = int(r[y])
		}
		out = append(out, alpha[(i^s)%p])
	}
	return string(utf16.Decode(out))
}

func encodeValue(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

func decodeValue(s string) string {
	if s == "" || !strings.ContainsRune(s, '%') {
		return s
	}
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

func aesEncryptB64(plain, key, iv string) (string, error) {
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	data := make([]byte, 0, len(plain)+pad)
	data = append(data, plain...)
	for i := 0; i < pad; i++ {
		data = append(data, byte(pad))
	}
	out := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, []byte(iv)).CryptBlocks(out, data)
	return base64.StdEncoding.EncodeToString(out), nil
}

func aesDecryptB64(enc, key, iv string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", err
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return "", errors.New("invalid ciphertext length")
	}
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", err
	}
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, []byte(iv)).CryptBlocks(out, raw)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(out) {
		return "", errors.New("invalid padding")
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return "", errors.New("invalid padding")
		}
	}
	return string(out[:len(out)-pad]), nil
}

func (e *Emulator) decryptRSABlocks(hexStr string) ([]byte, error) {
	blockHex := e.rsaKey.Size() * 2
	if len(hexStr) == 0 || len(hexStr)%blockHex != 0 {
		return nil, errors.New("invalid RSA block length")
	}
	var out []byte
	for pos := 0; pos < len(hexStr); pos += blockHex {
		chunk, err := hex.DecodeString(hexStr[pos : pos+blockHex])
		if err != nil {
			return nil, err
		}
		plain, err := rsa.DecryptPKCS1v15(rand.Reader, e.rsaKey, chunk)
		if err != nil {
			return nil, err
		}
		out = append(out, plain...)
	}
	return out, nil
}

// ---- blocks ----

func fieldKeyOfLine(line string) (string, string) {
	sp := strings.IndexByte(line, ' ')
	name := line
	rest := ""
	if sp >= 0 {
		name = line[:sp]
		rest = line[sp+1:]
	}
	if name == "uKeyLength" || name == "cKeyVal" {
		parts := strings.SplitN(rest, " ", 2)
		v := ""
		if len(parts) == 2 {
			v = parts[1]
		}
		return name + "[" + parts[0] + "]", v
	}
	return name, rest
}

func (e *Emulator) blockFieldLocked(blockKey, fieldKey string) string {
	for _, line := range e.blocks[blockKey] {
		k, raw := fieldKeyOfLine(line)
		if k == fieldKey {
			return decodeValue(raw)
		}
	}
	return ""
}

func (e *Emulator) rotateChallengeLocked() error {
	buf := make([]byte, 32)
	raw := make([]byte, 64)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	for i := range buf {
		buf[i] = challengeChars[int(raw[i])%len(challengeChars)]
	}
	e.challengeKey = string(buf)
	return nil
}

func (e *Emulator) expectedTokenLocked() string {
	return tpEncrypt(e.challengeKey, e.encryptedPwd, suAlphabet)
}

func (e *Emulator) initBlocksLocked() {
	e.blocks[smartConnectBlock] = []string{"enable " + onOff(e.cfg.SmartConnect)}
	e.blocks[deviceBlock] = []string{
		"fullName " + encodeValue("AC1200 MU-MIMO Wi-Fi Router"),
		"facturer TP-Link",
		"modelName " + encodeValue(e.cfg.Model),
		"modelVer " + encodeValue(e.cfg.ModelVer),
		"softVer " + encodeValue(e.cfg.FirmwareVersion),
		"hardVer " + encodeValue(e.cfg.HardwareVersion),
		"specialId 0x5355",
		"countryCode 0x4255",
		"mainVer 0x5a010d06",
		"minorVer 0x1",
		"oemId 0x1",
		"deviceId 0000000000000000000000000000000000000000",
		"facturerType 0",
	}
	e.blocks[mbssid2G] = mbssidBlockLines(e.cfg.SSID2G, e.cfg.WiFiPassword2G, e.cfg.Enable2G)
	e.blocks[mbssid5G] = mbssidBlockLines(e.cfg.SSID5G, e.cfg.WiFiPassword5G, e.cfg.Enable5G)
	e.blocks[mbssidGuest2G] = mbssidBlockLines(e.cfg.GuestSSID2G, e.cfg.GuestKey2G, e.cfg.Guest2GEnabled)
	e.blocks[mbssidGuest5G] = mbssidBlockLines(e.cfg.GuestSSID5G, e.cfg.GuestKey5G, e.cfg.Guest5GEnabled)
	e.blocks[mbssidIoT2G] = mbssidBlockLines(e.cfg.IoTSSID2G, e.cfg.IoTKey2G, e.cfg.IoT2GEnabled)
	e.blocks[mbssidIoT5G] = mbssidBlockLines(e.cfg.IoTSSID5G, e.cfg.IoTKey5G, e.cfg.IoT5GEnabled)
	e.blocks[basic2G] = basicBlockLines(0)
	e.blocks[basic5G] = basicBlockLines(1)
	if !e.cfg.Enable2G {
		e.blocks[basic2G] = replaceField(e.blocks[basic2G], "bEnabled", "bEnabled 0")
	}
	if !e.cfg.Enable5G {
		e.blocks[basic5G] = replaceField(e.blocks[basic5G], "bEnabled", "bEnabled 0")
	}
	if e.cfg.HostMBSSIDBEnabledZero {
		e.blocks[mbssid2G] = replaceField(e.blocks[mbssid2G], "bEnabled", "bEnabled 0")
		e.blocks[mbssid5G] = replaceField(e.blocks[mbssid5G], "bEnabled", "bEnabled 0")
	}
}

func onOff(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func replaceField(lines []string, fieldKey, newLine string) []string {
	for i, line := range lines {
		k, _ := fieldKeyOfLine(line)
		if k == fieldKey {
			lines[i] = newLine
		}
	}
	return lines
}

func mbssidBlockLines(ssid, key string, enabled bool) []string {
	lines := []string{
		"uUnit 0",
		"cSsidPrefix ",
		"uRadiusIp 0.0.0.0",
		"uRadiusGKUpdateIntvl 0",
		"uPskGKUpdateIntvl 0",
	}
	for i := 0; i < 4; i++ {
		lines = append(lines, fmt.Sprintf("uKeyLength %d 0", i), fmt.Sprintf("cKeyVal %d ", i))
	}
	lines = append(lines,
		"uRadiusPort 1812",
		"uKeyType 0",
		"uDefaultKey 1",
		"bEnable "+onOff(enabled),
		"bBcastSsid 1",
		"cSsid "+encodeValue(ssid),
		"bSecurityEnable 1",
		"uAuthType 3",
		"uWEPSecOpt 3",
		"uRadiusSecOpt 3",
		"uPSKSecOpt 2",
		"uRadiusEncryptType 1",
		"uPSKEncryptType 3",
		"cRadiusSecret ",
		"cPskSecret "+encodeValue(key),
		"bSecCheck 0",
		"bEnabled 1",
		"cUsrPIN 71076294",
		"bConfigured 1",
		"bIsLocked 0",
		"bEnRtPIN 1",
		"bWifiBtnRecEnable 1",
		"uVid 0",
		"bMumimo 0",
		"bMwdsEnable 0",
		"bLanAccess 1",
		"SecurityType 2",
		"bApIsolated 0",
		"effectiveTime 0",
		"uMaxUploadSpeed -1",
		"uMaxDownloadSpeed -1",
		"bwCtrlEnable 0",
		"enableBackup 1",
		"bTr069APEnable 0",
		"bTr069SSIDEnable 0",
	)
	return lines
}

func basicBlockLines(band int) []string {
	uBand := "0"
	hwmode := "5"
	mumimo := "0"
	if band == 1 {
		uBand = "1"
		hwmode = "104"
		mumimo = "1"
	}
	return []string{
		"uBand " + uBand,
		"bEnabled 1",
		"uApMode 0",
		"uRegionIndex 0",
		"uChannel 0",
		"uBgnMode " + hwmode,
		"uChannelWidth 0",
		"uRTSThreshold 2346",
		"uFragThreashold 2346",
		"uBeaconInterval 100",
		"uPower 1",
		"uDTIMInterval 1",
		"bWMEEnabled 1",
		"bIsolationEnabled 0",
		"bShortPrmbleDisabled 0",
		"bShortGI 1",
		"uGKUpdateIntvl 0",
		"bBridgeEnabled 0",
		"cBridgedSsid ",
		"cBridgedBssid 00-00-00-00-00-00",
		"uWepIndex 0",
		"uSecurityType 0",
		"cPassWD ",
		"uDetect 0",
		"bLockToAp 0",
		"bLanAccess 0",
		"bGuestIsolated 1",
		"bTurboOn 0",
		"bMumimo " + mumimo,
		"bAtf 0",
		"currentCountryName ",
	}
}

// ---- HTTP protocol ----

func frame(code int, dataLines []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%05d\r\n", code)
	for _, l := range dataLines {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	return b.String()
}

func writePlain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeEncrypted(w http.ResponseWriter, key, iv, plain string) {
	enc, err := aesEncryptB64(plain, key, iv)
	if err != nil {
		http.Error(w, "encrypt failed", http.StatusInternalServerError)
		return
	}
	writePlain(w, http.StatusOK, enc)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func splitLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func errorFrameCode(text string) (int, string, error) {
	idx := strings.IndexByte(text, '\n')
	first := text
	rest := ""
	if idx >= 0 {
		first = text[:idx]
		rest = text[idx+1:]
	}
	code, err := strconv.Atoi(strings.TrimSpace(first))
	if err != nil {
		return 0, "", err
	}
	return code, rest, nil
}

func (e *Emulator) unauthorizedChallenge(w http.ResponseWriter, extraCode string) {
	e.mu.Lock()
	body := frame(7, []string{extraCode, "00000", e.challengeKey, suAlphabet, "00000"})
	e.mu.Unlock()
	writePlain(w, http.StatusUnauthorized, body)
}

func (e *Emulator) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	bodyRaw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	body := string(bodyRaw)
	q := r.URL.Query()
	code, _ := strconv.Atoi(q.Get("code"))
	id := q.Get("id")
	asyn := q.Get("asyn")

	switch code {
	case 2:
		if strings.TrimSpace(body) == "loginCheck" {
			e.handleLoginCheck(w, id, "00004")
			return
		}
		e.handleEncryptedRPC(w, id, code, body)
	case 7:
		if asyn == "1" {
			e.handleLoginCheck(w, id, "00003")
		} else {
			e.handleLogin(w, id)
		}
	case 16:
		e.handleGDPR(w, id, body)
	case 1, 11:
		e.handleEncryptedRPC(w, id, code, body)
	default:
		writePlain(w, http.StatusForbidden, "")
	}
}

func (e *Emulator) validTokenLocked(id string) bool {
	return id != "" && subtle.ConstantTimeCompare([]byte(id), []byte(e.expectedTokenLocked())) == 1
}

func (e *Emulator) handleLoginCheck(w http.ResponseWriter, id, challengeExtra string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if id != "" && e.validTokenLocked(id) && e.loggedIn {
		writePlain(w, http.StatusOK, frame(0, nil))
		return
	}
	body := frame(7, []string{challengeExtra, "00000", e.challengeKey, suAlphabet, "00000"})
	writePlain(w, http.StatusUnauthorized, body)
}

func (e *Emulator) handleLogin(w http.ResponseWriter, id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.validTokenLocked(id) {
		body := frame(7, []string{"00003", "00001", e.challengeKey, suAlphabet, "00000"})
		writePlain(w, http.StatusUnauthorized, body)
		return
	}
	e.loggedIn = true
	e.aesReady = false
	writePlain(w, http.StatusOK, frame(0, nil))
}

func (e *Emulator) handleGDPR(w http.ResponseWriter, id, body string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if body == "get" {
		ee := fmt.Sprintf("%X", e.rsaKey.PublicKey.E)
		nn := fmt.Sprintf("%X", e.rsaKey.PublicKey.N)
		writePlain(w, http.StatusOK, frame(0, []string{ee, nn, strconv.FormatInt(e.seq, 10)}))
		return
	}
	if strings.HasPrefix(body, "set ") {
		if !e.validTokenLocked(id) || !e.loggedIn {
			writePlain(w, http.StatusUnauthorized, frame(7, nil))
			return
		}
		plain, err := e.decryptRSABlocks(strings.TrimSpace(strings.TrimPrefix(body, "set ")))
		if err != nil {
			writePlain(w, http.StatusForbidden, "")
			return
		}
		vals, err := url.ParseQuery(string(plain))
		if err != nil {
			writePlain(w, http.StatusForbidden, "")
			return
		}
		key, iv := vals.Get("k"), vals.Get("i")
		if len(key) != 16 || len(iv) != 16 {
			writePlain(w, http.StatusForbidden, "")
			return
		}
		e.aesKey, e.aesIV, e.aesReady = key, iv, true
		writePlain(w, http.StatusOK, frame(0, nil))
		return
	}
	writePlain(w, http.StatusBadRequest, "")
}

func (e *Emulator) handleEncryptedRPC(w http.ResponseWriter, id string, code int, body string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.validTokenLocked(id) || !e.loggedIn || !e.aesReady {
		writePlain(w, http.StatusUnauthorized, frame(7, nil))
		return
	}
	lines := splitLines(body)
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "sign=") || !strings.HasPrefix(lines[1], "data=") {
		writePlain(w, http.StatusForbidden, "")
		return
	}
	signHex := strings.TrimPrefix(lines[0], "sign=")
	dataB64 := strings.TrimPrefix(lines[1], "data=")
	signPlain, err := e.decryptRSABlocks(signHex)
	if err != nil {
		writePlain(w, http.StatusForbidden, "")
		return
	}
	sv, err := url.ParseQuery(string(signPlain))
	if err != nil {
		writePlain(w, http.StatusForbidden, "")
		return
	}
	sNum, err := strconv.ParseInt(sv.Get("s"), 10, 64)
	if err != nil || sv.Get("k") != e.aesKey || sv.Get("i") != e.aesIV || sNum != e.seq+int64(len(dataB64)) {
		writePlain(w, http.StatusForbidden, "")
		return
	}
	plain, err := aesDecryptB64(dataB64, e.aesKey, e.aesIV)
	if err != nil {
		writePlain(w, http.StatusForbidden, "")
		return
	}

	switch code {
	case 2:
		var out []string
		for _, blockKey := range strings.Split(plain, "#") {
			blockKey = strings.TrimSpace(blockKey)
			fields, ok := e.blocks[blockKey]
			if !ok {
				continue
			}
			out = append(out, "id "+blockKey)
			out = append(out, fields...)
		}
		writeEncrypted(w, e.aesKey, e.aesIV, frame(0, out))
	case 1:
		band := writeBand(plain)
		if band >= 0 && e.writeFailure[band] != 0 {
			status := e.writeFailure[band]
			http.Error(w, "simulated write failure", status)
			return
		}
		if errCode, msg := e.applyWriteLocked(plain); errCode != 0 {
			writeEncrypted(w, e.aesKey, e.aesIV, frame(errCode, []string{"msg " + encodeValue(msg)}))
			return
		}
		if band >= 0 {
			e.writeCounts[band]++
		}
		writeEncrypted(w, e.aesKey, e.aesIV, frame(0, nil))
	case 11:
		// Must encrypt the response with the old session key, then invalidate.
		writeEncrypted(w, e.aesKey, e.aesIV, frame(0, nil))
		e.loggedIn = false
		e.aesReady = false
		e.aesKey, e.aesIV = "", ""
		_ = e.rotateChallengeLocked()
	}
}

func writeBand(plain string) int {
	for _, line := range splitLines(plain) {
		if strings.HasPrefix(line, "id 33|1,") {
			return 0
		}
		if strings.HasPrefix(line, "id 33|2,") {
			return 1
		}
	}
	return -1
}

// applyWriteLocked applies incoming full-block write lines to the stored read
// blocks. It returns a non-zero router error code on validation failure.
func (e *Emulator) applyWriteLocked(plain string) (int, string) {
	type inBlock struct {
		key   string
		lines []string
	}
	var blocks []inBlock
	for _, line := range splitLines(plain) {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "id ") {
			key := strings.TrimSpace(strings.TrimPrefix(line, "id "))
			if _, ok := e.blocks[key]; !ok {
				return 1, "unknown block " + key
			}
			blocks = append(blocks, inBlock{key: key, lines: nil})
			continue
		}
		if len(blocks) == 0 {
			return 1, "field outside block"
		}
		blocks[len(blocks)-1].lines = append(blocks[len(blocks)-1].lines, line)
	}
	for _, b := range blocks {
		if strings.HasPrefix(b.key, "33|") {
			var key, secType string
			for _, l := range b.lines {
				k, raw := fieldKeyOfLine(l)
				switch k {
				case "cPskSecret":
					key = decodeValue(raw)
				case "SecurityType":
					secType = decodeValue(raw)
				}
			}
			if len(key) > 0 && (len(key) < 8 || len(key) > 63) {
				return 77, "invalid WiFi password length"
			}
			if len(key) == 0 && (secType == "2" || secType == "3" || secType == "4" || secType == "5") {
				return 77, "WiFi password is required"
			}
		}
		// Apply field updates to the stored block, preserving existing order.
		stored := e.blocks[b.key]
		for _, incoming := range b.lines {
			inKey, _ := fieldKeyOfLine(incoming)
			replaced := false
			for i, old := range stored {
				oldKey, _ := fieldKeyOfLine(old)
				if oldKey == inKey {
					stored[i] = incoming
					replaced = true
					break
				}
			}
			if !replaced {
				stored = append(stored, incoming)
			}
		}
		e.blocks[b.key] = stored
	}
	return 0, ""
}

// String is a small helper for debugging in tests.
func (s State) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}
