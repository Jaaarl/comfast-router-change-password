// Package tplink implements a driver for the TP-Link Archer A6 V4 running the
// firmware 1.12/1.13 era "SU" web UI with the encrypted MER/RPC transport
// (block-oriented reads/writes over /?code=...).
//
// The protocol implemented here was verified against real Archer A6 V4
// hardware, firmware 1.13.6 Build 240430 Rel.54880n(5553).
package tplink

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"wifirotate/internal/driver"
)

const (
	DriverID = "tplink-archer-a6-v4"

	maxBody      = 4 << 20
	signChunkLen = 53
	plainCT      = "text/plain;charset=UTF-8"

	// Constants from the router web UI's JS bundle ($$.su.encrypt and AES/RSA helper).
	suAlphabet = "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW"
	suKey      = "RDpbLfCPsJZ7fiv"

	smartConnectBlock = "54|1,0,0"
	deviceBlock       = "0|1,0,0"

	codeRead       = 2
	codeWrite      = 1
	codeAuth       = 7
	codeGDPRConfig = 16
	codeLogout     = 11
)

const (
	kindHost  = "host"
	kindGuest = "guest"
	kindIoT   = "iot"
)

type slotDef struct {
	ID        string
	IfName    string
	Band      string
	Radio     string
	Kind      string
	BandIndex int
	MBSSIDKey string
	BasicKey  string // host slots only; guest/IoT MBSSIDs have no separate basic block
}

// slotDefs lists the six Archer A6 host/guest/IoT BSSID slots that are read
// and can be targeted for password changes. Host 2.4/5 GHz share one unified
// network when Smart Connect is enabled.
var slotDefs = [6]slotDef{
	{ID: "host_2g", IfName: "wireless_2g", Band: "2.4 GHz", Radio: "radio0", Kind: kindHost, BandIndex: 0, MBSSIDKey: "33|1,1,0", BasicKey: "32|1,0,0"},
	{ID: "host_5g", IfName: "wireless_5g", Band: "5 GHz", Radio: "radio1", Kind: kindHost, BandIndex: 1, MBSSIDKey: "33|2,1,0", BasicKey: "32|2,0,0"},
	{ID: "guest_2g", IfName: "guest_2g", Band: "2.4 GHz", Radio: "radio0", Kind: kindGuest, BandIndex: 0, MBSSIDKey: "33|1,2,0"},
	{ID: "guest_5g", IfName: "guest_5g", Band: "5 GHz", Radio: "radio1", Kind: kindGuest, BandIndex: 1, MBSSIDKey: "33|2,2,0"},
	{ID: "iot_2g", IfName: "iot_2g", Band: "2.4 GHz", Radio: "radio0", Kind: kindIoT, BandIndex: 0, MBSSIDKey: "33|1,9,0"},
	{ID: "iot_5g", IfName: "iot_5g", Band: "5 GHz", Radio: "radio1", Kind: kindIoT, BandIndex: 1, MBSSIDKey: "33|2,9,0"},
}

type Driver struct{}

func New() *Driver { return &Driver{} }

func (d *Driver) ID() string { return DriverID }

func (d *Driver) Name() string { return "TP-Link Archer A6 V4" }

// Retry backoffs for read-only operations. The router's web server
// occasionally answers HTTP 408 (busy/timeout) while it is finishing another
// admin session or restarting its web service; retrying avoids a failed
// refresh. Writes are never auto-retried here because they are not idempotent.
var (
	loginRetryDelays = []time.Duration{300 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond, 3000 * time.Millisecond}
	readRetryDelays  = []time.Duration{250 * time.Millisecond, 600 * time.Millisecond, 1200 * time.Millisecond, 2500 * time.Millisecond}
)

type transientRouterError struct{ err error }

func (e *transientRouterError) Error() string   { return e.err.Error() }
func (e *transientRouterError) Unwrap() error   { return e.err }
func (e *transientRouterError) Transient() bool { return true }

func asTransient(err error) error {
	if err == nil {
		return nil
	}
	return &transientRouterError{err: err}
}

func isTransientRouterError(err error) bool {
	var t interface{ Transient() bool }
	return errors.As(err, &t) && t.Transient()
}

func isTransientHTTPStatus(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusTooEarly ||
		status == http.StatusTooManyRequests ||
		status >= 500
}

func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func transientStatusError(status int, what string) error {
	detail := "router is temporarily busy"
	switch status {
	case http.StatusRequestTimeout:
		detail = "router is busy or timed out"
	case http.StatusTooManyRequests:
		detail = "router is rate-limiting requests"
	}
	return asTransient(fmt.Errorf("%s during %s (HTTP %d); close the Archer A6 web UI/Tether app, wait a moment, and try again", detail, what, status))
}

func maybeTransientNet(err error) error {
	if isTransientNetworkError(err) {
		return asTransient(err)
	}
	return err
}

func waitRetry(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (d *Driver) Open(ctx context.Context, baseURL string, creds driver.Credentials) (driver.Session, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, errors.New("device URL is empty")
	}
	if creds.Password == "" {
		return nil, errors.New("router admin password is required")
	}
	var lastErr error
	for attempt := 0; attempt <= len(loginRetryDelays); attempt++ {
		if attempt > 0 {
			if ctx.Err() != nil {
				return nil, lastErr
			}
			if !waitRetry(ctx, loginRetryDelays[attempt-1]) {
				return nil, lastErr
			}
		}
		sess, err := d.openOnce(ctx, base, creds)
		if err == nil {
			return sess, nil
		}
		lastErr = err
		if !isTransientRouterError(err) || ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

func (d *Driver) openOnce(ctx context.Context, base string, creds driver.Credentials) (driver.Session, error) {
	tr := &http.Transport{
		Proxy:               nil, // management traffic must go directly to the LAN device
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		// TP-Link routers use self-signed certificates when local HTTPS is enabled.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	s := &session{
		base:      base,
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
	dev, err := s.readDevice(ctx)
	if err != nil {
		s.bestEffortLogout()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("TP-Link login succeeded, but device info could not be read: %w", err)
	}
	if !isArcherA6(dev) {
		s.bestEffortLogout()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("TP-Link device is not a supported Archer A6 (model %q, hardware %q)", dev.Model, dev.Hardware)
	}
	s.device = dev
	return s, nil
}

type deviceInfo struct {
	Model    string
	ModelVer string
	Hardware string
	Firmware string
}

func isArcherA6(dev deviceInfo) bool {
	all := strings.ToLower(dev.Model + " " + dev.Hardware)
	return strings.Contains(all, "archer a6")
}

type session struct {
	base      string
	password  string
	client    *http.Client
	transport *http.Transport

	challengeKey string
	alphabet     string
	encryptedPwd string
	token        string
	rsaN         *big.Int
	rsaE         *big.Int
	rsaBytes     int
	seq          int64
	aesKey       string
	aesIV        string
	loggedIn     bool
	device       deviceInfo
}

// ---- TP-Link obfuscation and crypto helpers ----

// tpEncrypt implements the web UI's $.su.encrypt(first, second, alphabet).
// Both strings are treated as UTF-16 code units, matching JavaScript
// charCodeAt/substr semantics.
func tpEncrypt(first, second, alphabet string) string {
	t := utf16.Encode([]rune(first))
	r := utf16.Encode([]rune(second))
	alpha := utf16.Encode([]rune(alphabet))
	if len(alpha) == 0 {
		return ""
	}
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

// encodeURIComponent mirrors JavaScript's encodeURIComponent.
func encodeURIComponent(s string) string {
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

func randomDigits(n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if b >= 250 {
				continue
			}
			out = append(out, byte('0'+b%10))
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}

// rsaEncryptPKCS1v15Hex performs textbook RSA with PKCS#1 v1.5 type-2 padding
// using only public values. It intentionally does not use crypto/rsa because
// the router's signing key is 512-bit, which modern Go releases reject.
func rsaEncryptPKCS1v15Hex(n, e *big.Int, k int, msg []byte) (string, error) {
	if n == nil || e == nil || k < 12 {
		return "", errors.New("invalid RSA public key")
	}
	if len(msg) > k-11 {
		return "", errors.New("RSA plaintext too long for key")
	}
	psLen := k - len(msg) - 3
	em := make([]byte, k)
	em[0] = 0x00
	em[1] = 0x02
	written := 0
	var one [1]byte
	for written < psLen {
		if _, err := rand.Read(one[:]); err != nil {
			return "", err
		}
		if one[0] == 0 {
			continue
		}
		em[2+written] = one[0]
		written++
	}
	em[2+psLen] = 0x00
	copy(em[3+psLen:], msg)
	m := new(big.Int).SetBytes(em)
	c := new(big.Int).Exp(m, e, n)
	out := make([]byte, k)
	c.FillBytes(out)
	return hex.EncodeToString(out), nil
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
		return "", fmt.Errorf("base64: %w", err)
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

// ---- HTTP and framing ----

func (s *session) httpPost(ctx context.Context, path, body string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Content-Type", plainCT)
	req.Header.Set("Referer", s.base+"/")
	req.Header.Set("Origin", s.base)
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(raw) > maxBody {
		return resp.StatusCode, nil, errors.New("router response too large")
	}
	return resp.StatusCode, raw, nil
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

// parseFrame splits a router text frame into error code and payload text.
func parseFrame(text string) (int, string, error) {
	idx := strings.IndexByte(text, '\n')
	first := text
	rest := ""
	if idx >= 0 {
		first = text[:idx]
		rest = text[idx+1:]
	}
	first = strings.TrimSpace(first)
	code, err := strconv.Atoi(first)
	if err != nil {
		return 0, "", fmt.Errorf("unexpected router frame prefix %q", first)
	}
	return code, rest, nil
}

func parseErrorCode(text string) (int, error) {
	code, _, err := parseFrame(text)
	return code, err
}

// ---- Login handshake ----

func (s *session) login(ctx context.Context) error {
	// 1. Unauthenticated loginCheck returns the per-login challenge key and alphabet.
	status, raw, err := s.httpPost(ctx, "/?code=2&asyn=1", "loginCheck")
	if err != nil {
		return fmt.Errorf("cannot reach router: %w", maybeTransientNet(err))
	}
	if status == http.StatusOK {
		// Already authenticated sessions are not used; a challenge is required.
		return errors.New("router did not return a login challenge")
	}
	if status != http.StatusUnauthorized {
		if isTransientHTTPStatus(status) {
			return transientStatusError(status, "login")
		}
		return fmt.Errorf("router does not expose the supported TP-Link Archer A6 login API (HTTP %d)", status)
	}
	lines := splitLines(string(raw))
	if len(lines) < 5 || len(lines[3]) == 0 || len(lines[4]) == 0 {
		return errors.New("router login challenge could not be parsed")
	}
	s.challengeKey = lines[3]
	s.alphabet = lines[4]
	s.encryptedPwd = tpEncrypt(s.password, suKey, suAlphabet)
	s.token = tpEncrypt(s.challengeKey, s.encryptedPwd, s.alphabet)

	// 2. Fetch the RSA public key (ee, nn) and sequence used to sign requests.
	status, raw, err = s.httpPost(ctx, "/?code=16&asyn=0", "get")
	if err != nil {
		return fmt.Errorf("cannot reach router: %w", maybeTransientNet(err))
	}
	if status != http.StatusOK {
		if isTransientHTTPStatus(status) {
			return transientStatusError(status, "key exchange")
		}
		return fmt.Errorf("router rejected key exchange (HTTP %d)", status)
	}
	lines = splitLines(string(raw))
	if len(lines) < 4 {
		return errors.New("unexpected key-exchange response from router")
	}
	if code, err := strconv.Atoi(strings.TrimSpace(lines[0])); err != nil || code != 0 {
		return fmt.Errorf("router key exchange failed (code %q)", strings.TrimSpace(lines[0]))
	}
	eeHex := strings.TrimSpace(lines[1])
	nnHex := strings.TrimSpace(lines[2])
	seq, err := strconv.ParseInt(strings.TrimSpace(lines[3]), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid sequence value from router: %w", err)
	}
	n, ok1 := new(big.Int).SetString(nnHex, 16)
	e, ok2 := new(big.Int).SetString(eeHex, 16)
	if !ok1 || !ok2 || n.Sign() <= 0 || e.Cmp(big.NewInt(3)) < 0 {
		return errors.New("invalid RSA public key from router")
	}
	k := (n.BitLen() + 7) / 8
	if k < 64 {
		return errors.New("router RSA key is too small")
	}
	s.rsaN, s.rsaE, s.rsaBytes, s.seq = n, e, k, seq

	encID := encodeURIComponent(s.token)

	// 3. Log in with the obfuscated password token.
	status, raw, err = s.httpPost(ctx, "/?code=7&asyn=0&id="+encID, "")
	if err != nil {
		return fmt.Errorf("login request failed: %w", maybeTransientNet(err))
	}
	if status != http.StatusOK {
		if isTransientHTTPStatus(status) {
			return transientStatusError(status, "login")
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return errors.New("login failed: incorrect router admin password (or login is temporarily locked)")
		}
		return fmt.Errorf("login failed (HTTP %d)", status)
	}
	if code, err := parseErrorCode(string(raw)); err != nil || code != 0 {
		return errors.New("login failed: router rejected credentials")
	}

	// 4. Generate the per-session AES-128 key/IV and register it with the router.
	key, err := randomDigits(16)
	if err != nil {
		return err
	}
	iv, err := randomDigits(16)
	if err != nil {
		return err
	}
	aesKeyString := "k=" + key + "&i=" + iv
	encAES, err := rsaEncryptPKCS1v15Hex(s.rsaN, s.rsaE, s.rsaBytes, []byte(aesKeyString))
	if err != nil {
		return fmt.Errorf("encrypt session key: %w", err)
	}
	status, raw, err = s.httpPost(ctx, "/?code=16&asyn=0&id="+encID, "set "+encAES)
	if err != nil {
		return fmt.Errorf("session key exchange failed: %w", maybeTransientNet(err))
	}
	if status != http.StatusOK {
		if isTransientHTTPStatus(status) {
			return transientStatusError(status, "session key exchange")
		}
		return fmt.Errorf("router rejected session key (HTTP %d)", status)
	}
	if code, err := parseErrorCode(string(raw)); err != nil || code != 0 {
		return errors.New("router rejected session key")
	}
	s.aesKey, s.aesIV = key, iv

	// 5. Confirm the authenticated session is usable.
	status, raw, err = s.httpPost(ctx, "/?code=7&asyn=1&id="+encID, "")
	if err != nil {
		return fmt.Errorf("session verification failed: %w", maybeTransientNet(err))
	}
	if status != http.StatusOK {
		if isTransientHTTPStatus(status) {
			return transientStatusError(status, "session verification")
		}
		return fmt.Errorf("session verification failed (HTTP %d)", status)
	}
	if code, err := parseErrorCode(string(raw)); err != nil || code != 0 {
		return errors.New("router did not accept the session")
	}
	s.loggedIn = true
	return nil
}

func (s *session) signString(signStr string) (string, error) {
	var out strings.Builder
	for pos := 0; pos < len(signStr); pos += signChunkLen {
		end := pos + signChunkLen
		if end > len(signStr) {
			end = len(signStr)
		}
		part, err := rsaEncryptPKCS1v15Hex(s.rsaN, s.rsaE, s.rsaBytes, []byte(signStr[pos:end]))
		if err != nil {
			return "", err
		}
		out.WriteString(part)
	}
	return out.String(), nil
}

// rpc sends one encrypted request and returns the payload part of the framed
// response. The boolean is true when the outcome is uncertain (network error,
// 5xx, empty or undecryptable response) and a read-back is required.
func (s *session) rpc(ctx context.Context, code, asyn int, plaintext string) (string, bool, error) {
	if !s.loggedIn || s.aesKey == "" {
		return "", false, errors.New("not logged in")
	}
	dataB64, err := aesEncryptB64(plaintext, s.aesKey, s.aesIV)
	if err != nil {
		return "", false, err
	}
	signStr := "k=" + s.aesKey + "&i=" + s.aesIV + "&s=" + strconv.FormatInt(s.seq+int64(len(dataB64)), 10)
	sign, err := s.signString(signStr)
	if err != nil {
		return "", false, fmt.Errorf("sign request: %w", err)
	}
	body := "sign=" + sign + "\r\ndata=" + dataB64
	path := fmt.Sprintf("/?code=%d&asyn=%d&id=%s", code, asyn, encodeURIComponent(s.token))
	status, raw, err := s.httpPost(ctx, path, body)
	if err != nil {
		return "", true, fmt.Errorf("router request failed: %w", maybeTransientNet(err))
	}
	if isTransientHTTPStatus(status) {
		return "", true, transientStatusError(status, "WiFi request")
	}
	if status == http.StatusUnauthorized {
		return "", false, errors.New("router session is not authorized (HTTP 401)")
	}
	if status != http.StatusOK {
		return "", false, fmt.Errorf("router rejected request (HTTP %d)", status)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", true, errors.New("router returned an empty response")
	}
	decrypted, err := aesDecryptB64(trimmed, s.aesKey, s.aesIV)
	if err != nil {
		return "", true, fmt.Errorf("could not decrypt router response: %w", err)
	}
	errCode, data, err := parseFrame(decrypted)
	if err != nil {
		return "", true, err
	}
	if errCode != 0 {
		return "", false, fmt.Errorf("router returned error code %d", errCode)
	}
	return data, false, nil
}

// rpcRead retries an idempotent read when the router web server transiently
// answers HTTP 408/429/5xx or drops/times out the connection. Writes use rpc
// directly so they are never automatically repeated.
func (s *session) rpcRead(ctx context.Context, code, asyn int, plaintext string) (string, bool, error) {
	var lastErr error
	var lastUncertain bool
	for attempt := 0; attempt <= len(readRetryDelays); attempt++ {
		if attempt > 0 {
			if ctx.Err() != nil || !waitRetry(ctx, readRetryDelays[attempt-1]) {
				return "", true, lastErr
			}
		}
		data, uncertain, err := s.rpc(ctx, code, asyn, plaintext)
		if err == nil {
			return data, uncertain, nil
		}
		lastErr, lastUncertain = err, uncertain
		if !isTransientRouterError(err) || ctx.Err() != nil {
			return "", uncertain, err
		}
	}
	return "", lastUncertain, lastErr
}

func (s *session) bestEffortLogout() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if s.loggedIn {
		_, _, _ = s.rpc(ctx, codeLogout, 0, "")
	}
	s.loggedIn = false
}

// ---- Block data ----

type block struct {
	Key    string
	Fields map[string]string
}

func parseFieldLine(line string) (key, value string) {
	sp := strings.IndexByte(line, ' ')
	name := line
	rest := ""
	if sp >= 0 {
		name = line[:sp]
		rest = line[sp+1:]
	}
	if name == "uKeyLength" || name == "cKeyVal" {
		parts := strings.SplitN(rest, " ", 2)
		idx := parts[0]
		v := ""
		if len(parts) == 2 {
			v = parts[1]
		}
		return name + "[" + idx + "]", decodeValue(v)
	}
	return name, decodeValue(rest)
}

func parseBlocks(data string) map[string]*block {
	blocks := make(map[string]*block)
	var cur *block
	for _, line := range splitLines(data) {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "id ") {
			key := strings.TrimSpace(strings.TrimPrefix(line, "id "))
			cur = &block{Key: key, Fields: make(map[string]string)}
			blocks[key] = cur
			continue
		}
		if cur == nil {
			continue
		}
		k, v := parseFieldLine(line)
		cur.Fields[k] = v
	}
	return blocks
}

// writeSpec describes one serialized field, or an interleaved array group
// (array names are emitted as "name 0", "other 0", "name 1", "other 1", ...).
type writeSpec struct {
	name  string
	array []string
}

var mbssidWriteSpecs = []writeSpec{
	{name: "uUnit"}, {name: "cSsidPrefix"}, {name: "uRadiusIp"}, {name: "uRadiusGKUpdateIntvl"}, {name: "uPskGKUpdateIntvl"},
	{array: []string{"uKeyLength", "cKeyVal"}},
	{name: "uRadiusPort"}, {name: "uKeyType"}, {name: "uDefaultKey"}, {name: "bEnable"}, {name: "bBcastSsid"},
	{name: "cSsid"}, {name: "bSecurityEnable"}, {name: "uAuthType"}, {name: "uWEPSecOpt"}, {name: "uRadiusSecOpt"},
	{name: "uPSKSecOpt"}, {name: "uRadiusEncryptType"}, {name: "uPSKEncryptType"}, {name: "cRadiusSecret"},
	{name: "cPskSecret"}, {name: "bSecCheck"}, {name: "bEnabled"}, {name: "cUsrPIN"}, {name: "bConfigured"},
	{name: "bIsLocked"}, {name: "bEnRtPIN"}, {name: "bWifiBtnRecEnable"}, {name: "SecurityType"}, {name: "uVid"},
	{name: "bMumimo"}, {name: "bMwdsEnable"}, {name: "bwCtrlEnable"}, {name: "uMaxDownloadSpeed"},
	{name: "uMaxUploadSpeed"}, {name: "effectiveTime"}, {name: "bLanAccess"}, {name: "bApIsolated"},
}

var basicWriteSpecs = []writeSpec{
	{name: "uBand"}, {name: "bEnabled"}, {name: "uApMode"}, {name: "uRegionIndex"}, {name: "uChannel"},
	{name: "uBgnMode"}, {name: "uChannelWidth"}, {name: "uRTSThreshold"}, {name: "uFragThreashold"},
	{name: "uBeaconInterval"}, {name: "uPower"}, {name: "uDTIMInterval"}, {name: "bWMEEnabled"},
	{name: "bIsolationEnabled"}, {name: "bShortPrmbleDisabled"}, {name: "bShortGI"}, {name: "uGKUpdateIntvl"},
	{name: "bBridgeEnabled"}, {name: "cBridgedSsid"}, {name: "cBridgedBssid"}, {name: "uWepIndex"},
	{name: "uSecurityType"}, {name: "cPassWD"}, {name: "uDetect"}, {name: "bLockToAp"}, {name: "bLanAccess"},
	{name: "bGuestIsolated"}, {name: "bTurboOn"}, {name: "bMumimo"}, {name: "bAtf"}, {name: "currentCountryName"},
}

// serializeBlock renders a complete block in the same line format as the
// router web UI (encodeURIComponent values, CRLF line endings).
func serializeBlock(layerKey string, fields map[string]string, specs []writeSpec) (string, error) {
	var out strings.Builder
	out.WriteString("id " + layerKey + "\r\n")
	for _, spec := range specs {
		if len(spec.array) > 0 {
			for i := 0; i < 4; i++ {
				for _, name := range spec.array {
					idx := fmt.Sprintf("%s[%d]", name, i)
					v, ok := fields[idx]
					if !ok {
						return "", fmt.Errorf("router block %s is missing field %s", layerKey, idx)
					}
					out.WriteString(name + " " + strconv.Itoa(i) + " " + encodeURIComponent(v) + "\r\n")
				}
			}
			continue
		}
		v, ok := fields[spec.name]
		if !ok {
			return "", fmt.Errorf("router block %s is missing field %s", layerKey, spec.name)
		}
		out.WriteString(spec.name + " " + encodeURIComponent(v) + "\r\n")
	}
	return out.String(), nil
}

func cloneFields(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// ---- Device and WiFi state ----

func (s *session) readDevice(ctx context.Context) (deviceInfo, error) {
	data, _, err := s.rpc(ctx, codeRead, 1, deviceBlock)
	if err != nil {
		return deviceInfo{}, err
	}
	blocks := parseBlocks(data)
	b := blocks[deviceBlock]
	if b == nil {
		return deviceInfo{}, errors.New("device information block missing")
	}
	return deviceInfo{
		Model:    b.Fields["modelName"],
		ModelVer: b.Fields["modelVer"],
		Hardware: b.Fields["hardVer"],
		Firmware: b.Fields["softVer"],
	}, nil
}

type slotView struct {
	Def          int
	SSID         string
	Key          string
	SecurityType string
	Enabled      bool
	Hidden       bool
	CanChangeKey bool
	MBSSID       *block
	Basic        *block // host slots only
}

type wifiState struct {
	SmartConnect bool
	Slots        [6]slotView
}

func isPSKSecurityType(t string) bool {
	switch strings.TrimSpace(t) {
	case "2", "3", "4", "5": // WPA2-PSK, WPA/WPA2-PSK mixed, WPA3-SAE, WPA2/WPA3
		return true
	default:
		return false
	}
}

func securityLabel(t string) string {
	switch strings.TrimSpace(t) {
	case "", "0":
		return "unknown"
	case "1":
		return "open"
	case "2":
		return "wpa2-psk"
	case "3":
		return "wpa/wpa2-psk"
	case "4":
		return "wpa3-sae"
	case "5":
		return "wpa2/wpa3"
	case "6", "7":
		return "wpa-enterprise"
	default:
		return "type-" + strings.TrimSpace(t)
	}
}

func (s *session) readWifi(ctx context.Context) (*wifiState, error) {
	parts := []string{smartConnectBlock}
	for _, def := range slotDefs {
		parts = append(parts, def.MBSSIDKey)
		if def.BasicKey != "" {
			parts = append(parts, def.BasicKey)
		}
	}
	data, _, err := s.rpcRead(ctx, codeRead, 1, strings.Join(parts, "#"))
	if err != nil {
		return nil, err
	}
	blocks := parseBlocks(data)
	st := &wifiState{}
	if b := blocks[smartConnectBlock]; b != nil {
		st.SmartConnect = b.Fields["enable"] == "1"
	}

	// Radio-level blocks (32|band,0,0) control whether each band is enabled at
	// all; they are read once per band and attached to every slot on that band.
	var radioBasic [2]*block
	for _, def := range slotDefs {
		if def.Kind != kindHost {
			continue
		}
		b := blocks[def.BasicKey]
		if b == nil {
			return nil, fmt.Errorf("router response did not include radio block %s", def.BasicKey)
		}
		if _, ok := b.Fields["bEnabled"]; !ok {
			return nil, fmt.Errorf("router radio block %s is missing field bEnabled", def.BasicKey)
		}
		radioBasic[def.BandIndex] = b
	}

	for i, def := range slotDefs {
		m := blocks[def.MBSSIDKey]
		if m == nil {
			return nil, fmt.Errorf("router response did not include wireless block %s", def.MBSSIDKey)
		}
		required := []string{"cSsid", "bEnable", "SecurityType"}
		if def.Kind == kindHost {
			required = append(required, "bEnabled")
		}
		for _, name := range required {
			if _, ok := m.Fields[name]; !ok {
				return nil, fmt.Errorf("router wireless block %s is missing field %s", def.MBSSIDKey, name)
			}
		}
		basic := radioBasic[def.BandIndex]
		if def.Kind == kindHost {
			basic = blocks[def.BasicKey]
		}
		sv := slotView{
			Def:          i,
			SSID:         m.Fields["cSsid"],
			Key:          m.Fields["cPskSecret"],
			SecurityType: m.Fields["SecurityType"],
			Hidden:       m.Fields["bBcastSsid"] == "0",
			MBSSID:       m,
			Basic:        basic,
		}
		// The router web UI determines whether a BSSID is enabled from the
		// MBSSID block's bEnable field plus the band's radio-level bEnabled
		// flag. Its MBSSID bEnabled field is not a reliable enable flag:
		// after disabling and re-enabling the router WiFi on real Archer A6
		// firmware, host MBSSID blocks keep bEnable=1 and radio bEnabled=1
		// while MBSSID bEnabled stays 0 even though WiFi is on.
		enabled := m.Fields["bEnable"] == "1"
		if basic == nil || basic.Fields["bEnabled"] != "1" {
			enabled = false
		}
		sv.Enabled = enabled
		sv.CanChangeKey = sv.Enabled && sv.SSID != "" && sv.Key != "" && isPSKSecurityType(sv.SecurityType)
		st.Slots[i] = sv
	}
	return st, nil
}

func (sv slotView) interfaceView() driver.WiFiInterface {
	def := slotDefs[sv.Def]
	return driver.WiFiInterface{
		ID:           def.ID,
		Radio:        def.Radio,
		Band:         def.Band,
		SSID:         sv.SSID,
		Enabled:      sv.Enabled,
		Hidden:       sv.Hidden,
		Security:     securityLabel(sv.SecurityType),
		IfName:       def.IfName,
		Role:         "ap",
		CanChangeKey: sv.CanChangeKey,
		CurrentKey:   sv.Key,
	}
}

func (s *session) Snapshot(ctx context.Context) (driver.Snapshot, error) {
	st, err := s.readWifi(ctx)
	if err != nil {
		return driver.Snapshot{}, err
	}
	info := driver.DeviceInfo{
		DriverID:  DriverID,
		Vendor:    "TP-Link",
		Model:     s.device.Model,
		Firmware:  s.device.Firmware,
		Board:     s.device.Hardware,
		ModeLabel: "Router / AP",
		Combined:  st.SmartConnect,
	}
	snap := driver.Snapshot{Info: info, Combine: st.SmartConnect}
	for i := range slotDefs {
		snap.Interfaces = append(snap.Interfaces, st.Slots[i].interfaceView())
	}
	return snap, nil
}

func (s *session) Info(ctx context.Context) (driver.DeviceInfo, error) {
	snap, err := s.Snapshot(ctx)
	if err != nil {
		return driver.DeviceInfo{}, err
	}
	return snap.Info, nil
}

// ---- Apply ----

type pendingWrite struct {
	def  int
	body string
}

func buildSlotWrite(slotIndex int, sv slotView, newKey string) (string, error) {
	def := slotDefs[slotIndex]
	fields := cloneFields(sv.MBSSID.Fields)
	fields["cPskSecret"] = newKey
	mbssidText, err := serializeBlock(def.MBSSIDKey, fields, mbssidWriteSpecs)
	if err != nil {
		return "", err
	}
	if def.Kind != kindHost {
		// Guest/IoT BSSIDs live entirely in their MBSSID block; the radio-level
		// (32|band,0,0) block is not part of those writes.
		return mbssidText, nil
	}
	if sv.Basic == nil {
		return "", fmt.Errorf("host radio block for %s is missing", def.ID)
	}
	basicText, err := serializeBlock(def.BasicKey, sv.Basic.Fields, basicWriteSpecs)
	if err != nil {
		return "", err
	}
	return mbssidText + basicText, nil
}

func (s *session) ApplyAPKeys(ctx context.Context, keys map[string]string) (driver.ApplyResult, error) {
	if len(keys) == 0 {
		return driver.ApplyResult{}, errors.New("no interfaces requested")
	}
	state, err := s.readWifi(ctx)
	if err != nil {
		return driver.ApplyResult{}, err
	}

	// Validate requested interface IDs and keys before any write.
	byID := make(map[string]slotView, len(slotDefs))
	for i := range slotDefs {
		byID[slotDefs[i].ID] = state.Slots[i]
	}
	requested := make(map[string]string, len(keys))
	for id, key := range keys {
		sv, ok := byID[id]
		if !ok {
			return driver.ApplyResult{}, fmt.Errorf("interface %q is not a supported wireless interface", id)
		}
		if !sv.CanChangeKey {
			return driver.ApplyResult{}, fmt.Errorf("interface %q is not an enabled password-protected access point", id)
		}
		if err := driver.ValidatePSK(key); err != nil {
			return driver.ApplyResult{}, fmt.Errorf("interface %q: %w", id, err)
		}
		requested[id] = key
	}

	// Smart Connect unifies only the host 2.4/5 GHz network. If any host band
	// is requested, update every enabled host band with one shared password
	// and reject conflicting host keys. Guest and IoT BSSIDs remain
	// independent even while Smart Connect is on.
	desired := make(map[string]string, len(keys))
	hostRequestedKey := ""
	hostRequested := false
	for id, key := range requested {
		sv := byID[id]
		def := slotDefs[sv.Def]
		if def.Kind != kindHost {
			desired[id] = key
			continue
		}
		if state.SmartConnect {
			if hostRequested && hostRequestedKey != key {
				return driver.ApplyResult{}, errors.New("Smart Connect uses one shared password for both host bands; conflicting passwords were supplied")
			}
			hostRequested = true
			hostRequestedKey = key
		} else {
			desired[id] = key
		}
	}
	if state.SmartConnect && hostRequested {
		for i, def := range slotDefs {
			if def.Kind == kindHost && state.Slots[i].CanChangeKey {
				desired[def.ID] = hostRequestedKey
			}
		}
	}
	if len(desired) == 0 {
		return driver.ApplyResult{}, errors.New("no enabled password-protected wireless networks found")
	}

	changes := make([]driver.KeyChange, 0, len(desired))
	changedCount := 0
	var writes []pendingWrite
	// Process in slot order: host 2.4/5, guest 2.4/5, IoT 2.4/5.
	for i, def := range slotDefs {
		newKey, targeted := desired[def.ID]
		if !targeted {
			continue
		}
		sv := state.Slots[i]
		if !sv.CanChangeKey {
			return driver.ApplyResult{}, fmt.Errorf("interface %q is not an enabled password-protected access point", def.ID)
		}
		if sv.Key != newKey {
			body, err := buildSlotWrite(i, sv, newKey)
			if err != nil {
				return driver.ApplyResult{}, err
			}
			writes = append(writes, pendingWrite{def: i, body: body})
			changedCount++
		}
		changes = append(changes, driver.KeyChange{
			InterfaceID: def.ID,
			IfName:      def.IfName,
			Band:        def.Band,
			SSID:        sv.SSID,
			OldKey:      sv.Key,
			NewKey:      newKey,
		})
	}
	if changedCount == 0 {
		return driver.ApplyResult{AlreadyDone: true, Changes: changes}, nil
	}

	appliedAny := false
	for _, w := range writes {
		_, uncertain, err := s.rpc(ctx, codeWrite, 0, w.body)
		if err != nil {
			id := slotDefs[w.def].ID
			if uncertain || appliedAny {
				// Outcome unknown or an earlier network was already updated: the
				// orchestrator must read back and may need to roll back.
				return driver.ApplyResult{Uncertain: true, Changes: changes},
					fmt.Errorf("%w: %s update failed: %v", driver.ErrOutcomeUnknown, id, err)
			}
			return driver.ApplyResult{Changes: changes}, fmt.Errorf("%s update failed: %w", id, err)
		}
		appliedAny = true
	}
	return driver.ApplyResult{Changes: changes}, nil
}

func (s *session) Close(ctx context.Context) error {
	defer s.transport.CloseIdleConnections()
	if s.loggedIn {
		_, _, _ = s.rpc(ctx, codeLogout, 0, "")
	}
	s.loggedIn = false
	s.token = ""
	return nil
}
