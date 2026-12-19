// Package server exposes the HTTP API and embedded web UI.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/store"
	"wifirotate/web"
)

const (
	Version       = "1.1.0"
	sessionCookie = "wifirotate_session"
	sessionTTL    = 12 * time.Hour
	maxDevices    = 24
)

type Server struct {
	store    *store.Store
	registry *driver.Registry
	sessions *sessionManager
	limiter  *loginLimiter
	telegram *telegramService
	refresh  *deviceRefreshState
	mux      *http.ServeMux

	openTimeout       time.Duration
	callTimeout       time.Duration
	verifyTimeout     time.Duration
	pollInterval      time.Duration
	initialDelay      time.Duration
	stabilityInterval time.Duration
}

func New(st *store.Store, reg *driver.Registry) *Server {
	s := &Server{
		store:             st,
		registry:          reg,
		sessions:          newSessionManager(sessionTTL),
		limiter:           newLoginLimiter(),
		refresh:           newDeviceRefreshState(),
		mux:               http.NewServeMux(),
		openTimeout:       12 * time.Second,
		callTimeout:       25 * time.Second,
		verifyTimeout:     60 * time.Second,
		pollInterval:      3 * time.Second,
		initialDelay:      2500 * time.Millisecond,
		stabilityInterval: 4 * time.Second,
	}
	s.telegram = newTelegramService(s)
	s.routes()
	return s
}

// Start launches background services (currently the Telegram bot/notifier).
// It returns immediately; canceling ctx stops background polling.
func (s *Server) Start(ctx context.Context) {
	s.telegram.Start(ctx)
}

func (s *Server) notifyTelegramJob(job store.Job) {
	if s.telegram != nil {
		s.telegram.NotifyJob(job)
	}
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("POST /api/setup", s.handleSetup)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.auth(true, s.handleLogout))

	s.mux.HandleFunc("GET /api/devices", s.auth(false, s.handleListDevices))
	s.mux.HandleFunc("POST /api/devices", s.auth(true, s.handleAddDevice))
	s.mux.HandleFunc("DELETE /api/devices/{id}", s.auth(true, s.handleDeleteDevice))
	s.mux.HandleFunc("POST /api/devices/{id}/refresh", s.auth(true, s.handleRefreshDevice))
	s.mux.HandleFunc("POST /api/devices/refresh-all", s.auth(true, s.handleRefreshAllDevices))

	s.mux.HandleFunc("POST /api/change", s.auth(true, s.handleChange))
	s.mux.HandleFunc("GET /api/jobs", s.auth(false, s.handleListJobs))
	s.mux.HandleFunc("POST /api/jobs/{id}/rollback", s.auth(true, s.handleRollback))

	s.mux.HandleFunc("GET /api/settings/telegram", s.auth(false, s.handleGetTelegram))
	s.mux.HandleFunc("POST /api/settings/telegram", s.auth(true, s.handleSaveTelegram))
	s.mux.HandleFunc("POST /api/settings/telegram/test", s.auth(true, s.handleTestTelegram))

	s.mux.Handle("GET /", s.staticHandler())
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) staticHandler() http.Handler {
	fs := http.FileServer(http.FS(web.Files))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		fs.ServeHTTP(w, r)
	})
}

// ---- JSON helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

// ---- Sessions, cookies, rate limiting ----

type session struct {
	Token   string
	CSRF    string
	Expires time.Time
}

type sessionManager struct {
	mu    sync.Mutex
	items map[string]session
	ttl   time.Duration
}

func newSessionManager(ttl time.Duration) *sessionManager {
	return &sessionManager{items: make(map[string]session), ttl: ttl}
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *sessionManager) create() (session, error) {
	token, err := randomToken(32)
	if err != nil {
		return session{}, err
	}
	csrfRaw := make([]byte, 24)
	if _, err := rand.Read(csrfRaw); err != nil {
		return session{}, err
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.items {
		if now.After(v.Expires) {
			delete(m.items, k)
		}
	}
	// Keep the in-memory session table small.
	if len(m.items) >= 64 {
		var oldestKey string
		var oldest time.Time
		for k, v := range m.items {
			if oldestKey == "" || v.Expires.Before(oldest) {
				oldestKey, oldest = k, v.Expires
			}
		}
		delete(m.items, oldestKey)
	}
	sess := session{Token: token, CSRF: hex.EncodeToString(csrfRaw), Expires: now.Add(m.ttl)}
	m.items[token] = sess
	return sess, nil
}

func (m *sessionManager) get(token string) (session, bool) {
	if token == "" {
		return session{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.items[token]
	if !ok {
		return session{}, false
	}
	if time.Now().After(sess.Expires) {
		delete(m.items, token)
		return session{}, false
	}
	return sess, true
}

func (m *sessionManager) delete(token string) {
	m.mu.Lock()
	delete(m.items, token)
	m.mu.Unlock()
}

func setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL / time.Second),
		Expires:  time.Now().Add(sessionTTL),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess session)

func (s *Server) auth(mutating bool, next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "Authentication required")
			return
		}
		sess, ok := s.sessions.get(c.Value)
		if !ok {
			writeError(w, http.StatusUnauthorized, "Session expired; please sign in again")
			return
		}
		if mutating {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRF)) != 1 {
				writeError(w, http.StatusForbidden, "Invalid CSRF token")
				return
			}
		}
		next(w, r, sess)
	}
}

type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*limitEntry
}

type limitEntry struct {
	failures int
	reset    time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{entries: make(map[string]*limitEntry)}
}

const (
	loginMaxFailures = 6
	loginWindow      = 5 * time.Minute
)

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok {
		return true
	}
	if time.Now().After(e.reset) {
		delete(l.entries, ip)
		return true
	}
	return e.failures < loginMaxFailures
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[ip]
	if !ok || time.Now().After(e.reset) {
		if len(l.entries) > 1024 {
			l.entries = make(map[string]*limitEntry)
		}
		e = &limitEntry{reset: time.Now().Add(loginWindow)}
		l.entries[ip] = e
	}
	e.failures++
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// ---- Auth endpoints ----

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	setupRequired := !s.store.AuthConfigured()
	resp := map[string]any{
		"version":        Version,
		"setup_required": setupRequired,
		"authenticated":  false,
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		if sess, ok := s.sessions.get(c.Value); ok {
			resp["authenticated"] = true
			resp["csrf"] = sess.CSRF
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.store.AuthConfigured() {
		writeError(w, http.StatusConflict, "The app is already set up; sign in instead")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "App password must be at least 8 characters")
		return
	}
	if len(req.Password) > 256 {
		writeError(w, http.StatusBadRequest, "App password is too long")
		return
	}
	if err := s.store.SetAppPassword(req.Password); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not save app password: "+err.Error())
		return
	}
	sess, err := s.sessions.create()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create session")
		return
	}
	setSessionCookie(w, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{"csrf": sess.CSRF, "version": Version})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.store.AuthConfigured() {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "App setup is required first", "setup_required": true})
		return
	}
	ip := clientIP(r)
	if !s.limiter.allow(ip) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "Too many failed sign-in attempts; try again in a few minutes")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.store.VerifyAppPassword(req.Password) {
		s.limiter.fail(ip)
		writeError(w, http.StatusUnauthorized, "Incorrect app password")
		return
	}
	s.limiter.reset(ip)
	sess, err := s.sessions.create()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create session")
		return
	}
	setSessionCookie(w, sess.Token)
	writeJSON(w, http.StatusOK, map[string]any{"csrf": sess.CSRF, "version": Version})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess session) {
	s.sessions.delete(sess.Token)
	clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- Device endpoints ----

func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("router URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", errors.New("enter a valid router URL such as http://192.168.0.205")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	out := strings.TrimRight(u.String(), "/")
	if out == "" {
		return "", errors.New("enter a valid router URL such as http://192.168.0.205")
	}
	return out, nil
}

func (s *Server) probeDevice(ctx context.Context, baseURL, username, password, preferredDriver string) (store.Device, error) {
	creds := driver.Credentials{Username: username, Password: password}
	var (
		d    driver.Driver
		sess driver.Session
		err  error
	)
	if preferredDriver != "" {
		drv, ok := s.registry.Get(preferredDriver)
		if !ok {
			return store.Device{}, fmt.Errorf("unknown driver %q", preferredDriver)
		}
		d = drv
		sess, err = drv.Open(ctx, baseURL, creds)
	} else {
		d, sess, err = s.registry.OpenAuto(ctx, baseURL, creds)
	}
	if err != nil {
		return store.Device{}, fmt.Errorf("could not log in to the router: %w", err)
	}
	info, err := sess.Info(ctx)
	if err != nil {
		closeCtx, cc := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sess.Close(closeCtx)
		cc()
		return store.Device{}, fmt.Errorf("connected, but could not read device info: %w", err)
	}
	snap, err := sess.Snapshot(ctx)
	closeCtx, cc := context.WithTimeout(context.Background(), 3*time.Second)
	_ = sess.Close(closeCtx)
	cc()
	if err != nil {
		return store.Device{}, fmt.Errorf("connected, but could not read WiFi configuration: %w", err)
	}
	info.DriverID = d.ID()
	if info.WorkMode == "" {
		info.WorkMode = snap.Info.WorkMode
		info.ModeLabel = snap.Info.ModeLabel
	}
	if info.UplinkSSID == "" {
		info.UplinkSSID = snap.Info.UplinkSSID
	}
	now := time.Now().UTC()
	return store.Device{
		ID:         store.NewID(),
		BaseURL:    baseURL,
		DriverID:   d.ID(),
		Username:   username,
		Password:   password,
		Info:       info,
		Interfaces: snap.Interfaces,
		LastSeen:   now,
		CreatedAt:  now,
	}, nil
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, _ session) {
	devices := s.store.ListDevices()
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleAddDevice(w http.ResponseWriter, r *http.Request, _ session) {
	var req struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Username string `json:"username"`
		Password string `json:"password"`
		Driver   string `json:"driver"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseURL, err := normalizeBaseURL(req.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		req.Username = "admin"
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "Router admin password is required")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		if u, err := url.Parse(baseURL); err == nil {
			req.Name = u.Host
		} else {
			req.Name = baseURL
		}
	}
	if len(req.Name) > 80 {
		writeError(w, http.StatusBadRequest, "Device name is too long (max 80 characters)")
		return
	}
	if len(s.store.ListDevices()) >= maxDevices {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Device limit reached (%d)", maxDevices))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.openTimeout+s.callTimeout+5*time.Second)
	defer cancel()
	dev, err := s.probeDevice(ctx, baseURL, req.Username, req.Password, req.Driver)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	dev.Name = req.Name
	if err := s.store.SaveDevice(dev); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not save device: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device": dev})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request, _ session) {
	id := r.PathValue("id")
	unlock := s.lockDevice(id)
	defer unlock()
	if err := s.store.DeleteDevice(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "Device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "Could not delete device: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRefreshDevice(w http.ResponseWriter, r *http.Request, _ session) {
	id := r.PathValue("id")
	dev, ok := s.store.GetDevice(id)
	if !ok {
		writeError(w, http.StatusNotFound, "Device not found")
		return
	}
	updated, err := s.refreshDevice(r.Context(), dev)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": updated})
}

// handleRefreshAllDevices logs into every saved device and updates its stored
// snapshot. Devices that cannot be reached are kept with LastError set; the
// endpoint still returns 200 with the current device list and a failed count.
func (s *Server) handleRefreshAllDevices(w http.ResponseWriter, r *http.Request, _ session) {
	ctx, cancel := context.WithTimeout(r.Context(), refreshAllTimeout)
	defer cancel()
	devices, failed := s.refreshAllDevices(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices, "failed": failed})
}

// ---- One-click change + rollback ----

func (s *Server) handleChange(w http.ResponseWriter, r *http.Request, _ session) {
	var req struct {
		DeviceIDs []string `json:"device_ids"`
		Mode      string   `json:"mode"`
		Password  string   `json:"password"`
		SSIDs     []string `json:"ssids"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	job, apiErr := s.executeChange(changeParams{
		DeviceIDs: req.DeviceIDs, Mode: req.Mode, Password: req.Password, SSIDs: req.SSIDs,
	})
	if apiErr != nil {
		writeError(w, apiErr.Status, apiErr.Msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleListJobs(w http.ResponseWriter, r *http.Request, _ session) {
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.store.ListJobs(30)})
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request, _ session) {
	sourceID := r.PathValue("id")
	source, ok := s.store.GetJob(sourceID)
	if !ok {
		writeError(w, http.StatusNotFound, "Job not found")
		return
	}
	if source.Kind != "change" {
		writeError(w, http.StatusConflict, "Only password-change jobs can be rolled back")
		return
	}
	if source.RolledBack {
		writeError(w, http.StatusConflict, "This job has already been rolled back")
		return
	}
	var devices []store.Device
	var keyMaps []map[string]string
	var extraResults []store.DeviceResult
	for _, res := range source.Devices {
		if len(res.Changes) == 0 || (res.Status != "success" && res.Status != "unverified") {
			continue
		}
		keys := make(map[string]string, len(res.Changes))
		for _, c := range res.Changes {
			if c.InterfaceID != "" && c.OldKey != "" {
				keys[c.InterfaceID] = c.OldKey
			}
		}
		if len(keys) == 0 {
			continue
		}
		dev, ok := s.store.GetDevice(res.DeviceID)
		if !ok {
			extraResults = append(extraResults, store.DeviceResult{
				DeviceID: res.DeviceID, DeviceName: res.DeviceName, BaseURL: res.BaseURL,
				Status: "failed", Message: "Device has been removed from the app; cannot roll back.",
				FinishedAt: time.Now().UTC(),
			})
			continue
		}
		devices = append(devices, dev)
		keyMaps = append(keyMaps, keys)
	}
	if len(devices) == 0 && len(extraResults) == 0 {
		writeError(w, http.StatusConflict, "This job has no successfully applied changes to roll back")
		return
	}
	now := time.Now().UTC()
	job := store.Job{
		ID: store.NewID(), Kind: "rollback", Mode: "rollback", Status: "running",
		CreatedAt: now, SourceJobID: source.ID,
	}
	for _, d := range devices {
		job.Devices = append(job.Devices, store.DeviceResult{
			DeviceID: d.ID, DeviceName: d.Name, BaseURL: d.BaseURL, Status: "running", Message: "Waiting for worker…",
		})
	}
	if err := s.store.AddJob(job); err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create rollback job: "+err.Error())
		return
	}
	if len(devices) > 0 {
		job = s.runJob(context.Background(), job, devices, keyMaps, nil, nil)
	}
	job.Devices = append(job.Devices, extraResults...)
	job.Status = jobStatus(job.Devices)
	fin := time.Now().UTC()
	job.FinishedAt = &fin
	if err := s.store.UpdateJob(job); err != nil {
		writeError(w, http.StatusInternalServerError, "Rollback finished, but its result could not be saved: "+err.Error())
		return
	}
	if job.Status == "success" {
		source.RolledBack = true
		_ = s.store.UpdateJob(source)
	}
	s.notifyTelegramJob(job)
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}
