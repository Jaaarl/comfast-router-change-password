package tplink

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/tplinkemu"
)

func withFastRetries(t *testing.T) {
	t.Helper()
	oldLogin, oldRead := loginRetryDelays, readRetryDelays
	loginRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	readRetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() {
		loginRetryDelays, readRetryDelays = oldLogin, oldRead
	})
}

func isLoginCheck(r *http.Request) bool {
	q := r.URL.Query()
	return r.Method == http.MethodPost && r.URL.Path == "/" && q.Get("code") == "2" && q.Get("asyn") == "1" && q.Get("id") == ""
}

func isAuthenticatedRead(r *http.Request) bool {
	q := r.URL.Query()
	return r.Method == http.MethodPost && r.URL.Path == "/" && q.Get("code") == "2" && q.Get("asyn") == "1" && q.Get("id") != ""
}

func TestLoginRetriesTransientHTTP408(t *testing.T) {
	withFastRetries(t)
	cfg := tplinkemu.DefaultConfig()
	cfg.Password = "routerpw"
	emu, err := tplinkemu.New(cfg)
	if err != nil {
		t.Fatalf("tplinkemu.New: %v", err)
	}
	emulator := emu.Handler()
	var checks int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLoginCheck(r) && atomic.AddInt32(&checks, 1) <= 2 {
			w.WriteHeader(http.StatusRequestTimeout)
			_, _ = w.Write([]byte("busy"))
			return
		}
		emulator.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ctx := context.Background()
	sess, err := New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open should retry transient HTTP 408: %v", err)
	}
	defer sess.Close(ctx)
	if got := atomic.LoadInt32(&checks); got != 3 {
		t.Fatalf("loginCheck attempts = %d, want 3 (two 408s then success)", got)
	}
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot after retried login: %v", err)
	}
	if len(snap.Interfaces) != 6 || snap.Interfaces[0].SSID != "TestWiFi" {
		t.Fatalf("unexpected snapshot after retry: %+v", snap.Interfaces)
	}
}

func TestLoginBusyHTTP408ExhaustedHasClearError(t *testing.T) {
	withFastRetries(t)
	var checks int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLoginCheck(r) {
			atomic.AddInt32(&checks, 1)
			w.WriteHeader(http.StatusRequestTimeout)
			_, _ = fmt.Fprint(w, "busy")
			return
		}
		t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := New().Open(context.Background(), srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err == nil {
		t.Fatal("expected error when router is persistently busy")
	}
	msg := strings.ToLower(err.Error())
	for _, want := range []string{"busy", "http 408", "try again"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("busy error missing %q: %v", want, err)
		}
	}
	wantAttempts := int32(1 + len(loginRetryDelays))
	if got := atomic.LoadInt32(&checks); got != wantAttempts {
		t.Fatalf("loginCheck attempts = %d, want %d", got, wantAttempts)
	}
}

func TestAuthenticatedReadsRetryTransientHTTP408(t *testing.T) {
	withFastRetries(t)
	cfg := tplinkemu.DefaultConfig()
	cfg.Password = "routerpw"
	emu, err := tplinkemu.New(cfg)
	if err != nil {
		t.Fatalf("tplinkemu.New: %v", err)
	}
	emulator := emu.Handler()
	var failReads int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAuthenticatedRead(r) {
			for {
				cur := atomic.LoadInt32(&failReads)
				if cur <= 0 || !atomic.CompareAndSwapInt32(&failReads, cur, cur-1) {
					break
				}
				w.WriteHeader(http.StatusRequestTimeout)
				_, _ = fmt.Fprint(w, "busy")
				return
			}
		}
		emulator.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ctx := context.Background()
	// Two 408s hit the device-info RPC inside Open; the whole read-only open
	// is retried and succeeds on the third attempt.
	atomic.StoreInt32(&failReads, 2)
	sess, err := New().Open(ctx, srv.URL, driver.Credentials{Username: "admin", Password: "routerpw"})
	if err != nil {
		t.Fatalf("Open should retry transient RPC 408: %v", err)
	}
	defer sess.Close(ctx)
	if atomic.LoadInt32(&failReads) != 0 {
		t.Fatal("test did not inject the expected read failures during Open")
	}

	// Two more 408s hit the WiFi snapshot RPC; rpcRead retries internally.
	atomic.StoreInt32(&failReads, 2)
	snap, err := sess.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot should retry transient RPC 408: %v", err)
	}
	if atomic.LoadInt32(&failReads) != 0 {
		t.Fatal("Snapshot did not consume the expected transient failures")
	}
	if len(snap.Interfaces) != 6 || snap.Interfaces[0].CurrentKey != "tplinkpassword" {
		t.Fatalf("unexpected snapshot after retried read: %+v", snap.Interfaces[0])
	}
}
