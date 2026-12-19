// Command wifirotate runs the one-click WiFi password rotation web app.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"wifirotate/internal/driver"
	"wifirotate/internal/drivers/comfast"
	"wifirotate/internal/drivers/eap"
	"wifirotate/internal/drivers/openwrt"
	"wifirotate/internal/drivers/tplink"
	"wifirotate/internal/server"
	"wifirotate/internal/store"
)

func main() {
	addr := flag.String("addr", envOr("WIFIROTATE_ADDR", ":8080"), "HTTP listen address")
	dataDir := flag.String("data", envOr("WIFIROTATE_DATA", "data"), "directory for encrypted app data")
	flag.Parse()

	st, err := store.Open(*dataDir)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}
	reg := driver.NewRegistry()
	reg.Register(comfast.New())
	reg.Register(tplink.New())
	reg.Register(openwrt.New())
	reg.Register(eap.New())

	app := server.New(st, reg)
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	app.Start(bgCtx)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("WiFi Rotator %s listening on %s (data: %s)", server.Version, *addr, *dataDir)
		errCh <- srv.ListenAndServe()
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	case sig := <-stop:
		log.Printf("shutting down (%s)", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
