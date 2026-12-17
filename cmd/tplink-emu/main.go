// Command tplink-emu runs a local protocol-level emulator of a TP-Link Archer
// A6 V4 (firmware 1.12/1.13 SU/MER RPC API) so the TP-Link driver and the app
// can be exercised without physical hardware.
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

	"wifirotate/internal/tplinkemu"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address")
	password := flag.String("password", "admin", "router admin password")
	ssid2g := flag.String("ssid2g", "TestWiFi", "2.4 GHz host SSID")
	ssid5g := flag.String("ssid5g", "TestWiFi_5G", "5 GHz host SSID (used only when Smart Connect is off)")
	wifiPassword := flag.String("wifi-password", "tplinkpassword", "WiFi password for enabled host bands")
	smartConnect := flag.Bool("smart-connect", true, "enable Smart Connect (one unified SSID/password for both bands)")
	enable2g := flag.Bool("enable-2g", true, "enable the 2.4 GHz host network")
	enable5g := flag.Bool("enable-5g", true, "enable the 5 GHz host network")
	flag.Parse()

	cfg := tplinkemu.Config{
		Password:       *password,
		SmartConnect:   *smartConnect,
		SSID2G:         *ssid2g,
		SSID5G:         *ssid5g,
		WiFiPassword2G: *wifiPassword,
		WiFiPassword5G: *wifiPassword,
		Enable2G:       *enable2g,
		Enable5G:       *enable5g,
	}
	if cfg.SmartConnect {
		cfg.SSID5G = cfg.SSID2G
	}
	emu, err := tplinkemu.New(cfg)
	if err != nil {
		log.Fatalf("emulator startup failed: %v", err)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           emu.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("TP-Link Archer A6 V4 emulator listening on http://%s", *addr)
		log.Printf("Management password: %s", cfg.Password)
		state := emu.State()
		log.Printf("Smart Connect: %v", state.SmartConnect)
		for i, b := range state.Bands {
			band := "2.4 GHz"
			if i == 1 {
				band = "5 GHz"
			}
			log.Printf("%s: enabled=%v SSID=%q password=%q", band, b.Enabled, b.SSID, b.Key)
		}
		log.Printf("Model: %s %s | Hardware: %s | Firmware: %s", cfg.Model, cfg.ModelVer, cfg.HardwareVersion, cfg.FirmwareVersion)
		errCh <- srv.ListenAndServe()
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("emulator server error: %v", err)
		}
	case sig := <-stop:
		log.Printf("shutting down emulator (%s)", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}
