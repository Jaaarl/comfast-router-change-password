# WiFi Rotator

A small, memory-conscious web app for changing the WiFi passwords of routers and access points in one click. It is designed to run on a **Banana Pi M2 Berry (1 GB RAM)** as a single Go binary with an embedded web UI.

**Current driver:** COMFAST access points using the SHpack JSON CGI API, verified against the **COMFAST CF-EW72V2**, firmware **CF-EW72V2-V2.6.0.1**.

## What it does

- Add a router/AP once (URL, admin username, admin password); credentials are encrypted at rest.
- Shows device info, work mode, AP interfaces, and bridge/repeater uplink SSID.
- One-click password change across selected devices:
  - enter a custom password (8–63 printable ASCII characters), or
  - generate a unique 20-character password per device (recommended), or
  - generate one shared 20-character password for all selected devices.
- Only **enabled, password-protected access point interfaces** are changed. Disabled SSIDs, hidden management SSIDs, LAN/WAN settings, and WDS/repeater uplink credentials are preserved.
- **Unified / combined 2.4 GHz + 5 GHz WiFi mode is supported.** When combined mode is enabled on a COMFAST device, the app keeps combined mode enabled, applies one shared password to both bands of each unified SSID, and does not split the bands back into separate networks.
- After saving, the app logs in again, waits for the device to come back, and verifies:
  - every targeted interface has the new key,
  - SSIDs and work mode are unchanged,
  - unrelated interfaces are unchanged,
  - bridge/repeater uplink credentials are unchanged,
  - the result is stable: two matching read-backs separated by a short settling period are required, so a brief mid-restart response is not reported as final success.
- Job history with viewable/copyable passwords and rollback to previously recorded keys.
- App login with PBKDF2-hashed password, server-side sessions, CSRF protection, login rate limiting, and security headers.

## Live verification

The app was tested live against a **COMFAST CF-EW72V2 (CF-EW72V2-V2.6.0.1)** operating as a WDS bridge, in both separate-band mode and unified/combined mode:

- **Separate mode:** both enabled AP interfaces (2.4 GHz and 5 GHz) were changed through the app's one-click flow and confirmed by a fresh router login.
- **Combined mode:** with `combine_wifi.enable=1`, a one-click change kept combined mode enabled and verified both bands used the new password; rollback restored the previous password and still kept combined mode enabled. A fresh router login confirmed `combine_wifi.enable=1`, matching SSIDs/keys on both bands, hidden management SSIDs unchanged, WDS uplink and LAN untouched, and radio settings preserved.
- **Post-save settling:** after a save, the combined-mode WDS link briefly flapped before becoming stable. The app's stability check waited through that flap and reported success only when the device stayed reachable; the router was immediately reachable after the job returned.
- The hidden management SSIDs remained disabled with their original keys, the uplink profile was untouched, WDS mode and LAN address were unchanged, and the router stayed reachable.
- The web UI was also exercised in a headless browser (sign in, device card, password change, result display, secret reveal/copy controls).

## Quick start

Requires Go 1.24 or newer.

```bash
go test ./...
go run ./cmd/wifirotate -addr :8080 -data ./data
```

Open `http://<server-ip>:8080/`, create an app password, then add a device.

Flags / environment variables:

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `-addr` | `WIFIROTATE_ADDR` | `:8080` | HTTP listen address |
| `-data` | `WIFIROTATE_DATA` | `data` | Directory for `store.json` and `master.key` |

A local Windows build is already available at `bin/wifirotate.exe`; the ARMv7 Linux build for the Banana Pi is at `dist/wifirotate-linux-armv7`.

## Build and deploy to Banana Pi M2 Berry

The M2 Berry uses an Allwinner R40 (32-bit ARMv7), so build with `GOARCH=arm GOARM=7`.

```bash
# Cross-compile from any OS with Go installed
GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags "-s -w" -o dist/wifirotate-linux-armv7 ./cmd/wifirotate
```

On the Pi (Armbian/Debian example):

```bash
sudo useradd --system --home /var/lib/wifirotate --shell /usr/sbin/nologin wifirotate
sudo install -d -m 700 -o wifirotate -g wifirotate /var/lib/wifirotate
sudo install -m 755 wifirotate-linux-armv7 /opt/wifirotate/wifirotate
sudo cp deploy/wifirotate.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now wifirotate
```

Then open `http://<pi-ip>:8080/` and complete first-run setup.

### Memory footprint

- Single static binary (~8 MB on disk), no Node/Python runtime, no database server, no headless browser.
- Encrypted JSON store in memory; secrets encrypted with AES-256-GCM using `master.key` (32 random bytes, mode `0600`; the data directory is mode `0700`).
- Device jobs run with at most **3 concurrent workers**, short HTTP timeouts, and a 2-minute cap per device.
- The provided `deploy/wifirotate.service` sets `MemoryHigh=96M`, `MemoryMax=128M`, and `GOMEMLIMIT=80MiB`.
- Frontend is three small embedded files (HTML/CSS/JS) with no framework or external assets.

### Banana Pi networking note

Run the Pi on a **wired Ethernet connection or a separate management network**. If the Pi is connected to the same WiFi SSID it is changing, it will disconnect itself and cannot verify or roll back the change. Also, changing a WDS-bridge AP's broadcast SSIDs does not change its upstream router; adding a future TP-Link driver will require coordinating upstream and bridge credentials.

## Security model

- The app stores router admin passwords and WiFi keys, so it must be treated as a sensitive management service.
- App password hashes use PBKDF2-HMAC-SHA256 (210,000 iterations, per-install salt).
- Session cookies are `HttpOnly`, `SameSite=Strict`; sessions live only in memory and expire after 12 hours.
- All state-changing API calls require a per-session `X-CSRF-Token` header.
- Device admin passwords, old job keys, and new job keys are encrypted at rest; device snapshots never store current WiFi keys.
- API responses never include stored router admin passwords or keys from snapshots. Job results intentionally show old/new WiFi keys to the signed-in app user.
- Router management interfaces (including COMFAST's) are HTTP-only; use a trusted LAN or VPN. The app does not trust proxy headers and rate-limits failed app sign-ins per source IP.

## API overview

All endpoints except `/api/status`, `/api/setup`, and `/api/login` require the session cookie. Mutating endpoints also require `X-CSRF-Token`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/status` | Setup state, auth state, CSRF token when signed in |
| POST | `/api/setup` | Create app password (first run only) |
| POST | `/api/login` | Sign in |
| POST | `/api/logout` | Sign out |
| GET | `/api/devices` | List managed devices |
| POST | `/api/devices` | Add and probe a device |
| DELETE | `/api/devices/{id}` | Remove a device from the app |
| POST | `/api/devices/{id}/refresh` | Re-read device info and WiFi interfaces |
| POST | `/api/change` | Run password change job (`device_ids`, `mode`, optional `password`) |
| GET | `/api/jobs` | Recent jobs, newest first |
| POST | `/api/jobs/{id}/rollback` | Roll back a change job |

## COMFAST driver details

The driver in `internal/drivers/comfast` reproduces the router's own WiFi page request flow:

1. Prime the session with `POST /cgi-bin/system-status?method=GET&section=language` and `section=first_login`.
2. Log in with `POST /cgi-bin/login` using the firmware's expected form-urlencoded content type and raw JSON body; session is kept via `COMFAST_SESSIONID`.
3. Read `POST /cgi-bin/mbox-config?method=GET&section=guide_config` and `section=firmware_version_get`.
4. Build a save payload matching `wifi.js`:
   - separate mode: `config_get` layout (8 slots per radio, radio `txpower` removed, AP slots rebuilt, hidden management slot preserved, `combine_wifi.enable=0`);
   - combined mode: `configCombine` layout — the shared SSID/password list from radio0 is applied to both radios, both bands get the same password, radio-level combined options are preserved, `combine_wifi.enable=1` is kept, and hidden management slots stay untouched. Requesting only one band in combined mode updates and reports both bands so rollback stays complete; conflicting passwords for the two bands of one unified SSID are rejected before writing.
5. Save with `POST /cgi-bin/mbox-config?method=SET&section=guide_config`.
6. If the save response is lost while the radios restart, treat the outcome as uncertain and verify by logging in again.
7. Verification requires matching read-backs separated by a 4-second stability interval (60-second total timeout), which absorbs delayed radio/WDS-link flaps after a save.

Current limitations of this driver:

- In combined mode, the router's shared SSID layout is expected to be contiguous from slot 0 across all radios (the normal COMFAST layout); unusual layouts are refused before writing.
- Interface IDs are interface names (`wlan0`, `wlan8`, ...); the driver targets enabled AP slots from the router's slot layout.
- The COMFAST web UI appears to be single-session friendly; avoid staying logged into the router's own web UI while rotating passwords.
- Only the SHpack-based COMFAST family has been verified. Other brands (TP-Link, etc.) need their own driver implementations behind `internal/driver.Driver`.

## Tests

```bash
go test ./...
go vet ./...
```

- `internal/drivers/comfast`: fake SHpack router tests for login, info, snapshot, separate-mode payload construction, key-only changes, idempotency, validation-before-write, combined-mode payload preservation, single-band request synchronization, combined-mode conflict rejection, combined rollback, save errors, uncertain outcomes, and session re-login.
- `internal/store`: encryption-at-rest checks, master-key checks, device/job persistence.
- `internal/server`: full HTTP flow with a fake driver — setup, CSRF, device add, change, verification, rollback, combined-mode change/rollback, post-save flap absorption by the stability check, auth/logout, secret-leak checks.

## Project layout

```text
cmd/wifirotate/              executable entry point
internal/driver/             vendor-neutral driver types + registry
internal/drivers/comfast/    COMFAST SHpack driver + tests
internal/store/              encrypted JSON store + tests
internal/server/             HTTP API, auth, job orchestration + tests
web/                         embedded HTML/CSS/JS UI
deploy/wifirotate.service    hardened systemd unit with memory limits
```
