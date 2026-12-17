# WiFi Rotator

A small, memory-conscious web app for changing the WiFi passwords of routers and access points in one click. It is designed to run on a **Banana Pi M2 Berry (1 GB RAM)** as a single Go binary with an embedded web UI.

**Supported drivers:**

- **COMFAST** access points using the SHpack JSON CGI API — verified live against the **COMFAST CF-EW72V2**, firmware **CF-EW72V2-V2.6.0.1**.
- **TP-Link Archer A6 V4** using the encrypted SU/MER RPC API of firmware 1.12/1.13 — verified live against **Archer A6 4.0**, firmware **1.13.6 Build 240430 Rel.54880n(5553)**, in Smart Connect mode; Smart Connect off mode is covered by the bundled protocol emulator tests.

## What it does

- Add a router/AP once (URL, admin username, admin password); credentials are encrypted at rest.
- Shows device info, work mode, AP interfaces, and bridge/repeater uplink SSID.
- One-click password change across selected devices:
  - enter a custom password (8–63 printable ASCII characters), or
  - generate a unique 20-character password per device (recommended), or
  - generate one shared 20-character password for all selected devices.
- Only **enabled, password-protected access point interfaces** are changed. Disabled SSIDs, hidden management SSIDs, LAN/WAN settings, and WDS/repeater uplink credentials are preserved.
- **Unified / combined 2.4 GHz + 5 GHz WiFi mode is supported for both drivers.**
  - On COMFAST, combined mode (`combine_wifi.enable=1`) is kept enabled and both bands of each unified SSID get the same password.
  - On TP-Link, **Smart Connect** state is detected and preserved: when Smart Connect is on, both enabled host bands are updated together with one shared password and conflicting per-band passwords are rejected; when Smart Connect is off, the 2.4 GHz and 5 GHz host networks are updated independently (the app still sets the same new password on both enabled host networks in a one-click change) and Smart Connect is not enabled.
  - Guest and IoT networks on TP-Link are left untouched.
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

### TP-Link Archer A6 V4 live verification

Verified live against **TP-Link Archer A6 4.0**, firmware **1.13.6 Build 240430 Rel.54880n(5553)**, with Smart Connect enabled and guest 2.4 GHz active:

- Driver auto-detection identified the router as `tplink-archer-a6-v4` and reported both enabled host networks as changeable with `combined=true` (Smart Connect).
- A one-click change updated both host bands and verified the read-back (about 9 seconds including the stability check).
- An independent read of the router's configuration blocks confirmed **only** the two host `cPskSecret` fields changed: Smart Connect stayed enabled, host SSIDs were unchanged, radio blocks, guest networks and IoT settings were untouched.
- Rollback restored the previous host passwords and kept Smart Connect enabled. A full field-by-field comparison of the read blocks against the pre-test snapshot showed **0 differences**.
- Smart Connect off mode (separate 2.4 GHz / 5 GHz host networks, per-band changes) is covered by the bundled protocol emulator tests; the router was left in its original Smart Connect state.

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

### Local TP-Link Archer A6 V4 emulator

For testing without the router, the project includes a protocol-level emulator that implements the same login challenge, AES/RSA key exchange, signed encrypted RPC frames and block read/write protocol used by the Archer A6 V4 SU/MER web API. Fixture values are synthetic placeholders.

```bash
go run ./cmd/tplink-emu -addr 127.0.0.1:8090
# defaults: admin password "admin", Smart Connect ON, SSID "TestWiFi" on both bands,
# WiFi password "tplinkpassword"
```

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `-addr` | `127.0.0.1:8090` | Listen address |
| `-password` | `admin` | Router management password |
| `-smart-connect` | `true` | Smart Connect on (`-smart-connect=false` for separate bands) |
| `-ssid2g` | `TestWiFi` | 2.4 GHz host SSID |
| `-ssid5g` | `TestWiFi_5G` | 5 GHz host SSID (only when Smart Connect is off) |
| `-wifi-password` | `tplinkpassword` | WiFi key for enabled host bands |
| `-enable-2g` / `-enable-5g` | `true` | Enable each host band |

Add `http://127.0.0.1:8090` in WiFi Rotator with username `admin` and the emulator management password. For example, to emulate Smart Connect off with separate host networks:

```bash
go run ./cmd/tplink-emu -addr 127.0.0.1:8090 -smart-connect=false -ssid2g "Home 2.4" -ssid5g "Home 5" -wifi-password "tplinkpassword"
```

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

Run the Pi on a **wired Ethernet connection or a separate management network**. If the Pi is connected to the same WiFi SSID it is changing, it will disconnect itself and cannot verify or roll back the change. Also, changing a WDS-bridge AP's broadcast SSIDs does not change its upstream router; when rotating an upstream TP-Link router that a COMFAST bridge depends on, update the bridge's uplink credentials in the right order so the link is not lost (the current COMFAST driver preserves `wwan` settings during AP password changes).

## Security model

- The app stores router admin passwords and WiFi keys, so it must be treated as a sensitive management service.
- App password hashes use PBKDF2-HMAC-SHA256 (210,000 iterations, per-install salt).
- Session cookies are `HttpOnly`, `SameSite=Strict`; sessions live only in memory and expire after 12 hours.
- All state-changing API calls require a per-session `X-CSRF-Token` header.
- Device admin passwords, old job keys, and new job keys are encrypted at rest; device snapshots never store current WiFi keys.
- API responses never include stored router admin passwords or keys from snapshots. Job results intentionally show old/new WiFi keys to the signed-in app user.
- Router management interfaces (including COMFAST's) are HTTP-only unless local HTTPS is enabled on the TP-Link (self-signed certificates are accepted for HTTPS device URLs); use a trusted LAN or VPN. The app does not trust proxy headers and rate-limits failed app sign-ins per source IP.
- TP-Link allows only one local management session/token generation at a time; being logged into the router's own web UI can invalidate the app's session, and a fresh login may log the browser out. The driver authenticates freshly for each operation and logs out when done.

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
- Only the SHpack-based COMFAST family has been verified. Other COMFAST models/firmware families need their own probe or driver behind `internal/driver.Driver`.

## TP-Link Archer A6 V4 driver details

The driver in `internal/drivers/tplink` targets the Archer A6 V4 (AC1200, firmware 1.12/1.13 SU web UI). It talks directly to the encrypted RPC API observed on real hardware, without a browser. Protocol flow:

1. `POST /?code=2&asyn=1` with body `loginCheck` (no session) returns HTTP 401 framed text containing a per-login challenge key and alphabet.
2. The web UI's `$.su.encrypt` obfuscation is reproduced: the admin password is transformed with the built-in key/alphabet, then combined with the challenge key/alphabet to form the session token (`id` query parameter).
3. `POST /?code=16&asyn=0` with body `get` returns the router's RSA public key (512-bit, exponent 010001) and signing sequence.
4. `POST /?code=7&asyn=0&id=<token>` logs in; `POST /?code=16&asyn=0&id=<token>` with body `set <RSA(aesKey)>` registers a fresh per-session 16-digit AES-128 key/IV; `POST /?code=7&asyn=1&id=<token>` confirms the session.
5. Regular RPC calls are `POST /?code=<code>&asyn=<asyn>&id=<token>` with body `sign=<hex>\r\ndata=<base64>`. `sign` is the RSA PKCS#1 v1.5 encryption (53-character chunks) of `k=<aesKey>&i=<aesIV>&s=<seq+len(data)>`; `data` is AES-128-CBC/PKCS#7 ciphertext of the plaintext block request. Responses are AES-encrypted framed text beginning with a numeric error code.
6. Device identity is read from block `0|1,0,0` (`modelName`, `modelVer`, `hardVer`, `softVer`) and checked for Archer A6 before the driver accepts the device.
7. One encrypted read fetches blocks `54|1,0,0` (Smart Connect enable), `33|1,1,0`/`32|1,0,0` (2.4 GHz host MBSSID + radio) and `33|2,1,0`/`32|2,0,0` (5 GHz host MBSSID + radio).
8. `Snapshot`/`Info` expose the two host networks as `host_2g` and `host_5g`. `Info.Combined` and `Snapshot.Combine` mirror Smart Connect block `54`'s `enable` value. Enabled host networks with PSK security types (WPA2-PSK, WPA/WPA2 mixed, WPA3-SAE, WPA2/WPA3) and a non-empty key are changeable.
9. Password change writes complete, UI-shaped blocks back via `POST /?code=1&asyn=0&id=<token>`:
   - `33|<band>,1,0` (full MBSSID block with only `cPskSecret` replaced by the new password) followed by `32|<band>,0,0` (the radio block re-sent unchanged), in the same field order the web UI uses;
   - one write per band whose key differs: 2.4 GHz first, then 5 GHz.
10. Smart Connect behaviour:
    - **Smart Connect on:** any requested host interface is treated as the unified 2.4/5 GHz network. One password is applied to every enabled changeable host band; conflicting passwords in one request are rejected before writing; both bands are reported in `Changes` so rollback restores both. Block `54` is never written, so Smart Connect stays on.
    - **Smart Connect off:** requested bands are changed independently; block `54` is never written, so Smart Connect stays off. A one-click job still targets both enabled host networks with the same new password, while rollback restores each band's previously recorded key (which may differ).
11. Guest (`33|*|*,2,0`), IoT (`33|*|*,9,0`), radio channel/width and all other blocks are never written. Only `cPskSecret` differs in the MBSSID block.
12. If the first band write succeeds and the second fails, or a response is ambiguous, the driver reports an uncertain outcome so the job runner verifies the read-back and preserves old keys for rollback.
13. Logout uses the encrypted RPC `code=11&asyn=0`.

Notes and limitations:

- Verified live on Archer A6 4.0 firmware 1.13.6 (Smart Connect on). The Smart Connect off path and edge cases are covered against the bundled protocol emulator.
- WPA2/WPA3 PSK host networks with a non-empty key are changeable; open, WEP and enterprise (RADIUS) host networks are shown but not targeted.
- Guest and IoT networks are not exposed as interfaces and are never modified.
- TP-Link allows one local management session at a time; avoid staying logged into the router's own web UI while rotating passwords.
- The driver uses the HTTP (or self-signed HTTPS) management interface; the RSA/AES envelope is part of the router protocol, not a substitute for a trusted management network.

## Tests

```bash
go test ./...
go vet ./...
```

- `internal/drivers/comfast`: fake SHpack router tests for login, info, snapshot, separate-mode payload construction, key-only changes, idempotency, validation-before-write, combined-mode payload preservation, single-band request synchronization, combined-mode conflict rejection, combined rollback, save errors, uncertain outcomes, and session re-login.
- `internal/drivers/tplink`: protocol emulator tests for login key exchange, wrong-password and unsupported-model rejection, Smart Connect on/off snapshots, unified change propagation and conflict rejection, independent per-band changes, idempotency, validation-before-write, special-character keys/SSIDs, write-failure outcomes, rollback and re-login after logout.
- `internal/tplinkemu`: in-memory Archer A6 V4 SU/MER RPC emulator (challenge token, 1024-bit test RSA key exchange, AES-128-CBC encrypted RPC frames, signature/sequence validation, block reads/writes, Smart Connect, logout challenge rotation, write-failure injection).
- `internal/store`: encryption-at-rest checks, master-key checks, device/job persistence.
- `internal/server`: full HTTP flow with a fake driver — setup, CSRF, device add, change, verification, rollback, combined-mode change/rollback, post-save flap absorption by the stability check, auth/logout, secret-leak checks — plus end-to-end TP-Link Archer A6 V4 integration tests (real driver + protocol emulator, driver auto-detection with COMFAST registered first, Smart Connect on and off).

## Project layout

```text
cmd/wifirotate/              executable entry point
cmd/tplink-emu/              local Archer A6 V4 protocol emulator
internal/driver/             vendor-neutral driver types + registry
internal/drivers/comfast/    COMFAST SHpack driver + tests
internal/drivers/tplink/     TP-Link Archer A6 V4 SU/MER RPC driver + tests
internal/tplinkemu/          Archer A6 V4 protocol emulator implementation
internal/store/              encrypted JSON store + tests
internal/server/             HTTP API, auth, job orchestration + tests
web/                         embedded HTML/CSS/JS UI
deploy/wifirotate.service    hardened systemd unit with memory limits
```
