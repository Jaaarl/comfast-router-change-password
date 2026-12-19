# WiFi Rotator

A small, memory-conscious web app for changing the WiFi passwords of routers and access points in one click. It is designed to run on a **Banana Pi M2 Berry (1 GB RAM)** as a single Go binary with an embedded web UI.

**Supported drivers:**

- **COMFAST** access points using the SHpack JSON CGI API - verified live against the **COMFAST CF-EW72V2**, firmware **CF-EW72V2-V2.6.0.1**.
- **TP-Link Archer A6 V4** using the encrypted SU/MER RPC API of firmware 1.12/1.13 - verified live against **Archer A6 4.0**, firmware **1.13.6 Build 240430 Rel.54880n(5553)**, in Smart Connect mode; Smart Connect off mode is covered by the bundled protocol emulator tests.
- **OpenWrt LuCI/ubus** (modern JavaScript LuCI) - verified live against a **COMFAST CF-E314N v2** running **OpenWrt 25.12.0 r32713-f919e7899d** (`comfast,cf-e314n-v2`). Reads and writes wireless AP interfaces through UCI over ubus, including per-SSID key changes and rollback.
- **TP-Link EAP standalone** access points using the legacy `/data/*.json` web API - verified live against a **TP-Link EAP110-Outdoor**, firmware **5.0.7 Build 20230410 Rel. 69645(5553)**, hardware 3.0, for per-SSID key changes and rollback.

## What it does

- Add a router/AP once (URL, admin username, admin password); credentials are encrypted at rest.
- Shows device info, work mode, AP interfaces, and bridge/repeater uplink SSID.
- **Automatic device refresh.** Every time you sign in or open/reload the app dashboard, every saved device is re-probed so **Last seen**, firmware/model info and the current SSID/interface list reflect the router's live state. Failed probes keep the previous snapshot and show the error on the device card. Refresh passes run with at most 3 concurrent workers and are serialized with jobs on the same device; the manual per-device **Refresh** button remains available.
  - Saved-device refreshes reuse the driver already identified when the device was added; COMFAST / TP-Link / OpenWrt / EAP auto-detection only runs when adding a new device. This prevents unnecessary probes against a saved device.
  - For TP-Link Archer A6 read-only operations (login, device-info read and WiFi snapshot), transient `HTTP 408` (busy/timeout), `429`, `5xx` and timeout/EOF responses are retried with increasing backoff (up to 5 attempts). Writes are never auto-retried. If the router stays busy, the error explains that and suggests closing the Archer A6 web UI/Tether app and trying Refresh again.
- **Per-SSID selection.** The change panel lists every enabled, password-protected SSID name available on the selected devices with a checkbox (`Select all` / `Clear` shortcuts included). Nothing is changed unless its SSID checkbox is checked. Unchecked SSIDs on the same router keep their current passwords, and the backend verifies they stayed unchanged.
- One-click password change for the checked SSIDs across selected devices:
  - enter a custom password (8–63 printable ASCII characters), or
  - generate a unique 20-character password per device (recommended), or
  - generate one shared 20-character password for all selected devices.
- Only **enabled, password-protected access point interfaces whose SSID is checked** are changed. Disabled SSIDs, hidden management SSIDs, LAN/WAN settings, and WDS/repeater uplink credentials are preserved.
- **Unified / combined 2.4 GHz + 5 GHz WiFi mode is supported by the COMFAST SHpack and TP-Link drivers.**
  - On COMFAST SHpack, combined mode (`combine_wifi.enable=1`) is kept enabled and both bands of each unified SSID get the same password; separate-band SSIDs can be targeted individually by SSID name.
  - On TP-Link, **Smart Connect** state is detected and preserved: when Smart Connect is on, both enabled host bands form one unified host SSID/password (selecting that SSID changes both host bands and conflicting per-band passwords are rejected); guest and IoT BSSIDs remain independent and can be selected individually. When Smart Connect is off, host bands are independent too, and Smart Connect is never turned on by the app.
  - On OpenWrt, each `wifi-iface` AP section is independent; radios/bands are mapped from the UCI `wifi-device` settings, and only targeted AP sections have their `key` changed.
  - On standalone TP-Link EAP, each SSID slot is independent (for example `radio0-ssid1`/`radio0-ssid2` on 2.4 GHz). Only the targeted SSID's `psk_key` is changed; other SSIDs, radio state, guest, rate-limit, hidden/broadcast and security settings are preserved.
- After saving, the app logs in again, waits for the device to come back, and verifies:
  - every targeted interface has the new key,
  - SSIDs and work mode are unchanged,
  - unrelated interfaces are unchanged,
  - bridge/repeater uplink credentials are unchanged,
  - the result is stable: two matching read-backs separated by a short settling period are required, so a brief mid-restart response is not reported as final success.
  - if verification still fails, the app retries the password write **once** for that device and verifies once more, so a dropped/ignored first write can still verify without creating an endless apply/verify loop.
- Job history with viewable/copyable passwords and rollback to previously recorded keys.
- **Optional Telegram integration** (off by default; configured in the web UI):
  - After each password-change or rollback job, sends the new (or restored) WiFi passwords for successful/unverified changes **only to the configured Telegram group chat**. The concise message shows `Status:`, `Selected SSIDs:` and `Password:` (a shared password is printed once; different passwords are listed with the affected devices/SSIDs). Error results (failed or unverified) also include the device and the reason, for example partial/unverified read-back verification failure. Old passwords and admin credentials are never included.
  - The latest password-bearing notification replaces the previous one: the bot deletes its previously tracked password message from the group after posting the new message (tracked in the encrypted store, so it survives restarts). Failed-job notices never delete the last working password message.
  - A Telegram bot command flow in a **private chat** can change a selected SSID's password: `/change` asks for the app password first, then **refreshes every saved device** (showing its current SSIDs and skipping devices that fail to refresh), lists the available SSIDs by number, asks for the new WiFi password, and waits for explicit confirmation before running the same verified/rollback-capable job runner as the web UI.
  - The bot only accepts `/change` in private chats (group chats can only use `/id` for setup). App-password attempts are rate-limited (5 failures per Telegram user per 10 minutes), authorization expires after 10 minutes, failed attempts and password-echo prevention are built in, and an optional Telegram user-ID allowlist restricts who can start `/change`.
  - Bot commands are `/change`, `/cancel`, `/id`, and `/help`. The private-chat flow also provides inline keyboard buttons for SSID selection (tap one SSID to continue, or Cancel) and Yes/Cancel confirmation. The confirmation prompt displays the new password and is deleted after confirming; the app-password prompt is deleted after successful authentication, and the “App password accepted. Refreshing…” progress message is deleted once the refresh finishes.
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
- **Per-SSID selection (live):**
  - With the router exposing a unified host SSID (2.4 + 5 GHz) and an active 2.4 GHz guest SSID alongside disabled 5 GHz guest and IoT networks, the app listed all six BSSID slots.
  - Selecting **only the host SSID** changed only the two host blocks (`33|1,1,0` and `33|2,1,0` `cPskSecret`); the guest network stayed byte-for-byte unchanged. Rollback restored the original host keys.
  - Selecting **only the guest SSID** (including a password containing `&` and spaces) changed only `33|1,2,0` `cPskSecret`; both host bands, the disabled networks, guest/IoT settings, Smart Connect and radio blocks were untouched. Rollback restored the guest key.
  - A final full comparison against the baseline read showed **362 fields checked, 0 differences**.
  - The web UI was driven in a headless browser: initially no SSID was checked and the change button was disabled; checking only the guest SSID showed “Change password · 1 SSID · 1 device”; submitting changed only the guest network; the rollback button restored it. No console errors.
- Smart Connect off mode (separate 2.4 GHz / 5 GHz host networks, per-band changes) is covered by the bundled protocol emulator tests; the router was left in its original Smart Connect state and original passwords.

### OpenWrt / COMFAST CF-E314N v2 live verification

Verified live against a **COMFAST CF-E314N v2** (`comfast,cf-e314n-v2`) running **OpenWrt 25.12.0 r32713-f919e7899d** using the pasted admin URL path `/cgi-bin/luci/admin/system/admin`:

- The driver normalized the LuCI admin path to the router root, logged in through LuCI (`root`), and read `system.board` over ubus: model `COMFAST CF-E314N v2`, firmware `OpenWrt 25.12.0 r32713-f919e7899d`.
- The wireless snapshot exposed three AP sections on `radio0` (2.4 GHz): the disabled/open `default_radio0` SSID (`OpenWrt`), and two enabled, changeable `psk2+ccmp` networks (`wifinet1` = `lagoland` on `phy0-ap0`, `wifinet2` = `lagoland cctv` on `phy0-ap1`), with the correct enabled/changeable flags.
- A controlled live write test changed **only** the guest `wifinet2` (`lagoland cctv`) key through UCI `set` -> `apply` (rollback protected) -> `confirm`. A fresh login verified the host `wifinet1` (`lagoland`) key and the disabled open SSID were untouched, then the driver rolled back `wifinet2` and a final fresh login confirmed the original guest key was restored. No credentials are printed in test logs.

### TP-Link EAP110-Outdoor live verification

Verified live against a **TP-Link EAP110-Outdoor** (`192.168.0.210`), firmware **5.0.7 Build 20230410 Rel. 69645(5553)**, hardware 3.0:

- Driver auto-detection identified the device as `tplink-eap` and reported `TP-Link EAP110-Outdoor`, firmware `5.0.7 Build 20230410 Rel. 69645(5553)`, board `3.0`, LAN IP `192.168.0.210`.
- The snapshot listed both enabled, changeable 2.4 GHz WPA/WPA2-PSK SSIDs: `radio0-ssid1` (`lagoland cctv`) and `radio0-ssid2` (`lagoland`).
- A controlled live per-SSID change updated **only** `radio0-ssid1`'s password through the `/data/wireless.ssids.json` `operation=update` form protocol. A fresh login confirmed the new guest key, while the `lagoland` host SSID and all unrelated SSID fields stayed unchanged.
- The driver then rolled back `radio0-ssid1`; a final fresh login confirmed both original keys were restored. No credentials are printed in test logs.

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

### Telegram integration setup

Telegram support is disabled until you configure it in the app's **Telegram integration** panel. The bot uses outbound HTTPS long polling to `api.telegram.org`, so the Pi needs outbound internet access but no public IP, port forwarding, or webhook.

1. Create a bot with Telegram's `@BotFather` and copy its bot token. Treat the token like a password: it grants full control of the bot.
2. Add the bot to the private group that should receive new WiFi passwords. Send `/id` (or `/id@YourBotName` if other bots are present) in that group and note the **negative numeric group chat ID** (for example `-1001234567890`). Using the group's numeric ID is recommended so the bot targets only that exact group.
3. In the web app, open **Telegram integration**:
   - **Bot token:** paste the token from BotFather. It is encrypted at rest and never returned by the API or shown again; leave the field blank on later saves to keep the saved token.
   - **Notification group chat ID:** paste the negative group ID from step 2. `@channelusername` is also accepted, but a numeric group ID is safer.
   - Check **Enable Telegram integration** to start the bot command listener.
   - Check **Send new WiFi passwords to this group** to post new/restored passwords to that group after change/rollback jobs. Leave it unchecked to use only private-chat `/change` commands without group broadcasts.
   - Optionally set **Allowed Telegram user IDs** (comma-separated numeric user IDs from `/id` in a private chat). If set, only those users may use `/change`. The app password is still always required.
   - Save, then use **Send test message to group** to verify the bot can post to the configured group. The status badge shows the connected bot username once polling starts.
4. In a **private chat** with the bot, send `/change`:
   1. Send your app password when asked (the bot tries to delete that message; it is not stored).
   2. The bot refreshes every saved device and lists the reachable SSIDs with inline buttons. A warning is shown if any saved device could not be refreshed (those devices are skipped until they are back online).
   3. Tap the SSID button to choose it and continue to the password step (replying with its number still works as an alternative). Press **Cancel** to abort.
   4. Send the new WiFi password (8-63 printable ASCII characters).
   5. Tap **Yes** to apply or **Cancel** to abort (replying `yes`/`no` or `/cancel` still works as an alternative). After the job finishes, the temporary “Applying password change…” message is removed.

   The private-chat confirmation shows the new password so the authorized user can verify it; once confirmed, that confirmation message is deleted. The app-password prompt is deleted after successful authentication, and the “App password accepted. Refreshing…” message is deleted after the refresh completes. The final completion summary does not echo passwords; the new passwords are posted only to the configured notification group. `/id` shows your chat/user IDs, and `/help` lists commands. `/change` is refused in group chats, and group messages never trigger password changes. Each new password notification deletes the bot's previous password notification in that group; if deletion fails (for example the message is older than Telegram's 48-hour delete limit, or a supergroup restricts deletion), the new notification is still posted and the failure is logged. Older password messages sent before this feature was installed are not tracked and must be deleted manually once.

Do not run two app instances against the same bot token; Telegram only allows one active `getUpdates` consumer per bot. The last confirmed update offset is persisted so commands are not replayed after a restart.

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
| `-guest-2g` / `-guest-5g` | `false` | Enable each guest network (to test per-SSID selection) |
| `-guest-ssid2g` / `-guest-ssid5g` | `TestGuest` / `TestGuest_5G` | Guest SSID names |
| `-guest-key` | `guestpassword` | Guest WiFi password |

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

### Automatic GitHub Actions builds and releases

`.github/workflows/build.yml` runs automatically on every push (and can also be started manually from the Actions tab):

- Runs `go test ./...` and `go vet ./...`.
- Cross-compiles static (`CGO_ENABLED=0`) binaries for Linux ARMv7, Linux ARM64, Linux x86_64, Linux x86 (32-bit) and Windows x86_64, plus `wifirotate.service` and `SHA256SUMS.txt`.
- Uploads everything as the workflow artifact **`wifirotate-binaries`** (download it from the completed Actions run).
- When you push a version tag such as `v1.1.1`, it also creates/updates the matching **GitHub Release** and attaches all binaries, the systemd service and checksums automatically.

```bash
git tag -a v1.1.1 -m "WiFi Rotator v1.1.1"
git push origin v1.1.1
# Then open the repository's Releases page (or Actions run) to download.
```

For a normal branch push, no release is published — only the downloadable Actions artifact is produced. The workflow uses the repository's `GITHUB_TOKEN` with `contents: write`; no extra secret is needed.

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
- Device jobs and full refresh passes run with at most **3 concurrent workers**, short HTTP timeouts, and a 2-minute cap per device. Per-device locks prevent refresh and change jobs from opening competing admin sessions on the same router at once.
- The provided `deploy/wifirotate.service` sets `MemoryHigh=96M`, `MemoryMax=128M`, and `GOMEMLIMIT=80MiB`.
- Telegram is off by default. When enabled, it adds one outbound long-polling goroutine and one notification worker; update batches, pending bot flows (max 100), the auth-failure map, the notification queue (16 jobs) and Telegram-triggered change jobs (one at a time) are all bounded. Messages are capped below Telegram's 4096-character limit and the bot token is encrypted at rest.
- Frontend is three small embedded files (HTML/CSS/JS) with no framework or external assets.

### Banana Pi networking note

Run the Pi on a **wired Ethernet connection or a separate management network**. If the Pi is connected to the same WiFi SSID it is changing, it will disconnect itself and cannot verify or roll back the change. Also, changing a WDS-bridge AP's broadcast SSIDs does not change its upstream router; when rotating an upstream TP-Link router that a COMFAST bridge depends on, update the bridge's uplink credentials in the right order so the link is not lost (the current COMFAST driver preserves `wwan` settings during AP password changes).

## Security model

- The app stores router admin passwords and WiFi keys, so it must be treated as a sensitive management service.
- App password hashes use PBKDF2-HMAC-SHA256 (210,000 iterations, per-install salt).
- Session cookies are `HttpOnly`, `SameSite=Strict`; sessions live only in memory and expire after 12 hours.
- All state-changing API calls require a per-session `X-CSRF-Token` header.
- Device admin passwords, old job keys, new job keys, and the Telegram bot token are encrypted at rest; device snapshots never store current WiFi keys.
- API responses never include stored router admin passwords or keys from snapshots. The Telegram bot token is never returned by the API (only a `bot_token_set` flag); saving with a blank token keeps it. Job results intentionally show old/new WiFi keys to the signed-in app user.
- Telegram notifications send new/restored WiFi passwords for successful/unverified changes **only** to the configured group chat (numeric group IDs must be negative). Anyone in that group can read them, so use a private group. Change notifications never include old passwords or router admin credentials. The private-chat bot flow requires the app password, has a 5-failure/10-minute per-user limit, uses a 10-minute authorization window, attempts to delete the app-password message, shows the new password on the confirmation prompt and deletes that prompt after confirmation; final private summaries do not echo passwords. Notification failures are logged with the token redacted.
- Telegram bot commands are accepted only in private chats (only `/id` responds in groups); optional allowed user IDs add a second gate on top of the app password. The bot makes outbound HTTPS requests only; no webhook is exposed. The stored update offset is advanced before a command is processed so a restart/crash cannot replay a password-changing command.
- Router management interfaces (including COMFAST's, OpenWrt's and TP-Link EAP's) are HTTP-only unless local HTTPS is enabled; use a trusted LAN or VPN. The app does not trust proxy headers and rate-limits failed app sign-ins per source IP.
- TP-Link allows only one local management session/token generation at a time; being logged into the router's own web UI can invalidate the app's session, and a fresh login may log the browser out. During router busy periods its web server can also return HTTP 408 Request Timeout; read-only refresh/login requests retry this automatically, and a persistent error means the router is still busy — close the Archer A6 web UI/Tether app and try Refresh again. The driver authenticates freshly for each operation and logs out when done.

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
| POST | `/api/devices/{id}/refresh` | Re-read one device's info and WiFi interfaces |
| POST | `/api/devices/refresh-all` | Refresh every saved device; returns `devices` and `failed` count (probe failures are stored on each device's `last_error`) |
| POST | `/api/change` | Run password change job (`device_ids`, `mode`, optional `password`, optional `ssids` array; when `ssids` is supplied only SSIDs with those exact names are changed, an empty array is rejected, omitted keeps legacy change-all behaviour) |
| GET | `/api/jobs` | Recent jobs, newest first |
| POST | `/api/jobs/{id}/rollback` | Roll back a change job |
| GET | `/api/settings/telegram` | Telegram integration settings view (token masked as `bot_token_set`), bot username, and listener status |
| POST | `/api/settings/telegram` | Save Telegram settings (`enabled`, optional `bot_token`, `group_chat_id`, `notify_group`, `allowed_user_ids` string); blank token keeps the saved token |
| POST | `/api/settings/telegram/test` | Verify the saved bot token and send a test message to the saved group chat ID |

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
- Only the SHpack-based COMFAST family is handled by this driver. OpenWrt-based COMFAST models (for example the CF-E314N v2) use the separate OpenWrt LuCI/ubus driver; other COMFAST firmware families need their own probe or driver behind `internal/driver.Driver`.

## TP-Link Archer A6 V4 driver details

The driver in `internal/drivers/tplink` targets the Archer A6 V4 (AC1200, firmware 1.12/1.13 SU web UI). It talks directly to the encrypted RPC API observed on real hardware, without a browser. Protocol flow:

1. `POST /?code=2&asyn=1` with body `loginCheck` (no session) returns HTTP 401 framed text containing a per-login challenge key and alphabet.
2. The web UI's `$.su.encrypt` obfuscation is reproduced: the admin password is transformed with the built-in key/alphabet, then combined with the challenge key/alphabet to form the session token (`id` query parameter).
3. `POST /?code=16&asyn=0` with body `get` returns the router's RSA public key (512-bit, exponent 010001) and signing sequence.
4. `POST /?code=7&asyn=0&id=<token>` logs in; `POST /?code=16&asyn=0&id=<token>` with body `set <RSA(aesKey)>` registers a fresh per-session 16-digit AES-128 key/IV; `POST /?code=7&asyn=1&id=<token>` confirms the session.
5. Regular RPC calls are `POST /?code=<code>&asyn=<asyn>&id=<token>` with body `sign=<hex>\r\ndata=<base64>`. `sign` is the RSA PKCS#1 v1.5 encryption (53-character chunks) of `k=<aesKey>&i=<aesIV>&s=<seq+len(data)>`; `data` is AES-128-CBC/PKCS#7 ciphertext of the plaintext block request. Responses are AES-encrypted framed text beginning with a numeric error code.
6. Device identity is read from block `0|1,0,0` (`modelName`, `modelVer`, `hardVer`, `softVer`) and checked for Archer A6 before the driver accepts the device.
7. One encrypted read fetches block `54|1,0,0` (Smart Connect enable), the six host/guest/IoT MBSSID blocks `33|<band>,{1,2,9},0`, and the two host radio basic blocks `32|<band>,0,0`.
8. `Snapshot`/`Info` expose all six BSSID slots: `host_2g`, `host_5g`, `guest_2g`, `guest_5g`, `iot_2g`, `iot_5g` (each with band, SSID, security, enabled state and key). `Info.Combined` and `Snapshot.Combine` mirror Smart Connect block `54`'s `enable` value. A slot is enabled when its MBSSID block has `bEnable=1` and its band's radio/basic block (`32|band,0,0`, or the host radio block for host slots) has `bEnabled=1`. The MBSSID block's own `bEnabled` field is deliberately ignored for enablement: on real Archer A6 firmware, disabling and re-enabling the router WiFi can leave host MBSSID blocks with `bEnabled=0` while `bEnable=1` and radio `bEnabled=1` (WiFi is actually on). Any enabled slot with a PSK security type (WPA2-PSK, WPA/WPA2 mixed, WPA3-SAE, WPA2/WPA3) and a non-empty key is changeable; disabled, open, WEP and enterprise slots are listed but not targetable.
9. Password change writes complete, UI-shaped blocks back via `POST /?code=1&asyn=0&id=<token>`:
   - host: full MBSSID `33|<band>,1,0` (only `cPskSecret` replaced) followed by the host radio `32|<band>,0,0` (re-sent unchanged);
   - guest/IoT: only the guest/IoT MBSSID block (e.g. `33|1,2,0`) with `cPskSecret` replaced; no radio block;
   - field order matches the web UI's data model; only blocks for targeted SSIDs whose key differs are written.
10. Smart Connect behaviour:
    - **Smart Connect on:** only the **host** 2.4/5 GHz network is unified. Requesting any host band applies one shared password to every enabled changeable host band, rejects conflicting host passwords, and reports both host bands in `Changes` so rollback restores both. Guest and IoT SSIDs remain independent and are written only when explicitly targeted.
    - **Smart Connect off:** every requested host/guest/IoT BSSID is changed independently. Block `54` is never written, so Smart Connect stays on or off as it was.
11. Per-SSID targeting is enforced in the job runner: the checked SSID names determine which interface IDs are sent to the driver; unchecked SSID slots are not written and are verified unchanged afterwards. Only `cPskSecret` differs in each targeted MBSSID block.
12. If an earlier write succeeds and a later write fails, or a response is ambiguous, the driver reports an uncertain outcome so the job runner verifies the read-back and preserves old keys for rollback.
13. Logout uses the encrypted RPC `code=11&asyn=0`.

Notes and limitations:

- Verified live on Archer A6 4.0 firmware 1.13.6 (Smart Connect on), including per-SSID changes targeting only the unified host SSID or only the guest 2.4 GHz SSID. Smart Connect off and IoT/guest edge cases are covered against the bundled protocol emulator.
- WPA2/WPA3 PSK networks with a non-empty key are changeable; open, WEP and enterprise (RADIUS) networks are shown but not targeted.
- Host `host_2g` and `host_5g` are unified when Smart Connect is on. Guest/IoT BSSIDs are independent per band and never automatically synchronised across bands; select each SSID name you want to update.
- TP-Link allows one local management session at a time; avoid staying logged into the router's own web UI while rotating passwords.
- The driver uses the HTTP (or self-signed HTTPS) management interface; the RSA/AES envelope is part of the router protocol, not a substitute for a trusted management network.

## OpenWrt LuCI/ubus driver details

The driver in `internal/drivers/openwrt` targets modern OpenWrt releases using the JavaScript LuCI and ubus JSON-RPC (verified live on OpenWrt 25.12.0 with a COMFAST CF-E314N v2).

1. **Login:** `POST /cgi-bin/luci/` with the LuCI form fields `luci_username` and `luci_password`; the returned `sysauth_http` cookie value is the ubus session ID. A pasted full admin URL (for example `http://192.168.1.201/cgi-bin/luci/admin/system/admin`) is normalized to the router root.
2. **Device identity:** `system.board` over ubus supplies model, board name and `release.description` (vendor/model/firmware shown in the app). Logout uses `GET /cgi-bin/luci/admin/logout`.
3. **Reading wireless state:** `uci.get {"config":"wireless"}` is combined with a best-effort `luci-rpc.getWirelessDevices` call for current interface names. Each `wifi-iface` with `mode=ap` is exposed using its UCI section name as the interface ID, with SSID, band derived from the parent `wifi-device` (`band`, `hwmode`, or channel), raw encryption security label, hidden flag, current `key`, enablement from interface `disabled` and radio `disabled`, and live `ifname`. Disabled, open, WEP, and non-PSK/SAE interfaces are listed but not targetable.
4. **Uplink/non-AP preservation:** station (`mode=sta`) and other non-AP sections are not exposed as targetable APs and are never modified; an enabled station interface's SSID/key is tracked as the uplink for read-back verification.
5. **Writing keys:** all requested interface IDs and new passwords are validated before any UCI call. Only the `key` field of each targeted `wifi-iface` section is staged with `uci.set`; unchanged keys are skipped (idempotent). Then `uci.apply` runs with rollback protection (`rollback=true`, `timeout=10`) followed by `uci.confirm` retries. If apply/confirm fails, the driver reports an uncertain outcome so the job runner verifies read-back. Radio sections, network settings, other SSIDs and non-AP interfaces are never written. If staging fails, staged deltas are reverted best-effort.
6. **Verification and rollback:** a fresh login/snapshot is used by the job runner; rolled-back keys are applied to the same targeted sections.

Notes and limitations:

- Verified live on COMFAST CF-E314N v2 / OpenWrt 25.12.0 with single-radio 2.4 GHz APs, and covered by the bundled LuCI/ubus emulator for dual-band, WPA2-PSK, WPA3-SAE, hidden, disabled/open and radio-disabled cases and station uplink preservation.
- Targets modern JavaScript LuCI plus the rpcd `uci` ubus API. Older OpenWrt releases that expose only the legacy Lua JSON-RPC API are not supported by this driver.
- Multiple AP sections with the same SSID are all targeted when that SSID name is selected (consistent with the app's per-SSID selection); station/uplink sections are never modified.
- Changing keys triggers the normal LuCI/UCI apply (`config.change` reload) so WiFi clients reconnect with the new password; the router is left with all unrelated UCI settings untouched.

## TP-Link EAP standalone driver details

The driver in `internal/drivers/eap` targets standalone TP-Link EAP access points using the legacy `/data/*.json` web UI (verified on **EAP110-Outdoor** firmware 5.0.7).

1. **Login:** `POST /` with form fields `username` and uppercase MD5 `password`; the returned `JSESSIONID` cookie authenticates `/data/*.json` requests. Data requests carry the browser user agent, `X-Requested-With: XMLHttpRequest` and a `Referer` header (the router rejects requests without them with a `timeout` response). Logout uses `GET /logout.html`.
2. **Device info:** `GET /data/status.device.json?operation=read` gives model (`EAP110-Outdoor`), firmware, hardware version, MAC and IP; `GET /data/sysmod.json` reports single/dual-radio capability.
3. **Reading SSIDs:** `POST /data/wireless.basic.json` (`operation=read&radioID=0`) reports whether the radio is `on`/`off`; `POST /data/wireless.ssids.json` (`operation=load&radioID=0`) returns the SSID rows. Each row is exposed as `radio0-ssid<key>` (2.4 GHz; `radio1-ssid<key>` at 5 GHz on multi-radio devices) with SSID, hidden/broadcast state, security label and enabled state.
4. **Targeting rules:** A row is enabled when the radio is on and the SSID is non-empty. Only WPA/WPA2-Personal rows (`securityMode=3`) with a non-empty `psk_key` are changeable; open, WEP and enterprise rows are listed but not targeted. `ssidbcast=0` is shown as hidden. Radio `off` marks all its SSIDs disabled.
5. **Password changes:** all requested interface IDs and keys are validated before any write. For each changed SSID the driver sends the same form as the EAP web UI:
   - `POST /data/wireless.ssids.json` with `operation=update`, `index`, `key`, `radioID`, and JSON strings `old` and `new`;
   - `new` preserves the form fields (`ssidname`, `ssidbcast`, `securityMode`, `psk_version`, `psk_cipher`, `psk_key`, `psk_key_update`, `wpa_version`, `guest`, `limit`, rate-limit values when enabled and units) and changes only `psk_key`;
   - unchanged keys are skipped (idempotent); failed updates return an uncertain outcome so the job runner verifies read-back.
6. **Verification and rollback:** the job runner opens a fresh session, reads the SSID list again, verifies the targeted key and that unrelated SSIDs/fields are unchanged; rollback writes the recorded old key through the same path.

Notes and limitations:

- Verified live on a single-radio EAP110-Outdoor; multi-radio 5 GHz and rate-limit-enabled rows are covered by the bundled emulator tests.
- This driver targets the legacy standalone `/data/*.json` API (the EAP110-Outdoor firmware 5.0.7 UI). Omada controller-managed devices or newer EAP firmware using a different web API are not covered by this driver.
- The EAP110-Outdoor is a 2.4 GHz access point; changing an SSID key restarts its WiFi. Wi-Fi clients reconnect using the new password.

## Tests

```bash
go test ./...
go vet ./...
```

- `internal/drivers/comfast`: fake SHpack router tests for login, info, snapshot, separate-mode payload construction, key-only changes, idempotency, validation-before-write, combined-mode payload preservation, single-band request synchronization, combined-mode conflict rejection, combined rollback, save errors, uncertain outcomes, and session re-login.
- `internal/drivers/tplink`: protocol emulator tests for login key exchange, wrong-password and unsupported-model rejection, Smart Connect on/off snapshots, unified host change propagation and conflict rejection, independent per-band changes, **guest-only targeting with a special-character password leaving host bands untouched**, **host networks staying enabled/changeable when host MBSSID `bEnabled=0` with `bEnable=1` and radio `bEnabled=1`**, idempotency, validation-before-write, special-character keys/SSIDs, write-failure outcomes, rollback and re-login after logout; plus **transient HTTP 408 retry tests** for loginCheck, authenticated device-info reads, WiFi snapshot reads, and clear busy error after retries are exhausted.
- `internal/tplinkemu`: in-memory Archer A6 V4 SU/MER RPC emulator (challenge token, 1024-bit test RSA key exchange, AES-128-CBC encrypted RPC frames, signature/sequence validation, host/guest/IoT block reads/writes, Smart Connect, logout challenge rotation, write-failure injection).
- `internal/drivers/openwrt`: LuCI/ubus emulator tests for login and full LuCI admin URL normalization, wrong-password rejection, device info/snapshot, single-radio and dual-band 2.4/5 GHz mappings, enabled/disabled/open/SAE/hidden/radio-disabled rules, targeted key changes preserving every other UCI field and station uplink, special-character keys with spaces/`&`, idempotent applies, rollback to exact baseline, validation-before-write, UCI set/apply/confirm counts and logout.
- `internal/openwrtemu`: in-memory modern OpenWrt LuCI login + ubus JSON-RPC + rpcd UCI delta/apply/confirm emulator (`system.board`, `uci.get/set/revert/apply/confirm`, `luci-rpc.getWirelessDevices`, session cookies/logout).
- `internal/drivers/eap`: legacy EAP web API tests for MD5 login/full URL normalization, wrong-password rejection, device/sysmod/basic/SSID reads, enabled/open/WEP/enterprise/radio-off/hidden classification, single- and 5 GHz/rate-limit rows, targeted key changes with exact `old`/`new` form payloads, non-key field preservation, idempotent applies, multi-target updates, validation-before-write and rollback to the exact baseline.
- `internal/eapemu`: in-memory standalone TP-Link EAP `/data/*.json` emulator (MD5 login + JSESSIONID sessions, `sysmod`, `status.device`, `wireless.basic`, `wireless.ssids` load/update with strict form validation and timeout responses).
- `internal/store`: encryption-at-rest checks, master-key checks, device/job persistence (including job target SSID lists), and Telegram settings persistence/encryption (token never in plaintext, blank-token preservation, runtime reset on token change, and last-group-message ID persistence/reset).
- `internal/server`: full HTTP flow with a fake driver - setup, CSRF, device add, change, **per-SSID selection (guest-only, host-only, empty selection, missing SSID) and targeted rollback**, combined-mode change/rollback, post-save flap absorption by the stability check, auth/logout, secret-leak checks, **refresh-all endpoint (CSRF, live SSID/snapshot update, Last seen advance, offline failure preserving the previous snapshot, recovery, and reuse of the saved driver instead of auto-detection)**, end-to-end TP-Link Archer A6 V4 integration tests (real driver + protocol emulator, driver auto-detection with COMFAST registered first, Smart Connect on/off, host-only and guest-only SSID targeting), an **end-to-end OpenWrt COMFAST CF-E314N v2 test** (real OpenWrt driver + LuCI/ubus emulator, full pasted LuCI URL, auto-detection with COMFAST/TP-Link registered first, guest-only change, rollback restoring every UCI field, refresh-all), and an **end-to-end TP-Link EAP110-Outdoor test** (real EAP driver + `/data/*.json` emulator, auto-detection with COMFAST/TP-Link/OpenWrt registered first, guest-only SSID change, rollback restoring the baseline, refresh-all).
- `internal/server` Telegram tests use a fake Bot API server (no real Telegram network access): settings validation/masking, group-only test message, token redaction, blank-token update, full `/change` conversation (allowlist, app-password rejection/rate limiting, single-tap SSID/Cancel buttons, inline Yes/Cancel confirmation buttons, slash-prefixed input, new-password validation, **confirmation prompt shows the password and confirmation/auth-prompt/refresh-progress messages are deleted after use**, duplicate-confirmation protection, group `/id` but no group changes), **all-device refresh after the app password (live SSID appears, Last seen updates, offline devices are skipped with a warning)**, HTTP change/rollback notifications to the configured group only, **deletion of the previous password notification when a new password notification is posted, no deletion/tracking change for failed-job notices**, no notifications when disabled, concise `Status:` / `Selected SSIDs:` / `Password:` formatting with error reasons, truncation, **shared passwords printed once with separate labelled rows for different passwords**, HTML escaping, old-key omission, and failed-device password omission.

## Project layout

```text
cmd/wifirotate/              executable entry point
cmd/tplink-emu/              local Archer A6 V4 protocol emulator
internal/driver/             vendor-neutral driver types + registry
internal/drivers/comfast/    COMFAST SHpack driver + tests
internal/drivers/eap/        TP-Link EAP standalone driver + tests
internal/drivers/openwrt/    OpenWrt LuCI/ubus driver + tests
internal/drivers/tplink/     TP-Link Archer A6 V4 SU/MER RPC driver + tests
internal/eapemu/             TP-Link EAP standalone emulator implementation
internal/openwrtemu/         OpenWrt LuCI/ubus emulator implementation
internal/tplinkemu/          Archer A6 V4 protocol emulator implementation
internal/store/              encrypted JSON store + tests
internal/server/             HTTP API, auth, job orchestration + tests
web/                         embedded HTML/CSS/JS UI
deploy/wifirotate.service    hardened systemd unit with memory limits
```
