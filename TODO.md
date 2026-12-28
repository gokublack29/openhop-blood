# TODO: Turbo Sync

Add optional read/write sync with `https://openhop.cfd` (matching `openhop-0b97222/src/turbo.py`) so `openhop-blood` skips exits that other users already burned today instead of spending a message to discover a `429`.

## Scope

- Mirror the privacy rules from `turbo.py`:
  - Send Turbo requests **through the active exit** (WARP, Tor, or VPN), never over the direct ISP connection.
  - Never send raw IP addresses; use day-salted SHA-256 prefixes (`openhop-turbo:<UTC-day>:<canon-prefix>` truncated to 16 hex chars).
  - Never report Custom proxy exits.
  - Expire entries at `01:05 UTC` the next day (`RESET_AFTER_MIDNIGHT = 3900`).
- Respect `openhop.cfd` free-plan rate limits:
  - Sync at most every 90 minutes (`SYNC_EVERY = 5400s`), never closer than 15 minutes (`MIN_ASK_GAP = 900s`).
  - Exponential backoff on failure (`5 min` up to `2 h` with random jitter).
- Merge downloaded hashes into `guard.blood`'s `burned_prefixes` check (without losing locally discovered `/64`s).
- Add a GUI toggle (on/off) and show synced count in `GET /chat/state`.
- Keep it strictly non-blocking: if `openhop.cfd` is unreachable or returns `429`/`5xx`, pause sync and keep running with the local burned list.

## Files To Touch

- `guard.blood`: add canonical IPv4/IPv6 `/64` formatting and expiry at `01:05 UTC` next day.
- `rotator.blood`: check Turbo hashes alongside local `burned_prefixes` before accepting a rotated exit.
- `ipc.blood`: expose `turbo_enabled` and `turbo_entries` in `GET /chat/state`.
- `gui/src/main.rs`: add a Turbo toggle pill.

## Notes from testing

- `kabila` works through `openhop-blood` Custom mode using SSH dynamic forwarding (`ssh -N -D 127.0.0.1:10801 kabila`, egress `18.60.148.135`).
- Run `openhop-blood.exe serve 41987 --mode custom --custom-type socks5 --custom-proxy 127.0.0.1:10801` and the matching `ipc 41993` command.
- OpenCode cannot use `socks5h://` directly (`UnsupportedProxyProtocol`), so it must connect to `openhop-blood` over HTTP on `127.0.0.1:41987`.
- Add the other two VPS tunnels on `127.0.0.1:10802` and `127.0.0.1:10803`, then pass all three comma-separated to `--custom-proxy`.
- Public free HTTP proxies hit `429 free-limit` inside OpenCode v2.6.7 (`52.66.75.162:3128` tested).
- Bare `curl` with `Authorization: Bearer public` returns `429` even on a clean IP (`2401:4900:884c:efc3:9865:ab1f:c89:de5`).
- Test egress with `opencode --standalone run --archived -m opencode/mimo-v2.6-flash-free "reply with just ok"` and `OUC_EXTRAS_PORT=49999`.
