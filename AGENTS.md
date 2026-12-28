This is a Blood package (`package.blood` + `.blood` files).
Run `blood guide` for syntax/laws, `blood guide std` for typed stdlib signatures, and `blood guide list` for all topics.
Run `blood check`, `blood lint`, and `blood test` after edits (they auto-sync disk).

| Rule | Enforced by |
|---|---|
| Normalize hosts in one place (`proxy_http.normalize_host`) | Single `pub fn` owner; reused by `is_opencode_host` and `is_loopback_host` |
| Dispatch custom proxy scheme explicitly (`http` vs `socks5`) | `ProxyScheme` enum + `effective_proxy_scheme` + unit test |
| Validate HTTP proxy `CONNECT` replies on status line only | `is_http_2xx_status` + unit test rejecting `407`/`502` with `200` header |
| Avoid catch-all `catch { _ => ... }` and wide adjacent `str` params | `blood lint` (`silent_catch`, `empty_catch_swallow`, `swappable_str_params`) |
| Keep OpenCode fail-closed behavior testable live | `serve --mode custom --custom-proxy 127.0.0.1:49999` E2E test asserts `503` |
| Reuse `parse_serve_args` across `serve`, `ipc`, and `rotate` | Single parser owner in `main.blood` + unit test |
| Guard auto-rotation with wall-clock cooldown and backoff | `oh_unix_seconds` + `should_auto_rotate` + `ipc.blood` unit test |
| Keep CSRF protection on all IPC mutations including `/chat/renew` | `Origin` -> `403`, non-JSON `POST` -> `415` in `ipc.blood` + unit test |
