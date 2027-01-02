#![forbid(unsafe_code)]
#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use rune::tok::{self, motion, type_};
use rune::{App, AppHandle, AppSpec, Color, Cx, El, col, el, row, text};

const WARP_PORT: u16 = 40000;
const TOR_SOCKS_PORT: u16 = 9050;
const TOR_CTRL_PORT: u16 = 9051;
const PROXY_PORT: u16 = 41987;
const IPC_PORT: u16 = 41993;
const MAX_LOG_LINES: usize = 8;
const VPS_TUNNELS: [(&str, u16); 3] = [
    ("adhi", 10801),
    ("kabila", 10802),
    ("partha", 10803),
];
const ADHI_WARP_LOCAL_PORT: u16 = 40001;
const ADHI_WARP_REMOTE_PORT: u16 = 40000;
const DEFAULT_CUSTOM_PROXY: &str =
    "127.0.0.1:10801,127.0.0.1:10802,127.0.0.1:10803,127.0.0.1:40001";

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Warp,
    Tor,
    Custom,
    Vpn,
}

impl Mode {
    const ALL: [Mode; 4] = [Mode::Warp, Mode::Tor, Mode::Custom, Mode::Vpn];

    fn as_str(self) -> &'static str {
        match self {
            Mode::Warp => "warp",
            Mode::Tor => "tor",
            Mode::Custom => "custom",
            Mode::Vpn => "vpn",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "warp" => Some(Mode::Warp),
            "tor" => Some(Mode::Tor),
            "custom" => Some(Mode::Custom),
            "vpn" => Some(Mode::Vpn),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Mode::Warp => "WARP",
            Mode::Tor => "Tor",
            Mode::Custom => "Custom",
            Mode::Vpn => "VPN",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProxyKind {
    Socks5,
    Http,
}

impl ProxyKind {
    fn as_str(self) -> &'static str {
        match self {
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Http => "http",
        }
    }

    fn label(self) -> &'static str {
        match self {
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::Http => "HTTP",
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PortStatus {
    warp: bool,
    tor_socks: bool,
    tor_ctrl: bool,
    tunnels_up: u8,
    proxy: bool,
    ipc: bool,
}

#[derive(Clone, Default)]
struct IpcSnapshot {
    mode: Option<Mode>,
    failed_hops: u64,
    backoff_until: u64,
    last_rotate_ok: Option<bool>,
    last_rotate_detail: String,
    turbo_enabled: bool,
    turbo_entries: u64,
}

struct Children {
    proxy: Option<Child>,
    ipc: Option<Child>,
    tunnels: Vec<Child>,
}

impl Children {
    fn stop_all(&mut self) {
        if let Some(mut child) = self.proxy.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(mut child) = self.ipc.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        for mut child in self.tunnels.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        self.stop_all();
    }
}

struct State {
    mode: Mode,
    running_mode: Option<Mode>,
    custom_proxy: String,
    extra_proxy_count: usize,
    custom_type: ProxyKind,
    refreshing_custom: bool,
    custom_proxy_count: u64,
    running: bool,
    rotating: bool,
    turbo_enabled: bool,
    turbo_entries: u64,
    status: PortStatus,
    failed_hops: u64,
    backoff_until: u64,
    last_rotate_ok: Option<bool>,
    rotation_note: String,
    last_route: Option<String>,
    copied: bool,
    logs: VecDeque<String>,
    children: Arc<Mutex<Children>>,
    handle: Option<AppHandle<State>>,
}

impl Default for State {
    fn default() -> Self {
        let mut logs = VecDeque::new();
        logs.push_back("Ready. Click Start services to launch proxy + IPC.".to_string());
        Self {
            mode: Mode::Warp,
            running_mode: None,
            custom_proxy: DEFAULT_CUSTOM_PROXY.to_string(),
            extra_proxy_count: 0,
            custom_type: ProxyKind::Socks5,
            refreshing_custom: false,
            custom_proxy_count: 0,
            running: false,
            rotating: false,
            turbo_enabled: false,
            turbo_entries: 0,
            status: PortStatus::default(),
            failed_hops: 0,
            backoff_until: 0,
            last_rotate_ok: None,
            rotation_note: "No rotation yet".to_string(),
            last_route: None,
            copied: false,
            logs,
            children: Arc::new(Mutex::new(Children {
                proxy: None,
                ipc: None,
                tunnels: Vec::new(),
            })),
            handle: None,
        }
    }
}

impl State {
    fn push_log(&mut self, line: impl Into<String>) {
        let msg = line.into();
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        append_persistent_log(&msg);
        self.logs.push_back(msg);
    }
}

fn app_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let dir = PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("OpenHop Blood");
            let _ = std::fs::create_dir_all(&dir);
            return dir;
        }
    }
    let bin = find_core_binary();
    bin.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn append_persistent_log(msg: &str) {
    let log_path = app_data_dir().join("openhop.log");
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "[{ts}] {msg}");
    }
}

fn find_core_binary() -> PathBuf {
    let name = if cfg!(target_os = "windows") {
        "openhop-blood.exe"
    } else {
        "openhop-blood"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(name);
            if sibling.exists() {
                return sibling;
            }
            if let Some(parent) = dir.parent() {
                let candidate = parent.join(name);
                if candidate.exists() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(name)
}

fn ipc_http_request(method: &str, path: &str, body: &str) -> Result<String, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], IPC_PORT));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
        .map_err(|e| format!("IPC unreachable: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = if method == "POST" {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    };
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("IPC write failed: {e}"))?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| format!("IPC read failed: {e}"))?;
    if let Some((head, body_part)) = resp.split_once("\r\n\r\n") {
        let status_line = head.lines().next().unwrap_or("");
        let code_ok = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .is_some_and(|c| (200..300).contains(&c));
        if !code_ok {
            return Err(format!("{status_line}: {}", body_part.trim()));
        }
        Ok(body_part.trim().to_string())
    } else {
        Err(format!("Invalid IPC response: {}", resp.trim()))
    }
}

fn json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = body.find(&needle)? + needle.len();
    let tail = &body[start..];
    let end = tail.find('"')?;
    Some(tail[..end].to_string())
}

fn json_u64_field(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = body.find(&needle)? + needle.len();
    let tail = body[start..].trim_start();
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn json_bool_field(body: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\":");
    let start = body.find(&needle)? + needle.len();
    let tail = body[start..].trim_start();
    if tail.starts_with("true") {
        Some(true)
    } else if tail.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_ipc_snapshot(body: &str) -> IpcSnapshot {
    IpcSnapshot {
        mode: json_string_field(body, "mode").and_then(|m| Mode::from_str(&m)),
        failed_hops: json_u64_field(body, "failed_hops").unwrap_or(0),
        backoff_until: json_u64_field(body, "backoff_until").unwrap_or(0),
        last_rotate_ok: json_bool_field(body, "last_rotate_ok"),
        last_rotate_detail: json_string_field(body, "last_rotate_detail").unwrap_or_default(),
        turbo_enabled: json_bool_field(body, "turbo_enabled").unwrap_or(false),
        turbo_entries: json_u64_field(body, "turbo_entries").unwrap_or(0),
    }
}

fn format_backoff(backoff_until: u64, now_s: u64) -> Option<String> {
    if backoff_until <= now_s {
        return None;
    }
    let rem = backoff_until - now_s;
    let mins = rem / 60;
    let secs = rem % 60;
    if mins > 0 {
        Some(format!("{mins}m {secs:02}s"))
    } else {
        Some(format!("{secs}s"))
    }
}

fn rotate_ip_now(s: &mut State) {
    if s.rotating {
        return;
    }
    if !s.status.ipc {
        s.push_log("Start services before rotating IP.");
        return;
    }
    s.rotating = true;
    s.rotation_note = "Rotating...".to_string();
    s.push_log(format!("Rotating {} egress...", s.mode.as_str()));
    let Some(handle) = s.handle.clone() else {
        s.rotating = false;
        return;
    };
    std::thread::spawn(move || {
        let result = ipc_http_request("POST", "/chat/renew", "{}");
        handle.update(move |st, _| {
            st.rotating = false;
            match result {
                Ok(body) => {
                    let detail = json_string_field(&body, "detail")
                        .unwrap_or_else(|| body.clone());
                    st.last_rotate_ok = json_bool_field(&body, "ok");
                    st.rotation_note = detail.clone();
                    st.push_log(format!("[rotate] {detail}"));
                }
                Err(err) => {
                    st.last_rotate_ok = Some(false);
                    st.rotation_note = err.clone();
                    st.push_log(format!("[rotate!] {err}"));
                }
            }
            st.status = probe_all();
        });
    });
}

fn refresh_public_list(s: &mut State) {
    if s.refreshing_custom {
        return;
    }
    if !s.status.ipc {
        s.push_log("Start services before refreshing list.");
        return;
    }
    s.refreshing_custom = true;
    let Some(handle) = s.handle.clone() else {
        s.refreshing_custom = false;
        return;
    };
    std::thread::spawn(move || {
        let result = ipc_http_request("POST", "/chat/custom/refresh", "{}");
        handle.update(move |st, _| {
            st.refreshing_custom = false;
            match result {
                Ok(body) => {
                    let ok = json_bool_field(&body, "ok").unwrap_or(false);
                    let loaded = json_u64_field(&body, "loaded").unwrap_or(0);
                    let detail =
                        json_string_field(&body, "detail").unwrap_or_else(|| body.clone());
                    if ok && loaded > 0 {
                        st.custom_proxy_count = loaded;
                    }
                    st.push_log(format!("[custom] {detail}"));
                }
                Err(err) => {
                    st.push_log(format!("[custom!] {err}"));
                }
            }
            st.status = probe_all();
        });
    });
}

fn toggle_turbo(s: &mut State) {
    if !s.status.ipc {
        s.push_log("Start services before toggling turbo.");
        return;
    }
    let next = !s.turbo_enabled;
    let Some(handle) = s.handle.clone() else {
        return;
    };
    std::thread::spawn(move || {
        let payload = format!("{{\"enabled\":{next}}}");
        let result = ipc_http_request("POST", "/chat/turbo", &payload);
        handle.update(move |st, _| {
            match result {
                Ok(body) => {
                    let enabled = json_bool_field(&body, "turbo_enabled").unwrap_or(next);
                    let entries = json_u64_field(&body, "turbo_entries").unwrap_or(st.turbo_entries);
                    st.turbo_enabled = enabled;
                    st.turbo_entries = entries;
                    if enabled {
                        st.push_log(format!("[turbo] on ({entries})"));
                    } else {
                        st.push_log("[turbo] off");
                    }
                }
                Err(err) => {
                    st.push_log(format!("[turbo!] {err}"));
                }
            }
            st.status = probe_all();
        });
    });
}

fn probe_port(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn probe_all() -> PortStatus {
    let mut tunnels_up = VPS_TUNNELS
        .iter()
        .filter(|(_, port)| probe_port(*port))
        .count() as u8;
    if probe_port(ADHI_WARP_LOCAL_PORT) {
        tunnels_up += 1;
    }
    PortStatus {
        warp: probe_port(WARP_PORT),
        tor_socks: probe_port(TOR_SOCKS_PORT),
        tor_ctrl: probe_port(TOR_CTRL_PORT),
        tunnels_up,
        proxy: probe_port(PROXY_PORT),
        ipc: probe_port(IPC_PORT),
    }
}

fn ssh_forward_args(host: &str, local_port: u16, remote_port: u16) -> Vec<String> {
    vec![
        "-N".to_string(),
        "-L".to_string(),
        format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}"),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=5".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        host.to_string(),
    ]
}

fn ssh_tunnel_args(host: &str, port: u16) -> Vec<String> {
    vec![
        "-N".to_string(),
        "-D".to_string(),
        format!("127.0.0.1:{port}"),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=5".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        host.to_string(),
    ]
}

fn spawn_vps_tunnels(handle: Option<AppHandle<State>>, logs: &mut Vec<String>) -> Vec<Child> {
    let ssh_bin = PathBuf::from(if cfg!(target_os = "windows") { "ssh.exe" } else { "ssh" });
    let mut spawned = Vec::new();
    for (host, port) in VPS_TUNNELS {
        if probe_port(port) {
            logs.push(format!("VPS tunnel {host} already listening on 127.0.0.1:{port}."));
            continue;
        }
        let args = ssh_tunnel_args(host, port);
        match spawn_hidden(&ssh_bin, &args) {
            Ok(mut child) => {
                if let Some(err) = child.stderr.take() {
                    pipe_reader(err, "ssh!", handle.clone());
                }
                logs.push(format!("Started SSH tunnel {host} on 127.0.0.1:{port}."));
                spawned.push(child);
            }
            Err(err) => {
                logs.push(format!("Failed to start SSH tunnel {host}: {err}"));
            }
        }
    }
    if probe_port(ADHI_WARP_LOCAL_PORT) {
        logs.push(format!(
            "adhi WARP tunnel already listening on 127.0.0.1:{ADHI_WARP_LOCAL_PORT}."
        ));
    } else {
        let args = ssh_forward_args("adhi", ADHI_WARP_LOCAL_PORT, ADHI_WARP_REMOTE_PORT);
        match spawn_hidden(&ssh_bin, &args) {
            Ok(mut child) => {
                if let Some(err) = child.stderr.take() {
                    pipe_reader(err, "ssh!", handle);
                }
                logs.push(format!(
                    "Started adhi WARP forward on 127.0.0.1:{ADHI_WARP_LOCAL_PORT}."
                ));
                spawned.push(child);
            }
            Err(err) => {
                logs.push(format!("Failed to start adhi WARP forward: {err}"));
            }
        }
    }
    spawned
}

fn pipe_reader<R: std::io::Read + Send + 'static>(
    stream: R,
    prefix: &'static str,
    handle: Option<AppHandle<State>>,
) {
    let Some(handle) = handle else { return };
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim().to_string();
            if !trimmed.is_empty() {
                let route_line = if prefix == "proxy" && trimmed.contains("route ok CONNECT") {
                    Some(trimmed.clone())
                } else {
                    None
                };
                let msg = format!("[{prefix}] {trimmed}");
                handle.update(move |s, _| {
                    if let Some(r) = route_line {
                        s.last_route = Some(r);
                    }
                    s.push_log(msg);
                });
            }
        }
    });
}

fn spawn_hidden(bin: &PathBuf, args: &[String]) -> std::io::Result<Child> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(target_os = "macos")]
    {
        let current = std::env::var("PATH").unwrap_or_default();
        let extra = "/opt/homebrew/bin:/usr/local/bin:/Applications/Cloudflare WARP.app/Contents/Resources";
        let merged = if current.is_empty() {
            format!("{extra}:/usr/bin:/bin:/usr/sbin:/sbin")
        } else {
            format!("{current}:{extra}")
        };
        cmd.env("PATH", merged);
    }
    cmd.spawn()
}

fn load_extra_proxies() -> Vec<String> {
    let path = app_data_dir().join("Webshare 10 proxies.txt");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn start_services(s: &mut State) {
    if s.running {
        return;
    }
    let bin = find_core_binary();
    if !bin.exists() {
        s.push_log(format!("Missing binary: {}", bin.display()));
        return;
    }
    let state_file = app_data_dir().join("openhop-state.json");
    let mut shared_flags = vec![
        "--mode".to_string(),
        s.mode.as_str().to_string(),
        "--state".to_string(),
        state_file.display().to_string(),
    ];
    let mut effective_custom = s.custom_proxy.clone();
    if s.mode == Mode::Custom {
        let extras = load_extra_proxies();
        s.extra_proxy_count = extras.len();
        if !extras.is_empty() {
            effective_custom = format!("{effective_custom},{}", extras.join(","));
            s.push_log(format!("Loaded {} Webshare proxies.", extras.len()));
        }
        shared_flags.push("--custom-proxy".to_string());
        shared_flags.push(effective_custom);
        shared_flags.push("--custom-type".to_string());
        shared_flags.push(s.custom_type.as_str().to_string());
    }
    let mut proxy_args = vec!["serve".to_string(), PROXY_PORT.to_string()];
    proxy_args.extend(shared_flags.iter().cloned());
    let mut ipc_args = vec!["ipc".to_string(), IPC_PORT.to_string()];
    ipc_args.extend(shared_flags);

    let mut tunnel_children = Vec::new();
    if s.mode == Mode::Custom
        && s.custom_type == ProxyKind::Socks5
        && s.custom_proxy == DEFAULT_CUSTOM_PROXY
    {
        let mut tunnel_logs = Vec::new();
        tunnel_children = spawn_vps_tunnels(s.handle.clone(), &mut tunnel_logs);
        for line in tunnel_logs {
            s.push_log(line);
        }
    }

    let mut proxy_child = match spawn_hidden(&bin, &proxy_args) {
        Ok(c) => c,
        Err(err) => {
            for mut t in tunnel_children {
                let _ = t.kill();
                let _ = t.wait();
            }
            s.push_log(format!("Failed to start proxy: {err}"));
            return;
        }
    };
    if let Some(out) = proxy_child.stdout.take() {
        pipe_reader(out, "proxy", s.handle.clone());
    }
    if let Some(err) = proxy_child.stderr.take() {
        pipe_reader(err, "proxy!", s.handle.clone());
    }

    let mut ipc_child = match spawn_hidden(&bin, &ipc_args) {
        Ok(c) => c,
        Err(err) => {
            let _ = proxy_child.kill();
            let _ = proxy_child.wait();
            for mut t in tunnel_children {
                let _ = t.kill();
                let _ = t.wait();
            }
            s.push_log(format!("Failed to start IPC: {err}"));
            return;
        }
    };
    if let Some(out) = ipc_child.stdout.take() {
        pipe_reader(out, "ipc", s.handle.clone());
    }
    if let Some(err) = ipc_child.stderr.take() {
        pipe_reader(err, "ipc!", s.handle.clone());
    }

    if let Ok(mut guard) = s.children.lock() {
        guard.stop_all();
        guard.proxy = Some(proxy_child);
        guard.ipc = Some(ipc_child);
        guard.tunnels = tunnel_children;
    }
    s.running = true;
    s.running_mode = Some(s.mode);
    s.last_route = None;
    s.copied = false;
    s.push_log(format!("Started proxy ({}) and IPC.", s.mode.as_str()));
    s.status = probe_all();
}

fn stop_services(s: &mut State) {
    if let Ok(mut guard) = s.children.lock() {
        guard.stop_all();
    }
    s.running = false;
    s.running_mode = None;
    s.last_route = None;
    s.push_log("Stopped proxy and IPC services.");
    s.status = probe_all();
}

fn find_opencode_binary() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        return std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .map(|p| p.join(".opencode").join("bin").join("opencode.exe"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("opencode.exe"));
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let local = home.join(".opencode").join("bin").join("opencode");
            if local.exists() {
                return local;
            }
        }
        for candidate in ["/opt/homebrew/bin/opencode", "/usr/local/bin/opencode"] {
            let p = PathBuf::from(candidate);
            if p.exists() {
                return p;
            }
        }
        PathBuf::from("opencode")
    }
}

fn launch_opencode_proxied(s: &mut State) {
    if !s.running {
        start_services(s);
    }
    let proxy_url = format!("http://127.0.0.1:{PROXY_PORT}");
    let oc_exe = find_opencode_binary();
    let mut cmd = Command::new(&oc_exe);
    cmd.arg("--standalone")
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("NO_PROXY", "127.0.0.1,localhost,::1")
        .env("no_proxy", "127.0.0.1,localhost,::1");
    match cmd.spawn() {
        Ok(_) => {
            s.push_log(format!("Launched OpenCode via {proxy_url}."));
        }
        Err(err) => {
            s.push_log(format!("Failed to launch {}: {err}", oc_exe.display()));
        }
    }
}

fn copy_proxy_url(s: &mut State) {
    let url = format!("http://127.0.0.1:{PROXY_PORT}");
    #[cfg(target_os = "windows")]
    let ok = Command::new("clip.exe")
        .stdin(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(url.as_bytes())?;
            }
            child.wait()
        })
        .map(|st| st.success())
        .unwrap_or(false);
    #[cfg(target_os = "macos")]
    let ok = Command::new("pbcopy")
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(url.as_bytes())?;
            }
            child.wait()
        })
        .map(|st| st.success())
        .unwrap_or(false);
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let ok = false;

    if ok {
        s.copied = true;
        s.push_log(format!("Copied {url} to clipboard."));
    } else {
        s.push_log(format!("Proxy URL: {url}"));
    }
}

fn start_status_poller(handle: AppHandle<State>) {
    std::thread::spawn(move || loop {
        let status = probe_all();
        let snap = if status.ipc {
            ipc_http_request("GET", "/chat/state", "")
                .ok()
                .map(|body| parse_ipc_snapshot(&body))
        } else {
            None
        };
        handle.update(move |s, _| {
            s.status = status;
            if let Some(info) = snap {
                if info.mode.is_some() {
                    s.running_mode = info.mode;
                }
                s.failed_hops = info.failed_hops;
                s.backoff_until = info.backoff_until;
                if info.last_rotate_ok.is_some() {
                    s.last_rotate_ok = info.last_rotate_ok;
                }
                if !info.last_rotate_detail.is_empty() {
                    s.rotation_note = info.last_rotate_detail;
                }
                s.turbo_enabled = info.turbo_enabled;
                s.turbo_entries = info.turbo_entries;
            }
        });
        std::thread::sleep(Duration::from_secs(2));
    });
}

fn green_color() -> Color {
    Color::srgb_u8(0x34, 0xd3, 0x99)
}

fn amber_color() -> Color {
    Color::srgb_u8(0xfb, 0xbf, 0x24)
}

fn red_color() -> Color {
    Color::srgb_u8(0xf8, 0x71, 0x71)
}

fn muted_dot() -> Color {
    Color::srgb_u8(0x52, 0x52, 0x5b)
}

fn status_card(title: &str, addr: &str, up: bool, active_when_up: bool) -> El {
    let t = tok::theme(true);
    let dot_color = if up {
        green_color()
    } else if active_when_up {
        red_color()
    } else {
        muted_dot()
    };
    let state_text = if up { "Up" } else { "Down" };
    let dot = el().size(8.0, 8.0).radius(4.0).fill(dot_color);
    col()
        .grow(1.0)
        .padding(12.0)
        .gap(6.0)
        .radius(10.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .items_center()
                .justify_between()
                .child(text(title).font(type_::LABEL).color(t.text))
                .child(
                    row()
                        .items_center()
                        .gap(6.0)
                        .child(dot)
                        .child(text(state_text).font(type_::SECTION).color(dot_color)),
                ),
        )
        .child(text(addr).font(type_::MONO_CAPTION).color(t.text_secondary))
}

fn mode_pill(mode: Mode, selected: bool) -> El {
    let t = tok::theme(true);
    let bg = if selected {
        tok::accent(0, true)
    } else {
        t.control_off
    };
    let fg = if selected { Color::WHITE } else { t.text };
    el()
        .key(format!("mode-{}", mode.as_str()))
        .role("button")
        .label(mode.label())
        .focusable(true)
        .grow(1.0)
        .px(10.0).py(8.0)
        .radius(8.0)
        .center()
        .fill(bg)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            s.mode = mode;
            if let Some(active) = s.running_mode {
                if active != mode {
                    s.push_log(format!(
                        "Selected {}. Active core is still {} - Stop then Start to apply.",
                        mode.label(),
                        active.label()
                    ));
                    return;
                }
            }
            s.push_log(format!("Selected mode: {}", mode.as_str()));
        })
        .child(text(mode.label()).font(type_::LABEL).color(fg))
}

fn proxy_kind_pill(kind: ProxyKind, selected: bool) -> El {
    let t = tok::theme(true);
    let bg = if selected {
        tok::accent(0, true)
    } else {
        t.control_off
    };
    let fg = if selected { Color::WHITE } else { t.text };
    el()
        .key(format!("kind-{}", kind.as_str()))
        .role("button")
        .label(kind.label())
        .focusable(true)
        .px(12.0).py(6.0)
        .radius(6.0)
        .center()
        .fill(bg)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut State| {
            s.custom_type = kind;
        })
        .child(text(kind.label()).font(type_::SECTION).color(fg))
}

fn turbo_label(enabled: bool, entries: u64) -> String {
    if enabled {
        format!("Turbo on ({entries})")
    } else {
        "Turbo off".to_string()
    }
}

fn turbo_pill(enabled: bool, entries: u64) -> El {
    let t = tok::theme(true);
    let bg = if enabled {
        tok::accent(0, true)
    } else {
        t.control_off
    };
    let fg = if enabled { Color::WHITE } else { t.text };
    let label = turbo_label(enabled, entries);
    el()
        .key("toggle-turbo")
        .role("button")
        .label(label.clone())
        .focusable(true)
        .px(12.0).py(6.0)
        .radius(6.0)
        .center()
        .fill(bg)
        .motion(motion::SNAPPY)
        .on_press(toggle_turbo)
        .child(text(label).font(type_::SECTION).color(fg))
}

fn view(s: &State, _: &mut Cx<State>) -> El {
    let t = tok::theme(true);
    let mode_mismatch = s.running_mode.is_some_and(|m| m != s.mode);
    let services_up = s.status.proxy && s.status.ipc;
    let (badge_text, badge_bg, badge_fg) = if mode_mismatch {
        let active = s.running_mode.unwrap().label();
        (
            format!("Restart ({active} -> {})", s.mode.label()),
            Color::srgba_u8(0xfb, 0xbf, 0x24, 0x2a),
            amber_color(),
        )
    } else if s.running || services_up {
        let label = s
            .running_mode
            .map(|m| format!("Running: {}", m.label()))
            .unwrap_or_else(|| "Running".to_string());
        (
            label,
            Color::srgba_u8(0x34, 0xd3, 0x99, 0x2a),
            green_color(),
        )
    } else {
        ("Stopped".to_string(), t.control_off, t.text_secondary)
    };
    let badge = el()
        .px(10.0).py(4.0)
        .radius(999.0)
        .fill(badge_bg)
        .child(text(badge_text).font(type_::SECTION).color(badge_fg));

    let header = row()
        .w_full()
        .items_center()
        .justify_between()
        .child(
            col()
                .gap(2.0)
                .child(text("OpenHop Blood").font(type_::TITLE).color(t.text))
                .child(
                    text("Native proxy core & local IPC")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        )
        .child(badge);

    let vps_addr = format!(
        "{}/{} up (10801..3, 40001)",
        s.status.tunnels_up,
        VPS_TUNNELS.len() + 1
    );
    let (upstream_title, upstream_addr, upstream_up) = match s.mode {
        Mode::Tor => (
            "Tor",
            if s.status.tor_ctrl {
                "127.0.0.1:9050 / 9051".to_string()
            } else {
                "127.0.0.1:9050 (ctrl off)".to_string()
            },
            s.status.tor_socks,
        ),
        Mode::Custom => ("VPS SSH", vps_addr, s.status.tunnels_up > 0),
        _ => ("WARP", "127.0.0.1:40000".to_string(), s.status.warp),
    };

    let statuses = row()
        .w_full()
        .gap(10.0)
        .child(status_card(
            upstream_title,
            &upstream_addr,
            upstream_up,
            s.mode == Mode::Warp || s.mode == Mode::Tor || (s.mode == Mode::Custom && s.running),
        ))
        .child(status_card(
            "Proxy",
            "127.0.0.1:41987",
            s.status.proxy,
            s.running,
        ))
        .child(status_card(
            "IPC",
            "127.0.0.1:41993",
            s.status.ipc,
            s.running,
        ));

    let mut mode_row = row().w_full().gap(8.0);
    for m in Mode::ALL {
        mode_row = mode_row.child(mode_pill(m, s.mode == m));
    }

    let mut config_card = col()
        .w_full()
        .padding(14.0)
        .gap(10.0)
        .radius(12.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(text("Egress mode").font(type_::LABEL).color(t.text_secondary))
                .child(turbo_pill(s.turbo_enabled, s.turbo_entries)),
        )
        .child(mode_row);

    if mode_mismatch {
        let active = s.running_mode.unwrap().label();
        config_card = config_card.child(
            text(format!(
                "Active core is {active}. Stop and Start to switch to {}.",
                s.mode.label()
            ))
            .font(type_::SECTION)
            .color(amber_color()),
        );
    } else if s.mode == Mode::Tor && !s.status.tor_socks {
        config_card = config_card.child(
            text("Tor is not running on 127.0.0.1:9050.")
                .font(type_::SECTION)
                .color(red_color()),
        );
    } else if s.mode == Mode::Warp && !s.status.warp {
        config_card = config_card.child(
            text("WARP is not running on 127.0.0.1:40000.")
                .font(type_::SECTION)
                .color(red_color()),
        );
    }

    let custom_hint = if s.custom_proxy_count > 0 {
        format!("{} live public", s.custom_proxy_count)
    } else if s.extra_proxy_count > 0 {
        format!("{} + {} Webshare", s.custom_proxy, s.extra_proxy_count)
    } else {
        s.custom_proxy.clone()
    };
    if s.mode == Mode::Custom {
        let refresh_label = if s.refreshing_custom {
            "Refreshing..."
        } else {
            "Refresh list"
        };
        let refresh_public_btn = el()
            .key("refresh-public")
            .role("button")
            .label(refresh_label)
            .focusable(true)
            .px(10.0).py(6.0)
            .radius(6.0)
            .center()
            .fill(t.control_off)
            .motion(motion::SNAPPY)
            .on_press(refresh_public_list)
            .child(text(refresh_label).font(type_::SECTION).color(t.text));
        let custom_row = col()
            .w_full()
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap(10.0)
                    .child(text("Custom upstream").font(type_::SECTION).color(t.text_secondary))
                    .child(
                        row()
                            .gap(6.0)
                            .child(proxy_kind_pill(
                                ProxyKind::Socks5,
                                s.custom_type == ProxyKind::Socks5,
                            ))
                            .child(proxy_kind_pill(
                                ProxyKind::Http,
                                s.custom_type == ProxyKind::Http,
                            ))
                            .child(refresh_public_btn),
                    ),
            )
            .child(text(custom_hint).font(type_::MONO_CAPTION).color(t.text));
        config_card = config_card.child(custom_row);
    }

    let start_btn = el()
        .key("toggle-run")
        .role("button")
        .label(if s.running {
            "Stop services"
        } else {
            "Start services"
        })
        .focusable(true)
        .grow(1.0)
        .px(16.0).py(10.0)
        .radius(8.0)
        .center()
        .fill(if s.running {
            Color::srgb_u8(0xdc, 0x26, 0x26)
        } else {
            tok::accent(0, true)
        })
        .motion(motion::SNAPPY)
        .on_press(|s: &mut State| {
            if s.running {
                stop_services(s);
            } else {
                start_services(s);
            }
        })
        .child(
            text(if s.running {
                "Stop services"
            } else {
                "Start services"
            })
            .font(type_::LABEL)
            .color(Color::WHITE),
        );

    let rotate_btn = el()
        .key("rotate-ip")
        .role("button")
        .label("Rotate IP")
        .focusable(true)
        .px(14.0).py(10.0)
        .radius(8.0)
        .center()
        .fill(t.card)
        .border(1.0, t.card_border)
        .motion(motion::SNAPPY)
        .on_press(rotate_ip_now)
        .child(
            text(if s.rotating { "Rotating..." } else { "Rotate IP" })
                .font(type_::LABEL)
                .color(t.text),
        );

    let copy_btn = el()
        .key("copy-url")
        .role("button")
        .label("Copy proxy URL")
        .focusable(true)
        .px(14.0).py(10.0)
        .radius(8.0)
        .center()
        .fill(t.card)
        .border(1.0, t.card_border)
        .motion(motion::SNAPPY)
        .on_press(copy_proxy_url)
        .child(
            text(if s.copied { "Copied!" } else { "Copy URL" })
                .font(type_::LABEL)
                .color(t.text),
        );

    let refresh_btn = el()
        .key("refresh")
        .role("button")
        .label("Refresh status")
        .focusable(true)
        .px(14.0).py(10.0)
        .radius(8.0)
        .center()
        .fill(t.card)
        .border(1.0, t.card_border)
        .motion(motion::SNAPPY)
        .on_press(|s: &mut State| {
            s.status = probe_all();
            s.copied = false;
            s.push_log("Refreshed loopback port status.");
        })
        .child(text("Refresh").font(type_::LABEL).color(t.text));

    let launch_btn = el()
        .key("launch-opencode")
        .role("button")
        .label("Launch OpenCode")
        .focusable(true)
        .px(14.0).py(10.0)
        .radius(8.0)
        .center()
        .fill(t.card)
        .border(1.0, t.card_border)
        .motion(motion::SNAPPY)
        .on_press(launch_opencode_proxied)
        .child(text("OpenCode").font(type_::LABEL).color(t.text));

    let actions = row()
        .w_full()
        .gap(8.0)
        .child(start_btn)
        .child(rotate_btn)
        .child(launch_btn)
        .child(copy_btn)
        .child(refresh_btn);

    let now_s = now_unix_s();
    let backoff_text = format_backoff(s.backoff_until, now_s);
    let rotate_color = if s.last_rotate_ok == Some(false) {
        red_color()
    } else if s.last_rotate_ok == Some(true) {
        green_color()
    } else {
        t.text_secondary
    };
    let meta_line = if let Some(wait) = backoff_text {
        format!("Backoff: {wait} left  |  Failed hops: {}", s.failed_hops)
    } else if s.failed_hops > 0 {
        format!("Failed hops: {}", s.failed_hops)
    } else {
        String::new()
    };
    let route_line = if let Some(r) = &s.last_route {
        (r.clone(), green_color())
    } else if s.running || services_up {
        (
            "No OpenCode traffic yet since start (restart OpenCode to route through proxy).".to_string(),
            amber_color(),
        )
    } else {
        (String::new(), t.text_secondary)
    };

    let mut log_col = col()
        .w_full()
        .grow(1.0)
        .padding(12.0)
        .gap(4.0)
        .radius(10.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(text("Status & Activity").font(type_::SECTION).color(t.text_secondary))
        .child(text(&s.rotation_note).font(type_::MONO_CAPTION).color(rotate_color));
    if !meta_line.is_empty() {
        log_col = log_col.child(text(meta_line).font(type_::MONO_CAPTION).color(amber_color()));
    }
    if !route_line.0.is_empty() {
        log_col = log_col.child(text(route_line.0).font(type_::MONO_CAPTION).color(route_line.1));
    }
    for line in &s.logs {
        log_col = log_col.child(text(line).font(type_::MONO_CAPTION).color(t.text));
    }

    col()
        .w_full()
        .h_full()
        .padding(18.0)
        .gap(14.0)
        .fill(t.bg)
        .child(header)
        .child(statuses)
        .child(config_card)
        .child(actions)
        .child(log_col)
}

fn main() {
    let spec = AppSpec::<State> {
        scenes: &[
            ("running", |s| {
                s.running = true;
                s.running_mode = Some(Mode::Warp);
                s.status = PortStatus {
                    warp: true,
                    tor_socks: false,
                    tor_ctrl: false,
                    tunnels_up: 0,
                    proxy: true,
                    ipc: true,
                };
                s.push_log("[proxy] openhop-blood listening on 127.0.0.1:41987 mode=warp");
                s.push_log("[ipc] openhop-blood ipc listening on 127.0.0.1:41993");
            }),
            ("custom", |s| {
                s.mode = Mode::Custom;
                s.custom_type = ProxyKind::Http;
                s.status = PortStatus {
                    warp: true,
                    tor_socks: false,
                    tor_ctrl: false,
                    tunnels_up: 3,
                    proxy: false,
                    ipc: false,
                };
            }),
        ],
        ..AppSpec::new("OpenHop Blood", (560.0, 500.0), State::default, view)
    };
    let app = App::new(spec);
    let handle = app.handle();
    let ready_handle = handle.clone();
    app.init(move || State {
        handle: Some(handle),
        status: probe_all(),
        extra_proxy_count: load_extra_proxies().len(),
        ..State::default()
    })
    .on_ready(move |_| {
        start_status_poller(ready_handle.clone());
    })
    .run();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn switching_mode_to_custom_reveals_proxy_kind_pills() {
        let env = Env::new(true, 1.0);
        let mut rt = Runtime::new(State::default(), view, (560.0, 500.0), env);
        rt.frame(0.0);
        assert!(rt.find("kind-http").is_none());

        let (x, y) = rt.find("mode-custom").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.mode, Mode::Custom);
        assert!(rt.find("kind-http").is_some());

        let (hx, hy) = rt.find("kind-http").unwrap();
        rt.pointer_down(hx, hy);
        rt.pointer_up(hx, hy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.custom_type, ProxyKind::Http);
    }

    #[test]
    fn action_buttons_are_present_and_clickable() {
        let env = Env::new(true, 1.0);
        let mut rt = Runtime::new(State::default(), view, (560.0, 500.0), env);
        rt.frame(0.0);
        assert!(rt.find("toggle-run").is_some());
        assert!(rt.find("rotate-ip").is_some());
        assert!(rt.find("launch-opencode").is_some());
        assert!(rt.find("copy-url").is_some());
        assert!(rt.find("refresh").is_some());
        let (rx, ry) = rt.find("refresh").unwrap();
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.logs.back().unwrap().contains("Refreshed"));
    }

    #[test]
    fn switching_mode_while_running_logs_restart_warning() {
        let env = Env::new(true, 1.0);
        let mut s = State::default();
        s.running = true;
        s.running_mode = Some(Mode::Warp);
        let mut rt = Runtime::new(s, view, (560.0, 500.0), env);
        rt.frame(0.0);

        let (tx, ty) = rt.find("mode-tor").unwrap();
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.mode, Mode::Tor);
        assert_eq!(rt.state.running_mode, Some(Mode::Warp));
        assert!(rt.state.logs.back().unwrap().contains("Stop then Start"));
    }

    #[test]
    fn parse_ipc_snapshot_reads_state_fields() {
        let body = r#"{"mode":"tor","failed_hops":3,"backoff_until":2000,"last_rotate_ok":false,"last_rotate_detail":"warp pool reused burned /64","turbo_enabled":true,"turbo_entries":42}"#;
        let snap = parse_ipc_snapshot(body);
        assert_eq!(snap.mode, Some(Mode::Tor));
        assert_eq!(snap.failed_hops, 3);
        assert_eq!(snap.backoff_until, 2000);
        assert_eq!(snap.last_rotate_ok, Some(false));
        assert_eq!(snap.last_rotate_detail, "warp pool reused burned /64");
        assert!(snap.turbo_enabled);
        assert_eq!(snap.turbo_entries, 42);
        assert_eq!(format_backoff(2090, 2000), Some("1m 30s".to_string()));
        assert_eq!(format_backoff(1900, 2000), None);
    }

    #[test]
    fn turbo_pill_renders_off_and_on_labels() {
        assert_eq!(turbo_label(false, 0), "Turbo off");
        assert_eq!(turbo_label(true, 17), "Turbo on (17)");

        let env = Env::new(true, 1.0);
        let mut rt_off = Runtime::new(State::default(), view, (560.0, 500.0), env);
        rt_off.frame(0.0);
        assert!(rt_off.find("toggle-turbo").is_some());

        let (tx, ty) = rt_off.find("toggle-turbo").unwrap();
        rt_off.pointer_down(tx, ty);
        rt_off.pointer_up(tx, ty);
        rt_off.frame(1.0 / 60.0);
        assert!(rt_off.state.logs.back().unwrap().contains("toggling turbo"));

        let mut s_on = State::default();
        s_on.turbo_enabled = true;
        s_on.turbo_entries = 17;
        let mut rt_on = Runtime::new(s_on, view, (560.0, 500.0), Env::new(true, 1.0));
        rt_on.frame(0.0);
        assert!(rt_on.find("toggle-turbo").is_some());
    }

    #[test]
    fn refresh_public_pill_only_visible_in_custom_mode() {
        let env = Env::new(true, 1.0);
        let mut rt = Runtime::new(State::default(), view, (560.0, 500.0), env);
        rt.frame(0.0);
        assert_eq!(rt.state.mode, Mode::Warp);
        assert!(rt.find("refresh-public").is_none());

        let (x, y) = rt.find("mode-custom").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.mode, Mode::Custom);
        assert!(rt.find("refresh-public").is_some());
    }

    #[test]
    fn ssh_tunnel_args_bind_loopback_socks5_only() {
        let args = ssh_tunnel_args("adhi", 10801);
        assert!(args.contains(&"-N".to_string()));
        assert!(args.contains(&"127.0.0.1:10801".to_string()));
        assert!(args.contains(&"BatchMode=yes".to_string()));
        assert!(args.contains(&"ExitOnForwardFailure=yes".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("adhi"));
        let fwd = ssh_forward_args("adhi", ADHI_WARP_LOCAL_PORT, ADHI_WARP_REMOTE_PORT);
        assert!(fwd.contains(&"127.0.0.1:40001:127.0.0.1:40000".to_string()));
        assert_eq!(
            State::default().custom_proxy,
            "127.0.0.1:10801,127.0.0.1:10802,127.0.0.1:10803,127.0.0.1:40001"
        );
    }
}
