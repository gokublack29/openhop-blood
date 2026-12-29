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
const PROXY_PORT: u16 = 41987;
const IPC_PORT: u16 = 41993;
const MAX_LOG_LINES: usize = 8;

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
    proxy: bool,
    ipc: bool,
}

struct Children {
    proxy: Option<Child>,
    ipc: Option<Child>,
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
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        self.stop_all();
    }
}

struct State {
    mode: Mode,
    custom_proxy: String,
    custom_type: ProxyKind,
    running: bool,
    rotating: bool,
    status: PortStatus,
    rotation_note: String,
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
            custom_proxy: "127.0.0.1:10808".to_string(),
            custom_type: ProxyKind::Socks5,
            running: false,
            rotating: false,
            status: PortStatus::default(),
            rotation_note: "No rotation yet".to_string(),
            copied: false,
            logs,
            children: Arc::new(Mutex::new(Children {
                proxy: None,
                ipc: None,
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
                    st.rotation_note = detail.clone();
                    st.push_log(format!("[rotate] {detail}"));
                }
                Err(err) => {
                    st.rotation_note = err.clone();
                    st.push_log(format!("[rotate!] {err}"));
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
    PortStatus {
        warp: probe_port(WARP_PORT),
        proxy: probe_port(PROXY_PORT),
        ipc: probe_port(IPC_PORT),
    }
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
                let msg = format!("[{prefix}] {trimmed}");
                handle.update(move |s, _| {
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
    if s.mode == Mode::Custom {
        shared_flags.push("--custom-proxy".to_string());
        shared_flags.push(s.custom_proxy.clone());
        shared_flags.push("--custom-type".to_string());
        shared_flags.push(s.custom_type.as_str().to_string());
    }
    let mut proxy_args = vec!["serve".to_string(), PROXY_PORT.to_string()];
    proxy_args.extend(shared_flags.iter().cloned());
    let mut ipc_args = vec!["ipc".to_string(), IPC_PORT.to_string()];
    ipc_args.extend(shared_flags);

    let mut proxy_child = match spawn_hidden(&bin, &proxy_args) {
        Ok(c) => c,
        Err(err) => {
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
    }
    s.running = true;
    s.copied = false;
    s.push_log(format!("Started proxy ({}) and IPC.", s.mode.as_str()));
    s.status = probe_all();
}

fn stop_services(s: &mut State) {
    if let Ok(mut guard) = s.children.lock() {
        guard.stop_all();
    }
    s.running = false;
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
    cmd.env("HTTP_PROXY", &proxy_url)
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
        let detail = if status.ipc {
            ipc_http_request("GET", "/chat/state", "")
                .ok()
                .and_then(|body| json_string_field(&body, "last_rotate_detail"))
                .filter(|d| !d.is_empty())
        } else {
            None
        };
        handle.update(move |s, _| {
            s.status = status;
            if let Some(d) = detail {
                s.rotation_note = d;
            }
        });
        std::thread::sleep(Duration::from_secs(2));
    });
}

fn green_color() -> Color {
    Color::srgb_u8(0x34, 0xd3, 0x99)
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

fn view(s: &State, _: &mut Cx<State>) -> El {
    let t = tok::theme(true);
    let badge_bg = if s.running {
        Color::srgba_u8(0x34, 0xd3, 0x99, 0x2a)
    } else {
        t.control_off
    };
    let badge_fg = if s.running {
        green_color()
    } else {
        t.text_secondary
    };
    let badge = el()
        .px(10.0).py(4.0)
        .radius(999.0)
        .fill(badge_bg)
        .child(
            text(if s.running { "Running" } else { "Stopped" })
                .font(type_::SECTION)
                .color(badge_fg),
        );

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

    let statuses = row()
        .w_full()
        .gap(10.0)
        .child(status_card(
            "WARP",
            "127.0.0.1:40000",
            s.status.warp,
            s.mode == Mode::Warp,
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
        .child(text("Egress mode").font(type_::LABEL).color(t.text_secondary))
        .child(mode_row);

    if s.mode == Mode::Custom {
        let custom_row = row()
            .w_full()
            .items_center()
            .justify_between()
            .gap(10.0)
            .child(
                col()
                    .gap(2.0)
                    .child(text("Custom upstream").font(type_::SECTION).color(t.text_secondary))
                    .child(text(&s.custom_proxy).font(type_::MONO_CAPTION).color(t.text)),
            )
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
                    )),
            );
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

    let mut log_col = col()
        .w_full()
        .grow(1.0)
        .padding(12.0)
        .gap(4.0)
        .radius(10.0)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(text("Activity").font(type_::SECTION).color(t.text_secondary))
                .child(text(&s.rotation_note).font(type_::MONO_CAPTION).color(t.text_secondary)),
        );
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
                s.status = PortStatus {
                    warp: true,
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
}
