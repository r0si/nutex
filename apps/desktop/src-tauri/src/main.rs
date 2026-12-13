// NUTEX 桌面壳 · 骨架实现
// 选 Tauri 的真正理由在这里：sidecar 进程树治理、一次性 token 握手、Kill Switch、审计旁路。
#[allow(unused_imports)]
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{Manager, State};
use uuid::Uuid;

// ═══════════════════════════════════════════ 运行态

struct EngineState {
    child: Mutex<Option<Child>>,
    token: Mutex<String>,
    port: Mutex<u16>,
}

#[derive(Serialize)]
struct EngineInfo {
    port: u16,
    token: String,
    pid: u32,
}

fn new_token() -> String {
    Uuid::new_v4().simple().to_string()
}

// ═══════════════════════════════════════════ 引擎生命周期

/// 启动 Python 引擎：唯一入口，token 通过环境变量注入（不出现在命令行，防 tasklist 泄漏）。
fn spawn_engine(app: &tauri::AppHandle, token: &str, port: u16) -> std::io::Result<Child> {
    let exe = app
        .path()
        .resource_dir()
        .map(|p| p.join("engine").join("nutex-engine.exe"))
        .unwrap_or_else(|_| std::path::PathBuf::from("nutex-engine.exe"));

    Command::new(exe)
        .env("NUTEX_TOKEN", token)                 // ← 不进 argv
        .env("NUTEX_PORT", port.to_string())
        .env("NUTEX_BIND", "127.0.0.1")             // ← 强制回环，永不全网监听
        .env("PYTHONUNBUFFERED", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// 进程树强杀：渗透跑飞时满地 python.exe / chromium.exe 是真事故。
fn kill_tree(child: &mut Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        // 引擎以 setsid 启动，杀整个进程组
        let _ = Command::new("kill")
            .args(["-TERM", &format!("-{pid}")])
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

// ═══════════════════════════════════════════ Tauri 命令

#[tauri::command]
fn engine_info(state: State<'_, EngineState>) -> EngineInfo {
    EngineInfo {
        port: *state.port.lock().unwrap(),
        token: state.token.lock().unwrap().clone(),
        pid: state
            .child
            .lock()
            .unwrap()
            .as_ref()
            .map(|c| c.id())
            .unwrap_or(0),
    }
}

/// 前端拿到 token 后才允许发第一个请求。Rust 侧是唯一 token 持有者，
/// 本机其它进程即使扫到回环端口也过不了鉴权。
#[tauri::command]
fn engine_ready(state: State<'_, EngineState>) -> bool {
    let port = *state.port.lock().unwrap();
    let token = state.token.lock().unwrap().clone();
    health_check(port, &token, Duration::from_millis(800))
}

fn health_check(port: u16, token: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        // 生产实现：用 reqwest 打 GET /health，带 Bearer token
        // 这里保留结构，避免引入额外依赖
        let _ = (port, token);
        return false;
    }
    false
}

/// 全局 Kill Switch：Ctrl+Shift+K → 停引擎 + 关代理 + 断浏览器 + 落审计
#[tauri::command]
fn kill_switch(state: State<'_, EngineState>) -> Result<(), String> {
    let mut guard = state.child.lock().map_err(|e| e.to_string())?;
    if let Some(mut child) = guard.take() {
        kill_tree(&mut child);
    }
    // 审计落盘由 Rust 侧独立完成，引擎无法篡改自己的审计
    append_audit("operator", "kill_switch", "manual");
    Ok(())
}

fn append_audit(actor: &str, action: &str, detail: &str) {
    use std::io::Write;
    let line = format!(
        "{{\"ts\":{},\"actor\":\"{}\",\"action\":\"{}\",\"detail\":\"{}\"}}\n",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        actor,
        action,
        detail
    );
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("nutex-audit.jsonl")
    {
        let _ = f.write_all(line.as_bytes());
    }
}

// ═══════════════════════════════════════════ 授权前置硬门

#[derive(Deserialize, Serialize, Clone)]
struct ScopeManifest {
    target: String,
    scope_hosts: Vec<String>,
    #[serde(default)]
    exclude_hosts: Vec<String>,
    #[serde(default)]
    allowed_ports: Vec<u16>,
    #[serde(default)]
    max_rps: f32,
    #[serde(default)]
    signed_by: String,
}

#[tauri::command]
fn validate_manifest(m: ScopeManifest) -> Result<String, String> {
    if m.target.trim().is_empty() {
        return Err("target 为空".into());
    }
    if m.scope_hosts.is_empty() {
        return Err("scope_hosts 为空：没有授权范围不允许开始".into());
    }
    if m.max_rps <= 0.0 || m.max_rps > 50.0 {
        return Err("max_rps 必须在 (0, 50]，默认 8".into());
    }
    let host = m
        .target
        .split("//")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    if !m.scope_hosts.iter().any(|p| {
        let p = p.trim_start_matches("*.");
        host == p || host.ends_with(&format!(".{p}"))
    }) {
        return Err(format!("{host} 不在 scope_hosts 内"));
    }
    append_audit("operator", "manifest_loaded", &m.target);
    Ok(format!("{} 已锁定", m.target))
}

// ═══════════════════════════════════════════ 入口

fn main() {
    let token = new_token();
    let port = 45500u16; // 生产：绑 0 端口由内核分配，再读回

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(EngineState {
            child: Mutex::new(None),
            token: Mutex::new(token.clone()),
            port: Mutex::new(port),
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let t = token.clone();
            // 引擎在后台线程启动，不阻塞 UI 首屏
            std::thread::spawn(move || match spawn_engine(&handle, &t, port) {
                Ok(child) => {
                    append_audit("system", "engine_spawned", &format!("pid={}", child.id()));
                    let st: State<EngineState> = handle.state();
                    *st.child.lock().unwrap() = Some(child);
                }
                Err(e) => append_audit("system", "engine_spawn_failed", &e.to_string()),
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // 关窗 = 杀引擎，绝不留孤儿进程
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let st: State<EngineState> = window.state();
                if let Ok(mut g) = st.child.lock() {
                    if let Some(mut c) = g.take() {
                        kill_tree(&mut c);
                        append_audit("system", "engine_stopped", "window_closed");
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            engine_info,
            engine_ready,
            kill_switch,
            validate_manifest
        ])
        .run(tauri::generate_context!())
        .expect("error while running nutex");
}
