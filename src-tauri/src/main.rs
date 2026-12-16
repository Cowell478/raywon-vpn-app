#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{env, path::PathBuf, process::Command, time::Duration};

// Configure trusted enterprise origins at build time, never from an activation response.
fn control_origin() -> &'static str {
    option_env!("RAYWON_CONTROL_ORIGIN").unwrap_or("https://vpn.raywon.top")
}

fn activation_url() -> Result<String, String> {
    let origin = option_env!("RAYWON_API_ORIGIN").unwrap_or("https://api.raywon.top");
    if option_env!("RAYWON_API_ORIGIN").is_some() != option_env!("RAYWON_CONTROL_ORIGIN").is_some() {
        return Err("企业授权和控制地址必须同时配置".into());
    }
    for value in [origin, control_origin()] {
        let u = reqwest::Url::parse(value).map_err(|_| "企业地址无效".to_string())?;
        if u.scheme() != "https" || u.origin().ascii_serialization() != value {
            return Err("企业地址必须是 HTTPS 域名，不含路径或尾斜杠".into());
        }
    }
    Ok(format!("{}/api/v1/activate", origin))
}

fn ts(path: &std::path::Path) -> Command {
    let mut cmd = Command::new(path);
    if cfg!(target_os = "macos") {
        // A Finder-launched webview has no shell markers; force CLI output.
        cmd.env("TAILSCALE_BE_CLI", "1");
    }
    cmd
}

fn raywon_profile(path: &std::path::Path) -> Option<bool> {
    let out = ts(path).args(["debug", "prefs"]).output().ok()?;
    if !out.status.success() { return None; }
    let prefs: Value = serde_json::from_slice(&out.stdout).ok()?;
    Some(prefs["ControlURL"].as_str()?.trim_end_matches('/') == control_origin())
}

fn find_tailscale_executable() -> Option<PathBuf> {
    let executable_name = if cfg!(target_os = "windows") {
        "tailscale.exe"
    } else {
        "tailscale"
    };

    if let Some(path_var) = env::var_os("PATH") {
        for directory in env::split_paths(&path_var) {
            let candidate = directory.join(executable_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut candidates = vec![
            PathBuf::from("/Applications/Tailscale.app/Contents/MacOS/Tailscale"),
        ];
        if let Some(home) = env::var_os("HOME") {
            candidates.push(
                PathBuf::from(home).join("Applications/Tailscale.app/Contents/MacOS/Tailscale"),
            );
        }
        if let Some(candidate) = candidates.into_iter().find(|path| path.is_file()) {
            return Some(candidate);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let mut candidates = Vec::new();
        for variable in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(root) = env::var_os(variable) {
                candidates.push(PathBuf::from(root).join("Tailscale").join("tailscale.exe"));
            }
        }
        if let Some(candidate) = candidates.into_iter().find(|path| path.is_file()) {
            return Some(candidate);
        }
    }

    None
}

#[derive(Serialize)]
struct ActivateReq {
    code: String,
    hw_hash: String,
}

#[derive(Deserialize)]
struct ActivateResp {
    resume: Option<bool>,
    ok: Option<bool>,
    control_url: Option<String>,
    auth_key: Option<String>,
    tenant: Option<String>,
    expires_at: Option<String>,
    error: Option<String>,
}

// Keep credentials out of the value returned across Tauri IPC to the webview.
#[derive(Serialize)]
struct ActivationResult {
    tenant: Option<String>,
    expires_at: Option<String>,
}

#[derive(Serialize)]
struct ConnectionStatus {
    available: bool,
    connected: bool,
    state: String,
    detail: String,
    version: Option<String>,
    ip: Option<String>,
}

fn compute_hw_hash() -> Result<String, String> {
    let raw_id = machine_uid::get()
        .map_err(|_| "无法读取本机设备标识，请重启应用后重试".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(format!("RAYWON-HW-SALT:{}", raw_id));
    Ok(hex::encode(hasher.finalize())[..24].to_uppercase())
}

#[tauri::command]
fn get_hw_hash() -> Result<String, String> {
    compute_hw_hash()
}

#[tauri::command]
fn get_connection_status() -> ConnectionStatus {
    let tailscale = match find_tailscale_executable() {
        Some(path) => path,
        None => {
            return ConnectionStatus {
                available: false,
                connected: false,
                state: "runtime_missing".into(),
                detail: "未检测到 Tailscale，请点击按钮打开官方安装页面".into(),
                version: None,
                ip: None,
            }
        }
    };

    let version = ts(&tailscale)
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.lines().next().map(str::trim).filter(|line| !line.is_empty()).map(str::to_string));

    let output = match ts(&tailscale).args(["status", "--json"]).output() {
        Ok(output) => output,
        Err(_) => {
            return ConnectionStatus {
                available: false,
                connected: false,
                state: "runtime_missing".into(),
                detail: "未检测到 Tailscale 组件".into(),
                version,
                ip: None,
            }
        }
    };

    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return ConnectionStatus {
            available: true,
            connected: false,
            state: "service_error".into(),
            detail: if detail.is_empty() { "无法读取隧道状态".into() } else { detail },
            version,
            ip: None,
        };
    }

    let data: Value = match serde_json::from_slice(&output.stdout) {
        Ok(data) => data,
        Err(_) => {
            return ConnectionStatus {
                available: true,
                connected: false,
                state: "status_error".into(),
                detail: "Tailscale 返回了无法识别的状态".into(),
                version,
                ip: None,
            }
        }
    };

    let backend_state = data["BackendState"].as_str().unwrap_or("Unknown");
    let self_node = &data["Self"];
    let online = self_node["Online"].as_bool().unwrap_or(false);
    let profile = raywon_profile(&tailscale);
    let connected = backend_state == "Running" && online && profile == Some(true);
    let ip = self_node["TailscaleIPs"]
        .as_array()
        .and_then(|ips| ips.first())
        .and_then(Value::as_str)
        .map(str::to_string);

    let (state, detail) = if connected {
        ("connected", "安全隧道已连接")
    } else if backend_state == "Running" && profile.is_none() {
        ("status_error", "无法确认当前网络，请更新 Tailscale 并重新检查")
    } else if backend_state == "Running" && profile == Some(false) {
        ("other_network", "正在使用其他 Tailscale 网络。切换会暂停原网络连接。")
    } else if backend_state == "NeedsLogin" {
        ("login_required", "隧道服务已启动，等待授权登录")
    } else if backend_state == "Stopped" {
        ("stopped", "隧道服务当前已停止")
    } else {
        ("disconnected", "尚未接入企业专网")
    };

    ConnectionStatus {
        available: true,
        connected,
        state: state.into(),
        detail: detail.into(),
        version,
        ip: if connected { ip } else { None },
    }
}

#[tauri::command]
async fn activate_and_connect(code: String) -> Result<ActivationResult, String> {
    let tailscale = find_tailscale_executable()
        .ok_or("未检测到 Tailscale 组件，请先安装并启动后重试")?;
    let status = get_connection_status();
    if matches!(status.state.as_str(), "service_error" | "status_error" | "runtime_missing") {
        return Err(status.detail);
    }
    let hw_hash = compute_hw_hash()?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| format!("无法初始化网络请求: {}", e))?;
    let resp = client
        .post(activation_url()?)
        .json(&ActivateReq { code, hw_hash })
        .send()
        .await
        .map_err(|e| format!("网络请求失败: {}", e))?;

    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("读取授权响应失败: {}", e))?;
    let data: ActivateResp = serde_json::from_str(&body).map_err(|_| {
        if status.is_success() {
            "授权服务返回了无法识别的数据".to_string()
        } else {
            format!("授权服务暂时不可用（HTTP {}）", status.as_u16())
        }
    })?;

    if !status.is_success() {
        return Err(data.error.unwrap_or_else(|| "授权验证被拒绝".to_string()));
    }
    if data.ok == Some(false) {
        return Err(data.error.unwrap_or_else(|| "授权验证未通过".to_string()));
    }

    let control_url = data
        .control_url
        .clone()
        .unwrap_or_else(|| control_origin().to_string());
    if control_url != control_origin() {
        return Err("授权服务返回的控制器地址不匹配".into());
    }
    let mut command = ts(&tailscale);
    if data.resume == Some(true) {
        if raywon_profile(&tailscale) != Some(true) {
            return Err("本机专网配置已变更，请联系管理员解绑后重新激活".into());
        }
        command.args(["up", "--timeout=20s"]);
    } else {
        let auth_key = data.auth_key.as_deref().filter(|s| !s.is_empty())
            .ok_or("未获取到组网凭证")?;
        command.args([
            "login",
            "--login-server",
            &control_url,
            "--auth-key",
            auth_key,
            "--accept-routes",
            "--timeout=20s",
        ]);
    }
    let output = command.output()
        .map_err(|_| "未检测到底层组网组件，请先安装并启动 Tailscale".to_string())?;
    if !output.status.success() {
        return Err("组网隧道启动失败，请检查 Tailscale 状态或联系管理员解绑".into());
    }

    Ok(ActivationResult {
        tenant: data.tenant,
        expires_at: data.expires_at,
    })
}

#[tauri::command]
fn disconnect_vpn() -> Result<(), String> {
    let tailscale = find_tailscale_executable().ok_or("未检测到 Tailscale 组件")?;
    if raywon_profile(&tailscale) != Some(true) {
        return Err("当前网络不是 Raywon，已取消断开操作".into());
    }
    let output = ts(&tailscale)
        .args(["down"])
        .output()
        .map_err(|_| "未检测到 Tailscale 组件".to_string())?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            "断开隧道失败，请检查 Tailscale 服务状态".into()
        } else {
            format!("断开隧道失败: {}", detail)
        });
    }
    Ok(())
}

#[tauri::command]
fn open_tailscale_download() -> Result<(), String> {
    let result = {
        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg("https://tailscale.com/download")
                .spawn()
        }
        #[cfg(target_os = "windows")]
        {
            Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", "https://tailscale.com/download"])
                .spawn()
        }
        #[cfg(target_os = "linux")]
        {
            Command::new("xdg-open")
                .arg("https://tailscale.com/download")
                .spawn()
        }
    };
    result
        .map(|_| ())
        .map_err(|error| format!("无法打开 Tailscale 官方下载页面: {}", error))
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_hw_hash,
            get_connection_status,
            activate_and_connect,
            disconnect_vpn,
            open_tailscale_download
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
