#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{process::Command, time::Duration};

#[derive(Serialize)]
struct ActivateReq {
    code: String,
    hw_hash: String,
}

#[derive(Deserialize)]
struct ActivateResp {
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
    let version = Command::new("tailscale")
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.lines().next().map(str::trim).filter(|line| !line.is_empty()).map(str::to_string));

    let output = match Command::new("tailscale").args(["status", "--json"]).output() {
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
    let connected = backend_state == "Running" && online;
    let ip = self_node["TailscaleIPs"]
        .as_array()
        .and_then(|ips| ips.first())
        .and_then(Value::as_str)
        .map(str::to_string);

    let (state, detail) = if connected {
        ("connected", "安全隧道已连接")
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
        ip,
    }
}

#[tauri::command]
async fn activate_and_connect(code: String) -> Result<ActivationResult, String> {
    let hw_hash = compute_hw_hash()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
        .map_err(|e| format!("无法初始化网络请求: {}", e))?;
    let resp = client
        .post("https://api.raywon.top/api/v1/activate")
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
        .unwrap_or_else(|| "https://vpn.raywon.top".to_string());
    let auth_key = data
        .auth_key
        .as_deref()
        .filter(|key| !key.trim().is_empty())
        .ok_or("未获取到组网凭证")?;
    let output = Command::new("tailscale")
        .args([
            "up",
            "--login-server",
            &control_url,
            "--authkey",
            auth_key,
            "--accept-routes",
            "--reset",
        ])
        .output()
        .map_err(|_| "未检测到底层组网组件，请先安装并启动 Tailscale".to_string())?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            "组网隧道启动失败，请检查 Tailscale 服务状态".into()
        } else {
            format!("组网隧道启动失败: {}", detail)
        });
    }

    Ok(ActivationResult {
        tenant: data.tenant,
        expires_at: data.expires_at,
    })
}

#[tauri::command]
fn disconnect_vpn() -> Result<(), String> {
    let output = Command::new("tailscale")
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

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_hw_hash,
            get_connection_status,
            activate_and_connect,
            disconnect_vpn
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
