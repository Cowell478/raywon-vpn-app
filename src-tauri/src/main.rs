#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::Command;

#[derive(Serialize)]
struct ActivateReq { code: String, hw_hash: String }

#[derive(Deserialize, Serialize)]
struct ActivateResp { ok: Option<bool>, control_url: Option<String>, auth_key: Option<String>, tenant: Option<String>, expires_at: Option<String>, error: Option<String> }

fn compute_hw_hash() -> String {
    let raw_id = machine_uid::get().unwrap_or_else(|_| "unknown-machine-id".to_string());
    let mut hasher = Sha256::new();
    hasher.update(format!("RAYWON-HW-SALT:{}", raw_id));
    hex::encode(hasher.finalize())[..24].to_uppercase()
}

#[tauri::command]
fn get_hw_hash() -> String { compute_hw_hash() }

#[tauri::command]
async fn activate_and_connect(code: String) -> Result<ActivateResp, String> {
    let hw_hash = compute_hw_hash();
    let resp = reqwest::Client::new()
        .post("https://api.raywon.top/api/v1/activate")
        .json(&ActivateReq { code, hw_hash })
        .send().await.map_err(|e| format!("网络请求失败: {}", e))?;
    let status = resp.status();
    let data: ActivateResp = resp.json().await.map_err(|e| format!("响应解析失败: {}", e))?;
    if !status.is_success() { return Err(data.error.unwrap_or_else(|| "授权验证被拒绝".to_string())); }
    let control_url = data.control_url.clone().unwrap_or_else(|| "https://vpn.raywon.top".to_string());
    let auth_key = data.auth_key.clone().ok_or("未获取到组网凭证")?;
    let output = Command::new("tailscale")
        .args(["up", "--login-server", &control_url, "--authkey", &auth_key, "--accept-routes", "--reset"])
        .output().map_err(|_| "未检测到底层组网组件，请先安装 Tailscale 运行库".to_string())?;
    if !output.status.success() { return Err(format!("组网隧道启动失败: {}", String::from_utf8_lossy(&output.stderr))); }
    Ok(data)
}

#[tauri::command]
fn disconnect_vpn() -> Result<(), String> {
    let _ = Command::new("tailscale").args(["down"]).output();
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_hw_hash, activate_and_connect, disconnect_vpn])
        .run(tauri::generate_context!()).expect("error while running tauri application");
}
