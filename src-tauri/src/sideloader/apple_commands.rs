use isideload::{
    anisette::remote_v3::ANISETTE_STATE_KEY,
    dev::{
        app_ids::{AppIdsApi, ListAppIdsResponse},
        certificates::CertificatesApi,
        device_type::DeveloperDeviceType,
    },
};
use keyring::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::sideloader::apple::{create_storage, get_sideloader, invalidate_account};

pub fn store_credentials(email: &str, password: &str) -> Result<(), KeyringError> {
    let email_entry = Entry::new("crosscode", "apple_id_email")?;
    email_entry.set_password(email)?;
    let pass_entry = Entry::new("crosscode", email)?;
    pass_entry.set_password(password)
}

pub fn get_stored_credentials() -> Option<(String, String)> {
    let email_entry = Entry::new("crosscode", "apple_id_email").ok()?;
    let email = email_entry.get_password().ok()?;
    let pass_entry = Entry::new("crosscode", &email).ok()?;
    let password = pass_entry.get_password().ok()?;
    Some((email, password))
}

#[tauri::command]
pub fn get_apple_email() -> String {
    let credentials = get_stored_credentials();
    if credentials.is_none() {
        return "".to_string();
    }
    let (email, _) = credentials.unwrap();
    email
}

#[tauri::command]
pub fn delete_stored_credentials() -> Result<(), String> {
    let email_entry =
        Entry::new("crosscode", "apple_id_email").map_err(|e| format!("Keyring error: {:?}", e))?;
    let email = match email_entry.get_password() {
        Ok(email) => email,
        Err(_) => {
            return Ok(());
        }
    };
    let pass_entry =
        Entry::new("crosscode", &email).map_err(|e| format!("Keyring error: {:?}", e))?;

    pass_entry
        .delete_password()
        .map_err(|e| format!("Keyring error: {:?}", e))?;
    email_entry
        .delete_password()
        .map_err(|e| format!("Keyring error: {:?}", e))?;

    invalidate_account();
    Ok(())
}

#[tauri::command]
pub async fn reset_anisette(handle: tauri::AppHandle) -> Result<(), String> {
    // Anisette state written by isideload 0.1.x
    let config_dir = handle.path().app_config_dir().map_err(|e| e.to_string())?;
    let status_path = config_dir.join("state.plist");
    if status_path.exists() {
        std::fs::remove_file(&status_path).map_err(|e| e.to_string())?;
    }

    // Anisette state written by isideload 0.6
    create_storage(&handle)?
        .delete(ANISETTE_STATE_KEY)
        .map_err(|e| format!("Failed to delete anisette state: {:?}", e))?;

    invalidate_account();
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    pub name: String,
    pub certificate_id: String,
    pub serial_number: String,
    pub machine_name: String,
}

#[tauri::command]
pub async fn get_certificates(
    handle: tauri::AppHandle,
    window: tauri::Window,
    anisette_server: String,
) -> Result<Vec<CertificateInfo>, String> {
    let mut guard = get_sideloader(&handle, &window, anisette_server).await?;
    let sideloader = guard.get();
    let team = sideloader
        .get_team()
        .await
        .map_err(|e| format!("Failed to get developer team: {:?}", e))?;
    let certificates = sideloader
        .get_dev_session()
        .list_all_development_certs(&team, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| format!("Failed to get development certificates: {:?}", e))?;
    Ok(certificates
        .into_iter()
        .map(|cert| CertificateInfo {
            name: cert.name.unwrap_or_default(),
            certificate_id: cert.certificate_id.unwrap_or_default(),
            serial_number: cert.serial_number.unwrap_or_default(),
            machine_name: cert.machine_name.unwrap_or_default(),
        })
        .collect())
}

#[tauri::command]
pub async fn revoke_certificate(
    handle: tauri::AppHandle,
    window: tauri::Window,
    anisette_server: String,
    serial_number: String,
) -> Result<(), String> {
    let mut guard = get_sideloader(&handle, &window, anisette_server).await?;
    let sideloader = guard.get();
    let team = sideloader
        .get_team()
        .await
        .map_err(|e| format!("Failed to get developer team: {:?}", e))?;
    sideloader
        .get_dev_session()
        .revoke_development_cert(&team, &serial_number, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| format!("Failed to revoke development certificates: {:?}", e))?;
    Ok(())
}

#[tauri::command]
pub async fn list_app_ids(
    handle: tauri::AppHandle,
    window: tauri::Window,
    anisette_server: String,
) -> Result<ListAppIdsResponse, String> {
    let mut guard = get_sideloader(&handle, &window, anisette_server).await?;
    let sideloader = guard.get();
    let team = sideloader
        .get_team()
        .await
        .map_err(|e| format!("Failed to get developer team: {:?}", e))?;
    sideloader
        .get_dev_session()
        .list_app_ids(&team, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| format!("Failed to list App IDs: {:?}", e))
}

#[tauri::command]
pub async fn delete_app_id(
    handle: tauri::AppHandle,
    window: tauri::Window,
    anisette_server: String,
    app_id_id: String,
) -> Result<(), String> {
    let mut guard = get_sideloader(&handle, &window, anisette_server).await?;
    let sideloader = guard.get();
    let team = sideloader
        .get_team()
        .await
        .map_err(|e| format!("Failed to get developer team: {:?}", e))?;
    sideloader
        .get_dev_session()
        .delete_app_id(&team, &app_id_id, DeveloperDeviceType::Ios)
        .await
        .map_err(|e| format!("Failed to delete App ID: {:?}", e))?;
    Ok(())
}
