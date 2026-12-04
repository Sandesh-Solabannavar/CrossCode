use std::path::PathBuf;

use crate::sideloader::device::{get_provider, list_devices, DeviceInfo};
use tauri::{Emitter, Window};

pub async fn sideload_app(
    handle: &tauri::AppHandle,
    window: &tauri::Window,
    anisette_server: String,
    device: DeviceInfo,
    app_path: PathBuf,
) -> Result<(), String> {
    let mut guard =
        crate::sideloader::apple::get_sideloader(handle, window, anisette_server).await?;

    let provider = get_provider(&device).await?;

    window
        .emit("build-output", "Signing and installing app...")
        .ok();

    let progress_window = window.clone();
    let progress = move |p: f32| {
        progress_window
            .emit("build-output", format!("Signing: {:.0}%", p * 100.0))
            .ok();
        std::future::ready(())
    };

    guard
        .get()
        .install_app(&provider, app_path, false, Some(progress), None)
        .await
        .map_err(|e| format!("{:?}", e))?;

    Ok(())
}

#[tauri::command]
pub async fn refresh_idevice(window: Window) {
    match list_devices().await {
        Ok(devices) => {
            window
                .emit("idevices", devices)
                .expect("Failed to send devices");
        }
        Err(e) => {
            window
                .emit("idevices", Vec::<DeviceInfo>::new())
                .expect("Failed to send error");
            eprintln!("Failed to list devices: {}", e);
        }
    };
}
