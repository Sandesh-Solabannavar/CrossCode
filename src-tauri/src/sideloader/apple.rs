use futures::FutureExt;
use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{developer_session::DeveloperSession, teams::TeamsApi},
    sideload::{
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        sideloader::Sideloader,
        SideloaderBuilder,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        fs_storage::FsStorage,
        keyring_storage::KeyringStorage,
        storage::SideloadingStorage,
    },
};
use serde_json::Value;
use std::time::Duration;
use tauri::{Emitter, Listener, Manager};
use tokio::sync::{Mutex, MutexGuard};

use crate::sideloader::apple_commands::{get_stored_credentials, store_credentials};

pub type CrossCodeSideloader = Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>;

/// The logged in sideloader. Apple operations take this lock for their whole duration,
/// so they run one at a time.
static SIDELOADER: Mutex<Option<CrossCodeSideloader>> = Mutex::const_new(None);

const STORAGE_SERVICE: &str = "crosscode";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(120);

pub struct SideloaderGuard(MutexGuard<'static, Option<CrossCodeSideloader>>);

impl SideloaderGuard {
    pub fn get(&mut self) -> &mut CrossCodeSideloader {
        self.0
            .as_mut()
            .expect("SideloaderGuard is only created after a successful login")
    }
}

/// Returns the logged in sideloader, logging in first if needed.
/// If the stored session has expired, logs in again once.
pub async fn get_sideloader(
    handle: &tauri::AppHandle,
    window: &tauri::Window,
    anisette_server: String,
) -> Result<SideloaderGuard, String> {
    let mut guard = SIDELOADER.lock().await;

    if let Some(sideloader) = guard.as_mut() {
        // Cheap request that fails once Apple invalidates the session (error -22411).
        if sideloader.get_dev_session().list_teams().await.is_ok() {
            return Ok(SideloaderGuard(guard));
        }
        window
            .emit("build-output", "Apple session expired, logging in again...")
            .ok();
        *guard = None;
    }

    *guard = Some(login(handle, window, anisette_server).await?);
    Ok(SideloaderGuard(guard))
}

pub fn invalidate_account() {
    if let Ok(mut guard) = SIDELOADER.try_lock() {
        *guard = None;
    } else {
        // An operation is in progress; clear it once that finishes.
        tauri::async_runtime::spawn(async {
            *SIDELOADER.lock().await = None;
        });
    }
}

pub fn create_storage(handle: &tauri::AppHandle) -> Result<Box<dyn SideloadingStorage>, String> {
    if keyring_available() {
        Ok(Box::new(KeyringStorage::new(STORAGE_SERVICE.to_string())))
    } else {
        let dir = handle
            .path()
            .app_config_dir()
            .map_err(|e| e.to_string())?
            .join("isideload");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(Box::new(FsStorage::new(dir)))
    }
}

fn keyring_available() -> bool {
    static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAILABLE.get_or_init(|| {
        let Ok(entry) = keyring::Entry::new(STORAGE_SERVICE, "keyring_test") else {
            return false;
        };
        match entry.get_password() {
            Ok(_) => true,
            Err(keyring::Error::NoEntry) => {
                entry.set_password("test").is_ok() && entry.get_password().is_ok()
            }
            Err(_) => false,
        }
    })
}

/// Waits for one payload of `event` on `window`, or `None` if `cancel_event` fires or it times out.
async fn wait_for_event(
    window: &tauri::Window,
    event: &str,
    cancel_event: Option<&str>,
) -> Option<String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Option<String>>();

    let tx1 = tx.clone();
    let handler = window.listen(event, move |e| {
        let _ = tx1.send(Some(e.payload().to_string()));
    });
    let cancel_handler = cancel_event.map(|cancel| {
        let tx2 = tx.clone();
        window.listen(cancel, move |_| {
            let _ = tx2.send(None);
        })
    });

    let result = tokio::time::timeout(LOGIN_TIMEOUT, rx.recv()).await;

    window.unlisten(handler);
    if let Some(cancel_handler) = cancel_handler {
        window.unlisten(cancel_handler);
    }

    result.ok().flatten().flatten()
}

async fn get_credentials(window: &tauri::Window) -> Result<(String, String), String> {
    if let Some(credentials) = get_stored_credentials() {
        window
            .emit("build-output", "Using stored Apple ID credentials")
            .ok();
        return Ok(credentials);
    }

    window
        .emit("apple-id-required", ())
        .map_err(|e| format!("Failed to request Apple ID: {}", e))?;

    let Some(payload) = wait_for_event(window, "apple-id-recieved", Some("login-cancelled")).await
    else {
        window
            .emit("build-output", "Login cancelled or timed out")
            .ok();
        return Err("Login cancelled or timed out".to_string());
    };

    let json: Value = serde_json::from_str(&payload)
        .map_err(|e| format!("Invalid Apple ID response: {}", e))?;
    let apple_id = json
        .get("appleId")
        .and_then(Value::as_str)
        .ok_or("Apple ID missing from response")?
        .to_string();
    let password = json
        .get("applePass")
        .and_then(Value::as_str)
        .ok_or("Password missing from response")?
        .to_string();
    let save_credentials = json
        .get("saveCredentials")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if save_credentials {
        if let Err(e) = store_credentials(&apple_id, &password) {
            window
                .emit(
                    "build-output",
                    format!("Failed to save credentials: {:?}", e),
                )
                .ok();
        }
    }

    Ok((apple_id, password))
}

async fn login(
    handle: &tauri::AppHandle,
    window: &tauri::Window,
    anisette_server: String,
) -> Result<CrossCodeSideloader, String> {
    let (email, password) = get_credentials(window).await?;
    let email = email.to_lowercase();

    let tfa_window = window.clone();
    let tfa_closure = move |_params: TwoFactorCallbackParams| {
        let window = tfa_window.clone();
        async move {
            window.emit("2fa-required", ())?;
            match wait_for_event(&window, "2fa-recieved", None).await {
                Some(code) => Ok(TwoFactorCallbackResponse::SubmitCode(
                    code.trim_matches('"').to_string(),
                )),
                None => Ok(TwoFactorCallbackResponse::Abort),
            }
        }
        .boxed()
    };

    let anisette_url = if anisette_server.starts_with("http") {
        anisette_server
    } else {
        format!("https://{}", anisette_server)
    };

    window.emit("build-output", "Logging in...").ok();

    let provider = RemoteV3AnisetteProvider::default_provider()
        .map_err(|e| format!("Failed to create anisette provider: {:?}", e))?
        .set_serial_number("0".to_string())
        .set_storage(create_storage(handle)?)
        .set_url(&anisette_url);

    let mut account = match AppleAccount::builder(&email)
        .anisette_provider(provider)
        .login(&password, Box::new(tfa_closure))
        .await
    {
        Ok(account) => account,
        Err(e) => {
            window
                .emit("build-output", "Login failed or cancelled")
                .ok();
            window.emit("build-output", format!("{:?}", e)).ok();
            return Err(format!("{:?}", e));
        }
    };

    let dev_session = DeveloperSession::from_account(&mut account)
        .await
        .map_err(|e| format!("Failed to create developer session: {:?}", e))?;

    let sideloader = SideloaderBuilder::new(dev_session, email)
        .machine_name("CrossCode".to_string())
        .storage(create_storage(handle)?)
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
            ExtensionsBehavior::ReuseMain,
        ))
        // Same as before the isideload upgrade: fail with an error and let the user
        // revoke a certificate from Settings > Certificates, never revoke silently.
        .max_certs_behavior(MaxCertsBehavior::Error)
        .build();

    window.emit("build-output", "Successfully logged in").ok();

    Ok(sideloader)
}
