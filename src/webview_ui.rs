use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use include_dir::{include_dir, Dir};
use serde::Deserialize;
use serde_json::json;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::windows::WindowExtWindows;
use tao::window::WindowBuilder;
use windows::Win32::Foundation::HWND;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_SHOWNORMAL};
use wry::http::{header::CONTENT_TYPE, Response};
use wry::{WebContext, WebView, WebViewBuilder, WebViewExtWindows};

use crate::cli::{CliOptions, InstallMode};
use crate::engine::{self, InstallEvent, InstallRequest};
use crate::pe_payload::EmbeddedPayload;
use crate::windows_ops;
use crate::LICENSE_TEXT;

static UI_ASSETS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/ui");

const WEBVIEW_ROOT_DIR_NAME: &str = "AUTO-MAS-Setup";
const WEBVIEW_CACHE_DIR_NAME: &str = "WebView2";
const SESSION_LOCK_FILE_NAME: &str = ".session.lock";
const STALE_UNLOCKED_FALLBACK_AGE: Duration = Duration::from_secs(60 * 60);
const BROWSER_EXIT_WAIT_TIMEOUT: Duration = Duration::from_millis(2000);
const CLEANUP_RETRY_ATTEMPTS: usize = 8;
const CLEANUP_RETRY_DELAY: Duration = Duration::from_millis(50);

struct WebViewDataDir {
    path: PathBuf,
    cache_root: PathBuf,
    elevated: bool,
    lock: Option<File>,
    cleaned: bool,
}

impl WebViewDataDir {
    fn path(&self) -> &Path {
        &self.path
    }

    fn spawn_background_prune(&self) {
        let cache_root = self.cache_root.clone();
        let current = self.path.clone();
        let elevated = self.elevated;
        let _ = std::thread::Builder::new()
            .name("webview2-prune".into())
            .spawn(move || {
                prune_stale_dirs(
                    &cache_root,
                    &current,
                    elevated,
                    SystemTime::now(),
                    STALE_UNLOCKED_FALLBACK_AGE,
                );
            });
    }

    fn cleanup_with_retry(&mut self) {
        self.cleanup_now(CLEANUP_RETRY_ATTEMPTS, CLEANUP_RETRY_DELAY);
    }

    fn cleanup_now(&mut self, attempts: usize, delay: Duration) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        // 先释放会话独占锁再删除会话目录。共享父目录保持稳定不回收，避免并发实例竞态。
        drop(self.lock.take());
        remove_session_dir_with_retry(&self.path, attempts.max(1), delay);
    }
}

impl Drop for WebViewDataDir {
    fn drop(&mut self) {
        self.cleanup_now(1, Duration::ZERO);
    }
}

fn is_plain_directory(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    Ok(meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0)
}

fn ensure_plain_directory(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if is_plain_directory(path)
                .map_err(|e| format!("无法校验目录 {}: {e}", path.display()))?
            {
                Ok(())
            } else {
                Err(format!("路径不是普通目录或为重解析点: {}", path.display()))
            }
        }
        Err(err) => Err(format!("无法创建目录 {}: {err}", path.display())),
    }
}

fn ensure_webview_cache_root(base: &Path) -> Result<PathBuf, String> {
    if !base.is_absolute() {
        return Err(format!("候选目录不是绝对路径: {}", base.display()));
    }
    match is_plain_directory(base) {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "基础目录不是普通目录或为重解析点: {}",
                base.display()
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(base)
                .map_err(|e| format!("无法准备基础目录 {}: {e}", base.display()))?;
            if !is_plain_directory(base)
                .map_err(|e| format!("无法校验基础目录 {}: {e}", base.display()))?
            {
                return Err(format!(
                    "基础目录不是普通目录或为重解析点: {}",
                    base.display()
                ));
            }
        }
        Err(err) => return Err(format!("无法访问基础目录 {}: {err}", base.display())),
    }
    let app_root = base.join(WEBVIEW_ROOT_DIR_NAME);
    ensure_plain_directory(&app_root)?;
    let cache_root = app_root.join(WEBVIEW_CACHE_DIR_NAME);
    ensure_plain_directory(&cache_root)?;
    Ok(cache_root)
}

fn role_prefix(elevated: bool) -> &'static str {
    if elevated {
        "elevated-"
    } else {
        "user-"
    }
}

fn is_session_dir_name_for_role(name: &str, elevated: bool) -> bool {
    let Some(rest) = name.strip_prefix(role_prefix(elevated)) else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(pid) = parts.next() else {
        return false;
    };
    let Some(stamp) = parts.next() else {
        return false;
    };
    if pid.is_empty() || stamp.is_empty() {
        return false;
    }
    if !pid.bytes().all(|b| b.is_ascii_digit()) || !stamp.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(seq) => {
            !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit()) && parts.next().is_none()
        }
    }
}

fn create_session_lock(session_dir: &Path) -> io::Result<File> {
    let lock_path = session_dir.join(SESSION_LOCK_FILE_NAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(lock_path)?;
    file.try_lock()?;
    Ok(file)
}

fn session_is_reclaimable(session_dir: &Path, now: SystemTime, fallback_max_age: Duration) -> bool {
    let lock_path = session_dir.join(SESSION_LOCK_FILE_NAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if !meta.is_file() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return false;
            }
            let Ok(file) = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(&lock_path)
            else {
                return false;
            };
            // 能取得独占锁即证明原进程已退出（OS 在进程结束或崩溃时立即释放文件锁）。
            file.try_lock().is_ok()
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // 仅对早于回退阈值的无锁孤儿目录（例如中途异常残缺目录）尝试回收。
            fs::symlink_metadata(session_dir)
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age >= fallback_max_age)
        }
        Err(_) => false,
    }
}

fn remove_session_dir_with_retry(path: &Path, attempts: usize, delay: Duration) {
    if !matches!(is_plain_directory(path), Ok(true)) {
        return;
    }
    for attempt in 0..attempts {
        match fs::remove_dir_all(path) {
            Ok(()) => return,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(_) if attempt + 1 < attempts => {
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
            Err(_) => return,
        }
    }
}

fn prune_stale_dirs(
    cache_root: &Path,
    current_dir: &Path,
    elevated: bool,
    now: SystemTime,
    fallback_max_age: Duration,
) {
    if !matches!(is_plain_directory(cache_root), Ok(true)) {
        return;
    }
    let Ok(entries) = fs::read_dir(cache_root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == current_dir {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        // 只清理同等权限域的前缀，绝不跨权限域递归删除目录。
        if !is_session_dir_name_for_role(&name, elevated) {
            continue;
        }
        if !matches!(is_plain_directory(&path), Ok(true)) {
            continue;
        }
        if session_is_reclaimable(&path, now, fallback_max_age) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn create_session_dir(base: &Path, elevated: bool, pid: u32) -> Result<WebViewDataDir, String> {
    let prefix = role_prefix(elevated);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..16usize {
        let cache_root = ensure_webview_cache_root(base)?;
        let dir_name = if attempt == 0 {
            format!("{prefix}{pid}-{stamp}")
        } else {
            format!("{prefix}{pid}-{stamp}-{attempt}")
        };
        let session_dir = cache_root.join(dir_name);
        match fs::create_dir(&session_dir) {
            Ok(()) => {
                let lock = match create_session_lock(&session_dir) {
                    Ok(lock) => lock,
                    Err(err) => {
                        let _ = fs::remove_dir_all(&session_dir);
                        return Err(format!(
                            "无法锁定 WebView2 数据目录 {}: {err}",
                            session_dir.display()
                        ));
                    }
                };
                return Ok(WebViewDataDir {
                    path: session_dir,
                    cache_root,
                    elevated,
                    lock: Some(lock),
                    cleaned: false,
                });
            }
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    || err.kind() == io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(err) => {
                return Err(format!(
                    "无法创建 WebView2 数据目录 {}: {err}",
                    session_dir.display()
                ));
            }
        }
    }
    Err(format!(
        "无法在 {} 中分配唯一 WebView2 数据目录",
        base.display()
    ))
}

fn prepare_webview_data_dir_from_candidates(
    candidates: &[PathBuf],
    elevated: bool,
    pid: u32,
) -> Result<WebViewDataDir, String> {
    let mut errors = Vec::new();
    for base in candidates {
        match create_session_dir(base, elevated, pid) {
            Ok(dir) => return Ok(dir),
            Err(err) => errors.push(err),
        }
    }
    if errors.is_empty() {
        Err("未找到可用的 WebView2 用户数据目录".to_string())
    } else {
        Err(errors.join("；"))
    }
}

fn push_unique_absolute(candidates: &mut Vec<PathBuf>, path: PathBuf) {
    if path.is_absolute() && !candidates.iter().any(|existing| existing == &path) {
        candidates.push(path);
    }
}

fn prepare_webview_data_dir() -> Result<WebViewDataDir, String> {
    let elevated = windows_ops::is_elevated();
    let mut candidates = Vec::new();
    // 优先使用当前进程令牌对应的 KnownFolder LocalAppData，避免换账号 UAC 时误用继承的环境变量。
    if let Some(local_app_data) = windows_ops::local_app_data_dir() {
        push_unique_absolute(&mut candidates, local_app_data);
    }
    if !elevated {
        if let Some(env_local) = std::env::var_os("LOCALAPPDATA") {
            push_unique_absolute(&mut candidates, PathBuf::from(env_local));
        }
    }
    push_unique_absolute(&mut candidates, std::env::temp_dir());
    prepare_webview_data_dir_from_candidates(&candidates, elevated, std::process::id())
}

fn browser_process_id(webview: &WebView) -> Option<u32> {
    let controller = webview.controller();
    let core = unsafe { controller.CoreWebView2().ok()? };
    let mut pid = 0u32;
    unsafe { core.BrowserProcessId(&mut pid).ok()? };
    (pid != 0).then_some(pid)
}

#[derive(Debug)]
enum UserEvent {
    SendToJs(String),
    Exit {
        launch_path: Option<PathBuf>,
    },
    ElevateAndWait {
        args: String,
        launch_path: Option<PathBuf>,
    },
    ElevatedFinished {
        result: Result<u32, String>,
        launch_path: Option<PathBuf>,
    },
    HandoffInstalled(PathBuf),
    OperationFinished {
        message: String,
        code: i32,
    },
    CloseRequested,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "camelCase")]
enum HostCommand {
    Ready,
    PickPortable,
    OpenSecurity,
    #[serde(rename_all = "camelCase")]
    PickDir {
        #[allow(dead_code)]
        current_dir: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    ProbeDir {
        install_dir: String,
    },
    #[serde(rename_all = "camelCase")]
    StartInstall {
        install_dir: String,
        create_desktop_icon: bool,
        create_start_menu: bool,
        launch_after_finish: bool,
        portable: Option<PathBuf>,
        wait_for_exit: bool,
        install_mode: Option<InstallMode>,
    },
    Cancel,
    #[serde(rename_all = "camelCase")]
    Finish {
        launch: bool,
    },
    #[serde(rename_all = "camelCase")]
    StartUninstall {
        install_dir: String,
        remove_user_data: bool,
    },
    Close,
}

fn content_type_for(path: &str) -> &'static str {
    match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("webp") => "image/webp",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

pub fn run_webview_ui(
    exe_path: PathBuf,
    embedded: Option<EmbeddedPayload>,
    cli: CliOptions,
    initial_dir: PathBuf,
    guard: &mut Option<windows_ops::SingleInstanceGuard>,
) -> Result<(), String> {
    // 避免父进程或系统环境中的 WEBVIEW2_USER_DATA_FOLDER 覆盖我们为当前会话隔离的数据目录。
    std::env::remove_var("WEBVIEW2_USER_DATA_FOLDER");

    // WebView2 默认在可执行文件同目录创建 <exe>.WebView2；在 Program Files 等受保护目录或
    // 普通/提权父子进程并存时会失败，因此为每个安装器进程分配独立的可写用户数据目录。
    let webview_data_dir = prepare_webview_data_dir()
        .map_err(|e| format!("failed to prepare WebView2 user data directory: {e}"))?;
    webview_data_dir.spawn_background_prune();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let title = if cli.uninstall {
        "AUTO-MAS Uninstall"
    } else {
        "AUTO-MAS Setup"
    };

    let window = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(680.0, 588.0))
        .with_resizable(false)
        .with_visible(true)
        .build(&event_loop)
        .map_err(|e| format!("failed to create installer window: {e}"))?;

    // Explicitly show window even if parent spawned us with STARTF_USESHOWWINDOW = SW_HIDE (/SILENT auto-update).
    unsafe {
        let hwnd = HWND(window.hwnd() as *mut std::ffi::c_void);
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = SetForegroundWindow(hwnd);
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let busy_flag = Arc::new(AtomicBool::new(false));
    let last_installed_exe = Arc::new(Mutex::new(Option::<PathBuf>::None));

    let effective_mode = if cli.incremental_override {
        InstallMode::Incremental
    } else {
        embedded
            .as_ref()
            .map(|e| e.manifest.install_mode)
            .unwrap_or(InstallMode::Full)
    };

    let ipc_proxy = proxy.clone();
    let ipc_exe = exe_path.clone();
    let ipc_embedded = embedded.clone();
    let ipc_cli = cli.clone();
    let ipc_initial_dir = initial_dir.clone();
    let ipc_cancel = cancel_flag.clone();
    let ipc_busy = busy_flag.clone();
    let ipc_last_exe = last_installed_exe.clone();

    let mut web_context = WebContext::new(Some(webview_data_dir.path().to_path_buf()));
    let webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_custom_protocol("mas-setup".into(), move |_id, request| {
            let raw_path = request.uri().path().trim_start_matches('/');
            let rel = if raw_path.is_empty() {
                "index.html"
            } else {
                raw_path
            };
            if let Some(file) = UI_ASSETS.get_file(rel) {
                Response::builder()
                    .status(200)
                    .header(CONTENT_TYPE, content_type_for(rel))
                    .body(Cow::Borrowed(file.contents()))
                    .unwrap()
            } else {
                Response::builder()
                    .status(404)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(Cow::Borrowed(b"Not Found".as_slice()))
                    .unwrap()
            }
        })
        .with_ipc_handler(move |request| {
            let Ok(cmd) = serde_json::from_str::<HostCommand>(request.body()) else {
                return;
            };
            let bytes=ipc_embedded.as_ref().map_or(0,|e|e.manifest.total_bytes);
            let english=ipc_cli.language.as_code()=="en";
            let warning=move |dir:&Path|crate::preflight::warnings(dir,bytes,english);
            match cmd {
                HostCommand::PickPortable=>{
                    let proxy=ipc_proxy.clone();
                    std::thread::spawn(move||{
                        if let Some(path)=windows_ops::pick_folder_dialog(){
                            let _=proxy.send_event(UserEvent::SendToJs(json!({"type":"portableSelected","path":path}).to_string()));
                        }
                    });
                }
                HostCommand::OpenSecurity=>{
                    if windows_ops::is_elevated(){
                        windows_ops::open_security_settings();
                    }
                }
                HostCommand::Ready => {
                    let existing = windows_ops::detect_existing_install(&ipc_initial_dir);
                    let version = ipc_embedded
                        .as_ref()
                        .map(|e| e.manifest.version.clone())
                        .or_else(||ipc_cli.target.clone()).unwrap_or_else(|| "v0.0.0".to_string());
                    let payload_bytes = ipc_embedded
                        .as_ref()
                        .map(|e| e.manifest.total_bytes)
                        .unwrap_or(0);
                    let file_count = ipc_embedded
                        .as_ref()
                        .map(|e| e.manifest.file_count)
                        .unwrap_or(0);
                    let init_payload = json!({
                        "type": "init",
                        "warning": warning(&ipc_initial_dir),
                        "elevated": windows_ops::is_elevated(),
                        "portable": ipc_cli.portable,
                        "lang": ipc_cli.language.as_code(),
                        "version": version,
                        "licenseText": LICENSE_TEXT,
                        "installDir": ipc_initial_dir.to_string_lossy(),
                        "existingInstallDetected": existing,
                        "payloadBytes": payload_bytes,
                        "fileCount": file_count,
                        "silent": ipc_cli.silent,
                        "resumeInstall": ipc_cli.defer_launch_to_parent,
                        "noCancel": ipc_cli.no_cancel,
                        "uninstallMode": ipc_cli.uninstall,
                        "installMode": effective_mode,
                        "createDesktopIcon": ipc_cli.create_desktop_icon,
                        "createStartMenu": ipc_cli.create_start_menu,
                        "waitForExit": ipc_cli.wait_for_exit || (existing && !ipc_cli.defer_launch_to_parent),
                        "launchAfterFinish": ipc_cli.launch_by_default(),
                    });
                    let _ = ipc_proxy.send_event(UserEvent::SendToJs(init_payload.to_string()));
                }
                HostCommand::PickDir { .. } => {
                    let proxy2 = ipc_proxy.clone();
                    std::thread::spawn(move || {
                        if let Some(selected) = windows_ops::pick_folder_dialog() {
                            let existing = windows_ops::detect_existing_install(&selected);
                            let msg = json!({
                                "type": "dirSelected",
                                "warning":warning(&selected),
                                "path": selected.to_string_lossy(),
                                "existingInstallDetected": existing,
                            });
                            let _ = proxy2.send_event(UserEvent::SendToJs(msg.to_string()));
                        }
                    });
                }
                HostCommand::ProbeDir { install_dir } => {
                    let existing = windows_ops::detect_existing_install(Path::new(&install_dir));
                    let msg = json!({
                        "type": "dirProbed",
                        "warning":warning(Path::new(&install_dir)),
                        "existingInstallDetected": existing,
                    });
                    let _ = ipc_proxy.send_event(UserEvent::SendToJs(msg.to_string()));
                }
                HostCommand::StartInstall {
                    install_dir,
                    create_desktop_icon,
                    create_start_menu,
                    launch_after_finish,
                    portable,
                    wait_for_exit,
                    install_mode,
                } => {
                    if ipc_busy.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let target_path =
                        match engine::validate_safe_install_dir(Path::new(install_dir.trim())) {
                            Ok(path) => path,
                            Err(err) => {
                                let _ = ipc_proxy.send_event(UserEvent::OperationFinished {
                                    message: json!({"type": "failed", "error": err}).to_string(),
                                    code: 1,
                                });
                                return;
                            }
                        };
                    let mut options=ipc_cli.clone();
                    options.portable=portable;
                    if windows_ops::needs_elevation(&target_path) {
                        let mut elevated_cli = options.clone();
                        elevated_cli.defer_launch_to_parent = true;
                        elevated_cli.skip_default_launch = !launch_after_finish;
                        elevated_cli.wait_for_exit = wait_for_exit;
                        elevated_cli.create_desktop_icon = create_desktop_icon;
                        elevated_cli.create_start_menu = create_start_menu;
                        if install_mode == Some(InstallMode::Incremental) {
                            elevated_cli.incremental_override = true;
                        }
                        let args = elevated_cli.to_windows_cmdline(Some(&target_path));
                        let launch_path =
                            (!ipc_cli.no_launch).then(|| target_path.join("AUTO-MAS.exe"));
                        let _ =
                            ipc_proxy.send_event(UserEvent::ElevateAndWait { args, launch_path });
                        return;
                    }

                    let payload=ipc_embedded.clone();
                    ipc_cancel.store(false, Ordering::SeqCst);
                    let proxy2 = ipc_proxy.clone();
                    let exe2 = ipc_exe.clone();
                    let cancel2 = ipc_cancel.clone();
                    let last_exe2 = ipc_last_exe.clone();
                    let chosen_mode = install_mode.unwrap_or(effective_mode);
                    let operation_id = ipc_cli.operation_id.clone();
                    let silent_handoff = ipc_cli.silent && operation_id.is_some();

                    std::thread::spawn(move || {
                        let req = InstallRequest {
                            operation_id,
                            install_dir: target_path,
                            create_desktop_icon,
                            create_start_menu,
                            wait_for_exit,
                            register_uninstall: true,
                            install_mode: chosen_mode,
                        };
                        let res = crate::updater::run(&exe2,payload.as_ref(),&options,&req,&cancel2,|ev| {
                            // Emit completion only once the worker has returned and published the launch path.
                            if matches!(ev, InstallEvent::Progress { .. }) {
                                if let Ok(text) = serde_json::to_string(&ev) {
                                    let _ = proxy2.send_event(UserEvent::SendToJs(text));
                                }
                            }
                        });
                        let (event, code) = match res {
                            Ok(done) if silent_handoff => {
                                // 交接不依赖 WebView 动画或前端再次发送 finish。
                                let _ = proxy2.send_event(UserEvent::HandoffInstalled(
                                    PathBuf::from(done.executable_path),
                                ));
                                return;
                            }
                            Ok(done) => {
                                if let Ok(mut guard) = last_exe2.lock() {
                                    *guard = Some(PathBuf::from(&done.executable_path));
                                }
                                (
                                    InstallEvent::Completed {
                                        install_dir: done.install_dir.clone(),
                                        result: done,
                                    },
                                    0,
                                )
                            }
                            Err(err) if err == "cancelled" => (InstallEvent::Cancelled, 2),
                            Err(err) => {let code=crate::preflight::failure(&err);(InstallEvent::Failed { error: err }, i32::from(code))},
                        };
                        let msg = serde_json::to_string(&event).unwrap_or_else(|_| {
                            r#"{"type":"failed","error":"Install failed"}"#.into()
                        });
                        let _ =
                            proxy2.send_event(UserEvent::OperationFinished { message: msg, code });
                    });
                }
                HostCommand::Cancel => {
                    if !ipc_cli.no_cancel {
                        ipc_cancel.store(true, Ordering::SeqCst);
                    }
                }
                HostCommand::Finish { launch } => {
                    let launch_path = if launch && !ipc_cli.no_launch {
                        ipc_last_exe.lock().ok().and_then(|g| g.clone())
                    } else {
                        None
                    };
                    let _ = ipc_proxy.send_event(UserEvent::Exit { launch_path });
                }
                HostCommand::StartUninstall {
                    install_dir,
                    remove_user_data,
                } => {
                    if ipc_busy.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let target = PathBuf::from(install_dir.trim());
                    let proxy2 = ipc_proxy.clone();
                    std::thread::spawn(move || {
                        let res = engine::run_uninstall(&target, remove_user_data);
                        let code = if res.is_ok() { 0 } else { 1 };
                        let msg = match res {
                            Ok(()) => json!({ "type": "uninstallResult", "success": true }),
                            Err(err) => json!({
                                "type": "uninstallResult",
                                "success": false,
                                "error": err,
                            }),
                        };
                        let _ = proxy2.send_event(UserEvent::OperationFinished {
                            message: msg.to_string(),
                            code,
                        });
                    });
                }
                HostCommand::Close => {
                    let _ = ipc_proxy.send_event(UserEvent::CloseRequested);
                }
            }
        })
        .with_url("http://mas-setup.localhost/index.html")
        .build(&window)
        .map_err(|e| format!("WebView2 unavailable: {e}"))?;
    let mut web_context = Some(web_context);
    let mut webview = Some(webview);
    let mut webview_data_dir = Some(webview_data_dir);

    let no_cancel = cli.no_cancel;
    let mut instance = guard.take();
    let mut close_pending = false;
    let mut handing_off = false;
    let mut exit_code = 2; // closing before any successful operation is not success
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let send_to_js = |payload: &str| {
            if let Some(wv) = webview.as_ref() {
                let _ = wv.evaluate_script(&format!("window.__masInstallerReceive({payload});"));
            }
        };
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            }
            | Event::UserEvent(UserEvent::CloseRequested) => {
                if busy_flag.load(Ordering::SeqCst) {
                    if !no_cancel && !handing_off {
                        close_pending = true;
                        cancel_flag.store(true, Ordering::SeqCst);
                    }
                } else {
                    *control_flow = ControlFlow::ExitWithCode(exit_code);
                }
            }
            Event::UserEvent(UserEvent::SendToJs(payload)) => send_to_js(&payload),
            Event::UserEvent(UserEvent::HandoffInstalled(exe)) => {
                drop(instance.take());
                let launch = cli.launch_by_default().then_some(exe.as_path());
                let code = windows_ops::finish_install(launch, &cli);
                *control_flow = ControlFlow::ExitWithCode(i32::from(code));
            }
            Event::UserEvent(UserEvent::OperationFinished { message, code }) => {
                exit_code = code;
                busy_flag.store(false, Ordering::SeqCst);
                if close_pending {
                    *control_flow = ControlFlow::ExitWithCode(exit_code);
                } else {
                    send_to_js(&message);
                }
            }
            Event::UserEvent(UserEvent::ElevateAndWait { args, launch_path }) => {
                handing_off = true;
                drop(instance.take());
                window.set_visible(false);
                let proxy = proxy.clone();
                std::thread::spawn(move || {
                    let result = windows_ops::relaunch_elevated_and_wait(&args);
                    let _ = proxy.send_event(UserEvent::ElevatedFinished {
                        result,
                        launch_path,
                    });
                });
            }
            Event::UserEvent(UserEvent::ElevatedFinished {
                result,
                launch_path,
            }) => match result {
                Ok(code) => {
                    let code =
                        windows_ops::finish_elevated_install(code, launch_path.as_deref(), &cli);
                    *control_flow = ControlFlow::ExitWithCode(code as i32);
                }
                Err(err) => {
                    handing_off = false;
                    exit_code = 5;
                    match windows_ops::acquire_single_instance_mutex() {
                        Ok(new_guard) => instance = Some(new_guard),
                        Err(lock_err) => {
                            windows_ops::show_message_box("AUTO-MAS Setup", &lock_err, true);
                            *control_flow = ControlFlow::ExitWithCode(exit_code);
                            return;
                        }
                    }
                    busy_flag.store(false, Ordering::SeqCst);
                    window.set_visible(true);
                    send_to_js(&json!({"type": "failed", "error": err}).to_string());
                }
            },
            Event::UserEvent(UserEvent::Exit { launch_path }) => {
                if busy_flag.load(Ordering::SeqCst) {
                    return;
                }
                if exit_code == 0 {
                    drop(instance.take());
                    exit_code =
                        i32::from(windows_ops::finish_install(launch_path.as_deref(), &cli));
                }
                *control_flow = ControlFlow::ExitWithCode(exit_code);
            }
            Event::LoopDestroyed => {
                window.set_visible(false);
                let browser_handle = webview
                    .as_ref()
                    .and_then(browser_process_id)
                    .and_then(windows_ops::open_process_for_wait);
                drop(webview.take());
                drop(web_context.take());
                if let Some(handle) = browser_handle {
                    windows_ops::wait_process_exit(handle, BROWSER_EXIT_WAIT_TIMEOUT);
                }
                if let Some(mut dir) = webview_data_dir.take() {
                    dir.cleanup_with_retry();
                }
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "mas-webview-dir-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn session_dirs_isolate_standard_and_elevated_instances_and_cleanup() {
        let root = unique_test_root("isolate");
        let mut standard = create_session_dir(&root, false, 1001).unwrap();
        let mut elevated = create_session_dir(&root, true, 2002).unwrap();
        let mut same_pid = create_session_dir(&root, false, 1001).unwrap();

        let std_path = standard.path().to_path_buf();
        let elev_path = elevated.path().to_path_buf();
        let same_pid_path = same_pid.path().to_path_buf();

        assert_ne!(std_path, elev_path);
        assert_ne!(std_path, same_pid_path);
        assert!(std_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("user-1001-"));
        assert!(elev_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("elevated-2002-"));
        assert!(std_path.join(SESSION_LOCK_FILE_NAME).is_file());

        // 模拟 WebView2 在会话目录内写入数据。
        fs::create_dir_all(std_path.join("EBWebView")).unwrap();
        fs::write(std_path.join("EBWebView").join("lock"), b"x").unwrap();

        standard.cleanup_now(2, Duration::ZERO);
        assert!(!std_path.exists());
        // 其他实例仍在运行时，其目录和共享父目录必须保持完整。
        assert!(elev_path.is_dir());
        assert!(same_pid_path.is_dir());

        elevated.cleanup_now(2, Duration::ZERO);
        same_pid.cleanup_now(2, Duration::ZERO);
        assert!(!elev_path.exists());
        assert!(!same_pid_path.exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stale_pruning_respects_session_locks_roles_and_unrelated_entries() {
        let root = unique_test_root("prune");
        let mut active_user = create_session_dir(&root, false, 100).unwrap();
        let mut crashed_user = create_session_dir(&root, false, 200).unwrap();
        let mut crashed_elevated = create_session_dir(&root, true, 300).unwrap();
        let cache_root = active_user.cache_root.clone();

        // 模拟 200 和 300 进程退出但遗留了目录（锁已释放、目录未删）。
        let crashed_user_path = crashed_user.path().to_path_buf();
        let crashed_elevated_path = crashed_elevated.path().to_path_buf();
        drop(crashed_user.lock.take());
        crashed_user.cleaned = true;
        drop(crashed_elevated.lock.take());
        crashed_elevated.cleaned = true;

        let lockless_old = cache_root.join("user-400-4000");
        let unrelated_dir = cache_root.join("keep-me");
        let unrelated_file = cache_root.join("user-500-5000");
        fs::create_dir(&lockless_old).unwrap();
        fs::create_dir(&unrelated_dir).unwrap();
        fs::write(&unrelated_file, b"not-a-dir").unwrap();

        let current_placeholder = cache_root.join("user-999-9999");
        let now = SystemTime::now();

        // 普通权限实例只回收已释放锁的 user-* 目录；绝不删活跃持锁目录、elevated-*、新无锁目录和无关项。
        prune_stale_dirs(
            &cache_root,
            &current_placeholder,
            false,
            now,
            Duration::from_secs(3600),
        );
        assert!(!crashed_user_path.exists());
        assert!(active_user.path().is_dir());
        assert!(crashed_elevated_path.is_dir());
        assert!(lockless_old.is_dir());
        assert!(unrelated_dir.is_dir());
        assert!(unrelated_file.is_file());

        // 时间超过回退阈值后，无锁孤儿目录被回收，活跃持锁目录仍被保留。
        prune_stale_dirs(
            &cache_root,
            &current_placeholder,
            false,
            now + Duration::from_secs(7200),
            Duration::from_secs(3600),
        );
        assert!(!lockless_old.exists());
        assert!(active_user.path().is_dir());

        // 提权实例只回收已释放锁的 elevated-* 目录，不碰活跃 user-*。
        prune_stale_dirs(
            &cache_root,
            &current_placeholder,
            true,
            now,
            Duration::from_secs(3600),
        );
        assert!(!crashed_elevated_path.exists());
        assert!(active_user.path().is_dir());

        active_user.cleanup_now(1, Duration::ZERO);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn candidate_fallback_skips_relative_and_unusable_roots() {
        let root = unique_test_root("fallback");
        let blocked_base = root.join("blocked");
        let fallback_base = root.join("fallback");
        fs::create_dir_all(&blocked_base).unwrap();
        fs::create_dir_all(&fallback_base).unwrap();
        // 故意用普通文件占据第二候选的 AUTO-MAS-Setup 路径，触发安全校验失败并回退。
        fs::write(blocked_base.join(WEBVIEW_ROOT_DIR_NAME), b"occupied").unwrap();

        let mut dir = prepare_webview_data_dir_from_candidates(
            &[
                PathBuf::from("relative-dir"),
                blocked_base.clone(),
                fallback_base.clone(),
            ],
            false,
            4242,
        )
        .unwrap();
        assert!(dir.path().starts_with(&fallback_base));
        assert!(dir.path().is_dir());

        dir.cleanup_now(1, Duration::ZERO);
        assert!(!dir.path().exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn session_dir_name_matcher_enforces_role_and_format() {
        assert!(is_session_dir_name_for_role("user-123-456", false));
        assert!(!is_session_dir_name_for_role("user-123-456", true));
        assert!(is_session_dir_name_for_role("elevated-999-123456-2", true));
        assert!(!is_session_dir_name_for_role(
            "elevated-999-123456-2",
            false
        ));
        assert!(!is_session_dir_name_for_role("other-123-456", false));
        assert!(!is_session_dir_name_for_role("user-abc-456", false));
        assert!(!is_session_dir_name_for_role("user-123", false));
        assert!(!is_session_dir_name_for_role("user-123-456-1-2", false));
    }
}
