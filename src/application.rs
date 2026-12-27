use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;

use crate::cli::{CliOptions, InstallMode};
use crate::engine::{self, InstallRequest};
use crate::pe_payload;
use crate::windows_ops;

pub fn main() -> ExitCode {
    let cli = CliOptions::parse(std::env::args().skip(1));
    if cli.update
        && (cli.uninstall
            || cli.dir.is_none()
            || cli.repair
            || cli
                .target
                .as_ref()
                .is_none_or(|v| semver::Version::parse(v.trim_start_matches('v')).is_err())
            || !cli
                .operation_id
                .as_deref()
                .is_some_and(crate::handoff::valid_id))
    {
        return ExitCode::from(crate::preflight::failure("更新参数无效"));
    }
    let resolve_install_dir = || {
        cli.dir
            .clone()
            .unwrap_or_else(windows_ops::default_install_dir)
    };
    let uninstall_dir = if cli.uninstall {
        // The later elevation check can write a probe file. Reject an unsafe
        // uninstall root read-only before the probe or any installer locks.
        match engine::validate_safe_uninstall_dir(&resolve_install_dir()) {
            Ok(dir) => Some(dir),
            Err(err) => {
                if !cli.very_silent {
                    windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
                }
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };
    let mut mutex_guard = match windows_ops::acquire_single_instance_mutex() {
        Ok(guard) => Some(guard),
        Err(err) => {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            }
            crate::preflight::log("busy", 2);
            return ExitCode::from(2);
        }
    };

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err.to_string(), true);
            }
            return ExitCode::from(1);
        }
    };

    let install_dir = uninstall_dir.unwrap_or_else(resolve_install_dir);

    if cli.uninstall {
        if let Err(err) = engine::validate_safe_uninstall_dir(&install_dir) {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            }
            return ExitCode::from(1);
        }
        if windows_ops::needs_elevation(&install_dir) {
            return elevate(&cli, &install_dir, &mut mutex_guard);
        }
    }

    // Headless /VERYSILENT uninstall path
    if cli.uninstall && cli.very_silent {
        return match engine::run_uninstall(&install_dir, !cli.keep_user_data) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        };
    }

    let embedded = if cli.update || cli.uninstall {
        None
    } else {
        match pe_payload::read_embedded_payload(&exe_path) {
            Ok(pkg) => Some(pkg),
            Err(_) => {
                let msg = "[14] 安装包数据缺失或损坏，请重新下载完整安装程序。";
                if !cli.very_silent {
                    windows_ops::show_message_box("AUTO-MAS Setup", msg, true)
                }
                return ExitCode::from(crate::preflight::failure(msg));
            }
        }
    };
    #[cfg(windows)]
    if !cli.uninstall {
        if let Err(err) = crate::preflight::prerequisites(cli.silent || cli.defer_launch_to_parent)
        {
            windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            return ExitCode::from(15);
        }
    }

    // Headless /VERYSILENT install path (zero GUI / WebView2 required)
    if cli.very_silent {
        return run_headless_install(&exe_path, embedded, &cli, &install_dir, &mut mutex_guard);
    }

    // Standard GUI & /SILENT progress wizard using WebView2 (with headless fallback if WebView2 is absent)
    #[cfg(windows)]
    {
        if let Err(webview_err) = crate::webview_ui::run_webview_ui(
            exe_path.clone(),
            embedded.clone(),
            cli.clone(),
            install_dir.clone(),
            &mut mutex_guard,
        ) {
            if (cli.silent || cli.defer_launch_to_parent) && !cli.uninstall {
                return run_headless_install(
                    &exe_path,
                    embedded,
                    &cli,
                    &install_dir,
                    &mut mutex_guard,
                );
            }
            windows_ops::show_message_box(
                "AUTO-MAS Setup",
                &format!(
                    "无法初始化 WebView2 图形界面（{webview_err}）。\n\
                     请安装 Microsoft Edge WebView2 Runtime，或使用 /VERYSILENT /DIR=... 参数静默安装。"
                ),
                true,
            );
            return ExitCode::from(1);
        }
        ExitCode::SUCCESS
    }

    #[cfg(not(windows))]
    {
        run_headless_install(&exe_path, embedded, &cli, &install_dir, &mut mutex_guard)
    }
}

fn elevate(
    cli: &CliOptions,
    install_dir: &std::path::Path,
    guard: &mut Option<windows_ops::SingleInstanceGuard>,
) -> ExitCode {
    let dir = match engine::validate_safe_install_dir(install_dir) {
        Ok(dir) => dir,
        Err(err) => {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            }
            return ExitCode::from(1);
        }
    };
    // Parent performs no installation during handoff. The elevated child takes the
    // normal installer lock, and the original PID stays alive until it finishes.
    drop(guard.take());
    let mut child = cli.clone();
    child.defer_launch_to_parent = !child.uninstall;
    let app = dir.join("AUTO-MAS.exe");
    let launch_path = cli.launch_by_default().then_some(app.as_path());
    match windows_ops::relaunch_elevated_and_wait(&child.to_windows_cmdline(Some(&dir))) {
        Ok(code) => {
            let code = windows_ops::finish_elevated_install(code, launch_path, cli);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(err) => {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            }
            ExitCode::from(5)
        }
    }
}

fn run_headless_install(
    exe_path: &Path,
    embedded: Option<pe_payload::EmbeddedPayload>,
    cli: &CliOptions,
    install_dir: &Path,
    guard: &mut Option<windows_ops::SingleInstanceGuard>,
) -> ExitCode {
    if windows_ops::needs_elevation(install_dir) {
        return elevate(cli, install_dir, guard);
    }

    let install_mode = if cli.incremental_override {
        InstallMode::Incremental
    } else {
        embedded
            .as_ref()
            .map(|p| p.manifest.install_mode)
            .unwrap_or_default()
    };
    let req = InstallRequest {
        operation_id: cli.operation_id.clone(),
        install_dir: install_dir.to_path_buf(),
        create_desktop_icon: cli.create_desktop_icon,
        create_start_menu: cli.create_start_menu,
        wait_for_exit: cli.wait_for_exit,
        register_uninstall: true,
        install_mode,
    };
    let cancel = AtomicBool::new(false);
    match crate::updater::run(exe_path, embedded.as_ref(), cli, &req, &cancel, |_| {}) {
        Ok(result) => {
            let launch = cli
                .launch_by_default()
                .then(|| std::path::Path::new(&result.executable_path));
            drop(guard.take());
            ExitCode::from(windows_ops::finish_install(launch, cli))
        }
        Err(err) => {
            if !cli.very_silent {
                windows_ops::show_message_box("AUTO-MAS Setup", &err, true);
            }
            ExitCode::from(crate::preflight::failure(&err))
        }
    }
}
