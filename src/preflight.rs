//! 诊断仅记录固定阶段、时间与退出码，不持久化错误原文、文件名或 URL。
use crate::{package, stage};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub(crate) fn log(stage: &'static str, code: u8) {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let dir = PathBuf::from(base).join("AUTO-MAS-Setup/logs");
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let file = dir.join("setup.ndjson");
    if file.metadata().is_ok_and(|m| m.len() >= 1024 * 1024) {
        let _ = fs::rename(&file, dir.join("setup.previous.ndjson"));
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut out) = fs::OpenOptions::new().create(true).append(true).open(file) {
        let _ = writeln!(
            out,
            "{}",
            serde_json::json!({"timestamp":ts,"stage":stage,"exitCode":code})
        );
    }
}

pub fn failure(error: &str) -> u8 {
    let code = if error == "cancelled"
        || error.starts_with("安装目录正在使用中")
        || error.starts_with("[2]")
    {
        2
    } else if error.starts_with("[11]") {
        11
    } else if error.starts_with("旧版仍在运行") {
        12
    } else if error.starts_with("[13]") {
        13
    } else if error.starts_with("[14]")
        || error.contains("校验失败")
        || error.contains("摘要不匹配")
    {
        14
    } else if error.starts_with("[15]") {
        15
    } else {
        1
    };
    log("failed", code);
    code
}

pub(crate) fn space(dir: &Path, raw: u64) -> Result<bool, String> {
    let existing = dir.ancestors().find(|p| p.is_dir()).ok_or("找不到安装卷")?;
    let free = fs2::available_space(existing).map_err(|_| "无法获取安装盘可用空间")?;
    if free < raw.saturating_add(raw.div_ceil(4)) {
        return Err("[13] 磁盘空间不足，安装至少需要解压大小的 1.25 倍".into());
    }
    Ok(free < raw.saturating_add(2 << 30))
}

pub(crate) fn warnings(dir: &Path, raw: u64, en: bool) -> String {
    if !dir.is_absolute() {
        return String::new();
    }
    let name = dir.to_string_lossy();
    let mut messages = Vec::new();
    if name.encode_utf16().count() > 180
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || r":\/._- ".contains(c))
    {
        messages.push(if en {
            "Long paths or special characters may affect some scripts."
        } else {
            "路径较长或含中文及特殊字符，部分脚本可能无法运行。"
        });
    }
    match space(dir, raw) {
        Ok(true) => messages.push(if en {
            "Leave another 2 GB for Python and plugins."
        } else {
            "建议为 Python 环境和插件额外预留 2 GB。"
        }),
        Err(_) => messages.push(if en {
            "Check the selected drive and available space."
        } else {
            "请检查安装盘及可用空间。"
        }),
        _ => (),
    }
    messages.join(" ")
}

#[cfg(windows)]
pub fn prerequisites(silent: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::*;
    let installed = |root, key: &str, name: &str, flags: u32| {
        let key = std::ffi::CString::new(key).unwrap();
        let name = std::ffi::CString::new(name).unwrap();
        let mut value = [0u8; 128];
        let mut len = value.len() as u32;
        // 只读固定的微软运行库检测键。
        let result = unsafe {
            RegGetValueA(
                root,
                key.as_ptr().cast(),
                name.as_ptr().cast(),
                flags,
                std::ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut len,
            )
        };
        result == 0
            && if flags == RRF_RT_REG_DWORD {
                u32::from_le_bytes(value[..4].try_into().unwrap()) == 1
            } else {
                value[0] != 0 && !value.starts_with(b"0.0.0.0\0")
            }
    };
    let vc = installed(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64",
        "Installed",
        RRF_RT_REG_DWORD,
    );
    let web = installed(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "pv",
        RRF_RT_REG_SZ,
    ) || installed(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "pv",
        RRF_RT_REG_SZ,
    );
    if !vc || !web {
        log("runtime_missing", 15)
    }
    if !silent {
        let mut guide = String::new();
        if !vc {
            guide.push_str("请从微软安装 VC++ 2015–2022 x64 运行库后重试。\nhttps://aka.ms/vc14/vc_redist.x64.exe\n")
        }
        if !web {
            guide.push_str("请安装 Microsoft Edge WebView2 Runtime，或使用 /VERYSILENT 无界面安装。\nhttps://developer.microsoft.com/microsoft-edge/webview2/")
        }
        if !guide.is_empty() {
            return Err(format!("[15] {guide}"));
        }
    }
    Ok(())
}

// 只导入已解压便携版中明确选择的数据目录。与程序文件一同提交/回滚，不跟随目录链接。
pub(crate) fn import(
    source: &Path,
    root: &Path,
    stage: &Path,
    paths: &mut Vec<PathBuf>,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let src = source.canonicalize().map_err(|_| "无法打开便携版目录")?;
    let dst = root.canonicalize().map_err(|_| "无法打开安装目录")?;
    if src.starts_with(&dst) || dst.starts_with(&src) || !src.join("AUTO-MAS.exe").is_file() {
        return Err("请选择独立的旧版 ZIP 解压目录".into());
    }
    let mut pending = Vec::new();
    for name in ["config", "data", "plugins"] {
        if src.join(name).exists() {
            if dst.join(name).exists() {
                return Err("目标目录已有用户数据，拒绝覆盖导入".into());
            }
            pending.push(PathBuf::from(name));
        }
    }
    if pending.is_empty() {
        return Err("便携版中未找到配置、数据或插件".into());
    }
    while let Some(rel) = pending.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let file = src.join(&rel);
        let meta = fs::symlink_metadata(&file).map_err(|e| e.to_string())?;
        if package::linked(&meta) {
            return Err("便携版数据包含链接，已停止导入".into());
        }
        if meta.is_dir() {
            fs::create_dir_all(stage.join(&rel)).map_err(|e| e.to_string())?;
            paths.push(rel.clone());
            for entry in fs::read_dir(&file).map_err(|e| e.to_string())? {
                pending.push(rel.join(entry.map_err(|e| e.to_string())?.file_name()));
            }
        } else if meta.is_file() {
            stage::plain_target(&dst, &rel).map_err(|e| e.to_string())?;
            // 复制内容，保留源文件属性。新配置应能正常保存，卸载也无需修改原便携目录。
            let mut source = fs::File::open(&file).map_err(|e| e.to_string())?;
            let mut copy = fs::File::create_new(stage.join(&rel)).map_err(|e| e.to_string())?;
            std::io::copy(&mut source, &mut copy)
                .map_err(|e| format!("导入便携版数据失败: {e}"))?;
            paths.push(rel);
        }
    }
    Ok(())
}
