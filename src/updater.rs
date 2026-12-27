//! MAS 与 Updater 从同一份发布清单选包。下载链接、代理和解密后的凭据不进入诊断。
use crate::cli::{CliOptions, InstallMode};
use crate::engine::{self, InstallEvent, InstallOptions, InstallRequest, InstallResult};
use crate::package::{self, invalid};
use crate::pe_payload::{self, EmbeddedPayload};
use crate::{handoff, preflight};
use reqwest::header::{CONTENT_RANGE, RANGE};
use reqwest::Client;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const CNB: &str = "https://cnb.cool/AUTO-MAS-Project/AUTO-MAS/-/releases/download";
const GITHUB: &str = "https://github.com/AUTO-MAS-Project/AUTO-MAS/releases/download";
const MIRROR: &str = "https://mirrorchyan.com/api/resources";
struct Sources<'a> {
    github: &'a str,
    mirror: &'a str,
    cnb: &'a str,
}
const OFFICIAL: Sources = Sources {
    github: GITHUB,
    mirror: MIRROR,
    cnb: CNB,
};
pub const VERSION: &str = env!("AUTO_MAS_UPDATER_VERSION");

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Asset {
    asset: String,
    size: u64,
    sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_version: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    version: String,
    min_updater_version: String,
    full: Asset,
    deltas: Vec<Asset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror_chyan_rid: Option<String>,
}

fn version(v: &str) -> io::Result<semver::Version> {
    semver::Version::parse(v.strip_prefix('v').unwrap_or(v)).map_err(|_| invalid("无效的发布版本"))
}

impl Manifest {
    fn validate(&self, target: &str) -> io::Result<()> {
        version(&self.version)?;
        version(&self.min_updater_version)?;
        if self.version != target
            || self.deltas.len() > 2
            || self.full.from_version.is_some()
            || self.mirror_chyan_rid.as_ref().is_some_and(|r| {
                !(3..=64).contains(&r.len())
                    || r.eq_ignore_ascii_case("AUTO_MAS")
                    || !r
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            })
        {
            return Err(invalid("清单与更新目标不匹配"));
        }
        let mut bases = std::collections::HashSet::new();
        for (i, a) in std::iter::once(&self.full).chain(&self.deltas).enumerate() {
            if i != 0 {
                let from = a
                    .from_version
                    .as_ref()
                    .ok_or_else(|| invalid("增量包缺少基线"))?;
                if version(from)? >= version(target)? || !bases.insert(from) {
                    return Err(invalid("增量包基线无效"));
                }
            }
            if a.size == 0
                || !a.asset.ends_with(".maspkg")
                || !a
                    .asset
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                || a.sha256.len() != 64
                || !a.sha256.bytes().all(|c| c.is_ascii_hexdigit())
            {
                return Err(invalid("发布资产信息无效"));
            }
        }
        Ok(())
    }
}

pub fn write_manifest(
    path: &Path,
    version: String,
    min_updater_version: String,
    full: &Path,
    deltas: &[PathBuf],
    mirror_chyan_rid: Option<String>,
) -> io::Result<()> {
    let describe = |path: &Path, mode| -> io::Result<Asset> {
        let pkg = pe_payload::read_embedded_payload(path)?;
        if !pkg.indexed
            || pkg.payload_offset != 0
            || pkg.manifest.version != version
            || pkg.manifest.install_mode != mode
        {
            return Err(invalid("更新清单仅接受同版本独立载荷"));
        }
        Ok(Asset {
            asset: path
                .file_name()
                .and_then(|x| x.to_str())
                .ok_or_else(|| invalid("资产名无效"))?
                .into(),
            sha256: package::hash_file(path)?,
            size: path.metadata()?.len(),
            from_version: pkg.manifest.index.base_version,
        })
    };
    let full = describe(full, InstallMode::Full)?;
    let deltas = deltas
        .iter()
        .map(|d| describe(d, InstallMode::Incremental))
        .collect::<io::Result<Vec<_>>>()?;
    let m = Manifest {
        full,
        deltas,
        version,
        min_updater_version,
        mirror_chyan_rid,
    };
    m.validate(&m.version)?;
    fs::write(path, serde_json::to_vec_pretty(&m)?)?;
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Settings {
    source: String,
    channel: String,
    proxy_address: String,
    #[serde(rename = "MirrorChyanCDK")]
    cdk: String,
}
#[derive(Default, Deserialize)]
struct Document {
    #[serde(rename = "Update", default)]
    update: Settings,
}

fn settings(root: &Path) -> Result<Settings, String> {
    let config = root.join("config");
    let yaml = config.join("setting.yaml");
    let read = |path: &Path| fs::read(path).map_err(|_| "无法读取更新配置");
    let doc = if yaml.is_file() {
        serde_yaml_ng::from_slice::<Document>(&read(&yaml)?).map_err(|_| "更新配置格式无效")?
    } else {
        let migration = config.join(".config-migration-v2.json");
        let legacy = config.join("Config.json");
        let migrated = migration.exists()
            && serde_json::from_slice::<Value>(&read(&migration)?)
                .map_err(|_| "配置迁移记录无效")?["complete"]
                == true;
        if migrated || !legacy.is_file() {
            Document::default()
        } else {
            serde_json::from_slice(&read(&legacy)?).map_err(|_| "旧版更新配置格式无效")?
        }
    };
    Ok(doc.update)
}

fn secret(value: &str) -> Option<String> {
    let encoded = if let Some(encoded) = value.strip_prefix("DPAPI:") {
        encoded
    } else if value.starts_with("AQAAANCMnd8BFdERjHoAwE/Cl+s") {
        value
    } else if value.starts_with("MACOS-KEYCHAIN-") {
        return None;
    } else {
        return Some(value.trim().to_owned());
    };
    #[cfg(windows)]
    {
        use base64::Engine;
        use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().ok()?,
            pbData: bytes.as_mut_ptr(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // DPAPI 返回的内存只在复制结果前借用，并用 LocalFree 释放。
        unsafe {
            if CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            ) == 0
            {
                return None;
            }
            if output.pbData.is_null() {
                return None;
            }
            let data = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(output.pbData.cast());
            String::from_utf8(data).ok()
        }
    }
    #[cfg(not(windows))]
    {
        let _ = encoded;
        None
    }
}

struct Http<'a> {
    client: Client,
    runtime: tokio::runtime::Runtime,
    cancel: &'a AtomicBool,
}

impl Http<'_> {
    // 在安装工作线程中驱动请求，取消时直接丢弃当前 future 和响应。
    // 不把文件句柄交给后台任务，返回后即可释放安装锁、续传或重试。
    fn receive<T>(
        &self,
        operation: impl std::future::Future<Output = reqwest::Result<T>>,
        error: &'static str,
    ) -> Result<T, &'static str> {
        let mut operation = std::pin::pin!(operation);
        self.runtime.block_on(async {
            loop {
                if self.cancel.load(Ordering::Relaxed) {
                    return Err("cancelled");
                }
                if let Ok(result) =
                    tokio::time::timeout(Duration::from_millis(50), &mut operation).await
                {
                    return result.map_err(|_| error);
                }
            }
        })
    }
}

fn client<'a>(
    settings: &Settings,
    redirect: bool,
    sources: &Sources,
    cancel: &'a AtomicBool,
) -> Result<Http<'a>, String> {
    let mut builder = Client::builder()
        .user_agent("AutoMasGui")
        .https_only(sources.github.starts_with("https:"))
        .referer(false)
        .connect_timeout(Duration::from_secs(12))
        .read_timeout(Duration::from_secs(30));
    if !redirect {
        builder = builder.redirect(reqwest::redirect::Policy::none())
    }
    let proxy = settings.proxy_address.trim();
    if !proxy.is_empty() {
        let normalized = if proxy.contains("://") {
            proxy.to_owned()
        } else {
            format!("http://{proxy}")
        };
        builder = builder.proxy(reqwest::Proxy::all(normalized).map_err(|_| "代理配置无效")?);
    }
    Ok(Http {
        client: builder.build().map_err(|_| "无法初始化更新连接")?,
        runtime: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "无法初始化更新连接")?,
        cancel,
    })
}

fn mirror_url(
    api: &str,
    resource: &str,
    current: &str,
    channel: &str,
    platform: (&str, &str),
    cdk: Option<&str>,
) -> Url {
    let mut url = Url::parse(&format!("{api}/{resource}/latest")).unwrap();
    let mut q = url.query_pairs_mut();
    for (k, v) in [
        ("user_agent", "AutoMasGui"),
        ("os", platform.0),
        ("arch", platform.1),
        ("current_version", current),
        ("channel", channel),
    ] {
        if !v.is_empty() {
            q.append_pair(k, v);
        }
    }
    if let Some(key) = cdk {
        q.append_pair("cdk", key);
    }
    drop(q);
    url
}

fn metadata(client: &Http, url: Url) -> Result<Vec<u8>, &'static str> {
    let request = client.client.get(url).timeout(Duration::from_secs(20));
    let mut response = client
        .receive(async { request.send().await }, "metadata_http")?
        .error_for_status()
        .map_err(|_| "metadata_http")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = client.receive(response.chunk(), "metadata_read")? {
        if bytes.len() + chunk.len() > 1 << 20 {
            return Err("metadata_read");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn mirror(client: &Http, url: Url, target: &str) -> Result<Value, &'static str> {
    let data: Value = serde_json::from_slice(&metadata(client, url)?).map_err(|_| "mirror_json")?;
    match data["code"].as_i64() {
        Some(0) => (),
        Some(7001..=7005) => return Err("mirror_credential_or_quota"),
        _ => return Err("mirror_api"),
    }
    if data["data"]["version_name"] != target {
        return Err("mirror_version");
    }
    Ok(data)
}

struct Session<'a> {
    sources: &'a Sources<'a>,
    client: Http<'a>,
    auth: Http<'a>,
    config: Settings,
    manifest: &'a Manifest,
    current: String,
    cache: PathBuf,
    cancel: &'a AtomicBool,
    mirror_enabled: bool,
}

impl Session<'_> {
    fn mirror_link(&self, asset: &Asset, slot: usize) -> Result<Url, &'static str> {
        let rid = self
            .manifest
            .mirror_chyan_rid
            .as_deref()
            .ok_or("mirror_unconfigured")?;
        let key = secret(&self.config.cdk)
            .filter(|v| !v.trim().is_empty())
            .ok_or("mirror_key")?;
        let platform = [("windows", "x64"), ("windows", ""), ("", "x64")][slot];
        let url = mirror_url(
            self.sources.mirror,
            rid,
            &self.current,
            &self.config.channel,
            platform,
            Some(key.trim()),
        );
        let data = mirror(&self.auth, url, &self.manifest.version)?;
        let info = &data["data"];
        if info["sha256"]
            .as_str()
            .is_some_and(|h| !h.is_empty() && !h.eq_ignore_ascii_case(&asset.sha256))
            || info["filesize"].as_u64().is_some_and(|s| s != asset.size)
        {
            return Err("mirror_asset");
        }
        Url::parse(info["url"].as_str().ok_or("mirror_link")?)
            .ok()
            .filter(|url| url.scheme() == "https")
            .ok_or("mirror_link")
    }

    fn fetch(
        &mut self,
        asset: &Asset,
        slot: usize,
        mut progress: impl FnMut(u64),
    ) -> Result<(PathBuf, File), String> {
        let path = self.cache.join(format!("{}.part", asset.sha256));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut out = options.open(&path).map_err(|_| "更新缓存不可用")?;
        let meta = out.metadata().map_err(|_| "更新缓存不可用")?;
        if !meta.is_file() || package::linked(&meta) || !single_link(&out) {
            return Err("更新缓存不是普通文件".into());
        }
        if meta.len() == asset.size && verified(&mut out, asset) {
            return Ok((path, out));
        }
        let cached = if meta.len() >= asset.size {
            out.set_len(0).map_err(|_| "更新缓存不可写")?;
            0
        } else {
            meta.len()
        };
        let target = &self.manifest.version;
        if fs2::available_space(&self.cache).map_err(|_| "无法确认下载缓存空间")?
            < asset.size.saturating_sub(cached)
        {
            return Err("[13] 更新包下载空间不足".into());
        }
        let check_cancel = || {
            if self.cancel.load(Ordering::Relaxed) {
                Err("cancelled")
            } else {
                Ok(())
            }
        };
        check_cancel()?;
        if self.mirror_enabled {
            match self.mirror_link(asset, slot).and_then(|url| {
                download(
                    &self.client,
                    url,
                    asset,
                    &mut out,
                    self.cancel,
                    &mut progress,
                )
            }) {
                Ok(()) => return Ok((path, out)),
                Err(reason) => {
                    self.mirror_enabled = false;
                    preflight::log(reason, 1)
                }
            }
        }
        let sources = if self.config.source.eq_ignore_ascii_case("CNB") {
            [self.sources.cnb, self.sources.github]
        } else {
            [self.sources.github, self.sources.cnb]
        };
        let mut mismatch = false;
        for source in sources {
            check_cancel()?;
            let url = Url::parse(&format!("{source}/{target}/{}", asset.asset))
                .map_err(|_| "更新地址无效")?;
            match download(
                &self.client,
                url,
                asset,
                &mut out,
                self.cancel,
                &mut progress,
            ) {
                Ok(()) => return Ok((path, out)),
                Err("cancelled") => return Err("cancelled".into()),
                Err("digest") => mismatch = true,
                Err(_) => {}
            }
        }
        Err(if mismatch {
            "[14] 载荷摘要不匹配"
        } else {
            "下载更新失败，请检查网络后重试"
        }
        .into())
    }
}

fn verified(file: &mut File, asset: &Asset) -> bool {
    use std::io::Seek;
    let mut hash = Sha256::new();
    file.rewind().is_ok()
        && io::copy(file, &mut hash).ok() == Some(asset.size)
        && format!("{:x}", hash.finalize()) == asset.sha256
}

fn download(
    client: &Http,
    url: Url,
    asset: &Asset,
    out: &mut File,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64),
) -> Result<(), &'static str> {
    use std::io::{Seek, SeekFrom};
    let mut pos = out.seek(SeekFrom::End(0)).map_err(|_| "cache")?;
    let mut req = client.client.get(url);
    if pos > 0 {
        req = req.header(RANGE, format!("bytes={pos}-"))
    }
    let mut res = client.receive(async { req.send().await }, "download_http")?;
    match res.status() {
        StatusCode::OK => {
            out.set_len(0).map_err(|_| "cache")?;
            out.rewind().map_err(|_| "cache")?;
            pos = 0
        }
        StatusCode::PARTIAL_CONTENT
            if res
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                == Some(&format!("bytes {pos}-{}/{}", asset.size - 1, asset.size)) => {}
        _ => return Err("download_range"),
    }
    while let Some(buf) = client.receive(res.chunk(), "download_read")? {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled");
        }
        pos += buf.len() as u64;
        if pos > asset.size {
            return Err("download_length");
        }
        out.write_all(&buf).map_err(|_| "cache")?;
        progress(pos);
    }
    if pos != asset.size {
        return Err("download_length");
    }
    if !verified(out, asset) {
        out.set_len(0).map_err(|_| "cache")?;
        return Err("digest");
    }
    Ok(())
}

fn single_link(file: &File) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::*;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // 禁止经可写缓存中的硬链接截断其他文件。
        unsafe {
            GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0
                && info.nNumberOfLinks == 1
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        file.metadata().is_ok_and(|m| m.nlink() == 1)
    }
}

pub fn run(
    exe: &Path,
    embedded: Option<&EmbeddedPayload>,
    cli: &CliOptions,
    req: &InstallRequest,
    cancel: &AtomicBool,
    emit: impl FnMut(InstallEvent),
) -> Result<InstallResult, String> {
    if !cli.update {
        let pkg = embedded.ok_or("[14] 未找到安装包数据，请重新下载完整安装程序")?;
        return engine::install(
            exe,
            pkg,
            req,
            cancel,
            emit,
            &InstallOptions {
                repair: cli.repair,
                portable: cli.portable.as_deref(),
                ota: None,
            },
        );
    }
    update(exe, cli, req, cancel, emit, &OFFICIAL)
}

fn update(
    exe: &Path,
    cli: &CliOptions,
    req: &InstallRequest,
    cancel: &AtomicBool,
    mut emit: impl FnMut(InstallEvent),
    sources: &Sources,
) -> Result<InstallResult, String> {
    let target = cli.target.as_deref().ok_or("未指定目标版本")?;
    let id = cli
        .operation_id
        .as_deref()
        .filter(|v| handoff::valid_id(v))
        .ok_or("安装操作编号无效")?;
    let root = engine::validate_safe_install_dir(&req.install_dir)?;
    if req.operation_id.as_deref() != Some(id)
        || cli.repair
        || cli.uninstall
        || cli.dir.as_ref() != Some(&root)
        || version(target).is_err()
    {
        return Err("更新参数无效".into());
    }
    if package::linked(&fs::symlink_metadata(&root).map_err(|_| "安装目录不存在")?) {
        return Err("更新目录不能为重解析点".into());
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let lock = loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        match engine::lock_install_directory(&root) {
            Ok(file) => break file,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => return Err("[2] 安装目录正在使用中".into()),
        }
    };
    if root
        .join(engine::INSTALLING_MARKER)
        .try_exists()
        .map_err(|_| "无法确认安装状态")?
    {
        return Err("[2] 上次安装未完成，请用完整安装包修复".into());
    }
    let current = fs::read_to_string(root.join(".auto-mas-version"))
        .map_err(|_| "[11] 无法读取已装版本")?
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    if version(&current).map_err(|_| "[11] 已装版本无效")? >= version(target).unwrap() {
        return Err("[11] 目标必须高于已装版本".into());
    }
    handoff::check_operation(&root, exe, Some(id), target, Some(&current))?;
    let mut config = settings(&root)?;
    config.channel = if config.channel.eq_ignore_ascii_case("beta") {
        "beta"
    } else {
        "stable"
    }
    .into();
    let http = client(&config, true, sources, cancel)?;
    let auth = client(&config, false, sources, cancel)?;
    let mut mirror_enabled = config.source.eq_ignore_ascii_case("MirrorChyan");
    if mirror_enabled {
        let check = mirror_url(
            sources.mirror,
            "AUTO_MAS",
            &current,
            &config.channel,
            ("win", "x64"),
            None,
        );
        if let Err(reason) = mirror(&auth, check, target) {
            preflight::log(reason, 1);
            mirror_enabled = false
        }
    }
    // 与主程序使用相同的官方源顺序。镜像同步延迟时也只接受已确认过的那份清单。
    let origins = if config.source.eq_ignore_ascii_case("GitHub") {
        [sources.github, sources.cnb]
    } else {
        [sources.cnb, sources.github]
    };
    let mut mismatch = false;
    let mut confirmed = None;
    for source in origins {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let url = Url::parse(&format!(
            "{source}/{target}/AUTO-MAS-Update-Manifest-{target}-x64.json"
        ))
        .map_err(|_| "目标地址无效")?;
        if let Ok(bytes) = metadata(&http, url) {
            let digest = format!("{:x}", Sha256::digest(&bytes));
            if handoff::check_update_digest(&root, &digest).is_ok() {
                confirmed = Some((bytes, digest));
                break;
            }
            mismatch = true;
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let (json, digest) = confirmed.ok_or(if mismatch {
        "[14] 更新清单与已确认的目标不匹配"
    } else {
        "无法读取目标更新清单"
    })?;
    let manifest: Manifest = serde_json::from_slice(&json).map_err(|_| "[14] 更新清单格式错误")?;
    manifest
        .validate(target)
        .map_err(|_| "[14] 清单与更新目标不一致")?;
    if version(VERSION).unwrap() < version(&manifest.min_updater_version).unwrap() {
        return Err("当前更新器版本过低，请先在下载中心更新".into());
    }
    let cache = crate::stage::plain_target(&root, Path::new(".mas-install-download"))
        .map_err(|_| "下载缓存目录不安全")?;
    fs::create_dir_all(&cache).map_err(|_| "无法创建更新缓存")?;
    let mut session = Session {
        sources,
        client: http,
        auth,
        config,
        manifest: &manifest,
        current,
        cache,
        cancel,
        mirror_enabled,
    };
    let delta = manifest
        .deltas
        .iter()
        .position(|a| a.from_version.as_deref() == Some(&session.current));
    let mut last_percent = 0.0_f64;
    let mut forward = |mut e: InstallEvent| {
        if let InstallEvent::Progress { percent, .. } = &mut e {
            *percent = percent.max(last_percent);
            last_percent = *percent;
        }
        emit(e);
    };
    let mut apply = |asset: &Asset, slot: usize| -> Result<InstallResult, String> {
        let mode = if slot == 0 {
            InstallMode::Full
        } else {
            InstallMode::Incremental
        };
        let begin = Instant::now();
        let mut last = Instant::now() - Duration::from_secs(1);
        let (path, handle) = session
            .fetch(asset, slot, |bytes| {
                if last.elapsed() >= Duration::from_millis(60) {
                    last = Instant::now();
                    forward(InstallEvent::Progress {
                        percent: 45.0 * bytes as f64 / asset.size as f64,
                        stage_title: if slot == 0 {
                            "正在下载完整更新…"
                        } else {
                            "正在下载增量更新…"
                        }
                        .into(),
                        current_file: asset.asset.clone(),
                        bytes_written: bytes,
                        total_bytes: asset.size,
                        speed_bytes_per_sec: (bytes as f64
                            / begin.elapsed().as_secs_f64().max(0.05))
                            as u64,
                        install_mode: mode,
                    });
                }
            })
            .map_err(|e| {
                if slot > 0 && e != "cancelled" && !e.starts_with("[13]") {
                    format!("[11] {e}")
                } else {
                    e
                }
            })?;
        let pkg = pe_payload::read_embedded_payload(&path).map_err(|_| "[14] 安装包格式错误")?;
        if pkg.payload_offset != 0
            || !pkg.indexed
            || pkg.manifest.version != target
            || pkg.manifest.install_mode != mode
            || pkg.manifest.index.base_version != asset.from_version
        {
            return Err("[14] 包体与更新清单不一致".into());
        }
        let request = InstallRequest {
            install_mode: mode,
            wait_for_exit: true,
            ..req.clone()
        };
        let result = engine::install(
            &path,
            &pkg,
            &request,
            cancel,
            |mut event| {
                if let InstallEvent::Progress { percent, .. } = &mut event {
                    *percent = 45.0 + *percent * 0.55
                }
                forward(event)
            },
            &InstallOptions {
                ota: Some((exe, &digest, &lock)),
                ..Default::default()
            },
        );
        drop(handle);
        let _ = fs::remove_file(path);
        result
    };
    if let Some(i) = delta {
        match apply(&manifest.deltas[i], i + 1) {
            Err(e)
                if (e.starts_with("[11]") || e.starts_with("[14]"))
                    && !root.join(engine::INSTALLING_MARKER).exists() =>
            {
                preflight::log("delta_fallback", 11)
            }
            result => return result,
        }
    }
    apply(&manifest.full, 0)
}

#[cfg(test)]
#[path = "updater_tests.rs"]
mod tests;
