//! 只将需要替换的文件写入暂存区。所有工作线程退出后才能回滚或重新下载。
use crate::package::{self, Blob, Entry, CACHE, DICTIONARY, UPDATER};
use crate::pe_payload::EmbeddedPayload;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use xxhash_rust::xxh3::Xxh3;

#[cfg(windows)]
fn seek_penalty(dir: &Path) -> Option<bool> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::System::{Ioctl::*, IO::DeviceIoControl};
    let std::path::Component::Prefix(prefix) = dir.components().next()? else {
        return None;
    };
    let std::path::Prefix::Disk(drive) = prefix.kind() else {
        return None;
    };
    let volume = OpenOptions::new()
        .access_mode(0)
        .share_mode(3)
        .open(format!(r"\\.\{}:", drive as char))
        .ok()?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    let mut result = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut bytes = 0;
    // 两个缓冲区的类型和生命周期与同步 DeviceIoControl 调用一致。
    let ok = unsafe {
        DeviceIoControl(
            volume.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            std::ptr::from_ref(&query).cast(),
            std::mem::size_of_val(&query) as u32,
            std::ptr::from_mut(&mut result).cast(),
            std::mem::size_of_val(&result) as u32,
            &mut bytes,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && bytes >= std::mem::size_of_val(&result) as u32).then_some(result.IncursSeekPenalty)
}
#[cfg(not(windows))]
fn seek_penalty(_: &Path) -> Option<bool> {
    None
}

pub(crate) fn plain_target(root: &Path, rel: &Path) -> io::Result<PathBuf> {
    let mut path = root.to_owned();
    for component in rel.iter() {
        path.push(component);
        match fs::symlink_metadata(&path) {
            Ok(meta) if package::linked(&meta) => {
                return Err(package::invalid("安装目录包含链接或重解析点"))
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    Ok(path)
}

fn critical(name: &str) -> bool {
    let p = name.to_ascii_lowercase();
    matches!(
        p.as_str(),
        "auto-mas.exe" | "resources/app.asar" | "resources/auto-mas-runtime.exe" | UPDATER
    ) || p.starts_with("resources/preset/")
}

fn identical(path: &Path, b: &Blob) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() != b.size {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut hash = Xxh3::new();
    io::copy(&mut file, &mut hash).is_ok() && hash.digest() == b.xxh3
}

pub(crate) fn verify_retained(
    pkg: &EmbeddedPayload,
    root: &Path,
    retained: &[&Entry],
) -> Result<(), String> {
    for e in retained {
        let b = &pkg.manifest.index.blobs[e.blob_id];
        let path = plain_target(root, Path::new(&e.path)).map_err(|e| e.to_string())?;
        // 等待旧进程退出期间，外部程序可能移走甚至改写已跳同的文件。
        let intact = if critical(&e.path) || b.chunk.is_none() {
            package::hash_file(&path).ok().as_ref() == Some(&b.sha256)
        } else {
            identical(&path, b)
        };
        if !intact {
            return Err(format!("[11] 基线校验失败: {}", e.path));
        }
    }
    Ok(())
}

fn decoder(
    input: &Path,
    pkg: &EmbeddedPayload,
    root: &Path,
    id: usize,
) -> io::Result<zstd::Decoder<'static, io::BufReader<crate::pe_payload::VerifiedPayloadReader>>> {
    let index = &pkg.manifest.index;
    let c = &index.chunks[id];
    let file = crate::pe_payload::VerifiedPayloadReader::range(
        input,
        pkg.payload_offset + c.offset,
        c.size,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("无法读取内置安装包数据: {e}")))?;
    let patch = index
        .patches
        .iter()
        .find(|p| index.blobs[p.blob_id].chunk == Some(id));
    let dictionary = if let Some(p) = patch {
        let path = plain_target(root, Path::new(&p.base_path))?;
        let data = package::bounded_read(File::open(path)?, DICTIONARY)?;
        if format!("{:x}", Sha256::digest(&data)) != p.base_sha256 {
            return Err(package::invalid("差分文件基线不匹配"));
        }
        data
    } else {
        Vec::new()
    };
    let mut decoder = zstd::Decoder::with_dictionary(io::BufReader::new(file), &dictionary)?;
    decoder.window_log_max(27)?;
    Ok(decoder)
}

fn decode(input: &Path, pkg: &EmbeddedPayload, root: &Path, id: usize) -> io::Result<Vec<u8>> {
    let c = &pkg.manifest.index.chunks[id];
    let mut decoder = decoder(input, pkg, root, id)?;
    let content = package::bounded_read(&mut decoder, c.raw_size)?;
    if content.len() as u64 != c.raw_size {
        return Err(package::invalid("分块长度不匹配"));
    }
    decoder.finish().into_inner().finish_and_verify(&c.sha256)?;
    Ok(content)
}

fn write_verified(
    path: &Path,
    name: &str,
    b: &Blob,
    mut reader: impl Read,
    patch: bool,
    cancel: &AtomicBool,
    bytes: &AtomicU64,
) -> io::Result<()> {
    let important = critical(name);
    let mut out = OpenOptions::new()
        .create_new(true)
        .read(important)
        .write(true)
        .open(path)?;
    let mut sha = Sha256::new();
    let mut fast = Xxh3::new();
    let mut buf = vec![0u8; b.size.clamp(1, 256 << 10) as usize];
    let mut total = 0;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("cancelled"));
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > b.size {
            return Err(package::invalid("文件超过声明长度"));
        }
        let part = &buf[..n];
        out.write_all(part)?;
        if important || patch {
            sha.update(part)
        } else {
            fast.update(part)
        }
        bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    if total != b.size {
        return Err(package::invalid("文件长度不匹配"));
    }
    if patch && !important && format!("{:x}", sha.clone().finalize()) != b.sha256 {
        return Err(package::invalid("合成文件摘要错误"));
    }
    if important {
        if out.metadata()?.len() != b.size || format!("{:x}", sha.finalize()) != b.sha256 {
            return Err(package::invalid("写出摘要错误"));
        }
        out.rewind()?;
        let mut again = Sha256::new();
        if io::copy(&mut out, &mut again)? != b.size
            || format!("{:x}", again.finalize()) != b.sha256
        {
            return Err(package::invalid("读回摘要错误"));
        }
        out.sync_data()?;
    } else if !patch && fast.digest() != b.xxh3 {
        return Err(package::invalid("写出校验失败"));
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Staged<'a> {
    pub paths: Vec<PathBuf>,
    pub retained: Vec<&'a Entry>,
}
#[derive(PartialEq, Eq, Clone, Copy)]
pub(crate) enum Selection {
    Install,
    Extract,
    Bootstrap,
}

pub(crate) fn stage<'a>(
    input: &Path,
    pkg: &'a EmbeddedPayload,
    root: &Path,
    dir: &Path,
    selection: Selection,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, u64, &str),
) -> Result<Staged<'a>, String> {
    let idx = &pkg.manifest.index;
    let disk = seek_penalty(dir);
    let workers = num_cpus::get_physical().clamp(1, if disk.is_some() { 8 } else { 4 });
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .map_err(|e| e.to_string())?;
    let entries: Vec<_> = match selection {
        Selection::Install => idx
            .files
            .iter()
            .chain(
                idx.optional_segments
                    .iter()
                    .filter(|e| e.path == UPDATER && !root.join(UPDATER).exists()),
            )
            .collect(),
        Selection::Extract => idx.files.iter().collect(),
        Selection::Bootstrap => idx
            .optional_segments
            .iter()
            .filter(|e| e.path.starts_with(CACHE))
            .collect(),
    };
    let check = |e: &&Entry| -> io::Result<bool> {
        let b = &idx.blobs[e.blob_id];
        if selection != Selection::Install {
            return Ok(false);
        }
        let path = plain_target(root, Path::new(&e.path))?;
        Ok(identical(&path, b))
    };
    let skip = pool
        .install(|| {
            entries
                .par_iter()
                .map(check)
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|e| e.to_string())?;
    let mut result = Staged::default();
    let mut todo = vec![Vec::new(); idx.chunks.len()];
    let bytes = AtomicU64::new(0);
    let files = AtomicU64::new(0);
    for (e, same) in entries.into_iter().zip(skip) {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let b = &idx.blobs[e.blob_id];
        if same {
            result.retained.push(e);
            bytes.fetch_add(b.size, Ordering::Relaxed);
            files.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(id) = b.chunk else {
            return Err(format!("[11] 基线文件缺失或已改变: {}", e.path));
        };
        let rel = PathBuf::from(&e.path);
        fs::create_dir_all(dir.join(&rel).parent().unwrap()).map_err(|e| e.to_string())?;
        result.paths.push(rel);
        todo[id].push(e);
    }
    let mut jobs: Vec<_> = todo
        .iter()
        .enumerate()
        .filter_map(|(i, v)| (!v.is_empty()).then_some(i))
        .collect();
    if disk == Some(true) {
        jobs.sort_by_key(|&i| &todo[i][0].path)
    }
    let write = |id: usize, buf: &[u8]| -> io::Result<()> {
        for e in &todo[id] {
            let b = &idx.blobs[e.blob_id];
            let content = &buf[b.offset as usize..(b.offset + b.size) as usize];
            let patch = idx.patches.iter().any(|p| p.blob_id == e.blob_id);
            write_verified(
                &dir.join(&e.path),
                &e.path,
                b,
                content,
                patch,
                cancel,
                &bytes,
            )?;
            files.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    };
    let active = std::sync::atomic::AtomicUsize::new(0);
    let work = || -> io::Result<()> {
        let mut rest = jobs.as_slice();
        while !rest.is_empty() {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::other("cancelled"));
            }
            let n = package::batch_count(rest.iter().map(|&i| idx.chunks[i].raw_size), workers);
            let (batch, tail) = rest.split_at(n);
            rest = tail;
            let id = batch[0];
            active.store(id, Ordering::Relaxed);
            if idx.chunks[id].raw_size > package::BATCH {
                // Electron 等大文件单独成块，流式写出，避免为一个文件突破批次内存预算。
                for e in &todo[id] {
                    let b = &idx.blobs[e.blob_id];
                    if b.offset != 0 || b.size != idx.chunks[id].raw_size {
                        return Err(package::invalid("大文件分块布局无效"));
                    }
                    let mut stream = decoder(input, pkg, root, id)?;
                    let patch = idx.patches.iter().any(|p| p.blob_id == e.blob_id);
                    write_verified(
                        &dir.join(&e.path),
                        &e.path,
                        b,
                        &mut stream,
                        patch,
                        cancel,
                        &bytes,
                    )?;
                    stream
                        .finish()
                        .into_inner()
                        .finish_and_verify(&idx.chunks[id].sha256)?;
                    files.fetch_add(1, Ordering::Relaxed);
                }
            } else if disk == Some(true) {
                // 有界批次，按目标路径串行写盘，避免机械盘并发寻道。
                let data = pool.install(|| {
                    batch
                        .par_iter()
                        .map(|&i| decode(input, pkg, root, i))
                        .collect::<io::Result<Vec<_>>>()
                })?;
                for (&i, buf) in batch.iter().zip(data) {
                    write(i, &buf)?
                }
            } else {
                pool.install(|| {
                    batch
                        .par_iter()
                        .try_for_each(|&i| write(i, &decode(input, pkg, root, i)?))
                })?
            }
        }
        Ok(())
    };
    if let Some(&first) = jobs.first() {
        // 完成跳同扫描后即报告已复用字节，避免首个分块尚未完成时进度停在准备阶段。
        progress(
            bytes.load(Ordering::Relaxed),
            files.load(Ordering::Relaxed),
            &todo[first][0].path,
        );
        active.store(first, Ordering::Relaxed);
        let status = std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let _ = tx.send(work());
            });
            loop {
                match rx.recv_timeout(Duration::from_millis(60)) {
                    Ok(status) => break status,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(io::Error::other("解压线程已结束"))
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let id = active.load(Ordering::Relaxed);
                        progress(
                            bytes.load(Ordering::Relaxed),
                            files.load(Ordering::Relaxed),
                            &todo[id][0].path,
                        );
                    }
                }
            }
        });
        if let Err(e) = status {
            if cancel.load(Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            let code = if idx.base_version.is_some() { 11 } else { 14 };
            return Err(format!("[{code}] 安装包解压校验失败: {e}"));
        }
    }
    Ok(result)
}

pub(crate) fn bootstrap(input: &Path, pkg: &EmbeddedPayload, root: &Path) -> Result<(), String> {
    if !pkg
        .manifest
        .index
        .optional_segments
        .iter()
        .any(|e| e.path.starts_with(CACHE))
    {
        return Ok(());
    }
    let dest = plain_target(root, Path::new(CACHE)).map_err(|e| e.to_string())?;
    if dest.exists() {
        return Ok(());
    }
    let scratch = root.join(format!(".mas-install-cache-{}", std::process::id()));
    fs::create_dir(&scratch).map_err(|e| e.to_string())?;
    let publish = || -> Result<(), String> {
        let files = stage(
            input,
            pkg,
            root,
            &scratch,
            Selection::Bootstrap,
            &AtomicBool::new(false),
            |_, _, _| {},
        )?;
        let ready = scratch.join(CACHE).join(".ready");
        fs::write(&ready, pkg.manifest.version.as_bytes()).map_err(|e| e.to_string())?;
        for file in files.paths.iter().map(|p| scratch.join(p)).chain([ready]) {
            let mut perm = file.metadata().map_err(|e| e.to_string())?.permissions();
            perm.set_readonly(true);
            fs::set_permissions(file, perm).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::rename(scratch.join(CACHE), &dest).map_err(|e| e.to_string())
    };
    let result = publish();
    let _ = fs::remove_dir_all(scratch);
    result
}
