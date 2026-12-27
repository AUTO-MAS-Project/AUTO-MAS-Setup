//! AMASPK02。偏移以载荷起点为基准，独立包与带 PE 前缀的安装包共用同一索引。
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use xxhash_rust::xxh3::Xxh3;

use crate::cli::InstallMode;
use crate::pe_payload::{PayloadManifest, FILE_OVERHEAD_BYTES, FOOTER_SIZE, INDEX_MAGIC};

const LARGE: u64 = 2 << 20;
const SOLID: u64 = 6 << 20;
pub(crate) const DICTIONARY: u64 = 64 << 20;
pub(crate) const UPDATER: &str = "updater/auto-mas-updater.exe";
pub(crate) const CACHE: &str = "runtime/bootstrap-cache/";
pub(crate) const BATCH: u64 = 128 << 20;

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Index {
    pub base_version: Option<String>,
    pub chunks: Vec<Chunk>,
    pub blobs: Vec<Blob>,
    pub files: Vec<Entry>,
    pub patches: Vec<Patch>,
    pub optional_segments: Vec<Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub blob_id: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub size: u64,
    pub raw_size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Blob {
    pub chunk: Option<usize>, // 空表示基线必须已有完全相同的内容
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    pub xxh3: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Patch {
    pub blob_id: usize,
    pub base_path: String,
    pub base_sha256: String,
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
pub(crate) fn bounded_read(input: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    input.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(invalid("载荷超出大小限制"));
    }
    Ok(out)
}
pub(crate) fn safe_relative(name: &str) -> io::Result<PathBuf> {
    if name.contains('\\')
        || name
            .split('/')
            .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
    {
        return Err(invalid("安装包路径无效"));
    }
    crate::engine::validate_relative_entry_path(Path::new(name)).map_err(invalid)
}

impl Index {
    pub(crate) fn validate(&self, m: &PayloadManifest, len: u64, has_stub: bool) -> io::Result<()> {
        let mut end = 0;
        for chunk in &self.chunks {
            if chunk.offset != end || chunk.raw_size > (2 << 30) || chunk.size == 0 {
                return Err(invalid("分块大小或偏移无效"));
            }
            end = end
                .checked_add(chunk.size)
                .ok_or_else(|| invalid("分块偏移溢出"))?;
        }
        if end != len
            || (!has_stub && !self.optional_segments.is_empty())
            || (self.base_version.is_some() && m.install_mode != InstallMode::Incremental)
        {
            return Err(invalid("安装包模式或分块索引无效"));
        }
        for b in &self.blobs {
            match b.chunk {
                Some(id)
                    if self.chunks.get(id).is_some_and(|c| {
                        b.offset
                            .checked_add(b.size)
                            .is_some_and(|e| e <= c.raw_size)
                    }) => {}
                None if self.base_version.is_some() => (),
                _ => return Err(invalid("文件内容超出分块范围")),
            }
        }
        let mut names = HashSet::new();
        let mut bytes = 0u64;
        let mut count = 0;
        for e in self.files.iter().chain(&self.optional_segments) {
            safe_relative(&e.path)?;
            let b = self
                .blobs
                .get(e.blob_id)
                .ok_or_else(|| invalid("文件内容索引无效"))?;
            if !names.insert(e.path.to_lowercase()) {
                return Err(invalid("安装包路径重复"));
            }
            bytes = bytes
                .checked_add(b.size)
                .ok_or_else(|| invalid("文件大小溢出"))?;
            count += 1;
        }
        if self.files.is_empty()
            || count != m.file_count
            || bytes != m.total_bytes
            || self
                .files
                .iter()
                .any(|e| crate::engine::protected_path(Path::new(&e.path)))
            || self
                .optional_segments
                .iter()
                .any(|e| e.path != UPDATER && !e.path.starts_with(CACHE))
        {
            return Err(invalid("安装包文件清单无效或试图覆盖保留文件"));
        }
        for p in &self.patches {
            let path = safe_relative(&p.base_path)?;
            if self.base_version.is_none()
                || crate::engine::protected_path(&path)
                || !self
                    .files
                    .iter()
                    .any(|e| e.path == p.base_path && e.blob_id == p.blob_id)
            {
                return Err(invalid("差分基线条目无效"));
            }
        }
        for path in &m.delete_files {
            safe_relative(path)?;
            if names.contains(&path.to_lowercase()) {
                return Err(invalid("增量清单同时替换和删除文件"));
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct PackOptions {
    pub stub: Option<PathBuf>,
    pub source: PathBuf,
    pub output: PathBuf,
    pub version: String,
    pub mode: InstallMode,
    pub delete_files: Vec<String>,
    pub level: i32,
    pub updater: Option<PathBuf>,
    pub bootstrap: Option<PathBuf>,
    pub base: Option<PathBuf>,
    pub base_version: Option<String>,
    pub diff_max_ratio: Option<f64>,
    pub diff_min_size: Option<u64>,
}

pub(crate) fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn scan(root: &Path, dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for ent in fs::read_dir(dir)? {
        let path = ent?.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = path.strip_prefix(root).unwrap();
        if linked(&meta) || (prefix.is_empty() && crate::engine::protected_path(rel)) {
            continue;
        }
        if meta.is_dir() {
            scan(root, &path, prefix, out)?
        } else if meta.is_file() {
            let name = rel
                .to_str()
                .ok_or_else(|| invalid("文件名编码无效"))?
                .replace('\\', "/");
            if !(prefix == CACHE && name == ".ready") {
                out.push((format!("{prefix}{name}"), path));
            }
        }
    }
    Ok(())
}

pub(crate) fn hash_file(path: &Path) -> io::Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn fingerprint(path: &Path) -> io::Result<Blob> {
    let mut file = File::open(path)?;
    let mut fast = Xxh3::new();
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 128 << 10];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        fast.update(&buf[..n]);
        size += n as u64;
    }
    Ok(Blob {
        chunk: None,
        offset: 0,
        size,
        sha256: format!("{:x}", hash.finalize()),
        xxh3: fast.digest(),
    })
}

// 大文件独立压缩，小文件按扩展名聚簇。每批只保留有限个压缩结果。
struct Group {
    ids: Vec<usize>,
    size: u64,
}
type Inputs = Vec<(String, PathBuf)>;

fn compress(
    group: &Group,
    sources: &Inputs,
    idx: &Index,
    opt: &PackOptions,
) -> io::Result<(Vec<u8>, Option<Patch>)> {
    let mut raw = Vec::new();
    for &id in &group.ids {
        let start = raw.len();
        File::open(&sources[id].1)?.read_to_end(&mut raw)?;
        if format!("{:x}", Sha256::digest(&raw[start..])) != idx.blobs[id].sha256 {
            return Err(invalid("源文件在打包期间已改变"));
        }
    }
    let full = zstd::bulk::compress(&raw, opt.level)?;
    if let Some(base) = &opt.base {
        if group.ids.len() == 1 && group.size >= opt.diff_min_size.unwrap_or(65536) {
            let blob_id = group.ids[0];
            let base_path = &sources[blob_id].0;
            let old = base.join(base_path);
            if old.is_file() && old.metadata()?.len() <= DICTIONARY {
                let dict = bounded_read(File::open(old)?, DICTIONARY)?;
                let patch =
                    zstd::bulk::Compressor::with_dictionary(opt.level, &dict)?.compress(&raw)?;
                if patch.len() as f64 <= full.len() as f64 * opt.diff_max_ratio.unwrap_or(0.5) {
                    return Ok((
                        patch,
                        Some(Patch {
                            blob_id,
                            base_path: base_path.clone(),
                            base_sha256: format!("{:x}", Sha256::digest(dict)),
                        }),
                    ));
                }
            }
        }
    }
    Ok((full, None))
}

pub fn pack(opt: &PackOptions) -> io::Result<PayloadManifest> {
    if opt.base.is_some() != opt.base_version.is_some()
        || !(0.0..=1.0).contains(&opt.diff_max_ratio.unwrap_or(0.5))
        || (opt.stub.is_none() && (opt.bootstrap.is_some() || opt.updater.is_some()))
    {
        return Err(invalid("增量参数或安装包附加段无效"));
    }
    if opt.base.is_some() && opt.stub.is_some() {
        return Err(invalid("跨版本增量仅生成独立载荷"));
    }
    let mut input = Vec::new();
    scan(&opt.source, &opt.source, "", &mut input)?;
    if input.is_empty() {
        return Err(invalid("源目录没有可安装文件"));
    }
    if let Some(path) = &opt.updater {
        input.push((UPDATER.into(), path.clone()))
    }
    if let Some(path) = &opt.bootstrap {
        scan(path, path, CACHE, &mut input)?
    }
    input.sort_by(|a, b| a.0.cmp(&b.0));
    // 兼容旧版 Windows 命令行。索引仍统一使用正斜线并执行相同的路径校验。
    let mut deleted: Vec<_> = opt
        .delete_files
        .iter()
        .map(|name| {
            let normalized = name.replace('\\', "/");
            let clean = crate::engine::validate_relative_entry_path(Path::new(&normalized))
                .map_err(invalid)?;
            Ok(clean.to_string_lossy().replace('\\', "/"))
        })
        .collect::<io::Result<_>>()?;
    if let Some(base) = &opt.base {
        let mut old = Vec::new();
        scan(base, base, "", &mut old)?;
        let files: HashSet<_> = input.iter().map(|(p, _)| p.to_lowercase()).collect();
        deleted.extend(
            old.into_iter()
                .map(|(p, _)| p)
                .filter(|p| !files.contains(&p.to_lowercase())),
        );
        deleted.sort();
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(num_cpus::get_physical().clamp(1, 8))
        .build()
        .map_err(io::Error::other)?;
    let entries = pool.install(|| {
        input
            .par_iter()
            .map(|(name, path)| {
                let blob = fingerprint(path)?;
                let same = if let Some(base) = &opt.base {
                    let prev = base.join(name);
                    prev.is_file()
                        && prev.metadata()?.len() == blob.size
                        && hash_file(&prev)? == blob.sha256
                } else {
                    false
                };
                Ok((blob, same))
            })
            .collect::<io::Result<Vec<_>>>()
    })?;
    let mut idx = Index {
        base_version: opt.base_version.clone(),
        ..Default::default()
    };
    let mut by_hash = HashMap::new();
    let mut sources = Vec::new();
    let mut needed = HashSet::new();
    let mut total = 0;
    for ((path, src), (blob, same)) in input.into_iter().zip(entries) {
        total += blob.size;
        let blob_id = *by_hash.entry(blob.sha256.clone()).or_insert_with(|| {
            sources.push((path.clone(), src.clone()));
            idx.blobs.push(blob);
            idx.blobs.len() - 1
        });
        if !same && needed.insert(blob_id) {
            sources[blob_id] = (path.clone(), src)
        }
        let optional = path == UPDATER || path.starts_with(CACHE);
        let files = if optional {
            &mut idx.optional_segments
        } else {
            &mut idx.files
        };
        files.push(Entry { path, blob_id });
    }
    let mut ids: Vec<_> = needed.into_iter().collect();
    ids.sort_by_key(|&id| {
        let path = &sources[id].0;
        (
            Path::new(path)
                .extension()
                .unwrap_or_default()
                .to_ascii_lowercase(),
            path.as_str(),
        )
    });
    let mut groups = Vec::new();
    let mut solid = Group {
        ids: vec![],
        size: 0,
    };
    for id in ids {
        let size = idx.blobs[id].size;
        let diff = opt.base.as_ref().is_some_and(|b| {
            size >= opt.diff_min_size.unwrap_or(65536) && b.join(&sources[id].0).is_file()
        });
        if size >= LARGE || diff {
            groups.push(Group {
                ids: vec![id],
                size,
            });
        } else {
            idx.blobs[id].offset = solid.size;
            solid.ids.push(id);
            solid.size += size;
            if solid.size >= SOLID {
                groups.push(solid);
                solid = Group {
                    ids: vec![],
                    size: 0,
                };
            }
        }
    }
    if !solid.ids.is_empty() {
        groups.push(solid)
    }
    if let Some(parent) = opt.output.parent() {
        fs::create_dir_all(parent)?
    }
    if opt.output.exists() {
        let dest = opt.output.canonicalize()?;
        if opt
            .stub
            .iter()
            .chain(opt.updater.iter())
            .any(|p| p.canonicalize().ok().as_ref() == Some(&dest))
            || dest.starts_with(opt.source.canonicalize()?)
        {
            return Err(invalid("输出文件与输入冲突"));
        }
    }
    let mut writer = BufWriter::new(File::create(&opt.output)?);
    let start = if let Some(stub) = &opt.stub {
        io::copy(&mut File::open(stub)?, &mut writer)?
    } else {
        0
    };
    let mut offset = 0;
    let mut digest = Sha256::new();
    let mut rest = groups.as_slice();
    while !rest.is_empty() {
        let n = batch_count(rest.iter().map(|g| g.size), pool.current_num_threads());
        let (batch, tail) = rest.split_at(n);
        rest = tail;
        let contents = pool.install(|| {
            batch
                .par_iter()
                .map(|g| compress(g, &sources, &idx, opt))
                .collect::<io::Result<Vec<_>>>()
        })?;
        for (group, (data, patch)) in batch.iter().zip(contents) {
            for &id in &group.ids {
                idx.blobs[id].chunk = Some(idx.chunks.len())
            }
            if let Some(p) = patch {
                idx.patches.push(p)
            }
            let size = data.len() as u64;
            idx.chunks.push(Chunk {
                offset,
                size,
                raw_size: group.size,
                sha256: format!("{:x}", Sha256::digest(&data)),
            });
            offset += size;
            digest.update(&data);
            writer.write_all(&data)?;
        }
    }
    let file_count = (idx.files.len() + idx.optional_segments.len()) as u64;
    let manifest = PayloadManifest {
        version: opt.version.clone(),
        install_mode: if opt.base.is_some() {
            InstallMode::Incremental
        } else {
            opt.mode
        },
        delete_files: deleted,
        file_count,
        total_bytes: total,
        weighted_total_bytes: total + file_count * FILE_OVERHEAD_BYTES,
        payload_sha256: format!("{:x}", digest.finalize()),
        index: idx,
    };
    manifest.index.validate(&manifest, offset, start != 0)?;
    let json = serde_json::to_vec(&manifest)?;
    let compressed = zstd::bulk::compress(&json, 5)?;
    if compressed.len() > 16 << 20 || json.len() > 64 << 20 {
        return Err(invalid("索引过大"));
    }
    writer.write_all(&compressed)?;
    let mut footer = [0u8; FOOTER_SIZE];
    footer[..8].copy_from_slice(INDEX_MAGIC);
    for (slot, v) in footer[8..40].chunks_exact_mut(8).zip([
        start,
        offset,
        start + offset,
        compressed.len() as u64,
    ]) {
        slot.copy_from_slice(&v.to_le_bytes())
    }
    footer[40..].copy_from_slice(&Sha256::digest(&compressed)[..24]);
    writer.write_all(&footer)?;
    writer.flush()?;
    Ok(manifest)
}

pub(crate) fn batch_count(sizes: impl Iterator<Item = u64>, limit: usize) -> usize {
    let mut total = 0;
    let mut n = 0;
    for size in sizes.take(limit) {
        if n > 0 && total + size > BATCH {
            break;
        }
        n += 1;
        total += size;
    }
    n
}

/// CI 只可从纯全量包创建新基线，不执行安装、注册或启动。
pub fn extract_full(input: &Path, dir: &Path) -> io::Result<()> {
    use crate::stage;
    let pkg = crate::pe_payload::read_embedded_payload(input)?;
    if !pkg.indexed || pkg.payload_offset != 0 || pkg.manifest.install_mode != InstallMode::Full {
        return Err(invalid("仅支持独立全量载荷"));
    }
    fs::create_dir(dir)?;
    stage::stage(
        input,
        &pkg,
        dir,
        dir,
        stage::Selection::Extract,
        &std::sync::atomic::AtomicBool::new(false),
        |_, _, _| {},
    )
    .map_err(invalid)?;
    Ok(())
}
