#[cfg(test)]
use std::fs;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::InstallMode;

pub const FOOTER_MAGIC: &[u8; 8] = b"AMASPK01";
pub const INDEX_MAGIC: &[u8; 8] = b"AMASPK02";
pub const FOOTER_SIZE: usize = 64;
pub const FILE_OVERHEAD_BYTES: u64 = 450 * 1024;

/// Preserved user/runtime directories skipped when scanning a live app folder as a source
/// and protected during overwrite upgrades.
pub const PRESERVED_USER_DIRS: &[&str] = &[
    "config",
    "data",
    "logs",
    "history",
    "backup",
    "frontend-tools",
    "runtime-state",
    "plugins",
    "temp",
    "debug",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayloadManifest {
    pub version: String,
    #[serde(default)]
    pub install_mode: InstallMode,
    pub file_count: u64,
    pub total_bytes: u64,
    pub weighted_total_bytes: u64,
    pub payload_sha256: String,
    /// Relative paths to remove during incremental updates.
    #[serde(default)]
    pub delete_files: Vec<String>,
    #[serde(flatten)]
    pub index: crate::package::Index,
}

#[derive(Debug, Clone)]
pub struct EmbeddedPayload {
    pub indexed: bool,
    pub payload_offset: u64,
    pub payload_len: u64,
    pub manifest: PayloadManifest,
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn pack_installer_executable(
    stub_path: &Path,
    source_dir: &Path,
    output_path: &Path,
    version: &str,
    install_mode: InstallMode,
    delete_files: Vec<String>,
    zstd_level: i32,
) -> io::Result<PayloadManifest> {
    crate::package::pack(&crate::package::PackOptions {
        stub: Some(stub_path.to_owned()),
        source: source_dir.to_owned(),
        output: output_path.to_owned(),
        version: version.to_owned(),
        mode: install_mode,
        delete_files,
        level: zstd_level,
        ..Default::default()
    })
}

/// Inspect the PE Security Directory (`IMAGE_DIRECTORY_ENTRY_SECURITY`) to determine the exact
/// end offset of payload data BEFORE any appended Authenticode signature (`WIN_CERTIFICATE`).
fn pe_payload_end_before_authenticode(file: &mut File, file_len: u64) -> io::Result<u64> {
    if file_len < 0x40 {
        return Ok(file_len);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos)?;
    if &dos[0..2] != b"MZ" {
        return Ok(file_len);
    }
    let pe_offset = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]) as u64;
    if pe_offset + 24 + 160 > file_len {
        return Ok(file_len);
    }

    file.seek(SeekFrom::Start(pe_offset))?;
    let mut pe_hdr = [0u8; 24];
    file.read_exact(&mut pe_hdr)?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return Ok(file_len);
    }

    let opt_offset = pe_offset + 24;
    file.seek(SeekFrom::Start(opt_offset))?;
    let mut magic_buf = [0u8; 2];
    file.read_exact(&mut magic_buf)?;
    let opt_magic = u16::from_le_bytes(magic_buf);

    // DataDirectory[4] is IMAGE_DIRECTORY_ENTRY_SECURITY (VirtualAddress is a raw file offset!)
    let sec_dir_offset = match opt_magic {
        0x20b => opt_offset + 112 + 4 * 8, // PE32+ (64-bit)
        0x10b => opt_offset + 96 + 4 * 8,  // PE32 (32-bit)
        _ => return Ok(file_len),
    };
    if sec_dir_offset + 8 > file_len {
        return Ok(file_len);
    }

    file.seek(SeekFrom::Start(sec_dir_offset))?;
    let mut sec_dir = [0u8; 8];
    file.read_exact(&mut sec_dir)?;
    let cert_file_offset =
        u32::from_le_bytes([sec_dir[0], sec_dir[1], sec_dir[2], sec_dir[3]]) as u64;
    let cert_size = u32::from_le_bytes([sec_dir[4], sec_dir[5], sec_dir[6], sec_dir[7]]) as u64;

    if cert_file_offset > 0 && cert_size > 0 && cert_file_offset <= file_len {
        Ok(cert_file_offset)
    } else {
        Ok(file_len)
    }
}

/// Locate and parse the embedded payload & manifest from an unsigned or Authenticode-signed exe.
pub fn read_embedded_payload(exe_path: &Path) -> io::Result<EmbeddedPayload> {
    let mut file = File::open(exe_path)?;
    let file_len = file.metadata()?.len();
    let effective_end = pe_payload_end_before_authenticode(&mut file, file_len)?;
    if effective_end < FOOTER_SIZE as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "executable does not contain an embedded AUTO-MAS installer payload",
        ));
    }

    // Authenticode may append 0..7 bytes of zero alignment padding before WIN_CERTIFICATE.
    let max_pad = effective_end.saturating_sub(FOOTER_SIZE as u64).min(16);
    for pad in 0..=max_pad {
        let footer_end = effective_end - pad;
        let footer_start = footer_end - FOOTER_SIZE as u64;
        file.seek(SeekFrom::Start(footer_start))?;
        let mut footer = [0u8; FOOTER_SIZE];
        file.read_exact(&mut footer)?;
        let indexed = &footer[0..8] == INDEX_MAGIC;
        if !indexed && &footer[0..8] != FOOTER_MAGIC {
            continue;
        }
        let payload_offset = u64::from_le_bytes(footer[8..16].try_into().unwrap());
        let payload_len = u64::from_le_bytes(footer[16..24].try_into().unwrap());
        let manifest_offset = u64::from_le_bytes(footer[24..32].try_into().unwrap());
        let manifest_len = u64::from_le_bytes(footer[32..40].try_into().unwrap());

        if payload_offset
            .checked_add(payload_len)
            .map_or(true, |end| end != manifest_offset)
            || manifest_offset
                .checked_add(manifest_len)
                .map_or(true, |end| end != footer_start)
            || manifest_len > 16 * 1024 * 1024
        {
            continue;
        }

        file.seek(SeekFrom::Start(manifest_offset))?;
        let mut manifest_bytes = vec![0u8; manifest_len as usize];
        file.read_exact(&mut manifest_bytes)?;
        if indexed {
            if Sha256::digest(&manifest_bytes)[..24] != footer[40..] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "安装包索引摘要校验失败",
                ));
            }
            let mut decoder = zstd::Decoder::new(&manifest_bytes[..])?;
            decoder.window_log_max(26)?;
            manifest_bytes = crate::package::bounded_read(decoder, 64 * 1024 * 1024)?;
        }
        let manifest: PayloadManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        if indexed {
            manifest
                .index
                .validate(&manifest, payload_len, payload_offset != 0)?;
        }
        return Ok(EmbeddedPayload {
            indexed,
            payload_offset,
            payload_len,
            manifest,
        });
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "embedded AUTO-MAS installer payload footer not found",
    ))
}

/// Bounded file reader that computes SHA-256 of the compressed payload stream on the fly.
pub struct VerifiedPayloadReader {
    reader: BufReader<File>,
    remaining: u64,
    hasher: Sha256,
}

impl VerifiedPayloadReader {
    pub fn open(exe_path: &Path, embedded: &EmbeddedPayload) -> io::Result<Self> {
        Self::range(exe_path, embedded.payload_offset, embedded.payload_len)
    }

    pub(crate) fn range(exe_path: &Path, offset: u64, len: u64) -> io::Result<Self> {
        let mut file = File::open(exe_path)?;
        file.seek(SeekFrom::Start(offset))?;
        Ok(Self {
            reader: BufReader::with_capacity(256 * 1024, file),
            remaining: len,
            hasher: Sha256::new(),
        })
    }

    /// Consume any remaining compressed trailer bytes (e.g. zstd epilogue) and verify SHA-256.
    pub fn finish_and_verify(mut self, expected_sha256: &str) -> io::Result<()> {
        let mut drain = [0u8; 8192];
        while self.remaining > 0 {
            let n = self.read(&mut drain)?;
            if n == 0 {
                break;
            }
        }
        let actual = bytes_to_hex(&self.hasher.finalize());
        if self.remaining != 0 || !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("payload checksum mismatch: expected {expected_sha256}, got {actual}"),
            ));
        }
        Ok(())
    }
}

impl Read for VerifiedPayloadReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max_len = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.reader.read(&mut buf[..max_len])?;
        self.hasher.update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("mas-pe-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Build a minimal valid PE32+ stub with an empty Security DataDirectory[4].
    fn minimal_pe64_stub() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off: u32 = 0x80;
        buf[0x3c..0x40].copy_from_slice(&pe_off.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        // Optional header starts at 0x80 + 24 = 0x98
        buf[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        buf
    }

    /// Simulate SignPath Authenticode signing: optional alignment zero pad + WIN_CERTIFICATE + DataDirectory[4].
    fn simulate_authenticode_sign(exe_path: &Path, pad_bytes: usize) {
        let mut bytes = fs::read(exe_path).unwrap();
        bytes.extend(std::iter::repeat(0u8).take(pad_bytes));
        let cert_offset = bytes.len() as u32;
        let fake_cert = vec![0x30u8; 256];
        let cert_size = fake_cert.len() as u32;
        bytes.extend_from_slice(&fake_cert);
        // Patch PE32+ DataDirectory[4] at opt_offset (0x98) + 112 + 32 = 0x128
        let sec_dir = 0x98 + 112 + 4 * 8;
        bytes[sec_dir..sec_dir + 4].copy_from_slice(&cert_offset.to_le_bytes());
        bytes[sec_dir + 4..sec_dir + 8].copy_from_slice(&cert_size.to_le_bytes());
        fs::write(exe_path, bytes).unwrap();
    }

    #[test]
    fn pack_and_read_unsigned_and_authenticode_signed_pe() {
        let root = make_temp_dir("signed");
        let src = root.join("src");
        fs::create_dir_all(src.join("resources")).unwrap();
        fs::create_dir_all(src.join("config")).unwrap();
        fs::write(src.join("AUTO-MAS.exe"), b"binary-payload-content").unwrap();
        fs::write(src.join("resources/app.asar"), b"asar-data").unwrap();
        // User data folder must be excluded from payload packing
        fs::write(src.join("config/user.yaml"), b"secret: true").unwrap();

        let stub = root.join("stub.exe");
        fs::write(&stub, minimal_pe64_stub()).unwrap();
        let out = root.join("AUTO-MAS-Setup.exe");

        let packed = pack_installer_executable(
            &stub,
            &src,
            &out,
            "v5.10.0-beta.1",
            InstallMode::Full,
            vec![],
            3,
        )
        .unwrap();
        assert_eq!(packed.file_count, 2);
        assert_eq!(packed.version, "v5.10.0-beta.1");

        // 1. Unsigned read
        let unsigned = read_embedded_payload(&out).unwrap();
        assert_eq!(unsigned.manifest, packed);

        // 2. Signed with 5 bytes of 8-byte alignment padding before WIN_CERTIFICATE
        simulate_authenticode_sign(&out, 5);
        let signed = read_embedded_payload(&out).unwrap();
        assert_eq!(signed.manifest, packed);
        assert_eq!(signed.payload_offset, unsigned.payload_offset);
        assert_eq!(signed.payload_len, unsigned.payload_len);

        // 3. Streaming SHA-256 verification succeeds on signed exe
        let reader = VerifiedPayloadReader::open(&out, &signed).unwrap();
        reader
            .finish_and_verify(&signed.manifest.payload_sha256)
            .unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_tampered_payload_sha256_and_supports_incremental_manifest() {
        let root = make_temp_dir("tamper");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("AUTO-MAS.exe"), b"v2-binary").unwrap();
        let stub = root.join("stub.exe");
        fs::write(&stub, minimal_pe64_stub()).unwrap();
        let out = root.join("AUTO-MAS-Setup.exe");

        let packed = pack_installer_executable(
            &stub,
            &src,
            &out,
            "v5.10.0",
            InstallMode::Incremental,
            vec![
                "old-obsolete.dll".to_string(),
                r".\resources\obsolete.dll".to_string(),
            ],
            3,
        )
        .unwrap();
        assert_eq!(packed.install_mode, InstallMode::Incremental);
        assert_eq!(
            packed.delete_files,
            ["old-obsolete.dll", "resources/obsolete.dll"]
        );

        // Flip 1 byte inside payload region
        let mut bytes = fs::read(&out).unwrap();
        bytes[512] ^= 0xff;
        fs::write(&out, bytes).unwrap();

        let embedded = read_embedded_payload(&out).unwrap();
        let reader = VerifiedPayloadReader::open(&out, &embedded).unwrap();
        assert!(reader
            .finish_and_verify(&embedded.manifest.payload_sha256)
            .is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
