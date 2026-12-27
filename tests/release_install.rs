//! Exercise the actual packer and setup stub without registering an uninstall entry
//! or launching the installed app. The payload is a fixture, not a signed release.
use auto_mas_installer::{
    cli::InstallMode,
    engine::{run_install, InstallRequest},
    pe_payload::read_embedded_payload,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command, sync::atomic::AtomicBool};

fn pack(base: &Path, version: &str, damaged: Option<&str>) -> std::path::PathBuf {
    let src = base.join("payload");
    let setup = base.join("setup.exe");
    fs::create_dir_all(src.join("resources/preset")).unwrap();
    let mut hashes = serde_json::Map::new();
    for path in [
        "AUTO-MAS.exe",
        "resources/auto-mas-runtime.exe",
        "resources/preset/version-plugins.json",
        "resources/preset/solver-input.json",
    ] {
        let data = format!("{version}/{path}");
        fs::write(src.join(path), &data).unwrap();
        hashes.insert(
            path.to_owned(),
            json!(format!("{:x}", Sha256::digest(data))),
        );
    }
    fs::write(src.join("resources/preset/release.json"), json!({
        "schemaVersion":1,"platform":"win32-x64","appVersion":version,"sdkVersion":&version[1..],
        "pythonVersion":"3.12.13","sourceCommit":"a".repeat(40),"sha256":hashes,
    }).to_string()).unwrap();
    if let Some(name) = damaged {
        fs::write(src.join(name), "wrong").unwrap();
    }
    assert!(Command::new(env!("CARGO_BIN_EXE_mas-pack"))
        .args(["--stub", env!("CARGO_BIN_EXE_auto-mas-setup"), "--source"])
        .arg(src)
        .arg("--updater")
        .arg(base.join("updater.exe"))
        .arg("--output")
        .arg(&setup)
        .args(["--version", version, "--zstd-level", "1"])
        .status()
        .unwrap()
        .success());
    setup
}

#[test]
fn packed_install_checks_versions_integrity_and_recovers_in_place() {
    let root = std::env::temp_dir().join(format!("mas-real-pack-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dir = root.join("app");
    fs::write(root.join("updater.exe"), b"resident").unwrap();
    let request = InstallRequest {
        operation_id: None,
        install_dir: dir.clone(),
        create_desktop_icon: false,
        create_start_menu: false,
        wait_for_exit: false,
        register_uninstall: false,
        install_mode: InstallMode::Full,
    };
    let apply = |version, damaged| {
        let exe = pack(&root, version, damaged);
        let payload = read_embedded_payload(&exe).unwrap();
        run_install(&exe, &payload, &request, &AtomicBool::new(false), |_| {})
    };
    assert!(!apply("v1.0.0", None).unwrap().upgraded);
    assert_eq!(
        fs::read(dir.join("updater/auto-mas-updater.exe")).unwrap(),
        b"resident"
    );
    fs::write(root.join("updater.exe"), b"other").unwrap();
    for file in [
        "config/profile",
        "plugins/a",
        "runtime-state/operations/active.json",
        "runtime/candidates/id/venv/file",
    ] {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "preserved").unwrap();
    }
    assert!(apply("v1.0.0", None).unwrap_err().contains("已装版本"));
    assert!(apply("v0.9.0", None).is_err());
    // 可执行文件在安装时核验，不能等启动时拿随包摘要检查已经自更新的 Runtime。
    for name in [
        "AUTO-MAS.exe",
        "resources/auto-mas-runtime.exe",
        "resources/preset/solver-input.json",
    ] {
        let error = apply("v2.0.0", Some(name)).unwrap_err();
        assert!(
            error.contains("校验失败") && error.contains(name),
            "{error}"
        );
        assert_eq!(
            fs::read_to_string(dir.join(name)).unwrap(),
            format!("v1.0.0/{name}")
        );
    }
    assert!(apply("v2.0.0", None).unwrap().upgraded);
    let marker = dir.join(".auto-mas-installing");
    fs::write(&marker, "v2.0.0").unwrap();
    assert!(apply("v1.0.0", None).is_err());
    assert!(marker.exists());
    apply("v2.0.0", None).unwrap();
    assert!(!marker.exists());
    // 中断时版本文件可能还没写入。仍须拒绝旧包，并允许同版修复。
    fs::remove_file(dir.join(".auto-mas-version")).unwrap();
    fs::write(&marker, "v2.0.0").unwrap();
    assert!(apply("v1.0.0", None)
        .unwrap_err()
        .contains("未完成安装目标"));
    assert_eq!(fs::read_to_string(&marker).unwrap(), "v2.0.0");
    apply("v2.0.0", None).unwrap();
    assert!(!marker.exists());
    assert!(dir.join(".auto-mas-version").is_file());
    for file in [
        "config/profile",
        "plugins/a",
        "runtime-state/operations/active.json",
        "runtime/candidates/id/venv/file",
    ] {
        assert_eq!(fs::read_to_string(dir.join(file)).unwrap(), "preserved");
    }
    assert_eq!(
        fs::read(dir.join("updater/auto-mas-updater.exe")).unwrap(),
        b"resident"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn repair_skips_intact_chunks_and_preserves_imported_data_and_bootstrap() {
    use auto_mas_installer::{
        cli::CliOptions,
        package::{pack, PackOptions},
        updater,
    };
    let root = std::env::temp_dir().join(format!("mas-repair-{}", std::process::id()));
    let src = root.join("src");
    let old = root.join("portable");
    let cache = root.join("bootstrap");
    let target = root.join("installed");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(old.join("config")).unwrap();
    fs::create_dir_all(cache.join("wheels")).unwrap();
    fs::write(old.join("AUTO-MAS.exe"), b"old").unwrap();
    let original = old.join("config/profile");
    fs::write(&original, b"user").unwrap();
    let mut readonly = original.metadata().unwrap().permissions();
    readonly.set_readonly(true);
    fs::set_permissions(&original, readonly).unwrap();
    fs::write(cache.join("wheels/test.whl"), b"offline").unwrap();
    fs::write(src.join("AUTO-MAS.exe"), vec![3u8; 2 << 20]).unwrap();
    fs::write(src.join("resource.bin"), b"new").unwrap();
    let setup = root.join("setup.exe");
    let stub = root.join("stub");
    fs::write(&stub, b"stub").unwrap();
    let opt = PackOptions {
        stub: Some(stub),
        source: src,
        output: setup.clone(),
        version: "v2.0.0".into(),
        bootstrap: Some(cache),
        level: 1,
        ..Default::default()
    };
    pack(&opt).unwrap();
    let req = InstallRequest {
        operation_id: None,
        install_dir: target.clone(),
        create_desktop_icon: false,
        create_start_menu: false,
        wait_for_exit: false,
        register_uninstall: false,
        install_mode: InstallMode::Full,
    };
    let apply = |opts: &CliOptions| {
        updater::run(
            &setup,
            Some(&read_embedded_payload(&setup).unwrap()),
            opts,
            &req,
            &AtomicBool::new(false),
            |_| {},
        )
    };
    let import = CliOptions {
        portable: Some(old),
        ..Default::default()
    };
    let cancelled = AtomicBool::new(false);
    let result = updater::run(
        &setup,
        Some(&read_embedded_payload(&setup).unwrap()),
        &import,
        &req,
        &cancelled,
        |event| {
            if let auto_mas_installer::engine::InstallEvent::Progress { percent, .. } = event {
                if percent >= 95.0 {
                    assert!(target.join("config/profile").is_file());
                    cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        },
    );
    assert_eq!(result.unwrap_err(), "cancelled");
    assert!(!target.join("config").exists());
    apply(&import).unwrap();
    assert!(original.metadata().unwrap().permissions().readonly());
    assert!(!target
        .join("config/profile")
        .metadata()
        .unwrap()
        .permissions()
        .readonly());
    assert!(!target.join("runtime-state").exists());
    assert!(target.join("runtime/bootstrap-cache/.ready").is_file());
    let wheel = target.join("runtime/bootstrap-cache/wheels/test.whl");
    assert!(wheel.metadata().unwrap().permissions().readonly());
    // 校验后旧进程退出前有普通依赖被移走，不能再报告安装成功或提交新版本。
    let repair = CliOptions::parse(["/REPAIR"]);
    let change = updater::run(
        &setup,
        Some(&read_embedded_payload(&setup).unwrap()),
        &repair,
        &req,
        &AtomicBool::new(false),
        |event| {
            if let auto_mas_installer::engine::InstallEvent::Progress { percent, .. } = event {
                if percent == 89.0 {
                    fs::remove_file(target.join("resource.bin")).unwrap();
                }
            }
        },
    );
    assert!(change.unwrap_err().starts_with("[11]"));
    assert!(!target.join(".auto-mas-installing").exists());
    fs::write(target.join("resource.bin"), b"bad").unwrap();
    // 坏掉的载荷块不能被读取，但相同已装文件仍须通过 SHA-256 复核。
    let pkg = read_embedded_payload(&setup).unwrap();
    let idx = &pkg.manifest.index;
    let entry = idx.files.iter().find(|e| e.path == "AUTO-MAS.exe").unwrap();
    let offset = idx.chunks[idx.blobs[entry.blob_id].chunk.unwrap()].offset + pkg.payload_offset;
    let mut bytes = fs::read(&setup).unwrap();
    bytes[offset as usize] ^= 1;
    fs::write(&setup, bytes).unwrap();
    apply(&repair).unwrap();
    assert_eq!(fs::read(target.join("resource.bin")).unwrap(), b"new");
    assert_eq!(fs::read(target.join("config/profile")).unwrap(), b"user");
    assert_eq!(fs::read(wheel).unwrap(), b"offline");
    fs::write(target.join("AUTO-MAS.exe"), b"needs write").unwrap();
    assert!(apply(&repair).is_err());
    assert_eq!(
        fs::read(target.join("AUTO-MAS.exe")).unwrap(),
        b"needs write"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_single_stream_installer_remains_readable() {
    use auto_mas_installer::pe_payload::{FOOTER_MAGIC, FOOTER_SIZE};
    let root = std::env::temp_dir().join(format!("mas-v1-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let setup = root.join("setup.exe");
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(3);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, "AUTO-MAS.exe", b"old".as_slice())
        .unwrap();
    let payload = zstd::encode_all(tar.into_inner().unwrap().as_slice(), 1).unwrap();
    let index=json!({"version":"v1.0.0","file_count":1,"total_bytes":3,"weighted_total_bytes":3,"payload_sha256":format!("{:x}",Sha256::digest(&payload))}).to_string();
    let mut footer = [0u8; FOOTER_SIZE];
    footer[..8].copy_from_slice(FOOTER_MAGIC);
    for (part, v) in
        footer[8..40]
            .chunks_exact_mut(8)
            .zip([4, payload.len(), 4 + payload.len(), index.len()])
    {
        part.copy_from_slice(&(v as u64).to_le_bytes());
    }
    fs::write(
        &setup,
        [b"stub".as_slice(), &payload, index.as_bytes(), &footer].concat(),
    )
    .unwrap();
    let pkg = read_embedded_payload(&setup).unwrap();
    let target = root.join("app");
    let req = InstallRequest {
        operation_id: None,
        install_dir: target.clone(),
        create_desktop_icon: false,
        create_start_menu: false,
        wait_for_exit: false,
        register_uninstall: false,
        install_mode: InstallMode::Full,
    };
    run_install(&setup, &pkg, &req, &AtomicBool::new(false), |_| {}).unwrap();
    assert_eq!(fs::read(target.join("AUTO-MAS.exe")).unwrap(), b"old");
    fs::remove_dir_all(root).unwrap()
}
