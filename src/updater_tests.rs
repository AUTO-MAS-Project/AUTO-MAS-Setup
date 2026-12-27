use super::*;
use crate::package::{pack, PackOptions};
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;

const ID: &str = "01K9T1S000B2C3D4E5F6G7H8J9";

fn source(dir: &Path, target: &str, exe: &[u8]) {
    fs::create_dir_all(dir.join("resources/preset")).unwrap();
    let mut hashes = serde_json::Map::new();
    for (name, bytes) in [
        ("AUTO-MAS.exe", exe),
        ("resources/auto-mas-runtime.exe", b"runtime".as_slice()),
        ("resources/preset/version-plugins.json", b"{}"),
        ("resources/preset/solver-input.json", b"{}"),
    ] {
        fs::write(dir.join(name), bytes).unwrap();
        hashes.insert(
            name.to_owned(),
            json!(format!("{:x}", Sha256::digest(bytes))),
        );
    }
    fs::write(dir.join("resources/preset/release.json"),json!({
        "schemaVersion":1,"appVersion":target,"platform":"win32-x64","sdkVersion":"2","pythonVersion":"3.12.13","sha256":hashes
    }).to_string()).unwrap();
}

#[test]
fn dictionary_delta_and_resumed_full_repair_keep_the_handoff_read_only() {
    for (drift, remove_runtime) in [(false, false), (true, false), (true, true)] {
        let temp = std::env::temp_dir().join(format!(
            "mas-ota-{}-{drift}-{remove_runtime}",
            std::process::id()
        ));
        fs::create_dir(&temp).unwrap();
        let root = temp.join("app");
        let old = temp.join("old");
        let new = temp.join("new");
        let mut exe: Vec<_> = (0..4096u32)
            .flat_map(|n| Sha256::digest(n.to_le_bytes()))
            .collect();
        for dir in [&old, &root] {
            source(dir, "v1.0.0", &exe);
            fs::write(dir.join("obsolete.dll"), b"previous").unwrap();
        }
        exe[100] ^= 1;
        source(&new, "v2.0.0", &exe);
        if drift && !remove_runtime {
            fs::write(root.join("AUTO-MAS.exe"), b"damaged").unwrap()
        }
        let full = temp.join("full.maspkg");
        let delta = temp.join("delta.maspkg");
        let manifest = temp.join("manifest.json");
        let mut options = PackOptions {
            source: new,
            version: "v2.0.0".into(),
            output: full.clone(),
            level: 3,
            ..Default::default()
        };
        let index = pack(&options).unwrap().index;
        assert!(index.blobs.len() < index.files.len());
        options.base = Some(old);
        options.base_version = Some("v1.0.0".into());
        options.output = delta.clone();
        let patched = pack(&options).unwrap();
        assert_eq!(patched.index.patches[0].base_path, "AUTO-MAS.exe");
        assert!(delta.metadata().unwrap().len() < full.metadata().unwrap().len() / 2);
        write_manifest(
            &manifest,
            "v2.0.0".into(),
            "v0.1.1".into(),
            &full,
            std::slice::from_ref(&delta),
            Some("OTA_Test".into()),
        )
        .unwrap();
        let updater = root.join("updater/auto-mas-updater.exe");
        let native = format!("runtime-state/operations/{ID}/native.uv.lock");
        let venv = format!("runtime/candidates/{ID}/venv");
        for dir in [
            "config",
            "updater",
            ".mas-install-download",
            &venv,
            &format!("runtime-state/operations/{ID}"),
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join(".auto-mas-version"), "v1.0.0\nlegacy").unwrap();
        fs::write(&updater, b"updater").unwrap();
        fs::write(root.join(&native), b"lock").unwrap();
        fs::write(
            root.join("config/setting.yaml"),
            "Update:\n  Source: MirrorChyan\n  MirrorChyanCDK: FAKE-ONLY\n  Channel: stable\n",
        )
        .unwrap();
        let record = root.join("runtime-state/operations/active.json");
        let original=json!({
            "schemaVersion":1,"handoffProtocol":1,"kind":"full_upgrade","operationId":ID,
            "stage":"handoff_pending","status":"waiting_handoff",
            "target":{"appVersion":"v2.0.0","originAppVersion":"v1.0.0","sdkVersion":"2","platform":"win32-x64","pythonVersion":"3.12.13"},
            "baseline":{"appVersion":"v1.0.0"},
            "processHandoff":{"oldBackend":{"exitReason":"update_restart","exitedAt":"2026-12-01T00:00:00Z"}},
            "lock":{"path":native,"preservedVerbatim":true,"sizeBytes":4,"sha256":package::hash_file(&root.join(&native)).unwrap()},
            "candidate":{"venvDir":venv,"candidateDigest":format!("sha256:{}","a".repeat(64)),
                "installerSha256":format!("sha256:{}",package::hash_file(&updater).unwrap()),
                "updateManifestSha256":format!("sha256:{}",package::hash_file(&manifest).unwrap())}
        }).to_string();
        fs::write(&record, &original).unwrap();
        let prefix = fs::read(&full).unwrap();
        let partial = root.join(format!(
            ".mas-install-download/{}.part",
            package::hash_file(&full).unwrap()
        ));
        if drift {
            fs::write(&partial, &prefix[..12]).unwrap()
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let service = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let until = Instant::now() + Duration::from_secs(15);
            while requests.len() < if drift { 6 } else { 4 } {
                if Instant::now() >= until {
                    break;
                }
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut header = String::new();
                loop {
                    let n = reader.read_line(&mut header).unwrap();
                    if n <= 2 {
                        break;
                    }
                }
                let line = header.lines().next().unwrap();
                let mut status = "200 OK";
                let mut extra = String::new();
                let bytes = if line.contains("/AUTO_MAS/") {
                    br#"{"code":0,"data":{"version_name":"v2.0.0"}}"#.to_vec()
                } else if line.contains("/OTA_Test/") {
                    br#"{"code":7001,"msg":"do not log cdk=FAKE-ONLY"}"#.to_vec()
                } else if drift && line.contains("/cnb/") && line.contains(".json ") {
                    b"stale manifest".to_vec()
                } else if line.contains(".json ") {
                    fs::read(&manifest).unwrap()
                } else if line.contains("/delta.maspkg ") {
                    fs::read(&delta).unwrap()
                } else {
                    status = "206 Partial Content";
                    extra = format!(
                        "Content-Range: bytes 12-{}/{}\r\n",
                        prefix.len() - 1,
                        prefix.len()
                    );
                    prefix[12..].to_vec()
                };
                requests.push(header);
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n",
                    bytes.len()
                )
                .unwrap();
                stream.write_all(&bytes).unwrap();
            }
            requests
        });
        let req = InstallRequest {
            operation_id: Some(ID.into()),
            install_dir: root.clone(),
            create_desktop_icon: false,
            create_start_menu: false,
            wait_for_exit: true,
            register_uninstall: false,
            install_mode: InstallMode::Full,
        };
        let cli = CliOptions::parse([
            "/UPDATE",
            "/TARGET=v2.0.0",
            &format!("/OPERATION_ID={ID}"),
            &format!("/DIR={}", root.display()),
            "/SILENT",
        ]);
        let mut last = 0.0;
        let mut removed = false;
        let result = update(
            &updater,
            &cli,
            &req,
            &AtomicBool::new(false),
            |e| {
                if let InstallEvent::Progress {
                    percent,
                    install_mode,
                    ..
                } = e
                {
                    if remove_runtime
                        && !removed
                        && install_mode == InstallMode::Incremental
                        && (47.75..93.4).contains(&percent)
                    {
                        fs::remove_file(root.join("resources/auto-mas-runtime.exe")).unwrap();
                        removed = true;
                    }
                    assert!(percent >= last);
                    last = percent
                }
            },
            &Sources {
                github: &addr,
                mirror: &addr,
                cnb: &format!("{addr}/cnb"),
            },
        )
        .unwrap();
        let requests = service.join().unwrap();
        let auth = if drift { 3 } else { 2 };
        assert!(requests[1].contains("/cnb/"));
        assert_eq!(requests.len(), if drift { 6 } else { 4 });
        for (i, h) in requests.iter().enumerate() {
            assert_eq!(h.contains("cdk="), i == auth);
            assert_eq!(h.contains("FAKE-ONLY"), i == auth);
        }
        assert!(requests[0].contains("/AUTO_MAS/latest?"));
        assert!(requests[auth].contains("/OTA_Test/latest?"));
        assert!(requests[auth + 1].contains("delta.maspkg"));
        if drift {
            assert!(requests[auth + 2]
                .to_lowercase()
                .contains("range: bytes=12-"));
            assert!(!partial.exists());
            assert_eq!(result.install_mode, InstallMode::Full);
        } else {
            assert!(!root.join("obsolete.dll").exists());
            assert_eq!(result.install_mode, InstallMode::Incremental);
        }
        assert_eq!(removed, remove_runtime);
        assert_eq!(
            fs::read(root.join("resources/auto-mas-runtime.exe")).unwrap(),
            b"runtime"
        );
        assert_eq!(last, 100.0);
        assert_eq!(fs::read(root.join("AUTO-MAS.exe")).unwrap(), exe);
        assert_eq!(fs::read_to_string(record).unwrap(), original);
        assert_eq!(fs::read(&updater).unwrap(), b"updater");
        assert!(!root.join(".auto-mas-installing").exists());
        engine::lock_install_directory(&root).unwrap();
        fs::remove_dir_all(temp).unwrap()
    }
}

#[test]
fn cancellation_releases_stalled_requests_and_partial_file() {
    use std::io::Read;
    for headers in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let sources = Sources {
            github: &origin,
            mirror: &origin,
            cnb: &origin,
        };
        let cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let signal = cancelled.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut header = String::new();
            while reader.read_line(&mut header).unwrap() > 2 {}
            if headers {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc")
                    .unwrap();
            } else {
                signal.store(true, Ordering::Relaxed);
            }
            // 不再发送数据，只等待客户端主动断开。
            let closed = stream.read(&mut [0]);
            assert!(
                !matches!(closed,Err(ref e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
            );
        });
        let client = client(&Settings::default(), true, &sources, &cancelled).unwrap();
        let path =
            std::env::temp_dir().join(format!("mas-cancel-{}-{headers}.part", std::process::id()));
        let mut out = File::create_new(&path).unwrap();
        let asset = Asset {
            asset: "test.maspkg".into(),
            size: 6,
            sha256: String::new(),
            from_version: None,
        };
        let result = download(
            &client,
            Url::parse(&origin).unwrap(),
            &asset,
            &mut out,
            &cancelled,
            |_| cancelled.store(true, Ordering::Relaxed),
        );
        assert_eq!(result, Err("cancelled"));
        drop(out);
        drop(client);
        let partial = fs::read(&path).unwrap();
        assert_eq!(partial, if headers { b"abc".as_slice() } else { &[] });
        fs::remove_file(&path).unwrap();
        server.join().unwrap();
    }
}
