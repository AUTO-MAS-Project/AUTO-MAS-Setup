use std::{path::PathBuf, process::ExitCode};

use auto_mas_installer::{
    cli::InstallMode,
    package::{self, PackOptions},
    updater,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mas-pack: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut opt = PackOptions {
        level: 15,
        ..Default::default()
    };
    let (mut manifest, mut extract, mut full) = (None, None, None);
    let mut deltas = Vec::new();
    let mut minimum = None;
    let mut rid = None;
    let mut bundle_updater = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--without-updater" {
            bundle_updater = false;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("缺少参数值 {arg}"))?;
        match arg.as_str() {
            "--stub" => opt.stub = Some(value.into()),
            "--updater" => opt.updater = Some(value.into()),
            "--bundle-bootstrap" => opt.bootstrap = Some(value.into()),
            "--source" => opt.source = value.into(),
            "--output" => opt.output = value.into(),
            "--version" => opt.version = value,
            "--mode" => {
                opt.mode = match value.as_str() {
                    "full" => InstallMode::Full,
                    "incremental" => InstallMode::Incremental,
                    _ => return Err("无效的打包模式".into()),
                }
            }
            "--zstd-level" => opt.level = value.parse::<i32>()?.clamp(1, 22),
            "--delete-file" => opt.delete_files.push(value),
            "--base" => opt.base = Some(value.into()),
            "--base-version" => opt.base_version = Some(value),
            "--patch-algo" if value == "zstd" => (),
            "--diff-min-size" => opt.diff_min_size = Some(value.parse()?),
            "--diff-max-ratio" => opt.diff_max_ratio = Some(value.parse()?),
            "--extract" => extract = Some(PathBuf::from(value)),
            "--update-manifest" => manifest = Some(PathBuf::from(value)),
            "--full" => full = Some(PathBuf::from(value)),
            "--delta" => deltas.push(PathBuf::from(value)),
            "--min-updater-version" => minimum = Some(value),
            "--mirror-rid" => rid = Some(value),
            _ => return Err(format!("未知参数 {arg}").into()),
        }
    }
    if let Some(input) = extract {
        if opt.output.as_os_str().is_empty() {
            return Err("需要 --output <新目录>".into());
        }
        package::extract_full(&input, &opt.output)?;
        return Ok(());
    }
    if opt.version.is_empty() {
        return Err("需要 --version vX.Y.Z".into());
    }
    if let Some(path) = manifest {
        updater::write_manifest(
            &path,
            opt.version,
            minimum.ok_or("需要 --min-updater-version")?,
            &full.ok_or("需要 --full")?,
            &deltas,
            rid,
        )?;
        return Ok(());
    }
    if opt.source.as_os_str().is_empty() || opt.output.as_os_str().is_empty() {
        return Err("需要 --source <目录> --output <安装包或 .maspkg>".into());
    }
    if !bundle_updater
        && (opt.updater.is_some() || opt.stub.is_none() || opt.mode != InstallMode::Full)
    {
        return Err("--without-updater 只适用于不带 --updater 的完整安装包".into());
    }
    if bundle_updater
        && opt.mode == InstallMode::Full
        && opt.base.is_none()
        && opt.updater.is_none()
    {
        if let Some(stub) = &opt.stub {
            let sibling = stub.with_file_name("auto-mas-updater.exe");
            // 旧版调用方只有一个无载荷 stub，它同样含 /UPDATE 入口。
            opt.updater = Some(if sibling.is_file() {
                sibling
            } else {
                stub.clone()
            });
        }
    }
    let data = package::pack(&opt)?;
    println!(
        "Packed {} ({:?}), {} files, {} bytes",
        opt.output.display(),
        data.install_mode,
        data.file_count,
        opt.output.metadata()?.len()
    );
    Ok(())
}
