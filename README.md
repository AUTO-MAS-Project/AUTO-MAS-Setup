# AUTO-MAS-Setup

[AUTO-MAS](https://github.com/AUTO-MAS-Project/AUTO-MAS) 的 Windows 安装、卸载和更新工具包。项目基于 [AUTO-MAS #2346](https://github.com/AUTO-MAS-Project/AUTO-MAS/pull/2346)，沿用 AGPL-3.0-or-later。

## 从源码打包

使用 Windows x64、Rust stable（MSVC）和 Windows SDK。下面用同一份 `win-unpacked` 生成初装包、全量更新包、一个增量包和对应清单。示例中的目录和版本号需要换成实际发行版本。

```powershell
cargo test --locked
cargo build --locked --release
$pack = '.\target\release\mas-pack.exe'
$source = '.\win-unpacked'
$version = 'v5.10.0'
& $pack --stub .\target\release\auto-mas-setup.exe --updater .\target\release\auto-mas-updater.exe --source $source --output AUTO-MAS-Setup.exe --version $version
& $pack --source $source --version $version --output full.maspkg
& $pack --source $source --version $version --base .\previous --base-version v5.9.0 --patch-algo zstd --diff-min-size 65536 --diff-max-ratio 0.50 --output delta.maspkg
& $pack --update-manifest "AUTO-MAS-Update-Manifest-$version-x64.json" --version $version --min-updater-version v0.1.1 --full full.maspkg --delta delta.maspkg
```

- `win-unpacked` 含 Electron、Runtime 和插件预置。初装时由 `--updater` 单独提供常驻的 `updater/auto-mas-updater.exe`。正式包须使用已签名的 Updater。过渡期仍使用不支持安装互斥的旧 Runtime 时，可用 `--without-updater`（Action 传 `bundle-updater: false`）仅发行完整安装器。独立载荷不包含常驻更新器、运行状态或用户配置。
- 新包使用 AMASPK02 分块索引，按内容去重并行压缩。安装时按存储介质调节并发，跳过本地相同的文件。仍可读取 AMASPK01 安装包。旧的 `--mode incremental` 和 `--delete-file` 接口保留。
- `--base` 指向上一版解包目录，可用 `& $pack --extract full.maspkg --output .\previous` 从该版全量载荷还原到新目录。每个基线单独打包，清单接受零到两个不同基线的 `--delta`。保留旧版文件和删除项，变更文件按大小和压缩收益决定是否使用 Zstd 字典差分。
- 可在初装打包时传 `--bundle-bootstrap <目录>`。安装成功后写入 `runtime/bootstrap-cache/`，最后发布 `.ready`。按 Runtime 固定版本放入 `uv/uv-x86_64-pc-windows-msvc.zip`、`python/<日期>/cpython-3.12.13+<日期>-x86_64-pc-windows-msvc-install_only_stripped.tar.gz` 和 `wheels/*.whl`。Runtime 只读复用通过校验的文件，缓存不可用时照常联网。

## 安装和修复

- 支持 `/SP-`、`/SILENT`、`/VERYSILENT`、`/NOCANCEL`、`/FORCECLOSEAPPLICATIONS`、`/LANG`、`/DIR`、`/INCREMENTAL` 和 `/UNINSTALL`。用同版本完整安装包加 `/REPAIR` 修复缺失或损坏的文件。预检磁盘空间和运行库，交互模式提供 VC++、WebView2 官方安装指引。
- 首次安装可选择旧便携 ZIP **解压后的目录**，或传 `/IMPORT_PORTABLE=<目录>`，导入 `config`、`data` 和 `plugins`。导入拒绝链接、嵌套安装目录和已有同名数据目录。提权向导可打开 Windows 安全中心，由用户自行管理排除项。
- 交接沿用 `/OPERATION_ID=`、`/WAITFOREXIT`、`/HANDOFF_DEFER_LAUNCH` 和 `/HANDOFF_SKIP_LAUNCH_DEFAULT`。带有效操作编号的静默升级默认在释放安装锁后由原进程启动前端，`/NO_LAUNCH` 或 `/HANDOFF_SKIP_LAUNCH_DEFAULT` 可禁用。普通 `/VERYSILENT` 不启动。启动失败保留交接记录供手动启动接管。
- 诊断日志位于 `%LOCALAPPDATA%\AUTO-MAS-Setup\logs\`，只写时间、阶段和退出码。单文件 1 MiB 后轮转，保留前一份。

| 退出码 | 含义 | 退出码 | 含义 |
| --- | --- | --- | --- |
| 0 | 成功 | 1 | 通用失败 |
| 2 | 操作互斥或取消 | 5 | 提权被拒 |
| 6 | 前端启动失败 | 10 | 请求原进程启动 |
| 11 | 基线不匹配 | 12 | 等待旧进程超时 |
| 13 | 空间不足 | 14 | 完整性校验失败 |
| 15 | 缺少必要运行库 | | |

## 主程序交接与发版

主程序检查 `minUpdaterVersion`，验证更新器发布者、版本和摘要，按需独立替换更新器。主程序和 Runtime 建立[操作记录](https://github.com/AUTO-MAS-Project/AUTO-MAS/blob/dev/docs/runtime-operation-handoff.md)，再调用 `/UPDATE /TARGET=<目标版本> /DIR=<安装根> /OPERATION_ID=<编号>`。Updater 取得安装锁并核对操作记录中的版本和摘要，只读访问 `active.json`。基线不匹配或增量不可用时转全量，下载支持续传并核对完整文件 SHA-256。

来源、渠道、代理和 Mirror 酱 CDK 取自 MAS 配置。查询更新不传 CDK，仅在请求 Mirror 酱下载地址时鉴权。不得把 CDK 放入命令行。独立 OTA 资源开通后才给清单传 `--mirror-rid`，沿用旧安装包的资源名会被拒绝。未配置时可走 GitHub 和 CNB。

主仓按提交 SHA 固定本仓的 Composite Action。传入 `version-tag`、`source-dir`、`output-path` 和可选的 `install-mode`、`zstd-level`、`updater-path`、`bootstrap-dir`，可复用输出的 `packer`、`stub` 和 `updater` 路径。

组件的稳定标签 `vX.Y.Z` 决定 Updater 的 PE 版本。发版前配置 SignPath 的 `AUTO_MAA` 项目、`AUTO-MAS_Updater` 签名配置（见 `.signpath/updater.xml`）、`SIGNPATH_API_TOKEN` 和 `RUNTIME_SIGNING_CERTIFICATE_THUMBPRINT`。工作流验签后发布工具包 ZIP、独立 Updater、`updater.json` 和 `SHA256SUMS.txt`。使用预编译工具包时固定标签与已复核的 SHA-256，校验失败应停止打包。
