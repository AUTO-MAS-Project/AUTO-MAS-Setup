# AUTO-MAS-Setup

AUTO-MAS 的 Windows 安装工具包，包含 Rust 安装引擎、WebView2 安装向导、卸载器、安装器 stub 和载荷打包工具 `mas-pack`。以 [AUTO-MAS #2346](https://github.com/AUTO-MAS-Project/AUTO-MAS/pull/2346) 引入的安装器为基础，沿用 AGPL-3.0-or-later。

## 构建和打包

使用 Windows x64、Rust stable（MSVC）和 Windows SDK。图形向导使用 WebView2 Runtime，现有控制台回退路径也随仓库提供。

```powershell
cargo test --locked
cargo build --locked --release
& .\target\release\mas-pack.exe `
  --stub .\target\release\auto-mas-setup.exe `
  --source C:\path\to\win-unpacked `
  --output AUTO-MAS-Setup.exe --version v5.10.0-beta.1 --mode full
```

`win-unpacked` 由 [AUTO-MAS](https://github.com/AUTO-MAS-Project/AUTO-MAS) 构建，包含 Electron 应用、Runtime 和该版本的插件预置。主仓在打包时通过固定提交 SHA 调用本仓的 Composite Action，并对生成的完整安装包做冒烟测试和签名。Action 接收 `version-tag`、`source-dir`、`output-path`、`install-mode` 和 `zstd-level`，并返回供调用方复用的 `packer` 和 `stub` 路径。

### 复用已验证的工具包

未签名的 Windows x64 验证包可选用 `main` 推送成功后生成的工具包。固定 Action 自身的完整提交 SHA，再从该次 Windows toolkit 运行摘要中复制 `toolkit-revision`、`toolkit-artifact-id` 和 `toolkit-digest`。摘要绑定的是 GitHub 制品外层 ZIP。调用任务需有 `actions: read` 权限。

Action 核对来源仓库、工作流、事件、分支、提交、平台、运行结论和制品摘要。制品过期、读取失败或校验不符时，按 `toolkit-revision` 拉取同一版本源码并运行锁定的测试和构建。两条路径都要重新打包当前应用并由宿主完成安装验证。未指定 `toolkit-revision` 时仍构建 Action 自带的源码。

## MAS 接口

- **初装、升级和卸载**兼容当前调用方传入的 Inno 风格参数，包括 `/SP-`、`/SILENT`、`/VERYSILENT`、`/NOCANCEL`、`/FORCECLOSEAPPLICATIONS`、`/LANG`、`/DIR` 和 `/UNINSTALL`。
- **OTA** 保留 `/INCREMENTAL` 和载荷清单的 `install_mode`、`delete_files` 接口。可通过 `mas-pack --mode incremental` 和可重复传入的 `--delete-file` 生成增量载荷。当前 MAS 桌面端的 OTA 继续下发全量安装包。
- **Runtime 交接**沿用 `/OPERATION_ID=`、`/WAITFOREXIT`、`/HANDOFF_DEFER_LAUNCH`、`/HANDOFF_SKIP_LAUNCH_DEFAULT` 及原有安装锁和状态文件。交接协议见 [AUTO-MAS Runtime 操作文档](https://github.com/AUTO-MAS-Project/AUTO-MAS/blob/dev/docs/runtime-operation-handoff.md)。
- **安装完成**时，带有效操作编号的静默升级（`/SILENT` 或 `/VERYSILENT`）在安装锁释放后由原进程启动新前端，提权子进程只回传启动请求。保留 `/NO_LAUNCH` 和 `/HANDOFF_SKIP_LAUNCH_DEFAULT` 禁用默认启动，普通 `/VERYSILENT` 不启动。启动失败返回退出码 6，尝试将 `stage=launch` 写入安装目录的 `.auto-mas-install-<操作编号>.json`，保留交接记录供手动启动接管。前端业务就绪由 MAS 确认。
- **插件预置**由 MAS 生成并随载荷传入，入口是 `resources/preset/release.json`、`version-plugins.json` 和 `solver-input.json`。Setup 在交接时校验预置和启动入口，覆盖安装保留已有的插件与用户数据。Electron 和 Runtime 继续负责下载、插件求解与候选环境接管。

工具包由本仓的 Windows CI 独立编译和测试。推送组件自己的 `v*` 标签会发布工具包 ZIP 及其 SHA-256。工具包里的 stub 需要先由 `mas-pack` 附加 MAS 载荷，才能作为面向用户的安装程序使用。
