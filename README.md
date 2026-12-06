# WattToolkit-Lite

WattToolkit-Lite 是一个使用 Rust 重写 [WattToolkit (Steam++)](https://github.com/BeyondDimension/SteamTools)
**网络加速** 与 **设置** 功能的二次开发项目，仅支持 Windows。

## 下载

从 [Releases](https://github.com/s13mjl/WattToolkit-Lite/releases) 下载最新版本：

| 文件 | 说明 |
|---|---|
| `WattToolkit-Lite-<版本>-win-x64.zip` | **推荐**：主程序 + WinDivert 运行时（DNS 拦截模式需要），解压即用 |
| `wattoolkit-lite.exe` | 仅主程序（若已有 WinDivert.dll 时可单独下载） |

> 仓库不再跟踪编译产物，`dist/` 已加入 `.gitignore`。

## 功能

- **网络加速**（复现原项目逻辑）
  - 四种加速模式：**Hosts 文件**（默认）、**DNS 拦截**（WinDivert）、**PAC 代理**、**系统代理**
  - 本地反向代理：Hosts 模式监听 443 端口，MITM 解密后转发到真实上游（按 SNI 动态签发叶子证书）；DNS 拦截模式同样监听 443，但仅在根证书已被系统信任时本地解密，否则退回裸中继（按 ClientHello 的 SNI 拨号，端到端 TLS）
  - PAC / 系统代理模式：CONNECT 到 TLS 且根证书已被系统信任时同样在本地解密后转发（上游 SNI 可控、按端点回退），否则退回裸 TCP 隧道（`ForwardDestination` 别名仍优先拨号）
  - 系统代理 / PAC 模式：正向代理（CONNECT 隧道 + 绝对 URI 转发），加速域名优先拨号清单 `ipAddress` 配置的上游地址，再按自定义 DNS/DoH 解析
  - 加速项目数据：**Steam 服务**、**Github**（对齐官方客户端的加速清单）
- **证书管理**：生成 / 安装 / 删除 / 查看本地根证书（沿用原项目硬编码名 `SteamTools Certificate`，RSA-2048/SHA-256，有效期 300 天；旧版 ECDSA 根仍可读取）
- **Hosts 管理**：编辑 / 重置 / 打开，使用与原项目一致的 `# Steam++ Start/End` 标记块（并兼容清理旧版 `# WattToolkit-Lite` 块）
- **网络检测**：NAT、DoH 延迟（阿里云 / DNSPod / Google）、IPv6、默认域名连接测试（绿/橙/红 三级）
- **设置**：通用（开机自启、启动时最小化、显示托盘图标、GPU）/ 加速（默认模式、二级代理等）/ 关于
- **系统托盘**：点击窗口关闭按钮隐藏到托盘（加速继续运行），托盘单击 / 双击 / 菜单均可恢复窗口；关闭“显示托盘图标”后关闭窗口将直接退出
- 代理日志、流量统计、加速时长（状态栏）

## 与原项目的差异（按需求裁剪）

| 项目 | 说明 |
|---|---|
| 登录 / 通知消息 | 已去除 |
| 插件设置 / 已安装插件 | 已去除（加速插件始终启用，无开关 UI） |
| Steam 设置 | 已去除 |
| 启动时检查更新 | 已去除（本版本不含更新器） |
| 关于页 | 仅保留：版本号、软件名、图标（原图标更换色调）、许可证、两个链接 |
| 平台 | 仅 Windows |
| 根证书密钥 | RSA 2048 / SHA-256（与原版 `CertGenerator` 一致；旧版本曾用 ECDSA P-256，现有代码仍可读取并用其签发叶子） |
| HTTP 版本 | 客户端到本地 MITM 支持 HTTP/2（ALPN h2，HTTP/1.1 回退）；上游为 HTTP/1.1 —— 原版 `ConnectCallback` 的 `SslClientAuthenticationOptions` 不设置 `ApplicationProtocols`（不发 ALPN），`EnableMultipleHttp2Connections` 实际不生效，上游同为 h1；HTTP/3 未复现（原版也不提供 h3 接入） |
| 加速项目数据 | 优先请求官方 API（匿名），成功即写入本地缓存；随后按修改时间取最新（同刻原版优先）回退本地缓存、原版 `LOCAL_ACCELERATE.json`（只读）与内置清单；登录仍不实现 |
| DNS 拦截驱动 | 缺失 WinDivert 时该模式提示不可用，其余三种模式正常（优雅降级） |
| 界面框架 | 原生 Win32 公共控件 + GDI（原为 Avalonia，上一版为 eframe/egui）；无 GPU / WebView / UI 框架运行时，release 实测工作集约 16 MB、私有内存约 3 MB |
| GPU 设置 | 设置项保留，但原生 GDI 渲染不使用 GPU |
| 程序启动时自动运行加速 | 已实现：登录自启使用计划任务（`-clt c -silence`）；设置开启后，程序启动时自动开始加速。默认关闭 |

## 构建

要求：Rust 工具链（MSVC，已验证 rustc 1.98.0）。

UI 使用原生 Win32 公共控件 + GDI（windows-sys），不依赖 egui/eframe、GPU 或 WebView；exe 图标、应用清单（Common Controls v6 + system DPI）通过 `build.rs` + `app.rc`（embed-resource）在编译期嵌入，无需安装 Windows SDK 的 rc.exe。

release 构建使用 Windows GUI 子系统，启动不会弹出控制台窗口；运行日志写入
`%LOCALAPPDATA%\WattToolkit-Lite\logs\app.log`。

```bat
cargo build --release
```

- 可执行文件：`target\release\wattoolkit-lite.exe`
- 若希望构建产物放到临时目录便于清理，可设置 `CARGO_TARGET_DIR=%TEMP%\WattToolkit-Lite-target`。
- 将 `WinDivert.dll`（及配套 `WinDivert64.sys`）放在 exe 同目录，DNS 拦截模式才可用。
- 程序清单要求管理员权限：双击/`Start-Process` 会触发 UAC；在未提权的终端里直接 `cargo run` 或执行 exe 会得到 `os error 740`，请从提权终端运行或双击后确认 UAC。

## 运行说明

- 应用数据目录：`%LOCALAPPDATA%\WattToolkit-Lite`（设置、证书、缓存、日志）。
- 程序清单为 `requireAdministrator`（与原版 AppHost 一致），启动时会请求管理员权限（UAC）；否则写入系统 hosts 会以 `os error 5（拒绝访问）` 失败。
- **Hosts 模式**需要管理员权限（监听 443 + 修改 hosts 文件）；首次使用需安装证书（右侧面板“安装证书”）。
- **DNS 拦截模式**需要管理员权限 + WinDivert 驱动；驱动缺失时该模式会给出明确提示，其他模式不受影响。
- **系统代理 / PAC 模式**本身只写 HKCU 注册表，但程序整体以管理员身份运行；其 TLS 本地解密同样要求已安装根证书（未安装时自动退回裸隧道，仅在日志中提示 SNI 控制与上游证书校验不可用）。
- 关闭窗口 = 最小化到托盘（加速继续运行）；退出请使用托盘右键菜单的“退出”。

## 关于页链接

- 上游项目：https://github.com/BeyondDimension/SteamTools
- 二次开发：https://github.com/s13mjl/WattToolkit-Lite

## 许可证

GPL-3.0-or-later（与上游一致）。
