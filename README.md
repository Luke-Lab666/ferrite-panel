<p align="center">
  <img src="docs/images/banner.png" width="100%" alt="Ferrite · 家庭网络与软路由管理面板 · Debian 13 · amd64 / arm64">
</p>

<p align="center">
  <a href="#一键安装"><strong>一键安装</strong></a>　·　
  <a href="#面板预览">面板预览</a>　·　
  <a href="docs/guide.md">使用指南</a>　·　
  <a href="docs/handbook.md">升级与救援</a>　·　
  <a href="LICENSE">个人使用许可</a>
</p>

# Ferrite

在浏览器里查看家庭网络的实时流量、在线设备和网关负载，管理拨号、防火墙、DNS、共享与容器。支持桌面和手机，管理面板运行在自己的 Debian 主机上。

**安装后默认不接管网络。** 先保存草稿，预览系统配置差异，再决定是否应用。需要确认的网络变更超时后会尝试回滚。

原版与设计参考为 [liuzhuohua/drouter](https://github.com/liuzhuohua/drouter)（[MIT](docs/licenses/drouter-MIT.txt)）。Ferrite 独立维护，自有内容仅限[个人非商业使用](LICENSE)。

## 一键安装

**预览版 0.1.0** · Debian 13 · systemd · amd64 / arm64

在准备安装的主机上执行。需要 Bash、curl、系统 CA 证书和管理员权限。安装前请备份配置，保留独立管理通道。

```bash
curl -qfsSL --proto '=https' -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repositories/1502678061/contents/install.sh | sudo bash
```

已登录 root 时可将末尾的 `sudo bash` 改为 `bash`。此命令会以管理员权限运行[安装脚本](install.sh)，按需从 APT 安装依赖，并启动 Ferrite。脚本会校验预览包的固定 SHA-256。预览包没有生产签名，建议先核对脚本来源。

<details>
<summary><strong>先检查再安装，或使用离线包</strong></summary>

在新的私人目录中运行以下命令。第一步保存脚本，第二步核对脚本摘要，第三步执行预检。预检会下载临时文件，退出时清理，不安装软件或启动服务。

```bash
curl -qfsSL --proto '=https' -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repositories/1502678061/contents/install.sh -o install.sh &&
echo '46e776ba164e95f8a7215b1101070e2300459c4f5a7b7c513c2beb867b669817  install.sh' | sha256sum -c - && sudo bash install.sh --check
```

核对无误后运行 `sudo bash install.sh`。已有安装、保留配置或数据时，入口会停止。换版请参阅[升级说明](docs/deploy.md#升级)。

| 目标架构 | 预览版安装包 | SHA-256 |
| --- | --- | --- |
| amd64 | [下载](../../releases/download/preview-0.1.0/ferrite-0.1.0-amd64.tar.gz) | `85c4086d12c3f794775c6e4f6074b15d7462acfa612a6b0b7843ef21537c3a74` |
| arm64 | [下载](../../releases/download/preview-0.1.0/ferrite-0.1.0-arm64.tar.gz) | `e74ff7db39ef06553cb0c662443eee6e2eb20b45f6d3880fcefbe7a7145e297d` |

校验下载文件后，按[手动安装](docs/handbook.md#手动安装)操作。首次安装前应从可信渠道独立核实摘要。

</details>

### 首次登录

1. 在管理电脑上建立 SSH 隧道，将 `user@host` 换成安装主机的 SSH 账号和地址。

   ```bash
   ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 user@host
   ```

2. 保持隧道打开，在浏览器访问 [http://127.0.0.1:18080](http://127.0.0.1:18080/)。新装默认只监听主机回环地址。
3. 使用 `admin` 登录。初始密码仅在安装主机的可信终端查看，文件为 `/var/lib/ferrite/panel/initial-password`。首次登录后修改密码并妥善保存恢复码。

## 面板预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="Ferrite 网络总览，包含实时流量、主网关负载、接口与连接状态" width="100%">
</picture>

[浅色预览](docs/images/overview-light.png) · [深色预览](docs/images/overview-dark.png)　截图使用模拟数据。

## 可以做什么

| 模块 | 主要功能 |
| --- | --- |
| [网络](docs/guide.md#wan-配置) | PPPoE、DHCP、静态地址、IPv6 前缀委派、访客网络与策略路由 |
| [设备与流量](docs/guide.md#流量与连接) | 设备识别、别名、用量、限速、配额、访问时段与 CAKE |
| [服务与安全](docs/guide.md#登录与账号) | 防火墙、DNS、DDNS、HTTPS、Passkey、只读账号、Tailscale 与 Bark |
| [存储与应用](docs/guide.md#数据卷与共享) | SMART、已有数据卷、Samba、Time Machine、Docker 与 Compose |
| [系统运维](docs/guide.md#系统运维) | 服务状态、日志、配置备份、诊断、签名升级与回滚 |

[兼容矩阵](docs/compatibility.md) · [部署与回滚](docs/deploy.md) · [权限与账号](docs/guide.md#账号与权限) · [配置备份](docs/guide.md#配置备份与恢复)

## 本地开发

需要 Rust stable 和 Node.js 22 或更新版本。在仓库根目录运行以下命令。

```bash
npm --prefix web ci
npm --prefix web run build
cargo run --locked -p ferrite-panel
```

打开 [本地面板](http://127.0.0.1:8080/)。单独运行面板时，依赖 Linux 执行服务的功能受限。前端热更新可另开终端运行 `npm --prefix web run dev`。本机数据、密钥、日志和迁移资料均应留在仓库之外。

### 验证

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
npm --prefix web run check
python3 -B scripts/test-installer.py
python3 -B scripts/test-update.py
python3 -B scripts/test-third-party-notices.py
```

[项目状态](docs/STATUS.md) · [架构](docs/ARCHITECTURE.md) · [路线图](docs/ROADMAP.md) · [隔离测试](docs/vm-testing.md) · [开发规则](AGENTS.md)

## 许可与致谢

感谢 [liuzhuohua](https://github.com/liuzhuohua) 的原版 [drouter](https://github.com/liuzhuohua/drouter)。Ferrite 独立维护，未获原项目官方背书。

个人使用许可允许本人学习、私下修改、编译、部署和备份。未经另行授权，不允许组织使用、商用、转售、代管、预装或再分发受该许可约束的内容。原版、第三方组件和此前已按 MIT 取得的 Ferrite 内容保留各自的许可权利。详见 [LICENSE](LICENSE) 和[第三方声明说明](docs/licensing.md)。
