# Ferrite 许可与商标说明

## 个人使用范围

本版 Ferrite 自有内容采用 [Ferrite 个人使用许可 1.0](../LICENSE)。自然人可为本人学习、研究或管理私人家庭网络而使用、编译、私下修改和备份。家庭成员可以使用该家庭网络。组织使用、商业用途、代管、转售、预装和向他人提供受限内容需另行授权。完整条件和例外以 LICENSE 为准。

## 原版与既有许可

- 原版与设计参考为 [liuzhuohua/drouter](https://github.com/liuzhuohua/drouter)，Copyright (c) 2026 liuzhuohua。原版继续适用 MIT 许可。Ferrite 是独立维护的非官方项目。
- 此前已按 MIT 许可获得的 Ferrite 副本继续适用原有条款。新许可不追溯撤销此前已授予的权利。
- 源码仓库中的两份许可原文分别为 [drouter MIT](licenses/drouter-MIT.txt) 和 [Ferrite 旧版 MIT](licenses/Ferrite-legacy-MIT.txt)。离线安装包中可在 THIRD_PARTY_NOTICES.txt 查阅这两份原文。

| 安装包中的文件 | 内容 |
| --- | --- |
| `LICENSE` | Ferrite 个人使用许可全文 |
| `THIRD_PARTY_NOTICES.txt` | Rust 和前端组件的版本、来源、原始许可、版权及公告。编号索引指向同一文件内的许可正文 |
| `MPL-SOURCES.tar` | 本构建所用 MPL-2.0 组件的原始源码包。文件名和 SHA-256 可在第三方声明中核对 |
| `SHA256SUMS` | 安装包内容核对清单，正式更新还须核对清单签名和更新源 |

## 第三方组件

- WebAuthn 相关的 `crypto-glue`、`webauthn-attestation-ca`、`webauthn-rs`、`webauthn-rs-core`、`webauthn-rs-proto` 使用 MPL-2.0。分发二进制时，须同时告知接收者如何取得相应受许可源码，且不得剥夺其 MPL 权利。本包直接提供这些未经修改的来源文件，获取无需连接云端或登录。
- 在安装目录中执行 `tar -tf MPL-SOURCES.tar` 可列出原始文件。复制归档到本人可写的空目录，使用普通账号执行 `tar -xf MPL-SOURCES.tar`，用 `sha256sum *.crate` 与声明中的摘要比对。每个 `.crate` 都是 gzip 压缩的 tar 归档。用 `tar -tzf 文件名.crate` 查看源码目录。
- 若修改 MPL 覆盖的文件，应按 MPL-2.0 提供所分发版本对应的修改后源码，并更新变更记录和标识。不能只附上旧的上游归档。详细条款见随包许可原文及 [Mozilla MPL 2.0](https://www.mozilla.org/MPL/2.0/)。
- Apache ECharts 的 NOTICE 和 d3 许可、ZRender 的 BSD 声明、Lucide 及其包含的 Feather 图标声明、Svelte 运行时与其他组件的许可均在第三方声明中。内嵌 SQLite 引擎使用其[公有领域声明](https://sqlite.org/copyright.html)，Rust 绑定单独列出。
- Debian 系统包、已有管理后台、用户另行安装的客户端、商店模板指向的容器镜像和外部服务各有其许可与服务条款。Ferrite 安装包不随附这些镜像。若改为发布预装整机或磁盘镜像，应另行核对实际交付的系统、固件、驱动、容器和附加软件及对应源码义务。

## 商标与对外说明

Ferrite 名称及标识仅用于识别本项目。本许可不授予商标权。不得暗示获得原作者或第三方的官方背书。

Debian、Docker、Tailscale、Bark、AdGuard Home、NGINX、Apple、Time Machine 等名称仅用于描述兼容性或引用对应产品。相关商标归各自权利人所有。使用第三方名称和标识时应遵守相关权利人的规则。

## 构建复核

打包脚本从当前目标平台的 Cargo 构建图、两个锁文件及依赖目录离线生成清单。范围包含 Rust 普通和构建依赖以及应用资源、Svelte 运行时辅助包、Tailwind CSS 和 Vite 的许可信息。编译时依赖可能已经被裁剪。未提供独立许可文件的 `asn1-rs-impl 0.2.0` 与 `kbkdf 0.1.0-rc.1` 按上游许可选择 Apache-2.0。Rust 标准库声明取自当前 rustc 随附的版权文件。

在仓库根目录完成锁定依赖准备后，可使用以下命令复核。构建环境需要 Python 3.9 或更新版本、官方 Rust 工具链、对应的 Cargo 注册表缓存和已执行 `npm ci` 的前端依赖。独立构建目录可通过 `FERRITE_NODE_MODULES` 指向同一锁文件对应的已安装模块。目标 arm64 请使用 `aarch64-unknown-linux-gnu`。

```bash
out=$(mktemp -d)
python3 scripts/third-party-notices.py --target x86_64-unknown-linux-gnu --output "$out/THIRD_PARTY_NOTICES.txt"
tar -tf "$out/MPL-SOURCES.tar"
python3 -B scripts/test-third-party-notices.py
```

同一锁文件、目标架构、Rust 版本及依赖输入应生成字节相同的两份文件。缺少许可、未知来源、依赖版本漂移或 MPL 源码不符时，先核对后重新构建。更新依赖、改变链接方式、引入新的前端资源或销售渠道时，对照实际构建输出复查分发义务。自动清单不能代替商标检索、法律审查或对附加产品的授权核实。
