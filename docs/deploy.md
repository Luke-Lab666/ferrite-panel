# 部署与回滚

适用于 Debian 13 的 amd64 和 arm64 主机。请先确认[个人使用许可](../LICENSE)、[兼容条件](compatibility.md)和独立管理通道。下面的示例都需要主机管理员权限。

默认安装、升级、版本回滚和卸载保留网络配置，操作前后比对网络指纹（地址、路由、防火墙规则、DNS）。卸载时显式指定 `--remove-network` 会删除受管网络配置，须事先说明影响并单独确认。

## 装好后是什么样

| 东西 | 位置 / 说明 |
| --- | --- |
| 程序 | `/opt/ferrite/releases/<版本>/`，`/opt/ferrite/current` 指向正在用的版本 |
| 管理命令 | `ferrite-ctl`（`/usr/local/sbin/ferrite-ctl`） |
| 面板数据 | `/var/lib/ferrite/panel`（数据库、设置、证书；ferrite 用户 0700） |
| 升级备份 | `/var/lib/ferrite/backups`（root 0700，保留最近 3 份） |
| 面板设置 | `/etc/ferrite/panel.env`（新装默认仅回环 127.0.0.1:8080，升级保留旧值） |
| 服务 | `ferrite-agent`（root，只听 `/run/ferrite/agent.sock`，属组 ferrite 0660）、`ferrite-panel`（ferrite 用户，只多一项“监听 1024 以下端口”的权限） |
| 日志 | `journalctl -u ferrite-panel -u ferrite-agent` |

## 安装

新装可使用仓库根目录的[在线安装脚本](../install.sh)。在可信目录保存脚本并核对[项目首页](../README.md#一键安装)列出的脚本摘要。先运行 `sudo bash install.sh --check` 检查环境、预览版文件及依赖，正式安装用 `sudo bash install.sh`。检查模式缺依赖时停止。正式安装按需调用 APT 补齐基础工具，余下网络组件由原安装器处理。若保留了旧设置或安装，请按升级和救援说明核对。

### 手动安装

先阅读[随包运维手册](handbook.md)和[兼容矩阵](compatibility.md)。只使用已经通过可信渠道核对来源和摘要的包，签名验证见[发布说明](release.md)。以下命令在已验证归档的解压目录内执行。

```bash
sudo ./install.sh --check
sudo ./install.sh
```

卸载时保留了更新源和固定公钥的主机，重装需加 `--archive <安装包.tar.gz>` 并在同目录放签名清单，未通过固定公钥核对即停止。新装默认不联系软件源。仅在需要补装网络依赖且允许 APT 联网时使用 `sudo ./install.sh --install-deps`。需要 Debian 13、systemd、标准 Python 3、OpenSSL 3 和可用 CA 信任库。安装器不修改已有面板监听设置，不自动接管网络。初始账号 admin，口令保存在 `/var/lib/ferrite/panel/initial-password`。不要复制到聊天或日志。

使用管理电脑的 SSH 转发访问回环，命令中的 user 和 host 替换为实际用户和设备地址。浏览器打开 `http://127.0.0.1:18080/`，改密并妥善保存恢复码后进入安装向导。需要永久开放管理入口时单独核对访问限制与 HTTPS。

```bash
ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 user@host
```

## 升级

本机管理员先执行 `sudo ferrite-ctl status`，新版另提供 `doctor` 自检。确认备份、管理通道、待确认状态和当前版本后，再从已校验的私有目录执行 `sudo ferrite-ctl upgrade 包.tar.gz`。

- 从旧版首次升级仍由在用的旧管理脚本执行，须自行核实归档和 .sha256 的可信来源，以及新版所需的 Python、OpenSSL 和 CA 信任库。旧安装器不会安装新的自动更新定时器。新版首次进行升级或配置更新源时会先安装独立恢复工具。
- 新版自动更新默认关闭。配置发布者公钥后，手动、自动和本地更新均要求独立的签名清单。未配置公钥时仅主机管理员可使用本地包与 .sha256，不能联网拉取。配置、签名、回滚与救援见[手册](handbook.md)及[发布说明](release.md)。
- 更新前会检查磁盘、数据库、正在应用的设置和待执行重启。切换前停止面板并备份。健康检查或网络指纹核对失败时尝试恢复旧程序和相应的面板数据。真实网络、共享卷与第三方服务数据不属于面板备份。

## 可信反向代理

适用于同机 nginx 直接接收客户端 HTTPS 请求，向回环地址上的 Ferrite 转发。nginx 继续管理证书、来源白名单和 HTTP 跳转。该模式不支持从多级代理链推断客户端身份。上游负载均衡器、隧道或地址转换隐藏真实地址时，请勿依赖 Tailscale 来源判断执行远程变更。

### 配置示例

默认关闭。下例使用保留的测试域名。启用前核对原生 HTTPS 和网络均无待确认变更，保存现有设置和独立管理通道。切换后不能再用局域网 IP 直连 8080。

`/etc/ferrite/panel.env` 中的监听地址和代理配置如下。

```ini
FERRITE_LISTEN=127.0.0.1:8080
FERRITE_TRUSTED_PROXY=127.0.0.1
FERRITE_PUBLIC_ORIGIN=https://router.example.test
FERRITE_PROXY_TOKEN_FILE=/etc/ferrite/proxy.token
```

后三项同时生效，缺项或地址错误会拒绝启动。外部地址使用小写域名，不带结尾斜线、路径或查询参数。默认 443 省略端口，其他端口需明确写入。代理对端和面板监听均须为回环 IP，且地址族一致。

代理密钥只在部署机器本地生成。使用 32 个安全随机字节，写成 64 个十六进制字符，末尾可有一个换行符。面板文件使用普通文件，建议属主 root、属组 ferrite、权限 0640。nginx 另用 root 私有的 0600 文件 `/etc/nginx/ferrite-token.inc` 保存一条设置 `X-Ferrite-Proxy-Token` 的 `proxy_set_header` 指令，值与面板密钥一致。不要通过命令参数传递密钥，不使用调试日志或导出完整 nginx 配置。两份文件都须纳入私有备份和轮换。

在对应管理域名的 HTTPS 站点内配置以下转发。保留原有白名单、默认拒绝规则及其他站点。确保 nginx 的 `$remote_addr` 是实际客户端地址，检查已有 realip 配置，不能允许客户端自行指定来源。

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Forwarded-Port "";
    proxy_set_header Forwarded "";
    proxy_set_header Connection "";
    include /etc/nginx/ferrite-token.inc;
    proxy_buffering off;
    proxy_read_timeout 75s;
}
```

面板只允许本机 `Host: localhost` 的 `GET /api/health` 无代理凭证探活。其余请求须通过代理校验。账号安全页显示管理地址，原生证书功能暂停，Passkey 使用外部管理域名。不要在其他站点引用同一份代理密钥。

### 验收与退回

从允许的网络核对首页、登录、实时状态和站点证书。核实无法从其他机器直接访问面板的回环监听。切换域名后，原域名下的 Passkey 可能需要重新登记。切换前应备好可用的管理员密码或恢复码。

需要退出代理模式时，先保留 SSH 管理通道，恢复原有代理和面板配置。移除三项代理变量后再重启面板，核对监听和登录。程序回滚不会恢复 nginx 或 `panel.env`。不要用 `reset-tls` 退出代理模式。

## 退回前检查

### 账号与权限退回

旧版不识别只读角色。创建过只读账号后，不能直接将旧程序接到新版数据库，否则只读账号可能获得管理权限。应使用 `ferrite-ctl rollback` 恢复原版本及其配套的升级前数据库，复核账号和会话。退回会丢失升级后新增的账号及变更，也可能恢复升级后撤销但尚未到期的旧登录。

### 防火墙与计数

程序升级不会自动接管防火墙。更改防火墙前核对管理入口、设备统计出口和所有规则的差异。应用后内核计数可能重置。退回不支持逐条统计或设备计数的版本前，先用当前版本关闭相应功能、应用并确认。程序回滚不能代替系统防火墙的配置退回。

### 存储启用与退回

程序升级不会安装依赖或自动接管磁盘、网络、Samba、Time Machine。按需升级时核对原有挂载、Samba 实例和已有站点。安装或变更系统组件、启用挂载或共享须另有明确授权。

| 功能 | 环境与边界 |
| --- | --- |
| 挂载 | Debian 13 的 systemd、lsblk、udev、blkid 和可核实身份的独立 ext4 卷。固定挂载到 `/srv/ferrite/data`，不修改 fstab，默认只读。可写挂载会按文件系统正常行为写盘。 |
| 休眠 | 需要 hdparm，限符合条件的直连 SATA 机械盘。避免与其他磁盘电源管理工具重复配置。 |
| 文件共享 | 需要 smbd、pdbedit、testparm、ss、可用的私有主网 IPv4 地址和空闲的 TCP 445。使用普通 Linux 本地账号及同名 Samba tdbsam 账号。已有 smbd 或端口冲突时拒绝启用，保留原服务。不能为了启用新界面直接停用原有共享。 |
| Time Machine | 另需 samba-vfs-modules 的 catia、fruit、streams_xattr。仅提供独立备份共享及声明容量，客户端连接和配置见[使用说明](guide.md#数据卷与共享)。 |

在已启用共享或挂载的设备退回不支持该功能的旧程序或卸载前，先退出客户端并停止备份，在新版取消共享和托管，应用并确认。核对受管共享服务、挂载点和自动恢复记录已清除，数据文件保留。程序退回只恢复配套面板数据，不能卸载卷、撤回文件写入或恢复用户数据。若另行开启逐条防火墙计数，仍需遵守[规则统计版退回说明](#防火墙与计数)。

### 应用启用与退回

程序升级不安装 Docker、Compose 或存储组件，不启动容器、不发布端口、不接管既有网络或数据卷。应用写操作需本机运行受支持的 Docker Engine 和 Compose v2，并从受保护的管理入口发起。仅在用户决定升级并授权后核对当时的版本、备份和待确认事务，复核已有容器、网络、卷、站点、管理通道及原有服务。第三方模板的公开标签会变化，下载和启用需另行决定。

退回不支持应用管理的程序前，先处理所有待确认变更。若已启用应用，先检查访问入口和依赖关系，对重要数据做独立备份，按需停止应用并关闭自动重启。保留受管对象、卷和 agent 登记表，旧版无法继续管理这些对象。若已订阅 Docker 事件，先在新版取消订阅或恢复兼容的面板备份，避免旧版读不到通知配置。程序退回不会恢复 Docker 数据，也不会移除已创建的对象。已启用存储或规则统计时，还应按[存储启用与退回](#存储启用与退回)及[规则统计版说明](#防火墙与计数)处理。

## 回滚

```bash
sudo ferrite-ctl rollback
```

回到上一个版本，面板数据恢复到升级前的备份（升级后改的设置、新绑的 Passkey、新的日志会丢失，网络不受影响）。

## 卸载

```bash
sudo ferrite-ctl uninstall             # 删程序和服务；数据、网络配置保留，照常上网，重新安装后接着用
sudo ferrite-ctl uninstall --purge     # 连面板数据、ferrite 用户一起删（网络配置仍保留）
sudo ferrite-ctl uninstall --remove-network   # 另外列出 Ferrite 写的网络配置，输入 REMOVE-NETWORK 才删（重启后生效）
```

默认卸载保留原有网络配置。agent 停止后不再跟踪 IPv6 前缀变化，卸载前请先安排替代方案。

## 日常

```bash
sudo ferrite-ctl status           # 版本、服务、监听端口、有没有待确认的变更
sudo ferrite-ctl reset-password   # 忘记密码
sudo ferrite-ctl reset-tls        # 证书或域名出问题、打不开面板时关闭 HTTPS
```

## 打安装包（开发者）

- 打 `v*` 标签时，GitHub Actions 在 Debian 13 容器里编译 amd64 和 arm64 并准备 Release 草稿，正式发布前单独签名
  （`.github/workflows/release.yml`）。
- 本地（Linux）：`scripts/package.sh`，生成 `dist/ferrite-<版本>-<架构>.tar.gz` 和 `.sha256`。构建时把源码、依赖和家目录路径重映射为固定前缀，产物仍含构建机路径即失败。
  版本号默认是 Cargo 版本 + git 短提交号，可用 `FERRITE_PKG_VERSION` 指定；它会写进程序，升级时的健康检查靠它确认新版本已经在运行。
