# 安全检查与回归记录

以下记录早期版本的检查范围和修复情况。测试使用临时数据、模拟服务和隔离环境。结果只适用于已覆盖的场景。

## 结论

没有找到可以拿到 root、任意写文件、任意执行命令、绕过鉴权或越权的路径。154 条路由在无 cookie 和只读账号两种情况下都实测过。签名更新和备份导入都通过了构造的攻击用例。主要风险集中在三处：登录限流、WAN 接管缺少防火墙前置检查，以及六个早期模块缺少后续模块已有的应用保护。高、中、低危均已处理，首次安装验签仍依赖独立工具。实验机核实时发现转发修复会让局域网设备在 Docker 运行后互不相通，已修复。

## 问题与状态

| 级别 | 问题 | 位置 | 状态 |
| --- | --- | --- | --- |
| 高 | 防火墙未生效也能接管 WAN，拨号后本机通配监听直接暴露在公网 | `api_wan.rs` | 已修复：内核中没有 `inet ferrite` 表时拒绝应用；管理员可单次确认由其他工具过滤入站，并记入审计 |
| 高 | 并发登录在 Argon2 校验期间越过锁定；400 个突发请求使内存升至约 2 GB | `api_auth.rs`、`password.rs` | 已修复：检查与预占失败名额在同一把锁内完成；Argon2 全局并发上限为 2。实测同一来源 400 个突发请求中只有 5 个进入校验，峰值 85 MiB（修复前为 136 个、1343 MiB） |
| 高 | 只读账号登录成功会清零整个 IP 的失败计数，可借此无限猜管理员密码 | `api_auth.rs`、`ratelimit.rs` | 已修复：只读账号成功只退回自己的名额，只有管理员本人成功才清零 |
| 中 | 防火墙转发网口通配 `br-*` 命中 `br-lan`，局域网可绕过“不得转发到信任网口” | `proto/firewall.rs`、`core/firewall.rs` | 已修复：通配转发规则排除信任区。后续隔离核对验证仅双列表明确指定的完整网口名保留与主网互访，通配无法授予该权限 |
| 中 | WAN、LAN、DNS、防火墙、IPv6、journald 应用时不复核密码、不限来源，与 HTTPS 待确认不互斥 | 对应 `api_*.rs`、`tls_run.rs` | 已修复：共用 `guard_apply` 要求 HTTPS 或回环（非 Tailscale）、当前密码和有效会话，HTTPS 与网络待确认变更双向互斥；前端应用弹窗增加密码框 |
| 中 | DDNS 预览会写共享的外部查询缓存，后台随后按未保存的地址更新真实记录 | `ddns_run.rs` | 已修复：缓存绑定查询地址列表，地址不一致时不复用 |
| 中 | 自定义 DDNS 地址可指向回环或内网，响应回显前端并原样写入审计（含控制字符） | `core/ddns`、`api_ddns.rs` | 已修复：DNS 解析只返回公网地址，IP 字面量内网目标在发送前拒绝；测试环境变量覆盖服务地址时不限制。服务商消息去掉控制字符 |
| 中 | 端口转发 DNAT 不限目标地址，信任或转发网口访问外部同端口会被改送局域网主机 | `proto/firewall.rs` | 已修复：DNAT 限定 `fib daddr type local`，实验机 nftables 1.1.3 加载并核实改送范围 |
| 中 | PPPoE 明文密码复制进 `module_state` 的已应用和待确认记录 | `changes.rs`、`api_wan.rs` | 已修复：记录前去掉密码；启动时清理旧记录并执行 `wal_checkpoint(TRUNCATE)` 和 `VACUUM` |
| 中 | 直连模式不校验 Host，存在 DNS rebinding 风险 | `routes.rs` | 已修复：只接受 IP、`localhost`、已保存或已应用的 HTTPS 域名及 `FERRITE_ALLOWED_HOSTS`，其余返回 421 |
| 中 | IPv6 换后缀可绕过逐地址限流；限流表满后仍可增长 | `ratelimit.rs` | 已修复：IPv6 按 /64 归并，表满时淘汰最旧条目 |
| 中 | 恢复码登录不限流，失败审计可被刷满并冲掉真实记录 | `api_auth.rs` | 已修复：按来源单独计数，与密码登录锁定互不影响 |
| 中 | 刷 Passkey 登录挑战可挤掉别人的挑战，过期挑战计入受害者来源的失败次数 | `api_passkey.rs` | 已修复：总数 1024、单来源 8 个，满时先淘汰同来源最旧挑战；过期挑战退回名额且不写失败审计 |
| 中 | agent socket 不限连接数、不设读超时，挂起连接可耗尽文件描述符 | `agent/server.rs` | 已修复：并发连接上限 32，读写各 10 秒超时；40 个半行连接的测试中超时后全部关闭，`Ping` 正常 |
| 中 | Docker 加载 br_netfilter 后，`br-lan` 内部二层转发经过 forward 链；上一条修复排除信任区后，局域网设备互不相通（核实时发现） | `proto/firewall.rs` | 已修复：单独放行进出都是 `br-lan` 的流量，实验机 Docker 启动前后均能互访 |
| 中 | Debian 13 的 Docker 26 下，局域网可能直达容器未发布的端口 | `proto/firewall.rs` | 已核实：FORWARD 默认 ACCEPT，局域网可直达容器 IP 的任意端口，外网直连容器 IP 被拦截。局域网属信任区，按设计保留，说明中提示不要靠不发布端口做访问控制 |
| 低 | agent 对 IPv6 `wan_iface`、信任口与转发口和 WAN 重叠、peer 文件 `ifname` 只做格式校验 | `proto/ipv6.rs`、`fw_ops.rs`、`validate.rs` | 已修复：防火墙预检拒绝信任或转发已应用的 WAN 物理口与拨号口；IPv6 预检要求 WAN 口与已应用的 WAN 一致；peer 文件必须含 `ifname pppoe-wan` |
| 低 | `DockerSample` 可采样非受管容器 | `docker_ops.rs` | 已修复：只采样登记的受管容器，实验机真实 Engine 下外部容器被拒 |
| 低 | 容器默认沿用镜像用户、根文件系统可写；拉取镜像无大小上限 | `docker_ops.rs` | 已修复：新增默认关闭的「加固运行」（只读根文件系统、内存盘 /tmp 与 /run、65534 用户），默认值为兼容现有镜像保持不变；拉取时数据盘剩余不足 1 GiB 即中止，解压后超过 8 GiB 的镜像删除。加固运行已在实验机真实 Engine 核实，拉取上限只有模拟测试 |
| 低 | 更新下载的 180 秒总时限按块检查，慢速推送可长期占用锁 | `ferrite-update.py` | 已修复：改用 `read1` 并按剩余时间设置每次读取超时；慢速推送测试在 1 秒时限下 3 秒内失败 |
| 低 | 恢复失败仍写入 previous 快照，挤掉真实恢复点 | `backup_restore.rs` | 已修复：恢复点先写入不轮转，成功后轮转，失败即删除；连续 3 次失败后原有 5 个恢复点不变 |
| 低 | 首次安装由包内脚本自验签，重装不核对已固定的公钥 | `ferrite-ctl`、`install.sh` | 部分修复：保留固定公钥的主机重装须提供签名归档，核对签名、版本下限及解压目录一致性。首次安装和恶意包仍无法由包内脚本自证，须按发布说明用独立工具验证 |
| 低 | 日志脱敏漏 ACME 令牌，自定义 DDNS URL 内嵌密钥不打码 | `api_logs.rs`、`api_ddns.rs` | 已修复：已保存和已应用的 Cloudflare 证书令牌加入脱敏清单；自定义 URL 直接写密钥在保存时拒绝，旧配置回显打码并纳入脱敏 |
| 低 | 缺少 HSTS，CSP 缺 `base-uri`、`form-action`、`object-src` | `routes.rs` | 已修复：HTTPS 确认后下发 `max-age=604800` 的 HSTS（待确认期间与 HTTP 不下发）；CSP 补齐三项 |
| 低 | 测试用环境变量进入正式构建，`FERRITE_BARK_CA_FILE` 无启动告警 | `bark_run.rs`、`main.rs` | 已修复：8 个实验用变量统一启动告警并写审计。变量保留在正式构建中，实验虚拟机验收依赖它们，只有 root 能写入 `panel.env` |
| 低 | 确认接口的模块归属检查存在竞态 | `changes.rs` | 已修复：确认与立即回滚请求携带模块，agent 在锁内核对 |
| 低 | 会话 cookie 未用 `__Host-` 前缀，无空闲过期，吊销 Passkey 不撤销其会话 | `auth.rs`、`api_passkey.rs` | 已修复：HTTPS 使用并只接受 `__Host-ferrite_session`；空闲 2 小时失效；吊销 Passkey 时退出用它登录的其他会话 |
| 低 | 发布二进制含开发机路径 | `scripts/package.sh` | 已修复。构建时重映射路径，打包后检查产物。amd64 实包的 panel 和 agent 均未检出开发机路径。 |

提示级事项：dnsmasq 主机名保留字、协议未拒绝未知字段、`FERRITE_AGENT_ROOT` 未规范化、PPPoE 用户名进审计、含秘密结构体派生 `Debug`、NAS 挂载 by-uuid 时间差、dockerd PID 复用、Samba 未强制加密、商店模板 `:latest`、未配公钥时可降级、更新记录断电窗口、备份 Argon2 参数取下限、chrono 停止维护（不可达）、release 未开 overflow-checks、Bark ECB 与阿里云签名 V1。

## 已检查未发现问题

静态文件路径穿越；配置接口回传秘密；日志、诊断、备份和 SSE 的脱敏；数据文件权限；pppd、networkd、dnsmasq 和 nft 注入；原子写入与符号链接；回滚与 change_id 竞态；Docker 特权字段、卷选项与标签伪造；Samba、SMART 与日志查询注入；更新签名伪造、回放、降级、解包穿越和压缩炸弹；备份畸形输入与恶意配置导入；外联重定向与 TLS 校验；前端 XSS；npm 与 RustSec 漏洞库。

## 修复后补验

已在隔离环境使用临时密钥核对签名与验签，并验证过旧版记录清理、代理会话迁移和新装。

## 未覆盖

真实 Linux 上的 pppd/dnsmasq/networkd 解析、`SO_PEERCRED` 与 systemd 沙箱，公网镜像拉取的空间与大小上限，生产签名与公钥分发，当前代码的 release 内存峰值，cargo-deny 许可检查，浏览器内动态模糊测试，真机、Tailnet 与真实外部服务的对抗测试，nginx、AdGuard、Samba 本身，物理攻击与长期运行。
