<script lang="ts">
  import { ArrowUpRight, ChevronDown, Search } from '@lucide/svelte'
  import type { View } from './navigation'

  type Topic = {
    section:string
    title:string
    paragraphs:string[]
    command?:string
    link?:[View,string]
  }
  const topics: Topic[] = [
    {
      section:'开始使用', title:'首次安装后怎样打开面板？',
      paragraphs:[
        '新安装默认只在主机本地 127.0.0.1 的 8080 端口监听。通过 SSH 管理时，在电脑上执行下方命令，将 user 和 host 换成实际用户名和主机地址。保持连接，在浏览器打开 http://127.0.0.1:18080。',
        '升级会保留原入口。原来使用管理域名和反向代理时，仍通过原 HTTPS 域名访问。请勿将未加密的管理端口暴露到公网。',
      ],
      command:'ssh -N -L 127.0.0.1:18080:127.0.0.1:8080 user@host', link:['setup','打开安装向导'],
    },
    {
      section:'开始使用', title:'如何安全配置 WAN、LAN 和 DHCP？',
      paragraphs:[
        '保留单独的管理通道。在系统运维中核实网口，在互联网页选择上网方式，在局域网页核对地址池和网桥成员。若上级已有 DHCP 服务，避免在同一网段重复分配地址。',
        '保存网络草稿后先预览差异，核对可信管理口和防火墙，再按需应用。重新连接并验证上网、DNS 解析和管理页后，在倒计时内确认。只保存不会接管网络。',
      ],
      link:['network','查看网络设置'],
    },
    {
      section:'开始使用', title:'换机或更换网卡，怎样迁移配置？',
      paragraphs:[
        '从配置备份下载加密文件，口令单独保管。新机器先保留独立管理口，导入后按模块查看恢复预览。恢复只替换保存的设置，网卡名称和网口角色必须按新机器重新核对。',
        '机密配置可能包含拨号密码和服务密钥。账号、恢复码、证书私钥、Tailscale 身份和应用数据需另行保护。恢复后动态 DNS 和 Bark 自动通知暂停，核对目标后再启用。',
      ],
      link:['backups','配置备份与恢复'],
    },
    {
      section:'升级与救援', title:'管理页面打不开，如何在本机排查？',
      paragraphs:[
        '先检查供电、接线、电脑地址和访问端口。刚应用的网络配置若尚未确认，请等待倒计时结束后重试原入口。使用控制台或保留的 SSH 通道执行下方只读命令。',
        '使用反向代理时先核实代理监听、证书和回环上游。仅原生 HTTPS 配置异常且确定有安全的备用连接时，才考虑由主机管理员运行 ferrite-ctl reset-tls。它会关闭原生 HTTPS 并重启面板，不能修复外部代理。',
      ],
      command:'sudo ferrite-ctl status\nsudo ferrite-ctl doctor',
      link:['maintenance','系统运维与诊断'],
    },
    {
      section:'升级与救援', title:'自动更新怎样启用、检查或停用？',
      paragraphs:[
        '自动更新默认关闭。主机管理员先通过独立渠道核实发布者公钥，再使用 ferrite-ctl update enable HTTPS目录 公钥文件 配置签名源。参数请替换为实际地址和公钥文件路径。默认只允许手动检查。明确需要每日自动安装时才在末尾加 --auto，不要把签名私钥放到路由器。',
        '下方命令只查询状态。主动检查使用 ferrite-ctl update check，会联系指定服务器。安装使用 ferrite-ctl update apply，先核对空间、备份和独立管理通道，处理所有待确认变更。停用使用 ferrite-ctl update disable，已固定的公钥仍用于本地包验证。',
      ],
      command:'sudo ferrite-ctl update status',
    },
    {
      section:'升级与救援', title:'升级失败、断电中断或需要退回怎么办？',
      paragraphs:[
        '先查看当前版本及健康状态。升级器在健康检查失败时尝试自动退回，若已恢复旧版，请勿重复回滚。升级中断且仍有未完成事务时，主机管理员按本机手册使用 ferrite-ctl recover 处理。',
        '需要退回时先核对目标版本及配套备份，再由主机管理员使用 ferrite-ctl rollback。退回会短暂中断面板、覆盖升级后的面板数据，还可能恢复尚未到期的旧会话。请检查旧版是否支持当前通知和网络设置。回滚不会还原卷内数据。',
      ],
      link:['logs','查看日志'],
    },
    {
      section:'账号与隐私', title:'忘记密码或恢复码丢失怎么办？',
      paragraphs:[
        '管理员可在登录页使用未用过的恢复码重设密码。仍能登录时可重新生成恢复码，旧码会立即失效。只读账号请联系管理员重置。',
        '管理员无法登录且没有恢复码时，主机管理员可通过可信本地终端执行 sudo ferrite-ctl reset-password。不要将口令、恢复码或完整日志发送给他人。',
      ],
      link:['account','账号安全'],
    },
    {
      section:'账号与隐私', title:'哪些信息会保存在本机或发送到外部？',
      paragraphs:[
        '默认不上传产品遥测，不自动发起公网测速。登录会话、安全审计和运维记录保存在本机。未启用设备流量计数时，邻居、租约与活动按内存样本处理，手动别名和已有历史保留。启用计数后设备用量写入本地数据库。',
        '外部连接检查、测速和镜像拉取会访问相应服务。启用动态 DNS、Bark、域名证书、Tailscale 或更新后，相关服务会按配置联系外部服务器。Bark 内容加密默认关闭，开启后通知服务仍可看到设备 Key。',
        '分享诊断前请先核对内容。加密备份和配置可能包含密钥，请与口令分开保管。主题偏好保存在浏览器中。',
      ],
      link:['services','服务设置'],
    },
    {
      section:'兼容与许可', title:'系统、硬件和浏览器有哪些要求？',
      paragraphs:[
        '目标系统为 Debian 13。请按 dpkg --print-architecture 的结果选择 amd64 或 arm64 安装包。建议使用通用架构构建。设备的实际性能取决于网卡、处理器及工作负载。',
        '建议使用支持现代 JavaScript、CSS 和 WebAuthn 的浏览器。Passkey 需要受信任的 HTTPS 域名。SMART 读取需要 smartctl，挂载和文件共享仅支持符合条件的独立 ext4 数据卷。Docker 管理需要本机已有 Engine 和 Compose v2。',
      ],
      link:['system','查看系统信息'],
    },
    {
      section:'兼容与许可', title:'在哪里查看离线手册、许可和商标说明？',
      paragraphs:[
        '在已安装主机的 /opt/ferrite/current/docs/ 下查阅 handbook.md、compatibility.md 和 licensing.md。Ferrite 自有内容仅限个人非商业使用。许可全文见 /opt/ferrite/current/LICENSE。',
        '原版与设计参考为 liuzhuohua/drouter（MIT 许可）。Ferrite 独立维护。原版和第三方声明见安装目录下的 THIRD_PARTY_NOTICES.txt。',
        'Bark、Tailscale、Docker 和其他第三方名称仅用于标明兼容服务，权利归各自所有者。项目许可不代表获得第三方商标授权。',
      ],
    },
  ]
  let query=$state('')
  const found=$derived(topics.filter(item=>[item.section,item.title,...item.paragraphs,item.command??'']
    .join(' ').toLowerCase().includes(query.trim().toLowerCase())))
  const sections=$derived([...new Set(found.map(item=>item.section))])
</script>

<main class="help">
  <div class="page-heading"><h1>帮助与救援</h1><a href="#system" class="more-link">返回系统设置</a></div>
  <div class="toolbar">
    <label class="search-field">
      <Search size={16}/><input type="search" bind:value={query} aria-label="搜索帮助" placeholder="搜索问题、模块或命令"/>
    </label>
    <span class="dim" aria-live="polite">{found.length} 项 · 本地查阅</span>
  </div>
  <p class="dim">展开问题查看说明。命令仅供主机管理员在可信终端使用，本页不会执行命令。</p>
  {#each sections as section}
    <section class="form-section">
      <h2>{section}</h2>
      <div>
        {#each found.filter(item=>item.section===section) as item (item.title)}
          <details>
            <summary>{item.title}<ChevronDown size={17}/></summary>
            {#each item.paragraphs as paragraph}<p>{paragraph}</p>{/each}
            {#if item.command}<pre><code>{item.command}</code></pre>{/if}
            {#if item.link}
              <a class="more-link" href={'#'+item.link[0]}>{item.link[1]}<ArrowUpRight size={15}/></a>
            {/if}
          </details>
        {/each}
      </div>
    </section>
  {:else}
    <div class="empty">没有匹配的帮助。<button class="more-link" onclick={()=>query=''}>清空搜索</button></div>
  {/each}
</main>

<style>
  .help { max-width:var(--form); }
  .search-field { width:min(100%,370px); }
  main>.dim { margin-bottom:var(--s6); }
  .form-section { padding-block:var(--s6); }
  .form-section h2 { padding-top:var(--s3); }
  .form-section>div { min-width:0; }
  details+details { border-top:1px solid var(--rule); }
  summary { display:flex; justify-content:space-between; align-items:center; gap:var(--s3); min-height:var(--s12); padding-block:var(--s3); font-weight:560; color:var(--ink); list-style:none; }
  summary::-webkit-details-marker { display:none; }
  summary :global(svg) { color:var(--dim); }
  details[open] summary :global(svg) { transform:rotate(180deg); }
  details[open] { padding-bottom:var(--s4); }
  details p { margin-bottom:var(--s3); line-height:1.75; }
  pre { font:var(--sm)/1.65 var(--mono); white-space:pre-wrap; overflow-wrap:anywhere; padding:var(--s3); margin:var(--s2) 0; background:var(--chrome); }
  .empty { display:flex; align-items:center; gap:var(--s2); padding-block:var(--s6); }
  @media(max-width:760px) { .form-section h2 { padding:0; } }
</style>
