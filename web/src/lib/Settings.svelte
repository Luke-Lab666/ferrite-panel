<script lang="ts">
  import { Activity, Archive, BookOpen, ChevronRight, Compass } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import ThemePicker from './ThemePicker.svelte'
  import { groups, modules, settingsFor, groupIds, settingsGroups, type GroupId } from './navigation'
  import { api } from './api'
  import { live, type HostInfo } from './live.svelte'
  import { getStatus as tls } from './tls'
  import { getStatus as dns, getListeners } from './dns'
  import { getStatus as firewall } from './firewall'
  import { connectionLabel } from './tailscale'
  import { getStatus as ipv6 } from './ipv6'
  import { getStatus as ddns } from './ddns'
  import { getLeaseCount } from './lan'
  import { getConfig as bark } from './bark'
  import { getConfig as wan, getStatus as wanStatus } from './wan'

  let { group }: { group?: GroupId } = $props()
  const descriptions = {
    network: '上网方式、局域网、访客网络与路由',
    services: '动态 DNS、Tailscale 和通知',
    security: '防火墙、HTTPS 和账号权限',
  }
  let info = $state.raw<HostInfo | null>(null)
  let summaries = $state<Record<string,string>>({})
  const readers = {
    wan: async () => {
      const { config } = await wan()
      if (!config) return '未配置'
      const s = await wanStatus()
      if (s.pending) return '待确认'
      if (s.compared_with !== 'disk') return '待核实'
      if (s.unapplied_changes) return '配置有差异'
      return ({ pppoe: 'PPPoE', dhcp: 'DHCP', static: '静态 IP' })[config.mode] + ' · 文件一致'
    },
    lan: async () => (await getLeaseCount()) + ' 份租约',
    guest: async () => '管理',
    routing: async () => '管理',
    ipv6: async () => {
      const { ipv6: v } = await ipv6()
      return !v ? '未知' : !v.configured ? '未启用' : v.radvd_running && v.lan_prefixes.length ? '正常' : '需检查'
    },
    dns: async () => {
      const s = await dns()
      if (s.pending) return '待确认'
      if (s.active == null) return '未知'
      if (s.unapplied_changes) return '配置有差异'
      if (s.active) return 'dnsmasq 已启用'
      const { udp, tcp } = await getListeners()
      if (udp.includes('adguard_home') && tcp.includes('adguard_home')) return 'AdGuard Home'
      return udp.length || tcp.length ? '外部监听' : '未检测到监听'
    },
    ddns: async () => (await ddns()).entries.filter(e => e.enabled).length + ' 条启用',
    tailscale: connectionLabel,
    bark: async () => {
      const b = await bark()
      return b.enabled ? b.devices.length + ' 台设备' : '未启用'
    },
    firewall: async () => {
      const s = await firewall()
      if (s.pending) return '待确认'
      if (s.active == null) return '未知'
      if (s.unapplied_changes) return '配置有差异'
      return s.active ? '已启用' : '未启用'
    },
    https: async () => {
      const s = await tls()
      return s.proxy_origin ? '可信代理' : s.pending ? '待确认' : s.running ? '已启用' : '未启用'
    },
    account: async () => '管理',
    access: async () => '管理',
  }

  onMount(() => {
    if (!group) {
      api<HostInfo>('GET','/api/overview/info').then(v => { info = v; live.version = v.version }).catch(() => {})
      return
    }
    // 仅在进入分组时取一次摘要；状态失败不阻塞进入设置。
    let active = true
    const queue = [...groups[group]]
    async function load() {
      while (active) {
        const id = queue.shift()
        if (!id) return
        summaries[id] = await readers[id]().catch(() => '暂不可用')
      }
    }
    void load()
    void load()
    return () => { active = false }
  })
</script>

<div class="page-heading">
  <h1>{group ? settingsFor(group).label+'设置' : '系统设置'}</h1>
  {#if group}<a href="#system" class="more-link">全部设置 <ChevronRight size={15}/></a>{/if}
</div>
<div class="settings">
  {#if group}
    {#if group === 'network'}
      <a class="setting" href="#router">
        <Activity size={20}/>
        <span><strong>路由状态</strong><small>核对配置、实际出口、网桥与本机服务</small></span>
        <ChevronRight size={16}/>
      </a>
    {/if}
    {#each settingsGroups[group] as section}
      <section class="form-section">
        <h2>{section.title}</h2>
        <div>
          {#each section.items as key}
            {@const item = modules[key]}
            {@const value = summaries[key] ?? '…'}
            {@const ok = ['已启用','正常','已连接','可信代理'].includes(value) || /^[1-9]\d* 条启用$/.test(value)}
            {@const caution = ['需检查','待确认','待核实','配置有差异','暂不可用','未知','连接失败'].includes(value)}
            <a class="setting" href={'#'+key}>
              <item.icon size={20}/>
              <span><strong>{item.label}</strong><small>{item.description}</small></span>
              <span class="result" class:state-label={ok || caution || value==='未启用'} class:good={ok} class:attention={caution}>{value}</span>
              <ChevronRight size={16}/>
            </a>
          {/each}
        </div>
      </section>
    {/each}
  {:else}
    <section class="form-section">
      <h2>外观</h2>
      <div class="appearance">
        <div><strong>界面主题</strong><small>保存在当前浏览器</small></div>
        <ThemePicker/>
      </div>
    </section>
    <section class="form-section">
      <h2>系统管理</h2>
      <div>
        <a class="setting" href="#setup">
          <Compass size={20}/>
          <span><strong>安装向导</strong><small>核对管理入口、网口分工与隐私设置</small></span>
          <ChevronRight size={16}/>
        </a>
        <a class="setting" href="#maintenance">
          <Activity size={20}/>
          <span><strong>系统运维</strong><small>硬件状态、网络唤醒与定时重启</small></span>
          <ChevronRight size={16}/>
        </a>
        <a class="setting" href="#backups">
          <Archive size={20}/>
          <span><strong>配置备份与恢复</strong><small>本机快照、加密迁移与恢复点</small></span>
          <ChevronRight size={16}/>
        </a>
      </div>
    </section>
    <section class="form-section">
      <h2>设置索引</h2>
      <div>
        {#each groupIds as id}
          {@const item = settingsFor(id)}
          <a href={'#'+id} class="setting">
            <item.icon size={20}/><span><strong>{item.label}</strong><small>{descriptions[id]}</small></span>
            <ChevronRight size={16}/>
          </a>
        {/each}
      </div>
    </section>
    <section class="form-section">
      <h2>使用支持</h2>
      <div>
        <a class="setting" href="#help">
          <BookOpen size={20}/>
          <span><strong>帮助与救援</strong><small>离线手册、升级退回、兼容性与隐私</small></span>
          <ChevronRight size={16}/>
        </a>
      </div>
    </section>
    <section class="form-section">
      <h2>系统信息</h2>
      <dl>
        {#each [['面板版本',info?.version],['主机名',info?.hostname],['操作系统',info?.os],['内核',info?.kernel]] as row}
          <div><dt>{row[0]}</dt><dd>{row[1] || '—'}</dd></div>
        {/each}
      </dl>
    </section>
  {/if}
</div>

<style>
  .settings { max-width:var(--form); }
  .form-section { max-width:var(--form); }
  .appearance,.setting,dl div { display:flex; align-items:center; gap:var(--s4); justify-content:space-between; }
  .appearance { flex-wrap:wrap; }
  .setting { padding:var(--s5) 0; color:var(--dim); border-bottom:1px solid var(--rule); }
  .setting:first-child { padding-top:0; }
  .setting:last-child { border:0; padding-bottom:0; }
  .setting:hover strong { color:var(--hot); }
  .setting > span:first-of-type { flex:1; }
  strong { font-weight:550; }
  small { display:block; margin-top:var(--s1); font-size:var(--sm); color:var(--dim); }
  .result { font-size:var(--sm); text-align:right; max-width:40%; }
  dt { color:var(--dim); flex:none; }
  dd { text-align:right; }
  dl div { min-height:var(--s10); }
  @media(max-width:760px) {
    .setting { gap:var(--s3); padding:var(--s4) 0; }
    small,.result { font-size:var(--xs); }
    strong { font-size:var(--md); }
  }
  @media(max-width:380px) { .setting { gap:var(--s2); } .result + :global(svg) { display:none; } }
</style>
