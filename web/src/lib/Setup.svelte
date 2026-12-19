<script lang="ts">
  import { ArrowLeft, ArrowRight, ChevronRight, Info, RefreshCw } from '@lucide/svelte'
  import { onMount } from 'svelte'
  import { api, type Me } from './api'
  import { live, type HostInfo } from './live.svelte'
  import { guide, modes, planIssue, type PortPlan } from './guide'
  import { getInterfaces } from './lan'
  import { getStatus as tls } from './tls'
  import { list as backups } from './backup'
  import { getConfig as bark } from './bark'
  import { getStatus as ddns } from './ddns'
  import { formatBytes } from './format'

  const steps = [
    { id:'setup', label:'管理入口', title:'先保留一条可靠的管理通道' },
    { id:'setup/network', label:'网络规划', title:'核对接线，再分配网口' },
    { id:'setup/privacy', label:'隐私', title:'哪些数据会离开设备' },
    { id:'setup/finish', label:'备份与救援', title:'为下一次变更保留退路' },
  ]
  const currentStep = () => Math.max(0, steps.findIndex(s => location.hash === '#'+s.id))
  let step = $state(currentStep())
  const here = $derived(steps[step])
  const memory = guide()
  const blank = (): PortPlan => ({management:'',wan:'',lan:[],mode:'dhcp'})
  let ports = $state<PortPlan>(memory.plan ? $state.snapshot(memory.plan) : blank())
  let interfaces = $state.raw<string[]>([])
  let savedWan = $state<string | null>(null)
  let editing = $state(!!memory.plan)
  let reload = $state(0)
  const issue = $derived(planIssue(ports,interfaces) || (savedWan && savedWan !== ports.wan
    ? '所选上网口与已保存的 WAN 不一致，请先核对原设置。' : ''))
  // 返回向导后清除上次传递的副本，只在再次明确前往表单时传递最新选择。
  onMount(() => { memory.plan = undefined })
  const loopback = ['127.0.0.1','localhost','[::1]'].includes(location.hostname)

  type Reading = { text:string; tone?:'good'|'attention' }
  const ready = (text:string): Reading => ({text,tone:'good'})
  const note = (text:string): Reading => ({text,tone:'attention'})
  let readings = $state<Record<string,Reading>>({})
  let busy = $state(false)

  // 每一步只按需读取本机摘要，不轮询、不提交表单、不检查公网连通性。
  $effect(() => {
    const page = step
    void reload
    let disposed = false
    readings = {}
    interfaces = []
    savedWan = null
    busy = true
    async function read(key:string, fetchSummary:()=>Promise<Reading>) {
      let value: Reading
      try { value = await fetchSummary() }
      catch { value = note('读取失败，请重试') }
      if (!disposed) readings[key] = value
    }
    const jobs: Promise<void>[] = []
    if (page===0) {
      jobs.push(read('codes', async()=>{
        const {recovery_codes_remaining:count}=await api<Me>('GET','/api/auth/me')
        return count>0 ? ready('剩余 '+count+' 个') : note('请重新生成')
      }))
      jobs.push(read('host', async()=>{
        const info=await api<HostInfo>('GET','/api/overview/info')
        if (!disposed) live.version=info.version
        return {text:[info.os,info.arch,formatBytes(info.mem_total),'Ferrite '+info.version].filter(Boolean).join(' · ')}
      }))
      jobs.push(read('tls', async()=>{
        const status=await tls()
        if (status.pending) return note('HTTPS 待确认')
        if (status.proxy_origin && status.via_https) return ready('可信代理 · HTTPS')
        if (status.via_https) return ready('HTTPS')
        return loopback ? {text:'本机回环 · HTTP'} : note('HTTP · 未加密')
      }))
    } else if (page===1) {
      jobs.push(read('interfaces', async()=>{
        const info=await getInterfaces()
        if (!disposed) {
          interfaces=info.interfaces
          savedWan=info.wan_iface
        }
        return info.interfaces.length ? {text:info.interfaces.length+' 个候选接口'} : note('未发现候选接口')
      }))
    } else if (page===2) {
      jobs.push(read('bark', async()=>{
        const cfg=await bark()
        return cfg.enabled ? {text:'自动通知已开启 · '+cfg.devices.length+' 台设备'} : {text:'自动通知已关闭'}
      }))
      jobs.push(read('ddns', async()=>{
        const count=(await ddns()).entries.filter(entry=>entry.enabled).length
        return {text:count ? count+' 条启用' : '无启用记录'}
      }))
    } else {
      jobs.push(read('backup', async()=>{
        const catalog=await backups()
        const count=catalog.items.filter(item=>item.kind!=='imported').length
        return {text:(count ? count+' 份本机记录' : '暂无本机记录')+' · 自动备份'+(catalog.automatic?'已开启':'已关闭')}
      }))
    }
    void Promise.all(jobs).then(()=>{ if(!disposed) busy=false })
    return ()=>{ disposed=true }
  })

  function resetPlan() {
    memory.plan=undefined
    ports=blank()
    editing=false
  }
  function prepare(module:'wan'|'lan') {
    if (busy || issue) return
    memory.plan=$state.snapshot(ports)
    location.hash=module
  }
</script>

<svelte:window onhashchange={()=>step=currentStep()}/>

{#snippet status(key:string)}
  {@const r=readings[key]}
  <span class="state-label" class:good={r?.tone==='good'} class:attention={r?.tone==='attention'}>{r?.text??'读取中…'}</span>
{/snippet}

{#snippet destination(path:string, title:string, hint:string)}
  <a href={'#'+path} class="setting"><span><strong>{title}</strong><small>{hint}</small></span><ChevronRight size={17}/></a>
{/snippet}

<main class="setup">
  <div class="page-heading">
    <h1>安装向导</h1>
    <a href="#overview" class="more-link">跳过向导</a>
  </div>
  <nav class="tab-strip" aria-label="向导步骤">
    {#each steps as item,i}
      <a href={'#'+item.id} aria-current={i===step?'step':undefined} class:current={i===step}>
        <span>{i+1}</span>{item.label}
      </a>
    {/each}
  </nav>
  <div class="titlebar">
    <h2 aria-live="polite">{here.title}</h2>
    <button class="icon-action" aria-label="重新读取本机状态" title="重新读取本机状态" disabled={busy} onclick={()=>reload++}><RefreshCw size={17}/></button>
  </div>
  {#if step===0}
    <p>向导只核对本机信息。你可以保持现状，也可以稍后从「系统 → 安装向导」继续。</p>
    <dl aria-live="polite">
      <div><dt>运行环境</dt><dd>{@render status('host')}</dd></div>
      <div><dt>当前入口</dt><dd>{@render status('tls')}</dd></div>
      <div><dt>恢复码</dt><dd>{@render status('codes')}</dd></div>
    </dl>
    <p class="hint"><Info size={17}/>保留控制台或 SSH。不要将管理口用作上网口，也不要将它加入网桥。请通过可信 HTTPS 或本机安全隧道输入服务密钥。</p>
    {@render destination('account','账号安全','将恢复码保存在另一台安全设备上。使用 HTTPS 域名后可绑定 Passkey。')}
    {@render destination('https','HTTPS 管理入口','已由反向代理管理时，请在原代理维护证书。')}
  {:else if step===1}
    <p>接口名称可能包含虚拟网卡。请按接线核对物理端口，沿用现有网络可直接下一步。</p>
    <dl aria-live="polite">
      <div><dt>接口清单</dt><dd>{@render status('interfaces')}</dd></div>
      {#if interfaces.length}
        <div><dt>候选接口</dt><dd class="ports">{#each interfaces as name}<code>{name}</code>{/each}</dd></div>
        <div><dt>已保存的上网口</dt><dd>{savedWan??'未设置'}<small>保存状态不能证明已联网。</small></dd></div>
      {/if}
    </dl>
    {#if interfaces.length>=3||editing}
      <button class="control" aria-expanded={editing} onclick={()=>editing=!editing}>{editing?'收起网口规划':'规划网口'}</button>
      {#if editing}
        <div class="plan">
          <p class="dim">此处适用于独立管理口的首次配置。规划只暂存在当前页面，刷新、退出或离开向导及 WAN / LAN 页面后清除。</p>
          <div class="fields">
            <label>保留管理口
              <select class="control" aria-label="保留管理口" bind:value={ports.management}>
                <option value="">请选择</option>
                {#each interfaces as name}<option value={name}>{name}</option>{/each}
              </select>
            </label>
            <label>上网口（WAN）
              <select class="control" aria-label="上网口（WAN）" bind:value={ports.wan}>
                <option value="">请选择</option>
                {#each interfaces as name}<option value={name}>{name}</option>{/each}
              </select>
            </label>
            <label>上网方式
              <select class="control" aria-label="上网方式" bind:value={ports.mode}>
                {#each Object.entries(modes) as [id,title]}<option value={id}>{title}</option>{/each}
              </select>
            </label>
          </div>
          <fieldset>
            <legend>局域网口（LAN）</legend>
            <div class="row">
              {#each interfaces as name}
                <label class="choice"><input type="checkbox" value={name} bind:group={ports.lan}/>{name}</label>
              {/each}
            </div>
          </fieldset>
          {#if issue}<p class="attention" role="status">{issue}</p>
          {:else}
            <p>保留 {ports.management}，{ports.wan} 使用 {modes[ports.mode]}，{ports.lan.join('、')} 加入 br-lan。</p>
          {/if}
          <div class="row">
            <button class="control" disabled={busy||!!issue} onclick={()=>prepare('wan')}>前往 WAN 表单</button>
            <button class="control" disabled={busy||!!issue} onclick={()=>prepare('lan')}>前往 LAN 表单</button>
            <button class="more-link" onclick={resetPlan}>清除规划</button>
          </div>
          <p class="dim">仅未配置且网口选择为空时可「填入规划」。仍须单独保存、预览和应用。</p>
        </div>
      {/if}
    {:else if !busy && interfaces.length}
      <p class="hint"><Info size={17}/>不足三个候选接口，无法同时保留独立管理口、上网口和局域网口。先核实本地控制台或其他管理通道。</p>
    {/if}
    {@render destination('wan','互联网','确认上级使用 DHCP、固定地址或 PPPoE。')}
    {@render destination('lan','局域网与 DHCP','核对网段、网桥成员和地址池，避免与其他 DHCP 服务冲突。')}
    {@render destination('firewall','防火墙','接入公网前核对可信管理口，确认访问限制与转发规则。')}
  {:else if step===2}
    <p>Ferrite 不上传使用统计。自动更新、自动通知和动态 DNS 在全新安装时默认关闭。升级保留已有设置。</p>
    <dl aria-live="polite">
      <div><dt>Bark</dt><dd>{@render status('bark')}</dd></div>
      <div><dt>动态 DNS</dt><dd>{@render status('ddns')}</dd></div>
    </dl>
    {@render destination('bark','通知与推送加密','启用后向所选服务器发送通知。可按设备加密，设备 Key 仍用于投递。')}
    {@render destination('ddns','动态 DNS','启用的记录会联系解析服务商，使用外部地址查询还会联系查询服务。')}
    {@render destination('tailscale','Tailscale','沿用本机客户端。接入账号和发布路由请单独决定。')}
    <p class="hint"><Info size={17}/>连接检测、测速、证书申请和镜像下载可能访问外部服务。向导不会执行这些操作，也不会启动自动更新。</p>
  {:else}
    <p>如果还没有保存任何模块设置，可以先使用总览。开始改动已有配置前请先备份。</p>
    <dl aria-live="polite"><div><dt>配置备份</dt><dd>{@render status('backup')}</dd></div></dl>
    {@render destination('backups','配置备份与恢复','保存加密文件，把口令分开保管。迁移到新机器时逐项核对网口。')}
    {@render destination('maintenance','系统运维','查看网口、系统盘空间和时间同步，按需下载脱敏诊断摘要。')}
    {@render destination('help','帮助与救援','查阅升级、退回和管理入口失联时的处理步骤。')}
    <p class="hint"><Info size={17}/>完成向导不会应用任何设置。调整网络后须在原模块核对连通性，并在倒计时内确认保留。</p>
  {/if}
  <footer>
    {#if step>0}<a class="control" href={'#'+steps[step-1].id}><ArrowLeft size={16}/>上一步</a>{/if}
    <a class="control primary" href={step===steps.length-1?'#overview':'#'+steps[step+1].id}>
      {step===steps.length-1?'完成向导':'下一步'}<ArrowRight size={16}/>
    </a>
  </footer>
</main>

<style>
  .setup { max-width:var(--form); }
  .tab-strip .current { color:var(--ink); font-weight:610; }
  .current::after { content:''; position:absolute; inset:auto 0 -1px; height:2px; background:var(--brand); }
  .current span { color:var(--hot); }
  .titlebar { flex-wrap:nowrap; }
  .titlebar h2 { min-width:0; }
  p { line-height:1.75; margin-top:var(--s2); }
  .hint,.row,.setting,footer,dl div,.ports,.choice { display:flex; align-items:center; gap:var(--s3); }
  .hint { padding:var(--s4); gap:var(--s2); margin:var(--s5) 0; background:var(--chrome); color:var(--dim); font-size:var(--sm); align-items:baseline; }
  dl { margin:var(--s6) 0; border-top:1px solid var(--line); }
  dl div,.setting { min-height:var(--s14); padding-block:var(--s3); border-bottom:1px solid var(--rule); }
  dt { flex:none; color:var(--dim); }
  dd { margin-left:auto; text-align:right; min-width:0; }
  dd small { display:block; }
  .setting span { flex:1; min-width:0; }
  .setting:hover strong { color:var(--hot); }
  small { color:var(--dim); font-size:var(--sm); display:block; margin-top:var(--s1); }
  .row,.ports { flex-wrap:wrap; }
  .ports { justify-content:flex-end; font:var(--sm)/1.5 var(--mono); }
  .plan { margin-block:var(--s5); }
  .fields { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,195px),1fr)); gap:var(--s4); margin-block:var(--s4); }
  .fields label { display:grid; gap:var(--s2); grid-template-columns:minmax(0,1fr); }
  .choice { min-height:var(--s11); gap:var(--s2); }
  .choice input { flex:none; }
  .plan .row { margin-top:var(--s2); }
  .plan fieldset { min-width:0; }
  footer { margin-top:var(--s6); }
  footer .primary { margin-left:auto; }
  @media(max-width:520px) {
    .tab-strip { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); }
    dl div { display:grid; gap:var(--s1); }
    dd { margin-left:0; text-align:left; }
    .ports { justify-content:flex-start; }
  }
</style>
