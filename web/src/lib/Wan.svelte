<script lang="ts">
  import { CircleAlert, Info, LoaderCircle, Play, RotateCcw, ShieldCheck, TriangleAlert } from '@lucide/svelte'
  import ModuleNav from './ModuleNav.svelte'
  import PortSuggestion from './PortSuggestion.svelte'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'
  import * as wan from './wan'
  import type { ApplyResult, Mode, ModemAccess, Preview, WanConfig, WanStatus } from './wan'

  // ───────── 页面状态 ─────────
  let loadError = $state('')
  let configLoaded = $state(false)
  let ifaces = $state<string[]>([])
  let status = $state<WanStatus | null>(null)
  let clockOffset = 0 // 服务器时间 - 浏览器时间，用来校正倒计时
  let now = $state(Date.now())

  // ───────── 表单（每种方式的字段各自保留，切换方式不会丢） ─────────
  let mode = $state<Mode>('dhcp')
  let iface = $state('')
  let useDns = $state(true)
  let sendHostname = $state(true)
  let address = $state('')
  let gateway = $state('')
  let dnsText = $state('')
  let username = $state('')
  let password = $state('')
  let mtu = $state(1492)
  let serviceName = $state('')
  let usePeerDns = $state(true)
  let modemMode = $state<'off' | 'dhcp' | 'static'>('off')
  let modemAddress = $state('')
  let passwordSet = $state(false)
  let savedJson = $state('') // 已保存配置的规范化 JSON；空串表示还没保存过
  let revision = $state<string | null>(null) // 已保存配置的版本号，应用时带回去

  function buildConfig(): WanConfig {
    if (mode === 'dhcp') return { mode, iface, use_dns: useDns, send_hostname: sendHostname }
    if (mode === 'static') {
      const dns = dnsText.split(/[\s,，]+/).filter(Boolean)
      return { mode, iface, address: address.trim(), gateway: gateway.trim(), dns }
    }
    const modem: ModemAccess | null = modemMode === 'dhcp' ? { mode: 'dhcp' } : modemMode === 'static' ? { mode: 'static', address: modemAddress.trim() } : null
    return { mode, iface, username, password, mtu: Number(mtu), service_name: serviceName.trim() || null, use_peer_dns: usePeerDns, modem }
  }

  const formJson = $derived(JSON.stringify(buildConfig()))
  // 密码框里填了东西也算“有修改”（留空表示沿用原密码）
  const dirty = $derived(formJson !== savedJson || password !== '')

  function fillForm(cfg: WanConfig) {
    mode = cfg.mode
    iface = cfg.iface
    if (cfg.mode === 'dhcp') {
      useDns = cfg.use_dns
      sendHostname = cfg.send_hostname
    } else if (cfg.mode === 'static') {
      address = cfg.address
      gateway = cfg.gateway
      dnsText = cfg.dns.join(', ')
    } else {
      username = cfg.username
      password = ''
      mtu = cfg.mtu
      serviceName = cfg.service_name ?? ''
      usePeerDns = cfg.use_peer_dns ?? true
      modemMode = cfg.modem?.mode ?? 'off'
      modemAddress = cfg.modem?.mode === 'static' ? cfg.modem.address : ''
    }
  }

  async function loadConfig() {
    const r = await wan.getConfig()
    passwordSet = r.password_set
    revision = r.revision
    if (r.config) {
      fillForm(r.config)
      savedJson = JSON.stringify(buildConfig())
    } else {
      savedJson = ''
    }
    configLoaded = true
  }

  async function refreshStatus() {
    try {
      const s = await wan.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = e instanceof Error ? e.message : String(e)
    }
  }

  // 进入页面：加载配置、网卡列表、状态；之后每 2 秒刷新状态，每 250ms 刷新倒计时
  $effect(() => {
    Promise.all([loadConfig(), wan.getInterfaces().then((v) => (ifaces = v)), refreshStatus()]).catch(
      (e) => (loadError = e instanceof Error ? e.message : String(e)),
    )
    const poll = setInterval(refreshStatus, 2000)
    const tick = setInterval(() => (now = Date.now()), 250)
    return () => {
      clearInterval(poll)
      clearInterval(tick)
    }
  })

  const remainingSec = $derived(
    status?.pending ? Math.max(0, Math.ceil((status.pending.deadline_ms - (now + clockOffset)) / 1000)) : 0,
  )

  // ───────── 预览 / 保存 / 应用 ─────────
  let busy = $state<'' | 'preview' | 'save' | 'apply' | 'confirm' | 'rollback'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let previewResult = $state<Preview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<ApplyResult | null>(null)
  let showApply = $state(false)
  let ack = $state(false)
  let applyPassword = $state('')
  // 防火墙未生效时，需要单独确认入站过滤由其他工具负责
  let ackNoFirewall = $state(false)
  const needsFirewallAck = $derived(status?.firewall_active === false)

  const err = (e: unknown) => (e instanceof Error ? e.message : String(e))

  // keepMessage：保存后自动预览时，不要把“已保存”的提示冲掉
  async function doPreview(keepMessage = false) {
    busy = 'preview'
    if (!keepMessage) message = null
    try {
      previewResult = await wan.preview(buildConfig())
      previewFor = formJson
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doSave() {
    busy = 'save'
    message = null
    try {
      const r = await wan.save(buildConfig())
      await loadConfig()
      await refreshStatus()
      const warn = r.issues.filter((i) => i.level === 'warning').map((i) => i.message)
      message = { kind: 'ok', text: '已保存（只保存在面板里，还没有改动系统）' + (warn.length ? `。提醒：${warn.join('；')}` : '') }
      busy = ''
      await doPreview(true)
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doApply() {
    const password = applyPassword
    applyPassword = ''
    const withoutFirewall = needsFirewallAck && ackNoFirewall
    showApply = false
    ack = false
    ackNoFirewall = false
    busy = 'apply'
    message = null
    applyResult = null
    try {
      applyResult = await wan.apply(revision, password, withoutFirewall)
      await refreshStatus()
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function doConfirm() {
    busy = 'confirm'
    try {
      if (!status?.pending) return
      await wan.confirm(status.pending.change_id)
      message = { kind: 'ok', text: '已确认，新配置正式生效' }
      applyResult = null
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      await refreshStatus()
      busy = ''
    }
  }

  async function doRollback() {
    busy = 'rollback'
    try {
      if (!status?.pending) return
      await wan.rollbackNow(status.pending.change_id)
      message = { kind: 'ok', text: '已回滚，恢复到应用前的配置' }
      applyResult = null
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      await refreshStatus()
      busy = ''
    }
  }

  // 应用按钮能不能点、为什么不能点
  const applyBlocker = $derived.by(() => {
    if (!status) return '正在加载状态'
    if (!status.agent_available) return 'agent 未连接，只能保存和预览'
    if (status.pending) return '有一个待确认的变更'
    if (status.other_pending) return `${wan.MODULE_TEXT[status.other_pending]} 有一个待确认的变更，请先到 ${wan.MODULE_TEXT[status.other_pending]} 页面确认或回滚`
    if (status.agent_busy) return 'agent 正在执行另一个操作'
    if (!status.has_saved || dirty) return '请先保存，应用的是已保存的配置'
    if (!status.unapplied_changes) return '已保存的配置就是当前生效的配置'
    return ''
  })

  const badge = $derived.by(() => {
    if (status?.pending) return { text: '待确认', cls: 'attention' }
    if (!savedJson) return { text: '尚未保存', cls: '' }
    if (dirty) return { text: '有未保存的修改', cls: 'attention' }
    if (status?.unapplied_changes) return { text: '已保存，尚未应用', cls: 'attention' }
    if (status?.has_applied) return { text: '已生效', cls: 'good' }
    return null
  })

  const OUTCOME_TEXT: Record<wan.OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  const MODES: { id: Mode; label: string; hint: string }[] = [
    { id: 'dhcp', label: 'DHCP', hint: '光猫/上级路由自动分配地址' },
    { id: 'static', label: '静态 IP', hint: '运营商给了固定地址' },
    { id: 'pppoe', label: 'PPPoE 拨号', hint: '用宽带账号密码拨号' },
  ]

</script>

<div class="page-heading">
    <h1>互联网</h1>
    {#if badge}<span class="state-label {badge.cls}" data-testid="wan-badge">{badge.text}</span>{/if}
</div>
<ModuleNav group="network" view="wan"/>
<div class="wan">
  <PortSuggestion target="wan" {status} interfaces={ifaces}
    saved={!!savedJson} blocked={!configLoaded||busy!==''||!!loadError} edited={!!iface || mode !== 'dhcp'}
    fill={plan=>{iface=plan.wan;mode=plan.mode}}/>
  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent（负责真正修改系统的 root 进程没有运行）。现在只能<strong>保存和预览</strong>，不能应用。</p>
    </div>
  {/if}

  <!-- 待确认：倒计时 + 确认 / 回滚 -->
  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="wan-pending">
      <p class="text-lg font-semibold text-sky-100">新配置已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200">
        如果网络正常、你还能看到这个页面，请点「确认保留」。
        <strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的配置。
      </p>
      <div class="mt-4 flex gap-3">
        <button class="flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-2 font-medium hover:bg-emerald-500 disabled:opacity-50" disabled={busy !== ''} onclick={doConfirm}>
          <ShieldCheck size={16} />确认保留
        </button>
        <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={doRollback}>
          <RotateCcw size={16} />立即回滚
        </button>
      </div>
    </section>
  {:else if status?.last}
    <p class="text-sm text-slate-400" data-testid="wan-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert" data-testid="wan-unclean">
        <CircleAlert size={16} class="mt-0.5 shrink-0" />
        这次回滚没有完全成功：有配置文件没能恢复或服务没能重新启动。请查看 agent 日志（journalctl -u ferrite-agent）并人工检查网络配置。
      </p>
    {/if}
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>
      {message.text}
    </p>
  {/if}

  <!-- 应用失败的详细报告 -->
  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="wan-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{wan.STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。
        {:else if applyResult.rolled_back}已自动回滚，系统已恢复到应用前的样子。
        {:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <div class="fields">
    <section class="form-section">
      <h2>外网连接</h2>
      <div>
        <label class="field"><span>物理接口</span>
          <select class="control" bind:value={iface} aria-label="WAN 网卡">
            <option value="" disabled>请选择</option>
            {#each ifaces as n (n)}<option value={n}>{n}</option>{/each}
            {#if iface && !ifaces.includes(iface)}<option value={iface}>{iface}（当前未检测到）</option>{/if}
          </select>
          <small>请避开当前连接面板的管理网卡。</small>
        </label>
        <label class="field"><span>上网方式</span>
          <select class="control" aria-label="上网方式" bind:value={mode}>
            {#each MODES as m}<option value={m.id}>{m.label}</option>{/each}
          </select>
          <small>{MODES.find(m=>m.id===mode)?.hint}</small>
        </label>
      </div>
    </section>
    {#if mode==='dhcp'}
      <section class="form-section">
        <h2>DHCP 设置</h2>
        <div>
          <label class="check"><input type="checkbox" bind:checked={useDns}/>使用上级分配的 DNS</label>
          <label class="check"><input type="checkbox" bind:checked={sendHostname}/>向上级报告本机主机名</label>
        </div>
      </section>
    {:else if mode==='static'}
      <section class="form-section">
        <h2>静态地址</h2>
        <div>
          <label class="field"><span>IP 地址 / 掩码</span><input class="control" bind:value={address} placeholder="203.0.113.5/24" autocomplete="off"/></label>
          <label class="field"><span>网关</span><input class="control" bind:value={gateway} placeholder="203.0.113.1" autocomplete="off"/></label>
          <label class="field"><span>DNS</span><input class="control" bind:value={dnsText} placeholder="223.5.5.5, 119.29.29.29" autocomplete="off"/>
            <small>多个地址用逗号或空格分隔。</small>
          </label>
        </div>
      </section>
    {:else}
      <section class="form-section">
        <h2>拨号设置</h2>
        <div>
          <label class="field"><span>宽带账号</span><input class="control" bind:value={username} autocomplete="off"/></label>
          <label class="field"><span>宽带密码</span>
            <input class="control" type="password" bind:value={password} autocomplete="new-password"/>
            {#if passwordSet}<small>已设置，留空保留当前密码。</small>{/if}
          </label>
          <label class="field"><span>MTU</span><input class="control" type="number" min="576" max="1492" bind:value={mtu}/></label>
          <label class="field"><span>服务名（可选）</span><input class="control" bind:value={serviceName} placeholder="由运营商指定" autocomplete="off"/></label>
          <label class="check"><input type="checkbox" bind:checked={usePeerDns} aria-label="使用运营商 DNS"/>
            <span>使用运营商下发的 DNS
              <small>用于 DNS 页的「跟随 WAN」，Debian 也会更新本机 /etc/resolv.conf。</small>
            </span>
          </label>
        </div>
      </section>
      <section class="form-section" data-testid="wan-modem">
        <h2>光猫管理</h2>
        <div>
          <label class="field"><span>管理地址</span>
            <select class="control" bind:value={modemMode}>
              <option value="off">不需要</option><option value="dhcp">自动获取（DHCP）</option><option value="static">手动指定地址</option>
            </select>
            <small>拨号网卡将使用独立地址访问光猫。光猫网段不能与局域网重叠，不使用光猫的网关或 DNS。</small>
          </label>
          {#if modemMode==='static'}
            <label class="field"><span>本机地址 / 掩码</span><input class="control" bind:value={modemAddress} placeholder="192.168.1.2/24" autocomplete="off" aria-label="光猫网段里的本机地址"/></label>
          {/if}
        </div>
      </section>
    {/if}
    <div class="footer">
      <span class="dim"><Info size={16}/>保存草稿不会更改当前网络。</span>
      <button class="control" disabled={busy!==''||!dirty} onclick={doSave}>
        {#if busy==='save'}<LoaderCircle size={16} class="animate-spin"/>{/if}保存草稿
      </button>
      <button class="control primary" disabled={busy!==''} onclick={()=>doPreview()}>
        {#if busy==='preview'}<LoaderCircle size={16} class="animate-spin"/>{/if}预览变更
      </button>
      <button
        class="flex items-center gap-1.5 rounded-md bg-amber-600 px-4 py-2 font-medium hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-40"
        disabled={busy !== '' || applyBlocker !== ''}
        title={applyBlocker}
        onclick={() => (showApply = true)}
      >
        {#if busy === 'apply'}<LoaderCircle size={16} class="animate-spin" />{:else}<Play size={16} />{/if}应用
      </button>
      {#if busy === 'apply'}
        <span class="text-sm text-slate-400">正在预检、写入并检查服务状态（PPPoE 最多约 40 秒）…</span>
      {:else if applyBlocker && status}
        <span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>
      {/if}
    </div>
  </div>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="wan-preview">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold">预览</h3>
        {#if previewFor !== formJson}<span class="text-xs text-amber-300">表单已修改，这份预览已过期，请重新预览</span>{/if}
      </div>

      {#if previewResult.issues.length}
        <ul class="space-y-1 text-sm">
          {#each previewResult.issues as i, k (k)}
            <li class={i.level === 'error' ? 'text-red-300' : 'text-amber-300'}>{i.level === 'error' ? '错误' : '提醒'}：{i.message}</li>
          {/each}
        </ul>
      {/if}

      <div>
        <h4 class="mb-2 text-sm text-slate-300">
          {previewResult.diff_base === 'disk' ? '与磁盘上现有文件相比的变化' : '与面板记录的上次生效配置相比的变化'}
        </h4>
        {#if previewResult.diff_base === 'panel_record'}
          <p class="mb-2 text-xs text-amber-300" data-testid="diff-base-note">
            agent 未连接，读不到磁盘上的真实文件；如果有人手工改过配置，实际变化可能和这里不同。
          </p>
        {/if}
        <DiffView diffs={previewResult.diff} />
      </div>

      <div>
        <h4 class="mb-2 text-sm text-slate-300">agent 预检（真实工具）</h4>
        {#if !previewResult.agent_available}
          <p class="text-sm text-amber-300">agent 未连接，无法做真实工具预检。</p>
        {:else if previewResult.agent_error}
          <p class="text-sm text-red-300">{previewResult.agent_error}</p>
        {:else if previewResult.checks.length === 0}
          <p class="text-sm text-slate-400">先修正上面的错误，才会进行预检。</p>
        {:else}
          <CheckList checks={previewResult.checks} />
        {/if}
      </div>
    </section>
  {/if}
</div>

<!-- 应用前的确认弹窗 -->
{#if showApply}
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用 WAN 配置</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>这会<strong>真正修改这台机器的外网设置</strong>，期间外网可能短暂中断。</li>
        <li>agent 会先预检，再写入并检查服务状态；任何一步失败都会自动恢复原样。</li>
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复。</li>
      </ul>
      {#if needsFirewallAck}
        <p class="mt-3 flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert" data-testid="wan-no-firewall">
          <TriangleAlert size={16} class="mt-0.5 shrink-0" />Ferrite 防火墙还没有生效。拨号后，本机的 SSH、面板等服务可能直接暴露在公网。建议先到「防火墙」应用规则。
        </p>
        <label class="mt-3 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ackNoFirewall} />入站过滤由其他工具负责，我已核实</label>
      {/if}
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解，这会改动网络</label>
      <label class="mt-3 block text-sm">当前管理员密码
        <input class="mt-1 w-full rounded-md border border-slate-600 bg-slate-900 px-3 py-2" type="password" autocomplete="current-password" maxlength="512" bind:value={applyPassword} />
      </label>
      <p class="mt-1 text-xs text-slate-500">只能从局域网 HTTPS 管理入口或本机应用；HTTPS 有待确认变更时需先处理。</p>
      <div class="mt-5 flex justify-end gap-2">
        <button class="rounded-md border border-slate-600 px-4 py-2 text-sm hover:bg-slate-800" onclick={() => { showApply = false; ack = false; applyPassword = ''; ackNoFirewall = false }}>取消</button>
        <button class="rounded-md bg-amber-600 px-4 py-2 text-sm font-medium hover:bg-amber-500 disabled:opacity-40" disabled={!ack || !applyPassword || (needsFirewallAck && !ackNoFirewall)} onclick={doApply}>应用</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .wan { max-width:var(--form); display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s6); }
  .page-heading { padding-bottom:0; }
  .form-section > h2 { padding-top:var(--s2); }
  .field { display:grid; grid-template-columns:minmax(130px,30%) minmax(0,1fr); gap:var(--s1) var(--s3); align-items:baseline; }
  .field > span { font-weight:540; color:var(--ink); }
  .form-section>div { display:grid; gap:var(--s5); max-width:575px; }
  .field .control { width:100%; min-height:var(--s10); font-size:var(--text); font-weight:400; }
  small { display:block; font-size:var(--sm); color:var(--dim); }
  .field small { grid-column:2; }
  .check { display:flex; align-items:baseline; gap:var(--s2); }
  .footer { display:flex; flex-wrap:wrap; gap:var(--s3); align-items:center; justify-content:flex-end; border-top:1px solid var(--line); padding-top:var(--s6); }
  .footer .dim { display:flex; align-items:center; gap:var(--s2); margin-right:auto; }
  .footer span:not(.dim) { width:100%; text-align:right; }
  .footer button:disabled { opacity:.45; }
  @media(max-width:760px) {
    .wan { gap:var(--s5); }
    .field { grid-template-columns:minmax(0,1fr); gap:var(--s2); }
    .field .control { font-size:1rem; }
    .field small { grid-column:1; }
    .form-section h2 { padding:0; }
    .footer { gap:var(--s2); }
    .footer .dim { width:100%; margin-bottom:var(--s2); }
    .footer button { flex:1; white-space:nowrap; padding-inline:var(--s2); }
  }
</style>
