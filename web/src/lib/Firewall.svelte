<script lang="ts">
  import { BrickWall, CircleAlert, Eye, LoaderCircle, Play, Plus, RotateCcw, Save, ShieldCheck, Trash2, TriangleAlert } from '@lucide/svelte'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'
  import RuleStats from './RuleStats.svelte'
  import * as fw from './firewall'
  import type { FirewallConfig, ForwardRule, FwApplyResult, FwInterfaces, FwPreview, FwStatus, OpenPortRule } from './firewall'
  import { MODULE_TEXT, STAGE_TEXT, type OutcomeKind } from './wan'

  // ───────── 页面状态 ─────────
  let loadError = $state('')
  let ifs = $state<FwInterfaces>({ interfaces: [], wan_ifaces: [], lan_members: [], lan_net: null })
  let status = $state<FwStatus | null>(null)
  let clockOffset = 0
  let now = $state(Date.now())

  // ───────── 表单 ─────────
  let trusted = $state<string[]>([])
  let allowPing = $state(false)
  let trafficWan = $state('')
  let ruleStats = $state(false)
  let showStats = $state(false)
  let forwards = $state<ForwardRule[]>([])
  let openPorts = $state<OpenPortRule[]>([])
  let forwardIfaces = $state<string[]>([])
  let forceDns = $state(false)
  let fwdDns = $state(false)
  let savedJson = $state('')
  let revision = $state<string | null>(null)

  function buildConfig(): FirewallConfig {
    return {
      trusted_ifaces: [...trusted],
      allow_wan_ping: allowPing,
      traffic_wan: trafficWan || null,
      rule_stats: ruleStats,
      forwards: forwards.map((f) => ({
        name: f.name.trim(),
        proto: f.proto,
        external_port: Number(f.external_port) || 0,
        internal_ip: f.internal_ip.trim(),
        internal_port: Number(f.internal_port) || 0,
        enabled: f.enabled,
      })),
      open_ports: openPorts.map((o) => ({ name: o.name.trim(), proto: o.proto, port: Number(o.port) || 0, enabled: o.enabled })),
      forward_ifaces: [...forwardIfaces],
      forward_ifaces_dns: fwdDns,
      force_lan_dns: forceDns,
    }
  }

  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function fillForm(cfg: FirewallConfig) {
    trusted = [...cfg.trusted_ifaces]
    allowPing = cfg.allow_wan_ping
    trafficWan = cfg.traffic_wan ?? ''
    ruleStats = cfg.rule_stats ?? false
    forwards = cfg.forwards.map((f) => ({ ...f }))
    openPorts = (cfg.open_ports ?? []).map((o) => ({ ...o }))
    forwardIfaces = [...(cfg.forward_ifaces ?? [])]
    forceDns = cfg.force_lan_dns ?? false
    fwdDns = cfg.forward_ifaces_dns ?? false
  }

  async function loadConfig() {
    const r = await fw.getConfig()
    revision = r.revision
    if (r.config) {
      fillForm(r.config)
      savedJson = JSON.stringify(buildConfig())
    } else {
      // 第一次配置：建议值把除 WAN、LAN 之外的网卡（通常是管理口）先列为信任，避免把自己锁在外面
      if (!savedJson) fillForm(r.suggested)
      savedJson = ''
    }
  }

  async function refreshStatus() {
    try {
      const s = await fw.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  $effect(() => {
    Promise.all([loadConfig(), fw.getInterfaces().then((v) => (ifs = v)), refreshStatus()]).catch((e) => (loadError = err(e)))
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
  let previewResult = $state<FwPreview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<FwApplyResult | null>(null)
  let showApply = $state(false)
  let ack = $state(false)
  let applyPassword = $state('')

  function err(e: unknown) {
    return e instanceof Error ? e.message : String(e)
  }

  async function doPreview(keepMessage = false) {
    busy = 'preview'
    if (!keepMessage) message = null
    try {
      previewResult = await fw.preview(buildConfig())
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
      const r = await fw.save(buildConfig())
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
    showApply = false
    ack = false
    busy = 'apply'
    message = null
    applyResult = null
    try {
      applyResult = await fw.apply(revision, password)
      await refreshStatus()
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      busy = ''
    }
  }

  async function decide(confirm: boolean) {
    busy = confirm ? 'confirm' : 'rollback'
    try {
      if (!status?.pending) return
      if (confirm) await fw.confirm(status.pending.change_id)
      else await fw.rollbackNow(status.pending.change_id)
      message = { kind: 'ok', text: confirm ? '已确认，新规则正式生效' : '已回滚，恢复到应用前的规则' }
      applyResult = null
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      await refreshStatus()
      busy = ''
    }
  }

  const applyBlocker = $derived.by(() => {
    if (!status) return '正在加载状态'
    if (!status.agent_available) return 'agent 未连接，只能保存和预览'
    if (status.pending) return '有一个待确认的变更'
    if (status.other_pending) return `${MODULE_TEXT[status.other_pending]} 有一个待确认的变更，请先到 ${MODULE_TEXT[status.other_pending]} 页面确认或回滚`
    if (status.agent_busy) return 'agent 正在执行另一个操作'
    if (!status.has_saved || dirty) return '请先保存，应用的是已保存的配置'
    if (!status.unapplied_changes) return '已保存的配置就是当前生效的配置'
    return ''
  })

  const badge = $derived.by(() => {
    if (status?.pending) return { text: '待确认', cls: 'bg-sky-900 text-sky-200' }
    if (!savedJson) return { text: '尚未保存', cls: 'bg-slate-800 text-slate-300' }
    if (dirty) return { text: '有未保存的修改', cls: 'bg-amber-900 text-amber-200' }
    if (status?.unapplied_changes) return { text: '已保存，尚未应用', cls: 'bg-amber-900 text-amber-200' }
    if (status?.active) return { text: '已生效', cls: 'bg-emerald-900 text-emerald-200' }
    return null
  })

  const OUTCOME_TEXT: Record<OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  function toggleTrusted(name: string, on: boolean) {
    trusted = on ? [...trusted.filter((t) => t !== name), name] : trusted.filter((t) => t !== name)
  }
  // 可选的信任网口：检测到的网卡 + 配置里有但当前没检测到的
  const trustChoices = $derived([...ifs.interfaces, ...trusted.filter((t) => !ifs.interfaces.includes(t))])
  function roleOf(n: string): string {
    if (ifs.wan_ifaces.includes(n)) return 'WAN'
    if (ifs.lan_members.includes(n)) return 'LAN 成员'
    return ''
  }

  function addForward() {
    forwards = [...forwards, { name: '', proto: 'tcp', external_port: 0, internal_ip: '', internal_port: 0, enabled: true }]
  }

  function addOpenPort() {
    openPorts = [...openPorts, { name: '', proto: 'tcp', port: 0, enabled: true }]
  }

  // 允许转发的网口：常用的几个一键添加，其它的手动输入（末尾 * 表示同一前缀的所有网卡）
  const COMMON_FWD = [
    { name: 'docker0', hint: 'Docker 默认网络' },
    { name: 'br-*', hint: 'Docker 自建网络' },
    { name: 'tailscale0', hint: 'Tailscale' },
  ]
  let fwdInput = $state('')
  function addForwardIface(name: string) {
    const n = name.trim()
    if (n && !forwardIfaces.includes(n)) forwardIfaces = [...forwardIfaces, n]
    fwdInput = ''
  }

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
  const cell = 'w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
</script>

<div class="mx-auto max-w-4xl space-y-6 p-6">
  <div class="flex items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><BrickWall size={20} />防火墙与端口转发</h2>
    {#if badge}<span class="rounded-full px-2.5 py-0.5 text-xs {badge.cls}" data-testid="fw-badge">{badge.text}</span>{/if}
  </div>

  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent（负责真正修改系统的 root 进程没有运行）。现在只能<strong>保存和预览</strong>，不能应用。</p>
    </div>
  {/if}

  {#if status?.other_pending}
    <div class="flex gap-2 rounded-xl border border-sky-800 bg-sky-950/40 p-4 text-sm text-sky-200" role="status" data-testid="fw-other-pending">
      <TriangleAlert size={18} class="shrink-0" />
      <p>{MODULE_TEXT[status.other_pending]} 有一个待确认的变更。同一时间只能有一个变更在等确认，请先到 {MODULE_TEXT[status.other_pending]} 页面确认或回滚，再应用防火墙。</p>
    </div>
  {/if}

  <!-- 待确认：倒计时 + 确认 / 回滚 -->
  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="fw-pending">
      <p class="text-lg font-semibold text-sky-100">新规则已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200">
        请确认：LAN 设备能上网、端口转发能从外网访问、你仍能正常打开这个面板，再点「确认保留」。
        <strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的规则。
      </p>
      <div class="mt-4 flex gap-3">
        <button class="flex items-center gap-1.5 rounded-md bg-emerald-600 px-4 py-2 font-medium hover:bg-emerald-500 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(true)}>
          <ShieldCheck size={16} />确认保留
        </button>
        <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => decide(false)}>
          <RotateCcw size={16} />立即回滚
        </button>
      </div>
    </section>
  {:else if status?.last}
    <p class="text-sm text-slate-400" data-testid="fw-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">
        <CircleAlert size={16} class="mt-0.5 shrink-0" />
        这次回滚没有完全成功：内核里的规则或转发开关没能恢复到应用前的样子。请查看 agent 日志（journalctl -u ferrite-agent），
        并用 nft list table inet ferrite 人工检查。
      </p>
    {/if}
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>
      {message.text}
    </p>
  {/if}

  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="fw-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。
        {:else if applyResult.rolled_back}已自动回滚，规则文件、内核里的规则和转发开关都已恢复到应用前的样子。
        {:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <section class="surface padded space-y-3" aria-label="规则命中统计">
    <div class="titlebar">
      <h3 class="font-semibold">规则命中统计</h3>
      <button class="control" aria-expanded={showStats} onclick={() => showStats = !showStats}>
        {showStats ? '收起统计' : '查看统计'}
      </button>
    </div>
    <label class="flex items-center gap-2 text-sm">
      <input type="checkbox" bind:checked={ruleStats} />记录每条防火墙规则的命中次数和字节数
    </label>
    <p class="dim">默认关闭。保存、核对预览并应用防火墙后生效。启停会重建主表并重置内核计数，面板保留近七天汇总。</p>
    {#if showStats}
      {#if status?.pending || status?.other_pending}
        <p class="dim">等待变更确认或回滚后再读取计数。</p>
      {:else}
        <RuleStats />
      {/if}
    {/if}
  </section>

  <!-- 固定行为说明 -->
  <section class="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-300">
    <p class="font-medium text-slate-200">应用后始终生效的基础规则</p>
    <ul class="mt-2 list-disc space-y-1 pl-5">
      <li>LAN 设备经路由器上网（NAT 伪装），并打开 IPv4 转发</li>
      <li>来自外网（WAN）的新连接默认拒绝；已建立的连接和它的回包放行</li>
      <li>LAN（br-lan）和下面勾选的信任网口可以访问路由器上的所有服务</li>
      <li>从外网进来的转发连接，只放行下面「端口转发」里的规则；Docker 等程序自己发布的端口不会从外网放行</li>
      <li>只管理 Ferrite 自己的一张表（inet ferrite），不影响系统里其他的 nftables 规则</li>
    </ul>
  </section>

  <!-- 表单 -->
  <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
    <div>
      <p class="text-sm text-slate-300">信任网口（从这些网卡进来的连接全部放行；lo 和 br-lan 始终信任）</p>
      <div class="mt-2 flex flex-wrap gap-2" data-testid="fw-trusted">
        {#each trustChoices as n (n)}
          {@const role = roleOf(n)}
          <label class="flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm {trusted.includes(n) ? 'border-sky-500 bg-sky-950/40' : 'border-slate-700'} {role ? 'opacity-50' : ''}">
            <input type="checkbox" checked={trusted.includes(n)} disabled={role !== '' && !trusted.includes(n)} onchange={(e) => toggleTrusted(n, e.currentTarget.checked)} />
            {n}
            {#if role}<span class="text-xs text-slate-400">（{role}）</span>{:else if !ifs.interfaces.includes(n)}<span class="text-xs text-amber-300">（当前未检测到）</span>{/if}
          </label>
        {/each}
        {#if trustChoices.length === 0}<span class="text-sm text-slate-500">没有检测到网卡</span>{/if}
      </div>
      <span class="mt-1 block text-xs text-amber-200/80">
        一定要勾选你现在用来访问这个面板的网卡（如果它不是 LAN）。没勾的话预检会发现有人正从这块网卡连着本机，并拒绝应用。
      </span>
    </div>

    <div class="border-t border-slate-800 pt-4 text-sm">
      <label class="flex flex-wrap items-center gap-3">每设备流量统计
        <select class="control" aria-label="流量统计出口" bind:value={trafficWan}>
          <option value="">关闭统计</option>
          {#each ifs.wan_ifaces as iface}
            <option value={iface}>{iface}</option>
          {/each}
          {#if trafficWan && !ifs.wan_ifaces.includes(trafficWan)}
            <option value={trafficWan}>{trafficWan}（待核实）</option>
          {/if}
        </select>
      </label>
      <p class="dim mt-2">拨号上网请选择 pppoe-wan，其他方式选实际 WAN。只统计所选出口与 br-lan 间的转发。保存、预览并应用防火墙后生效，启用前请核对其他规则的差异。关闭后保留历史。</p>
    </div>

    <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={allowPing} aria-label="允许外网 ping" />允许从外网 ping 路由器（限速每秒 10 个）</label>

    <div class="border-t border-slate-800 pt-4">
      <div class="flex items-center justify-between">
        <p class="text-sm text-slate-300">
          端口转发（外网访问路由器的某个端口 → 转给 LAN 里的设备）
          {#if ifs.lan_net}<span class="text-xs text-slate-500">目标须在 {ifs.lan_net} 内</span>{:else}<span class="text-xs text-amber-300">请先配置 LAN</span>{/if}
        </p>
        <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={addForward}><Plus size={14} />添加</button>
      </div>
      {#if forwards.length}
        <div class="mt-2 space-y-2" data-testid="fw-forwards">
          <div class="edit-heading grid grid-cols-[auto_1.3fr_0.8fr_0.8fr_1.3fr_0.8fr_auto] gap-2 text-xs text-slate-500">
            <span>启用</span><span>名称</span><span>协议</span><span>外部端口</span><span>目标设备 IP</span><span>目标端口</span><span></span>
          </div>
          {#each forwards as f, i (i)}
            <div class="edit-row grid grid-cols-[auto_1.3fr_0.8fr_0.8fr_1.3fr_0.8fr_auto] items-center gap-2 {f.enabled ? '' : 'opacity-50'}">
              <label class="edit-field check"><span class="edit-label">启用</span>
                <input type="checkbox" bind:checked={f.enabled} aria-label="启用第 {i + 1} 条" />
              </label>
              <label class="edit-field"><span class="edit-label">名称</span>
                <input class={cell} bind:value={f.name} placeholder="如 NAS" maxlength="32" autocomplete="off" aria-label="第 {i + 1} 条名称" />
              </label>
              <label class="edit-field"><span class="edit-label">协议</span>
                <select class={cell} bind:value={f.proto} aria-label="第 {i + 1} 条协议">
                  <option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP+UDP</option>
                </select>
              </label>
              <label class="edit-field"><span class="edit-label">外部端口</span>
                <input class={cell} type="number" min="1" max="65535" bind:value={f.external_port} aria-label="第 {i + 1} 条外部端口" />
              </label>
              <label class="edit-field"><span class="edit-label">目标设备 IP</span>
                <input class={cell} bind:value={f.internal_ip} placeholder="192.168.50.10" autocomplete="off" aria-label="第 {i + 1} 条目标 IP" />
              </label>
              <label class="edit-field"><span class="edit-label">目标端口</span>
                <input class={cell} type="number" min="1" max="65535" bind:value={f.internal_port} aria-label="第 {i + 1} 条目标端口" />
              </label>
              <button class="rounded-md px-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {i + 1} 条" onclick={() => (forwards = forwards.filter((_, k) => k !== i))}>
                <Trash2 size={16} />
              </button>
            </div>
          {/each}
        </div>
        <p class="mt-2 text-xs text-slate-500">建议在 LAN 页面给目标设备做静态分配，避免它的地址变了转发就失效。</p>
      {:else}
        <p class="mt-1 text-xs text-slate-500">还没有端口转发。</p>
      {/if}
    </div>

    <div class="border-t border-slate-800 pt-4">
      <div class="flex items-center justify-between">
        <p class="text-sm text-slate-300">对外开放的本机端口（外网可以直接连路由器自己的这个端口，IPv4 和 IPv6 都放行）</p>
        <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={addOpenPort}><Plus size={14} />添加</button>
      </div>
      {#if openPorts.length}
        <div class="mt-2 space-y-2" data-testid="fw-open-ports">
          <div class="edit-heading grid grid-cols-[auto_1.5fr_0.8fr_0.8fr_auto] gap-2 text-xs text-slate-500">
            <span>启用</span><span>名称</span><span>协议</span><span>端口</span><span></span>
          </div>
          {#each openPorts as o, i (i)}
            <div class="edit-row grid grid-cols-[auto_1.5fr_0.8fr_0.8fr_auto] items-center gap-2 {o.enabled ? '' : 'opacity-50'}">
              <label class="edit-field check"><span class="edit-label">启用</span>
                <input type="checkbox" bind:checked={o.enabled} aria-label="启用第 {i + 1} 个开放端口" />
              </label>
              <label class="edit-field"><span class="edit-label">名称</span>
                <input class={cell} bind:value={o.name} placeholder="如 Tailscale 直连" maxlength="32" autocomplete="off" aria-label="第 {i + 1} 个开放端口名称" />
              </label>
              <label class="edit-field"><span class="edit-label">协议</span>
                <select class={cell} bind:value={o.proto} aria-label="第 {i + 1} 个开放端口协议">
                  <option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP+UDP</option>
                </select>
              </label>
              <label class="edit-field"><span class="edit-label">端口</span>
                <input class={cell} type="number" min="1" max="65535" bind:value={o.port} aria-label="第 {i + 1} 个开放端口" />
              </label>
              <button class="rounded-md px-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {i + 1} 个开放端口" onclick={() => (openPorts = openPorts.filter((_, k) => k !== i))}>
                <Trash2 size={16} />
              </button>
            </div>
          {/each}
        </div>
        <p class="mt-2 text-xs text-slate-500">只开放确实需要从外网访问的服务。不要开放本面板的端口和 SSH（22）。</p>
      {:else}
        <p class="mt-1 text-xs text-slate-500">没有对外开放任何本机端口。</p>
      {/if}
    </div>

    <div class="border-t border-slate-800 pt-4">
      <p class="text-sm text-slate-300">允许转发的网口</p>
      <div class="mt-2 flex flex-wrap items-center gap-2" data-testid="fw-forward-ifaces">
        {#each forwardIfaces as n (n)}
          <span class="flex items-center gap-1 rounded-md border border-sky-500 bg-sky-950/40 px-2.5 py-1 text-sm">
            {n}
            <button class="text-slate-400 hover:text-red-300" aria-label="移除 {n}" onclick={() => (forwardIfaces = forwardIfaces.filter((x) => x !== n))}><Trash2 size={14} /></button>
          </span>
        {/each}
        {#each COMMON_FWD.filter((c) => !forwardIfaces.includes(c.name)) as c (c.name)}
          <button class="flex items-center gap-1 rounded-md border border-dashed border-slate-600 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800" onclick={() => addForwardIface(c.name)}>
            <Plus size={12} />{c.name}<span class="text-slate-500">（{c.hint}）</span>
          </button>
        {/each}
        <input
          class="w-36 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500"
          bind:value={fwdInput}
          placeholder="其它网卡，如 wg0"
          maxlength="15"
          autocomplete="off"
          aria-label="输入允许转发的网口"
          onkeydown={(e) => e.key === 'Enter' && addForwardIface(fwdInput)}
        />
        <button class="rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800 disabled:opacity-40" disabled={!fwdInput.trim()} onclick={() => addForwardIface(fwdInput)}>添加</button>
      </div>
      <span class="mt-1 block text-xs text-slate-500">
        普通转发口可上网并与主网互访。末尾加 * 匹配同前缀的网卡，例如 br-*。通配会排除信任口。
        同时在信任和转发列表中明确填写的网口，只允许与主网双向转发。访问路由器本机的权限由信任设置决定。
      </span>
      <label class="mt-3 flex items-center gap-2 text-sm" data-testid="fw-forward-dns">
        <input type="checkbox" bind:checked={fwdDns} disabled={forwardIfaces.length === 0 && !fwdDns} aria-label="允许转发的网口使用路由器 DNS" />这些网口里的设备可以使用路由器的 DNS
      </label>
      <span class="mt-1 block pl-6 text-xs text-slate-500">
        只放行它们访问路由器的 53 端口（udp 和 tcp），不放行别的本机服务。容器把路由器当 DNS 时需要勾上
        （Docker 自建网络的容器即使写的是 127.0.0.11，查询也会以容器地址发到路由器）。
      </span>
    </div>

    <div class="border-t border-slate-800 pt-4">
      <label class="flex items-center gap-2 text-sm">
        <input type="checkbox" bind:checked={forceDns} aria-label="强制局域网用路由器 DNS" />强制局域网使用路由器的 DNS
      </label>
      <span class="mt-1 block pl-6 text-xs text-slate-500">
        局域网设备发往任何外部 DNS 服务器（53 端口）的查询，都改送给路由器自己处理（例如交给 AdGuard Home 过滤广告）。
        IPv6 启用时也包括 IPv6 查询（改送到路由器的 ULA 地址）。加密 DNS（DoH、DoT）不受影响。
      </span>
    </div>

    <div class="flex flex-wrap items-center gap-3 border-t border-slate-800 pt-4">
      <button class="flex items-center gap-1.5 rounded-md border border-slate-600 px-4 py-2 hover:bg-slate-800 disabled:opacity-50" disabled={busy !== ''} onclick={() => doPreview()}>
        {#if busy === 'preview'}<LoaderCircle size={16} class="animate-spin" />{:else}<Eye size={16} />{/if}预览变更
      </button>
      <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy !== '' || !dirty} onclick={doSave}>
        {#if busy === 'save'}<LoaderCircle size={16} class="animate-spin" />{:else}<Save size={16} />{/if}保存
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
        <span class="text-sm text-slate-400">正在预检、加载规则并检查…</span>
      {:else if applyBlocker && status}
        <span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>
      {/if}
    </div>
  </section>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="fw-preview">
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
          {previewResult.diff_base === 'disk' ? '与磁盘上现有规则文件相比的变化' : '与面板记录的上次生效规则相比的变化'}
        </h4>
        {#if previewResult.diff_base === 'panel_record'}
          <p class="mb-2 text-xs text-amber-300">agent 未连接，读不到磁盘上的真实文件；实际变化可能和这里不同。</p>
        {/if}
        <DiffView diffs={previewResult.diff} />
      </div>

      <div>
        <h4 class="mb-2 text-sm text-slate-300">agent 预检（真实工具 nft -c、防锁死检查）</h4>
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
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="fw-apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="fw-apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用防火墙规则</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>这会<strong>真正修改这台机器的防火墙</strong>：加载 Ferrite 的 nftables 规则、打开 IPv4 转发，并设为开机自动加载。</li>
        <li>不在信任区的网卡上，新的入站连接会被拒绝。</li>
        <li>agent 会先用 nft -c 预检并检查会不会把你锁在外面；任何一步失败都会把规则和转发开关恢复原样。</li>
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复。</li>
      </ul>
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解，这会改动防火墙</label>
      <label class="mt-3 block text-sm">当前管理员密码
        <input class="mt-1 w-full rounded-md border border-slate-600 bg-slate-900 px-3 py-2" type="password" autocomplete="current-password" maxlength="512" bind:value={applyPassword} />
      </label>
      <p class="mt-1 text-xs text-slate-500">只能从局域网 HTTPS 管理入口或本机应用；HTTPS 有待确认变更时需先处理。</p>
      <div class="mt-5 flex justify-end gap-2">
        <button class="rounded-md border border-slate-600 px-4 py-2 text-sm hover:bg-slate-800" onclick={() => { showApply = false; ack = false; applyPassword = '' }}>取消</button>
        <button class="rounded-md bg-amber-600 px-4 py-2 text-sm font-medium hover:bg-amber-500 disabled:opacity-40" disabled={!ack || !applyPassword} onclick={doApply}>应用</button>
      </div>
    </div>
  </div>
{/if}
