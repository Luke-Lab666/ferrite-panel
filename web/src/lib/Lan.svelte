<script lang="ts">
  import { CircleAlert, Eye, LoaderCircle, Network, Pin, Play, Plus, RefreshCw, RotateCcw, Save, ShieldCheck, Trash2, TriangleAlert } from '@lucide/svelte'
  import PortSuggestion from './PortSuggestion.svelte'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'
  import * as lan from './lan'
  import type { DhcpLease, LanApplyResult, LanConfig, LanPreview, LanStatus, StaticLease } from './lan'
  import { MODULE_TEXT, STAGE_TEXT, type OutcomeKind } from './wan'

  // ───────── 页面状态 ─────────
  let loadError = $state('')
  let configLoaded = $state(false)
  let ifaces = $state<string[]>([])
  let wanIface = $state<string | null>(null)
  let status = $state<LanStatus | null>(null)
  let clockOffset = 0
  let now = $state(Date.now())

  // ───────── 表单 ─────────
  let members = $state<string[]>([])
  let address = $state('')
  let dhcpEnabled = $state(true)
  let rangeStart = $state('')
  let rangeEnd = $state('')
  let leaseMinutes = $state(720)
  let dnsText = $state('')
  let dnsRouter = $state(false)
  let staticLeases = $state<StaticLease[]>([])
  let savedJson = $state('')
  let revision = $state<string | null>(null)

  function buildConfig(): LanConfig {
    return {
      members: [...members],
      address: address.trim(),
      dhcp: {
        enabled: dhcpEnabled,
        range_start: rangeStart.trim(),
        range_end: rangeEnd.trim(),
        lease_minutes: Number(leaseMinutes),
        dns_router: dnsRouter,
        dns_servers: dnsText.split(/[\s,，]+/).filter(Boolean),
        static_leases: staticLeases.map((l) => ({ mac: l.mac.trim(), ip: l.ip.trim(), hostname: l.hostname.trim() })),
      },
    }
  }

  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function fillForm(cfg: LanConfig) {
    members = [...cfg.members]
    address = cfg.address
    dhcpEnabled = cfg.dhcp.enabled
    rangeStart = cfg.dhcp.range_start
    rangeEnd = cfg.dhcp.range_end
    leaseMinutes = cfg.dhcp.lease_minutes
    dnsRouter = cfg.dhcp.dns_router ?? false
    dnsText = cfg.dhcp.dns_servers.join(', ')
    staticLeases = cfg.dhcp.static_leases.map((l) => ({ ...l }))
  }

  async function loadConfig() {
    const r = await lan.getConfig()
    revision = r.revision
    if (r.config) {
      fillForm(r.config)
      savedJson = JSON.stringify(buildConfig())
    } else {
      // 第一次配置：填上建议值，但仍算“尚未保存”
      if (!savedJson && !address) fillForm(r.suggested)
      savedJson = ''
    }
    configLoaded = true
  }

  async function refreshStatus() {
    try {
      const s = await lan.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  // ───────── 租约 ─────────
  let leases = $state<DhcpLease[]>([])
  let leasesNow = $state(0)
  let leasesError = $state('')
  async function refreshLeases() {
    try {
      const r = await lan.getLeases()
      leases = r.leases
      leasesNow = r.server_now_unix
      leasesError = ''
    } catch (e) {
      leasesError = err(e)
    }
  }

  function leaseLeft(l: DhcpLease): string {
    if (l.expires_unix === 0) return '永久'
    const s = l.expires_unix - leasesNow
    if (s <= 0) return '已过期'
    if (s < 3600) return `${Math.ceil(s / 60)} 分钟`
    return `${Math.floor(s / 3600)} 小时 ${Math.round((s % 3600) / 60)} 分钟`
  }

  /** 把一条动态租约固定下来：加到静态分配表单里（还要保存、应用才生效） */
  function pinLease(l: DhcpLease) {
    if (staticLeases.some((s) => s.mac.toLowerCase() === l.mac.toLowerCase())) return
    // 仅展示的 DHCP 名称可能含下划线、点或中文，不能直接写入静态主机名。
    const name = l.hostname ?? ''
    const hostname = /^(?!-)[a-zA-Z0-9-]{1,63}$/.test(name) && !name.endsWith('-') ? name : ''
    staticLeases = [...staticLeases, { mac: l.mac, ip: l.ip, hostname }]
  }

  $effect(() => {
    Promise.all([
      loadConfig(),
      lan.getInterfaces().then((v) => {
        ifaces = v.interfaces
        wanIface = v.wan_iface
      }),
      refreshStatus(),
      refreshLeases(),
    ]).catch((e) => (loadError = err(e)))
    const poll = setInterval(refreshStatus, 2000)
    const leasePoll = setInterval(refreshLeases, 5000)
    const tick = setInterval(() => (now = Date.now()), 250)
    return () => {
      clearInterval(poll)
      clearInterval(leasePoll)
      clearInterval(tick)
    }
  })

  const remainingSec = $derived(
    status?.pending ? Math.max(0, Math.ceil((status.pending.deadline_ms - (now + clockOffset)) / 1000)) : 0,
  )

  // ───────── 预览 / 保存 / 应用 ─────────
  let busy = $state<'' | 'preview' | 'save' | 'apply' | 'confirm' | 'rollback'>('')
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let previewResult = $state<LanPreview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<LanApplyResult | null>(null)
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
      previewResult = await lan.preview(buildConfig())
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
      const r = await lan.save(buildConfig())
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
      applyResult = await lan.apply(revision, password)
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
      if (confirm) await lan.confirm(status.pending.change_id)
      else await lan.rollbackNow(status.pending.change_id)
      message = { kind: 'ok', text: confirm ? '已确认，新配置正式生效' : '已回滚，恢复到应用前的配置' }
      applyResult = null
    } catch (e) {
      message = { kind: 'error', text: err(e) }
    } finally {
      await refreshStatus()
      await refreshLeases()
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
    if (status?.has_applied) return { text: '已生效', cls: 'bg-emerald-900 text-emerald-200' }
    return null
  })

  const OUTCOME_TEXT: Record<OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  function toggleMember(name: string, on: boolean) {
    members = on ? [...members.filter((m) => m !== name), name] : members.filter((m) => m !== name)
  }
  // 复选框列表：检测到的网卡 + 配置里有但当前没检测到的
  const memberChoices = $derived([...ifaces, ...members.filter((m) => !ifaces.includes(m))])

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
  const cell = 'w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
</script>

<div class="mx-auto max-w-4xl space-y-6 p-6">
  <div class="flex items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><Network size={20} />LAN 局域网与 DHCP</h2>
    {#if badge}<span class="rounded-full px-2.5 py-0.5 text-xs {badge.cls}" data-testid="lan-badge">{badge.text}</span>{/if}
  </div>

  <PortSuggestion target="lan" {status} interfaces={ifaces}
    saved={!!savedJson} blocked={!configLoaded||busy!==''||!!loadError} edited={members.length>0}
    savedWan={wanIface} fill={plan=>{members=[...plan.lan]}}/>
  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent（负责真正修改系统的 root 进程没有运行）。现在只能<strong>保存和预览</strong>，不能应用。</p>
    </div>
  {/if}

  {#if status?.other_pending}
    <div class="flex gap-2 rounded-xl border border-sky-800 bg-sky-950/40 p-4 text-sm text-sky-200" role="status" data-testid="lan-other-pending">
      <TriangleAlert size={18} class="shrink-0" />
      <p>{MODULE_TEXT[status.other_pending]} 有一个待确认的变更。同一时间只能有一个变更在等确认，请先到 {MODULE_TEXT[status.other_pending]} 页面确认或回滚，再应用 LAN。</p>
    </div>
  {/if}

  <!-- 待确认：倒计时 + 确认 / 回滚 -->
  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="lan-pending">
      <p class="text-lg font-semibold text-sky-100">新配置已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200">
        请用一台接在 LAN 口上的设备确认能拿到地址、能 ping 通路由器，再点「确认保留」。
        <strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的配置。
      </p>
      {#if applyResult?.result === 'applied' && applyResult.transitional}
        <p class="mt-2 text-sm text-amber-200" data-testid="lan-transitional">
          你改了 LAN 地址：确认前新旧两个地址都能访问路由器；确认后旧地址会被去掉，之后请用新地址访问。
        </p>
      {/if}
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
    <p class="text-sm text-slate-400" data-testid="lan-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">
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

  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="lan-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。
        {:else if applyResult.rolled_back}已自动回滚，所有 LAN 配置文件和 DHCP 服务都已恢复到应用前的样子。
        {:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <!-- 表单 -->
  <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
    <div>
      <p class="text-sm text-slate-300">LAN 网口（勾选的网口会一起挂到网桥 br-lan 上）</p>
      <div class="mt-2 flex flex-wrap gap-2" data-testid="lan-members">
        {#each memberChoices as n (n)}
          {@const isWan = n === wanIface}
          <label class="flex items-center gap-2 rounded-md border px-3 py-1.5 text-sm {members.includes(n) ? 'border-sky-500 bg-sky-950/40' : 'border-slate-700'} {isWan ? 'opacity-50' : ''}">
            <input type="checkbox" checked={members.includes(n)} disabled={isWan && !members.includes(n)} onchange={(e) => toggleMember(n, e.currentTarget.checked)} />
            {n}
            {#if isWan}<span class="text-xs text-slate-400">（WAN）</span>{:else if !ifaces.includes(n)}<span class="text-xs text-amber-300">（当前未检测到）</span>{/if}
          </label>
        {/each}
        {#if memberChoices.length === 0}<span class="text-sm text-slate-500">没有检测到网卡</span>{/if}
      </div>
      <span class="mt-1 block text-xs text-slate-500">不要勾选你现在用来访问这个面板的网卡：挂到网桥上后，它自己的地址会失效。</span>
    </div>

    <label class="block text-sm">
      <span class="text-slate-300">路由器 LAN 地址/掩码</span>
      <input class={input} bind:value={address} placeholder="192.168.50.1/24" autocomplete="off" aria-label="LAN 地址" />
    </label>

    <div class="space-y-4 border-t border-slate-800 pt-4">
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={dhcpEnabled} aria-label="启用 DHCP" />启用 DHCP 服务（由 dnsmasq 给 LAN 设备分配地址）</label>
      {#if dhcpEnabled}
        <div class="grid gap-4 sm:grid-cols-3">
          <label class="block text-sm"><span class="text-slate-300">地址池起始</span>
            <input class={input} bind:value={rangeStart} placeholder="192.168.50.100" autocomplete="off" aria-label="地址池起始" /></label>
          <label class="block text-sm"><span class="text-slate-300">地址池结束</span>
            <input class={input} bind:value={rangeEnd} placeholder="192.168.50.199" autocomplete="off" aria-label="地址池结束" /></label>
          <label class="block text-sm"><span class="text-slate-300">租期（分钟）</span>
            <input class={input} type="number" min="2" max="10080" bind:value={leaseMinutes} aria-label="租期" /></label>
          <div class="text-sm sm:col-span-3">
            <span class="text-slate-300">发给设备的 DNS</span>
            <div class="mt-2 flex flex-wrap gap-4" data-testid="lan-dns-mode">
              <label class="flex items-center gap-2"><input type="radio" name="dns-mode" checked={dnsRouter} onchange={() => (dnsRouter = true)} />路由器自己（推荐，需先在 DNS 页面启用）</label>
              <label class="flex items-center gap-2"><input type="radio" name="dns-mode" checked={!dnsRouter} onchange={() => (dnsRouter = false)} />手动填写</label>
            </div>
            {#if dnsRouter}
              <span class="mt-1 block text-xs text-slate-500">设备会拿到路由器的 LAN 地址作为 DNS，能解析「设备名.lan」这类本地域名；改 LAN 地址时自动跟着变。</span>
            {:else}
              <input class={input} bind:value={dnsText} placeholder="223.5.5.5, 119.29.29.29" autocomplete="off" aria-label="DNS 服务器" />
              <span class="mt-1 block text-xs text-slate-500">多个用逗号或空格分隔，最多 4 个；填公共 DNS 或上级路由的地址。</span>
            {/if}
          </div>
        </div>

        <div>
          <div class="flex items-center justify-between">
            <p class="text-sm text-slate-300">静态分配（给指定设备固定 IP）</p>
            <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={() => (staticLeases = [...staticLeases, { mac: '', ip: '', hostname: '' }])}>
              <Plus size={14} />添加
            </button>
          </div>
          {#if staticLeases.length}
            <div class="mt-2 space-y-2" data-testid="static-leases">
              {#each staticLeases as l, i (i)}
                <div class="edit-row grid grid-cols-[1fr_1fr_1fr_auto] gap-2">
                  <label class="edit-field"><span class="edit-label">MAC 地址</span>
                    <input class={cell} bind:value={l.mac} placeholder="MAC，如 aa:bb:cc:dd:ee:ff" autocomplete="off" aria-label="第 {i + 1} 条 MAC" />
                  </label>
                  <label class="edit-field"><span class="edit-label">IP 地址</span>
                    <input class={cell} bind:value={l.ip} placeholder="IP，如 192.168.50.10" autocomplete="off" aria-label="第 {i + 1} 条 IP" />
                  </label>
                  <label class="edit-field"><span class="edit-label">主机名</span>
                    <input class={cell} bind:value={l.hostname} placeholder="主机名（可留空）" autocomplete="off" aria-label="第 {i + 1} 条主机名" />
                  </label>
                  <button class="rounded-md px-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {i + 1} 条" onclick={() => (staticLeases = staticLeases.filter((_, k) => k !== i))}>
                    <Trash2 size={16} />
                  </button>
                </div>
              {/each}
            </div>
          {:else}
            <p class="mt-1 text-xs text-slate-500">还没有静态分配。也可以在下面的「当前租约」里点「固定」。</p>
          {/if}
        </div>
      {/if}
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
        <span class="text-sm text-slate-400">正在预检、写入并检查网桥和 DHCP 服务（约 10~20 秒）…</span>
      {:else if applyBlocker && status}
        <span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>
      {/if}
    </div>
  </section>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="lan-preview">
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

      {#if previewResult.transitional}
        <p class="rounded-md bg-sky-950/60 px-3 py-2 text-sm text-sky-200">
          LAN 地址有变化：应用后、确认前，网桥会同时带着新旧两个地址，避免正在用旧地址的设备立刻断开；确认后才去掉旧地址。
        </p>
      {/if}

      <div>
        <h4 class="mb-2 text-sm text-slate-300">
          {previewResult.diff_base === 'disk' ? '与磁盘上现有文件相比的变化' : '与面板记录的上次生效配置相比的变化'}
        </h4>
        {#if previewResult.diff_base === 'panel_record'}
          <p class="mb-2 text-xs text-amber-300">agent 未连接，读不到磁盘上的真实文件；如果有人手工改过配置，实际变化可能和这里不同。</p>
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

  <!-- 当前租约 -->
  <section class="rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="lan-leases">
    <div class="flex items-center justify-between">
      <h3 class="font-semibold">当前租约</h3>
      <button class="flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200" onclick={refreshLeases}><RefreshCw size={14} />刷新</button>
    </div>
    {#if leasesError}
      <p class="mt-2 text-sm text-amber-300">读取租约失败：{leasesError}</p>
    {:else if leases.length === 0}
      <p class="mt-2 text-sm text-slate-400">还没有设备通过 DHCP 拿到地址。</p>
    {:else}
      <table class="adaptive mt-3 w-full text-sm">
        <thead class="text-left text-xs text-slate-400">
          <tr><th class="py-1 font-normal">IP</th><th class="font-normal">MAC</th><th class="font-normal">主机名</th><th class="font-normal">剩余时间</th><th></th></tr>
        </thead>
        <tbody>
          {#each leases as l (l.mac + l.ip)}
            {@const pinned = staticLeases.some((s) => s.mac.toLowerCase() === l.mac.toLowerCase())}
            <tr class="border-t border-slate-800">
              <td data-label="IP" class="py-1.5 tabular-nums">{l.ip}</td>
              <td data-label="MAC" class="font-mono text-xs">{l.mac}</td>
              <td data-label="主机名">{l.hostname ?? '—'}</td>
              <td data-label="剩余时间" class="text-slate-400">{leaseLeft(l)}</td>
              <td data-label="操作" class="text-right">
                {#if pinned}<span class="text-xs text-slate-500">已固定</span>
                {:else}<button class="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300" onclick={() => pinLease(l)}><Pin size={12} />固定</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </section>
</div>

<!-- 应用前的确认弹窗 -->
{#if showApply}
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="lan-apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="lan-apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用 LAN 配置</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>这会<strong>真正修改这台机器的局域网设置</strong>：创建/修改网桥 br-lan、把选中的网口挂上去、启动 DHCP 服务。</li>
        <li>选中的网口原来的地址会失效，接在上面的设备可能短暂断网。</li>
        <li>agent 会先预检，再写入并检查网桥和 DHCP 服务；任何一步失败都会把所有文件和服务恢复原样。</li>
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复。</li>
      </ul>
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解，这会改动网络</label>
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
