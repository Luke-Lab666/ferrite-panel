<script lang="ts">
  import { CircleAlert, Eye, LoaderCircle, Play, Plus, RotateCcw, Save, ShieldCheck, Trash2, TriangleAlert, Waypoints } from '@lucide/svelte'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'
  import * as v6 from './ipv6'
  import { prefixLen, type DeviceCfg, type Ipv6ApplyResult, type Ipv6Config, type Ipv6Preview, type Ipv6Status, type PortCfg } from './ipv6'
  import { MODULE_TEXT, STAGE_TEXT, type OutcomeKind } from './wan'

  // ───────── 页面状态 ─────────
  let loadError = $state('')
  let status = $state<Ipv6Status | null>(null)
  let clockOffset = 0
  let now = $state(Date.now())

  // ───────── 表单 ─────────
  type DeviceForm = { name: string; enabled: boolean; iid: string; portsText: string }
  let enabled = $state(false)
  let subnetId = $state(0)
  let pdLen = $state<number | null>(null)
  let ula = $state('')
  let ulaLocked = $state(false) // IPv6 应用过一次后 ULA 固定
  let devices = $state<DeviceForm[]>([])
  let savedJson = $state('')
  let revision = $state<string | null>(null)

  /** "tcp:443, udp:51820"（只写数字默认 TCP）→ 端口列表；写错的部分原样留给后端报错 */
  function parsePorts(t: string): PortCfg[] {
    return t
      .split(/[\s,，]+/)
      .filter(Boolean)
      .map((p) => {
        const [a, b] = p.includes(':') ? p.split(':') : ['tcp', p]
        return { proto: (a.toLowerCase() === 'udp' ? 'udp' : 'tcp') as 'tcp' | 'udp', port: Number(b) }
      })
  }
  const portsToText = (ps: PortCfg[]) => ps.map((p) => `${p.proto}:${p.port}`).join(', ')

  function buildConfig(): Ipv6Config {
    return {
      enabled,
      subnet_id: Number(subnetId) || 0,
      pd_prefix_len: pdLen,
      // 允许带 /64 粘贴进来，保存的是网段地址本身
      ula_prefix: ula.trim().replace(/\/64$/, ''),
      devices: devices.map((d): DeviceCfg => ({ name: d.name.trim(), enabled: d.enabled, iid: d.iid.trim(), ports: parsePorts(d.portsText) })),
    }
  }

  const formJson = $derived(JSON.stringify(buildConfig()))
  const dirty = $derived(formJson !== savedJson)

  function fillForm(c: Ipv6Config) {
    enabled = c.enabled
    subnetId = c.subnet_id
    pdLen = c.pd_prefix_len
    ula = c.ula_prefix
    devices = c.devices.map((d) => ({ name: d.name, enabled: d.enabled, iid: d.iid, portsText: portsToText(d.ports) }))
  }

  async function loadConfig() {
    const r = await v6.getConfig()
    revision = r.revision
    ulaLocked = r.ula_locked
    if (r.config) {
      fillForm(r.config)
      savedJson = JSON.stringify(buildConfig())
    } else {
      if (!savedJson) fillForm(r.suggested)
      savedJson = ''
    }
  }

  async function refreshStatus() {
    try {
      const s = await v6.getStatus()
      clockOffset = s.server_now_ms - Date.now()
      status = s
    } catch (e) {
      loadError = err(e)
    }
  }

  $effect(() => {
    Promise.all([loadConfig(), refreshStatus()]).catch((e) => (loadError = err(e)))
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
  let previewResult = $state<Ipv6Preview | null>(null)
  let previewFor = $state('')
  let applyResult = $state<Ipv6ApplyResult | null>(null)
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
      previewResult = await v6.preview(buildConfig())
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
      const r = await v6.save(buildConfig())
      ula = r.config.ula_prefix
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
      applyResult = await v6.apply(revision, password)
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
      if (confirm) await v6.confirm(status.pending.change_id)
      else await v6.rollbackNow(status.pending.change_id)
      message = { kind: 'ok', text: confirm ? '已确认，新的 IPv6 设置正式生效' : '已回滚，恢复到应用前的设置' }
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
    if (status?.ipv6?.configured) return { text: '已生效', cls: 'bg-emerald-900 text-emerald-200' }
    if (status?.ipv6) return { text: '未启用', cls: 'bg-slate-800 text-slate-300' }
    return null
  })

  const OUTCOME_TEXT: Record<OutcomeKind, string> = {
    confirmed: '已确认生效',
    rolled_back_timeout: '超时未确认，已自动回滚',
    rolled_back_manual: '已手动回滚',
    rolled_back_interrupted: '应用途中断电或 agent 被终止，重启后已自动回滚',
  }

  /** 拿到的前缀有多大，能分出几个 /64 */
  const delegatedLen = $derived(prefixLen(status?.ipv6?.delegated ?? null))
  const subnets = $derived(delegatedLen ? 2 ** (64 - delegatedLen) : null)

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
  const cell = 'w-full rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
</script>

<div class="mx-auto max-w-4xl space-y-6 p-6">
  <div class="flex items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><Waypoints size={20} />IPv6</h2>
    {#if badge}<span class="rounded-full px-2.5 py-0.5 text-xs {badge.cls}" data-testid="ipv6-badge">{badge.text}</span>{/if}
  </div>

  {#if loadError}<p class="rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>{/if}

  {#if status && !status.agent_available}
    <div class="flex gap-2 rounded-xl border border-amber-800 bg-amber-950/50 p-4 text-sm text-amber-200" role="status">
      <TriangleAlert size={18} class="shrink-0" />
      <p>无法连接到 agent（负责真正修改系统的 root 进程没有运行）。现在只能<strong>保存和预览</strong>，不能应用。</p>
    </div>
  {/if}

  {#if status?.other_pending}
    <div class="flex gap-2 rounded-xl border border-sky-800 bg-sky-950/40 p-4 text-sm text-sky-200" role="status" data-testid="ipv6-other-pending">
      <TriangleAlert size={18} class="shrink-0" />
      <p>{MODULE_TEXT[status.other_pending]} 有一个待确认的变更。同一时间只能有一个变更在等确认，请先到 {MODULE_TEXT[status.other_pending]} 页面确认或回滚，再应用 IPv6。</p>
    </div>
  {/if}

  <!-- 当前运行情况 -->
  {#if status?.agent_available && status.ipv6?.configured}
    {@const s = status.ipv6}
    <section class="space-y-1 rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm" data-testid="ipv6-runtime">
      <p class="text-slate-300">
        路由通告（radvd）：{#if s.radvd_running}<span class="text-emerald-400">运行中</span>{:else}<span class="text-red-300">没有运行</span>{/if}
        {#if status.router_ula}<span class="ml-3 text-slate-400">路由器本地地址 <span class="font-mono text-slate-200">{status.router_ula}</span>（设备的 DNS 和 ferrite.lan 的 AAAA 用它）</span>{/if}
      </p>
      {#if s.delegated}
        <p class="text-slate-300" data-testid="ipv6-delegated">
          运营商委派的前缀：<span class="font-mono text-slate-100">{s.delegated}</span>
          {#if subnets}<span class="text-slate-400">（共 {subnets} 个 /64 子网，局域网用第 {subnetId} 个）</span>{/if}
        </p>
      {/if}
      {#if s.lan_prefixes.length}
        <p class="text-slate-300" data-testid="ipv6-lan-prefixes">局域网正在通告的前缀：<span class="font-mono text-slate-100">{s.lan_prefixes.map((p) => `${p}/64`).join('、')}</span></p>
        <p class="text-xs text-slate-500">手机、电脑会自动用 SLAAC 生成地址（安卓不支持 DHCPv6，所以不用 DHCPv6 分配地址）。</p>
      {:else}
        <p class="text-amber-300" data-testid="ipv6-degraded">
          运营商没有委派前缀（或 WAN 还在拨号）：IPv6 已降级，局域网只通告本地地址，<strong>IPv4 不受影响</strong>。拿到前缀后会自动恢复。
        </p>
      {/if}
      {#if s.old_prefixes.length}
        <p class="text-slate-400" data-testid="ipv6-old-prefixes">
          刚被替换的旧前缀 <span class="font-mono">{s.old_prefixes.map((p) => `${p}/64`).join('、')}</span> 已标记为不再使用，约 2 小时后从通告里移除。
        </p>
      {/if}
      {#if s.last_change_ms}
        <p class="text-xs text-slate-500">前缀最近一次变化：{new Date(s.last_change_ms).toLocaleString('zh-CN', { hour12: false })}</p>
      {/if}
      <p class="text-xs text-slate-500">默认入站全部拒绝（只放行必需的 ICMPv6：邻居发现、路径 MTU）；不做 NAT66；要让外网访问某台设备，在下面「按设备放行」里添加。</p>
    </section>
  {/if}

  <!-- 待确认：倒计时 + 确认 / 回滚 -->
  {#if status?.pending}
    <section class="rounded-xl border border-sky-700 bg-sky-950/50 p-5" data-testid="ipv6-pending">
      <p class="text-lg font-semibold text-sky-100">新的 IPv6 设置已生效，请确认是否保留</p>
      <p class="mt-1 text-sm text-sky-200">
        请确认：局域网设备的 IPv4 上网正常（没有被断开），再点「确认保留」。
        <strong class="tabular-nums">{remainingSec}</strong> 秒内不确认，会自动恢复到应用前的设置。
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
    <p class="text-sm text-slate-400" data-testid="ipv6-last">
      上次变更（{new Date(status.last.at_ms).toLocaleString('zh-CN', { hour12: false })}）：
      <span class={status.last.kind === 'confirmed' ? 'text-emerald-400' : 'text-amber-300'}>{OUTCOME_TEXT[status.last.kind]}</span>
    </p>
    {#if !status.last.clean}
      <p class="flex gap-2 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">
        <CircleAlert size={16} class="mt-0.5 shrink-0" />
        这次回滚没有完全成功。请查看 agent 日志（journalctl -u ferrite-agent）和 radvd 日志（journalctl -u ferrite-radvd）。
      </p>
    {/if}
  {/if}

  {#if message}
    <p class="rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>
      {message.text}
    </p>
  {/if}

  {#if applyResult?.result === 'failed'}
    <section class="rounded-xl border border-red-800 bg-red-950/40 p-5" data-testid="ipv6-apply-failed">
      <p class="flex items-center gap-2 font-semibold text-red-200"><CircleAlert size={18} />应用失败：{STAGE_TEXT[applyResult.stage]}这一步没有通过</p>
      <p class="mt-1 text-sm {applyResult.rolled_back ? 'text-emerald-300' : 'text-red-300'}">
        {#if applyResult.stage === 'preflight'}没有做任何修改，系统保持原样。
        {:else if applyResult.rolled_back}已自动回滚，WAN、LAN、防火墙都已恢复到应用前的样子。
        {:else}<strong>回滚没有完全成功</strong>，请按下面的信息检查。{/if}
      </p>
      <p class="mt-2 whitespace-pre-wrap text-sm text-slate-300">{applyResult.message}</p>
      <div class="mt-3"><CheckList checks={applyResult.checks} /></div>
    </section>
  {/if}

  <!-- 表单 -->
  <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5">
    <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={enabled} aria-label="启用 IPv6" />启用 IPv6（向运营商申请前缀委派，在局域网用 SLAAC 分配地址）</label>
    <p class="-mt-3 text-xs text-slate-500">
      需要先在 WAN、LAN、防火墙页面保存并应用配置。启用或关闭时 PPPoE 会重新拨号一次（IPv4 断几秒）。WAN 是静态 IP 时不支持。
    </p>

    <div class="grid gap-4 sm:grid-cols-2">
      <label class="block text-sm"><span class="text-slate-300">想要的前缀大小</span>
        <select class={input} bind:value={pdLen} aria-label="想要的前缀大小">
          <option value={null}>自动（给多少收多少，兼容 /56、/60、/64）</option>
          {#each [48, 52, 56, 60, 62, 64] as n}<option value={n}>/{n}</option>{/each}
        </select>
        <span class="mt-1 block text-xs text-slate-500">不确定就选自动。运营商只给 /64 时只能用一个子网，且不能再往下分给其他路由器。</span></label>
      <label class="block text-sm"><span class="text-slate-300">局域网使用第几个 /64（子网编号）</span>
        <input class={input} type="number" min="0" max="255" bind:value={subnetId} aria-label="子网编号" />
        <span class="mt-1 block text-xs text-slate-500">一般保持 0。运营商给的前缀不够大时，编号太大会拿不到 IPv6。</span></label>
    </div>

    <label class="block text-sm"><span class="text-slate-300">本地地址网段（ULA，/64）</span>
      <input class="{input} font-mono" bind:value={ula} placeholder="fdxx:xxxx:xxxx:1::" autocomplete="off" spellcheck="false"
        aria-label="ULA 网段" data-testid="ipv6-ula" readonly={ulaLocked} />
      <span class="mt-1 block text-xs text-slate-500">
        {#if ulaLocked}已经应用过，网段固定不变（改了设备上的 IPv6 DNS 会失效）。{:else}第一次打开时随机生成，一般不用改。从别的路由器迁过来、想沿用原来的 ULA 网段时改成它（只填前 64 位，可以带 /64）；第一次应用后就固定。{/if}
        路由器在这个网段里的地址 ::1 是设备的 IPv6 DNS，也是 ferrite.lan 的 AAAA 记录；运营商前缀怎么变，它都不变。</span></label>

    <div class="border-t border-slate-800 pt-4">
      <div class="flex items-center justify-between">
        <p class="text-sm text-slate-300">按设备放行入站端口（默认全部拒绝）</p>
        <button class="flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={() => (devices = [...devices, { name: '', enabled: true, iid: '', portsText: '' }])}>
          <Plus size={14} />添加设备
        </button>
      </div>
      {#if devices.length}
        <div class="mt-2 space-y-2" data-testid="ipv6-devices">
          <!-- 窄屏每台设备单独成卡，表头改为字段标签 -->
          <div class="edit-heading hidden grid-cols-[auto_1fr_1.4fr_1.2fr_auto] gap-2 text-xs text-slate-500 sm:grid">
            <span>启用</span><span>备注</span><span>设备地址的后 64 位</span><span>端口</span><span></span>
          </div>
          {#each devices as d, i (i)}
            <div class="edit-row grid grid-cols-[auto_1fr_auto] items-center gap-2 rounded-md border border-slate-800 p-2 sm:grid-cols-[auto_1fr_1.4fr_1.2fr_auto] sm:border-0 sm:p-0">
              <label class="edit-field check"><span class="edit-label">启用</span>
                <input type="checkbox" bind:checked={d.enabled} aria-label="启用第 {i + 1} 台设备" />
              </label>
              <label class="edit-field"><span class="edit-label">备注</span>
                <input class={cell} bind:value={d.name} placeholder="NAS" autocomplete="off" aria-label="第 {i + 1} 台备注" />
              </label>
              <label class="edit-field"><span class="edit-label">设备地址的后 64 位</span>
                <input class="{cell} font-mono" bind:value={d.iid} placeholder="::211:32ff:fe00:1" autocomplete="off" aria-label="第 {i + 1} 台设备地址" />
              </label>
              <label class="edit-field"><span class="edit-label">端口</span>
                <input class={cell} bind:value={d.portsText} placeholder="tcp:443, udp:51820" autocomplete="off" aria-label="第 {i + 1} 台端口" />
              </label>
              <button class="rounded-md px-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {i + 1} 台设备" onclick={() => (devices = devices.filter((_, k) => k !== i))}>
                <Trash2 size={16} />
              </button>
            </div>
          {/each}
        </div>
      {/if}
      <p class="mt-2 text-xs text-slate-500">
        规则按地址的<strong>后 64 位</strong>匹配，运营商换了前缀规则也不用改。只放行从外网进来、去往这台设备的连接。
        端口写成「协议:端口」，只写数字表示 TCP。手机、电脑常用会定期变化的隐私地址，规则会失效；NAS、服务器请在设备上固定 IPv6 地址。
      </p>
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
        <span class="text-sm text-slate-400">正在预检、写入配置、重启服务并检查 IPv4 是否正常…</span>
      {:else if applyBlocker && status}
        <span class="text-xs text-slate-500" data-testid="apply-blocker">{applyBlocker}</span>
      {/if}
    </div>
  </section>

  <!-- 预览结果 -->
  {#if previewResult}
    <section class="space-y-5 rounded-xl border border-slate-800 bg-slate-900 p-5" data-testid="ipv6-preview">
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
          {previewResult.diff_base === 'disk' ? '与磁盘上现有配置相比的变化' : '与面板记录的上次生效配置相比的变化'}
        </h4>
        {#if previewResult.diff_base === 'panel_record'}
          <p class="mb-2 text-xs text-amber-300">agent 未连接，读不到磁盘上的真实文件；实际变化可能和这里不同。</p>
        {/if}
        <DiffView diffs={previewResult.diff} />
      </div>

      {#if previewResult.radvd_sample}
        <details class="text-sm">
          <summary class="cursor-pointer text-slate-300">拿到前缀之后，radvd 的配置会是这样（示例，用文档前缀 2001:db8）</summary>
          <pre class="mt-2 whitespace-pre-wrap break-all rounded-md bg-slate-950 p-3 font-mono text-xs text-slate-300">{previewResult.radvd_sample}</pre>
        </details>
      {/if}

      <div>
        <h4 class="mb-2 text-sm text-slate-300">agent 预检（nft -c、radvd --configtest、只能有一个 RA 来源、管理口不被锁在外面）</h4>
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
  <div class="fixed inset-0 z-10 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true" aria-labelledby="ipv6-apply-title">
    <div class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6">
      <h3 id="ipv6-apply-title" class="flex items-center gap-2 text-lg font-semibold"><TriangleAlert size={18} class="text-amber-400" />确认应用 IPv6 设置</h3>
      <ul class="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-300">
        <li>这会<strong>真正修改这台机器的网络和防火墙</strong>：WAN / LAN 的 IPv6 配置、radvd，以及同一份防火墙规则（IPv6 入站默认拒绝）。</li>
        <li>WAN 是 PPPoE 时会<strong>重新拨号一次</strong>，IPv4 会断几秒。</li>
        <li>agent 会先预检，应用后检查 IPv4 路由仍然正常；任何一步失败都会整体恢复原样。</li>
        <li>成功后你需要在 30 秒内点「确认保留」，否则自动恢复。</li>
      </ul>
      <label class="mt-4 flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={ack} />我已了解，这会改动网络和防火墙</label>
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
