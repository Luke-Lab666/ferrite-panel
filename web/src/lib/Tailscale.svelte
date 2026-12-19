<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { Orbit, RefreshCw, ExternalLink, Save, Eye, Plus } from '@lucide/svelte'
  import * as ts from './tailscale'
  import { MODULE_TEXT, type Check } from './wan'
  import CheckList from './CheckList.svelte'
  import DiffView from './DiffView.svelte'

  let status = $state<ts.Status>()
  let saved = $state<ts.Draft | null>(null)
  let form = $state<ts.Prefs>()
  let routes = $state('')
  let preview = $state<ts.Preview>()
  let title = $state('')
  let checks = $state<Check[]>([])
  let acknowledged = $state(false)
  let busy = $state(false)
  let loaded = $state(false)
  let error = $state('')
  let readError = $state('')
  let message = $state('')
  let link = $state('')
  let now = $state(Date.now())
  let offset = $state(0)
  let reviewArea = $state<HTMLElement>()
  let feedback: HTMLDivElement
  const live = $derived(status?.live)
  const svc = $derived(live?.service)
  const exits = $derived(live?.peers.filter(p => p.exit_option && ts.exitIP(p)) ?? [])
  const pending = $derived(status?.pending)
  const locked = $derived(busy || !loaded || !!readError || !!status?.other_pending || !!pending || !!status?.busy || !!status?.remote)
  const seconds = $derived(pending ? Math.max(0, Math.ceil((pending.deadline_ms - now - offset) / 1000)) : 0)
  const networks = $derived(routes.split(/[\s,，]+/).filter(Boolean).sort())
  const draft = $derived(form ? { ...form, routes: networks } : undefined)
  const signature = (p?: ts.Prefs | null) => p && JSON.stringify([p.accept_dns, p.accept_routes, p.routes, p.advertise_exit, p.exit_node, p.allow_lan])
  const dirty = $derived(!!draft && signature(draft) !== signature(saved?.prefs ?? live?.prefs))
  const differs = $derived(!!saved && signature(saved.prefs) !== signature(live?.prefs))
  const stateText = $derived(!svc ? '服务状态未知' : !svc.running ? '服务已停止' : ts.states[live?.backend ?? ''] ?? '状态未知')
  const err = (e: unknown) => e instanceof Error ? e.message : String(e)
  const box = 'space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-4 sm:p-5'
  const btn = 'inline-flex items-center justify-center gap-1.5 rounded-md border border-slate-600 px-3 py-1.5 text-sm hover:bg-slate-800 disabled:opacity-40'
  const primary = 'inline-flex items-center justify-center gap-1.5 rounded-md bg-sky-600 px-3 py-2 font-medium hover:bg-sky-500 disabled:opacity-40'
  const input = 'mt-2 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm outline-none focus:border-sky-500'
  const lastText = { confirmed: '已确认', rolled_back_manual: '已手动回滚', rolled_back_timeout: '超时已回滚', rolled_back_interrupted: '中断后已回滚' }

  function resetPreview() {
    preview = undefined
    acknowledged = false
    checks = []
    message = error = ''
  }
  function fill(prefs?: ts.Prefs | null) {
    resetPreview()
    if (!prefs) return
    form = { ...prefs, routes: [...prefs.routes] }
    routes = prefs.routes.join('\n')
  }
  let reading: Promise<void> | undefined
  function refresh() {
    if (reading) return reading
    reading = ts.getStatus().then(s => {
      offset = s.server_now_ms - Date.now()
      status = s
      readError = ''
      if (s.live.backend === 'Running' || !s.live.service?.running) link = ''
      if (!form && loaded) fill(saved?.prefs ?? s.live.prefs)
    }).catch(e => readError = err(e)).then(() => { reading = undefined })
    return reading
  }

  async function init() {
    try {
      saved = await ts.getDraft()
      loaded = true
      await refresh()
      fill(saved?.prefs ?? live?.prefs)
    } catch (e) { readError = err(e) }
  }
  onMount(() => {
    init()
    let count = 0
    const timer = setInterval(() => {
      now = Date.now()
      if (!busy && loaded && !document.hidden && (pending || ++count >= (link ? 3 : 10))) {
        count = 0
        refresh()
      }
    }, 1000)
    return () => clearInterval(timer)
  })

  async function perform(fn: () => Promise<void>) {
    if (busy) return
    busy = true
    error = message = ''
    try {
      await reading
      await fn()
    } catch (e) { error = err(e) }
    finally {
      await refresh()
      busy = false
      await tick()
      if (error || message || pending) feedback?.scrollIntoView({ block: 'nearest' })
    }
  }
  function save() {
    if (!draft) return
    const data = draft
    perform(async () => {
      saved = await ts.save(data, saved?.revision)
      fill(saved.prefs)
      message = '偏好已保存。预览并应用后才会修改 Tailscale。'
    })
  }
  function review(action?: ts.Action) {
    resetPreview()
    title = action ? ts.actions[action] + ' tailscaled' : '更新 Tailscale 偏好'
    perform(async () => {
      preview = await ts.preview(action, action ? undefined : saved?.revision)
      await tick()
      reviewArea?.scrollIntoView({ block: 'nearest' })
    })
  }
  function apply() {
    if (!acknowledged || !preview?.preview_id) return
    const id = preview.preview_id
    resetPreview()
    perform(async () => {
      const r = await ts.apply(id)
      checks = r.checks
      if (r.status === 'failed') error = (r.message ?? '应用失败') + (r.rolled_back ? '，已恢复原设置。' : '')
    })
  }
  function decide(keep: boolean) {
    if (!pending) return
    const id = pending.change_id
    perform(async () => { await ts.decide(keep, id); checks = [] })
  }
  function account(action: 'login' | 'logout') {
    const warning = action === 'login' ? '将调用官方客户端连接并请求登录，可能改变路由与 DNS。请在浏览器亲自授权。' :
      '注销会断开 Tailscale，恢复时需要重新登录。请确认已有独立管理通道。'
    if (!window.confirm(warning + '此操作无法自动回滚。继续吗？')) return
    resetPreview()
    link = ''
    perform(async () => {
      const r = await ts.account(action)
      link = r.login_url ?? ''
      message = link ? '请在官方页面完成授权。不要转发登录链接。' : '操作已提交，请核对客户端状态。'
    })
  }
</script>

<main class="mx-auto max-w-5xl space-y-5 p-4 text-sm text-slate-200 sm:p-6">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><Orbit size={21} />Tailscale</h2>
    <button class={btn} disabled={busy} onclick={() => loaded ? refresh() : init()}><RefreshCw size={14} />刷新状态</button>
  </div>
  <div class="space-y-2" bind:this={feedback}>
    {#if readError}<p role="alert" class="text-red-300">状态读取失败，{readError}</p>{/if}
    {#if error}<p role="alert" class="text-red-300">{error}</p>{/if}
    {#if message}<p role="status" class="text-sky-300">{message}</p>{/if}
    {#if link}<a class={primary} href={link} target="_blank" rel="noopener noreferrer">前往官方授权页面<ExternalLink size={15} /></a>{/if}
    {#if status?.remote}<p class="rounded-lg bg-amber-950 p-3 text-amber-200">当前来源属于 Tailscale 地址段。为避免失联，请从局域网管理服务和偏好。</p>{/if}
    {#if status?.other_pending}<p class="text-amber-300">{MODULE_TEXT[status.other_pending]} 变更等待确认，暂不能操作。</p>{/if}
    {#if pending}
      <section class="flex flex-wrap items-center gap-3 rounded-lg border border-sky-700 bg-sky-950 p-4">
        <p class="mr-auto font-medium">请核实网络和面板可用。{seconds} 秒后自动回滚</p>
        <button class={btn} disabled={busy} onclick={() => decide(false)}>立即回滚</button>
        <button class={primary} disabled={busy || !seconds} onclick={() => decide(true)}>确认保留</button>
      </section>
    {:else if status?.last}
      <p class={status.last.clean ? 'text-slate-400' : 'text-red-300'}>上次变更 · {lastText[status.last.kind]}{status.last.clean ? '' : '，恢复不完整，请在本地核查'}</p>
    {/if}
    {#if checks.length}<CheckList {checks} />{/if}
  </div>
  {#if !live}
    {#if !readError}<p>正在读取客户端状态…</p>{/if}
  {:else if !live.installed}
    <section class={box}><h3 class="font-medium">未检测到 Tailscale</h3><p class="text-slate-400">此页面只管理已安装的官方 Linux 客户端，不会安装、升级或接管现有网络。</p></section>
  {:else}
    <section class={box}>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <h3 class="break-all text-lg font-medium">{live.local?.name || '本机'}</h3>
          <p class="mt-1 break-all font-mono text-xs text-slate-400">{live.local?.ips.join(' · ') || '暂无 Tailscale 地址'}</p>
        </div>
        <span class="rounded-full px-3 py-1 {live.backend === 'Running' && svc?.running ? 'bg-emerald-950 text-emerald-300' : 'bg-amber-950 text-amber-300'}">{stateText}</span>
      </div>
      <div class="grid gap-3 border-y border-slate-800 py-4 sm:grid-cols-3">
        <div><p class="text-xs text-slate-400">客户端版本</p><p class="mt-1 break-all">{live.version || '未知'}</p></div>
        <div><p class="text-xs text-slate-400">tailscaled 服务</p><p class="mt-1">{svc ? svc.running ? '运行中' : '已停止' : '未知'}</p></div>
        <div><p class="text-xs text-slate-400">开机自启</p><p class="mt-1">{svc ? svc.enabled ? '已开启' : '已关闭' : '未知'}</p></div>
      </div>
      {#if svc}
        <div class="flex flex-wrap items-center gap-2">
          <button class={btn} disabled={locked} onclick={() => review(svc?.running ? 'stop' : 'start')}>{svc.running ? '停止' : '启动'}</button>
          {#if svc.running}<button class={btn} disabled={locked} onclick={() => review('restart')}>重启</button>{/if}
          <button class={btn} disabled={locked} onclick={() => review(svc?.enabled ? 'disable' : 'enable')}>{svc.enabled ? '关闭自启' : '开启自启'}</button>
          {#if svc.running && ['NeedsLogin','Stopped','NoState'].includes(live.backend)}
            <button class={primary} disabled={locked} onclick={() => account('login')}>连接并登录</button>
          {:else if svc.running && live.backend === 'Running'}
            <button class="{btn} text-red-300" disabled={locked} onclick={() => account('logout')}>注销 Tailscale</button>
          {/if}
        </div>
      {/if}
      <p class="text-xs leading-5 text-slate-400">服务操作先预览。登录和注销单独确认，无法自动回滚。若经代理或隧道访问，请先确保有其他管理通道。异常通知可在「通知」中按设备订阅。</p>
    </section>

    {#if live.prefs && svc?.running && form && live.backend === 'Running'}
      <section class={box}>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h3 class="font-semibold">网络偏好 <span class="ml-2 text-xs font-normal text-amber-300">{dirty ? '尚未保存' : differs ? '已保存，尚未应用' : ''}</span></h3>
          <button class={btn} disabled={busy} onclick={() => fill(live?.prefs)}>载入当前偏好</button>
        </div>
        <fieldset class="min-w-0 space-y-4" disabled={locked} onchange={resetPreview} oninput={resetPreview}>
          <div class="grid gap-3 sm:grid-cols-2">
            <label class="flex items-center gap-2"><input type="checkbox" bind:checked={form.accept_dns} />接受 Tailscale DNS</label>
            <label class="flex items-center gap-2"><input type="checkbox" bind:checked={form.accept_routes} />接受其他设备发布的路由</label>
          </div>
          <p class="text-xs leading-5 text-slate-400">当前 DNS {live.prefs.accept_dns ? '已接受' : '未接受'}，路由 {live.prefs.accept_routes ? '已接受' : '未接受'}。接受 DNS 可能改变系统解析行为，使用 AdGuard Home 时请谨慎。</p>
          <div>
            <div class="flex flex-wrap items-center justify-between gap-2">
              <label for="ts-routes">发布子网路由</label>
              {#if status?.lan}
                <button class={btn} disabled={networks.includes(status.lan)} onclick={() => { routes = [...networks, status?.lan].join('\n'); resetPreview() }}><Plus size={14} />当前 LAN {status.lan}</button>
              {/if}
            </div>
            <textarea class="{input} font-mono" id="ts-routes" rows="3" placeholder="每行一个 CIDR，留空表示不发布子网" bind:value={routes}></textarea>
          </div>
          <div class="grid items-end gap-3 sm:grid-cols-2">
            <label><span>使用其他出口节点</span>
              <select class={input} disabled={form.advertise_exit} value={form.exit_node ?? ''} onchange={e => {
                if (form) { form.exit_node = e.currentTarget.value || null; form.allow_lan = !!form.exit_node }
              }}>
                <option value="">不使用</option>
                {#each exits as p}
                  <option value={ts.exitIP(p)} disabled={p.online !== true}>{p.name} · {ts.exitIP(p)}{p.online ? '' : '（离线或未知）'}</option>
                {/each}
                {#if form.exit_node && !exits.some(p => ts.exitIP(p) === form?.exit_node)}<option value={form.exit_node}>{form.exit_node}（不可用）</option>{/if}
              </select>
            </label>
            <div class="space-y-3">
              <label class="flex items-center gap-2"><input type="checkbox" disabled={!!form.exit_node} bind:checked={form.advertise_exit} />将本机设为出口节点</label>
              <label class="flex items-center gap-2"><input type="checkbox" disabled={!form.exit_node} bind:checked={form.allow_lan} />使用出口时允许访问本地网络</label>
            </div>
          </div>
          <p class="text-xs text-amber-300">使用出口节点可能改变默认路由。发布网段和提供出口需要转发能力，Ferrite 不会自动启用转发或改写防火墙。</p>
          <div class="flex flex-wrap justify-end gap-2">
            <button class={btn} disabled={!dirty && !!saved} onclick={save}><Save size={15} />保存偏好</button>
            <button class={primary} disabled={dirty || !differs} onclick={() => review()}><Eye size={15} />预览变更</button>
          </div>
        </fieldset>
        <div class="space-y-2 border-t border-slate-800 pt-3">
          <p class="text-slate-400">当前发布与审批</p>
          {#each live.prefs.routes as route}
            <p class="flex flex-wrap justify-between gap-2"><span class="break-all font-mono">{route}</span><span>{live.approved === null ? '审批未知' : live.approved.includes(route) ? '已批准' : '未获批准或待生效'}</span></p>
          {:else}<p>未发布子网</p>{/each}
          {#if live.prefs.advertise_exit}<p>本机出口 · {live.exit_approved === null ? '审批未知' : live.exit_approved ? '已批准' : '未获批准或待生效'}</p>{/if}
          <a href="https://login.tailscale.com/admin/machines" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 text-sky-400">在官方后台核实并审批<ExternalLink size={14} /></a>
        </div>
      </section>
    {:else if svc?.running && live.backend === 'Running'}
      <p class="text-amber-300">客户端偏好不完整或使用了暂不支持的模式，已停用设置编辑。</p>
    {/if}

    {#if preview}
      <section class={box} bind:this={reviewArea}>
        <h3 class="font-semibold">预览 · {title}</h3>
        <CheckList checks={preview.checks} />
        <DiffView diffs={[{ file: 'Tailscale', diff: preview.diff }]} />
        <label class="flex items-start gap-2"><input type="checkbox" class="mt-1" bind:checked={acknowledged} />我已确认有独立管理通道。操作可能中断连接，30 秒内未确认将恢复原设置。</label>
        <div class="flex justify-end gap-2">
          <button class={btn} onclick={resetPreview} disabled={busy}>取消</button>
          <button class={primary} disabled={locked || !acknowledged || !preview.preview_id} onclick={apply}>应用</button>
        </div>
      </section>
    {/if}

    <section class={box}>
      <h3 class="font-semibold">设备列表 · {live.peers.filter(p => p.online).length} / {live.peers.length} 在线</h3>
      <ul class="divide-y divide-slate-800">
        {#each live.peers as peer}
          <li class="grid items-center gap-2 py-3 sm:grid-cols-[1fr_1fr_9rem]">
            <div class="min-w-0 break-all"><p>{peer.name || '未命名'}{peer.selected ? ' · 当前出口' : peer.exit_option ? ' · 可用出口' : ''}</p><p class="text-xs text-slate-400">{peer.os || '未知系统'}</p></div>
            <div class="flex flex-col break-all font-mono text-xs text-slate-300">{#each peer.ips as ip}<span>{ip}</span>{/each}</div>
            <div><p class={peer.online ? 'text-emerald-300' : 'text-slate-400'}>{peer.online === null ? '状态未知' : peer.online ? '在线' : '离线'}{#if peer.link !== 'offline'} · {ts.links[peer.link]}{/if}</p>
              {#if peer.last_seen}<p class="text-xs text-slate-400">最后在线 {new Date(peer.last_seen).toLocaleString('zh-CN')}</p>{/if}
            </div>
          </li>
        {:else}<li class="text-slate-400">暂无设备信息</li>{/each}
      </ul>
      <p class="text-xs text-slate-400">仅显示官方客户端报告的连接方式，未活跃时可能显示未知。</p>
    </section>
  {/if}
</main>
