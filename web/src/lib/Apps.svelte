<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { Box, ChevronRight, Download, Ellipsis, ExternalLink, Plus, RefreshCw, Search, Store, X } from '@lucide/svelte'
  import * as d from './docker'
  import type { Service, Config, Template, Action, Container } from './docker'
  import { formatBytes } from './format'
  import { MODULE_TEXT } from './wan'

  const tabs = ['容器','镜像','网络与卷','Compose','应用商店']
  let actionsFor = $state('')
  let tab = $state('容器')
  let data = $state.raw<d.Status>()
  let notice = $state('')
  let error = $state('')
  let busy = $state(false)
  let search = $state('')
  let category = $state('全部')
  let tag = $state('')
  let source = $state('')
  let destination = $state('')
  let selected = $state('')
  let detail = $state.raw<d.Sample>()
  let reading = $state(false)
  let readError = $state('')
  let logFilter = $state('')
  let following = $state(true)
  let editing = $state(false)
  let key = $state('')
  let locked = $state(false)
  let item = $state<Service>(d.defaults(''))
  let yaml = $state('')
  let title = $state('')
  let task = $state.raw<Action>()
  let preview = $state.raw<d.Plan>()
  let password = $state('')
  let agreed = $state(false)
  let dialog: HTMLDialogElement
  let now = $state(Date.now())
  let offset = 0
  let disposed = false
  let monitor = $state<HTMLElement>()
  const live = $derived(data?.live)
  const pending = $derived(data?.pending)
  const remaining = $derived(Math.max(0, Math.ceil(((pending?.deadline_ms ?? 0) - now) / 1000)))
  const disabled = $derived(busy || !!pending || !!data?.other_pending || !live?.version)
  const services = $derived(live?.config.services ?? {})
  const containers = $derived(live?.containers ?? [])
  const active = $derived(containers.find((c) => c.id === selected))
  const managed = $derived(containers.filter((c) => c.managed))
  const warnings = $derived(
    Object.entries(services).filter(
      ([k, a]) => a.running && !managed.some((c) => c.name === 'ferrite-' + k && c.state === 'running' && !c.unhealthy),
    ),
  )
  const logs = $derived(detail?.logs.filter((l) => l.toLowerCase().includes(logFilter.toLowerCase())) ?? [])
  const available = $derived(live?.images.filter((i) => i.tag && i.tag !== '<none>:<none>') ?? [])
  const draftDiff = $derived(data?.draft.revision && JSON.stringify(data.draft.config) !== JSON.stringify(live?.config))
  const templates = $derived(
    d.store.filter(
      (t) =>
        (category === '全部' || t.category === category) &&
        [t.title, t.image, t.description].join(' ').toLowerCase().includes(search.trim().toLowerCase()),
    ),
  )
  const short = (s: string) => s.replace(/^ferrite-/, '')
  const reason = (e: unknown) => (e instanceof Error ? e.message : '无法完成操作，请刷新后重试')
  const label = (v: string) =>
    ({ running: '运行中', exited: '已停止', restarting: '重启中', paused: '已暂停', created: '未启动', dead: '异常' })[
      v
    ] ?? v
  const changed = $derived(
    preview
      ? [...new Set([...Object.keys(preview.before.services), ...Object.keys(preview.after.services)])].filter(
          (n) => JSON.stringify(preview?.before.services[n]) !== JSON.stringify(preview?.after.services[n]),
        )
      : [],
  )
  const description = (a?: Service) =>
    a
      ? [
          a.image + ' · ' + a.digest.slice(0, 12),
          a.running ? '启动' : '停止',
          a.network === 'none' ? '禁网' : a.network,
          a.port ? 'TCP ' + a.port + ' → ' + a.target : '不发布',
          a.volume ? a.volume + ' → ' + a.mount : '无卷',
          a.memory + ' MiB',
          a.cpu + '% 单核',
          a.restart ? '自动重启' : '手动启动',
          ...(a.hardened ? ['加固运行'] : []),
          ...Object.entries(a.environment).map(([k, v]) => k + '=' + v),
          '#' + a.revision,
        ].join(' · ')
      : '未安装'

  async function refresh() {
    const result = await d.status()
    if (disposed) return
    data = result
    offset = result.server_now_ms - Date.now()
    now = result.server_now_ms
    if (!active) selected = ''
    if (!containers.some(c=>c.id===actionsFor)) actionsFor = ''
  }
  async function run(fn: () => Promise<void>) {
    if (busy) return
    busy = true
    error = notice = ''
    try {
      await fn()
    } catch (e) {
      error = reason(e)
    } finally {
      busy = false
    }
  }
  async function read() {
    if (!selected || reading || busy || document.hidden || dialog.open || disposed) return
    const id = selected
    reading = true
    try {
      const s = await d.sample(id)
      if (id === selected) {
        detail = s
        readError = ''
      }
    } catch (e) {
      if (id === selected) readError = reason(e)
    } finally {
      reading = false
    }
  }
  async function inspect(c: Container) {
    actionsFor = ''
    selected = c.id
    detail = undefined
    readError = logFilter = ''
    following = true
    await tick()
    monitor?.scrollIntoView({ block: 'nearest' })
    await read()
  }
  onMount(() => {
    void run(refresh)
    let ticks = 0
    const timer = setInterval(() => {
      if (document.hidden || busy) return
      ++ticks
      if (pending) {
        now = Date.now() + offset
        if (remaining === 0 || ticks % 3 === 0) void refresh().catch((e) => (error = reason(e)))
      } else if (following && selected && ticks % 5 === 0) void read()
    }, 1000)
    return () => {
      disposed = true
      clearInterval(timer)
    }
  })
  function changeTab(next: string) {
    if (busy) return
    editing = false
    actionsFor = selected = search = error = notice = ''
    tab = next
    if (next === 'Compose' && !yaml)
      void run(async () => {
        yaml = (await import('./docker-compose')).encode({ services })
      })
  }
  function edit(n = '', a?: Service, t?: Template) {
    editing = true
    key = n
    locked = !!a
    item = a ? structuredClone(a) : d.defaults(n, t)
    if (!a && !t) item.image = available[0]?.tag ?? ''
    actionsFor = selected = error = notice = ''
    window.scrollTo(0, 0)
  }
  function ask(label: string, next?: Action, plan?: d.Plan) {
    actionsFor = ''
    title = label
    task = next
    preview = plan
    agreed = false
    password = error = ''
    dialog.showModal()
  }
  function stage(config: Config) {
    return run(async () => {
      if (!data) return
      const res = await d.save(config, data.draft.revision)
      await refresh()
      const plan = await d.preview(res.revision)
      ask('应用变更预览', undefined, plan)
    })
  }
  async function saveService() {
    if (!d.validName(key) || (!locked && Object.hasOwn(services, key))) {
      error = '请使用未占用的小写名称，以字母开头，仅含字母、数字和连字符。'
      return
    }
    const digest =
      locked && services[key]?.image === item.image ? item.digest : available.find((i) => i.tag === item.image)?.digest
    if (!digest) {
      error = '请先拉取所需镜像。'
      return
    }
    const changed = { ...item, digest, mount: item.volume ? item.mount : '' }
    await stage({ services: { ...services, [key]: changed } })
  }
  function modify(n: string, action: 'toggle' | 'rebuild' | 'remove' | 'upgrade') {
    const next = { ...services }
    const a = services[n]
    if (action === 'remove') delete next[n]
    else if (action === 'toggle') next[n] = { ...a, running: !a.running }
    else if (action === 'upgrade')
      next[n] = { ...a, digest: available.find((i) => i.tag === a.image)?.digest ?? a.digest }
    else next[n] = { ...a, revision: a.revision + 1, running: true }
    void stage({ services: next })
  }
  async function project() {
    try {
      const config = (await import('./docker-compose')).decode(yaml, available, { services })
      await stage({ services: { ...services, ...config.services } })
    } catch (e) {
      error = reason(e)
    }
  }
  function submit() {
    if (!agreed || !password || !data?.protected || !dialog.open) return
    void run(async () => {
      const pw = password
      password = ''
      if (task) {
        const r = await d.action(task, pw)
        notice = r.summary
        if (task.action === 'copy_volume') destination = ''
      } else if (preview?.id) {
        const r = await d.apply(preview.id, pw)
        if (r.status !== 'applied')
          throw Error(
            (r.checks?.find((c) => c.outcome === 'fail')?.detail ?? r.message ?? '未能应用') +
              (r.rolled_back ? '，已退回' : '，请核对实际状态'),
          )
        editing = false
        selected = search = ''
        tab = '容器'
        yaml = ''
      }
      dialog.close()
      await refresh()
      window.scrollTo(0, 0)
    })
  }
  function decide(keep: boolean) {
    void run(async () => {
      if (!pending) return
      await d.decide(pending.change_id, keep)
      await refresh()
      notice = data?.last?.clean
        ? data.last.kind === 'confirmed'
          ? '已保留应用设置。'
          : '已恢复原有设置，保留草稿。'
        : '请核对实际运行状态。'
    })
  }
</script>

<main class="apps">
  <div class="page-heading">
    <h1>应用</h1>
    <div class="actions">
      <button class="icon-action" aria-label="刷新状态" title="刷新状态" disabled={busy} onclick={() => run(refresh)}><RefreshCw size={17}/></button>
      <button class="control primary" {disabled} onclick={() => edit()}><Plus size={16} />新建容器</button>
    </div>
  </div>
  {#if data}
    {#if !live?.version}<p class="surface padded">
        未连接本机 Docker Engine。请核对本机 Docker 服务及 Compose v2，面板不会自动安装或启动服务。
      </p>{/if}
    {#if !data.protected}<p class="warn">请从本地 HTTPS 管理入口执行变更。</p>{/if}
    {#if warnings.length}<p class="warn">
        受管应用异常或未找到 · {warnings.map(([k]) => k).join('、')}　<a class="more-link" href="#bark"
          >设置 Bark 通知</a
        >
      </p>{/if}
    {#if data.other_pending}<p class="warn">请先完成「{MODULE_TEXT[data.other_pending]}」的待确认变更。</p>{/if}
    {#if pending}
      <div class="surface padded titlebar">
        <strong>{remaining} 秒后自动退回</strong>
        <div class="actions">
          <button class="control" disabled={busy || !data.protected} onclick={() => decide(false)}>立即退回</button
          ><button class="control primary" disabled={busy || !data.protected} onclick={() => decide(true)}
            >保留变更</button
          >
        </div>
      </div>
    {:else if data.last && !data.last.clean}
      <p role="alert" class="bad">上次恢复不完整，请核对容器、镜像和卷。</p>
    {:else if draftDiff}
      <div class="titlebar">
        <span class="dim">有未应用的草稿。新预览会替换草稿。</span><button
          class="more-link"
          {disabled}
          onclick={() => data && stage(data.draft.config)}>查看已保存草稿</button
        >
      </div>
    {/if}
  {/if}
  {#if error && !task && !preview}<p class="bad surface padded" role="alert">{error}</p>{/if}
  {#if notice}<p class="good surface padded" role="status">{notice}</p>{/if}
  {#if !editing}
    <nav class="tab-strip" aria-label="应用管理">
      {#each tabs as name}
        <button aria-pressed={name===tab} onclick={()=>changeTab(name)}>{name}</button>
      {/each}
    </nav>
  {/if}
  {#if editing}
    <section class="surface padded stack">
      <div class="titlebar">
        <h2>{locked ? '编辑服务' : '配置容器'}</h2>
        <button class="control" onclick={() => (editing = false)}>返回列表</button>
      </div>
      <div class="form">
        <label>服务名称<input bind:value={key} disabled={locked} maxlength="30" placeholder="my-app" /></label>
        <label
          >本地镜像<select bind:value={item.image}>
            {#if !available.some((i) => i.tag === item.image)}<option value={item.image}
                >{item.image || '尚无本地镜像'}</option
              >{/if}
            {#each available as i}<option value={i.tag}
                >{i.tag} · {(locked && services[key]?.image === i.tag ? services[key].digest : i.digest).slice(
                  0,
                  12,
                )}</option
              >{/each}
          </select></label
        >
        <label>独立网络（none 禁网）<input list="networks" bind:value={item.network} maxlength="30" /></label>
        <datalist id="networks"
          ><option value="none"></option>{#each live?.networks ?? [] as n}{#if n.managed}<option value={short(n.name)}
              ></option>{/if}{/each}</datalist
        >
        <label>主网 TCP 端口（0 关闭）<input type="number" min="0" max="60999" bind:value={item.port} /></label>
        <label>容器 TCP 端口<input type="number" min="0" max="65535" bind:value={item.target} /></label>
        <label
          >专属数据卷<input list="volumes" bind:value={item.volume} maxlength="30" placeholder="留空不挂载" /></label
        >
        <datalist id="volumes"
          >{#each live?.volumes ?? [] as n}{#if n.managed}<option value={short(n.name)}></option>{/if}{/each}</datalist
        >
        <label
          >容器数据目录<select disabled={!item.volume} bind:value={item.mount}
            ><option value="">不挂载</option>{#each d.mounts as path}<option>{path}</option>{/each}</select
          ></label
        >
        <label>内存上限（MiB）<input type="number" min="64" max="1024" bind:value={item.memory} /></label>
        <label>单核 CPU 上限（%）<input type="number" min="5" max="100" bind:value={item.cpu} /></label>
        {#each Object.entries(d.environments) as [env, values]}
          <label
            >{env}<select
              value={item.environment[env] ?? ''}
              onchange={(e) => {
                const v = e.currentTarget.value
                if (v) item.environment[env] = v
                else delete item.environment[env]
              }}
            >
              <option value="">跟随镜像</option>{#each values as v}<option>{v}</option>{/each}
            </select></label
          >
        {/each}
      </div>
      <div class="actions">
        <label><input type="checkbox" bind:checked={item.running} />应用时启动</label><label
          ><input type="checkbox" bind:checked={item.restart} />异常或开机时重启，手动停止除外</label
        ><label title="镜像需支持非 root 运行，数据卷需对 65534 用户可写"
          ><input type="checkbox" bind:checked={item.hardened} />加固运行：只读根文件系统，以 nobody 身份运行</label
        >
      </div>
      <p class="dim">
        仅绑定主网 {live?.lan ?? '不可用'}，主机端口
        10000～60999。新名称会创建专属网络或卷。重建只保留命名卷，更新镜像前建议停机备份。
      </p>
      <div class="actions">
        {#if item.image && !available.some((i) => i.tag === item.image)}
          <button
            class="control"
            {disabled}
            onclick={() => ask('拉取 ' + item.image, { action: 'pull', tag: item.image })}>拉取所需镜像</button
          >
        {/if}
        <button class="control primary" {disabled} onclick={saveService}>保存并预览</button>
        <button class="control" onclick={() => changeTab('镜像')}>管理镜像</button>
      </div>
    </section>
  {:else if tab === '容器'}
    <section aria-label="本机容器">
      <div class="toolbar">
        <div class="actions">
          <strong>Docker Engine</strong>
          <span class="state-label" class:good={!!live?.version}>{live?.version?'运行中':data?'未连接':'读取中'}</span>
          <span class="dim">{live?.version??''}</span>
        </div>
        <label class="search-field"><Search size={17}/><input type="search" aria-label="筛选容器" placeholder="搜索容器或镜像" bind:value={search}
          oninput={()=>{selected=actionsFor=''}}/></label>
      </div>
      <table class="data-table" aria-label="本机容器">
        <thead><tr><th>容器名称</th><th>镜像</th><th>状态</th><th>管理方式</th><th class="numeric">主网端口</th><th aria-label="操作"></th></tr></thead>
        <tbody>
          {#each containers.filter(c=>[c.name,c.image,c.managed?services[short(c.name)]?.image:''].join(' ').toLowerCase().includes(search.toLowerCase())) as c (c.id)}
            {@const n=short(c.name)}
            {@const a=c.managed?services[n]:undefined}
            <tr class="container-row clickable-row" class:selected={c.id===selected}>
              <td class="name"><button class="identity row-action" aria-label={c.name+' 监控与日志'} title="监控与日志" aria-expanded={c.id===selected}
                onclick={()=>inspect(c)}><Box size={19}/><span>{c.name}</span></button></td>
              <td class="repo code">{a?.image??c.image}</td>
              <td class="health"><span class="state-label" class:good={c.state==='running'&&!c.unhealthy} class:bad={c.unhealthy}>
                {c.unhealthy?'异常':label(c.state)}
              </span></td>
              <td class="owner">{c.managed?'Ferrite 管理':'外部只读'}</td>
              <td class="numeric port">{#if a?.port}<span>端口 </span>{a.port}{:else}—{/if}</td>
              <td class="end">
                {#if a}
                  <button class="icon-action" aria-label={c.name+' 操作'} title="容器操作" aria-expanded={actionsFor===c.id}
                    onclick={()=>actionsFor=actionsFor===c.id?'':c.id}><Ellipsis size={19}/></button>
                {:else}
                  <ChevronRight size={16}/>
                {/if}
              </td>
            </tr>
            {#if a&&actionsFor===c.id}
              <tr class="commands"><td colspan="6">
                <div class="actions">
                  {#if a.port&&live?.lan&&c.state==='running'}
                    <a class="control" href={'http://'+live.lan+':'+a.port+'/'} target="_blank" rel="noreferrer">打开应用<ExternalLink size={14}/></a>
                  {/if}
                  <button class="control" onclick={()=>inspect(c)}>监控与日志</button>
                  <button class="control" {disabled} onclick={()=>modify(n,'toggle')}>{a.running?'停止':'启动'}</button>
                  {#if a.running&&c.state==='running'}
                    <button class="control" {disabled} onclick={()=>ask('原地重启 '+c.name,{action:'restart',container:c.id})}>重启</button>
                  {/if}
                  <button class="control" {disabled} onclick={()=>edit(n,a)}>编辑</button>
                  <button class="control" {disabled} onclick={()=>modify(n,'rebuild')}>重建启动</button>
                  {#if available.some(i=>i.tag===a.image&&i.digest!==a.digest)}
                    <button class="control" {disabled} onclick={()=>modify(n,'upgrade')}>更新版本</button>
                  {/if}
                  <button class="control bad" {disabled} onclick={()=>modify(n,'remove')}>卸载</button>
                </div>
              </td></tr>
            {/if}
          {:else}
            <tr><td colspan="6"><div class="empty">
              <Box size={30}/><strong>{search?'没有匹配的容器':'暂无可显示的容器'}</strong>
              <button class="more-link" onclick={()=>changeTab('应用商店')}>浏览应用商店</button>
            </div></td></tr>
          {/each}
        </tbody>
      </table>
      <div class="actions dim inventory">
        <span>运行中 {containers.filter(c=>c.state==='running').length} / {containers.length}</span>
        <span>受管服务 {Object.keys(services).length}</span>
        <span>已分配内存 {Object.values(services).reduce((v,a)=>v+a.memory,0)} MiB</span>
      </div>
      {#if live?.previous}<div class="titlebar">
          <span class="dim">上次变更前的配置可重新预览，卷内数据不会倒退。</span><button
            class="control"
            {disabled}
            onclick={() => live?.previous && stage(live.previous)}>回退上次配置</button
          >
        </div>{/if}
    </section>
    {#if active}
      {@const service=active.managed?services[short(active.name)]:undefined}
      <section class="stack monitor" bind:this={monitor}>
        <div class="titlebar">
          <h2>{active.name}</h2>
          <div class="actions">
          {#if service?.port && live?.lan && active.state==='running'}
            <a class="control" href={'http://'+live.lan+':'+service.port+'/'} target="_blank" rel="noreferrer">打开应用<ExternalLink size={14}/></a>
          {/if}
          <button class="icon-action" aria-label="关闭监控" onclick={() => (selected = '')}><X size={18} /></button></div>
        </div>
        {#if readError}<p class="bad">{readError}</p>{/if}
        {#if detail}
          <div class="stats">
            {#each [['CPU', detail.cpu === null ? '—' : detail.cpu / 10 + '%'], ['内存', formatBytes(detail.memory) + ' / ' + formatBytes(detail.limit)], ['累计接收 / 发送', formatBytes(detail.rx) + ' / ' + formatBytes(detail.tx)], ['累计读取 / 写入', formatBytes(detail.read) + ' / ' + formatBytes(detail.write)]] as pair}
              <div class="metric"><span class="dim">{pair[0]}</span><strong>{pair[1]}</strong></div>
            {/each}
          </div>
          <div class="actions">
            <h3>日志摘要</h3>
            <input aria-label="搜索日志" placeholder="搜索日志事件" bind:value={logFilter} /><label
              ><input type="checkbox" bind:checked={following} />每 5 秒刷新</label
            >
            <button class="control" onclick={() => d.download(logs.join('\n'), 'docker-events.txt')}
              ><Download size={14} />下载摘要</button
            >
          </div>
          <pre>{logs.join('\n') || '没有匹配的事件'}</pre>
          <p class="dim">最近 80 行，仅显示时间、输出流和识别到的事件。关闭详情或隐藏页面即暂停。</p>
          {#if active.managed && active.state === 'running'}
            <div class="actions">
              <strong>诊断终端</strong>
              {#each ['identity', 'uptime', 'disk'] as command, i}
                <button
                  class="control"
                  {disabled}
                  onclick={() =>
                    active &&
                    ask('受限诊断 · ' + command, {
                      action: 'terminal',
                      container: active.id,
                      command: command as 'identity' | 'uptime' | 'disk',
                    })}>{['用户 ID', '内核运行时间', '磁盘用量'][i]}</button
                >
              {/each}
            </div>
          {/if}
        {:else if reading}<p class="dim">正在读取容器样本…</p>{/if}
      </section>
    {/if}
  {:else if tab === '镜像'}
    <section class="surface padded stack">
      <div class="titlebar">
        <h2>本地镜像</h2>
        <div class="actions">
          <input aria-label="镜像标签" placeholder="仓库名:标签" bind:value={tag} /><button
            class="control primary"
            disabled={!tag || disabled}
            onclick={() => ask('拉取 ' + tag, { action: 'pull', tag })}>拉取镜像</button
          >
        </div>
      </div>
      <p class="dim">仅公开 Docker Hub 仓库。拉取同一标签后，在容器页预览更新。外部镜像及回退版本受保护。</p>
      {#each live?.images ?? [] as i}
        <div class="row">
          <div>
            <strong>{i.tag || '无标签'}</strong>
            <p class="dim">{i.digest.slice(0, 12)} · {formatBytes(i.bytes)}</p>
          </div>
          <span class="dim">{i.used ? '已引用' : i.owned ? '可清理' : '外部只读'}</span>
          {#if i.owned}<div class="actions">
              <button
                class="control"
                {disabled}
                onclick={() => ask('更新镜像 ' + i.tag, { action: 'pull', tag: i.tag })}>拉取更新</button
              >
              <button
                class="control bad"
                disabled={disabled || i.used}
                onclick={() => ask('移除镜像 ' + i.tag, { action: 'remove_image', tag: i.tag, digest: i.digest })}
                >清理标签</button
              >
            </div>{/if}
        </div>
      {:else}<p class="dim">未发现本地镜像。</p>{/each}
    </section>
  {:else if tab === '网络与卷'}
    <div class="cards">
      <section class="surface padded stack">
        <h2>容器网络</h2>
        <p class="dim">在服务编辑器中指定独立桥接网络，同名服务网络可互通。仅可移除未使用的受管网络。</p>
        {#each live?.networks ?? [] as r}
          <div class="row">
            <strong>{r.name}</strong>
            {#if r.managed}<button
                class="control"
                disabled={disabled || Object.values(services).some((a) => a.network === short(r.name))}
                onclick={() => ask('删除网络 ' + r.name, { action: 'remove_network', name: short(r.name) })}
                >移除空闲网络</button
              >
            {:else}<span class="dim">外部只读</span>{/if}
          </div>
        {:else}<p class="dim">暂无网络。</p>{/each}
      </section>
      <section class="surface padded stack">
        <h2>数据卷</h2>
        <p class="dim">先停止应用再复制到新卷。恢复或本机迁移时，在应用编辑器中改用副本名称。不会覆盖原卷。</p>
        {#each live?.volumes ?? [] as r}
          <div class="row">
            <strong>{r.managed ? short(r.name) : r.name}</strong>
            {#if r.managed}<button
                class="control"
                disabled={disabled || Object.values(services).some((a) => a.volume === short(r.name) && a.running)}
                onclick={() => {
                  source = short(r.name)
                  destination = ''
                }}>备份到新卷</button
              >
            {:else}<span class="dim">外部只读</span>{/if}
          </div>
        {:else}<p class="dim">暂无卷。</p>{/each}
        {#if source}<label
            >复制 {source} 到<input aria-label="新卷名称" bind:value={destination} maxlength="30" /></label
          >
          <p class="dim">限本机普通文件，最多 2 GiB、5 万项。副本与原卷在同一磁盘上。</p>
          <button
            class="control"
            disabled={disabled || !d.validName(destination) || source === destination}
            onclick={() => ask('复制 ' + source + ' → ' + destination, { action: 'copy_volume', source, destination })}
            >确认复制范围</button
          >
        {/if}
      </section>
    </div>
  {:else if tab === 'Compose'}
    <section class="surface padded stack">
      <div class="titlebar">
        <h2>Compose 项目</h2>
        <button
          class="control"
          onclick={() =>
            run(async () => {
              yaml = (await import('./docker-compose')).encode({ services })
            })}>读取当前项目</button
        >
      </div>
      <p class="dim">
        按服务名合并到受管项目，未列出的服务保留。每次最多变更 4
        个服务，镜像需先拉取。仅支持表单对应字段，不支持命令、变量插值或宿主路径。请勿粘贴密钥。
      </p>
      <textarea aria-label="Compose YAML" bind:value={yaml} maxlength="16384" spellcheck="false" rows="16"></textarea>
      <div class="actions">
        <button class="control primary" disabled={disabled || !yaml} onclick={project}>保存项目并预览</button>
        <button class="control" disabled={!yaml} onclick={() => d.download(yaml, 'ferrite-compose.yaml')}
          >下载自定义模板</button
        >
        <button
          class="control"
          onclick={() =>
            run(async () => {
              yaml = (await import('./docker-compose')).encode({ services: { web: d.defaults('web', d.store[2]) } })
            })}>插入示例</button
        >
      </div>
    </section>
  {:else}
    <div class="titlebar">
      <h2>应用商店</h2>
      <div class="actions">
        <input placeholder="搜索应用" aria-label="搜索应用" bind:value={search} />
        <select aria-label="应用分类" bind:value={category}
          >{#each ['全部', '工具', '监控', '网站'] as c}<option>{c}</option>{/each}</select
        >
      </div>
    </div>
    <div class="cards">
      {#each templates as t}
        {@const installed = Object.hasOwn(services, t.name)}
        {@const local = available.some((i) => i.tag === t.image)}
        <article class="surface padded stack">
          <div class="identity">
            <span class="icon-tile"><Store size={20} /></span>
            <div>
              <h2>{t.title}</h2>
              <span class="dim">{t.category} · {t.image}</span>
            </div>
          </div>
          <p>{t.description}</p>
          <p class="dim">主网 {t.port} → {t.target} · {t.memory} MiB · {t.mount || '无持久卷'}</p>
          <div class="actions">
            {#if installed}<button
                class="control"
                onclick={() => {
                  changeTab('容器')
                  search = t.name
                }}>管理容器</button
              >
            {:else}
              <button class="control primary" {disabled} onclick={() => edit(t.name, undefined, t)}
                >{local ? '配置安装' : '查看安装设置'}</button
              >
            {/if}
            <a
              class="more-link"
              href={'https://hub.docker.com/r/' + t.image.split(':')[0]}
              target="_blank"
              rel="noreferrer">镜像说明<ExternalLink size={13} /></a
            >
          </div>
        </article>
      {:else}<p class="dim">没有匹配的应用。</p>{/each}
    </div>
    <p class="dim">
      模板仅提供安装建议，下载前请核实发布者和版本。端口开放后请及时在原后台完成账号设置。自定义模板可在 Compose
      页编辑。
    </p>
  {/if}

  <dialog
    bind:this={dialog}
    aria-label="确认应用操作"
    oncancel={(e) => {
      if (busy) e.preventDefault()
    }}
    onclose={() => {
      password = ''
      agreed = false
      task = preview = undefined
    }}
  >
    <div class="stack">
      <div class="titlebar">
        <h2>{title}</h2>
        <button class="icon-action" aria-label="取消操作" disabled={busy} onclick={() => dialog.close()}
          ><X size={18} /></button
        >
      </div>
      {#if preview}
        {#each changed as n}
          <div class="metric">
            <strong>{n}</strong>
            <p class="dim">原设置 · {description(preview.before.services[n])}</p>
            <p>新设置 · {description(preview.after.services[n])}</p>
          </div>
        {/each}
        {#each preview.checks as c}<p class:bad={c.outcome === 'fail'}>{c.name} · {c.detail}</p>{/each}
        <p class="dim">修改配置或版本会重建容器，未挂卷文件会丢失。30 秒未确认自动退回配置，已写入的数据不会回退。</p>
      {:else if task?.action === 'pull'}<p>
          将从 Docker Hub 下载公开镜像。可能消耗网络和磁盘空间，已有容器保持当前版本。
        </p>
      {:else if task?.action === 'restart'}<p>应用会短暂中断，保留本容器和数据卷。重启完成后请核对服务状态。</p>
      {:else if task?.action === 'terminal'}<p>仅在受管容器内以非特权用户运行固定诊断命令。</p>
      {:else}<p>此次操作立即执行，无法自动撤销。请确认对象和范围。</p>{/if}
      {#if error && (task || preview)}<p class="bad" role="alert">{error}</p>{/if}
      {#if !data?.protected}<p class="warn">请从本地 HTTPS 管理入口操作。</p>
      {:else if task || preview?.id}
        <label><input type="checkbox" bind:checked={agreed} />已核对影响与数据保留范围</label>
        <label>管理员当前密码<input type="password" bind:value={password} autocomplete="current-password" /></label>
        <button class="control primary" disabled={busy || !password || !agreed} onclick={submit}
          >{busy ? '正在执行…' : preview ? '应用变更' : '执行操作'}</button
        >
      {/if}
    </div>
  </dialog>
</main>

<style>
  .apps { color:var(--body); overflow-wrap:anywhere; }
  .apps > *:not(.page-heading,dialog) { margin-bottom:var(--gap); }
  .apps>p.padded { padding:var(--s3) var(--s4); border-left:2px solid currentColor; }
  .apps>p.good { background:var(--mint); }
  .apps>p.bad { background:var(--color-red-950); }
  h2 { font-size:var(--lg); font-weight:620; }
  h3 { font-size:var(--md); font-weight:600; }
  .actions,.identity,label:has(input[type='checkbox']) { display:flex; align-items:center; gap:var(--s2); flex-wrap:wrap; }
  .identity { flex-wrap:nowrap; gap:var(--s3); }
  .stack { display:flex; flex-direction:column; gap:var(--s4); }
  .stack>*,.actions>*,.identity>*,.row>*,.form>*,.titlebar>* { min-width:0; max-width:100%; }
  .inventory { margin:var(--s4) 0; gap:var(--s4); }
  .port span { margin-right:var(--s1); }
  .name { width:24%; }
  .repo { color:var(--dim); width:32%; }
  .port span { display:none; }
  .end { width:var(--s12); color:var(--dim); text-align:center; padding-inline:var(--s1); }
  .end button { position:relative; }
  .commands { background:var(--chrome); }
  .monitor { scroll-margin-top:calc(var(--top) + var(--s4)); border-top:1px solid var(--line); padding-top:var(--s6); }
  .stats { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:var(--s5); margin-block:var(--s2); padding-bottom:var(--s6); border-bottom:1px solid var(--rule); }
  .stats .metric { display:grid; gap:var(--s2); }
  .stats .metric+.metric { border-left:1px solid var(--line); padding-left:var(--s5); }
  .stats strong { font-size:var(--lg); font-weight:550; }
  .cards,.form { display:grid; gap:var(--gap); }
  .cards { grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr)); align-items:start; }
  .form { grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr)); }
  .cards article { padding-inline:0; border-top:1px solid var(--line); }
  dialog .metric,.warn { display:grid; gap:var(--s1); padding:var(--s3) var(--s4); background:var(--chip); }
  .warn { color:var(--honey); background:var(--color-amber-950); border-left:2px solid currentColor; }
  .bad { color:var(--danger); }
  button:disabled { opacity:.52; }
  .row { border-top:1px solid var(--rule); padding-top:var(--s4); display:flex; align-items:center; gap:var(--s4); justify-content:space-between; flex-wrap:wrap; }
  .row>.actions { margin-left:auto; }
  label:not(.search-field) { display:grid; grid-template-columns:minmax(0,1fr); gap:var(--s2); font-size:var(--sm); font-weight:550; }
  label:has(input[type='checkbox']) { display:flex; }
  input:not([type='checkbox'],[type='search']),textarea,select {
    width:100%; min-width:0; min-height:var(--s10); background-color:var(--sheet); border:1px solid var(--line);
    border-radius:var(--radius); padding:var(--s2) var(--s3); color:var(--ink);
  }
  select { text-overflow:ellipsis; overflow:hidden; }
  .actions select,.actions input:not([type='checkbox']) { width:auto; }
  input[type='checkbox'] { height:var(--s4); width:var(--s4); }
  pre,textarea { font:var(--sm)/1.8 var(--mono); white-space:pre-wrap; overflow-wrap:anywhere; }
  pre { padding:var(--s4); background:var(--chrome); color:var(--body); max-height:320px; overflow:auto; }
  .empty { display:grid; justify-items:center; gap:var(--s3); color:var(--dim); padding:var(--s8) 0; }
  dialog { margin:auto; padding:var(--pad); border-radius:var(--s3); background:var(--sheet); color:var(--body); width:min(530px,94vw); max-height:90dvh; overflow:auto; }
  dialog::backdrop { background:var(--scrim); }
  @media(max-width:1000px) {
    .stats { grid-template-columns:1fr 1fr; gap:var(--s4); }
    .stats .metric+.metric { padding-left:0; border:0; }
    .stats strong { font-size:var(--md); }
    .repo { width:25%; }
    .health,.owner { white-space:nowrap; }
  }
  @media(max-width:760px) {
    .row>.actions { margin:0; width:100%; }
    .toolbar .search-field { width:100%; }
    .toolbar input::placeholder { font-size:var(--sm); }
    .container-row { grid-template-areas:"name health end" "repo repo repo" "owner port port"; grid-template-columns:minmax(0,1fr) auto var(--s11); gap:var(--s1) var(--s2); }
    .name { grid-area:name; width:auto; }
    .name .identity { gap:var(--s2); font-size:var(--text); }
    .health { grid-area:health; }
    .end { grid-area:end; padding:0; width:auto; display:grid; place-items:center; }
    .end button { width:var(--s11); height:var(--s11); margin-block:-8px; }
    .repo { grid-area:repo; width:auto; padding-left:var(--s7); font-size:var(--xs); }
    .owner { grid-area:owner; padding-left:var(--s7); color:var(--dim); font-size:var(--xs); }
    .port { grid-area:port; font-size:var(--xs); color:var(--dim); }
    .port span { display:inline; }
    .end :global(svg) { display:inline; }
    .commands { padding-inline:var(--s2); }
    .inventory { gap:var(--s2); font-size:var(--xs); }
    .form { gap:var(--s4); }
    textarea { font-size:1rem; }
  }
</style>
