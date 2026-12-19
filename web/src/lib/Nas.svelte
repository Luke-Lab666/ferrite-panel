<script lang="ts">
  import { onMount, tick } from 'svelte'
  import { ArrowLeft, HardDrive, Moon, RefreshCw, FolderOpen, History, X } from '@lucide/svelte'
  import { formatBytes } from './format'
  import { MODULE_TEXT } from './wan'
  import * as nas from './nas'
  import type { Config, Volume } from './nas'

  let snapshot = $state.raw<nas.Status>()
  let draft = $state<Config>(nas.empty())
  let timeMachine = $state(false)
  let revision = $state<string|null>(null)
  let plan = $state.raw<nas.Plan>()
  let busy = $state(false)
  let error = $state('')
  let notice = $state('')
  let password = $state('')
  let agreed = $state(false)
  let now = $state(Date.now())
  let offset = 0
  let dialog: HTMLDialogElement
  let review = $state<HTMLElement>()
  const live = $derived(snapshot?.live)
  const pending = $derived(snapshot?.pending)
  const seconds = $derived(Math.max(0, Math.ceil(((pending?.deadline_ms ?? 0)-now)/1000)))
  const stale = $derived(snapshot && snapshot.draft.revision !== revision)
  const encode = (c?:Config) => JSON.stringify(c,Object.keys(nas.empty()))
  const dirty = $derived(encode(draft) !== encode(snapshot?.draft.config))
  const volume = $derived(live?.volumes.find(d => d.id === draft.volume))
  const sharing = $derived(draft.files !== 'off' || timeMachine)
  const changed = $derived(encode(draft) !== encode(live?.config) ||
    (!!draft.volume && (!live?.mounted || live.sharing !== sharing)))
  const blocked = $derived(busy || !!pending || !!snapshot?.other_pending || !!stale)
  const applicable = $derived(!blocked && !dirty && snapshot?.protected && plan?.id)
  const ip = $derived(live?.lan?.split('/')[0])
  const describe = (v: Volume) => v.name + ' · ext4 · ' + formatBytes(v.size)
  const label = (id: string | null) => {
    const v = live?.volumes.find(d => d.id === id)
    return !id ? '未挂载' : v ? describe(v) : '原数据卷不可用'
  }
  const reason = (e: unknown) => e instanceof Error ? e.message : '无法核实存储状态'

  function edit(c: Config) {
    draft = { ...c }
    timeMachine = c.time_machine_gib > 0
    plan = undefined
    notice = error = ''
  }
  function select(id: string) {
    const c = nas.empty()
    c.volume = id || null
    edit(live && live.config.volume === id ? live.config : c)
  }
  let seq = 0
  async function refresh(reset: boolean) {
    const n = ++seq
    const s = await nas.status()
    if (n !== seq) return
    offset = s.server_now_ms-Date.now()
    now = s.server_now_ms
    if (reset || !snapshot) {
      revision = s.draft.revision
      edit(s.draft.revision ? s.draft.config : s.live.config)
    } else if (s.pending || s.draft.revision !== revision || s.live.lan !== live?.lan) {
      plan = undefined
    }
    snapshot = s
  }
  onMount(() => {
    void refresh(true).catch(e => error=reason(e))
    let checking = false
    const timer = setInterval(() => {
      if (!pending || document.hidden) return
      now = Date.now()+offset
      if (busy || checking || seconds % 3) return
      checking = true
      void refresh(false).then(() => error='').catch(e => error=reason(e)).finally(() => checking=false)
    },1000)
    return () => { seq++; clearInterval(timer) }
  })

  async function run(op:'save'|'reload'|'preview'|'apply'|'keep'|'undo') {
    if (busy || (op==='apply' && !(applicable && agreed && password && dialog.open))) return
    busy = true
    notice = error = ''
    try {
      if (op === 'save') {
        await nas.save({ revision, config: {...draft,user:sharing ? draft.user.trim() : ''} })
        await refresh(true)
        notice = '已保存草稿，系统设置保持原样。'
      } else if (op === 'preview' && revision) {
        plan = await nas.preview(revision)
        await tick()
        review?.scrollIntoView({block:'center'})
      } else if (op === 'apply' && plan?.id) {
        const result = nas.apply(plan.id,password)
        password = ''
        const r = await result
        if (r.status !== 'applied') {
          const why = r.checks?.find(c => c.outcome==='fail')?.detail ?? r.message ?? '应用失败'
          throw new Error(why + (r.rolled_back ? '，已退回。' : '，请检查实际运行状态。'))
        }
        dialog.close()
        await refresh(true)
      } else if ((op==='keep'||op==='undo') && pending) {
        await nas.decide(pending.change_id,op==='keep')
        await refresh(true)
        if (snapshot?.last?.clean) notice = snapshot.last.kind==='confirmed' ? '已保留存储设置。' : '已恢复原有设置，保留草稿。'
      } else if (op === 'reload') await refresh(true)
    } catch (e) {
      plan = undefined
      error = reason(e)
      if (['apply','keep','undo'].includes(op)) {
        dialog.close()
        await refresh(false).catch(() => error+=' 请刷新核实运行状态。')
      }
    } finally {
      password = ''
      agreed = false
      busy = false
      if (op !== 'preview' || error) window.scrollTo(0,0)
    }
  }
</script>

{#snippet describeConfig(c:Config)}
  <strong>{label(c.volume)}</strong>
  {#if c.volume}
    <p>{c.writable ? '可写' : '只读'} · {c.auto_mount ? '开机恢复' : '手动挂载'} · {c.idle_minutes ? '空闲 '+c.idle_minutes+' 分钟休眠' : '不主动休眠'}</p>
    <p>SMB 文件共享{nas.modes[c.files]} · Time Machine {c.time_machine_gib ? c.time_machine_gib+' GiB' : '关闭'}</p>
    {#if c.user}<p>仅允许 {c.user} · 主网 {live?.lan}</p>{/if}
  {/if}
{/snippet}

<main class="nas">
  <a class="more-link" href="#storage"><ArrowLeft size={15}/>磁盘与健康</a>
  <div class="page-heading">
    <h1>数据卷与共享</h1>
    <button class="control" disabled={busy} onclick={() => run('reload')}><RefreshCw size={14}/>{snapshot && dirty ? '放弃修改并刷新' : '刷新状态'}</button>
  </div>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if notice}<p role="status" class="good">{notice}</p>{/if}
  {#if stale}<p role="alert">其他会话更新了草稿，请刷新后再编辑。</p>{/if}
  {#if snapshot?.other_pending}<p role="alert">请先处理{MODULE_TEXT[snapshot.other_pending]}的待确认变更。</p>{/if}
  {#if pending}
    <section class="surface padded waiting">
      <div class="titlebar"><h2>确认存储变更</h2><strong>{seconds} 秒后自动退回</strong></div>
      <p>核对挂载模式及共享范围。确认保留前，请勿传输文件或启动备份。</p>
      <div class="actions">
        <button class="control" disabled={busy || !seconds} onclick={() => run('undo')}>立即退回</button>
        <button class="control primary" disabled={busy || !seconds || !snapshot?.protected} onclick={() => run('keep')}>确认保留</button>
      </div>
    </section>
  {:else if snapshot?.last && !snapshot.last.clean}
    <p role="alert">退回未完全成功，请先核对磁盘、挂载点和共享状态。</p>
  {:else if snapshot?.last?.kind==='rolled_back_timeout'}
    <p class="hint">上次变更确认超时，已退回原设置。</p>
  {/if}
  {#if snapshot && live}
    <section class="surface padded">
      <div class="titlebar">
        <h2><HardDrive size={19}/>运行状态</h2>
        <span class="indicator" class:good={live.mounted}><i class="dot"></i>
          {live.mounted ? '已挂载' : live.config.volume ? '等待恢复' : '未挂载'}{live.simulated ? ' · 模拟环境' : ''}
        </span>
      </div>
      <div class="facts">
        <div><span class="dim">受管数据卷</span><strong>{label(live.config.volume)}</strong></div>
        <div><span class="dim">挂载模式</span><strong>{live.mounted ? live.config.writable?'读写':'只读' : '—'}</strong></div>
        <div><span class="dim">空闲休眠</span><strong>{live.mounted && live.config.idle_minutes ? live.config.idle_minutes+' 分钟' : '关闭'}</strong></div>
        <div><span class="dim">共享服务</span><strong>{live.sharing ? '运行中' : live.config.user ? '未运行' : '关闭'}</strong></div>
      </div>
      {#if live.config.volume && !live.mounted}
        <p class="hint">原卷未挂载。核对磁盘身份后可重新预览并应用，也可以选择卸载以取消托管。不会自动改用其他磁盘。</p>
      {/if}
      {#if live.sharing && ip}
        <div class="addresses">
          {#if live.config.files!=='off'}<p>文件共享 · {nas.modes[live.config.files]} <code>smb://{ip}/FerriteFiles</code></p>{/if}
          {#if live.config.time_machine_gib}
            <p>Time Machine · {live.config.time_machine_gib} GiB <code>smb://{ip}/FerriteBackup</code></p>
            <p class="dim">先在 Mac 的「访达 → 前往 → 连接服务器」输入备份地址，再到「系统设置 → 通用 → 时间机器」添加备份磁盘。</p>
          {/if}
        </div>
      {/if}
    </section>
    <form onsubmit={e => {e.preventDefault(); void run('save')}}>
      <fieldset disabled={blocked} oninput={() => {plan=undefined; error=notice=''}}>
        <section class="surface padded">
          <div class="titlebar">
            <h2><HardDrive size={18}/>挂载现有数据卷</h2>
            <span class="dim">{dirty?'未保存':changed?'尚未应用':'与运行配置一致'}</span>
          </div>
          <p class="dim">仅管理一块独立的 ext4 卷，不格式化。系统盘、已占用设备和身份不明的卷不会列出。</p>
          <label>数据卷
            <select value={draft.volume ?? ''} onchange={e => select(e.currentTarget.value)}>
              <option value="">{live.config.volume ? '卸载并取消托管' : '不挂载'}</option>
              {#if draft.volume && !volume}<option value={draft.volume}>原数据卷不可用</option>{/if}
              {#each live.volumes as item (item.id)}
                <option value={item.id} disabled={!!live.config.volume && live.config.volume!==item.id}>{describe(item)}</option>
              {/each}
            </select>
          </label>
          {#if !live.volumes.length}<p class="hint">当前没有符合条件的卷。请核对磁盘连接、分区、文件系统和已有挂载。</p>{/if}
          {#if volume}
            <p>挂载到 <code>/srv/ferrite/data</code></p>
            <div class="options">
              <label class="line"><input type="checkbox" disabled={volume.read_only || !!live.config.volume} bind:checked={draft.writable}/>允许写入数据卷</label>
              <label class="line"><input type="checkbox" bind:checked={draft.auto_mount}/>启动时恢复挂载与共享</label>
            </div>
            <p class="dim">切换磁盘或读写模式前须先卸载。首次启用共享请先完成可写挂载并确认保留。</p>
            <label><span class="line"><Moon size={16}/>空闲休眠</span>
              <select bind:value={draft.idle_minutes} disabled={(!volume.standby || !live.hdparm) && !draft.idle_minutes}>
                <option value={0}>关闭</option>
                {#each [10,30,60,120] as minutes}
                  <option value={minutes} disabled={!volume.standby || !live.hdparm}>空闲 {minutes} 分钟后待机</option>
                {/each}
              </select>
            </label>
            <p class="dim">{!volume.standby ? '仅支持独占的直连 SATA 机械盘。' : !live.hdparm ? '缺少 hdparm，无法开启休眠。' : '整盘无读写达到设定时长时尝试待机。下次访问可能需等待磁盘唤醒。'}</p>
          {:else if live.config.volume && !draft.volume}
            <p class="hint">应用后将停止受管共享，正常卸载数据卷并取消开机恢复。保留文件和备份。</p>
          {/if}
        </section>
        {#if volume && draft.writable && (live.mounted || live.config.user)}
          <section class="surface padded">
            <div class="titlebar"><h2><FolderOpen size={18}/>SMB 文件共享</h2><span class="dim">{live.lan ?? '主网地址不可用'}</span></div>
            <p class="dim">仅主网 IPv4，使用独立目录，不接管现有 SMB 服务。仅限指定账号，禁止访客访问。</p>
            {#if !live.samba}<p class="hint">未检测到完整的 Samba 工具，暂不能启用共享。</p>{/if}
            <label>文件访问权限
              <select bind:value={draft.files}>
                <option value="off">关闭</option>
                <option value="read" disabled={!live.samba}>只读</option>
                <option value="write" disabled={!live.samba}>读写</option>
              </select>
            </label>
            {#if draft.files!=='off'}<p>共享名 <code>FerriteFiles</code> · 卷内目录 <code>FerriteShares/Files</code></p>{/if}
            <h3 class="line"><History size={17}/>Time Machine</h3>
            <label class="line">
              <input type="checkbox" checked={timeMachine} disabled={(!live.fruit || !live.samba || volume.size < 2**30) && !timeMachine}
                onchange={e=>{
                  timeMachine=e.currentTarget.checked
                  draft.time_machine_gib=timeMachine ? Math.min(1048576,Math.floor(volume!.size/2**31) || 1) : 0
                }}/>
              启用独立备份共享
            </label>
            {#if !live.fruit}<p class="dim">需安装 samba-vfs-modules 并提供 fruit 模块。</p>{/if}
            {#if timeMachine}
              <label>备份声明容量（GiB）
                <input type="number" min="1" max={Math.min(1048576,Math.floor(volume.size/2**30))} required bind:value={draft.time_machine_gib}/>
              </label>
              <p>共享名 <code>FerriteBackup</code> · 卷内目录 <code>FerriteShares/TimeMachine</code></p>
              <p class="dim">此容量由 Samba 向 Mac 报告，未预留空间，也不提供硬性配额。请为原有数据和其他共享留出空间。</p>
            {/if}
            {#if sharing}
              <label>已有 Samba 账号<input type="text" required maxlength="32" pattern="[a-z][a-z0-9_\-]*" autocomplete="off" bind:value={draft.user} placeholder="例如 backup"/></label>
              <p class="dim">使用已有普通本机用户及其 Samba 登录凭据。Ferrite 不保存共享密码。</p>
            {/if}
          </section>
        {/if}
      </fieldset>
      <div class="actions">
        <button type="button" class="control" disabled={blocked} onclick={() => edit(live!.config)}>按当前配置编辑</button>
        <button class="control" disabled={blocked || !dirty}>保存草稿</button>
        <button type="button" class="control primary" disabled={blocked || dirty || !revision || !changed} onclick={() => run('preview')}>预览存储变更</button>
      </div>
    </form>
    {#if plan && !dirty}
      <section class="surface padded review" bind:this={review}>
        <div class="titlebar"><h2>存储变更预览</h2><span class="dim">5 分钟内有效</span></div>
        <div class="compare">
          <div><h3>当前配置</h3>{@render describeConfig(plan.before)}</div>
          <div><h3>应用后</h3>{@render describeConfig(plan.after)}</div>
        </div>
        {#each plan.checks as c}
          <p class:bad={c.outcome==='fail'}>{c.outcome==='pass'?'通过':c.outcome==='fail'?'未通过':'跳过'} · {c.name} · {c.detail}</p>
        {/each}
        <p class="hint">请先退出共享连接并暂停备份。回滚可恢复受管设置，无法撤回文件写入或删除新建目录。</p>
        {#if !snapshot.protected}<p role="alert">请通过局域网 HTTPS 管理入口应用。</p>{/if}
        <div class="actions"><button class="control primary" disabled={!applicable} onclick={() => dialog.showModal()}>应用存储变更</button></div>
      </section>
    {/if}
  {:else if !error}<p role="status">正在核对磁盘与共享服务…</p>{/if}
</main>

<dialog class="surface padded" aria-label="确认存储变更" bind:this={dialog} onclose={() => {password='';agreed=false}} oncancel={e=>{if(busy)e.preventDefault()}}>
  <div class="titlebar"><h2>确认存储变更</h2><button class="icon-action" aria-label="关闭" disabled={busy} onclick={()=>dialog.close()}><X size={17}/></button></div>
  <form onsubmit={e=>{e.preventDefault();void run('apply')}}>
    {#if plan}{@render describeConfig(plan.after)}{/if}
    <p>应用后请在 30 秒内确认保留。退回时会保留数据卷中的文件和目录。</p>
    <label>当前管理员密码<input type="password" autocomplete="current-password" required bind:value={password}/></label>
    <label class="line"><input type="checkbox" bind:checked={agreed}/>已核对目标磁盘、权限与备份状态</label>
    <div class="actions">
      <button class="control" type="button" disabled={busy} onclick={()=>dialog.close()}>返回</button>
      <button class="control primary" disabled={!applicable || !agreed || !password}>确认应用</button>
    </div>
  </form>
</dialog>

<style>
  .nas,dialog {color:var(--body);overflow-wrap:anywhere;font-variant-numeric:tabular-nums;font-size:var(--text);line-height:1.6}
  .nas {max-width:1120px;margin:0 auto;padding-top:15px}
  .page-heading {padding-top:var(--s2)}
  h1,h2,h3,strong {color:var(--ink);font-weight:620}
  h2,.line,.actions,.indicator {display:flex;align-items:center;gap:9px}
  h2 {font-size:var(--lg)}
  h2 :global(svg),h3 :global(svg) {color:var(--hot)}
  form,fieldset,section,.review {display:grid;grid-template-columns:minmax(0,1fr);gap:var(--gap);min-width:0}
  section {gap:var(--s3)}
  .nas>section,.nas>p {margin-bottom:var(--gap)}
  .facts,.compare {display:grid;grid-template-columns:minmax(0,1.6fr) repeat(3,minmax(0,1fr));gap:10px}
  .facts>div,.compare>div,.addresses {padding:14px;background:var(--canvas);border-radius:var(--radius)}
  .facts strong,.addresses code {display:block;margin-top:var(--s1)}
  .addresses {display:grid;gap:10px}
  .compare {grid-template-columns:repeat(2,minmax(0,1fr))}
  .compare h3 {font-size:var(--sm);color:var(--dim);margin-bottom:6px}
  .compare p {margin-top:var(--s1)}
  .actions,.options {display:flex;align-items:center;gap:10px 18px;flex-wrap:wrap}
  .actions {justify-content:flex-end;gap:9px}
  label {display:grid;gap:6px;min-width:0;font-weight:520}
  label.line {min-height:36px}
  .line :global(svg),.line input {flex:none}
  input:not([type=checkbox]),select {min-width:0;width:100%;border-radius:var(--radius);padding:9px 11px;min-height:44px;border:1px solid var(--line);background:var(--canvas);color:var(--ink);font-weight:400}
  input[type=checkbox] {width:17px;height:17px;accent-color:var(--hot)}
  h3.line {border-top:1px solid var(--line);padding-top:14px;margin-top:var(--s1);font-size:16px}
  .hint,[role=alert],p[role=status] {padding:11px 14px;border-radius:var(--radius)}
  .hint {color:var(--honey);background:var(--warm)}
  p[role=status] {background:var(--mint)}
  .waiting {border-color:var(--hot)}
  .waiting strong,code {color:var(--hot)}
  .review {margin-top:var(--gap);scroll-margin-top:90px}
  [role=alert],.bad {color:var(--danger)}
  [role=alert] {background:var(--warm)}
  button:disabled,input:disabled,select:disabled {opacity:.55}
  dialog {width:min(460px,calc(100% - 24px));margin:auto;max-height:90dvh;overflow-y:auto}
  dialog::backdrop {background:var(--scrim)}
  dialog form {margin-top:var(--s3)}
  @media(max-width:800px){.facts{grid-template-columns:repeat(2,minmax(0,1fr))}}
  @media(max-width:580px){.actions>*{flex:1 1 130px}.compare{grid-template-columns:minmax(0,1fr)}.options{gap:6px}.facts>div{padding:11px}}
  @media(max-width:365px){.facts{grid-template-columns:minmax(0,1fr)}.facts>div{display:flex;justify-content:space-between;align-items:center;gap:10px}.facts strong{margin-top:0}}
</style>
