<script lang="ts">
  import { onMount } from 'svelte'
  import { RefreshCw, ShieldCheck, TriangleAlert } from '@lucide/svelte'
  import { checkSites, getSites, saveSites, type SiteReport, type SiteSettings, type SiteState } from './tls'
  import { fmtTime } from './logs'

  const labels: Record<SiteState, string> = {
    valid: '证书有效', expiring: '30 天内到期', urgent: '7 天内到期', tomorrow: '24 小时内到期',
    expired: '证书已过期', not_yet_valid: '证书尚未生效', name_mismatch: '域名不匹配', untrusted: '颁发机构不受信任',
    invalid: 'TLS 校验失败', unavailable: '无法连接代理', timeout: '握手超时', no_roots: '缺少系统根证书',
  }
  const services = { active: '运行中', inactive: '已停止', failed: '启动失败', reloading: '重载中', activating: '启动中', deactivating: '停止中' }
  const describe = (e: unknown) => e instanceof Error ? e.message : String(e)
  let settings = $state.raw<SiteSettings>()
  let report = $state.raw<SiteReport>()
  let busy = $state(false)
  let error = $state('')
  let editing = $state(false)
  let names = $state('')
  let password = $state('')
  const domains = $derived(names.split('\n').map(v => v.trim()).filter(Boolean))
  const changed = $derived(JSON.stringify(domains) !== JSON.stringify(settings?.domains))

  async function refresh() {
    busy = true
    error = ''
    report = undefined
    try {
      settings = await getSites()
      const result = await checkSites()
      if ([settings.primary, ...settings.domains].join('\n') !== result.sites.map(v => v.domain).join('\n')) {
        throw new Error('站点列表已变化，请重新检查。')
      }
      report = result
    } catch (e) {
      error = describe(e)
    } finally {
      busy = false
    }
  }
  onMount(() => { void refresh() })

  function edit(open: boolean) {
    editing = open
    names = settings?.domains.join('\n') ?? ''
    password = error = ''
  }
  async function save() {
    if (!settings || !changed || busy || !password || domains.length > settings.limit) return
    busy = true
    error = ''
    try {
      const request = saveSites({ revision: settings.revision, domains }, password)
      password = ''
      settings = { ...settings, ...await request }
      edit(false)
      await refresh()
    } catch (e) {
      error = describe(e)
    } finally {
      busy = false
    }
  }
</script>

<section class="sites" aria-label="本机站点证书">
  <div class="titlebar">
    <h3>本机站点证书</h3>
    <div class="actions">
      <button class="control" disabled={busy || editing} onclick={refresh}><RefreshCw size={14}/>重新检查</button>
      {#if settings && !editing}
        <button class="control" disabled={busy} onclick={() => edit(true)}>编辑检查列表</button>
      {/if}
    </div>
  </div>
  {#if editing && settings}
    <form onsubmit={e => { e.preventDefault(); void save() }}>
      <p>自动包含管理域名 <strong>{settings.primary}</strong>。仅检查本机代理 {settings.port} 端口，保存不会修改站点或续签设置。</p>
      <label>附加域名（每行一个，最多 {settings.limit} 个）
        <textarea rows="4" bind:value={names} maxlength="1800" autocomplete="off" spellcheck="false" placeholder="media.example.org"></textarea>
      </label>
      <p class="dim">只填完整域名。删除对应行即可停止检查，留空只检查管理入口。</p>
      {#if domains.length > settings.limit}<p role="alert">附加域名数量超出上限。</p>{/if}
      <label>当前管理员密码
        <input type="password" required autocomplete="current-password" bind:value={password} disabled={busy} />
      </label>
      <div class="actions">
        <button class="control primary" disabled={busy || !password || !changed || domains.length > settings.limit}>保存列表</button>
        <button type="button" class="control" disabled={busy} onclick={() => edit(false)}>取消</button>
      </div>
    </form>
  {:else if report && settings}
    <div class="meta dim">
      <span>nginx 服务 · {report.nginx ? services[report.nginx] : '状态未知'}</span>
      <span>检查于 {fmtTime(report.checked_at * 1000)}</span>
    </div>
    <ul>
      {#each report.sites as site (site.domain)}
        <li>
          <div class="row">
            <div class="name">
              {#if site.domain === settings.primary}<span class="tag">管理入口</span>{/if}
              <strong>{site.domain}</strong>
            </div>
            <span class="state" class:ok={site.state === 'valid'} class:soon={site.state !== 'valid' && site.expires_at !== null}>
              {#if site.state === 'valid'}<ShieldCheck size={16}/>{:else}<TriangleAlert size={16}/>{/if}
              {labels[site.state]}
            </span>
          </div>
          {#if site.expires_at !== null}
            <div class="row dim">
              <span>{fmtTime(site.expires_at * 1000)} 到期</span>
              <span>颁发者 · {site.issuer || '未知'}</span>
            </div>
          {/if}
          {#if site.fingerprint}
            <details>
              <summary>SHA-256 指纹</summary>
              <code>{site.fingerprint}</code>
            </details>
          {/if}
        </li>
      {/each}
    </ul>
  {:else if busy}
    <p role="status">正在检查本机站点证书…</p>
  {/if}
  {#if error}<p role="alert">{error}</p>{/if}
  {#if settings && !editing}
    <p class="dim">仅校验本机代理 {settings.port} 端口返回的证书，不访问网页。10 秒内复用检查结果。</p>
    <div class="row">
      <p class="dim">Bark 提醒{settings.alerts ? '已开启' : '未开启'}。到期前 30、7、1 天分级提醒，通知不含域名。</p>
      <a class="more-link" href="#bark">管理 Bark 订阅</a>
    </div>
  {/if}
</section>

<style>
  .sites {margin-top:22px;color:var(--body);font-size:var(--text);line-height:1.6;overflow-wrap:anywhere}
  h3 {font-size:var(--lg);font-weight:620;color:var(--ink)}
  .actions,.name,.row,.meta {display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px}
  .row,.meta {justify-content:space-between}
  .meta,.sites>p,ul {margin-top:var(--s3)}
  .sites>.row {margin-top:6px}
  ul,form {display:grid;gap:10px}
  li,form {padding-block:var(--s4);border-top:1px solid var(--rule);min-width:0}
  strong {font-weight:600;color:var(--ink);min-width:0}
  .tag {color:var(--hot);background:var(--warm);font-size:var(--xs);border-radius:6px;padding:2px 7px}
  .state {display:inline-flex;align-items:center;gap:5px;color:var(--danger);font-weight:550;font-size:var(--sm)}
  .ok {color:var(--green)}
  .soon {color:var(--honey)}
  .row.dim {margin-top:6px;gap:2px 12px}
  details {margin-top:6px;font-size:var(--sm)}
  summary {cursor:pointer;color:var(--hot);width:fit-content;padding:3px 0}
  code {font-size:var(--xs);display:block;word-break:break-all}
  form {margin-top:var(--s3);grid-template-columns:minmax(0,1fr)}
  input,textarea {display:block;margin-top:5px;width:100%;min-height:44px;padding:9px 10px;border:1px solid var(--line);background:var(--sheet);border-radius:var(--radius);color:var(--ink)}
  textarea {resize:vertical}
  button:disabled {opacity:.5}
  [role=alert] {color:var(--danger)}
  @media(max-width:600px) {
    .row,.meta {align-items:flex-start;flex-direction:column}
    .actions {gap:6px}
    .control {padding-inline:9px}
    summary {padding-block:7px}
    li,form {padding:var(--s3)}
  }
</style>
