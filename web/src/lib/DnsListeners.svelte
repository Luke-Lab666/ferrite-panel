<script lang="ts">
  import { onMount } from 'svelte'
  import { ExternalLink, RefreshCw } from '@lucide/svelte'
  import { adminOrigin as origin, getListeners, type Listener, type Listeners } from './dns'

  const key = 'ferrite.adguard.origin'
  const label = { adguard_home:'AdGuard Home', dnsmasq:'dnsmasq', other:'其他服务' }
  const describe = (items: Listener[]) => items.map(item=>label[item]).join('、') || '未检测到'
  let listeners = $state.raw<Listeners>()
  let busy = $state(false)
  let unavailable = $state(false)
  let editing = $state(false)
  let address = $state('')
  let saved = $state('')
  let error = $state('')
  const detected = $derived(listeners?.udp.includes('adguard_home') || listeners?.tcp.includes('adguard_home'))

  const shared = $derived(detected ? origin(listeners?.adguard_origin ?? '', true) : '')
  async function check() {
    if (busy) return
    busy=true
    unavailable=false
    try { listeners=await getListeners() }
    catch { listeners=undefined; unavailable=true }
    finally { busy=false }
  }
  onMount(()=>{
    try { saved=origin(localStorage.getItem(key)??'') } catch { /* 浏览器可能禁用本地存储 */ }
    void check()
  })
  function save(remove=false) {
    const url=remove?'':origin(address.trim())
    if(!remove && !url){
      error='请填写独立的 HTTP 或 HTTPS 站点地址，不含账号、密码、路径、参数或片段。'
      return
    }
    try {
      if(remove)localStorage.removeItem(key)
      else localStorage.setItem(key,url)
      saved=url
      editing=false
      error=address=''
    } catch { error='浏览器未允许保存本地偏好。' }
  }
</script>

<section class="surface padded" aria-label="本机 DNS 监听">
  <div class="titlebar">
    <h3>本机 DNS 监听</h3>
    <button class="control" disabled={busy} onclick={check}><RefreshCw size={14}/>刷新监听</button>
  </div>
  {#if listeners}
    <div class="protocols">
      <div><span>UDP 53</span><strong>{describe(listeners.udp)}</strong></div>
      <div><span>TCP 53</span><strong>{describe(listeners.tcp)}</strong></div>
    </div>
    <p class="dim">{listeners.simulated?'模拟环境。':''}仅显示本机监听，不检测解析结果。</p>
  {:else}
    <p class="dim">{unavailable?'暂时无法核实监听状态。':'正在读取监听状态…'}</p>
  {/if}
  {#if detected || saved}
    {#if detected}
      <p>检测到 AdGuard Home。加密 DNS、分流与过滤由原后台管理，请保持下方 dnsmasq 解析关闭。</p>
    {/if}
    {#if editing}
      <form onsubmit={e=>{e.preventDefault();save()}}>
        <label>AdGuard Home 后台地址
          <input type="url" bind:value={address} maxlength="512" required autocomplete="off" placeholder="https://dns.example.org"/>
        </label>
        <p class="dim">只保存在当前浏览器，建议使用 HTTPS。Ferrite 不会访问该地址或保存登录凭据。</p>
        {#if error}<p role="alert">{error}</p>{/if}
        <div class="actions">
          <button class="control">保存入口</button>
          <button type="button" class="control" onclick={()=>{editing=false;address=error=''}}>取消</button>
          {#if saved}<button type="button" class="control" onclick={()=>save(true)}>移除入口</button>{/if}
        </div>
      </form>
    {:else}
      <div class="actions">
        {#if saved || shared}
          <a class="more-link" href={saved || shared} target="_blank" rel="noopener noreferrer">打开 AdGuard Home <ExternalLink size={14}/></a>
        {/if}
        <button class="control" onclick={()=>{address=saved;error='';editing=true}}>{saved?'修改入口':'添加后台入口'}</button>
      </div>
      {#if saved || shared}<p class="dim">{saved ? '本浏览器' : '主机设置'} · {saved || shared}</p>{/if}
    {/if}
  {/if}
</section>

<style>
  h3 {font-size:17px;font-weight:620}
  .protocols {display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:12px}
  .protocols div {padding:12px;border-radius:10px;background:var(--canvas)}
  .protocols span {display:block;color:var(--dim);font-size:12px;margin-bottom:3px}
  strong {font-size:15px;font-weight:600}
  p,label {font-size:14px;line-height:1.65;margin-top:9px;color:var(--body)}
  .dim {font-size:13px;color:var(--dim)}
  .actions {display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:12px}
  label {display:block}
  input {display:block;margin-top:6px;width:100%;min-height:44px;padding:9px 10px;border:1px solid var(--line);background:var(--canvas);border-radius:9px;color:var(--ink)}
  [role=alert] {color:var(--danger)}
  @media(max-width:400px){.protocols {grid-template-columns:minmax(0,1fr)}.protocols div {display:flex;align-items:center;justify-content:space-between;gap:8px}.protocols span {flex:none;margin:0}}
</style>
