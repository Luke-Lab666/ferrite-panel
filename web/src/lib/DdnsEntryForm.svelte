<script lang="ts">
  import { Trash2 } from '@lucide/svelte'
  import { emptyProvider, PROVIDER_TEXT, type AddrSource, type Entry, type ProviderKind } from './ddns'

  // 一条 DDNS 的表单：名称、服务商、域名、地址类型与来源、密钥
  let {
    entry = $bindable(),
    index,
    secretKept,
    onremove,
  }: { entry: Entry; index: number; secretKept: boolean; onremove: () => void } = $props()

  const n = $derived(index + 1)
  const kinds = Object.keys(PROVIDER_TEXT) as ProviderKind[]
  const secretHint = $derived(secretKept ? '已设置（留空不改）' : '')

  function setKind(k: ProviderKind) {
    entry.provider = emptyProvider(k)
    if (k === 'duckdns') entry.zone = ''
  }

  /** 预计更新的完整域名 */
  const fqdn = $derived.by(() => {
    const h = entry.host.trim().toLowerCase()
    if (entry.provider.kind === 'duckdns') return h ? `${h}.duckdns.org` : ''
    const z = entry.zone.trim().toLowerCase().replace(/\.$/, '')
    if (!z) return h
    return !h || h === '@' ? z : `${h}.${z}`
  })

  const input =
    'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500'
  const SOURCE: Record<AddrSource, string> = { wan: 'WAN 接口上的地址', external: '外部查询（公网看到的地址）', lan_device: '局域网设备（LAN 前缀 + 设备地址）' }
  const V4_SOURCE = { wan: SOURCE.wan, external: SOURCE.external }
</script>

<div class="space-y-4 rounded-lg border border-slate-800 bg-slate-950/40 p-4" data-testid="ddns-entry-{n}">
  <div class="flex flex-wrap items-center gap-3">
    <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={entry.enabled} aria-label="启用第 {n} 条" />启用</label>
    <input class="{input} mt-0 max-w-[12rem]" bind:value={entry.name} placeholder="名称，如 家里" autocomplete="off" aria-label="第 {n} 条名称" />
    <select class="{input} mt-0 max-w-[12rem]" value={entry.provider.kind} onchange={(e) => setKind(e.currentTarget.value as ProviderKind)} aria-label="第 {n} 条服务商">
      {#each kinds as k}<option value={k}>{PROVIDER_TEXT[k]}</option>{/each}
    </select>
    {#if fqdn}<span class="font-mono text-xs text-slate-400" data-testid="ddns-fqdn-{n}">{fqdn}</span>{/if}
    <button class="ml-auto rounded-md px-2 py-1 text-slate-400 hover:bg-slate-800 hover:text-red-300" aria-label="删除第 {n} 条" onclick={onremove}><Trash2 size={16} /></button>
  </div>

  <div class="grid gap-4 sm:grid-cols-2">
    {#if entry.provider.kind === 'duckdns'}
      <label class="block text-sm"><span class="text-slate-300">DuckDNS 子域名</span>
        <input class={input} bind:value={entry.host} placeholder="myhome" autocomplete="off" aria-label="第 {n} 条子域名" />
        <span class="mt-1 block text-xs text-slate-500">只填前缀，不要带 .duckdns.org</span></label>
    {:else}
      <label class="block text-sm"><span class="text-slate-300">根域名{#if entry.provider.kind === 'custom'}（可留空，只用于显示和 {'{domain}'}）{/if}</span>
        <input class={input} bind:value={entry.zone} placeholder="example.com" autocomplete="off" aria-label="第 {n} 条根域名" /></label>
      <label class="block text-sm"><span class="text-slate-300">主机记录</span>
        <input class={input} bind:value={entry.host} placeholder="home（@ 表示根域名本身）" autocomplete="off" aria-label="第 {n} 条主机记录" /></label>
    {/if}
  </div>

  <div class="grid gap-4 sm:grid-cols-2">
    <div class="text-sm">
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={entry.ipv4} aria-label="第 {n} 条更新 IPv4" />更新 IPv4（A 记录）</label>
      {#if entry.ipv4}
        <select class={input} bind:value={entry.v4_source} aria-label="第 {n} 条 IPv4 来源">
          {#each Object.entries(V4_SOURCE) as [v, t]}<option value={v}>{t}</option>{/each}
        </select>
      {/if}
    </div>
    <div class="text-sm">
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={entry.ipv6} aria-label="第 {n} 条更新 IPv6" />更新 IPv6（AAAA 记录）</label>
      {#if entry.ipv6}
        <select class={input} bind:value={entry.v6_source} aria-label="第 {n} 条 IPv6 来源">
          {#each Object.entries(SOURCE) as [v, t]}<option value={v}>{t}</option>{/each}
        </select>
        {#if entry.v6_source === 'lan_device'}
          <input class="{input} font-mono" bind:value={entry.device} placeholder="::211:32ff:fe00:1（设备地址的后 64 位）" autocomplete="off" aria-label="第 {n} 条设备地址" />
          <span class="mt-1 block text-xs text-slate-500">记录的 AAAA = 局域网当前的公网前缀 + 这 64 位，运营商换前缀后自动跟着变。需要先启用 IPv6，设备上要有固定的 IPv6 地址。</span>
        {/if}
      {/if}
    </div>
  </div>
  <p class="-mt-2 text-xs text-slate-500">光猫拨号、路由器 WAN 拿到的是内网地址时，请选「外部查询」。</p>

  <div class="grid gap-4 sm:grid-cols-2">
    {#if entry.provider.kind === 'cloudflare'}
      <label class="block text-sm sm:col-span-2"><span class="text-slate-300">API Token（需要该域名的 Zone:Read 和 DNS:Edit 权限）</span>
        <input class={input} type="password" bind:value={entry.provider.token} placeholder={secretHint} autocomplete="new-password" aria-label="第 {n} 条 API Token" /></label>
    {:else if entry.provider.kind === 'aliyun' || entry.provider.kind === 'dnspod'}
      <label class="block text-sm"><span class="text-slate-300">{entry.provider.kind === 'aliyun' ? 'AccessKey ID' : 'SecretId'}</span>
        <input class={input} bind:value={entry.provider.key_id} autocomplete="off" aria-label="第 {n} 条密钥 ID" /></label>
      <label class="block text-sm"><span class="text-slate-300">{entry.provider.kind === 'aliyun' ? 'AccessKey Secret' : 'SecretKey'}</span>
        <input class={input} type="password" bind:value={entry.provider.secret} placeholder={secretHint} autocomplete="new-password" aria-label="第 {n} 条密钥" /></label>
      <p class="-mt-2 text-xs text-slate-500 sm:col-span-2">建议用只有云解析（DNS）权限的子账号密钥。记录必须事先在控制台建好，面板只修改、不会新建。</p>
    {:else if entry.provider.kind === 'duckdns'}
      <label class="block text-sm sm:col-span-2"><span class="text-slate-300">Token</span>
        <input class={input} type="password" bind:value={entry.provider.token} placeholder={secretHint} autocomplete="new-password" aria-label="第 {n} 条 Token" /></label>
    {:else}
      <label class="block text-sm sm:col-span-2"><span class="text-slate-300">更新 URL</span>
        <input class="{input} font-mono" bind:value={entry.provider.url} placeholder={'https://example.com/update?host={domain}&ip={ip}&key={secret}'} autocomplete="off" aria-label="第 {n} 条更新 URL" />
        <span class="mt-1 block text-xs text-slate-500">可用占位符：{'{ip}'} {'{ipv4}'} {'{ipv6}'} {'{domain}'} {'{secret}'}。密钥请放在「密钥」里，用 {'{secret}'} 引用，不要直接写进 URL。</span></label>
      <label class="block text-sm"><span class="text-slate-300">请求方式</span>
        <select class={input} bind:value={entry.provider.method} aria-label="第 {n} 条请求方式"><option>GET</option><option>POST</option></select></label>
      <label class="block text-sm"><span class="text-slate-300">密钥（可选）</span>
        <input class={input} type="password" bind:value={entry.provider.secret} placeholder={secretHint} autocomplete="new-password" aria-label="第 {n} 条密钥" /></label>
      {#if entry.provider.method === 'POST'}
        <label class="block text-sm sm:col-span-2"><span class="text-slate-300">请求正文（可用同样的占位符）</span>
          <textarea class="{input} font-mono" rows="2" bind:value={entry.provider.body} aria-label="第 {n} 条请求正文"></textarea></label>
      {/if}
      <label class="block text-sm sm:col-span-2"><span class="text-slate-300">成功关键字（可选，响应里包含它才算成功；留空则只看 HTTP 状态码）</span>
        <input class={input} bind:value={entry.provider.success_keyword} placeholder="good" autocomplete="off" aria-label="第 {n} 条成功关键字" /></label>
      {#if entry.provider.url.trim().toLowerCase().startsWith('http://')}
        <label class="flex items-center gap-2 text-sm text-amber-300 sm:col-span-2">
          <input type="checkbox" bind:checked={entry.provider.allow_http} aria-label="第 {n} 条允许 http" />我知道密钥会明文传输（http 不加密，路上的人能看到 URL 和正文）
        </label>
      {/if}
    {/if}
  </div>
</div>
