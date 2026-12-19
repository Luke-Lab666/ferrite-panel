<script lang="ts">
  import { onMount } from 'svelte'
  import { Bell, Plus, Save, Send, Trash2 } from '@lucide/svelte'
  import BarkEncryption from './BarkEncryption.svelte'
  import * as bark from './bark'
  import { fmtTime } from './logs'

  let cfg = $state<bark.Config>({ enabled: false, devices: [] })
  let saved = $state<bark.Config | null>(null)
  let rows = $state<bark.History[]>([])
  let limit = $state(20)
  let busy = $state(false)
  let error = $state('')
  let historyError = $state('')
  let message = $state('')
  const dirty = $derived(JSON.stringify(cfg) !== JSON.stringify(saved))
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)
  const secure = location.protocol === 'https:' || local
  const invalid = $derived(cfg.devices.some(d=>!!bark.keyProblem(d,previous(d))))
  const locked = $derived(!secure && !!saved?.devices.some(d=>d.encryption))
  const input = 'mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-500 focus:border-sky-500'
  const btn = 'inline-flex items-center justify-center gap-1.5 rounded-md border border-slate-600 px-3 py-1.5 text-sm hover:bg-slate-800 disabled:opacity-40'
  const err = (e: unknown) => e instanceof Error ? e.message : String(e)

  function fill(data: bark.Config) {
    saved = structuredClone(data)
    cfg = data
  }

  function add() {
    cfg.devices.push({ name: '', server: 'https://api.day.app', device_key: '', events: bark.topics.filter(t => t !== 'certificate' && t !== 'docker'), show_addresses: false })
    message = ''
  }

  function remove(i: number) {
    cfg.devices.splice(i, 1)
    if (!cfg.devices.length) cfg.enabled = false
    message = ''
  }

  function previous(d: bark.Device) {
    return saved?.devices.find(o => o.name === d.name.trim() && o.server === d.server.trim().replace(/\/$/, ''))
  }

  let reading = false
  async function refresh() {
    if (reading) return
    reading = true
    try {
      rows = await bark.history()
      historyError = ''
    } catch (e) {
      historyError = err(e)
    } finally {
      reading = false
    }
  }

  onMount(() => {
    bark.getConfig().then(fill).catch(e => error = err(e))
    refresh()
    const timer = setInterval(() => { if (!document.hidden) refresh() }, 5000)
    return () => clearInterval(timer)
  })

  async function submit(name?: string) {
    if (busy || (name ? dirty : invalid || locked)) return
    if (!name && cfg.devices.some(d=>!d.encryption && previous(d)?.encryption)
        && !window.confirm('关闭推送加密后，Bark 服务器可以读取该设备的后续通知内容。确认保存？')) return
    busy = true
    error = message = ''
    try {
      if (name) {
        await bark.test(name, saved?.revision)
        message = saved?.devices.find(d=>d.name===name)?.encryption
          ? '已提交加密测试通知。请在手机上确认能看到“Bark 通知已连接”。'
          : '已提交测试通知，可在推送记录中查看发送结果。'
        await refresh()
      } else {
        fill(await bark.save(cfg))
        message = cfg.enabled ? '已保存并启用自动通知。' : '已保存，自动通知已关闭。'
      }
    } catch (e) {
      error = err(e)
    } finally {
      busy = false
    }
  }
</script>

<main class="mx-auto max-w-4xl space-y-5 p-4 text-sm sm:p-6">
  <div class="flex flex-wrap items-center gap-3">
    <h2 class="flex items-center gap-2 text-xl font-semibold"><Bell size={20} />Bark 通知</h2>
    {#if saved}
      <span class="rounded-full px-2.5 py-0.5 text-xs {dirty ? 'bg-amber-950 text-amber-300' : saved.enabled ? 'bg-emerald-950 text-emerald-300' : 'bg-slate-800 text-slate-300'}">
        {dirty ? '尚未保存' : saved.enabled ? '已启用' : '已关闭'}
      </span>
    {/if}
  </div>
  <p class="leading-6 text-slate-400">每台设备单独订阅。WAN 接口断线满 30 秒后，重连时合并发送中断时长和已订阅的地址变化。同类重复告警 5 分钟内只发一次。</p>
  {#if !secure}
    <p class="rounded-md border border-amber-800 bg-amber-950/50 px-3 py-2 text-amber-200">当前面板使用 HTTP。请通过 HTTPS 或本机安全隧道填写密钥和管理推送加密。</p>
  {/if}

  {#if saved}
    <fieldset disabled={busy} class="min-w-0 space-y-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <label class="flex items-center gap-2 font-medium"><input type="checkbox" class="size-4 accent-sky-500" bind:checked={cfg.enabled} />启用自动通知</label>
        <button class={btn} disabled={cfg.devices.length >= 8} onclick={add}><Plus size={15} />添加设备（{cfg.devices.length}/8）</button>
      </div>
      {#each cfg.devices as d, i (d)}
        {@const original=previous(d)}
        <section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900 p-4 sm:p-5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h3 class="device-heading">接收设备 {i + 1}
              {#if d.encryption}<span class="state-label" class:good={!dirty} class:attention={dirty}>{d.encryption.algorithm} · {d.encryption.mode}{dirty?'（草稿）':''}</span>{/if}
            </h3>
            <button class="flex items-center gap-1 text-slate-400 hover:text-red-300" onclick={() => remove(i)}><Trash2 size={15} />移除</button>
          </div>
          <div class="grid gap-3 sm:grid-cols-2">
            <label class="min-w-0 text-slate-300">设备名称<input class={input} maxlength="32" autocomplete="off" placeholder="例如 我的 iPhone" bind:value={d.name} /></label>
            <label class="min-w-0 text-slate-300">服务器地址<input class={input} type="url" autocomplete="off" placeholder="https://api.day.app" bind:value={d.server} /></label>
          </div>
          <div class="flex flex-wrap items-end gap-3">
            <label class="min-w-0 flex-auto text-slate-300">设备 Key<input aria-label="设备 Key" class={input} type="password" autocomplete="new-password" maxlength="256" placeholder={previous(d) ? '已设置，留空保留' : '仅填 Key，不含服务器地址'} bind:value={d.device_key} /></label>
            <button class={btn} disabled={dirty} onclick={() => submit(d.name)}><Send size={14} />发送测试通知</button>
          </div>
          <p class="text-xs text-slate-400">改名或换服务器后需重新填写设备 Key 和加密密钥。保存后即可测试，关闭自动通知时也能测试。</p>
          <BarkEncryption bind:device={cfg.devices[i]} previous={original} {secure}/>
          <fieldset class="grid gap-3 border-t border-slate-800 pt-3 sm:grid-cols-2">
            <legend class="pr-3 font-medium">通知事件</legend>
            {#each bark.topics as topic}
              <label class="flex items-center gap-2 text-slate-300"><input type="checkbox" class="accent-sky-500" value={topic} bind:group={d.events} />{bark.events[topic]}</label>
            {/each}
          </fieldset>
          <label class="flex items-center gap-2 border-t border-slate-800 pt-3 text-slate-300">
            <input type="checkbox" class="accent-sky-500" bind:checked={d.show_addresses} />在通知中包含完整的新旧公网地址和前缀
          </label>
        </section>
      {:else}
        <p class="rounded-xl border border-dashed border-slate-700 p-6 text-center text-slate-400">还没有接收设备。请在 iPhone 上打开 Bark，添加设备后分别填写服务器地址和密钥。</p>
      {/each}
      <div class="flex flex-wrap items-center justify-between gap-3">
        <span class="text-xs text-slate-400">保存后立即生效。密钥保存在面板私有配置中，磁盘上未加密。</span>
        <button class="flex items-center gap-2 rounded-md bg-sky-600 px-4 py-2 font-medium hover:bg-sky-500 disabled:opacity-40" disabled={!dirty || invalid || locked} onclick={() => submit()}><Save size={16} />保存设置</button>
      </div>
    </fieldset>
  {/if}
  {#if error}<p role="alert" class="text-red-300">{error}</p>{/if}
  {#if message && !dirty}<p role="status" class="text-emerald-300">{message}</p>{/if}

  <section class="space-y-3 border-t border-slate-800 pt-5">
    <h3 class="text-base font-semibold">推送记录</h3>
    <p class="text-xs text-slate-400">保留 30 天，最多 1000 条。“成功”表示服务器已接收，送达和解密请在手机上确认。</p>
    {#if historyError}<p role="alert" class="text-red-300">{historyError}</p>{/if}
    <ul class="divide-y divide-slate-800">
      {#each rows.slice(0, limit) as row (row.id)}
        <li class="flex flex-wrap items-center justify-between gap-2 py-3">
          <div class="min-w-0 space-y-1">
            <p class="break-all">{row.title} · {row.device}</p>
            <p class="text-xs text-slate-400">{fmtTime(row.at_ms)} · {row.summary}</p>
          </div>
          <span class="text-xs {row.due !== null ? 'text-amber-300' : row.result === '成功' ? 'text-emerald-300' : 'text-red-300'}">
            {row.result}{#if row.due !== null && row.attempts}，将在 {fmtTime(row.due)} 重试{/if}
          </span>
        </li>
      {:else}
        {#if !historyError}<li class="py-4 text-slate-500">暂无推送记录</li>{/if}
      {/each}
    </ul>
    {#if rows.length > limit}<button class={btn} onclick={() => limit += 20}>查看更多</button>{/if}
  </section>
</main>

<style>
  .device-heading { display:flex; flex-wrap:wrap; align-items:center; gap:var(--s3); font-size:var(--md); font-weight:600; }
</style>
