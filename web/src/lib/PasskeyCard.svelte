<script lang="ts">
  import { Fingerprint, LoaderCircle, Pencil, Plus, Trash2 } from '@lucide/svelte'
  import Field from './Field.svelte'
  import * as passkey from './passkey'
  import type { PasskeyList } from './passkey'

  let data = $state<PasskeyList | null>(null)
  let loadError = $state('')
  let adding = $state(false)
  let name = $state('')
  let password = $state('')
  let busy = $state(false)
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)

  const supported = passkey.supported()
  const fmt = (s: number | null) => (s ? new Date(s * 1000).toLocaleString('zh-CN', { hour12: false }) : '从未')

  async function load() {
    try {
      data = await passkey.list()
    } catch (e) {
      loadError = e instanceof Error ? e.message : String(e)
    }
  }
  $effect(() => {
    load()
  })

  function guessName() {
    const ua = navigator.userAgent
    if (/iPhone/.test(ua)) return '我的 iPhone'
    if (/iPad/.test(ua)) return '我的 iPad'
    if (/Android/.test(ua)) return '我的安卓手机'
    if (/Macintosh/.test(ua)) return '我的 Mac'
    if (/Windows/.test(ua)) return '我的 Windows 电脑'
    return '我的设备'
  }

  async function add(e: SubmitEvent) {
    e.preventDefault()
    busy = true
    message = null
    try {
      const item = await passkey.register(name, password)
      message = { kind: 'ok', text: `已绑定“${item.name}”。下次登录可以直接用 Passkey。` }
      adding = false
      password = ''
      await load()
    } catch (err) {
      const t = passkey.explain(err)
      if (t) message = { kind: 'error', text: t }
    } finally {
      busy = false
    }
  }

  async function rename(id: number, old: string) {
    const n = prompt('新名字', old)?.trim()
    if (!n || n === old) return
    try {
      await passkey.rename(id, n)
      await load()
    } catch (e) {
      message = { kind: 'error', text: passkey.explain(e) }
    }
  }

  async function revoke(id: number, n: string) {
    if (!confirm(`吊销“${n}”？吊销后这台设备不能再用 Passkey 登录（密码和恢复码不受影响）。`)) return
    try {
      await passkey.revoke(id)
      message = { kind: 'ok', text: `已吊销“${n}”。` }
      await load()
    } catch (e) {
      message = { kind: 'error', text: passkey.explain(e) }
    }
  }
</script>

<section class="rounded-xl border border-slate-800 bg-slate-900 p-6">
  <h2 class="flex items-center gap-2 text-lg font-semibold"><Fingerprint size={18} />Passkey</h2>
  <p class="mt-2 text-sm text-slate-400">用 Face ID、Touch ID、手机解锁或安全密钥登录，不用输密码。可以绑定多台设备；密码和恢复码一直保留，手机丢了也不会被锁在外面。</p>

  {#if loadError}
    <p class="mt-4 rounded-md bg-red-950 px-3 py-2 text-sm text-red-300" role="alert">{loadError}</p>
  {:else if !data}
    <p class="mt-4 flex items-center gap-2 text-sm text-slate-400"><LoaderCircle size={16} class="animate-spin" />加载中…</p>
  {:else}
    {#if data.passkeys.length}
      <ul class="mt-4 divide-y divide-slate-800 rounded-lg border border-slate-800">
        {#each data.passkeys as p (p.id)}
          <li class="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-sm">
            <div class="min-w-0">
              <p class="font-medium">{p.name}</p>
              <p class="text-xs text-slate-500">绑定于 {fmt(p.created_at)} · 上次使用 {fmt(p.last_used_at)}{p.rp_id !== data.rp_id ? ` · 用于 ${p.rp_id}（当前域名不同，暂时用不了）` : ''}</p>
            </div>
            <div class="flex gap-1">
              <button class="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-slate-100" title="改名" aria-label="改名" onclick={() => rename(p.id, p.name)}><Pencil size={16} /></button>
              <button class="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-red-300" title="吊销" aria-label="吊销" onclick={() => revoke(p.id, p.name)}><Trash2 size={16} /></button>
            </div>
          </li>
        {/each}
      </ul>
    {:else}
      <p class="mt-4 text-sm text-slate-400">还没有绑定 Passkey。</p>
    {/if}

    {#if message}
      <p class="mt-4 rounded-md px-3 py-2 text-sm {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-200' : 'bg-red-950 text-red-300'}" role="alert">{message.text}</p>
    {/if}

    {#if !data.usable_here || !supported}
      <p class="mt-4 rounded-md bg-slate-950 px-3 py-2 text-sm text-slate-400">
        {#if data.origin && data.origin !== location.origin}
          要绑定 Passkey，请用 <strong class="break-all text-slate-200">{data.origin}</strong> 打开面板。
        {:else if data.usable_here}
          当前浏览器无法使用 Passkey，请检查证书信任状态和浏览器支持情况。
        {:else}
          要使用 Passkey，请先在<a class="more-link" href="#https">安全 → HTTPS</a> 开启并确认 HTTPS。
        {/if}
      </p>
    {:else if adding}
      <form class="mt-4 space-y-3" onsubmit={add}>
        <Field label="给这个 Passkey 起个名字" bind:value={name} />
        <Field label="输入当前密码确认" type="password" bind:value={password} autocomplete="current-password" />
        <div class="flex gap-2">
          <button class="flex items-center gap-1.5 rounded-md bg-sky-600 px-3 py-2 text-sm font-medium hover:bg-sky-500 disabled:opacity-50" disabled={busy}>
            {#if busy}<LoaderCircle size={16} class="animate-spin" />{:else}<Fingerprint size={16} />{/if}开始绑定
          </button>
          <button type="button" disabled={busy} class="rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onclick={() => { adding = false; password = '' }}>取消</button>
        </div>
      </form>
    {:else}
      <button class="mt-4 flex items-center gap-1.5 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800"
        onclick={() => { adding = true; name = guessName(); message = null }}>
        <Plus size={16} />绑定这台设备
      </button>
    {/if}
  {/if}
</section>
