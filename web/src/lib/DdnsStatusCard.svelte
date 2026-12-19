<script lang="ts">
  import { CircleAlert, LoaderCircle, RefreshCw, ScrollText } from '@lucide/svelte'
  import * as ddns from './ddns'
  import { FAMILY_TEXT, RESULT_TEXT, type EntryStatus, type HistoryItem } from './ddns'

  // 一条 DDNS 的运行状态：当前地址、服务商记录、上次结果、重试，以及「立即更新一次」和历史
  let {
    s,
    serverNow,
    blocker,
    onchanged,
  }: { s: EntryStatus; serverNow: number; blocker: string; onchanged: () => void } = $props()

  let busy = $state(false)
  let message = $state<{ kind: 'ok' | 'error'; text: string } | null>(null)
  let history = $state<HistoryItem[] | null>(null)
  let historyError = $state('')

  const fmt = (ms: number) => new Date(ms).toLocaleString('zh-CN', { hour12: false })

  function ago(ms: number) {
    const sec = Math.max(0, Math.round((serverNow - ms) / 1000))
    if (sec < 60) return `${sec} 秒前`
    if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`
    if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`
    return fmt(ms)
  }

  function wait(ms: number) {
    const sec = Math.max(0, Math.ceil((ms - serverNow) / 1000))
    return sec < 60 ? `${sec} 秒` : `${Math.ceil(sec / 60)} 分钟`
  }

  async function updateNow() {
    busy = true
    message = null
    try {
      const r = await ddns.updateNow(s.name)
      const failed = r.some((a) => a.result === 'failed')
      const text = r.length ? r.map((a) => `${a.family === 'v4' ? 'IPv4' : 'IPv6'}：${a.message}`).join('；') : '没有需要更新的地址类型'
      message = { kind: failed ? 'error' : 'ok', text }
      if (history) await loadHistory()
    } catch (e) {
      message = { kind: 'error', text: e instanceof Error ? e.message : String(e) }
    } finally {
      busy = false
      onchanged()
    }
  }

  async function loadHistory() {
    historyError = ''
    try {
      history = await ddns.getHistory(s.name)
    } catch (e) {
      historyError = e instanceof Error ? e.message : String(e)
    }
  }

  const RESULT_CLS: Record<string, string> = { updated: 'text-emerald-400', unchanged: 'text-slate-300', failed: 'text-red-300' }
</script>

<div class="rounded-lg border border-slate-800 bg-slate-950/40 p-4 text-sm" data-testid="ddns-status-{s.name}">
  <div class="flex flex-wrap items-center gap-2">
    <span class="font-medium text-slate-100">{s.name}</span>
    <span class="font-mono text-slate-400">{s.fqdn}</span>
    <span class="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-300">{s.provider}</span>
    {#if !s.enabled}<span class="rounded bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">未启用（不会自动更新）</span>{/if}
    <div class="ml-auto flex gap-2">
      <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800 disabled:opacity-40" disabled={busy || blocker !== ''} title={blocker} onclick={updateNow}>
        {#if busy}<LoaderCircle size={14} class="animate-spin" />{:else}<RefreshCw size={14} />{/if}立即更新一次
      </button>
      <button class="flex items-center gap-1 rounded-md border border-slate-600 px-2.5 py-1 text-xs hover:bg-slate-800" onclick={() => (history ? (history = null) : loadHistory())}>
        <ScrollText size={14} />{history ? '收起历史' : '历史'}
      </button>
    </div>
  </div>

  {#each s.families as f (f.family)}
    <div class="mt-3 grid gap-x-4 gap-y-1 border-t border-slate-800 pt-3 sm:grid-cols-[9rem_1fr]" data-testid="ddns-fam-{s.name}-{f.family}">
      <span class="text-slate-400">{FAMILY_TEXT[f.family]}</span>
      <div class="space-y-1">
        <p>
          当前地址（{f.source === 'wan' ? 'WAN 接口' : f.source === 'lan_device' ? '局域网设备' : '外部查询'}）：
          {#if f.addr}<span class="font-mono text-slate-100">{f.addr}</span>{:else}<span class="text-slate-500">未检测</span>{/if}
          {#if f.addr_note}<span class="text-amber-300">（{f.addr_note}）</span>{/if}
        </p>
        <p>服务商记录：{#if f.record}<span class="font-mono text-slate-100">{f.record}</span>{:else}<span class="text-slate-500">未知</span>{/if}</p>
        {#if f.last}
          <p>
            上次结果（{ago(f.last.at_ms)}）：<span class={RESULT_CLS[f.last.result]}>{RESULT_TEXT[f.last.result]}</span>
            <span class="text-slate-400">— {f.last.message}</span>
          </p>
        {:else}
          <p class="text-slate-500">还没有尝试过</p>
        {/if}
        {#if f.stopped}
          <p class="flex gap-1.5 text-red-300"><CircleAlert size={16} class="mt-0.5 shrink-0" />密钥无效或没有权限，已停止自动重试。修改密钥并保存后会重新开始。</p>
        {:else if f.failures > 0}
          <p class="text-amber-300">已连续失败 {f.failures} 次，{f.next_ms > serverNow ? `约 ${wait(f.next_ms)}后重试` : '下次检查时重试'}</p>
        {/if}
      </div>
    </div>
  {/each}

  {#if message}
    <p class="mt-3 rounded-md px-3 py-2 {message.kind === 'ok' ? 'bg-emerald-950 text-emerald-300' : 'bg-red-950 text-red-300'}" role={message.kind === 'error' ? 'alert' : 'status'}>{message.text}</p>
  {/if}

  {#if historyError}<p class="mt-3 text-red-300">{historyError}</p>{/if}
  {#if history}
    <div class="mt-3 md:max-h-72 md:overflow-y-auto border-t border-slate-800 pt-3" data-testid="ddns-history-{s.name}">
      {#if history.length === 0}
        <p class="text-slate-500">还没有记录（只记录向服务商提交或核对的结果，没检测到地址不记）</p>
      {:else}
        <table class="adaptive w-full text-left text-xs">
          <thead class="text-slate-500"><tr><th class="py-1 pr-3 font-normal">时间</th><th class="pr-3 font-normal">类型</th><th class="pr-3 font-normal">结果</th><th class="pr-3 font-normal">地址</th><th class="font-normal">说明</th></tr></thead>
          <tbody>
            {#each history as h, k (k)}
              <tr class="border-t border-slate-800/60 align-top">
                <td data-label="时间" class="whitespace-nowrap py-1 pr-3 text-slate-400">{fmt(h.at_ms)}</td>
                <td data-label="类型" class="pr-3">{h.family === 'v4' ? 'IPv4' : 'IPv6'}</td>
                <td data-label="结果" class="whitespace-nowrap pr-3 {RESULT_CLS[h.result] ?? ''}">{RESULT_TEXT[h.result] ?? h.result}</td>
                <td data-label="地址" class="pr-3 font-mono">{h.address ?? '—'}</td>
                <td data-label="说明" class="text-slate-300">{h.message}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  {/if}
</div>
