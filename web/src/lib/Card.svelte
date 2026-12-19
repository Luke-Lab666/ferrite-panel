<script lang="ts">
  import type { Snippet } from 'svelte'
  import logo from '../assets/ferrite.svg'
  import { themes, theme, type Theme } from './theme.svelte'
  // 居中的卡片外框，登录/改密码页共用
  let { title, subtitle = '', children }: { title: string; subtitle?: string; children: Snippet } = $props()
</script>

<main class="auth">
  <div class="surface">
    <div class="flex items-center justify-between gap-3">
      <img src={logo} alt={title==='Ferrite'?'':'Ferrite'} width="34" height="34"/>
      <select class="control" value={theme.mode} aria-label="主题" onchange={e=>theme.select(e.currentTarget.value as Theme)}>
        {#each Object.entries(themes) as [mode, label]}<option value={mode}>{label}</option>{/each}
      </select>
    </div>
    <h1 class="text-2xl font-bold tracking-tight mt-5">{title}</h1>
    {#if subtitle}<p class="mt-1 text-sm text-slate-400">{subtitle}</p>{/if}
    <div class="mt-6">{@render children()}</div>
  </div>
</main>

<style>
  .auth { display:grid; place-items:center; min-height:100dvh; background:var(--chrome); padding:var(--s4); }
  .surface { width:min(100%,405px); padding:clamp(var(--s5),5vw,var(--s8)); border:1px solid var(--line); border-radius:var(--s3); }
  .auth :global(button), .auth :global(input) { min-height:44px; border-radius:var(--radius); }
</style>
