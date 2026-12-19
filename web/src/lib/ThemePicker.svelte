<script lang="ts">
  import { Check, Moon, Sun, SunMoon } from '@lucide/svelte'
  import { theme, themes, type Theme } from './theme.svelte'

  const options = [
    { id: 'auto', icon: SunMoon },
    { id: 'light', icon: Sun },
    { id: 'dark', icon: Moon },
  ] as const
  let { compact = false }: { compact?: boolean } = $props()
  function choose(mode: Theme) { theme.select(mode) }
</script>

<div class:segments={!compact} class:compact role="group" aria-label="主题">
  {#each options as item}
    <button type="button" aria-pressed={theme.mode === item.id} onclick={() => choose(item.id)}>
      <item.icon size={17}/>{themes[item.id]}
      {#if compact && theme.mode === item.id}<Check size={16}/>{/if}
    </button>
  {/each}
</div>

<style>
  .segments button { min-height:var(--s9); }
  .compact button { display:flex; align-items:center; gap:var(--s2); padding-inline:var(--s3); width:100%; min-height:var(--s11); border-radius:var(--radius); }
  .compact button:hover { background:var(--chip); }
  .compact button[aria-pressed=true] { color:var(--hot); }
  .compact button :global(svg:last-child:not(:first-child)) { margin-left:auto; }
  @media(max-width:760px) { .segments { width:100%; } .segments button { min-height:var(--s11); } }
  @media(max-width:380px) { .segments button { padding-inline:var(--s1); gap:var(--s1); } }
</style>
