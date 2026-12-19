<script lang="ts">
  import { ChevronRight } from '@lucide/svelte'
  import { groups, modules, settingsFor, type GroupId, type ModuleId } from './navigation'

  let { group, view }: { group: GroupId; view: ModuleId } = $props()
</script>

<nav class="subnav tab-strip" aria-label={settingsFor(group).label+'子菜单'}>
  <a href={'#'+group}>{settingsFor(group).label}<ChevronRight size={15}/></a>
  {#each groups[group] as key}
    <a href={'#'+key} aria-current={view===key?'page':undefined} aria-label={modules[key].label}>
      {#if key==='routing'}<span class="wide-label">静态与策略路由</span><span class="short-label">路由</span>
      {:else}{modules[key].label}{/if}
    </a>
  {/each}
</nav>

<style>
  .subnav { padding-top:var(--s7); max-width:var(--content); margin-inline:auto; }
  .subnav a:first-child { gap:var(--s1); }
  .short-label { display:none; }
  @media(max-width:760px) {
    .subnav { padding-top:var(--s3); }
    .subnav a:first-child,.wide-label { display:none; }
    .short-label { display:inline; }
  }
</style>
