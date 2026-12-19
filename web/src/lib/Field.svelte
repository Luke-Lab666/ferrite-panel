<script lang="ts">
  // 带标签的输入框
  let {
    label,
    value = $bindable(''),
    type = 'text',
    autocomplete = 'off',
    placeholder = '',
  }: { label: string; value: string; type?: string; autocomplete?: AutoFill; placeholder?: string } = $props()
</script>

<label class="block text-sm">
  <span class="text-slate-300">{label}</span>
  <input
    class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 outline-none placeholder:text-slate-600 focus:border-sky-500"
    {type}
    {autocomplete}
    {placeholder}
    bind:value
    required
  />
</label>
