<script>
  import { dialog, settle } from './dialog.svelte.js';

  let value = $state('');
  $effect(() => { value = dialog.current?.value ?? ''; });

  function submit(event) {
    event.preventDefault();
    if (!dialog.current.input) return settle(true);
    if (value.trim()) settle(value.trim());
  }
  const focus = (node) => node.focus();
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && dialog.current && settle(null)} />

{#if dialog.current}
  <div class="backdrop">
    <form class="dialog" onsubmit={submit}>
      <h2>{dialog.current.title}</h2>
      {#if dialog.current.message}<p class="muted mono">{dialog.current.message}</p>{/if}
      {#if dialog.current.input}<input bind:value {@attach focus} spellcheck="false" />{/if}
      <div class="actions">
        <button type="button" onclick={() => settle(null)}>Cancel</button>
        <button class={dialog.current.danger ? 'danger' : 'primary'}>{dialog.current.confirm}</button>
      </div>
    </form>
  </div>
{/if}
