<script>
  import X from '@lucide/svelte/icons/x';

  let { title, error, action = 'Save', busy = false, onclose, onsave, children } = $props();

  function submit(event) {
    event.preventDefault();
    onsave();
  }
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && onclose()} />

<div class="backdrop drawer">
  <form class="dialog" onsubmit={submit} autocomplete="off">
    <div class="title">
      <h2>{title}</h2>
      <button type="button" class="ghost" title="Close" onclick={onclose}><X size={18} /></button>
    </div>
    {@render children()}
    {#if error}<p class="error">{error}</p>{/if}
    <div class="actions">
      <button type="button" onclick={onclose}>{action ? 'Cancel' : 'Close'}</button>
      {#if action}<button class="primary" disabled={busy}>{busy ? 'Working…' : action}</button>{/if}
    </div>
  </form>
</div>

<style>
  .drawer { display: flex; justify-content: flex-end; padding: 0; }
  .drawer .dialog { width: min(400px, 100%); height: 100%; border-radius: 0; border-width: 0 0 0 1px; }
  .title { display: flex; align-items: center; justify-content: space-between; }
</style>
