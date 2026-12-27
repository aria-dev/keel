<!-- What will be lost, and a word to type before losing it. -->
<script>
  let { title, action, onconfirm, oncancel, children } = $props();

  let typed = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(event) {
    event.preventDefault();
    if (typed !== 'ERASE') return;
    error = '';
    busy = true;
    try {
      await onconfirm();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<form onsubmit={submit}>
  <h2>{title}</h2>
  {@render children()}
  <label>Type ERASE to confirm <input bind:value={typed} spellcheck="false" autocomplete="off" autocapitalize="off" /></label>
  {#if error}<p class="error">{error}</p>{/if}
  <div class="actions">
    <button type="button" disabled={busy} onclick={oncancel}>Cancel</button>
    <button class="danger" disabled={busy || typed !== 'ERASE'}>{busy ? 'Erasing…' : action}</button>
  </div>
</form>

<style>
  form { text-align: left; }
</style>
