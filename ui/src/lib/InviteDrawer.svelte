<script>
  import { api } from './api.js';
  import Drawer from './Drawer.svelte';
  import { syncNow } from './sync.svelte.js';

  let { onclose, onadded } = $props();

  let code = $state('');
  let error = $state('');
  let busy = $state(false);

  async function redeem() {
    if (busy) return;
    busy = true;
    error = '';
    try {
      await api.shareRedeem(code);
      await onadded();
      onclose();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
      await syncNow();
    }
  }
</script>

<Drawer title="Invite code" {error} action="Add" {busy} {onclose} onsave={redeem}>
  <p class="muted">Enter the code sent by someone who is sharing with you.</p>
  <label>
    Code
    <input class="code" bind:value={code} required spellcheck="false" autocapitalize="characters" autocomplete="off" placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" />
  </label>
</Drawer>

<style>
  p { margin: 0; }
  .code { font-family: var(--mono, monospace); font-size: 13px; text-transform: uppercase; }
</style>
