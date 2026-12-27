<script>
  import { api } from './api.js';
  import Drawer from './Drawer.svelte';
  import { syncNow } from './sync.svelte.js';

  let { onclose, onchanged } = $props();

  let code = $state('');
  let confirmed = $state('');
  let error = $state('');
  let busy = $state(false);

  async function redeem() {
    if (busy) return;
    busy = true;
    error = '';
    try {
      confirmed = await api.shareRedeem(code);
    } catch (e) {
      error = String(e);
    } finally {
      await syncNow();
      await onchanged();
      busy = false;
    }
  }
</script>

<Drawer title="Invite code" {error} action={confirmed ? null : 'Confirm sender'} {busy} {onclose} onsave={redeem}>
  {#if confirmed}
    <p><strong>{confirmed}</strong> is confirmed. What they share appears under "Shared with you" at the top once their Tosh has synced.</p>
  {:else}
    <p class="muted">Paste the code sent by someone who is sharing with you.</p>
    <label>
      Code
      <textarea bind:value={code} required rows="4" spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="tosh1.…"></textarea>
    </label>
  {/if}
</Drawer>

<style>
  p { margin: 0; }
  textarea { resize: vertical; overflow-wrap: anywhere; font-family: var(--mono, monospace); font-size: 12px; }
</style>
