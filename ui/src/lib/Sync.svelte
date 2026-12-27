<script>
  import { api } from './api.js';
  import SignIn from './SignIn.svelte';
  import { confirm } from './dialog.svelte.js';
  import { loadStatus, sync, syncNow } from './sync.svelte.js';

  let { fingerprint, onchanged } = $props();

  let server = $state(import.meta.env.VITE_TOSH_SERVER ?? '');
  let token = $state('');
  let account = $state('');
  let password = $state('');
  let recordActivity = $state(false);
  let needsPassword = $state(false);
  let error = $state('');
  let busy = $state(false);
  let code = $state('');
  let confirmed = $state('');
  let entering = $state(false);

  async function connect(event) {
    event.preventDefault();
    error = '';
    busy = true;
    try {
      const result = await api.syncConnect(server, token, needsPassword ? password : null, recordActivity);
      if (result.status === 'needs_password') needsPassword = true;
      else {
        token = password = account = '';
        needsPassword = false;
        await onchanged();
      }
    } catch (e) {
      error = String(e);
    } finally {
      // Settings are saved even if the first upload failed.
      await loadStatus();
      busy = false;
    }
  }

  async function redeem(event) {
    event.preventDefault();
    error = confirmed = '';
    entering = true;
    try {
      confirmed = await api.shareRedeem(code);
      code = '';
    } catch (e) {
      error = String(e);
    } finally {
      await syncNow();
      await onchanged();
      entering = false;
    }
  }

  async function signInAgain() {
    error = '';
    busy = true;
    try {
      await api.syncSignIn(sync.status.server);
      await syncNow();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  async function disconnect() {
    const detail = 'This device keeps its copy. The server keeps its copy too.';
    if (!(await confirm('Stop syncing?', detail))) return;
    await api.syncDisconnect();
    await loadStatus();
  }

  const when = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString() : 'not yet');
</script>

<section>
  <h2>Sync</h2>
  {#if sync.status}
    <p>Server: <span class="mono">{sync.status.server}</span></p>
    {#if sync.status.account}<p>Account: <strong>{sync.status.account}</strong></p>{/if}
    {#if sync.status.account && fingerprint}<p class="muted">Your sharing fingerprint: <code>{fingerprint}</code></p>{/if}
    <p class="muted">Last synced: {when(sync.status.last_sync)}</p>
    <p class="muted">Connection log: {sync.status.record_activity ? 'on' : 'off'}</p>
    {#if sync.error}<p class="error">{sync.error}</p>{/if}
    {#if error}<p class="error">{error}</p>{/if}
    <div class="buttons">
      <button class="primary" onclick={syncNow} disabled={sync.busy}>{sync.busy ? 'Syncing…' : 'Sync now'}</button>
      {#if sync.status.account}
        {#if busy}
          <button onclick={api.syncSignInCancel}>Cancel sign-in</button>
        {:else}
          <button onclick={signInAgain}>Sign in again</button>
        {/if}
      {/if}
      <button onclick={disconnect}>Disconnect</button>
    </div>
    {#if sync.status.account}
      <form onsubmit={redeem}>
        <label>Invite code from someone sharing with you
          <input bind:value={code} required spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="tosh1.…" />
        </label>
        <button disabled={entering}>{entering ? 'Checking…' : 'Confirm sender'}</button>
        {#if confirmed}<p class="muted">{confirmed} is confirmed. What they share appears under "Shared with you" once their Tosh has synced.</p>{/if}
      </form>
    {/if}
  {:else}
    <p class="muted">Keep your hosts, keys and snippets the same on every device. The server cannot read them.</p>
    {#if sync.error}
      <p class="error">{sync.error}</p>
      <button onclick={disconnect}>Reset sync settings</button>
    {/if}
    <form onsubmit={connect}>
      <SignIn bind:server bind:token bind:account bind:error />
      {#if needsPassword}
        <p class="muted">The server already has a vault from another device. The two will be joined, and this device will then unlock with that vault's password.</p>
        <label>Master password of that vault <input type="password" bind:value={password} required /></label>
      {/if}
      <label class="check"><input type="checkbox" bind:checked={recordActivity} /> Log my connections on this server (host, username and time, readable by whoever runs it)</label>
      {#if error}<p class="error">{error}</p>{/if}
      <button class="primary" disabled={busy || (!token && !account)}>{busy ? 'Connecting…' : needsPassword ? 'Join and sync' : 'Connect'}</button>
    </form>
  {/if}
</section>

<style>
  section { height: 100%; overflow: auto; padding: 20px 24px; max-width: 460px; display: flex; flex-direction: column; gap: 12px; }
  form { display: flex; flex-direction: column; gap: 12px; }
  .buttons { display: flex; gap: 8px; }
  .check { flex-direction: row; align-items: flex-start; gap: 8px; }
  .check input { width: auto; height: auto; margin-top: 2px; }
</style>
