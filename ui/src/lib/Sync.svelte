<script>
  import { api, DEFAULT_SERVER } from './api.js';
  import SignIn from './SignIn.svelte';
  import EraseConfirm from './EraseConfirm.svelte';
  import { confirm } from './dialog.svelte.js';
  import { access, applyAccess, loadStatus, sync, syncNow } from './sync.svelte.js';

  let { fingerprint, onchanged } = $props();

  let server = $state(DEFAULT_SERVER);
  let token = $state('');
  let account = $state('');
  let password = $state('');
  let recordActivity = $state(false);
  let needsPassword = $state(false);
  let erasing = $state(false);
  let error = $state('');
  let busy = $state(false);

  async function eraseServer() {
    await api.syncEraseServer(server, token);
    erasing = needsPassword = false;
    password = '';
    await connect();
  }

  async function connect(event) {
    event?.preventDefault();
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
      <!-- Here too, as a share that has ended has no panel of its own. -->
      {#each access.grants.filter((g) => g.error) as grant (grant.id)}
        <p class="muted">{grant.email} on {grant.label}: {grant.error}</p>
      {/each}
      {#if access.error || access.grants.some((g) => g.error)}
        <p class="muted">{access.error}</p>
        <button onclick={() => applyAccess(true)} disabled={access.busy}>{access.busy ? 'Trying…' : 'Try server access again'}</button>
      {/if}
      {#if sync.status.account}
        {#if busy}
          <button onclick={api.syncSignInCancel}>Cancel sign-in</button>
        {:else}
          <button onclick={signInAgain}>Sign in again</button>
        {/if}
      {/if}
      <button onclick={disconnect}>Disconnect</button>
    </div>
  {:else}
    <p class="muted">Keep your hosts, keys and snippets the same on every device. The server cannot read them.</p>
    {#if sync.error}
      <p class="error">{sync.error}</p>
      <button onclick={disconnect}>Reset sync settings</button>
    {/if}
    {#if erasing}
      <EraseConfirm title="Start afresh" action="Erase the server's vault" onconfirm={eraseServer} oncancel={() => (erasing = false)}>
        <p>Deletes the vault on the server, with all the hosts, keys and snippets in it. This cannot be undone.</p>
        <p>This device's vault is then uploaded in its place, with its own master password. Your other devices stop syncing and keep their own copies.</p>
      </EraseConfirm>
    {/if}
    <form onsubmit={connect} hidden={erasing}>
      <SignIn bind:server bind:token bind:account bind:error />
      {#if needsPassword}
        <p class="muted">The server already has a vault from another device. The two will be joined, and this device will then unlock with that vault's password.</p>
        <label>Master password of that vault <input type="password" bind:value={password} required /></label>
        <button type="button" class="ghost" disabled={busy} onclick={() => (erasing = true)}>I've lost this password: start afresh</button>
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
  form[hidden] { display: none; }
  .buttons { display: flex; gap: 8px; }
  .check { flex-direction: row; align-items: flex-start; gap: 8px; }
  .check input { width: auto; height: auto; margin-top: 2px; }
</style>
