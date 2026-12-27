<script>
  import { api, DEFAULT_SERVER } from './api.js';
  import SignIn from './SignIn.svelte';
  import EraseConfirm from './EraseConfirm.svelte';

  let { status, onunlocked } = $props();

  let password = $state('');
  let repeat = $state('');
  let recovery = $state('');
  let recovering = $state(false);
  let newRecoveryKey = $state('');
  let error = $state('');
  let busy = $state(false);

  // First launch: sign in first, or skip and keep everything on this device.
  let step = $state('signin'); // 'signin' | 'download' | 'create'
  let skipped = $state(false);
  let server = $state(DEFAULT_SERVER);
  let token = $state('');
  let account = $state('');
  let syncProblem = $state('');

  // Which erasing is being confirmed: 'device', 'server' or none.
  let erasing = $state(null);
  // Who this device syncs as, for someone who has forgotten.
  let synced = $state(null);
  $effect(() => {
    if (status === 'locked') api.syncAccount().then((a) => (synced = a), () => {});
  });

  const firstRun = $derived(status === 'missing');
  const signingIn = $derived(firstRun && step === 'signin');
  const downloading = $derived(firstRun && step === 'download');
  const creating = $derived(firstRun && step === 'create');
  const choosing = $derived(creating || recovering);

  const title = $derived(
    signingIn ? 'Welcome to Tosh'
    : downloading ? 'Unlock your vault'
    : creating ? 'Create a master password'
    : recovering ? 'Reset your password'
    : 'Tosh is locked',
  );

  /** Signed in: the server's copy decides whether to unlock it or start one. */
  async function next() {
    error = '';
    busy = true;
    try {
      step = (await api.syncHasVault(server, token)) ? 'download' : 'create';
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  function skip() {
    skipped = true;
    step = 'create';
    error = '';
  }

  function back() {
    skipped = false;
    erasing = null;
    step = 'signin';
    password = repeat = error = token = account = '';
  }

  async function eraseDevice() {
    await api.eraseDevice();
    // Preferences go too, and a reload starts the app as on first launch.
    localStorage.clear();
    location.reload();
  }

  async function eraseServer() {
    await api.syncEraseServer(server, token);
    erasing = null;
    password = repeat = error = '';
    step = 'create';
  }

  async function createVault() {
    const key = await api.create(password);
    if (!skipped) {
      // The vault exists by now, so the recovery key must be shown even if this fails.
      try {
        const result = await api.syncConnect(server, token, null, false);
        if (result.status === 'needs_password') syncProblem = 'Another device created a vault just now.';
      } catch (e) {
        syncProblem = String(e);
      }
    }
    newRecoveryKey = key;
  }

  async function submit(event) {
    event.preventDefault();
    error = '';
    if (signingIn) return token && next();
    // Counted by character, as the vault does.
    if (choosing && [...password].length < 12) return (error = 'Use at least 12 characters.');
    if (choosing && password !== repeat) return (error = 'The passwords do not match.');
    busy = true;
    try {
      if (creating) await createVault();
      else {
        if (downloading) await api.syncRestore(server, token, password);
        else await (recovering ? api.recover(recovery, password) : api.unlock(password));
        onunlocked();
      }
      password = repeat = recovery = token = account = '';
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<main>
  <div class="panel">
    <img src="/icon.svg" alt="" width="72" height="72" />
    {#if newRecoveryKey}
      <h1>Save your recovery key</h1>
      <p class="muted">It is shown only once. Without it, a forgotten password means your data is gone.</p>
      <p class="key mono">{newRecoveryKey}</p>
      {#if syncProblem}<p class="error">Not syncing yet: {syncProblem} Open Sync to connect.</p>{/if}
      <button class="primary" onclick={onunlocked}>I have saved it</button>
    {:else if erasing === 'device'}
      <EraseConfirm title="Erase this device" action="Erase this device" onconfirm={eraseDevice} oncancel={() => (erasing = null)}>
        <p>Removes your vault, sync settings and preferences from this device and closes open sessions. Your <code>~/.ssh</code> folder is not touched.</p>
        {#if synced}
          <p>What was last synced stays on {synced.server}. You need {synced.account ? 'to sign in' : 'your token'} and the master password to get it back. Changes not yet synced are lost.</p>
        {:else}
          <p><strong>If this device does not sync, everything in Tosh is lost for good.</strong> Anything synced stays on the server.</p>
        {/if}
      </EraseConfirm>
    {:else if erasing === 'server'}
      <EraseConfirm title="Start afresh" action="Erase the server's vault" onconfirm={eraseServer} oncancel={() => (erasing = null)}>
        <p>Deletes the vault on the server, with all the hosts, keys and snippets in it. This cannot be undone.</p>
        <p>What you share ends and you leave what others shared. <strong>SSH keys Tosh added to your servers for others stay there</strong>: remove the lines ending <code>tosh:their email</code> from <code>authorized_keys</code> yourself.</p>
        <p>Your other devices stop syncing and keep their own copies. You then create a new master password.</p>
      </EraseConfirm>
    {:else}
      <h1>{title}</h1>
      {#if status === 'locked' && synced}
        <p class="muted">{synced.account ? `Signed in as ${synced.account} on` : 'Syncs with'} <span class="mono">{synced.server}</span></p>
      {/if}
      {#if signingIn}
        <p class="muted">Sign in to get your hosts and keys on every device.</p>
      {:else if creating}
        <p class="muted">It encrypts everything Tosh stores{skipped ? '' : ' before it leaves this device'}. It is separate from your sign-in password, and nobody can reset it for you.</p>
      {:else if downloading}
        <p class="muted">Enter the master password you chose on your other device.</p>
      {/if}
      <form onsubmit={submit}>
        {#if signingIn}
          <SignIn bind:server bind:token bind:account bind:error onsignedin={next} />
        {:else}
          {#if recovering}
            <label>Recovery key <input bind:value={recovery} required spellcheck="false" autocomplete="off" /></label>
          {/if}
          <label>{choosing ? 'New master password (at least 12 characters)' : 'Master password'}
            <input type="password" bind:value={password} required />
          </label>
          {#if choosing}
            <label>Repeat password <input type="password" bind:value={repeat} required /></label>
          {/if}
        {/if}
        {#if error}<p class="error">{error}</p>{/if}

        {#if signingIn}
          <!-- After a browser sign-in this only shows if checking the server failed. -->
          {#if token || account}
            <button type="button" class="primary" disabled={busy} onclick={next}>{busy ? 'Checking…' : 'Continue'}</button>
          {/if}
          <button type="button" class="ghost" onclick={skip}>Skip sign-in</button>
        {:else}
          <button class="primary" disabled={busy}>{busy ? 'Working…' : creating ? 'Create vault' : 'Unlock'}</button>
          {#if firstRun}
            {#if downloading}
              <button type="button" class="ghost" disabled={busy} onclick={() => (erasing = 'server')}>I've lost this password: start afresh</button>
            {/if}
            <button type="button" class="ghost" onclick={back}>Back</button>
          {:else}
            <button type="button" class="ghost" onclick={() => { recovering = !recovering; error = ''; }}>
              {recovering ? 'Back to unlock' : 'Forgot password?'}
            </button>
            <button type="button" class="ghost" disabled={busy} onclick={() => (erasing = 'device')}>Erase this device</button>
          {/if}
        {/if}
      </form>
    {/if}
  </div>
</main>

<style>
  main { height: 100%; display: grid; place-items: center; padding: 24px; overflow: auto; }
  .panel { width: min(340px, 100%); display: flex; flex-direction: column; gap: 14px; text-align: center; }
  img { align-self: center; }
  form { text-align: left; }
  .key { background: var(--raised); border: 1px dashed var(--accent); border-radius: 8px; padding: 12px; font-size: 15px; }
</style>
