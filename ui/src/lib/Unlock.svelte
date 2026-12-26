<script>
  import { api } from './api.js';
  import SignIn from './SignIn.svelte';

  let { status, onunlocked } = $props();

  let password = $state('');
  let repeat = $state('');
  let recovery = $state('');
  let recovering = $state(false);
  let newRecoveryKey = $state('');
  let error = $state('');
  let busy = $state(false);
  // A new device can take its vault from a sync server instead of creating one.
  let restoring = $state(false);
  let server = $state('');
  let token = $state('');
  let account = $state('');

  const creating = $derived(status === 'missing' && !restoring);
  const choosing = $derived(creating || recovering);

  async function submit(event) {
    event.preventDefault();
    error = '';
    if (choosing && password !== repeat) return (error = 'The passwords do not match.');
    busy = true;
    try {
      if (creating) newRecoveryKey = await api.create(password);
      else if (restoring) {
        await api.syncRestore(server, token, password);
        onunlocked();
      } else {
        await (recovering ? api.recover(recovery, password) : api.unlock(password));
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
      <button class="primary" onclick={onunlocked}>I have saved it</button>
    {:else}
      <h1>{creating ? 'Welcome to Tosh' : restoring ? 'Get your vault' : recovering ? 'Reset your password' : 'Tosh is locked'}</h1>
      {#if creating}<p class="muted">Choose a master password. It encrypts everything Tosh stores.</p>{/if}
      <form onsubmit={submit}>
        {#if restoring}
          <SignIn bind:server bind:token bind:account bind:error />
        {/if}
        {#if recovering}
          <label>Recovery key <input bind:value={recovery} required spellcheck="false" autocomplete="off" /></label>
        {/if}
        <label>{choosing ? 'New master password' : 'Master password'}
          <input type="password" bind:value={password} required />
        </label>
        {#if choosing}
          <label>Repeat password <input type="password" bind:value={repeat} required /></label>
        {/if}
        {#if error}<p class="error">{error}</p>{/if}
        <button class="primary" disabled={busy || (restoring && !token && !account)}>{busy ? 'Working…' : creating ? 'Create vault' : restoring ? 'Download and unlock' : 'Unlock'}</button>
        {#if status === 'missing'}
          <button type="button" class="ghost" onclick={() => { restoring = !restoring; error = ''; }}>
            {restoring ? 'Create a new vault instead' : 'I already use Tosh on another device'}
          </button>
        {:else}
          <button type="button" class="ghost" onclick={() => { recovering = !recovering; error = ''; }}>
            {recovering ? 'Back to unlock' : 'Forgot password?'}
          </button>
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
