<script>
  import { api } from './api.js';

  let { status, onunlocked } = $props();

  let password = $state('');
  let repeat = $state('');
  let recovery = $state('');
  let recovering = $state(false);
  let newRecoveryKey = $state('');
  let error = $state('');
  let busy = $state(false);

  const creating = $derived(status === 'missing');
  const choosing = $derived(creating || recovering);

  async function submit(event) {
    event.preventDefault();
    error = '';
    if (choosing && password !== repeat) return (error = 'The passwords do not match.');
    busy = true;
    try {
      if (creating) newRecoveryKey = await api.create(password);
      else {
        await (recovering ? api.recover(recovery, password) : api.unlock(password));
        onunlocked();
      }
      password = repeat = recovery = '';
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
      <h1>{creating ? 'Welcome to Tosh' : recovering ? 'Reset your password' : 'Tosh is locked'}</h1>
      {#if creating}<p class="muted">Choose a master password. It encrypts everything Tosh stores.</p>{/if}
      <form onsubmit={submit}>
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
        <button class="primary" disabled={busy}>{busy ? 'Working…' : creating ? 'Create vault' : 'Unlock'}</button>
        {#if !creating}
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
