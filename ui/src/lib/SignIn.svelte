<!-- Server and token inputs when no default server is configured; collapsed otherwise. -->
<script>
  import { api, DEFAULT_SERVER } from './api.js';

  let {
    server = $bindable(''),
    token = $bindable(''),
    account = $bindable(''),
    error = $bindable(''),
    onsignedin,
  } = $props();

  let waiting = $state(false);
  let other = $state(false);
  // A sign-in belongs to the server it was made for.
  let signedInTo = '';
  $effect(() => {
    if (account && server !== signedInTo) account = '';
  });

  async function signIn() {
    error = '';
    if (!server.trim()) return (error = 'Enter the server address first.');
    waiting = true;
    const target = server;
    try {
      signedInTo = target;
      account = await api.syncSignIn(target);
      token = '';
      await onsignedin?.();
    } catch (e) {
      error = String(e);
    } finally {
      waiting = false;
    }
  }
</script>

{#if account}
  <p class="muted">Signed in as <strong>{account}</strong></p>
{:else if waiting}
  <p class="muted">Finish signing in, then come back here…</p>
  <button type="button" onclick={api.syncSignInCancel}>Cancel</button>
{:else}
  {#if !DEFAULT_SERVER}
    <label>Server <input bind:value={server} placeholder="https://sync.example.com" spellcheck="false" autocapitalize="off" /></label>
    <label>Or paste a token <input type="password" bind:value={token} autocomplete="off" /></label>
  {/if}
  <button type="button" class={onsignedin ? 'primary' : ''} onclick={signIn}>Sign in</button>
  {#if DEFAULT_SERVER}
    <details bind:open={other}>
      <summary class="muted">Use another server</summary>
      <label>Server <input bind:value={server} placeholder="https://sync.example.com" spellcheck="false" autocapitalize="off" /></label>
      <label>Or paste a token <input type="password" bind:value={token} autocomplete="off" /></label>
    </details>
    {#if !other && server !== DEFAULT_SERVER}<p class="muted">Server: {server}</p>{/if}
  {/if}
{/if}

<style>
  summary { cursor: pointer; font-size: 12px; }
  details[open] { display: flex; flex-direction: column; gap: 10px; }
  details[open] summary { margin-bottom: 10px; }
  p { margin: 0; }
</style>
