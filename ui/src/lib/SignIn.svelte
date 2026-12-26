<!-- Server address plus either a browser sign-in or a token. -->
<script>
  import { api } from './api.js';

  let {
    server = $bindable(''),
    token = $bindable(''),
    account = $bindable(''),
    error = $bindable(''),
    onsignedin,
  } = $props();

  let waiting = $state(false);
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

<label>Server <input bind:value={server} required placeholder="https://sync.example.com" spellcheck="false" autocapitalize="off" /></label>
{#if account}
  <p class="muted">Signed in as <strong>{account}</strong></p>
{:else if waiting}
  <p class="muted">Finish signing in in your browser…</p>
  <button type="button" onclick={api.syncSignInCancel}>Cancel</button>
{:else}
  <button type="button" class={onsignedin ? 'primary' : ''} onclick={signIn}>Sign in with your account</button>
  <label>Or paste a token <input type="password" bind:value={token} autocomplete="off" /></label>
{/if}
