<script>
  import ClipboardPaste from '@lucide/svelte/icons/clipboard-paste';
  import Copy from '@lucide/svelte/icons/copy';
  import FileUp from '@lucide/svelte/icons/file-up';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Trash from '@lucide/svelte/icons/trash-2';
  import Wand from '@lucide/svelte/icons/wand-sparkles';
  import { api } from './api.js';
  import { colour } from './colour.js';
  import { ask, confirm } from './dialog.svelte.js';
  import { needsPassphrase } from './key-text.js';
  import { contextMenu, SEPARATOR } from './menu.svelte.js';

  let { keys, sharedAccess, onchanged } = $props();

  let importing = $state(false);
  let name = $state('');
  let privateKey = $state('');
  let passphrase = $state('');
  let error = $state('');
  let copied = $state('');

  async function attempt(action) {
    error = '';
    try {
      await action();
      await onchanged();
      return true;
    } catch (e) {
      error = String(e);
      return false;
    }
  }

  let dragging = $state(false);
  let picker;

  /** Imports each file under its own name. One that needs a passphrase opens the form, filled in. */
  async function importFiles(files) {
    error = '';
    const failed = [];
    // A public key is often selected along with its private half; only the latter matters.
    for (const file of [...files].filter((f) => !f.name.endsWith('.pub'))) {
      try {
        if (file.size > 64 * 1024) throw 'too large to be a key';
        const text = await file.text();
        try {
          await api.importKey(file.name, text, null);
        } catch (e) {
          // Only a locked key is worth showing: any other file's text stays off screen.
          if (!importing && needsPassphrase(text)) {
            [name, privateKey, passphrase, importing] = [file.name, text, '', true];
          }
          throw e;
        }
      } catch (e) {
        failed.push(`${file.name}: ${e}`);
      }
    }
    await onchanged();
    error = failed.join('\n');
  }

  function dragover(event) {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    dragging = true;
  }

  function drop(event) {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    dragging = false;
    importFiles(event.dataTransfer.files);
  }

  function picked() {
    importFiles(picker.files).then(() => (picker.value = ''));
  }

  export async function generate() {
    const chosen = await ask('Name for the new Ed25519 key');
    if (chosen) await attempt(() => api.generateKey(chosen));
  }

  async function submit(event) {
    event.preventDefault();
    if (await attempt(() => api.importKey(name, privateKey, passphrase))) {
      importing = false;
      name = privateKey = passphrase = '';
    }
  }

  async function copy(key) {
    await navigator.clipboard.writeText(key.public_key);
    copied = key.id;
    setTimeout(() => (copied = ''), 1500);
  }

  async function remove(key) {
    if (await confirm(`Delete key "${key.name}"?`, 'The private key cannot be recovered.')) {
      await attempt(() => api.deleteKey(key.id));
    }
  }

  const keyItems = (key) => [
    { label: 'Copy public key', icon: Copy, run: () => copy(key) },
    SEPARATOR,
    { label: 'Delete', icon: Trash, danger: true, run: () => remove(key) },
  ];
</script>

<section
  aria-label="Keys"
  class={{ dragging }}
  ondragover={dragover}
  ondragleave={(e) => !e.currentTarget.contains(e.relatedTarget) && (dragging = false)}
  ondrop={drop}
>
  <header>
    <h2>Keys</h2>
    <button onclick={() => (importing = !importing)}><ClipboardPaste size={15} />Paste key</button>
    <button onclick={() => picker.click()}><FileUp size={15} />Add key file</button>
    <input type="file" multiple hidden bind:this={picker} onchange={picked} />
    <button class="primary" onclick={generate}><Wand size={15} />Generate key</button>
  </header>
  <p class="drop muted">Drop private key files here. {#if navigator.userAgent.includes('Mac')}In the file window, ⌘⇧. shows hidden folders such as <code>.ssh</code>.{/if}</p>
  {#if error}<p class="error">{error}</p>{/if}
  {#if importing}
    <form class="import" onsubmit={submit}>
      <label>Name <input bind:value={name} required /></label>
      <label>Private key <textarea bind:value={privateKey} rows="6" required spellcheck="false" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
      <label>Passphrase, if the key has one <input type="password" bind:value={passphrase} /></label>
      <div class="actions"><button class="primary">Import</button></div>
    </form>
  {/if}
  {#if sharedAccess}
    <article class="card">
      <div class="main">
        <span class="badge" style:background={colour('tosh')}><KeyRound size={20} /></span>
        <span class="text">
          <strong>Your Tosh key for shared servers</strong>
          <span class="muted">Used on {sharedAccess.hosts.length} {sharedAccess.hosts.length === 1 ? 'server' : 'servers'} shared with you. Owners give it access; the private half stays in your vault.</span>
          <span class="muted mono">{sharedAccess.fingerprint}</span>
        </span>
      </div>
    </article>
  {/if}
  {#each keys as key (key.id)}
    <article class="card" {@attach contextMenu(() => keyItems(key))}>
      <div class="main">
        <span class="badge" style:background={colour(key.id)}><KeyRound size={20} /></span>
        <span class="text"><strong>{key.name}</strong><span class="muted mono">{key.public_key}</span></span>
      </div>
      <button onclick={() => copy(key)}><Copy size={14} />{copied === key.id ? 'Copied' : 'Copy public key'}</button>
      <button class="ghost" title="Delete key" onclick={() => remove(key)}><Trash size={15} /></button>
    </article>
  {:else}
    {#if !sharedAccess}<p class="muted">No keys yet. Generate one and add its public key to <code>~/.ssh/authorized_keys</code> on your server.</p>{/if}
  {/each}
</section>

<style>
  section { padding: 20px; overflow: auto; height: 100%; display: flex; flex-direction: column; gap: 12px; }
  .dragging { outline: 2px dashed var(--accent); outline-offset: -8px; }
  .drop { border: 1px dashed var(--line); border-radius: 10px; padding: 18px; text-align: center; }
  .error { white-space: pre-line; }
  header { display: flex; gap: 8px; align-items: center; }
  h2 { flex: 1; }
  article { flex: none; }
  .main { flex: 1; min-width: 0; display: flex; align-items: center; gap: 12px; padding: 10px; }
  .import { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px; }
</style>
