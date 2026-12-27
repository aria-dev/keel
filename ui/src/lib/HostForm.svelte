<script>
  import { untrack } from 'svelte';
  import { api } from './api.js';
  import AuthFields from './AuthFields.svelte';
  import Drawer from './Drawer.svelte';
  import SessionFields from './SessionFields.svelte';
  import { inherited } from './inherit.js';

  let { host, projectId, folders, keys, shares, sharedAccess, onclose, onsaved } = $props();

  // The form works on a copy taken when it opens.
  const initial = untrack(() => $state.snapshot(host));
  let label = $state(initial.label ?? '');
  let address = $state(initial.address ?? '');
  let port = $state(initial.port ?? null);
  let username = $state(initial.username ?? '');
  let folderId = $state(initial.folder_id ?? '');
  let kind = $state(initial.auth_kind ?? 'inherit');
  let password = $state('');
  let mosh = $state(initial.mosh ?? null);
  let tmux = $state(initial.tmux ?? null);
  let keyId = $state(initial.key_id ?? '');
  let error = $state('');

  const defaults = $derived(inherited(folders, folderId, shares, initial.id));

  function path(folder) {
    const parent = folders.find((f) => f.id === folder.parent_id);
    return parent ? `${path(parent)} / ${folder.name}` : folder.name;
  }

  async function save() {
    error = '';
    try {
      await api.saveHost({
        id: initial.id ?? null,
        project_id: projectId,
        folder_id: folderId || null,
        label: label.trim() || address,
        address,
        port: port || null,
        username,
        mosh,
        tmux,
        auth: kind === 'key' ? { kind, key_id: keyId } : kind === 'password' ? { kind, password: password || null } : { kind },
      });
      onsaved();
    } catch (e) {
      error = String(e);
    }
  }
  const focus = (node) => node.focus();
</script>

<Drawer title={initial.id ? 'Edit host' : 'New host'} {error} {onclose} onsave={save}>
  <label>Address <input bind:value={address} {@attach focus} required placeholder="host, IP or SSH config name" spellcheck="false" autocapitalize="off" /></label>
  <div class="row">
    <label>Username <input bind:value={username} placeholder={defaults.username || 'from SSH config'} spellcheck="false" autocapitalize="off" /></label>
    <label class="port">Port <input type="number" bind:value={port} min="1" max="65535" placeholder={String(defaults.port ?? 22)} /></label>
  </div>
  <div class="row">
    <label>Label <input bind:value={label} placeholder={address} /></label>
    <label>Group
      <select bind:value={folderId}>
        <option value="">No group</option>
        {#each folders as folder (folder.id)}<option value={folder.id}>{path(folder)}</option>{/each}
      </select>
    </label>
  </div>
  <AuthFields bind:kind bind:password bind:keyId {keys} group={defaults.auth} toshKey={sharedAccess?.hosts.includes(initial.id) ? sharedAccess.fingerprint : null} keepsPassword={initial.auth_kind === 'password'} />
  <SessionFields bind:mosh bind:tmux group={defaults} />
</Drawer>

<style>
  .row { display: flex; gap: 12px; }
  .row > label { flex: 1; min-width: 0; }
  .row > .port { flex: 0 0 96px; }
</style>
