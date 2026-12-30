<script>
  import { untrack } from 'svelte';
  import { api } from './api.js';
  import AuthFields from './AuthFields.svelte';
  import Drawer from './Drawer.svelte';
  import SessionFields from './SessionFields.svelte';
  import { inherited } from './inherit.js';

  let { group, folders, keys, shares, sharedAccess, onclose, onsaved } = $props();

  const initial = untrack(() => $state.snapshot(group));
  let name = $state(initial.name);
  let username = $state(initial.username);
  let port = $state(initial.port);
  let kind = $state(initial.auth_kind);
  let password = $state('');
  let mosh = $state(initial.mosh);
  let tmux = $state(initial.tmux);
  let keyId = $state(initial.key_id ?? '');
  let error = $state('');

  const parent = $derived(inherited(folders, initial.parent_id, shares, initial.id));

  async function save() {
    error = '';
    try {
      await api.saveFolder({
        id: initial.id,
        project_id: initial.project_id,
        parent_id: initial.parent_id,
        name,
        username,
        mosh,
        tmux,
        port: port || null,
        auth:
          kind === 'inherit' ? null : kind === 'key' ? { kind, key_id: keyId } : kind === 'password' ? { kind, password: password || null } : { kind },
      });
      onsaved();
    } catch (e) {
      error = String(e);
    }
  }
</script>

<Drawer title="Group settings" {error} {onclose} onsave={save}>
  <label>Name <input bind:value={name} required /></label>
  <p class="muted">Hosts in this group use these values unless they set their own.</p>
  <div class="row">
    <label>Username <input bind:value={username} placeholder={parent.username || 'not set'} spellcheck="false" autocapitalize="off" /></label>
    <label class="port">Port <input type="number" bind:value={port} min="1" max="65535" placeholder={String(parent.port ?? 22)} /></label>
  </div>
  <AuthFields bind:kind bind:password bind:keyId {keys} group={parent.auth} keelKey={sharedAccess?.groups.includes(initial.id) ? sharedAccess.fingerprint : null} keepsPassword={initial.auth_kind === 'password'} />
  <SessionFields bind:mosh bind:tmux group={parent} />
</Drawer>

<style>
  .row { display: flex; gap: 12px; }
  .row > label { flex: 1; min-width: 0; }
  .row > .port { flex: 0 0 96px; }
</style>
