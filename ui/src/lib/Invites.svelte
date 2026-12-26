<script>
  import { api } from './api.js';
  import { confirm } from './dialog.svelte.js';
  import Drawer from './Drawer.svelte';
  import { sync, syncNow } from './sync.svelte.js';

  let { onclose, onchanged } = $props();

  let error = $state('');
  let busy = $state(false);

  async function answer(invite, work) {
    if (busy) return;
    busy = true;
    error = '';
    try {
      await work();
      sync.pending = sync.pending.filter((p) => p.id !== invite.id);
      if (!sync.pending.length) onclose();
    } catch (e) {
      error = String(e);
    } finally {
      // Also after a failure: the share may have changed or been withdrawn.
      await syncNow();
      await onchanged();
      busy = false;
    }
  }

  const accept = (invite) => answer(invite, () => api.shareAccept(invite.id, invite.revision));

  async function decline(invite) {
    const detail = 'It is not added to your vault, on any device. They would have to share it with you again.';
    if (!(await confirm(`Decline the share from ${invite.owner}?`, detail, 'Decline'))) return;
    await answer(invite, () => api.shareDecline(invite.id));
  }

  const target = (h) => `${h.username ? `${h.username}@` : ''}${h.address}${h.port ? `:${h.port}` : ''}`;
</script>

<Drawer title="Shared with you" {error} action={null} {onclose} onsave={() => {}}>
  <p class="muted">Nothing is added until you accept. Accept only from people you know: once accepted, their later changes apply on their own.</p>
  {#each sync.pending as invite (invite.id)}
    <article>
      <strong>{invite.owner}</strong>
      <span class="muted">
        Shares a {invite.kind === 'folder' ? 'group' : 'host'}. You could {invite.editor ? 'view, connect and edit' : 'view and connect'}.
      </span>
      {#if invite.folders.length}<span>Groups: {invite.folders.join(', ')}</span>{/if}
      {#if invite.hosts.length}
        <ul>
          {#each invite.hosts as host, i (i)}
            <li><strong>{host.label}</strong> <span class="mono">{target(host)}</span> <span class="muted">signs in with {host.sign_in}</span></li>
          {/each}
        </ul>
      {/if}
      {#if invite.keys.length}<span>Private keys: {invite.keys.join(', ')}</span>{/if}
      <div class="actions">
        <button type="button" disabled={busy} onclick={() => decline(invite)}>Decline</button>
        <button type="button" class="primary" disabled={busy} onclick={() => accept(invite)}>Accept</button>
      </div>
    </article>
  {/each}
</Drawer>

<style>
  article { display: flex; flex-direction: column; gap: 6px; border-top: 1px solid var(--line); padding-top: 10px; overflow-wrap: anywhere; }
  ul { margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 4px; }
  p { margin: 0; }
</style>
