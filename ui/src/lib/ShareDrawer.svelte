<script>
  import { untrack } from 'svelte';
  import { api } from './api.js';
  import { confirm } from './dialog.svelte.js';
  import Drawer from './Drawer.svelte';

  // `share` is this item's existing share, if it has one.
  let { item, share, fingerprint, onclose, onchanged } = $props();

  let email = $state('');
  let person = $state(null);
  let members = $state([]);
  let error = $state('');
  let busy = $state(false);

  const theirs = $derived(share && !share.mine);
  const what = $derived(item.kind === 'folder' ? 'group' : 'host');
  const action = $derived(theirs ? null : person ? 'Share' : 'Find');

  async function run(work) {
    if (busy) return;
    busy = true;
    error = '';
    try {
      await work();
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  async function load() {
    members = share?.mine ? await api.shareMembers(share.id) : [];
  }
  untrack(() => run(load));

  const submit = () =>
    run(async () => {
      if (!person) {
        const asked = email;
        const found = await api.shareFind(asked);
        // The field may have changed meanwhile, and must match who is shared with.
        if (email === asked) person = found;
        return;
      }
      await changing(() => api.shareAdd(item.kind, item.id, person));
      person = null;
      email = '';
    });

  /** Refreshes even after a failure, which can leave a change half made. */
  async function changing(change) {
    try {
      await change();
    } finally {
      await onchanged();
      await load();
    }
  }

  async function remove(member) {
    const detail = 'Their copy is removed at their next sync. Their access to the servers themselves is not changed.';
    if (!(await confirm(`Remove ${member.email}?`, detail, 'Remove'))) return;
    await run(() => changing(() => api.shareRemove(share.id, member.account)));
  }

  async function reset() {
    const detail = 'Your changes, including passwords and keys you set, are replaced, and anything you deleted comes back.';
    if (!(await confirm(`Reset "${item.name}" to shared?`, detail, 'Reset'))) return;
    await run(async () => {
      await api.shareReset(share.id, null);
      await onchanged();
    });
  }

  async function leave() {
    const [title, detail, label] = share.mine
      ? [`Stop sharing "${item.name}"?`, 'Everyone else loses it.', 'Stop sharing']
      : [`Leave "${item.name}"?`, 'It is removed from your vault.', 'Leave'];
    if (!(await confirm(title, detail, label))) return;
    await run(async () => {
      try {
        await api.shareLeave(share.id);
      } finally {
        await onchanged();
      }
      onclose();
    });
  }
</script>

<Drawer title={theirs ? `${item.name}, shared with you` : `Share ${item.name}`} {error} {action} {busy} {onclose} onsave={submit}>
  {#if theirs}
    <p class="muted">Shared by {share.owner}. Changes you make are seen only by you. Their changes still arrive for everything you have not changed.</p>
    {#if share.changed.length}
      <button type="button" disabled={busy} onclick={reset}>Reset to shared ({share.changed.length} changed)</button>
    {/if}
    <button type="button" disabled={busy} onclick={leave}>Leave</button>
  {:else}
    <p class="muted">
      The other person gets this {what}{item.kind === 'folder' ? ', its subgroups and hosts' : ''}, but <strong>no passwords or private keys</strong>. They sign in with their own, and only your changes reach others.
    </p>

    <label>
      Email
      <input type="email" required bind:value={email} oninput={() => (person = null)} spellcheck="false" />
    </label>

    {#if person}
      <div class="person">
        <strong>{person.name}</strong>
        <span class="muted">{person.email}</span>
        <span class="muted">Fingerprint <code>{person.fingerprint}</code></span>
        <span class="muted">Check that it matches the one on their Sync screen.</span>
      </div>
    {/if}

    {#if members.length}
      <h3>Shared with</h3>
      {#each members as member (member.account)}
        <div class="member">
          <span><strong>{member.name}</strong><span class="muted">{member.email}</span></span>
          <button type="button" disabled={busy} onclick={() => remove(member)}>Remove</button>
        </div>
      {/each}
    {/if}
    {#if share}<button type="button" disabled={busy} onclick={leave}>Stop sharing</button>{/if}
  {/if}

  {#if fingerprint}<p class="muted">Your fingerprint: <code>{fingerprint}</code></p>{/if}
</Drawer>

<style>
  .person, .member > span { display: flex; flex-direction: column; min-width: 0; }
  .person { gap: 4px; }
  .member { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  p { margin: 0; }
</style>
