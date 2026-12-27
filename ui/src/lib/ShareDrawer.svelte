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
  let waiting = $state([]);
  let code = $state('');
  let copied = $state(false);
  let error = $state('');
  let busy = $state(false);

  const theirs = $derived(share && !share.mine);
  const what = $derived(item.kind === 'folder' ? 'group' : 'host');
  const action = $derived(theirs || code ? null : !person ? 'Find' : person.verified ? 'Share' : 'Create invite code');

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
    waiting = theirs ? [] : (await api.shareCodes()).filter((c) => c.root === item.id);
  }
  untrack(() => run(load));

  const submit = () =>
    run(async () => {
      if (!person) {
        const asked = email;
        const found = await api.shareFind(asked);
        // The field may have changed meanwhile, and must match who is shared with.
        if (email === asked) person = found;
        code = '';
        return;
      }
      if (!person.verified) {
        await createCode();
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

  async function createCode() {
    code = await api.shareInvite(item.kind, item.id, person);
    copied = false;
    await load();
  }

  /** For when they are asked for one, though we hold their keys already. */
  const newCode = () => run(createCode);

  async function copy() {
    await navigator.clipboard.writeText(code);
    copied = true;
  }

  async function cancel(pending) {
    await run(async () => {
      await api.shareCodeCancel(pending.id);
      code = '';
      await load();
    });
  }

  const day = (seconds) => new Date(seconds * 1000).toLocaleDateString();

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
      <input type="email" required bind:value={email} oninput={() => { person = null; code = ''; }} spellcheck="false" />
    </label>

    {#if person}
      <div class="person">
        <strong>{person.name}</strong>
        <span class="muted">{person.email}</span>
        {#if person.verified}
          <span class="muted">Confirmed with an invite code.</span>
          <button type="button" disabled={busy} onclick={newCode}>Send a new code instead</button>
        {:else if person.changed}
          <span class="error">Their key has changed since you confirmed it. Make sure it is really them, then send a new code.</span>
        {:else}
          <span class="muted">Not confirmed yet. Create a code and send it to them yourself, outside Tosh.</span>
        {/if}
      </div>
    {/if}

    {#if code}
      <label>Invite code
        <textarea readonly rows="4" value={code} onfocus={(e) => e.target.select()}></textarea>
      </label>
      <button type="button" onclick={copy}>{copied ? 'Copied' : 'Copy code'}</button>
      <p class="muted">Works once, for 7 days, and only for them. They click the key button at the top right and paste it; the {what} is then shared with them.</p>
    {/if}

    {#if waiting.length}
      <h3>Waiting for an answer</h3>
      {#each waiting as pending (pending.id)}
        <div class="member">
          <span><strong>{pending.email}</strong><span class="muted">Code expires {day(pending.expires)}</span></span>
          <button type="button" disabled={busy} onclick={() => cancel(pending)}>Cancel</button>
        </div>
      {/each}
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
  textarea { resize: vertical; overflow-wrap: anywhere; font-family: var(--mono, monospace); font-size: 12px; }
</style>
