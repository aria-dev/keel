<script>
  import { untrack } from 'svelte';
  import { api } from './api.js';
  import { confirm } from './dialog.svelte.js';
  import { access, applyAccess, sync, syncNow } from './sync.svelte.js';
  import Drawer from './Drawer.svelte';

  // `share` is this item's existing share, if it has one.
  let { item, share, onclose, onchanged } = $props();

  let email = $state('');
  let members = $state([]);
  let waiting = $state([]);
  let code = $state('');
  let copied = $state(false);
  let reached = $state([]);
  let error = $state('');
  let busy = $state(false);

  const theirs = $derived(share && !share.mine);
  const what = $derived(item.kind === 'folder' ? 'group' : 'host');
  const action = $derived(theirs || code ? null : 'Create invite code');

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
    reached = theirs ? [] : await api.accessPreview(item.kind, item.id);
    members = share?.mine ? await api.shareMembers(share.id) : [];
    waiting = theirs ? [] : (await api.shareCodes()).filter((c) => c.root === item.id);
  }
  // Again after each sync, which is when codes get used and keys arrive.
  $effect(() => {
    sync.round;
    untrack(() => run(load));
  });

  const grantsFor = (member) => access.grants.filter((g) => g.account === member.account);

  function reach(member) {
    const grants = grantsFor(member);
    if (!member.public_key && !grants.length) return 'Waiting for their SSH key';
    const done = grants.filter((g) => g.present && !g.error).length;
    return `Access on ${done} of ${reached.length} ${reached.length === 1 ? 'server' : 'servers'}${access.busy ? ', updating…' : ''}`;
  }

  const submit = () =>
    run(async () => {
      await changing(async () => {
        code = await api.shareInvite(item.kind, item.id, email);
        copied = false;
      });
    });

  /** Refreshes even after a failure, which can leave a change half made. */
  async function changing(change) {
    try {
      await change();
    } finally {
      await onchanged();
      await load();
      // Gives or takes away access on the servers without waiting.
      syncNow();
    }
  }

  async function remove(member) {
    const detail = 'Keel removes their key from the servers it added it to, and their copy goes at their next sync. Sessions already open stay open.';
    if (!(await confirm(`Remove ${member.email}?`, detail, 'Remove'))) return;
    await run(() => changing(() => api.shareRemove(share.id, member.account)));
  }

  async function copy() {
    await navigator.clipboard.writeText(code);
    copied = true;
  }

  async function cancel(pending) {
    await run(async () => {
      code = '';
      await changing(() => api.shareCodeCancel(pending.id));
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
      ? [`Stop sharing "${item.name}"?`, 'Everyone else loses it, and Keel removes their keys from your servers.', 'Stop sharing']
      : [`Leave "${item.name}"?`, 'It is removed from your vault.', 'Leave'];
    if (!(await confirm(title, detail, label))) return;
    await run(async () => {
      try {
        await api.shareLeave(share.id);
      } finally {
        await onchanged();
        syncNow();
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
      <input type="email" required bind:value={email} oninput={() => (code = '')} spellcheck="false" />
    </label>

    {#if reached.length}
      <p class="muted">
        Keel gives them SSH access to {reached.map((h) => (h.username ? `${h.label} (as ${h.username})` : h.label)).join(', ')}, and to hosts you add here later, while your app is open.
      </p>
      {#if reached.some((h) => !h.username)}
        <p class="error">Set a username on {reached.filter((h) => !h.username).map((h) => h.label).join(', ')}, or they cannot be given access there.</p>
      {/if}
    {/if}

    {#if code}
      <label>Invite code
        <input class="code" readonly value={code} onfocus={(e) => e.target.select()} />
      </label>
      <button type="button" class="primary" onclick={copy}>{copied ? 'Copied' : 'Copy code'}</button>
      <p class="muted">
        Send it to them yourself, outside Keel. It works once, for 7 days, and only for {email}. They enter it with the key button at the top right, and the {what} opens for them.
      </p>
    {/if}

    {#if waiting.length}
      <h3>Codes not used yet</h3>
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
          <span>
            <strong>{member.name}</strong><span class="muted">{member.email}</span>
            <span class="muted">{reach(member)}</span>
          </span>
          <button type="button" disabled={busy} onclick={() => remove(member)}>Remove</button>
        </div>
        {#each grantsFor(member).filter((g) => g.error) as grant (grant.id)}
          <p class="error">{grant.label}: {grant.error}</p>
        {/each}
      {/each}
      {#if access.grants.some((g) => g.error)}
        <button type="button" disabled={access.busy} onclick={() => applyAccess(true)}>{access.busy ? 'Trying…' : 'Try again'}</button>
      {/if}
    {/if}
    {#if share}<button type="button" disabled={busy} onclick={leave}>Stop sharing</button>{/if}
  {/if}

</Drawer>

<style>
  .member > span { display: flex; flex-direction: column; min-width: 0; }
  .member { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  p { margin: 0; }
  .error { color: var(--danger, #e5737b); font-size: 13px; }
  .code { font-family: var(--mono, monospace); font-size: 13px; text-align: center; }
</style>
