<script>
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Copy from '@lucide/svelte/icons/copy';
  import CopyPlus from '@lucide/svelte/icons/copy-plus';
  import FingerprintPattern from '@lucide/svelte/icons/fingerprint-pattern';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import Folder from '@lucide/svelte/icons/folder';
  import Grip from '@lucide/svelte/icons/grip-vertical';
  import FolderPlus from '@lucide/svelte/icons/folder-plus';
  import Import from '@lucide/svelte/icons/import';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import Search from '@lucide/svelte/icons/search';
  import Server from '@lucide/svelte/icons/server';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import Terminal from '@lucide/svelte/icons/terminal';
  import Trash from '@lucide/svelte/icons/trash-2';
  import Users from '@lucide/svelte/icons/users';
  import { api } from './api.js';
  import { colour } from './colour.js';
  import { ask, confirm } from './dialog.svelte.js';
  import { inherited } from './inherit.js';
  import { contextMenu, SEPARATOR } from './menu.svelte.js';
  import { sync } from './sync.svelte.js';

  // `shared` is the screen of what others share with us: nothing new starts at its top.
  let { tree, projectId, shared = false, ownProject = projectId, folderId = $bindable(), onopen, onedit, oneditgroup, onshare, onchanged } = $props();

  let search = $state('');
  let notice = $state('');

  const folders = $derived(tree.folders.filter((f) => f.project_id === projectId));
  const term = $derived(search.trim().toLowerCase());

  // Breadcrumb from the top level down to the open group.
  const trail = $derived.by(() => {
    const path = [];
    for (let f = folders.find((f) => f.id === folderId); f; f = folders.find((p) => p.id === f.parent_id)) path.unshift(f);
    return path;
  });

  const within = (id) => {
    for (let f = folders.find((f) => f.id === id); f; f = folders.find((p) => p.id === f.parent_id)) {
      if (f.id === folderId) return true;
    }
    return !folderId;
  };

  const groups = $derived(term ? [] : folders.filter((f) => f.parent_id === folderId));

  // Searching looks through subgroups too; browsing shows one level.
  const hosts = $derived(
    tree.hosts
      .filter((h) => h.project_id === projectId)
      .filter((h) =>
        term ? within(h.folder_id) && `${h.label} ${h.username}@${h.address}`.toLowerCase().includes(term) : h.folder_id === folderId,
      ),
  );

  // Who and where a host connects, after what it inherits from its groups.
  function endpoint(host) {
    const defaults = inherited(folders, host.folder_id);
    return { username: host.username || defaults.username, port: host.port ?? defaults.port ?? 22 };
  }

  function target(host) {
    const { username, port } = endpoint(host);
    return `${username ? `${username}@` : ''}${host.address}${port === 22 ? '' : `:${port}`}`;
  }
  // The share an item belongs to: its own, or that of a group above it.
  function shareOf(id, folder) {
    const own = tree.shares.find((s) => s.root === id);
    if (own) return own;
    for (let f = folders.find((f) => f.id === folder); f; f = folders.find((p) => p.id === f.parent_id)) {
      const share = tree.shares.find((s) => s.root === f.id);
      if (share) return share;
    }
  }
  // Without an account there is no one to share with.
  const canShare = $derived(!!sync.status?.account);

  function shareLabel(id) {
    const share = tree.shares.find((s) => s.root === id);
    if (share) return share.mine ? 'Shared' : `From ${share.owner}`;
    return changedIn(id) ? 'Changed by you' : '';
  }

  // The received share in which we have changed this item, if any.
  const changedIn = (id) => tree.shares.find((s) => s.changed.includes(id));

  async function resetItem(id, name) {
    const detail = 'Your changes to it, including any password or key you set, are replaced by what the owner sent.';
    if (!(await confirm(`Reset "${name}" to shared?`, detail, 'Reset'))) return;
    try {
      await api.shareReset(changedIn(id).id, id);
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  const resetEntry = (id, name) => changedIn(id) && { label: 'Reset to shared', icon: RotateCcw, run: () => resetItem(id, name) };

  const count = (id) => tree.hosts.filter((h) => h.folder_id === id).length;

  export async function newGroup(parent = folderId) {
    const name = await ask('New group');
    if (!name) return;
    try {
      await api.saveFolder({ id: null, project_id: projectId, parent_id: parent, name });
      folderId = parent; // Shows the new group.
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  async function removeGroup(group) {
    if (!(await confirm(`Delete group "${group.name}"?`, "Its hosts and subgroups move up one level and lose this group's settings."))) return;
    try {
      await api.deleteFolder(group.id);
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  async function removeHost(host) {
    if (!(await confirm(`Delete host "${host.label}"?`, target(host)))) return;
    try {
      await api.deleteHost(host.id);
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  export async function importConfig() {
    try {
      const added = await api.importSshConfig(projectId);
      await onchanged();
      say(added ? `Added ${added} host(s) from your SSH config.` : 'No new hosts in your SSH config.');
    } catch (e) {
      say(String(e));
    }
  }

  // Quoted for the shell it will be pasted into, since names can come from other devices.
  const quoted = (text) => (/^[\w.@:%+=/-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`);

  function sshCommand(host) {
    const { username, port } = endpoint(host);
    const destination = `${username ? `${username}@` : ''}${host.address}`;
    return ['ssh', port !== 22 && `-p ${port}`, destination.startsWith('-') && '--', quoted(destination)].filter(Boolean).join(' ');
  }

  async function copyText(text, what) {
    try {
      await navigator.clipboard.writeText(text);
      say(`Copied ${what}.`);
    } catch (e) {
      say(String(e));
    }
  }

  // A saved password never reaches the UI, so such a host cannot be copied from here.
  async function duplicate(host) {
    const { id, auth_kind: kind, key_id, label, ...fields } = $state.snapshot(host);
    // The copy of a host shared with us is our own, but its address is still theirs: no group credentials.
    const received = tree.shares.some((s) => !s.mine && s.root === id);
    const auth = kind === 'key' ? { kind, key_id } : { kind: received && kind === 'inherit' ? 'auto' : kind };
    // A copy of a host at the top of Shared is ours, so it goes to our project.
    const moved = shared && !fields.folder_id ? { project_id: ownProject } : {};
    if (moved.project_id === '') return say('Create a project first, to keep the copy in.');
    try {
      await api.saveHost({ ...fields, ...moved, id: null, label: `${label} copy`, auth });
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  async function forgetKey(host) {
    const detail = 'You will be asked to check the fingerprint again on the next connection.';
    if (!(await confirm(`Forget the host key of "${host.label}"?`, detail, 'Forget'))) return;
    try {
      await api.forgetHostKey(host.id);
      await onchanged();
      say('Host key forgotten.');
    } catch (e) {
      say(String(e));
    }
  }

  const shareItem = (kind, item, name) => {
    const share = tree.shares.find((s) => s.root === item.id);
    if (share) return { label: share.mine ? 'Manage sharing' : 'Sharing', icon: Users, run: () => onshare({ kind, id: item.id, name }) };
    const inside = shareOf(item.id, kind === 'host' ? item.folder_id : item.parent_id);
    return canShare && !inside && { label: 'Share', icon: Users, run: () => onshare({ kind, id: item.id, name }) };
  };

  const hostItems = (host) => {
    return [
      { label: 'Connect', icon: SquareTerminal, run: () => onopen(host) },
      { label: 'Edit', icon: Pencil, run: () => onedit(host) },
      host.auth_kind !== 'password' && { label: 'Duplicate', icon: CopyPlus, run: () => duplicate(host) },
      resetEntry(host.id, host.label),
      shareItem('host', host, host.label),
      SEPARATOR,
      { label: 'Copy address', icon: Copy, run: () => copyText(host.address, 'the address') },
      { label: 'Copy ssh command', icon: Terminal, run: () => copyText(sshCommand(host), 'the ssh command') },
      SEPARATOR,
      { label: 'Forget host key', icon: FingerprintPattern, run: () => forgetKey(host) },
      { label: 'Delete', icon: Trash, danger: true, run: () => removeHost(host) },
    ];
  };

  const groupItems = (group) => {
    return [
      { label: 'Open', icon: FolderOpen, run: () => (folderId = group.id) },
      { label: 'New host here', icon: Plus, run: () => onedit({ folder_id: group.id }) },
      { label: 'New subgroup', icon: FolderPlus, run: () => newGroup(group.id) },
      { label: 'Group settings', icon: Pencil, run: () => oneditgroup(group) },
      resetEntry(group.id, group.name),
      shareItem('folder', group, group.name),
      SEPARATOR,
      { label: 'Delete', icon: Trash, danger: true, run: () => removeGroup(group) },
    ];
  };

  const viewItems = () => (shared && !folderId ? [] : [
    { label: 'New host', icon: Plus, disabled: !projectId, run: () => onedit({ folder_id: folderId }) },
    { label: 'New group', icon: FolderPlus, disabled: !projectId, run: () => newGroup() },
    { label: 'Import SSH config', icon: Import, disabled: !projectId, run: importConfig },
  ]);

  // Drag and drop, started from a card's handle.
  let dragged = $state(null); // { kind: 'host' | 'group', id }
  let over = $state(null); // { id, where: 'before' | 'after' | 'into' }

  function dragStart(event, kind, id) {
    dragged = { kind, id };
    event.dataTransfer.effectAllowed = 'move';
    // WebKit will not start a drag without data.
    event.dataTransfer.setData('text/plain', id);
    const card = event.currentTarget.closest('.card');
    event.dataTransfer.setDragImage(card, 24, card.offsetHeight / 2);
  }

  function dragEnd() {
    dragged = over = null;
  }

  /** Where a drop on this card would go, or null if it is not allowed. */
  function spot(event, kind, id) {
    if (!dragged || dragged.id === id) return null;
    const box = event.currentTarget.getBoundingClientRect();
    const x = (event.clientX - box.left) / box.width;
    if (kind === 'host') return dragged.kind === 'host' ? (x < 0.5 ? 'before' : 'after') : null;
    if (dragged.kind === 'host') return 'into';
    // A group: its edges reorder, its middle nests.
    return x < 0.25 ? 'before' : x > 0.75 ? 'after' : 'into';
  }

  function dragOver(event, kind, id) {
    const where = spot(event, kind, id);
    if (!where) return;
    event.preventDefault();
    over = { id, where };
  }

  async function move(kind, id, parent, before) {
    try {
      await (kind === 'host' ? api.moveHost(id, parent, before) : api.moveFolder(id, parent, before));
      await onchanged();
    } catch (e) {
      say(String(e));
    }
  }

  /** The id to insert ahead of so the item lands before or after `id`. */
  function anchor(list, moving, id, where) {
    const rest = list.filter((item) => item.id !== moving);
    const index = rest.findIndex((item) => item.id === id);
    return (where === 'before' ? rest[index] : rest[index + 1])?.id ?? null;
  }

  function drop(event, kind, id) {
    const where = spot(event, kind, id);
    const item = dragged;
    dragEnd();
    if (!where) return;
    event.preventDefault();
    if (where === 'into') move(item.kind, item.id, id, null);
    else move(item.kind, item.id, folderId, anchor(kind === 'host' ? hosts : groups, item.id, id, where));
  }

  // Dropping on the breadcrumb moves an item up and out of the open group.
  function dropOnTrail(event, parent) {
    const item = dragged;
    dragEnd();
    if (!item) return;
    event.preventDefault();
    move(item.kind, item.id, parent, null);
  }

  // The handle also works from the keyboard.
  function nudge(event, kind, id) {
    const step = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[event.key];
    if (!step) return;
    event.preventDefault();
    const list = kind === 'host' ? hosts : groups;
    const neighbour = list[list.findIndex((item) => item.id === id) + step];
    if (neighbour) move(kind, id, folderId, anchor(list, id, neighbour.id, step < 0 ? 'before' : 'after'));
  }

  const dropClass = (id) => (over?.id === id ? over.where : dragged?.id === id ? 'dragged' : '');

  function say(text) {
    notice = text;
    setTimeout(() => (notice = ''), 4000);
  }

  // Enter opens the first match, so a search doubles as quick connect.
  function submit(event) {
    event.preventDefault();
    if (term && hosts.length) onopen(hosts[0]);
  }
</script>

{#snippet handle(kind, id, name)}
  <span
    class="handle"
    role="button"
    tabindex="0"
    draggable="true"
    title="Drag to move, or use the arrow keys to reorder"
    aria-label="Move {name}"
    ondragstart={(e) => dragStart(e, kind, id)}
    ondragend={dragEnd}
    onkeydown={(e) => nudge(e, kind, id)}
  >
    <Grip size={15} />
  </span>
{/snippet}

<section>
  <div class="bar">
    <form onsubmit={submit} role="search">
      <Search size={16} />
      <input type="search" placeholder="Search hosts, then press Enter to connect" bind:value={search} spellcheck="false" />
    </form>
    {#if !shared || folderId}
      <div class="toolbar">
        <button class="primary" disabled={!projectId} onclick={() => onedit({ folder_id: folderId })}><Plus size={15} />New host</button>
        <button disabled={!projectId} onclick={() => newGroup()}><FolderPlus size={15} />New group</button>
        <button disabled={!projectId} onclick={importConfig}><Import size={15} />Import SSH config</button>
      </div>
    {/if}
  </div>

  <div class="body" {@attach contextMenu(viewItems)}>
    {#if notice}<p class="muted">{notice}</p>{/if}
    {#if folderId}
      <div class="trail">
        <button
          class="ghost"
          onclick={() => (folderId = null)}
          ondragover={(e) => dragged && e.preventDefault()}
          ondrop={(e) => dropOnTrail(e, null)}>{shared ? 'Shared with you' : 'All hosts'}</button
        >
        {#each trail as f (f.id)}
          <ChevronRight size={14} /><button
            class="ghost"
            onclick={() => (folderId = f.id)}
            ondragover={(e) => dragged && f.id !== folderId && e.preventDefault()}
            ondrop={(e) => dropOnTrail(e, f.id)}>{f.name}</button
          >
        {/each}
      </div>
    {/if}

    {#if groups.length}
      <h3>Groups</h3>
      <div class="grid">
        {#each groups as group (group.id)}
          <article
            class={['card', dropClass(group.id)]}
            ondragover={(e) => dragOver(e, 'group', group.id)}
            ondragleave={(e) => !e.currentTarget.contains(e.relatedTarget) && (over = null)}
            ondrop={(e) => drop(e, 'group', group.id)}
            {@attach contextMenu(() => groupItems(group))}
          >
            {@render handle('group', group.id, group.name)}
            <button class="main" onclick={() => (folderId = group.id)}>
              <span class="badge" style:background={colour(group.id)}><Folder size={20} /></span>
              <span class="text"><strong>{group.name}</strong><span class="muted">{count(group.id)} {count(group.id) === 1 ? 'host' : 'hosts'}</span>{#if shareLabel(group.id)}<span class="muted">{shareLabel(group.id)}</span>{/if}</span>
            </button>
            {#if tree.shares.some((s) => s.root === group.id) || (canShare && !shareOf(group.id, group.parent_id))}
              <button class="ghost" title="Sharing" onclick={() => onshare({ kind: 'folder', id: group.id, name: group.name })}><Users size={15} /></button>
            {/if}
            <button class="ghost" title="Group settings" onclick={() => oneditgroup(group)}><Pencil size={15} /></button>
            <button class="ghost" title="Delete group" onclick={() => removeGroup(group)}><Trash size={15} /></button>
          </article>
        {/each}
      </div>
    {/if}

    {#if hosts.length}
      <h3>Hosts</h3>
      <div class="grid">
        {#each hosts as host (host.id)}
          <article
            class={['card', dropClass(host.id)]}
            ondragover={(e) => dragOver(e, 'host', host.id)}
            ondragleave={(e) => !e.currentTarget.contains(e.relatedTarget) && (over = null)}
            ondrop={(e) => drop(e, 'host', host.id)}
            {@attach contextMenu(() => hostItems(host))}
          >
            {#if !term}{@render handle('host', host.id, host.label)}{/if}
            <button class="main" onclick={() => onopen(host)}>
              <span class="badge" style:background={colour(host.id)}><Server size={20} /></span>
              <span class="text"><strong>{host.label}</strong><span class="muted">{target(host)}</span>{#if shareLabel(host.id)}<span class="muted">{shareLabel(host.id)}</span>{/if}</span>
            </button>
            {#if tree.shares.some((s) => s.root === host.id) || (canShare && !shareOf(host.id, host.folder_id))}
              <button class="ghost" title="Sharing" onclick={() => onshare({ kind: 'host', id: host.id, name: host.label })}><Users size={15} /></button>
            {/if}
            <button class="ghost" title="Edit host" onclick={() => onedit(host)}><Pencil size={15} /></button>
            <button class="ghost" title="Delete host" onclick={() => removeHost(host)}><Trash size={15} /></button>
          </article>
        {/each}
      </div>
    {:else if !groups.length}
      <div class="empty muted">
        <Server size={40} />
        <p>
          {term ? 'No hosts match your search.' : shared && !folderId ? 'Nothing is shared with you yet. Enter an invite code with the key button at the top right.' : projectId ? 'No hosts here yet.' : 'Create a project to begin.'}
        </p>
      </div>
    {/if}
  </div>
</section>

<style>
  section { height: 100%; display: flex; flex-direction: column; }
  .bar { background: #1c2033; border-bottom: 1px solid var(--line); padding: 14px 20px 10px; display: flex; flex-direction: column; gap: 10px; }
  form { position: relative; }
  form :global(svg) { position: absolute; left: 12px; top: 11px; color: var(--muted); }
  input { padding-left: 36px; height: 38px; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; }
  .body { flex: 1; overflow: auto; padding: 18px 20px; display: flex; flex-direction: column; gap: 12px; }
  .trail { display: flex; align-items: center; gap: 2px; flex-wrap: wrap; color: var(--muted); }
  .handle { display: flex; align-items: center; align-self: stretch; padding-left: 6px; color: var(--muted); cursor: grab; opacity: 0.45; }
  .card:hover .handle, .handle:focus-visible { opacity: 1; }
  .handle + .main { padding-left: 4px; }
  article { position: relative; }
  .dragged { opacity: 0.4; }
  .into { border-color: var(--accent); background: var(--hover); }
  .before::before, .after::after { content: ''; position: absolute; top: 2px; bottom: 2px; width: 3px; border-radius: 2px; background: var(--accent); }
  .before::before { left: -9px; }
  .after::after { right: -9px; }
  .empty { display: flex; flex-direction: column; align-items: center; gap: 10px; margin-top: 60px; }
</style>
