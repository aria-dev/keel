<script>
  import { listen } from '@tauri-apps/api/event';
  import Braces from '@lucide/svelte/icons/braces';
  import Inbox from '@lucide/svelte/icons/inbox';
  import LayoutGrid from '@lucide/svelte/icons/layout-grid';
  import ListX from '@lucide/svelte/icons/list-x';
  import Sync from './Sync.svelte';
  import { signOut, startSync, sync, syncSoon } from './sync.svelte.js';
  import { tick } from 'svelte';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import RotateCw from '@lucide/svelte/icons/rotate-cw';
  import X from '@lucide/svelte/icons/x';
  import { api } from './api.js';
  import GroupForm from './GroupForm.svelte';
  import HostForm from './HostForm.svelte';
  import Hosts from './Hosts.svelte';
  import InviteDrawer from './InviteDrawer.svelte';
  import Invites from './Invites.svelte';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import ShareDrawer from './ShareDrawer.svelte';
  import Keys from './Keys.svelte';
  import { closeMenu, contextMenu } from './menu.svelte.js';
  import Sidebar from './Sidebar.svelte';
  import SnippetPanel from './SnippetPanel.svelte';
  import Snippets from './Snippets.svelte';
  import Terminal from './Terminal.svelte';

  let { onlock, onsignedout, locked } = $props();

  const SIDEBAR_KEY = 'tosh.sidebar-collapsed';
  const onMac = navigator.userAgent.includes('Macintosh');

  let tree = $state({ projects: [], folders: [], hosts: [], keys: [], snippets: [] });
  let projectId = $state('');
  let folderId = $state(null);
  let sharedFolderId = $state(null);
  let view = $state('hosts'); // 'hosts' | 'shared' | 'keys' | 'snippets' | a tab id
  let tabs = $state([]);
  let editing = $state(null);
  let editingGroup = $state(null);
  let collapsed = $state(localStorage.getItem(SIDEBAR_KEY) === 'true');
  let nextTab = 0;
  let panel = $state(false);
  const terminals = {};
  let sidebar = $state(), hosts = $state(), keys = $state(), snippets = $state();

  let sharing = $state(null); // { kind: 'folder' | 'host', id, name }
  // New shares to accept, and address changes to agree to.
  const waiting = $derived(sync.pending.length + (tree?.shares ?? []).reduce((n, s) => n + s.withheld.length, 0));
  let reviewing = $state(false);
  let redeeming = $state(false);

  const inTerminal = $derived(tabs.some((t) => t.id === view));

  // What others share with us is kept in a project of its own, shown apart
  // from the user's projects so that it is there whichever one is open.
  const RECEIVED = 'Shared with me';
  const projects = $derived(tree.projects.filter((p) => p.name !== RECEIVED));
  const sharedId = $derived(tree.projects.find((p) => p.name === RECEIVED)?.id ?? '');
  const openProject = $derived(view === 'shared' ? sharedId : projectId);
  const foldersIn = (id) => tree.folders.filter((f) => f.project_id === id);

  async function refresh() {
    tree = await api.tree();
    if (!projects.some((p) => p.id === projectId)) projectId = projects[0]?.id ?? '';
    if (!tree.folders.some((f) => f.id === folderId)) folderId = null;
    if (!tree.folders.some((f) => f.id === sharedFolderId)) sharedFolderId = null;
  }
  // Called after every change made here.
  async function reload() {
    await refresh();
    syncSoon();
  }
  refresh();
  // Changes from other devices only need a refresh, not another sync.
  $effect(() => startSync(refresh, () => !locked));

  function toggleSidebar() {
    collapsed = !collapsed;
    localStorage.setItem(SIDEBAR_KEY, String(collapsed));
  }

  function open(host) {
    const id = `tab-${nextTab++}`;
    tabs.push({ id, host: $state.snapshot(host), state: 'connecting' });
    view = id;
  }

  function closeTab(id) {
    tabs = tabs.filter((t) => t.id !== id);
    if (view === id) view = tabs.at(-1)?.id ?? 'hosts';
  }

  function closeOtherTabs(id) {
    tabs = tabs.filter((t) => t.id === id);
    if (view.startsWith('tab-')) view = id;
  }

  const tabItems = (id) => [
    { label: 'Close', icon: X, run: () => closeTab(id) },
    { label: 'Close others', icon: ListX, disabled: tabs.length < 2, run: () => closeOtherTabs(id) },
  ];

  function closeActiveTab() {
    if (inTerminal && !locked) closeTab(view);
  }

  function stepTab(step) {
    if (!tabs.length) return;
    const at = tabs.findIndex((t) => t.id === view);
    // From the vault, "next" starts at the first tab and "previous" at the last.
    const to = at < 0 ? (step > 0 ? 0 : tabs.length - 1) : (at + step + tabs.length) % tabs.length;
    view = tabs[to].id;
  }

  /** Switches to a screen and waits for it, so that its actions can be called. */
  async function show(name) {
    view = name;
    await tick();
  }

  // The items of the macOS menu bar, by id.
  const commands = {
    'new-host': async () => {
      if (!projectId) return;
      await show('hosts');
      editing = { folder_id: folderId };
    },
    'new-group': async () => {
      if (!projectId) return;
      await show('hosts');
      await hosts.newGroup();
    },
    'new-project': async () => {
      await show('hosts');
      await sidebar.newProject();
    },
    'new-snippet': async () => {
      await show('snippets');
      snippets.edit();
    },
    'generate-key': async () => {
      await show('keys');
      await keys.generate();
    },
    'import-ssh-config': async () => {
      if (!projectId) return;
      await show('hosts');
      await hosts.importConfig();
    },
    'close-tab': closeActiveTab,
    'toggle-sidebar': () => !inTerminal && toggleSidebar(),
    'toggle-snippets': () => inTerminal && (panel = !panel),
    'go-hosts': () => show('hosts'),
    'go-keys': () => show('keys'),
    'go-snippets': () => show('snippets'),
    'go-sync': () => show('sync'),
    'previous-tab': () => stepTab(-1),
    'next-tab': () => stepTab(1),
    lock: () => onlock(),
  };

  function runCommand(id) {
    if (locked) return;
    // An open form or question is finished first, so nothing typed in it is lost.
    if (id !== 'lock' && id !== 'close-tab' && document.querySelector('.backdrop')) return;
    closeMenu();
    commands[id]?.();
  }

  $effect(() => {
    const listening = listen('menu', (event) => runCommand(event.payload));
    return () => listening.then((stop) => stop());
  });

  // macOS has these in the menu bar. Elsewhere they need Shift, because the shell uses plain Ctrl.
  function shortcut(event) {
    if (locked || onMac || !event.ctrlKey || !event.shiftKey) return;
    const action = { KeyW: closeActiveTab, KeyB: toggleSidebar }[event.code];
    if (!action) return;
    event.preventDefault();
    event.stopPropagation();
    action();
  }
</script>

<svelte:window onkeydowncapture={shortcut} />

<div class="app">
  <header>
    <button class={['tab', 'home', { on: !inTerminal }]} onclick={() => (view = 'hosts')}><LayoutGrid size={15} />Vault</button>
    {#each tabs as tab (tab.id)}
      <div class={['tab', { on: view === tab.id }]} {@attach contextMenu(() => tabItems(tab.id))}>
        <button class="name" onclick={() => (view = tab.id)}>
          <span class={['state', tab.state]}><SquareTerminal size={15} /></span>{tab.host.label}
        </button>
        {#if tab.state === 'closed'}
          <button class="ghost" title="Reconnect" onclick={() => { view = tab.id; terminals[tab.id]?.reconnect(); }}>
            <RotateCw size={14} />
          </button>
        {/if}
        <button class="ghost" title="Close tab" onclick={() => closeTab(tab.id)}><X size={14} /></button>
      </div>
    {/each}
    {#if waiting}
      <button class="tab home invites" onclick={() => (reviewing = true)}>
        <Inbox size={15} />Shared with you ({waiting})
      </button>
    {/if}
    {#if inTerminal}
      <button class={['tab', 'home', 'snippets', { on: panel }]} onclick={() => (panel = !panel)}>
        <Braces size={15} />Snippets
      </button>
    {/if}
    {#if sync.status?.account}
      <button class="tab home invite-code" title="Enter an invite code" aria-label="Enter an invite code" onclick={() => (redeeming = true)}>
        <KeyRound size={15} />
      </button>
    {/if}
  </header>

  <div class="layout">
    {#if !inTerminal}
      <Sidebar
        bind:this={sidebar}
        {projects}
        showShared={!!(sync.status?.account || sharedId)}
        bind:projectId
        {collapsed}
        {view}
        ontoggle={toggleSidebar}
        onview={(v) => (view = v)}
        onproject={() => (folderId = null)}
        onchanged={reload}
        {onlock}
        onsignout={async () => (await signOut()) && onsignedout()}
      />
    {/if}

    <main>
      {#if view === 'sync'}
        <Sync fingerprint={tree.fingerprint} onchanged={reload} />
      {:else if view === 'keys'}
        <Keys bind:this={keys} keys={tree.keys} sharedAccess={tree.shared_access} onchanged={reload} />
      {:else if view === 'snippets'}
        <Snippets bind:this={snippets} snippets={tree.snippets} onchanged={reload} />
      {:else if view === 'hosts'}
        <Hosts bind:this={hosts} {tree} {projectId} bind:folderId onopen={open} onedit={(h) => (editing = h)} onshare={(item) => (sharing = item)} oneditgroup={(g) => (editingGroup = g)} onchanged={reload} />
      {:else if view === 'shared'}
        <Hosts shared ownProject={projectId} {tree} projectId={sharedId} bind:folderId={sharedFolderId} onopen={open} onedit={(h) => (editing = h)} onshare={(item) => (sharing = item)} oneditgroup={(g) => (editingGroup = g)} onchanged={reload} />
      {/if}

      <!-- Terminals stay mounted so their sessions and scrollback survive switching views. -->
      {#each tabs as tab (tab.id)}
        <Terminal bind:this={terminals[tab.id]} host={tab.host} active={view === tab.id} onstate={(s) => (tab.state = s)} onclose={() => closeTab(tab.id)} />
      {/each}
    </main>

    {#if inTerminal && panel}
      <SnippetPanel
        snippets={tree.snippets}
        oninsert={(command, run) => terminals[view]?.insert(command, run)}
        onmanage={() => (view = 'snippets')}
      />
    {/if}
  </div>
</div>

{#if editingGroup}
  <GroupForm
    sharedAccess={tree.shared_access}
    group={editingGroup}
    folders={foldersIn(editingGroup.project_id)}
    keys={tree.keys}
    shares={tree.shares}
    onclose={() => (editingGroup = null)}
    onsaved={() => { editingGroup = null; reload(); }}
  />
{/if}

{#if sharing}
  <ShareDrawer
    item={sharing}
    share={tree.shares.find((s) => s.root === sharing.id)}
    onclose={() => (sharing = null)}
    onchanged={refresh}
  />
{/if}

{#if redeeming}
  <InviteDrawer onclose={() => (redeeming = false)} onadded={async () => { await refresh(); view = 'shared'; }} />
{/if}

{#if reviewing}
  <Invites shares={tree.shares} onclose={() => (reviewing = false)} onchanged={refresh} />
{/if}

{#if editing}
  <HostForm
    sharedAccess={tree.shared_access}
    host={editing}
    projectId={editing.project_id ?? openProject}
    folders={foldersIn(editing.project_id ?? openProject)}
    keys={tree.keys}
    shares={tree.shares}
    onclose={() => (editing = null)}
    onsaved={() => { editing = null; reload(); }}
  />
{/if}

<style>
  .app { height: 100%; display: flex; flex-direction: column; }
  header { display: flex; gap: 6px; padding: 7px 10px; background: var(--panel); border-bottom: 1px solid var(--line); overflow-x: auto; flex: none; }
  .tab { display: flex; align-items: center; border-radius: 8px; white-space: nowrap; color: var(--muted); }
  .tab.on { background: var(--raised); color: var(--text); }
  .tab .name { background: none; padding: 6px 6px 6px 12px; }
  .tab .ghost { margin-right: 4px; padding: 3px; }
  .home { background: none; padding: 6px 14px; }
  .snippets, .invite-code { margin-left: auto; }
  .snippets + .invite-code { margin-left: 0; }
  .invites { gap: 6px; color: var(--text); }
  .state { display: flex; color: #f5b83d; }
  .state.open { color: var(--accent); }
  .state.closed { color: var(--muted); }
  .layout { flex: 1; display: flex; min-height: 0; }
  main { flex: 1; position: relative; min-width: 0; min-height: 0; }
</style>
