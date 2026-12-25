<script>
  import { listen } from '@tauri-apps/api/event';
  import Braces from '@lucide/svelte/icons/braces';
  import LayoutGrid from '@lucide/svelte/icons/layout-grid';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import RotateCw from '@lucide/svelte/icons/rotate-cw';
  import X from '@lucide/svelte/icons/x';
  import { api } from './api.js';
  import GroupForm from './GroupForm.svelte';
  import HostForm from './HostForm.svelte';
  import Hosts from './Hosts.svelte';
  import Keys from './Keys.svelte';
  import Sidebar from './Sidebar.svelte';
  import SnippetPanel from './SnippetPanel.svelte';
  import Snippets from './Snippets.svelte';
  import Terminal from './Terminal.svelte';

  let { onlock, locked } = $props();

  const SIDEBAR_KEY = 'tosh.sidebar-collapsed';
  const onMac = navigator.userAgent.includes('Macintosh');

  let tree = $state({ projects: [], folders: [], hosts: [], keys: [], snippets: [] });
  let projectId = $state('');
  let folderId = $state(null);
  let view = $state('hosts'); // 'hosts' | 'keys' | 'snippets' | a tab id
  let tabs = $state([]);
  let editing = $state(null);
  let editingGroup = $state(null);
  let collapsed = $state(localStorage.getItem(SIDEBAR_KEY) === 'true');
  let nextTab = 0;
  let panel = $state(false);
  const terminals = {};

  const inTerminal = $derived(tabs.some((t) => t.id === view));

  async function reload() {
    tree = await api.tree();
    if (!tree.projects.some((p) => p.id === projectId)) projectId = tree.projects[0]?.id ?? '';
    if (!tree.folders.some((f) => f.id === folderId)) folderId = null;
  }
  reload();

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

  function closeActiveTab() {
    if (inTerminal && !locked) closeTab(view);
  }

  // macOS sends ⌘W from the menu bar.
  $effect(() => {
    const listening = listen('close-tab', closeActiveTab);
    return () => listening.then((stop) => stop());
  });

  // Elsewhere it is Ctrl+Shift+W, because the shell needs plain Ctrl+W.
  function shortcut(event) {
    if (locked) return;
    let action;
    if (event.ctrlKey && event.shiftKey && event.code === 'KeyW') action = closeActiveTab;
    else if (event.code === 'KeyB' && (onMac ? event.metaKey : event.ctrlKey && event.shiftKey)) action = toggleSidebar;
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
      <div class={['tab', { on: view === tab.id }]}>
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
    {#if inTerminal}
      <button class={['tab', 'home', 'snippets', { on: panel }]} onclick={() => (panel = !panel)}>
        <Braces size={15} />Snippets
      </button>
    {/if}
  </header>

  <div class="layout">
    {#if !inTerminal}
      <Sidebar
        {tree}
        bind:projectId
        {collapsed}
        {view}
        ontoggle={toggleSidebar}
        onview={(v) => (view = v)}
        onproject={() => (folderId = null)}
        onchanged={reload}
        {onlock}
      />
    {/if}

    <main>
      {#if view === 'keys'}
        <Keys keys={tree.keys} onchanged={reload} />
      {:else if view === 'snippets'}
        <Snippets snippets={tree.snippets} onchanged={reload} />
      {:else if view === 'hosts'}
        <Hosts {tree} {projectId} bind:folderId onopen={open} onedit={(h) => (editing = h)} oneditgroup={(g) => (editingGroup = g)} onchanged={reload} />
      {/if}

      <!-- Terminals stay mounted so their sessions and scrollback survive switching views. -->
      {#each tabs as tab (tab.id)}
        <Terminal bind:this={terminals[tab.id]} host={tab.host} active={view === tab.id} onstate={(s) => (tab.state = s)} />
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
    group={editingGroup}
    folders={tree.folders.filter((f) => f.project_id === projectId)}
    keys={tree.keys}
    onclose={() => (editingGroup = null)}
    onsaved={() => { editingGroup = null; reload(); }}
  />
{/if}

{#if editing}
  <HostForm
    host={editing}
    {projectId}
    folders={tree.folders.filter((f) => f.project_id === projectId)}
    keys={tree.keys}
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
  .snippets { margin-left: auto; }
  .state { display: flex; color: #f5b83d; }
  .state.open { color: var(--accent); }
  .state.closed { color: var(--muted); }
  .layout { flex: 1; display: flex; min-height: 0; }
  main { flex: 1; position: relative; min-width: 0; min-height: 0; }
</style>
