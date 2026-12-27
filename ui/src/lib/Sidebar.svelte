<script>
  import KeyRound from '@lucide/svelte/icons/key-round';
  import LogIn from '@lucide/svelte/icons/log-in';
  import Lock from '@lucide/svelte/icons/lock';
  import LogOut from '@lucide/svelte/icons/log-out';
  import PanelLeftClose from '@lucide/svelte/icons/panel-left-close';
  import PanelLeftOpen from '@lucide/svelte/icons/panel-left-open';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import Braces from '@lucide/svelte/icons/braces';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Server from '@lucide/svelte/icons/server';
  import Trash from '@lucide/svelte/icons/trash-2';
  import Users from '@lucide/svelte/icons/users';
  import { api } from './api.js';
  import { colour } from './colour.js';
  import { ask, confirm } from './dialog.svelte.js';
  import { contextMenu } from './menu.svelte.js';
  import { setAutoLock, settings } from './settings.svelte.js';
  import { sync } from './sync.svelte.js';

  let { projects, showShared, projectId = $bindable(), collapsed, view, ontoggle, onview, onproject, onchanged, onlock, onsignout } = $props();

  const project = $derived(projects.find((p) => p.id === projectId));

  let error = $state('');

  async function attempt(action) {
    error = '';
    try {
      await action();
    } catch (e) {
      error = String(e);
    }
  }

  export async function newProject() {
    const name = await ask('New project');
    if (!name) return;
    await attempt(async () => {
      projectId = await api.saveProject(null, name);
      onproject();
      await onchanged();
    });
  }

  async function renameProject() {
    const name = await ask('Rename project', project.name);
    if (name) await attempt(() => api.saveProject(projectId, name).then(onchanged));
  }

  async function removeProject() {
    if (!(await confirm(`Delete project "${project.name}"?`, 'All its groups and hosts will be deleted.'))) return;
    await attempt(async () => {
      await api.deleteProject(projectId);
      onproject();
      await onchanged();
    });
  }

  const projectItems = () => [
    { label: 'New project', icon: Plus, run: newProject },
    project && { label: 'Rename project', icon: Pencil, run: renameProject },
    project && { label: 'Delete project', icon: Trash, danger: true, run: removeProject },
  ];
</script>

<aside class={{ collapsed }}>
  <div class="project" {@attach contextMenu(projectItems)}>
    {#if collapsed}
      <button class="ghost" title="Project: {project?.name ?? 'none'}" onclick={ontoggle}>
        <span class="badge" style:background={colour(projectId || 'none')}>{project?.name[0]?.toUpperCase() ?? '?'}</span>
      </button>
    {:else}
      <span class="badge" style:background={colour(projectId || 'none')}>{project?.name[0]?.toUpperCase() ?? '?'}</span>
      <select bind:value={projectId} onchange={onproject} aria-label="Project">
        {#each projects as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
      </select>
    {/if}
  </div>
  {#if !collapsed}
    <div class="tools">
      <button class="ghost" title="New project" onclick={newProject}><Plus size={15} /></button>
      {#if project}
        <button class="ghost" title="Rename project" onclick={renameProject}><Pencil size={14} /></button>
        <button class="ghost" title="Delete project" onclick={removeProject}><Trash size={14} /></button>
      {/if}
    </div>
  {/if}

  {#if error}<p class="error">{error}</p>{/if}

  <nav>
    <button class={['item', { on: view === 'hosts' }]} title="Hosts" onclick={() => onview('hosts')}>
      <Server size={17} />{#if !collapsed}Hosts{/if}
    </button>
    {#if showShared}
      <button class={['item', { on: view === 'shared' }]} title="Shared with you" onclick={() => onview('shared')}>
        <Users size={17} />{#if !collapsed}Shared{/if}
      </button>
    {/if}
    <button class={['item', { on: view === 'keys' }]} title="Keys" onclick={() => onview('keys')}>
      <KeyRound size={17} />{#if !collapsed}Keys{/if}
    </button>
    <button class={['item', { on: view === 'snippets' }]} title="Snippets" onclick={() => onview('snippets')}>
      <Braces size={17} />{#if !collapsed}Snippets{/if}
    </button>
    <button class={['item', { on: view === 'sync' }]} title={sync.error ? `Sync: ${sync.error}` : 'Sync'} onclick={() => onview('sync')}>
      <RefreshCw size={17} />{#if !collapsed}Sync{/if}{#if sync.error}<span class="warn">!</span>{/if}
    </button>
  </nav>

  {#if !collapsed}
    <label class="auto-lock">Auto-lock
      <select value={settings.autoLockMinutes} onchange={(e) => setAutoLock(Number(e.currentTarget.value))}>
        <option value={5}>After 5 minutes</option>
        <option value={15}>After 15 minutes</option>
        <option value={60}>After 1 hour</option>
        <option value={0}>Never</option>
      </select>
    </label>
  {/if}
  <button class="item" title="Lock" onclick={onlock}><Lock size={17} />{#if !collapsed}Lock{/if}</button>
  {#if sync.status}
    <button class="item" title="Sign out{sync.status.account ? ` (${sync.status.account})` : ''}" onclick={onsignout}>
      <LogOut size={17} />{#if !collapsed}Sign out{/if}
    </button>
  {:else}
    <button class="item" title="Sign in" onclick={() => onview('sync')}>
      <LogIn size={17} />{#if !collapsed}Sign in{/if}
    </button>
  {/if}
  <button class="item" title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} onclick={ontoggle}>
    {#if collapsed}<PanelLeftOpen size={17} />{:else}<PanelLeftClose size={17} />Collapse{/if}
  </button>
</aside>

<style>
  aside { width: 220px; flex: none; background: var(--panel); display: flex; flex-direction: column; min-height: 0; padding: 12px 10px; gap: 4px; }
  aside.collapsed { width: 60px; }
  .project { display: flex; gap: 10px; align-items: center; justify-content: center; }
  .project .badge { width: 32px; height: 32px; border-radius: 9px; font-weight: 700; }
  .project select { font-weight: 600; }
  .tools { display: flex; justify-content: flex-end; }
  nav { flex: 1; overflow: auto; display: flex; flex-direction: column; gap: 4px; padding-top: 10px; }
  .item { justify-content: flex-start; gap: 11px; background: none; color: var(--muted); padding: 9px 11px; white-space: nowrap; }
  .item:hover { color: var(--text); }
  .item.on { background: var(--raised); color: var(--text); }
  .item.on :global(svg) { color: var(--accent); }
  .collapsed .item { justify-content: center; }
  .warn { color: #f5b83d; font-weight: 700; margin-left: auto; }
  .auto-lock { font-size: 11px; padding: 0 2px 6px; }
</style>
