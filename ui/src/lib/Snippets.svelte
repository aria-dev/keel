<script>
  import Braces from '@lucide/svelte/icons/braces';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import Trash from '@lucide/svelte/icons/trash-2';
  import { api } from './api.js';
  import { colour } from './colour.js';
  import { confirm } from './dialog.svelte.js';
  import { contextMenu, SEPARATOR } from './menu.svelte.js';

  let { snippets, onchanged } = $props();

  let editing = $state(null); // { id, name, command }
  let error = $state('');

  export const edit = (snippet) => {
    error = '';
    editing = { id: snippet?.id ?? null, name: snippet?.name ?? '', command: snippet?.command ?? '' };
  };

  async function submit(event) {
    event.preventDefault();
    try {
      await api.saveSnippet(editing.id, editing.name, editing.command);
      editing = null;
      await onchanged();
    } catch (e) {
      error = String(e);
    }
  }

  async function remove(snippet) {
    if (!(await confirm(`Delete snippet "${snippet.name}"?`, snippet.command))) return;
    error = '';
    try {
      await api.deleteSnippet(snippet.id);
      if (editing?.id === snippet.id) editing = null;
      await onchanged();
    } catch (e) {
      error = String(e);
    }
  }

  const snippetItems = (snippet) => [
    { label: 'Edit', icon: Pencil, run: () => edit(snippet) },
    SEPARATOR,
    { label: 'Delete', icon: Trash, danger: true, run: () => remove(snippet) },
  ];
</script>

<section>
  <header>
    <h2>Snippets</h2>
    <button class="primary" onclick={() => edit()}><Plus size={15} />New snippet</button>
  </header>
  {#if error && !editing}<p class="error">{error}</p>{/if}
  {#if editing}
    <form class="editor" onsubmit={submit}>
      <label>Name <input bind:value={editing.name} required /></label>
      <label>Command <textarea bind:value={editing.command} rows="5" required spellcheck="false" autocapitalize="off"></textarea></label>
      {#if error}<p class="error">{error}</p>{/if}
      <div class="actions">
        <button type="button" onclick={() => (editing = null)}>Cancel</button>
        <button class="primary">Save</button>
      </div>
    </form>
  {/if}
  <div class="grid">
    {#each snippets as snippet (snippet.id)}
      <article class="card" {@attach contextMenu(() => snippetItems(snippet))}>
        <button class="main" onclick={() => edit(snippet)}>
          <span class="badge" style:background={colour(snippet.id)}><Braces size={20} /></span>
          <span class="text"><strong>{snippet.name}</strong><span class="muted mono">{snippet.command}</span></span>
        </button>
        <button class="ghost" title="Edit snippet" onclick={() => edit(snippet)}><Pencil size={15} /></button>
        <button class="ghost" title="Delete snippet" onclick={() => remove(snippet)}><Trash size={15} /></button>
      </article>
    {/each}
  </div>
  {#if !snippets.length && !editing}
    <p class="muted">No snippets yet. Save a command you type often, then run it from any session.</p>
  {/if}
</section>

<style>
  section { padding: 20px; overflow: auto; height: 100%; display: flex; flex-direction: column; gap: 12px; }
  header { display: flex; align-items: center; }
  h2 { flex: 1; }
  .editor { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px; }
</style>
