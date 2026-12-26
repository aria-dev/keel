<script>
  import ClipboardPaste from '@lucide/svelte/icons/clipboard-paste';
  import Play from '@lucide/svelte/icons/play';
  import { contextMenu } from './menu.svelte.js';

  let { snippets, oninsert, onmanage } = $props();

  let search = $state('');
  const matches = $derived(
    snippets.filter((s) => `${s.name} ${s.command}`.toLowerCase().includes(search.trim().toLowerCase())),
  );

  const snippetItems = (snippet) => [
    { label: 'Paste', icon: ClipboardPaste, run: () => oninsert(snippet.command, false) },
    { label: 'Run', icon: Play, run: () => oninsert(snippet.command, true) },
  ];
</script>

<aside>
  <input type="search" placeholder="Search snippets" bind:value={search} spellcheck="false" />
  <div class="list">
    {#each matches as snippet (snippet.id)}
      <article {@attach contextMenu(() => snippetItems(snippet))}>
        <strong>{snippet.name}</strong>
        <code class="muted">{snippet.command}</code>
        <div class="actions">
          <button onclick={() => oninsert(snippet.command, false)}>Paste</button>
          <button class="primary" onclick={() => oninsert(snippet.command, true)}>Run</button>
        </div>
      </article>
    {:else}
      <p class="muted">{snippets.length ? 'Nothing matches.' : 'No snippets yet.'}</p>
    {/each}
  </div>
  <button onclick={onmanage}>Manage snippets</button>
</aside>

<style>
  aside { width: 260px; flex: none; display: flex; flex-direction: column; gap: 10px; padding: 10px; background: var(--panel); border-left: 1px solid var(--line); min-height: 0; }
  .list { flex: 1; overflow: auto; display: flex; flex-direction: column; gap: 8px; }
  article { background: var(--raised); border-radius: 10px; padding: 10px; display: flex; flex-direction: column; gap: 6px; }
  code { font-size: 11px; white-space: pre-wrap; overflow-wrap: anywhere; max-height: 5.5em; overflow: hidden; }
  .actions button { padding: 4px 12px; }
</style>
