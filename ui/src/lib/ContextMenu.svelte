<script>
  import { onDestroy } from 'svelte';
  import { closeMenu, menu } from './menu.svelte.js';

  const EDGE = 6;
  let element = $state();

  // Locking removes this component, which must not leave a menu behind.
  onDestroy(closeMenu);

  // Placed after it has a size, so that it stays inside the window.
  function place(node) {
    const { x, y } = menu.current;
    node.style.left = `${Math.max(EDGE, Math.min(x, window.innerWidth - node.offsetWidth - EDGE))}px`;
    node.style.top = `${Math.max(EDGE, Math.min(y, window.innerHeight - node.offsetHeight - EDGE))}px`;
    node.focus({ preventScroll: true });
  }

  function choose(item) {
    closeMenu();
    item.run();
  }

  function keydown(event) {
    // Shortcuts belong to the app.
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.key === 'Escape' || event.key === 'Tab') return closeMenu();
    const items = [...element.querySelectorAll('button:not(:disabled)')];
    const at = items.indexOf(document.activeElement);
    if (event.key === 'Enter' || event.key === ' ') return items[at]?.click();
    const next = {
      ArrowDown: (at + 1) % items.length,
      ArrowUp: at <= 0 ? items.length - 1 : at - 1,
      Home: 0,
      End: items.length - 1,
    }[event.key];
    items[next]?.focus();
  }

  function outside(event) {
    if (menu.current && !element?.contains(event.target)) closeMenu();
  }
</script>

<svelte:window onpointerdowncapture={outside} onwheelcapture={outside} onscrollcapture={outside} onresize={closeMenu} onblur={closeMenu} />

{#if menu.current}
  {#key menu.current}
    <div class="menu" role="menu" tabindex="-1" bind:this={element} {@attach place} onkeydown={keydown}>
      {#each menu.current.items as item, index (index)}
        {#if item.separator}
          <hr />
        {:else}
          <button
            type="button"
            role="menuitem"
            tabindex="-1"
            class={{ danger: item.danger }}
            disabled={item.disabled}
            onpointerenter={(e) => e.currentTarget.focus()}
            onpointerleave={() => element.focus()}
            onclick={() => choose(item)}
          >
            {#if item.icon}<item.icon size={15} />{/if}{item.label}
          </button>
        {/if}
      {/each}
    </div>
  {/key}
{/if}

<style>
  .menu {
    position: fixed; z-index: 15; min-width: 190px; max-width: min(300px, calc(100vw - 12px)); max-height: calc(100vh - 12px);
    overflow: auto; display: flex; flex-direction: column; padding: 5px;
    background: var(--panel); border: 1px solid var(--line); border-radius: 10px; box-shadow: 0 12px 32px #0008;
    outline: none;
  }
  button { flex: none; justify-content: flex-start; gap: 10px; background: none; padding: 6px 10px; border-radius: 6px; white-space: nowrap; }
  button:hover { background: none; }
  button:focus { background: var(--hover); outline: none; }
  button:disabled { background: none; }
  hr { width: 100%; border: 0; border-top: 1px solid var(--line); margin: 4px 0; }
</style>
