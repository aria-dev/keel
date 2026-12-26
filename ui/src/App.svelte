<script>
  import { api } from './lib/api.js';
  import ContextMenu from './lib/ContextMenu.svelte';
  import Dialog from './lib/Dialog.svelte';
  import { settle } from './lib/dialog.svelte.js';
  import { suppressNativeMenu } from './lib/menu.svelte.js';
  import { settings } from './lib/settings.svelte.js';
  import Unlock from './lib/Unlock.svelte';
  import Workspace from './lib/Workspace.svelte';

  let status = $state(null);
  // Locked for being idle: sessions keep running behind the lock screen.
  let idle = $state(false);
  let lastActive = Date.now();
  api.status().then((s) => (status = s));

  async function lock() {
    settle(null);
    await api.lock(false);
    status = 'locked';
  }

  function signedOut() {
    settle(null);
    idle = false;
    status = 'missing';
  }

  async function lockIfIdle() {
    const limit = settings.autoLockMinutes * 60_000;
    if (status !== 'unlocked' || idle || !limit || Date.now() - lastActive < limit) return false;
    idle = true;
    settle(null);
    await api.lock(true);
    return true;
  }

  // Checking before recording activity also catches a machine waking from sleep.
  async function active() {
    if (!(await lockIfIdle())) lastActive = Date.now();
  }

  $effect(() => {
    const events = ['keydown', 'mousedown', 'mousemove', 'wheel'];
    events.forEach((name) => window.addEventListener(name, active, { capture: true, passive: true }));
    const timer = setInterval(lockIfIdle, 10_000);
    return () => {
      events.forEach((name) => window.removeEventListener(name, active, { capture: true }));
      clearInterval(timer);
    };
  });

  function unlocked() {
    lastActive = Date.now();
    idle = false;
    status = 'unlocked';
  }
</script>

<svelte:window ondragover={(e) => e.preventDefault()} ondrop={(e) => e.preventDefault()} oncontextmenu={suppressNativeMenu} />

{#if status === 'unlocked'}
  <div class="workspace" inert={idle}>
    <Workspace onlock={lock} onsignedout={signedOut} locked={idle} />
  </div>
  {#if idle}
    <div class="cover"><Unlock status="locked" onunlocked={unlocked} /></div>
  {/if}
{:else if status}
  <Unlock {status} onunlocked={unlocked} />
{/if}
{#if status === 'unlocked' && !idle}<ContextMenu />{/if}
<Dialog />

<style>
  .workspace { height: 100%; }
  .cover { position: fixed; inset: 0; z-index: 20; background: var(--bg); }
</style>
