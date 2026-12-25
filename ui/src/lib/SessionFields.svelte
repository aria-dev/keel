<script>
  let { mosh = $bindable(), tmux = $bindable(), group } = $props();

  // iPhones also mention "Mac OS X", so match the desktop token.
  const onMac = navigator.userAgent.includes('Macintosh');
  const unset = (value) => (value == null ? 'Default (off)' : `From group: ${value ? 'on' : 'off'}`);
</script>

{#if onMac}
  <div class="row">
    <label>Mosh
      <select bind:value={mosh}>
        <option value={null}>{unset(group.mosh)}</option>
        <option value={true}>On</option>
        <option value={false}>Off</option>
      </select>
    </label>
    <label>Keep in tmux
      <select bind:value={tmux}>
        <option value={null}>{unset(group.tmux)}</option>
        <option value={true}>On</option>
        <option value={false}>Off</option>
      </select>
    </label>
  </div>
{/if}

<style>
  .row { display: flex; gap: 12px; }
  .row > label { flex: 1; min-width: 0; }
</style>
