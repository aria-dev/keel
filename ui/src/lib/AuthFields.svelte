<script>
  import { untrack } from 'svelte';

  // `keelKey` is the fingerprint of the key Keel uses on its own for a host shared with us.
  let { kind = $bindable(), password = $bindable(), keyId = $bindable(), keys, group, keepsPassword, keelKey } = $props();

  const AUTOMATIC = $derived(keelKey ? 'Your Keel key for shared servers' : 'Automatic, like ssh (Tailscale, config keys, agent)');

  const groupChoice = $derived.by(() => {
    if (!group) return '';
    if (group.kind === 'key') return `key ${keys.find((k) => k.id === group.key_id)?.name ?? ''}`;
    return group.kind === 'password' ? 'password' : 'automatic';
  });

  $effect(() => {
    // With a single saved key there is nothing to choose.
    if (kind === 'key' && !untrack(() => keyId)) keyId = keys[0]?.id ?? '';
  });
</script>

<label>Sign in with
  <select bind:value={kind}>
    <option value="inherit">{group && !(keelKey && group.kind !== 'key' && group.kind !== 'password') ? `From group ${group.from}: ${groupChoice}` : AUTOMATIC}</option>
    {#if group || kind === 'auto'}<option value="auto">{AUTOMATIC}</option>{/if}
    <option value="password">Password</option>
    <option value="key">SSH key</option>
  </select>
</label>
{#if keelKey && (kind === 'inherit' || kind === 'auto') && group?.kind !== 'key' && group?.kind !== 'password'}
  <p class="muted">The owner gave this key access; it is the same for every server shared with you. <span class="mono">{keelKey}</span></p>
{/if}
{#if kind === 'password'}
  <label>Password <input type="password" bind:value={password} placeholder={keepsPassword ? 'unchanged' : ''} required={!keepsPassword} /></label>
{:else if kind === 'key' && keys.length}
  <label>Key
    <select bind:value={keyId} required>
      <option value="" disabled>Select a key</option>
      {#each keys as key (key.id)}<option value={key.id}>{key.name}</option>{/each}
    </select>
  </label>
{:else if kind === 'key'}
  <p class="muted">Add a key under Keys first.</p>
{/if}
