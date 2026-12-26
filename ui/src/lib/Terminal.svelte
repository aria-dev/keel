<script>
  import { FitAddon } from '@xterm/addon-fit';
  import { Terminal } from '@xterm/xterm';
  import ClipboardPaste from '@lucide/svelte/icons/clipboard-paste';
  import Copy from '@lucide/svelte/icons/copy';
  import Eraser from '@lucide/svelte/icons/eraser';
  import TextSelect from '@lucide/svelte/icons/text-select';
  import X from '@lucide/svelte/icons/x';
  import { untrack } from 'svelte';
  import { api } from './api.js';
  import { decodeBase64 } from './base64.js';
  import { confirm } from './dialog.svelte.js';
  import { acknowledger } from './flow.js';
  import { contextMenu, SEPARATOR } from './menu.svelte.js';
  import { clipboardAction } from './terminal-keys.js';

  let { host, active, onstate, onclose } = $props();

  let element;
  let terminal;
  let fit;
  let retry = () => {};
  let connected = () => false;
  let note = () => {};

  async function paste() {
    try {
      const text = await navigator.clipboard.readText();
      if (text && connected()) terminal.paste(text);
    } catch {
      // The webview refused, or its paste prompt was dismissed. The keyboard shortcut still works.
    }
    terminal.focus();
  }

  const menuItems = () => [
    { label: 'Copy', icon: Copy, disabled: !terminal.hasSelection(), run: () => navigator.clipboard.writeText(terminal.getSelection()) },
    { label: 'Paste', icon: ClipboardPaste, disabled: !connected(), run: paste },
    { label: 'Select all', icon: TextSelect, run: () => terminal.selectAll() },
    { label: 'Clear', icon: Eraser, run: () => terminal.clear() },
    SEPARATOR,
    { label: 'Close tab', icon: X, run: onclose },
  ];

  /** Connects again in the same terminal, keeping its scrollback. */
  export function reconnect() {
    retry();
  }

  /** Types a command into the shell, and presses Enter if `run` is set. */
  export function insert(command, run) {
    // Not queued: it must not run later, or turn into the Enter that reconnects.
    if (!connected()) note('Not connected.');
    else {
      // paste() keeps a multi-line command together in shells that support it.
      terminal.paste(command);
      if (run) terminal.input('\r');
    }
    terminal.focus();
  }

  function start() {
    terminal = new Terminal({
      cursorBlink: true,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
      fontSize: 13,
      scrollback: 5000,
      theme: { background: '#171a2b', foreground: '#eef0f8', cursor: '#22c27d', selectionBackground: '#34406b' },
    });
    fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(element);
    if (!navigator.userAgent.includes('Mac')) {
      terminal.attachCustomKeyEventHandler((event) => {
        const action = clipboardAction(event, terminal.hasSelection());
        if (action === 'copy') {
          event.preventDefault();
          navigator.clipboard.writeText(terminal.getSelection());
          terminal.clearSelection();
        }
        // Returning false hands the key to the webview, which performs the paste.
        return !action;
      });
    }
    fit.fit();

    let sessionId = null;
    connected = () => !!sessionId;
    let disposed = false;
    // Keystrokes are sent one after another so they cannot arrive out of order.
    let queue = Promise.resolve();
    let closed = false;
    terminal.onData((data) => {
      if (sessionId) {
        const id = sessionId;
        queue = queue.then(() => api.write(id, data)).catch(() => {});
      } else if (data === '\r') retry();
    });
    terminal.onResize(({ cols, rows }) => sessionId && api.resize(sessionId, cols, rows));

    note = (text) => terminal.write(`\r\n\x1b[90m${text}\x1b[0m\r\n`);
    const fail = (text) => {
      note(`${text} Press Enter to reconnect.`);
      closed = true;
      onstate('closed');
    };

    function onMessage(event, flow) {
      if (disposed) return;
      if (event.kind === 'output') {
        const bytes = decodeBase64(event.data);
        // Called once xterm has processed the bytes, which lets more be read.
        terminal.write(bytes, () => flow.consumed(bytes.length));
      } else {
        sessionId = null;
        fail(event.exit_code == null ? 'Connection closed.' : `Session ended with code ${event.exit_code}.`);
      }
    }

    async function connect(trust = null) {
      const { cols, rows } = terminal;
      // The session can end before the call that reports it open has returned.
      let ended = false;
      const flow = acknowledger();
      const result = await api.connect(host.id, cols, rows, trust, (event) => {
        ended ||= event.kind === 'closed';
        onMessage(event, flow);
      });
      if (disposed) {
        if (result.status === 'ok') api.close(result.session_id);
        return;
      }
      if (result.status === 'ok') {
        if (ended) return;
        sessionId = result.session_id;
        const id = sessionId;
        // A lost acknowledgement is covered by the next, or by the app's own timeout.
        flow.attach((consumed) => api.ack(id, consumed).catch(() => {}));
        onstate('open');
        api.resize(sessionId, terminal.cols, terminal.rows);
        if (active) terminal.focus();
      } else if (result.status === 'unknown_host') {
        const trusted = await confirm(
          `First connection to ${host.address}`,
          `Check that this fingerprint belongs to your server:\n${result.fingerprint}`,
          'Trust and connect',
          false,
        );
        if (trusted && !disposed) await connect(result.fingerprint);
        else fail('Not connected: the host key was not trusted.');
      } else {
        const replace = await confirm(
          'The host key has changed',
          `This happens after a server is rebuilt, or when someone is intercepting the connection. Saved: ${result.expected}  Now: ${result.actual}`,
          'Forget the old key',
        );
        if (replace && !disposed) {
          await api.forgetHostKey(host.id);
          await connect();
        } else fail('Not connected: the host key does not match.');
      }
    }

    function start() {
      closed = false;
      note(`Connecting to ${host.username ? `${host.username}@` : ''}${host.address}…`);
      connect().catch((e) => !disposed && fail(String(e)));
    }
    retry = () => {
      if (!closed || disposed) return;
      onstate('connecting');
      start();
    };
    start();

    // Hidden tabs are left alone: each one fits when it is activated.
    const observer = new ResizeObserver(() => active && element.clientWidth && fit.fit());
    observer.observe(element);

    return () => {
      disposed = true;
      observer.disconnect();
      if (sessionId) api.close(sessionId);
      terminal.dispose();
    };
  }

  $effect(() => untrack(start));

  $effect(() => {
    if (active) requestAnimationFrame(() => { fit.fit(); terminal.focus(); });
  });
</script>

<div class={['terminal', { hidden: !active }]} bind:this={element} {@attach contextMenu(menuItems)}></div>

<style>
  .terminal { position: absolute; inset: 8px 4px 4px 12px; }
  .hidden { visibility: hidden; }
</style>
