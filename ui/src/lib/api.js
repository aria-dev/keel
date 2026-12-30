import { Channel, invoke } from '@tauri-apps/api/core';

/** Optional preconfigured sync server URL; leave unset for standalone mode. */
export const DEFAULT_SERVER = import.meta.env.VITE_KEEL_SERVER || '';

export const api = {
  status: () => invoke('vault_status'),
  create: (password) => invoke('vault_create', { password }),
  unlock: (password) => invoke('vault_unlock', { password }),
  recover: (recovery, password) => invoke('vault_recover', { recovery, password }),
  lock: (keepSessions) => invoke('vault_lock', { keepSessions }),
  tree: () => invoke('get_tree'),
  saveProject: (id, name) => invoke('save_project', { id, name }),
  deleteProject: (id) => invoke('delete_project', { id }),
  saveFolder: (folder) => invoke('save_folder', { folder }),
  deleteFolder: (id) => invoke('delete_folder', { id }),
  saveHost: (host) => invoke('save_host', { host }),
  deleteHost: (id) => invoke('delete_host', { id }),
  importSshConfig: (projectId) => invoke('import_ssh_config', { projectId }),
  moveHost: (id, folderId, before) => invoke('move_host', { id, folderId, before }),
  moveFolder: (id, parentId, before) => invoke('move_folder', { id, parentId, before }),
  saveSnippet: (id, name, command) => invoke('save_snippet', { id, name, command }),
  deleteSnippet: (id) => invoke('delete_snippet', { id }),
  generateKey: (name) => invoke('generate_key', { name }),
  importKey: (name, privateKey, passphrase) => invoke('import_key', { name, privateKey, passphrase }),
  deleteKey: (id) => invoke('delete_key', { id }),
  forgetHostKey: (hostId) => invoke('forget_host_key', { hostId }),
  connect: (hostId, cols, rows, trust, onMessage) => {
    const onEvent = new Channel();
    onEvent.onmessage = onMessage;
    return invoke('ssh_connect', { hostId, cols, rows, trust, onEvent });
  },
  write: (sessionId, data) => invoke('ssh_write', { sessionId, data }),
  ack: (sessionId, consumed) => invoke('ssh_ack', { sessionId, consumed }),
  resize: (sessionId, cols, rows) => invoke('ssh_resize', { sessionId, cols, rows }),
  close: (sessionId) => invoke('ssh_close', { sessionId }),
  syncStatus: () => invoke('sync_status'),
  syncConnect: (server, token, password, recordActivity) =>
    invoke('sync_connect', { server, token, password, recordActivity }),
  accessApply: (retry) => invoke('access_apply', { retry }),
  accessPreview: (kind, root) => invoke('access_preview', { kind, root }),
  shareInvite: (kind, root, email) => invoke('share_invite', { kind, root, email }),
  shareRedeem: (code) => invoke('share_redeem', { code }),
  shareCodes: () => invoke('share_codes'),
  shareCodeCancel: (id) => invoke('share_code_cancel', { id }),
  shareReset: (share, item) => invoke('share_reset', { share, item }),
  shareAllow: (host, address, port) => invoke('share_allow', { host, address, port }),
  shareMembers: (share) => invoke('share_members', { share }),
  shareRemove: (share, member) => invoke('share_remove', { share, member }),
  shareLeave: (share) => invoke('share_leave', { share }),
  shareAccept: (share, revision) => invoke('share_accept', { share, revision }),
  shareDecline: (share) => invoke('share_decline', { share }),
  syncSignIn: (server) => invoke('sync_sign_in', { server }),
  syncSignInCancel: () => invoke('sync_sign_in_cancel'),
  syncHasVault: (server, token) => invoke('sync_has_vault', { server, token }),
  syncSignOut: (discard) => invoke('sync_sign_out', { discard }),
  syncNow: () => invoke('sync_now'),
  syncDisconnect: () => invoke('sync_disconnect'),
  syncRestore: (server, token, password) => invoke('sync_restore', { server, token, password }),
  syncAccount: () => invoke('sync_account'),
  syncEraseServer: (server, token) => invoke('sync_erase_server', { server, token }),
  eraseDevice: () => invoke('erase_device'),
};
