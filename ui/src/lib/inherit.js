/** The defaults a host gets from a group and its parents. Mirrors `Data::effective` in the core. */
export function inherited(folders, folderId) {
  const result = { username: '', port: null, auth: null, mosh: null, tmux: null };
  const find = (id) => folders.find((f) => f.id === id);
  for (let f = find(folderId); f; f = find(f.parent_id)) {
    result.username ||= f.username;
    result.port ??= f.port;
    result.mosh ??= f.mosh;
    result.tmux ??= f.tmux;
    if (!result.auth && f.auth_kind !== 'inherit') {
      result.auth = { kind: f.auth_kind, key_id: f.key_id, from: f.name };
    }
  }
  return result;
}
