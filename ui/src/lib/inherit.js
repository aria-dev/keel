/**
 * The defaults the item `id` gets from a group and its parents. Mirrors `Data::effective` in the core:
 * sign-in details do not cross into something shared with us.
 */
export function inherited(folders, folderId, shares = [], id) {
  const result = { username: '', port: null, auth: null, mosh: null, tmux: null };
  const find = (id) => folders.find((f) => f.id === id);
  const received = (root) => shares.some((s) => !s.mine && s.root === root);
  let sealed = received(id);
  for (let f = find(folderId); f; f = find(f.parent_id)) {
    result.username ||= f.username;
    result.port ??= f.port;
    result.mosh ??= f.mosh;
    result.tmux ??= f.tmux;
    if (!sealed && !result.auth && f.auth_kind !== 'inherit') {
      result.auth = { kind: f.auth_kind, key_id: f.key_id, from: f.name };
    }
    sealed ||= received(f.id);
  }
  return result;
}
