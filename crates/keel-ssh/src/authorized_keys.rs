//! Shell commands that put one key into `~/.ssh/authorized_keys` and take it
//! out again. A line is tagged `keel:<email>`, and only tagged lines are ever
//! removed. The file is backed up beside itself and replaced in one step.

/// Exit status when the key is still there on a line Keel did not add.
pub const ADDED_BY_HAND: u32 = 3;

/// Both are written into a shell command, so anything unexpected is refused.
fn safe(key: &str, email: &str) -> bool {
    let body = key.strip_prefix("ssh-ed25519 ").unwrap_or_default();
    !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && !email.is_empty()
        && email
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-@".contains(&b))
}

/// Run by `sh` whatever the account's own shell is, so no single quotes inside.
fn wrap(key: &str, email: &str, script: &str) -> Option<String> {
    let start = "set -e\numask 077\nd=\"$HOME/.ssh\"\nf=\"$d/authorized_keys\"";
    safe(key, email).then(|| format!("exec sh -c 'k=\"{key}\"\nline=\"{key} keel:{email}\"\n{start}\n{script}'"))
}

/// Copies the file, keeping its mode, for `edit` to rewrite before it is moved
/// into place.
const BEGIN: &str = "[ ! -L \"$f\" ] || f=$(readlink -f \"$f\")
t=$(mktemp \"$f.XXXXXX\")
trap \"rm -f \\\"$t\\\"\" EXIT
cp -p \"$f\" \"$t\"
cp -p \"$f\" \"$f.keel-backup\"";

pub fn add(key: &str, email: &str) -> Option<String> {
    let script = format!(
        "mkdir -p \"$d\"
[ -e \"$f\" ] || : > \"$f\"
if grep -qF \"$k\" \"$f\"; then exit 0; fi
{BEGIN}
[ -z \"$(tail -c1 \"$t\")\" ] || echo >> \"$t\"
echo \"$line\" >> \"$t\"
mv \"$t\" \"$f\""
    );
    wrap(key, email, &script)
}

pub fn remove(key: &str, email: &str) -> Option<String> {
    let script = format!(
        "[ -e \"$f\" ] || exit 0
if grep -qF \"$k keel:\" \"$f\"; then
{BEGIN}
grep -vF \"$k keel:\" \"$f\" > \"$t\" || [ $? = 1 ]
mv \"$t\" \"$f\"
fi
if grep -qF \"$k\" \"$f\"; then exit {ADDED_BY_HAND}; fi"
    );
    wrap(key, email, &script)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3+/=";

    #[test]
    fn only_a_plain_key_and_address_reach_the_shell() {
        for (key, email) in [
            ("ssh-ed25519 AAAA\"; rm -rf /", "a@b.c"),
            ("ssh-rsa AAAA", "a@b.c"),
            (KEY, "a'@b.c"),
            (KEY, "$(id)@b.c"),
            (KEY, ""),
        ] {
            assert!(
                add(key, email).is_none() && remove(key, email).is_none(),
                "{key} {email}"
            );
        }
    }

    /// Against a real shell, where there is one.
    #[test]
    fn a_line_is_added_once_and_only_ours_is_removed() {
        let home = std::env::temp_dir().join(format!("keel-keys-{}", std::process::id()));
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let file = home.join(".ssh/authorized_keys");
        // No newline at the end, as hand-edited files often have.
        std::fs::write(&file, "ssh-rsa OWNER me").unwrap();
        let run = |command: String| {
            Command::new("sh")
                .args(["-c", &command])
                .env("HOME", home.to_string_lossy().replace('\\', "/"))
                .status()
                .map(|s| s.code())
        };
        let Ok(added) = run(add(KEY, "ben@example.com").unwrap()) else {
            return;
        };
        assert_eq!(added, Some(0));
        assert_eq!(run(add(KEY, "ben@example.com").unwrap()).unwrap(), Some(0));
        let read = || std::fs::read_to_string(&file).unwrap();
        assert_eq!(read(), format!("ssh-rsa OWNER me\n{KEY} keel:ben@example.com\n"));
        assert_eq!(run(remove(KEY, "ben@example.com").unwrap()).unwrap(), Some(0));
        assert_eq!(read(), "ssh-rsa OWNER me\n");

        // Ours is the only line: an empty result is not a failure.
        std::fs::write(&file, format!("{KEY} keel:ben@example.com\n")).unwrap();
        assert_eq!(run(remove(KEY, "ben@example.com").unwrap()).unwrap(), Some(0));
        assert_eq!(read(), "");

        std::fs::write(&file, format!("{KEY} put-here-by-hand\n")).unwrap();
        let left = run(remove(KEY, "ben@example.com").unwrap()).unwrap();
        assert_eq!(left, Some(ADDED_BY_HAND as i32));
        assert_eq!(read(), format!("{KEY} put-here-by-hand\n"));
        std::fs::remove_dir_all(&home).unwrap();
    }
}
