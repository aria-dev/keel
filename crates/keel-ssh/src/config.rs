//! The user's OpenSSH configuration. Desktop only: phones have neither the
//! files nor the `ssh` program.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What OpenSSH would use to reach a host.
#[derive(Debug, Default, PartialEq)]
pub struct Resolved {
    pub hostname: String,
    pub user: String,
    pub port: u16,
    pub identity_files: Vec<PathBuf>,
    pub identities_only: bool,
    /// Set when the host is reached through a jump host or proxy command.
    pub proxied: bool,
}

/// Asks OpenSSH itself (`ssh -G`), so `Include`, `Match` and wildcards behave
/// exactly as in the terminal. Returns `None` if `ssh` is unavailable.
pub fn resolve(host: &str, user: Option<&str>) -> Option<Resolved> {
    // A leading dash would be read as an option.
    if host.starts_with('-') {
        return None;
    }
    let mut command = Command::new("ssh");
    command.arg("-G");
    if let Some(user) = user {
        command.args(["-l", user]);
    }
    command.args(["--", host]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command.output().ok().filter(|o| o.status.success())?;
    Some(parse(&String::from_utf8_lossy(&output.stdout), &home()?))
}

fn parse(text: &str, home: &Path) -> Resolved {
    let mut resolved = Resolved::default();
    for (key, value) in text.lines().filter_map(|line| line.split_once(' ')) {
        match key {
            "hostname" => resolved.hostname = value.into(),
            "user" => resolved.user = value.into(),
            "port" => resolved.port = value.parse().unwrap_or(22),
            "identityfile" => resolved.identity_files.push(expand(value, home)),
            "identitiesonly" => resolved.identities_only = value == "yes",
            "proxyjump" | "proxycommand" if value != "none" => resolved.proxied = true,
            _ => {}
        }
    }
    resolved
}

/// The host names declared in `~/.ssh/config`, including included files.
pub fn aliases() -> Vec<String> {
    let Some(dir) = home().map(|home| home.join(".ssh")) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    collect(&dir.join("config"), &dir, &mut found, 0);
    let mut seen = HashSet::new();
    found.retain(|alias| seen.insert(alias.clone()));
    found
}

fn collect(file: &Path, ssh_dir: &Path, found: &mut Vec<String>, depth: u8) {
    let Ok(text) = fs::read_to_string(file) else { return };
    for line in text.lines() {
        let line = line.trim();
        let Some((keyword, rest)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let values = rest
            .split(|c: char| c.is_whitespace() || c == '=')
            .map(|v| v.trim_matches('"'))
            .filter(|v| !v.is_empty())
            .take_while(|v| !v.starts_with('#'));
        if keyword.eq_ignore_ascii_case("host") {
            // Patterns describe groups of hosts, not places to connect to.
            found.extend(values.filter(|v| !v.contains(['*', '?', '!'])).map(String::from));
        } else if keyword.eq_ignore_ascii_case("include") && depth < 8 {
            for pattern in values {
                let base = ssh_dir.parent().unwrap_or(ssh_dir);
                let path = ssh_dir.join(expand(pattern, base));
                for included in matching(&path) {
                    collect(&included, ssh_dir, found, depth + 1);
                }
            }
        }
    }
}

/// Expands a single `*` in the file name, which covers `Include config.d/*`.
fn matching(path: &Path) -> Vec<PathBuf> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let Some((prefix, suffix)) = name.split_once('*') else {
        return vec![path.to_path_buf()];
    };
    let Some(Ok(entries)) = path.parent().map(fs::read_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !n.starts_with('.') && n.starts_with(prefix) && n.ends_with(suffix))
        })
        .collect();
    files.sort();
    files
}

fn expand(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix("~/").or_else(|| path.strip_prefix("%d/")) {
        Some(rest) => home.join(rest),
        None => path.into(),
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ssh_output() {
        let text = "user ubuntu\nhostname 1.2.3.4\nport 2200\nidentityfile ~/.ssh/a.pem\nproxycommand none\n";
        let resolved = parse(text, Path::new("/home/me"));
        assert_eq!(resolved.hostname, "1.2.3.4");
        assert_eq!((resolved.user.as_str(), resolved.port), ("ubuntu", 2200));
        assert_eq!(resolved.identity_files, [PathBuf::from("/home/me/.ssh/a.pem")]);
        assert!(!resolved.proxied);
        assert!(parse("proxyjump bastion\n", Path::new("/")).proxied);
    }

    #[test]
    fn lists_hosts_across_included_files() {
        let dir = std::env::temp_dir().join(format!("keel-ssh-config-{}", std::process::id()));
        fs::create_dir_all(dir.join("conf.d")).unwrap();
        fs::write(
            dir.join("config"),
            "Include conf.d/*\nHost a b # note\n  User x\nHost *.lan !c\n",
        )
        .unwrap();
        fs::write(dir.join("conf.d/one"), "host=d\n").unwrap();
        let mut found = Vec::new();
        collect(&dir.join("config"), &dir, &mut found, 0);
        assert_eq!(found, ["d", "a", "b"]);
        fs::remove_dir_all(dir).unwrap();
    }
}
