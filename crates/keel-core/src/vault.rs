//! The vault file. A random data key encrypts the contents; that key is stored
//! twice, wrapped by the master password and by the recovery key.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, Key, Sealed};
use crate::{Data, Error, Result, SCHEMA};

const VERSION: u32 = 1;
/// For new or changed passwords. Existing vaults open with whatever they have.
const MIN_PASSWORD: usize = 12;
/// The best known passwords that are long enough, compared ignoring case.
const COMMON_PASSWORDS: &[&str] = &[
    "123456123456",
    "123456789012",
    "1234567890123",
    "123456789abc",
    "1q2w3e4r5t6y",
    "abcdefghijkl",
    "abc123abc123",
    "administrator",
    "changeme1234",
    "iloveyou1234",
    "letmeinletmein",
    "password1234",
    "password12345",
    "password123456",
    "password123!",
    "passwordpassword",
    "qwerty123456",
    "qwertyqwerty",
    "qwertyuiop12",
    "qwertyuiop123",
    "welcome12345",
];

/// The unencrypted part of a vault: the data key, locked two ways.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Header {
    version: u32,
    salt: String,
    password_slot: Sealed,
    recovery_slot: Sealed,
}

#[derive(Serialize, Deserialize)]
struct File {
    #[serde(flatten)]
    header: Header,
    body: Sealed,
}

/// A copy of a vault held elsewhere, decrypted.
pub struct Remote {
    pub header: Header,
    pub data: Data,
    key: Key,
}

pub struct Vault {
    path: PathBuf,
    header: Header,
    key: Key,
    data: Data,
}

impl Vault {
    /// Creates a new vault and returns it with the recovery key, which is shown
    /// once and never stored in readable form.
    pub fn create(path: &Path, password: &str) -> Result<(Self, String)> {
        if path.exists() {
            return Err(Error::AlreadyExists);
        }
        check_password(password)?;
        let salt = crypto::random::<16>();
        let key: Key = Zeroizing::new(crypto::random::<32>());
        let recovery = crypto::new_recovery_key();
        let header = Header {
            version: VERSION,
            salt: BASE64.encode(&salt),
            password_slot: crypto::seal(&crypto::derive(password, &salt)?, key.as_ref())?,
            recovery_slot: crypto::seal(&crypto::derive(&recovery, &salt)?, key.as_ref())?,
        };
        let mut vault = Self {
            path: path.into(),
            header,
            key,
            data: Data::default(),
        };
        vault.data.migrate();
        vault.write(&vault.data)?;
        Ok((vault, recovery))
    }

    pub fn open(path: &Path, password: &str) -> Result<Self> {
        let file = read(path)?;
        let salt = crypto::decode(&file.header.salt)?;
        let key = unwrap_key(&crypto::derive(password, &salt)?, &file.header.password_slot)?;
        Self::load(path, file, key)
    }

    /// Unlocks with the recovery key and sets a new master password.
    pub fn recover(path: &Path, recovery: &str, new_password: &str) -> Result<Self> {
        check_password(new_password)?;
        let file = read(path)?;
        let salt = crypto::decode(&file.header.salt)?;
        let secret = crypto::normalise_recovery_key(recovery);
        let key = unwrap_key(&crypto::derive(&secret, &salt)?, &file.header.recovery_slot)?;
        let mut vault = Self::load(path, file, key)?;
        vault.header.password_slot = crypto::seal(&crypto::derive(new_password, &salt)?, vault.key.as_ref())?;
        vault.write(&vault.data)?;
        Ok(vault)
    }

    pub fn data(&self) -> &Data {
        &self.data
    }

    /// Applies a change and saves it. Nothing changes if the result is invalid
    /// or cannot be written.
    pub fn update<T>(&mut self, change: impl FnOnce(&mut Data) -> Result<T>) -> Result<T> {
        let mut next = self.data.clone();
        let out = change(&mut next)?;
        next.seal_departures(&self.data);
        next.validate()?;
        self.write(&next)?;
        self.data = next;
        Ok(out)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The vault exactly as stored: safe to hand to a server, which cannot read it.
    pub fn export(&self) -> Result<String> {
        self.encode(&self.data)
    }

    /// Opens another copy that uses this vault's data key.
    pub fn read_copy(&self, text: &str) -> Result<Remote> {
        remote(parse(text.as_bytes())?, self.key.clone())
    }

    /// Opens a copy with its master password, when it may have a different key.
    pub fn read_copy_with_password(text: &str, password: &str) -> Result<Remote> {
        let file = parse(text.as_bytes())?;
        let salt = crypto::decode(&file.header.salt)?;
        let key = unwrap_key(&crypto::derive(password, &salt)?, &file.header.password_slot)?;
        remote(file, key)
    }

    /// Creates the local vault from a copy held elsewhere.
    pub fn restore(path: &Path, text: &str, password: &str) -> Result<Self> {
        if path.exists() {
            return Err(Error::AlreadyExists);
        }
        let copy = Self::read_copy_with_password(text, password)?;
        let vault = Self {
            path: path.into(),
            header: copy.header,
            key: copy.key,
            data: copy.data,
        };
        vault.write(&vault.data)?;
        Ok(vault)
    }

    /// Takes on the key and master password of another copy, with new contents.
    pub fn adopt(&mut self, copy: &Remote, mut data: Data) -> Result<()> {
        data.seal_departures(&self.data);
        data.validate()?;
        let next = Self {
            path: self.path.clone(),
            header: copy.header.clone(),
            key: copy.key.clone(),
            data,
        };
        next.write(&next.data)?;
        *self = next;
        Ok(())
    }

    /// Saves contents and header that came out of a merge.
    pub fn replace(&mut self, header: Header, mut data: Data) -> Result<()> {
        // A device without this rule may have made the change being merged in.
        data.seal_departures(&self.data);
        data.validate()?;
        let previous = std::mem::replace(&mut self.header, header);
        if let Err(error) = self.write(&data) {
            self.header = previous;
            return Err(error);
        }
        self.data = data;
        Ok(())
    }

    /// Encrypts other local state, such as the sync settings, with the data key.
    pub fn seal_local(&self, plain: &[u8]) -> Result<String> {
        serde_json::to_string(&crypto::seal(&self.key, plain)?).map_err(|_| Error::Corrupt)
    }

    pub fn open_local(&self, text: &str) -> Result<Zeroizing<Vec<u8>>> {
        let sealed: Sealed = serde_json::from_str(text).map_err(|_| Error::Corrupt)?;
        crypto::open(&self.key, &sealed)
    }

    fn load(path: &Path, file: File, key: Key) -> Result<Self> {
        let plain = crypto::open(&key, &file.body).map_err(|_| Error::Corrupt)?;
        let mut data = decode_data(&plain)?;
        data.migrate();
        Ok(Self {
            path: path.into(),
            header: file.header,
            key,
            data,
        })
    }

    fn encode(&self, data: &Data) -> Result<String> {
        let plain = Zeroizing::new(serde_json::to_vec(data).map_err(|_| Error::Corrupt)?);
        let file = File {
            header: self.header.clone(),
            body: crypto::seal(&self.key, &plain)?,
        };
        serde_json::to_string(&file).map_err(|_| Error::Corrupt)
    }

    fn write(&self, data: &Data) -> Result<()> {
        let bytes = self.encode(data)?;
        write_private(&self.path, bytes.as_bytes())
    }
}

/// Replaces a file that only its owner may read.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    // Write beside the target and rename, so a crash cannot truncate the vault.
    let tmp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options.open(&tmp)?;
    handle.write_all(bytes)?;
    handle.sync_all()?;
    drop(handle);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn check_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(Error::Invalid(format!("use at least {MIN_PASSWORD} characters")));
    }
    let lower = Zeroizing::new(password.to_lowercase());
    let first = lower.chars().next();
    let repeated = lower.chars().all(|c| first == Some(c));
    if repeated || COMMON_PASSWORDS.contains(&lower.as_str()) {
        return Err(Error::Invalid("that password is too easy to guess".into()));
    }
    Ok(())
}

fn read(path: &Path) -> Result<File> {
    parse(&fs::read(path)?)
}

fn parse(bytes: &[u8]) -> Result<File> {
    let file: File = serde_json::from_slice(bytes).map_err(|_| Error::Corrupt)?;
    if file.header.version > VERSION {
        return Err(Error::Newer);
    }
    if file.header.version != VERSION {
        return Err(Error::Corrupt);
    }
    Ok(file)
}

fn remote(file: File, key: Key) -> Result<Remote> {
    let plain = crypto::open(&key, &file.body)?;
    let mut data = decode_data(&plain)?;
    data.migrate();
    Ok(Remote {
        header: file.header,
        data,
        key,
    })
}

/// Reads decrypted contents. A newer format is refused, since saving or merging
/// it would silently drop what this build cannot read.
pub(crate) fn decode_data(plain: &[u8]) -> Result<Data> {
    #[derive(Deserialize)]
    struct Version {
        #[serde(default)]
        schema: u32,
    }
    // Checked first: newer contents may not parse as ours at all.
    let version: Version = serde_json::from_slice(plain).map_err(|_| Error::Corrupt)?;
    if version.schema > SCHEMA {
        return Err(Error::Newer);
    }
    serde_json::from_slice(plain).map_err(|_| Error::Corrupt)
}

fn unwrap_key(wrapping: &Key, slot: &Sealed) -> Result<Key> {
    let plain = crypto::open(wrapping, slot)?;
    let bytes: [u8; 32] = plain.as_slice().try_into().map_err(|_| Error::Corrupt)?;
    Ok(Zeroizing::new(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Auth, Folder, Host, Project, new_id};

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("keel-test-{}.json", new_id()))
    }

    fn host(project: &str, folder: Option<&str>) -> Host {
        Host {
            id: new_id(),
            project_id: project.into(),
            folder_id: folder.map(Into::into),
            label: "box".into(),
            address: "10.0.0.1".into(),
            port: None,
            username: "me".into(),
            mosh: None,
            tmux: None,
            auth: Auth::Password {
                password: "s3cret-value".into(),
            },
        }
    }

    #[test]
    fn round_trip_is_encrypted_and_recoverable() {
        let path = temp();
        let (mut vault, recovery) = Vault::create(&path, "correct horse").unwrap();
        vault
            .update(|d| {
                d.upsert_project(Project {
                    id: "p".into(),
                    name: "Home".into(),
                });
                d.upsert_host(host("p", None));
                Ok(())
            })
            .unwrap();

        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("s3cret-value") && !on_disk.contains("10.0.0.1"));
        assert!(matches!(Vault::open(&path, "wrong password"), Err(Error::WrongSecret)));
        assert_eq!(Vault::open(&path, "correct horse").unwrap().data().hosts.len(), 1);

        let typed = recovery.to_lowercase().replace('-', " ");
        Vault::recover(&path, &typed, "battery staple").unwrap();
        assert!(Vault::open(&path, "correct horse").is_err());
        assert_eq!(Vault::open(&path, "battery staple").unwrap().data().hosts.len(), 1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn new_passwords_must_be_long_and_not_common() {
        let path = temp();
        for bad in ["elevenchars", "Password1234", "aaaaaaaaaaaa"] {
            assert!(matches!(Vault::create(&path, bad), Err(Error::Invalid(_))), "{bad}");
        }
        let (_, recovery) = Vault::create(&path, "twelve chars").unwrap();
        for bad in ["elevenchars", "passwordpassword"] {
            assert!(
                matches!(Vault::recover(&path, &recovery, bad), Err(Error::Invalid(_))),
                "{bad}"
            );
        }
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_vault_with_a_shorter_password_still_opens() {
        let path = temp();
        let (mut vault, _) = Vault::create(&path, "correct horse").unwrap();
        // As an earlier build allowed.
        let salt = crypto::decode(&vault.header.salt).unwrap();
        vault.header.password_slot =
            crypto::seal(&crypto::derive("ten chars!", &salt).unwrap(), vault.key.as_ref()).unwrap();
        vault.write(&vault.data).unwrap();
        assert!(Vault::open(&path, "ten chars!").is_ok());
        assert!(Vault::read_copy_with_password(&vault.export().unwrap(), "ten chars!").is_ok());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_vault_from_a_newer_version_is_refused_and_left_alone() {
        let path = temp();
        let (mut vault, recovery) = Vault::create(&path, "correct horse").unwrap();
        vault.data.schema = SCHEMA + 1;
        vault.write(&vault.data).unwrap();
        let stored = fs::read(&path).unwrap();
        assert!(matches!(Vault::open(&path, "correct horse"), Err(Error::Newer)));
        assert!(matches!(
            Vault::recover(&path, &recovery, "battery staple"),
            Err(Error::Newer)
        ));
        assert!(matches!(vault.read_copy(&vault.export().unwrap()), Err(Error::Newer)));
        assert_eq!(fs::read(&path).unwrap(), stored);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn hosts_and_groups_can_be_moved_and_reordered() {
        let path = temp();
        let (mut vault, _) = Vault::create(&path, "correct horse").unwrap();
        let folder = |id: &str| Folder {
            id: id.into(),
            project_id: "p".into(),
            parent_id: None,
            name: id.into(),
            ..Default::default()
        };
        let named = |id: &str| Host {
            id: id.into(),
            ..host("p", None)
        };
        vault
            .update(|d| {
                d.upsert_project(Project {
                    id: "p".into(),
                    name: "Home".into(),
                });
                d.upsert_folder(folder("a"));
                d.upsert_folder(folder("b"));
                d.upsert_host(named("one"));
                d.upsert_host(named("two"));
                Ok(())
            })
            .unwrap();

        vault.update(|d| d.move_host("two", None, Some("one"))).unwrap();
        assert_eq!(vault.data().hosts[0].id, "two");
        vault.update(|d| d.move_host("two", Some("a".into()), None)).unwrap();
        assert_eq!(vault.data().hosts[1].folder_id.as_deref(), Some("a"));
        vault.update(|d| d.move_folder("b", None, Some("a"))).unwrap();
        assert_eq!(vault.data().folders[0].id, "b");

        // A group cannot be moved inside itself, and a failed move changes nothing.
        vault.update(|d| d.move_folder("b", Some("a".into()), None)).unwrap();
        assert!(vault.update(|d| d.move_folder("a", Some("b".into()), None)).is_err());
        assert!(vault.update(|d| d.move_host("gone", None, None)).is_err());
        assert_eq!(vault.data().folders.len(), 2);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn hosts_inherit_group_defaults_and_can_override_them() {
        let mut data = Data::default();
        data.folders.push(Folder {
            id: "outer".into(),
            username: "ubuntu".into(),
            port: Some(2200),
            auth: Some(Auth::Key { key_id: "k".into() }),
            ..Default::default()
        });
        data.folders.push(Folder {
            id: "inner".into(),
            parent_id: Some("outer".into()),
            username: "admin".into(),
            tmux: Some(true),
            ..Default::default()
        });

        let inherited = data.effective(&Host {
            username: String::new(),
            auth: Auth::Inherit,
            ..host("p", Some("inner"))
        });
        assert_eq!((inherited.username.as_str(), inherited.port), ("admin", Some(2200)));
        assert!(matches!(inherited.auth, Auth::Key { .. }));
        assert!(inherited.tmux && !inherited.mosh);

        let overridden = data.effective(&Host {
            tmux: Some(false),
            port: Some(22),
            auth: Auth::Auto,
            ..host("p", Some("inner"))
        });
        assert_eq!((overridden.username.as_str(), overridden.port), ("me", Some(22)));
        assert!(matches!(overridden.auth, Auth::Auto) && !overridden.tmux);
    }

    #[test]
    fn older_vaults_treat_defaults_as_unset() {
        let mut data = Data::default();
        data.hosts.push(Host {
            port: Some(22),
            auth: Auth::Auto,
            ..host("p", None)
        });
        data.migrate();
        assert!(data.hosts[0].port.is_none() && matches!(data.hosts[0].auth, Auth::Inherit));
    }

    #[test]
    fn invalid_changes_are_rejected_and_folder_delete_keeps_hosts() {
        let path = temp();
        let (mut vault, _) = Vault::create(&path, "correct horse").unwrap();
        assert!(
            vault
                .update(|d| {
                    d.upsert_host(host("missing", None));
                    Ok(())
                })
                .is_err()
        );
        assert!(vault.data().hosts.is_empty());

        let folder = |id: &str, parent: Option<&str>| Folder {
            id: id.into(),
            project_id: "p".into(),
            parent_id: parent.map(Into::into),
            name: id.into(),
            ..Default::default()
        };
        vault
            .update(|d| {
                d.upsert_project(Project {
                    id: "p".into(),
                    name: "Home".into(),
                });
                d.upsert_folder(folder("a", None));
                d.upsert_folder(folder("b", Some("a")));
                d.upsert_host(host("p", Some("b")));
                Ok(())
            })
            .unwrap();
        assert!(
            vault
                .update(|d| {
                    d.upsert_folder(folder("a", Some("b")));
                    Ok(())
                })
                .is_err()
        );

        vault
            .update(|d| {
                d.delete_folder("b");
                Ok(())
            })
            .unwrap();
        assert_eq!(vault.data().hosts[0].folder_id.as_deref(), Some("a"));
        fs::remove_file(path).unwrap();
    }
}
