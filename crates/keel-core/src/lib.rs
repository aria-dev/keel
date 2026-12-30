//! Data model and encrypted storage. No networking, no UI.

mod access;
mod crypto;
mod merge;
mod model;
mod share;
mod trust;
mod vault;

pub use access::{Change, Grant, MemberKey};
pub use merge::{Merged, align_projects, merge};
pub use model::{Auth, Data, Effective, Folder, Host, KnownHost, Project, SCHEMA, Snippet, SshKey, new_id};
pub use share::{Endpoint, Identity, Link, Root, fingerprint};
pub use trust::{CODE_LIFETIME, Code, Contact, Offer, Parcel};
pub use vault::{Header, Remote, Vault, write_private};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong password or recovery key")]
    WrongSecret,
    #[error("the vault file is damaged")]
    Corrupt,
    #[error("it is not signed by the key you trusted for them")]
    Unsigned,
    #[error("this was saved by a newer version of Keel; update the app to open it")]
    Newer,
    #[error("a vault already exists")]
    AlreadyExists,
    #[error("{0}")]
    Invalid(String),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
