//! Knowing who a share is from, without taking the sync server's word for it.
//!
//! The owner makes a short one-time code and sends it outside Keel. From it
//! both sides derive an ID and a key. The server holds, under the ID, a parcel
//! sealed with the key: the owner's public keys and the share's key. Whoever
//! enters the code opens it, and leaves a proof of their own keys made with
//! the same code. The server never sees the code, so it can neither read the
//! parcel nor forge either side.

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, Key, Sealed};
use crate::share::{Identity, Link, bytes32, seal_key};
use crate::{Data, Error, Result};

/// How long a code can be used. The server enforces the same.
pub const CODE_LIFETIME: u64 = 7 * 24 * 60 * 60;
/// Without I, L, O and U, which are mistaken for others.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 125 bits: too many to guess, even by the server holding the parcel.
const LENGTH: usize = 25;

/// Someone whose keys were confirmed with a code.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Contact {
    /// Lowercase.
    pub email: String,
    pub account: String,
    /// What a share's key is sealed to.
    pub encryption: String,
    /// What their shares are signed with.
    pub signing: String,
}

/// A code we made, kept to check the keys of whoever used it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Code {
    pub id: String,
    secret: String,
    /// Who it is for, lowercase.
    pub email: String,
    /// Seconds since 1970.
    pub expires: u64,
    pub share: String,
    /// The shared group or host.
    pub root: String,
}

impl Zeroize for Code {
    fn zeroize(&mut self) {
        self.secret.zeroize();
    }
}

impl Drop for Code {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Code {}

/// What the server keeps for the person invited, once opened.
#[derive(Serialize, Deserialize)]
pub struct Parcel {
    /// The owner's, lowercase.
    pub email: String,
    encryption: String,
    signing: String,
    pub share: String,
    key: String,
    pub expires: u64,
}

impl Drop for Parcel {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// What the person invited leaves for the owner.
#[derive(Serialize, Deserialize)]
struct Proof {
    encryption: String,
    signing: String,
    mac: String,
}

/// A code as entered.
pub struct Offer {
    secret: Zeroizing<String>,
}

fn keyed(secret: &str, message: &[u8]) -> Result<Hmac<Sha256>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| Error::Corrupt)?;
    mac.update(message);
    Ok(mac)
}

fn invite_id(secret: &str) -> Result<String> {
    let digest = keyed(secret, b"keel-invite-id")?.finalize().into_bytes();
    Ok(HEXLOWER.encode(&digest[..16]))
}

fn parcel_key(secret: &str) -> Result<Key> {
    let digest = keyed(secret, b"keel-invite-key")?.finalize().into_bytes();
    Ok(Zeroizing::new(digest.into()))
}

/// Ties a member's keys to this code, to the owner's keys and to the account.
fn proof_mac(
    secret: &str,
    (email, encryption, signing): (&str, &str, &str),
    account: &str,
    member: (&str, &str),
) -> Result<Hmac<Sha256>> {
    let fields = ["keel-proof-v1", email, encryption, signing, account, member.0, member.1];
    keyed(secret, &serde_json::to_vec(&fields).map_err(|_| Error::Corrupt)?)
}

impl Offer {
    /// Reads a code as typed or pasted: any case, with or without the dashes.
    pub fn read(code: &str) -> Result<Self> {
        let bad = || Error::Invalid("that is not an invite code; check it and try again".into());
        let mut secret = Zeroizing::new(String::new());
        for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
                return Err(bad());
            }
            secret.push(c);
        }
        if secret.len() != LENGTH {
            return Err(bad());
        }
        Ok(Self { secret })
    }

    /// Where the server keeps the parcel.
    pub fn id(&self) -> Result<String> {
        invite_id(&self.secret)
    }

    pub fn open(&self, parcel: &str) -> Result<Parcel> {
        let sealed: Sealed = serde_json::from_str(parcel).map_err(|_| Error::Corrupt)?;
        let plain = crypto::open(&parcel_key(&self.secret)?, &sealed)?;
        serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)
    }

    /// Our proof to the owner, as `account` on the server.
    pub fn proof(&self, parcel: &Parcel, identity: &Identity, account: &str) -> Result<String> {
        let (encryption, signing) = (identity.public_key()?, identity.signing_public()?);
        let owner = (
            parcel.email.as_str(),
            parcel.encryption.as_str(),
            parcel.signing.as_str(),
        );
        let mac = proof_mac(&self.secret, owner, account, (&encryption, &signing))?;
        let proof = Proof {
            mac: BASE64.encode(&mac.finalize().into_bytes()),
            encryption,
            signing,
        };
        serde_json::to_string(&proof).map_err(|_| Error::Corrupt)
    }
}

impl Parcel {
    /// The owner, as `account` on the server.
    pub fn owner(&self, account: &str) -> Contact {
        Contact {
            email: self.email.clone(),
            account: account.into(),
            encryption: self.encryption.clone(),
            signing: self.signing.clone(),
        }
    }

    /// The share's key, sealed to ourselves for our other devices.
    pub fn sealed_key(&self, identity: &Identity) -> Result<String> {
        seal_key(&self.key, &identity.public_key()?)
    }
}

impl Code {
    /// A new code for `email`, and the text to send. `now` is in seconds since 1970.
    pub fn new(email: &str, (share, root): (&str, &str), now: u64) -> Result<(Self, Zeroizing<String>)> {
        let random = Zeroizing::new(crypto::random::<LENGTH>());
        // 256 divides evenly by 32, so every character is as likely.
        let secret: Zeroizing<String> =
            Zeroizing::new(random.iter().map(|b| ALPHABET[usize::from(b % 32)] as char).collect());
        let mut text = Zeroizing::new(String::new());
        for (at, c) in secret.chars().enumerate() {
            if at > 0 && at % 5 == 0 {
                text.push('-');
            }
            text.push(c);
        }
        let code = Self {
            id: invite_id(&secret)?,
            secret: secret.to_string(),
            email: email.to_lowercase(),
            expires: now + CODE_LIFETIME,
            share: share.into(),
            root: root.into(),
        };
        Ok((code, text))
    }

    /// The parcel for the server to hold, from the owner of `link`.
    pub fn parcel(&self, identity: &Identity, own_email: &str, link: &Link) -> Result<String> {
        let parcel = Parcel {
            email: own_email.to_lowercase(),
            encryption: identity.public_key()?,
            signing: identity.signing_public()?,
            share: link.id.clone(),
            key: link.secret_text().into(),
            expires: self.expires,
        };
        let plain = Zeroizing::new(serde_json::to_vec(&parcel).map_err(|_| Error::Corrupt)?);
        serde_json::to_string(&crypto::seal(&parcel_key(&self.secret)?, &plain)?).map_err(|_| Error::Corrupt)
    }

    /// Who `proof`, left by `account`, shows they are. `None` if it was not
    /// made with this code by that account.
    pub fn accept(&self, identity: &Identity, own_email: &str, account: &str, proof: &str) -> Result<Option<Contact>> {
        let Ok(proof) = serde_json::from_str::<Proof>(proof) else {
            return Ok(None);
        };
        let (email, encryption, signing) = (
            own_email.to_lowercase(),
            identity.public_key()?,
            identity.signing_public()?,
        );
        let owner = (email.as_str(), encryption.as_str(), signing.as_str());
        let expected = proof_mac(&self.secret, owner, account, (&proof.encryption, &proof.signing))?;
        // Compares in constant time.
        if crypto::decode(&proof.mac).map_or(true, |mac| expected.verify_slice(&mac).is_err()) {
            return Ok(None);
        }
        Ok(Some(Contact {
            email: self.email.clone(),
            account: account.into(),
            encryption: proof.encryption,
            signing: proof.signing,
        }))
    }
}

impl Identity {
    fn signing_key(&self) -> Result<SigningKey> {
        let seed = self.signing_seed().ok_or(Error::Corrupt)?;
        Ok(SigningKey::from_bytes(&Zeroizing::new(bytes32(seed)?)))
    }

    pub fn signing_public(&self) -> Result<String> {
        Ok(BASE64.encode(self.signing_key()?.verifying_key().as_bytes()))
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<String> {
        Ok(BASE64.encode(&self.signing_key()?.sign(message).to_bytes()))
    }
}

#[derive(Serialize, Deserialize)]
struct SignedKey {
    key: String,
    signature: String,
}

/// Tied to the share and the account, so it cannot be passed off elsewhere.
fn key_message(share: &str, account: &str, key: &str) -> Vec<u8> {
    ["keel-ssh-key-v1", share, account, key].join("\0").into_bytes()
}

impl Identity {
    /// Our SSH public key, signed for the owner of `share`. `None` if we have
    /// no key yet.
    pub fn signed_ssh_key(&self, share: &str, account: &str) -> Result<Option<String>> {
        let Some(key) = self.ssh_public() else {
            return Ok(None);
        };
        let signed = SignedKey {
            signature: self.sign(&key_message(share, account, key))?,
            key: key.into(),
        };
        serde_json::to_string(&signed).map(Some).map_err(|_| Error::Corrupt)
    }
}

impl Contact {
    /// The SSH public key in `signed`, if this person signed it for `share`.
    /// The owner puts it on servers, so only a bare key is accepted: no options,
    /// comment or second line.
    pub fn ssh_key(&self, share: &str, signed: &str) -> Option<String> {
        let SignedKey { key, signature } = serde_json::from_str(signed).ok()?;
        let body = key.strip_prefix("ssh-ed25519 ")?;
        let bare = !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
        let message = key_message(share, &self.account, &key);
        (bare && verified(&self.signing, &message, &signature)).then_some(key)
    }
}

/// Whether `signature` over `message` was made by the holder of `signing`.
pub(crate) fn verified(signing: &str, message: &[u8], signature: &str) -> bool {
    let check = || -> Option<()> {
        let key = VerifyingKey::from_bytes(&bytes32(signing).ok()?).ok()?;
        let signature = Signature::from_slice(&crypto::decode(signature).ok()?).ok()?;
        key.verify_strict(message, &signature).ok()
    };
    check().is_some()
}

impl Data {
    pub fn contact(&self, email: &str) -> Option<&Contact> {
        let email = email.to_lowercase();
        self.contacts.iter().find(|c| c.email == email)
    }

    /// Keeps keys confirmed by a code, replacing any held for that person.
    pub fn pin(&mut self, contact: Contact) {
        self.contacts.retain(|c| c.email != contact.email);
        self.contacts.push(contact);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::Root;

    const OWNER: &str = "asha@example.com";

    fn made(root: &str) -> (Code, Offer, Link) {
        let link = Link::new("s".into(), Root::Folder, root.into(), String::new());
        let (code, text) = Code::new("Ben@Example.com", (&link.id, root), 100).unwrap();
        (code, Offer::read(&text).unwrap(), link)
    }

    #[test]
    fn a_code_reads_like_a_product_key() {
        let (code, text) = Code::new(OWNER, ("s", "g"), 100).unwrap();
        assert_eq!(code.expires, 100 + CODE_LIFETIME);
        let groups: Vec<_> = text.split('-').map(str::len).collect();
        assert_eq!(groups, [5; 5]);
        // However it is copied.
        let loose = format!(" {} ", text.to_lowercase().replace('-', " "));
        assert_eq!(Offer::read(&loose).unwrap().id().unwrap(), code.id);
        for text in ["", "hello", "AAAAA-AAAAA-AAAAA-AAAAA", "UUUUU-UUUUU-UUUUU-UUUUU-UUUUU"] {
            assert!(Offer::read(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_code_confirms_both_sides() {
        let (owner, member) = (Identity::generate(), Identity::generate());
        let (code, offer, link) = made("g");
        let parcel = offer
            .open(&code.parcel(&owner, "Asha@Example.com", &link).unwrap())
            .unwrap();
        assert_eq!((parcel.email.as_str(), parcel.share.as_str()), (OWNER, "s"));
        assert_eq!(parcel.owner("oidc-asha").signing, owner.signing_public().unwrap());

        let proof = offer.proof(&parcel, &member, "oidc-ben").unwrap();
        let contact = code.accept(&owner, OWNER, "oidc-ben", &proof).unwrap().unwrap();
        assert_eq!(contact.email, "ben@example.com");
        assert_eq!(contact.signing, member.signing_public().unwrap());
        assert_eq!(contact.encryption, member.public_key().unwrap());
    }

    #[test]
    fn an_ssh_key_is_taken_only_from_the_person_who_signed_it() {
        let (mut member, other) = (Identity::generate(), Identity::generate());
        member.set_ssh("private".into(), "ssh-ed25519 AAAAC3Nz+/= laptop");
        let contact = |identity: &Identity| Contact {
            email: "ben@example.com".into(),
            account: "oidc-ben".into(),
            encryption: identity.public_key().unwrap(),
            signing: identity.signing_public().unwrap(),
        };
        let signed = member.signed_ssh_key("s", "oidc-ben").unwrap().unwrap();
        assert_eq!(
            contact(&member).ssh_key("s", &signed).unwrap(),
            "ssh-ed25519 AAAAC3Nz+/="
        );
        // Another share, another signer, or a swapped key.
        assert!(contact(&member).ssh_key("t", &signed).is_none());
        assert!(contact(&other).ssh_key("s", &signed).is_none());
        assert!(contact(&member).ssh_key("s", &signed.replace("C3Nz", "EVIL")).is_none());

        // Signed properly, but more than a key.
        for extra in [
            "command=\"x\" ssh-ed25519 AAAA",
            "ssh-ed25519 AAAA\nssh-ed25519 BBBB",
            "ssh-rsa AAAA",
        ] {
            let signed = serde_json::to_string(&SignedKey {
                signature: member.sign(&key_message("s", "oidc-ben", extra)).unwrap(),
                key: extra.into(),
            })
            .unwrap();
            assert!(contact(&member).ssh_key("s", &signed).is_none(), "{extra}");
        }
    }

    #[test]
    fn what_the_server_changes_or_makes_up_is_refused() {
        let (owner, member) = (Identity::generate(), Identity::generate());
        let (code, offer, link) = made("g");
        let sealed = code.parcel(&owner, OWNER, &link).unwrap();
        let (other, stranger, _) = made("g");
        // A parcel of the server's own cannot be opened with our code.
        assert!(offer.open(&other.parcel(&owner, OWNER, &link).unwrap()).is_err());

        let parcel = offer.open(&sealed).unwrap();
        let proof = offer.proof(&parcel, &member, "oidc-ben").unwrap();
        let refused = |account: &str, proof: &str| code.accept(&owner, OWNER, account, proof).unwrap().is_none();
        // Moved to another account, altered, or made with another code.
        assert!(refused("oidc-eve", &proof));
        let swapped = proof.replace(&member.public_key().unwrap(), &owner.public_key().unwrap());
        assert!(refused("oidc-ben", &swapped));
        assert!(refused(
            "oidc-ben",
            &stranger.proof(&parcel, &member, "oidc-ben").unwrap()
        ));
        assert!(refused("oidc-ben", "nonsense"));
    }
}
