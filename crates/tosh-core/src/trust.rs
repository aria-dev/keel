//! Knowing who a share is from, without taking the sync server's word for it.
//!
//! The owner makes a one-time code and sends it outside Tosh. It carries the
//! owner's public keys and a secret. The other person's app keeps those keys,
//! and answers through the server with its own, authenticated by the secret.
//! The server sees neither the secret nor anything it could forge an answer with.

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::share::{Identity, Root, bytes32};
use crate::{Data, Error, Result, crypto};

/// How long a code can be answered.
pub const CODE_LIFETIME: u64 = 7 * 24 * 60 * 60;
const PREFIX: &str = "tosh1.";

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

/// A code we made and still await the answer to.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Code {
    pub id: String,
    secret: String,
    /// Who it is for, lowercase.
    pub email: String,
    pub account: String,
    /// Seconds since 1970.
    pub expires: u64,
    /// What to share with them once they answer.
    pub kind: Root,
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

/// What the answering side sends back through the server.
#[derive(Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    encryption: String,
    signing: String,
    mac: String,
}

/// The keys read out of someone's code.
pub struct Offer {
    secret: Zeroizing<[u8; 16]>,
    pub email: String,
    pub encryption: String,
    pub signing: String,
    /// Seconds since 1970.
    pub expires: u64,
}

fn code_id(secret: &[u8]) -> String {
    let digest = Sha256::new().chain_update(b"tosh-code-id-v1").chain_update(secret).finalize();
    HEXLOWER.encode(&digest[..16])
}

/// Everything an answer vouches for, in an unambiguous form.
fn mac(secret: &[u8], offered: (&str, &str, &str), account: &str, mine: (&str, &str)) -> Result<Hmac<Sha256>> {
    let (owner_email, owner_encryption, owner_signing) = offered;
    let fields = [owner_email, owner_encryption, owner_signing, account, mine.0, mine.1];
    let text = serde_json::to_vec(&("tosh-answer-v1", fields)).map_err(|_| Error::Corrupt)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| Error::Corrupt)?;
    mac.update(&text);
    Ok(mac)
}

impl Offer {
    /// Reads a code as pasted.
    pub fn read(code: &str) -> Result<Self> {
        let bad = || Error::Invalid("that is not an invite code; copy the whole of it".into());
        // Chat apps wrap long lines.
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let (keys, email) = code.strip_prefix(PREFIX).and_then(|c| c.split_once('.')).ok_or_else(bad)?;
        let keys = Zeroizing::new(BASE64URL_NOPAD.decode(keys.as_bytes()).map_err(|_| bad())?);
        let email = BASE64URL_NOPAD.decode(email.as_bytes()).map_err(|_| bad())?;
        if keys.len() != 88 {
            return Err(bad());
        }
        let mut secret = Zeroizing::new([0u8; 16]);
        secret.copy_from_slice(&keys[..16]);
        Ok(Self {
            secret,
            signing: BASE64.encode(&keys[16..48]),
            encryption: BASE64.encode(&keys[48..80]),
            expires: u64::from_be_bytes(keys[80..].try_into().map_err(|_| bad())?),
            email: String::from_utf8(email).map_err(|_| bad())?.to_lowercase(),
        })
    }

    /// Our answer, as `account` on the server.
    pub fn answer(&self, identity: &Identity, account: &str) -> Result<Answer> {
        let (encryption, signing) = (identity.public_key()?, identity.signing_public()?);
        let offered = (self.email.as_str(), self.encryption.as_str(), self.signing.as_str());
        let mac = mac(self.secret.as_ref(), offered, account, (&encryption, &signing))?;
        Ok(Answer {
            id: code_id(self.secret.as_ref()),
            mac: BASE64.encode(&mac.finalize().into_bytes()),
            encryption,
            signing,
        })
    }
}

impl Code {
    /// A new code from `identity`, whose account has `own_email`, and the text
    /// to send. `now` is in seconds since 1970.
    pub fn new(
        identity: &Identity,
        own_email: &str,
        (email, account): (&str, &str),
        (kind, root): (Root, &str),
        now: u64,
    ) -> Result<(Self, Zeroizing<String>)> {
        let secret = Zeroizing::new(crypto::random::<16>());
        let mut keys = Zeroizing::new(Vec::with_capacity(88));
        keys.extend_from_slice(secret.as_ref());
        keys.extend_from_slice(&bytes32(&identity.signing_public()?)?);
        keys.extend_from_slice(&bytes32(&identity.public_key()?)?);
        let expires = now + CODE_LIFETIME;
        keys.extend_from_slice(&expires.to_be_bytes());
        let text = Zeroizing::new(format!(
            "{PREFIX}{}.{}",
            BASE64URL_NOPAD.encode(&keys),
            BASE64URL_NOPAD.encode(own_email.to_lowercase().as_bytes())
        ));
        let code = Self {
            id: code_id(secret.as_ref()),
            secret: BASE64.encode(secret.as_ref()),
            email: email.to_lowercase(),
            account: account.into(),
            expires,
            kind,
            root: root.into(),
        };
        Ok((code, text))
    }

    /// Who the answer from `account` proves they are. `None` if it is not from
    /// the person invited, or was not made with this code.
    pub fn accept(&self, identity: &Identity, own_email: &str, account: &str, answer: &Answer) -> Result<Option<Contact>> {
        if account != self.account || answer.id != self.id {
            return Ok(None);
        }
        let secret = Zeroizing::new(crypto::decode(&self.secret)?);
        let (email, encryption, signing) = (own_email.to_lowercase(), identity.public_key()?, identity.signing_public()?);
        let offered = (email.as_str(), encryption.as_str(), signing.as_str());
        let expected = mac(&secret, offered, account, (&answer.encryption, &answer.signing))?;
        // Compares in constant time.
        if expected.verify_slice(&crypto::decode(&answer.mac)?).is_err() {
            return Ok(None);
        }
        Ok(Some(Contact {
            email: self.email.clone(),
            account: self.account.clone(),
            encryption: answer.encryption.clone(),
            signing: answer.signing.clone(),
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

    const OWNER: &str = "asha@example.com";
    const MEMBER: (&str, &str) = ("Ben@Example.com", "oidc-ben");

    fn made(owner: &Identity) -> (Code, Zeroizing<String>) {
        Code::new(owner, OWNER, MEMBER, (Root::Folder, "g"), 100).unwrap()
    }

    #[test]
    fn a_code_verifies_both_sides() {
        let (owner, member) = (Identity::generate(), Identity::generate());
        let (code, text) = made(&owner);
        assert_eq!(code.expires, 100 + CODE_LIFETIME);

        let wrapped = format!("  {}\n{} ", &text[..40], &text[40..]);
        let offer = Offer::read(&wrapped).unwrap();
        assert_eq!(offer.email, OWNER);
        assert_eq!(offer.expires, code.expires);
        assert_eq!(offer.signing, owner.signing_public().unwrap());
        assert_eq!(offer.encryption, owner.public_key().unwrap());

        let answer = offer.answer(&member, MEMBER.1).unwrap();
        let contact = code.accept(&owner, OWNER, MEMBER.1, &answer).unwrap().unwrap();
        assert_eq!(contact.email, "ben@example.com");
        assert_eq!(contact.signing, member.signing_public().unwrap());
        assert_eq!(contact.encryption, member.public_key().unwrap());
    }

    #[test]
    fn an_answer_the_server_changed_or_made_up_is_refused() {
        let (owner, member, other) = (Identity::generate(), Identity::generate(), Identity::generate());
        let (code, text) = made(&owner);
        let offer = Offer::read(&text).unwrap();
        let refused = |account: &str, answer: &Answer| code.accept(&owner, OWNER, account, answer).unwrap().is_none();

        let mut swapped = offer.answer(&member, MEMBER.1).unwrap();
        swapped.encryption = other.public_key().unwrap();
        assert!(refused(MEMBER.1, &swapped));

        let mut swapped = offer.answer(&member, MEMBER.1).unwrap();
        swapped.signing = other.signing_public().unwrap();
        assert!(refused(MEMBER.1, &swapped));

        // Someone who saw a different code, or none.
        let mut forged = Offer::read(&made(&owner).1).unwrap().answer(&other, MEMBER.1).unwrap();
        forged.id.clone_from(&code.id);
        assert!(refused(MEMBER.1, &forged));

        // The right code answered from the wrong account.
        assert!(refused("oidc-eve", &offer.answer(&other, "oidc-eve").unwrap()));
    }

    #[test]
    fn anything_else_is_not_a_code() {
        for text in ["", "tosh1.", "tosh1.abc.def", "hello", "tosh1.!!!!.YQ"] {
            assert!(Offer::read(text).is_err(), "{text}");
        }
    }
}
