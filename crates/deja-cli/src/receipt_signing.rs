//! Optional Ed25519 signatures of `deja verify` receipts.
//!
//! The digest in a receipt covers all its other fields, so the signature is made over that digest. The
//! receipt itself knows nothing about signatures: `signature` is one more field of the JSON file, which is
//! taken off before the receipt is parsed.
//!
//! No error here shows the contents of a key file.

use std::fmt;
use std::io::{self, ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use deja_core::{ReceiptError, VerificationReceipt, verify_receipt_digest};
use serde::de::{DeserializeSeed, Error as _, IntoDeserializer as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer};

use crate::fs_safe::{
    PairFile, check_target_not_symlink_or_dir, create_private_dir_confined, open_read_nofollow,
    write_pair_nofollow,
};
use crate::net_ca::to_pem;

/// Names the private key file for `--sign-key`.
pub const SIGNING_KEY_ENV: &str = "DEJA_VERIFY_SIGNING_KEY";
/// The only algorithm there is.
pub const ALGORITHM: &str = "ed25519";

const DEFAULT_KEY_NAME: &str = "deja-verify";
const MAX_KEY_BYTES: u64 = 16 * 1024;
const PUBLIC_KEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
/// What comes before the 32 bytes of an Ed25519 key in its DER form (RFC 8410).
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The `signature` field of a signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptSignature {
    pub algorithm: String,
    /// SHA-256 of the public key in DER form, so it is also the hash of
    /// `openssl pkey -pubin -in <key> -outform DER`.
    pub public_key_fingerprint: String,
    /// Base64.
    pub signature: String,
}

impl ReceiptSignature {
    /// Whether this can be a signature at all. Also makes its texts safe to show.
    fn check_form(&self) -> Result<(), &'static str> {
        let fingerprint = self.public_key_fingerprint.as_bytes();
        if self.algorithm != ALGORITHM {
            Err("the algorithm of the signature is not `ed25519`")
        } else if fingerprint.len() != 64
            || !fingerprint
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            Err("publicKeyFingerprint is not a SHA-256")
        } else if BASE64
            .decode(&self.signature)
            .is_ok_and(|bytes| bytes.len() == SIGNATURE_LEN)
        {
            Ok(())
        } else {
            Err("the signature is not 64 bytes of base64")
        }
    }
}

/// A receipt as it is in a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptFile {
    pub receipt: VerificationReceipt,
    pub signature: Option<ReceiptSignature>,
}

impl ReceiptFile {
    /// Parses a receipt and verifies its digest. Does not verify the signature.
    pub fn parse(json: &str) -> Result<Self, ReceiptError> {
        let malformed = |detail: String| ReceiptError::Malformed(detail);
        let file: Self = serde_json::from_str(json).map_err(|err| malformed(err.to_string()))?;
        verify_receipt_digest(&file.receipt)?;
        if let Some(signature) = &file.signature {
            signature
                .check_form()
                .map_err(|detail| malformed(detail.to_string()))?;
        }
        Ok(file)
    }

    /// The contents of the file. Without a signature, these are the same as in versions without signatures.
    #[must_use]
    pub fn to_json(&self) -> String {
        #[derive(Serialize)]
        struct Signed<'a> {
            #[serde(flatten)]
            receipt: &'a VerificationReceipt,
            signature: &'a ReceiptSignature,
        }
        let text = match &self.signature {
            Some(signature) => serde_json::to_string_pretty(&Signed {
                receipt: &self.receipt,
                signature,
            }),
            None => serde_json::to_string_pretty(&self.receipt),
        };
        text.expect("receipt serializes") + "\n"
    }

    /// The line under the Markdown table.
    #[must_use]
    pub fn markdown_line(&self) -> String {
        match &self.signature {
            Some(signature) => format!(
                "Signed: yes ({ALGORITHM}, key {})",
                signature.public_key_fingerprint
            ),
            None => "Signed: no (integrity digest only)".to_string(),
        }
    }
}

/// Hands everything but `signature` to the receipt, which then still refuses unknown and repeated fields.
impl<'de> Deserialize<'de> for ReceiptFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FileVisitor;

        impl<'de> Visitor<'de> for FileVisitor {
            type Value = ReceiptFile;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a receipt")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<ReceiptFile, A::Error> {
                let mut signature = None;
                let fields = OtherFields {
                    map,
                    signature: &mut signature,
                };
                let receipt = VerificationReceipt::deserialize(
                    serde::de::value::MapAccessDeserializer::new(fields),
                )?;
                Ok(ReceiptFile { receipt, signature })
            }
        }

        struct OtherFields<'a, A> {
            map: A,
            signature: &'a mut Option<ReceiptSignature>,
        }

        impl<'de, A: MapAccess<'de>> MapAccess<'de> for OtherFields<'_, A> {
            type Error = A::Error;

            fn next_key_seed<K: DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, A::Error> {
                while let Some(key) = self.map.next_key::<String>()? {
                    if key != "signature" {
                        return seed.deserialize(key.into_deserializer()).map(Some);
                    }
                    if self.signature.replace(self.map.next_value()?).is_some() {
                        return Err(A::Error::duplicate_field("signature"));
                    }
                }
                Ok(None)
            }

            fn next_value_seed<V: DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, A::Error> {
                self.map.next_value_seed(seed)
            }
        }

        deserializer.deserialize_map(FileVisitor)
    }
}

/// What is signed. The first line keeps a signature from meaning anything elsewhere.
fn message(receipt: &VerificationReceipt) -> String {
    format!("deja-receipt-signature-v1\n{}\n", receipt.receipt_sha256)
}

fn to_spki(public_key: &[u8]) -> Vec<u8> {
    [&SPKI_PREFIX, public_key].concat()
}

fn fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(to_spki(public_key)))
}

/// Reads a key file. A private one must be readable only by its owner, which is checked on the open file.
fn read_key(path: &Path, is_private: bool) -> Result<String, String> {
    let failed = |err: io::Error| match err.kind() {
        ErrorKind::NotFound => "there is no such file".to_string(),
        ErrorKind::PermissionDenied => "permission denied".to_string(),
        ErrorKind::InvalidData => "it is not a text file".to_string(),
        ErrorKind::InvalidInput => "it is a link or not a regular file".to_string(),
        kind => kind.to_string(),
    };
    let file = open_read_nofollow(path).map_err(failed)?;
    #[cfg(unix)]
    if is_private {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(failed)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(
                "other users can access it, so the key may be known to others; make a new key with `deja verify keygen`, or run `chmod 600` on it if you are sure that nobody read it"
                    .to_string(),
            );
        }
    }
    #[cfg(not(unix))]
    let _ = is_private;
    let mut text = String::new();
    file.take(MAX_KEY_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(failed)?;
    if text.len() as u64 > MAX_KEY_BYTES {
        return Err("it is too large for a key".to_string());
    }
    Ok(text)
}

/// A private key that is ready to sign.
pub struct ReceiptSigner {
    key: Ed25519KeyPair,
}

/// Leaves out the key.
impl fmt::Debug for ReceiptSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptSigner")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// The public key that [`generate`] writes next to the private key at `path`.
fn public_key_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let prefix = name.strip_suffix(".pem")?;
    (!prefix.ends_with(".pub")).then(|| path.with_file_name(format!("{prefix}.pub.pem")))
}

impl ReceiptSigner {
    /// Loads the private key at `path`. If its public key is next to it, the two have to match: a
    /// [`generate`] that was killed while it replaced a pair can leave a new and an old key together, and
    /// nobody could verify what is signed then.
    pub fn load(path: &Path) -> Result<Self, String> {
        /// A pair that is being replaced right now matches again after a moment.
        const ATTEMPTS: u32 = 5;
        for attempt in 1.. {
            let signer = Self::load_unchecked(path)?;
            match signer.check_public_key(path) {
                Ok(()) => return Ok(signer),
                Err(err) if attempt == ATTEMPTS => return Err(err),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        unreachable!("the last attempt returns")
    }

    fn check_public_key(&self, path: &Path) -> Result<(), String> {
        let Some(public) = public_key_path(path) else {
            return Ok(());
        };
        if public
            .symlink_metadata()
            .is_err_and(|err| err.kind() == ErrorKind::NotFound)
        {
            return Ok(());
        }
        let name = public.file_name().unwrap_or_default().to_string_lossy();
        let verifier = ReceiptVerifier::load(&public)
            .map_err(|err| format!("the public key `{name}` next to it cannot be used: {err}"))?;
        if verifier.public_key == self.key.public_key().as_ref() {
            Ok(())
        } else {
            Err(format!(
                "it does not match the public key `{name}` next to it, maybe because `deja verify keygen --force` was interrupted; make a new pair with `deja verify keygen --force`, or restore the file that is wrong"
            ))
        }
    }

    fn load_unchecked(path: &Path) -> Result<Self, String> {
        let pem = read_key(path, true)?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
            .ok()
            .and_then(|der| Ed25519KeyPair::from_pkcs8(der.secret_pkcs8_der()).ok())
            .ok_or("it has no Ed25519 private key in PKCS#8 PEM format")?;
        Ok(Self { key })
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(self.key.public_key().as_ref())
    }

    pub fn sign(&self, receipt: &VerificationReceipt) -> Result<ReceiptSignature, String> {
        let signature = self
            .key
            .try_sign(message(receipt).as_bytes())
            .map_err(|_| "the receipt could not be signed".to_string())?;
        Ok(ReceiptSignature {
            algorithm: ALGORITHM.to_string(),
            public_key_fingerprint: self.fingerprint(),
            signature: BASE64.encode(signature.as_ref()),
        })
    }
}

/// A public key that receipts are checked with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptVerifier {
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl ReceiptVerifier {
    pub fn load(path: &Path) -> Result<Self, String> {
        let pem = read_key(path, false)?;
        SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes())
            .ok()
            .and_then(|spki| spki.strip_prefix(&SPKI_PREFIX)?.try_into().ok())
            .map(|public_key| Self { public_key })
            .ok_or_else(|| {
                "it has no Ed25519 public key in PEM format; use the `.pub.pem` file of `deja verify keygen`"
                    .to_string()
            })
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.public_key)
    }

    /// The digest of the receipt must have been verified before, as [`ReceiptFile::parse`] does.
    pub fn verify(&self, file: &ReceiptFile) -> Result<(), String> {
        let Some(signature) = &file.signature else {
            return Err("the receipt is not signed".to_string());
        };
        if signature.public_key_fingerprint != self.fingerprint() {
            return Err(format!(
                "the receipt is signed with another key ({}), not with the one of `--verify-key` ({})",
                signature.public_key_fingerprint,
                self.fingerprint()
            ));
        }
        let bytes = BASE64.decode(&signature.signature).unwrap_or_default();
        UnparsedPublicKey::new(&ED25519, self.public_key)
            .verify(message(&file.receipt).as_bytes(), &bytes)
            .map_err(|_| {
                "the signature does not belong to this receipt; the receipt or the signature was changed"
                    .to_string()
            })
    }
}

/// The files that [`generate`] wrote, named like its `out`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedKeys {
    pub private_key: PathBuf,
    pub public_key: PathBuf,
    pub fingerprint: String,
}

/// `<out>/deja-verify` for a directory, or else `out` without a `.pem` at its end.
fn key_prefix(cwd: &Path, out: &Path) -> Result<PathBuf, String> {
    let text = out.to_string_lossy();
    if cwd.join(out).is_dir() || text.ends_with(['/', std::path::MAIN_SEPARATOR]) {
        return Ok(out.join(DEFAULT_KEY_NAME));
    }
    let prefix = if out.extension().is_some_and(|ext| ext == "pem") {
        out.with_extension("")
    } else {
        out.to_path_buf()
    };
    match prefix.file_name() {
        Some(_) => Ok(prefix),
        None => Err("`--out` must be a directory or a prefix for the key files".to_string()),
    }
}

/// Creates `dir` and what is missing above it, for the current user only.
fn prepare_dir(dir: &Path) -> io::Result<PathBuf> {
    if dir.is_dir() {
        return dir.canonicalize();
    }
    let base = dir
        .ancestors()
        .skip(1)
        .find(|base| base.is_dir())
        .ok_or(ErrorKind::NotFound)?;
    let missing = dir.strip_prefix(base).map_err(io::Error::other)?;
    let base = base.canonicalize()?;
    create_private_dir_confined(&base, &base.join(missing))
}

/// Writes a new key pair. Replaces existing files only with `force`.
pub fn generate(cwd: &Path, out: &Path, force: bool) -> Result<GeneratedKeys, String> {
    let prefix = key_prefix(cwd, out)?;
    let with_suffix = |suffix: &str| {
        let mut path = prefix.clone().into_os_string();
        path.push(suffix);
        PathBuf::from(path)
    };
    let (private_key, public_key) = (with_suffix(".pem"), with_suffix(".pub.pem"));
    let failed = |path: &Path, err: io::Error| match err.kind() {
        ErrorKind::AlreadyExists => format!(
            "{} already exists; choose another `--out`, or replace the key with `--force`",
            path.display()
        ),
        kind => format!("cannot write {}: {kind}", path.display()),
    };

    let target = crate::fs_safe::lexical_normalize(&cwd.join(&private_key));
    let dir = target.parent().ok_or("`--out` has no directory")?;
    let dir = prepare_dir(dir).map_err(|err| failed(&private_key, err))?;
    let in_dir = |path: &Path| dir.join(path.file_name().expect("has a prefix"));
    let (private_target, public_target) = (in_dir(&private_key), in_dir(&public_key));
    // Before anything is written, so that there is never half of a new pair next to an old file.
    for (path, target) in [
        (&private_key, &private_target),
        (&public_key, &public_target),
    ] {
        if !force && target.symlink_metadata().is_ok() {
            return Err(failed(path, ErrorKind::AlreadyExists.into()));
        }
        check_target_not_symlink_or_dir(target).map_err(|_| {
            format!(
                "cannot replace {}: it is a link or not a regular file",
                path.display()
            )
        })?;
    }

    let no_key = |_| "cannot make a key: there are no random numbers".to_string();
    let key = Ed25519KeyPair::generate().map_err(no_key)?;
    // Version 1, which other tools such as OpenSSL can read.
    let pkcs8 = key.to_pkcs8v1().map_err(no_key)?;
    let private_pem = to_pem("PRIVATE KEY", pkcs8.as_ref());
    let public_pem = to_pem("PUBLIC KEY", &to_spki(key.public_key().as_ref()));
    let pair = [
        PairFile {
            target: &private_target,
            bytes: private_pem.as_bytes(),
            unix_mode: 0o600,
        },
        PairFile {
            target: &public_target,
            bytes: public_pem.as_bytes(),
            unix_mode: 0o644,
        },
    ];
    write_pair_nofollow(pair, force)
        .map_err(|(index, err)| failed([&private_key, &public_key][index], err))?;
    Ok(GeneratedKeys {
        private_key,
        public_key,
        fingerprint: fingerprint(key.public_key().as_ref()),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use deja_core::ReceiptSubject;

    use super::*;
    use crate::fs_safe::write_atomic_nofollow_excl_with_mode;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("deja-signing-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
        }

        fn keys(&self, prefix: &str) -> (ReceiptSigner, ReceiptVerifier) {
            let keys = generate(&self.0, Path::new(prefix), false).unwrap();
            let signer = ReceiptSigner::load(&self.0.join(keys.private_key)).unwrap();
            let verifier = ReceiptVerifier::load(&self.0.join(keys.public_key)).unwrap();
            assert_eq!(signer.fingerprint(), keys.fingerprint);
            assert_eq!(verifier.fingerprint(), keys.fingerprint);
            (signer, verifier)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn receipt(app_id: &str) -> VerificationReceipt {
        let subject = ReceiptSubject {
            app_id: app_id.to_string(),
            platform: "ios".to_string(),
            build_fingerprint: "c".repeat(64),
            ..ReceiptSubject::default()
        };
        VerificationReceipt::seal(subject, Vec::new()).unwrap()
    }

    fn signed(signer: &ReceiptSigner, app_id: &str) -> ReceiptFile {
        let receipt = receipt(app_id);
        let signature = Some(signer.sign(&receipt).unwrap());
        ReceiptFile { receipt, signature }
    }

    /// The first test vector of RFC 8032, so that the format does not depend on this code alone.
    #[test]
    fn keys_have_the_standard_format() {
        let dir = Dir::new("rfc");
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let public =
            hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
                .unwrap();
        let mut pkcs8 = hex::decode("302e020100300506032b657004220420").unwrap();
        pkcs8.extend(seed);
        let path = dir.0.join("key.pem");
        let pem = to_pem("PRIVATE KEY", &pkcs8);
        write_atomic_nofollow_excl_with_mode(&path, pem.as_bytes(), Some(0o600)).unwrap();
        let signer = ReceiptSigner::load(&path).unwrap();
        assert_eq!(signer.key.public_key().as_ref(), public);
        assert_eq!(signer.key.to_pkcs8v1().unwrap().as_ref(), pkcs8);
        assert!(!format!("{signer:?}").contains("9d61"));
    }

    #[test]
    fn a_signature_belongs_to_one_receipt_and_one_key() {
        let dir = Dir::new("sign");
        let (signer, verifier) = dir.keys("a");
        let (other_signer, other_verifier) = dir.keys("b");
        let file = signed(&signer, "com.example.notes");
        let parsed = ReceiptFile::parse(&file.to_json()).unwrap();
        assert_eq!(parsed, file);
        assert_eq!(verifier.verify(&parsed), Ok(()));
        assert!(
            other_verifier
                .verify(&parsed)
                .unwrap_err()
                .contains("another key")
        );

        // A new digest does not help without the key, and neither does the name of the right key.
        let mut resealed = signed(&other_signer, "com.example.other");
        resealed.signature.clone_from(&file.signature);
        let err = verifier.verify(&resealed).unwrap_err();
        assert!(err.contains("does not belong"), "{err}");
        let mut renamed = signed(&other_signer, "com.example.notes");
        renamed.signature.as_mut().unwrap().public_key_fingerprint = verifier.fingerprint();
        assert!(verifier.verify(&renamed).is_err());
        let unsigned = ReceiptFile {
            signature: None,
            ..file
        };
        assert!(
            verifier
                .verify(&unsigned)
                .unwrap_err()
                .contains("not signed")
        );
    }

    #[test]
    fn an_unsigned_file_is_the_plain_receipt() {
        let receipt = receipt("com.example.notes");
        let file = ReceiptFile {
            receipt: receipt.clone(),
            signature: None,
        };
        let json = file.to_json();
        assert_eq!(json, serde_json::to_string_pretty(&receipt).unwrap() + "\n");
        assert_eq!(ReceiptFile::parse(&json).unwrap(), file);
    }

    #[test]
    fn unknown_repeated_and_malformed_fields_are_refused() {
        let dir = Dir::new("strict");
        let (signer, _) = dir.keys("a");
        let json = signed(&signer, "com.example.notes").to_json();
        let edit = |from: &str, to: &str| {
            assert!(json.contains(from), "{from}");
            ReceiptFile::parse(&json.replacen(from, to, 1))
        };
        assert!(edit("\"schemaVersion\"", "\"note\": 1, \"schemaVersion\"").is_err());
        assert!(edit("\"algorithm\"", "\"note\": 1, \"algorithm\"").is_err());
        assert!(edit("\"signature\": {", "\"signature\": null, \"signature\": {").is_err());
        let twice = "\"appId\": \"com.example.notes\", \"appId\"";
        assert!(edit("\"appId\"", twice).is_err());
        assert!(edit("\"ed25519\"", "\"none\"").is_err());
        assert!(edit("com.example.notes", "com.example.other").is_err());
        let block = json.replacen(
            "\"publicKeyFingerprint\": \"",
            "\"publicKeyFingerprint\": \"\\u001b",
            1,
        );
        assert!(ReceiptFile::parse(&block).is_err());
    }

    #[test]
    fn keys_are_private_and_never_replaced_by_accident() {
        let dir = Dir::new("keygen");
        let keys = generate(&dir.0, Path::new("new/keys/"), false).unwrap();
        assert_eq!(keys.private_key, Path::new("new/keys/deja-verify.pem"));
        assert_eq!(keys.public_key, Path::new("new/keys/deja-verify.pub.pem"));
        let private = dir.0.join(&keys.private_key);
        let before = fs::read_to_string(&private).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&private), 0o600);
            assert_eq!(mode(private.parent().unwrap()), 0o700);
        }

        // Either file is enough to refuse, whatever way the directory is written.
        let err = generate(&dir.0, Path::new("new/keys"), false).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        fs::remove_file(&private).unwrap();
        assert!(generate(&dir.0, Path::new("new/keys"), false).is_err());
        assert!(!private.exists(), "half a pair was written");

        fs::write(&private, &before).unwrap();
        let forced = generate(&dir.0, Path::new("new/keys"), true).unwrap();
        assert_ne!(forced.fingerprint, keys.fingerprint);
        assert_ne!(fs::read_to_string(&private).unwrap(), before);
        ReceiptSigner::load(&private).unwrap();

        let named = generate(&dir.0, Path::new("ci.pem"), false).unwrap();
        assert_eq!(named.private_key, Path::new("ci.pem"));
        assert_eq!(named.public_key, Path::new("ci.pub.pem"));
    }

    #[test]
    fn a_failed_replacement_keeps_both_old_keys() {
        for blocked in ["keys.pem", "keys.pub.pem"] {
            let dir = Dir::new(&format!("replace-{blocked}"));
            dir.keys("keys");
            let (private, public) = (dir.0.join("keys.pem"), dir.0.join("keys.pub.pem"));
            let moved = dir.0.join("moved.pem");
            fs::rename(dir.0.join(blocked), &moved).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&moved, dir.0.join(blocked)).unwrap();
            #[cfg(not(unix))]
            fs::create_dir(dir.0.join(blocked)).unwrap();
            let other = if blocked == "keys.pem" {
                &public
            } else {
                &private
            };
            let before = (fs::read(other).unwrap(), fs::read(&moved).unwrap());

            let err = generate(&dir.0, Path::new("keys"), true).unwrap_err();
            assert!(err.contains(blocked), "{err}");
            assert!(err.contains("not a regular file"), "{err}");
            let after = (fs::read(other).unwrap(), fs::read(&moved).unwrap());
            assert!(before == after, "{blocked}: a key was replaced or lost");
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 3, "a file was left");
        }
    }

    /// `kill -9` between the two renames of `--force` leaves the new private key next to the old public one.
    #[test]
    fn half_of_a_replaced_pair_never_signs() {
        let dir = Dir::new("half");
        dir.keys("keys");
        let (private, public) = (dir.0.join("keys.pem"), dir.0.join("keys.pub.pem"));
        let old = [&private, &public].map(|path| fs::read(path).unwrap());
        generate(&dir.0, Path::new("keys"), true).unwrap();
        ReceiptSigner::load(&private).unwrap();

        fs::write(&public, &old[1]).unwrap();
        let err = ReceiptSigner::load(&private).unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(err.contains("keygen --force"), "{err}");
        // Either way out works.
        generate(&dir.0, Path::new("keys"), true).unwrap();
        ReceiptSigner::load(&private).unwrap();
        fs::write(&public, &old[1]).unwrap();
        fs::write(&private, &old[0]).unwrap();
        ReceiptSigner::load(&private).unwrap();

        fs::write(&public, "no key").unwrap();
        let err = ReceiptSigner::load(&private).unwrap_err();
        assert!(err.contains("cannot be used"), "{err}");
        // CI often has the private key only.
        fs::remove_file(&public).unwrap();
        ReceiptSigner::load(&private).unwrap();
        let renamed = dir.0.join("key");
        fs::rename(&private, &renamed).unwrap();
        ReceiptSigner::load(&renamed).unwrap();
    }

    #[test]
    fn signing_works_while_the_pair_is_replaced() {
        let dir = Dir::new("replace-race");
        dir.keys("keys");
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                for _ in 0..30 {
                    generate(&dir.0, Path::new("keys"), true).unwrap();
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            });
            while !writer.is_finished() {
                ReceiptSigner::load(&dir.0.join("keys.pem")).unwrap();
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn keys_can_be_made_in_a_directory_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("keygen-0300");
        let out = dir.0.join("keys");
        fs::create_dir(&out).unwrap();
        fs::set_permissions(&out, fs::Permissions::from_mode(0o300)).unwrap();
        let results = [false, false, true].map(|force| generate(&dir.0, Path::new("keys"), force));
        let loaded = ReceiptSigner::load(&out.join("deja-verify.pem"));
        fs::set_permissions(&out, fs::Permissions::from_mode(0o700)).unwrap();
        let [first, again, forced] = results;
        first.unwrap();
        assert!(again.unwrap_err().contains("already exists"));
        assert_eq!(loaded.unwrap().fingerprint(), forced.unwrap().fingerprint);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 2, "a file was left");
    }

    #[test]
    fn unusable_key_files_are_refused_without_showing_them() {
        let dir = Dir::new("unusable");
        dir.keys("a");
        let (private, public) = (dir.0.join("a.pem"), dir.0.join("a.pub.pem"));
        assert!(ReceiptVerifier::load(&private).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for mode in [0o640, 0o604, 0o620, 0o644] {
                fs::set_permissions(&private, fs::Permissions::from_mode(mode)).unwrap();
                let err = ReceiptSigner::load(&private).unwrap_err();
                assert!(err.contains("other users"), "{mode:o}: {err}");
            }
            fs::set_permissions(&public, fs::Permissions::from_mode(0o600)).unwrap();
            let link = dir.0.join("link.pem");
            std::os::unix::fs::symlink(&private, &link).unwrap();
            assert!(ReceiptSigner::load(&link).is_err());
        }
        assert!(ReceiptSigner::load(&public).is_err());
        assert!(ReceiptSigner::load(&dir.0.join("missing.pem")).is_err());
    }
}
