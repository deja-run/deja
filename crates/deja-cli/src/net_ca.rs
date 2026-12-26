//! The local certificate authority (CA) behind `--https`.
//!
//! It is made on this computer and never leaves it. The proxy signs a certificate with it for every host
//! that an app connects to, so only apps that were told to trust this CA can be read.
//!
//! `ca-key.pem` holds the private key and the certificate in one file, so that two commands that start at
//! the same time can never end up with halves that do not belong together. `ca.pem` is only a copy of
//! the certificate, for tools that install it.

use std::collections::HashMap;
use std::fmt;
#[cfg(test)]
use std::fs;
use std::io::{self, ErrorKind};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::{self, ServerConfig};

use crate::fs_safe::{
    create_private_dir_confined, read_to_string_nofollow_bounded,
    write_atomic_nofollow_excl_with_mode, write_new_confined_with_mode,
};

/// Where the CA is, inside the workspace.
pub const DEFAULT_CA_DIR: &str = ".deja/ca";
/// The certificate. This is the file to install on devices.
pub const CA_CERT_FILE: &str = "ca.pem";
/// The private key and the certificate.
pub const CA_KEY_FILE: &str = "ca-key.pem";

const MAX_PEM_BYTES: u64 = 64 * 1024;
const CA_DAYS: i64 = 3650;
/// Apple refuses server certificates that are valid for longer than 825 days.
const LEAF_DAYS: i64 = 90;
/// Clocks of devices can be behind.
const BACKDATED_DAYS: i64 = 2;
/// Certificates to remember. A client picks the names, so there has to be an end.
const MAX_LEAVES: usize = 1024;

/// A CA that is ready to sign.
pub struct CertAuthority {
    cert: CertificateDer<'static>,
    cert_path: PathBuf,
    issuer: Issuer<'static, KeyPair>,
    provider: Arc<CryptoProvider>,
    /// All certificates of this process share one key, which is never stored.
    leaf_key: KeyPair,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

/// Leaves out the keys.
impl fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertAuthority")
            .field("cert_path", &self.cert_path)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl CertAuthority {
    /// Opens the CA in `dir`.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let key_path = dir.join(CA_KEY_FILE);
        if key_path
            .symlink_metadata()
            .is_err_and(|err| err.kind() == ErrorKind::NotFound)
        {
            return Err(format!(
                "there is no CA in {}; create one with `deja net ca init`",
                dir.display()
            ));
        }
        Self::open(dir).map_err(|err| format!("cannot use the CA in {}: {err}", dir.display()))
    }

    /// Opens the CA in `dir`, or creates it there. Also tells whether it is new.
    pub fn load_or_create(dir: &Path) -> Result<(Self, bool), String> {
        let failed = |err: io::Error| format!("cannot create a CA in {}: {err}", dir.display());
        let dir = &prepare_dir(dir).map_err(failed)?;
        if dir.join(CA_KEY_FILE).symlink_metadata().is_ok() {
            return Self::load(dir).map(|ca| (ca, false));
        }
        let pem = generate().map_err(|err| failed(io::Error::other(err)))?;
        match write_new_confined_with_mode(dir, &dir.join(CA_KEY_FILE), pem.as_bytes(), Some(0o600))
        {
            Ok(()) => Self::load(dir).map(|ca| (ca, true)),
            // Another command was faster, so use its CA.
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                Self::load(dir).map(|ca| (ca, false))
            }
            Err(err) => Err(failed(err)),
        }
    }

    fn open(dir: &Path) -> Result<Self, String> {
        let dir = &dir.canonicalize().map_err(|err| err.to_string())?;
        let key_path = dir.join(CA_KEY_FILE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = key_path.symlink_metadata().map_err(|err| err.to_string())?;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!(
                    "other users can read {CA_KEY_FILE}, so the key may be known to others; delete the directory and run `deja net ca init`"
                ));
            }
        }
        let pem = read_to_string_nofollow_bounded(&key_path, MAX_PEM_BYTES)
            .map_err(|err| err.to_string())?;
        // None of these errors shows the contents of the file.
        let damaged = |what: &str| format!("{CA_KEY_FILE} has no valid {what}");
        let key = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
            .ok()
            .and_then(|der| KeyPair::try_from(&der).ok())
            .ok_or_else(|| damaged("private key"))?;
        let cert = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|_| damaged("certificate"))?
            .into_owned();
        let certified = ParsedCertificate::try_from(&cert)
            .map_err(|_| damaged("certificate"))?
            .subject_public_key_info();
        if certified.as_ref() != key.subject_public_key_info() {
            return Err(damaged("certificate for its key"));
        }

        let cert_path = dir.join(CA_CERT_FILE);
        let cert_pem = to_pem("CERTIFICATE", &cert);
        if read_to_string_nofollow_bounded(&cert_path, MAX_PEM_BYTES).ok() != Some(cert_pem.clone())
        {
            write_atomic_nofollow_excl_with_mode(&cert_path, cert_pem.as_bytes(), Some(0o644))
                .map_err(|err| format!("cannot write {CA_CERT_FILE}: {err}"))?;
        }
        Ok(Self {
            cert,
            cert_path,
            issuer: Issuer::new(ca_params(&key), key),
            provider: Arc::new(aws_lc_rs::default_provider()),
            leaf_key: KeyPair::generate().map_err(|err| err.to_string())?,
            leaves: Mutex::default(),
        })
    }

    /// The file with the certificate, but not the key.
    #[must_use]
    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    #[must_use]
    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    /// SHA-256 of the certificate, written like other tools do: `AB:CD:...`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(&self.cert);
        let bytes: Vec<String> = digest.iter().map(|byte| format!("{byte:02X}")).collect();
        bytes.join(":")
    }

    /// Base64 of the SHA-256 of the public key, as Chromium's `--ignore-certificate-errors-spki-list`
    /// expects it.
    #[must_use]
    pub fn spki_sha256(&self) -> String {
        BASE64.encode(Sha256::digest(self.issuer.key().subject_public_key_info()))
    }

    /// How to answer a client that wants to talk to `host`.
    pub fn server_config(self: &Arc<Self>, host: &str) -> Result<Arc<ServerConfig>, String> {
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(LeafResolver {
                ca: Arc::clone(self),
                host: host.to_string(),
            }));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }

    /// The certificate for `host`, a DNS name or an IP address, with the CA behind it. Chromium needs the
    /// CA in the chain to compare its key.
    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        // Signing takes well under a millisecond, so nobody waits long for the lock.
        let mut leaves = self.leaves.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(leaf) = leaves.get(&host) {
            return Ok(Arc::clone(leaf));
        }
        let cert = self
            .leaf_params(&host)?
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|err| err.to_string())?;
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let key = self
            .provider
            .key_provider
            .load_private_key(key)
            .map_err(|err| err.to_string())?;
        let chain = vec![cert.der().clone(), self.cert.clone()];
        let leaf = Arc::new(CertifiedKey::new(chain, key));
        if leaves.len() >= MAX_LEAVES {
            leaves.clear();
        }
        leaves.insert(host, Arc::clone(&leaf));
        Ok(leaf)
    }

    fn leaf_params(&self, host: &str) -> Result<CertificateParams, String> {
        if host.is_empty() || host.parse::<IpAddr>().is_err() && host.contains([':', '*', '/']) {
            return Err("the host name is invalid".to_string());
        }
        let mut params =
            CertificateParams::new(vec![host.to_string()]).map_err(|err| err.to_string())?;
        // The real name is in the subject alternative name. This one can have at most 64 characters.
        params.distinguished_name = name("Deja Local HTTPS Proxy");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // All certificates have the same key. Without this, they would get the same number too.
        let mut serial = [0; 16];
        self.provider
            .secure_random
            .fill(&mut serial)
            .map_err(|_| "there are no random numbers".to_string())?;
        serial[0] = serial[0] & 0x7f | 0x01;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        set_validity(&mut params, LEAF_DAYS);
        Ok(params)
    }
}

/// Picks the certificate for the name that the client asks for, or else for the host of its `CONNECT`.
#[derive(Debug)]
struct LeafResolver {
    ca: Arc<CertAuthority>,
    host: String,
}

impl ResolvesServerCert for LeafResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.ca.leaf(hello.server_name().unwrap_or(&self.host)).ok()
    }
}

/// Reads the certificate back for a client that has to trust it, such as the one behind `http.*`.
pub fn read_cert(pem: &str) -> Result<CertificateDer<'static>, String> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map(CertificateDer::into_owned)
        .map_err(|_: rustls::pki_types::pem::Error| "the certificate is invalid".to_string())
}

fn name(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, "Deja");
    name.push(DnType::CommonName, common_name);
    name
}

fn set_validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(BACKDATED_DAYS);
    params.not_after = now + Duration::days(days);
}

/// The parameters of the CA with this key. The name depends only on the key, so that the issuer of new
/// certificates is always the one in the file, and two CAs on one device can be told apart.
fn ca_params(key: &KeyPair) -> CertificateParams {
    let id = hex::encode(&Sha256::digest(key.subject_public_key_info())[..4]);
    let mut params = CertificateParams::default();
    params.distinguished_name = name(&format!("Deja Local Dev CA {id}"));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    set_validity(&mut params, CA_DAYS);
    params
}

/// The contents of a new `ca-key.pem`.
fn generate() -> Result<String, rcgen::Error> {
    let key = KeyPair::generate()?;
    let cert = ca_params(&key).self_signed(&key)?;
    let key = to_pem("PRIVATE KEY", key.serialized_der());
    Ok(key + &to_pem("CERTIFICATE", cert.der()))
}

pub(crate) fn to_pem(label: &str, der: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    let mut rest = BASE64.encode(der);
    while !rest.is_empty() {
        let tail = rest.split_off(rest.len().min(64));
        pem += &rest;
        pem.push('\n');
        rest = tail;
    }
    pem + &format!("-----END {label}-----\n")
}

/// Creates `dir` for the current user only, with a `.gitignore` for everything in it. A directory that is
/// already there stays as it is.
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
    let dir = create_private_dir_confined(&base, &base.join(missing))?;
    match write_new_confined_with_mode(&dir, &dir.join(".gitignore"), b"*\n", None) {
        Err(err) if err.kind() != ErrorKind::AlreadyExists => Err(err),
        _ => Ok(dir),
    }
}

/// Removes `dir` in tests.
#[cfg(test)]
pub(crate) struct TempCaDir(pub PathBuf);

#[cfg(test)]
impl TempCaDir {
    pub(crate) fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("deja-ca-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}

#[cfg(test)]
impl Drop for TempCaDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};

    #[test]
    fn a_ca_is_created_once_and_its_key_is_private() {
        let root = TempCaDir::new("init");
        let dir = root.0.join("work").join(DEFAULT_CA_DIR);
        assert!(CertAuthority::load(&dir).unwrap_err().contains("ca init"));
        let (first, created) = CertAuthority::load_or_create(&dir).unwrap();
        assert!(created);
        let (second, created) = CertAuthority::load_or_create(&dir).unwrap();
        assert!(!created);
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.spki_sha256(), second.spki_sha256());
        assert_eq!(first.fingerprint().len(), 32 * 3 - 1);
        assert_eq!(first.spki_sha256().len(), 44);
        assert_eq!(fs::read_to_string(dir.join(".gitignore")).unwrap(), "*\n");

        // Only one file has the key, and nothing prints it.
        let secret = fs::read_to_string(dir.join(CA_KEY_FILE)).unwrap();
        let key_line = secret.lines().nth(1).unwrap();
        let public = fs::read_to_string(first.cert_path()).unwrap();
        assert!(!public.contains("PRIVATE") && !public.contains(key_line));
        assert!(!format!("{first:?}").contains(key_line));
        assert_eq!(&read_cert(&public).unwrap(), first.cert_der());

        // The copy of the certificate comes back.
        fs::write(first.cert_path(), "old").unwrap();
        CertAuthority::load(&dir).unwrap();
        assert_eq!(fs::read_to_string(first.cert_path()).unwrap(), public);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
            let key = dir.join(CA_KEY_FILE);
            assert_eq!((mode(&key), mode(&dir)), (0o600, 0o700));
            fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
            let err = CertAuthority::load_or_create(&dir).unwrap_err();
            assert!(err.contains("other users can read"), "{err}");
        }
    }

    #[test]
    fn a_damaged_ca_is_refused_without_showing_it() {
        let root = TempCaDir::new("damaged");
        let (a, b) = (generate().unwrap(), generate().unwrap());
        let split = |pem: &str| pem.find("-----BEGIN CERT").unwrap();
        let mixed = format!("{}{}", &a[..split(&a)], &b[split(&b)..]);
        for (pem, reason) in [
            (mixed.as_str(), "certificate for its key"),
            (&a[..split(&a)], "certificate"),
            (&a[split(&a)..], "private key"),
            ("nothing", "private key"),
        ] {
            let path = root.0.join(CA_KEY_FILE);
            let _ = fs::remove_file(&path);
            write_new_confined_with_mode(&root.0, &path, pem.as_bytes(), Some(0o600)).unwrap();
            let err = CertAuthority::load_or_create(&root.0).unwrap_err();
            assert!(err.contains(reason), "{err}");
            assert!(!err.contains(a.lines().nth(1).unwrap()), "{err}");
        }
        assert!(
            !root.0.join(".gitignore").exists(),
            "a directory of the user"
        );
    }

    #[test]
    fn certificates_are_valid_for_their_host_only() {
        let root = TempCaDir::new("leaf");
        let (ca, _) = CertAuthority::load_or_create(&root.0.join("ca")).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert_der().clone()).unwrap();
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&ca.provider))
                .build()
                .unwrap();
        let verify = |leaf: &CertifiedKey, host: &str| {
            let name = ServerName::try_from(host.to_string()).unwrap();
            verifier
                .verify_server_cert(&leaf.cert[0], &leaf.cert[1..], &name, &[], UnixTime::now())
                .is_ok()
        };
        for host in ["api.example.com", "localhost", "127.0.0.1", "::1"] {
            let leaf = ca.leaf(host).unwrap();
            leaf.keys_match().unwrap();
            assert_eq!(leaf.cert.len(), 2, "the chain has the CA for Chromium");
            assert!(verify(&leaf, host), "{host}");
            assert!(!verify(&leaf, "other.example.com"), "{host}");
        }
        let first = ca.leaf("api.example.com").unwrap();
        assert!(Arc::ptr_eq(&first, &ca.leaf("API.example.com").unwrap()));
        assert_eq!(ca.leaves.lock().unwrap().len(), 4);
        for bad in ["", "*.example.com", "a/b", "a:1"] {
            assert!(ca.leaf(bad).is_err(), "{bad:?}");
        }

        let (other, _) = CertAuthority::load_or_create(&root.0.join("other")).unwrap();
        assert!(!verify(&other.leaf("localhost").unwrap(), "localhost"));
    }
}
