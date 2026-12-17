//! ssign-pkcs11 — a PKCS#11 module that signs with a Certum SimplySign **cloud**
//! certificate over plain HTTPS.
//!
//! It exposes the cloud key to tools that speak PKCS#11 — osslsigncode is the one
//! documented and tested — so they can sign **every** Authenticode format (PE, MSI,
//! CAB, catalog, APPX, PowerShell…) while the cloud access, login and signature
//! are handled here. No SimplySign Desktop, no p11-kit bridge, no smart card.
//!
//! The heavy lifting (OAuth login, card/cert fetch, remote signature) lives in
//! [`ssign_core`]; this crate is the thin PKCS#11 skin over it, built on the
//! `native-pkcs11` framework (we only supply a [`Backend`]).
//!
//! Credentials and optional certificate selection are read from the environment
//! on first use:
//!   * `CERTUM_EMAIL`       — the account e-mail (required)
//!   * `CERTUM_OTP`         — the TOTP **seed**; the 6-digit code is derived here, or
//!   * `CERTUM_TOKEN`       — a current 6-digit code (takes precedence over `CERTUM_OTP`
//!     when both are set)
//!   * `CERTUM_CARD`        — optional cloud card serial (`cardno`) when an account
//!     holds multiple cards; picks the most recently issued valid code-signing
//!     certificate on that card
//!   * `CERTUM_CERT_SERIAL` — optional X.509 certificate serial number (hex); takes
//!     precedence over `CERTUM_CARD` when both are set

use std::error::Error;
use std::sync::{Arc, Mutex, Once};
use std::time::{SystemTime, UNIX_EPOCH};

use native_pkcs11::{CKR_OK, CK_FUNCTION_LIST_PTR_PTR, CK_RV};
use native_pkcs11_traits::{
    Backend, Certificate, KeyAlgorithm, KeySearchOptions, PrivateKey, PublicKey, Result,
    SignatureAlgorithm,
};
use pkcs11_sys::{
    CKR_ARGUMENTS_BAD, CKR_BUFFER_TOO_SMALL, CK_BYTE_PTR, CK_SESSION_HANDLE, CK_ULONG_PTR,
};
use ssign_core::card::Selector;
use ssign_core::session::CloudSession;

/// Human-readable label for the token, certificate and key objects.
const LABEL: &str = "Certum SimplySign (ssign)";

/// DER prefix of a SHA-256 `DigestInfo` (RFC 8017), followed by the 32-byte
/// digest. osslsigncode signs via `CKM_RSA_PKCS`, which hands us this whole
/// structure; the cloud instead wants the bare digest and wraps it itself, so
/// we peel the prefix off.
const SHA256_DIGESTINFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

fn boxed(msg: impl Into<String>) -> Box<dyn Error> {
    msg.into().into()
}

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// The ssign backend: opens one Certum cloud session lazily and shares it.
struct CertumBackend {
    session: Mutex<Option<Arc<CloudSession>>>,
}

impl CertumBackend {
    fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    /// Return the shared session. Reuses a cached token when one is still
    /// valid (no OTP), otherwise logs in once and caches the result — so
    /// signing many files in a row (osslsigncode reloads us per file) doesn't
    /// replay the one-time code.
    fn session(&self) -> Result<Arc<CloudSession>> {
        let mut guard = self
            .session
            .lock()
            .map_err(|_| boxed("session lock poisoned"))?;
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let email = std::env::var("CERTUM_EMAIL").map_err(|_| boxed("CERTUM_EMAIL is not set"))?;
        let selector = Selector::new(
            std::env::var("CERTUM_CARD").ok(),
            std::env::var("CERTUM_CERT_SERIAL").ok(),
        );
        let (session, _) = CloudSession::load_or_open(&email, &selector, otp_code)
            .map_err(|e| boxed(format!("Certum cloud login / card fetch failed: {e:#}")))?;
        let session = Arc::new(session);
        *guard = Some(session.clone());
        Ok(session)
    }
}

impl Backend for CertumBackend {
    fn name(&self) -> String {
        "ssign".into()
    }

    fn find_all_certificates(&self) -> Result<Vec<Box<dyn Certificate>>> {
        Ok(vec![Box::new(CertumCert::new(self.session()?))])
    }

    fn find_private_key(&self, query: KeySearchOptions) -> Result<Option<Arc<dyn PrivateKey>>> {
        let session = self.session()?;
        let matches = match query {
            KeySearchOptions::Id(id) => id == session.key_id(),
            KeySearchOptions::Label(label) => label == LABEL,
        };
        Ok(matches.then(|| Arc::new(CertumKey { session }) as Arc<dyn PrivateKey>))
    }

    fn find_public_key(&self, _query: KeySearchOptions) -> Result<Option<Box<dyn PublicKey>>> {
        Ok(Some(Box::new(CertumPublic {
            session: self.session()?,
        })))
    }

    fn find_all_private_keys(&self) -> Result<Vec<Arc<dyn PrivateKey>>> {
        Ok(vec![Arc::new(CertumKey {
            session: self.session()?,
        })])
    }

    fn find_all_public_keys(&self) -> Result<Vec<Arc<dyn PublicKey>>> {
        Ok(vec![Arc::new(CertumPublic {
            session: self.session()?,
        })])
    }

    fn generate_key(
        &self,
        _algorithm: KeyAlgorithm,
        _label: Option<&str>,
    ) -> Result<Arc<dyn PrivateKey>> {
        Err(boxed(
            "ssign is a cloud signing module; it cannot generate keys",
        ))
    }
}

// ---------------------------------------------------------------------------
// Certificate / PublicKey / PrivateKey objects
// ---------------------------------------------------------------------------

struct CertumCert {
    session: Arc<CloudSession>,
    public: CertumPublic,
}

impl CertumCert {
    fn new(session: Arc<CloudSession>) -> Self {
        Self {
            public: CertumPublic {
                session: session.clone(),
            },
            session,
        }
    }
}

impl std::fmt::Debug for CertumCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertumCert(Certum SimplySign)")
    }
}

impl Certificate for CertumCert {
    fn id(&self) -> Vec<u8> {
        self.session.key_id().to_vec()
    }
    fn label(&self) -> String {
        LABEL.into()
    }
    fn to_der(&self) -> Vec<u8> {
        self.session.certificate_der().to_vec()
    }
    fn public_key(&self) -> &dyn PublicKey {
        &self.public
    }
    fn delete(self: Box<Self>) {}
    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }
}

struct CertumPublic {
    session: Arc<CloudSession>,
}

impl std::fmt::Debug for CertumPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertumPublic(Certum SimplySign)")
    }
}

impl PublicKey for CertumPublic {
    fn id(&self) -> Vec<u8> {
        self.session.key_id().to_vec()
    }
    fn label(&self) -> String {
        LABEL.into()
    }
    fn to_der(&self) -> Vec<u8> {
        self.session.public_key_der().to_vec()
    }
    fn verify(
        &self,
        _algorithm: &SignatureAlgorithm,
        _data: &[u8],
        _signature: &[u8],
    ) -> Result<()> {
        Err(boxed("ssign does not verify signatures"))
    }
    fn delete(self: Box<Self>) {}
    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }
}

struct CertumKey {
    session: Arc<CloudSession>,
}

impl PrivateKey for CertumKey {
    fn id(&self) -> Vec<u8> {
        self.session.key_id().to_vec()
    }
    fn label(&self) -> String {
        LABEL.into()
    }

    fn sign(&self, algorithm: &SignatureAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
        let digest = digest_to_sign(algorithm, data)?;
        sign_once(self.session.key_id(), digest, || {
            self.session
                .sign_sha256(&digest)
                .map_err(|e| boxed(format!("cloud signature failed: {e:#}")))
        })
    }

    fn delete(&self) {}

    fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::Rsa
    }
}

/// The last signature made: the key, the digest, the signature.
type LastSignature = Option<(Vec<u8>, [u8; 32], Vec<u8>)>;
static LAST_SIGNATURE: Mutex<LastSignature> = Mutex::new(None);

/// A caller may ask for the length of the signature before the signature, and
/// native-pkcs11 signs on both calls. PKCS#1 v1.5 is deterministic: answer the
/// second call with the first one's signature rather than ask the cloud again.
fn sign_once(
    key_id: &[u8],
    digest: [u8; 32],
    sign: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut last = LAST_SIGNATURE
        .lock()
        .map_err(|_| boxed("signature lock poisoned"))?;
    if let Some((key, signed, signature)) = last.as_ref() {
        if key == key_id && *signed == digest {
            return Ok(signature.clone());
        }
    }
    let signature = sign()?;
    *last = Some((key_id.to_vec(), digest, signature.clone()));
    Ok(signature)
}

/// The 32-byte SHA-256 digest the cloud signs, from what the PKCS#11 caller
/// passed for `algorithm`.
fn digest_to_sign(algorithm: &SignatureAlgorithm, data: &[u8]) -> Result<[u8; 32]> {
    match algorithm {
        // CKM_SHA256_RSA_PKCS (jsign / Java SunPKCS11, pkcs11-tool): the caller
        // passes the message itself, possibly over C_SignUpdate/C_SignFinal, and
        // the token hashes it. Whatever its length, it is never a digest.
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok(ssign_core::authenticode::sha256(data)),
        // CKM_RSA_PKCS (osslsigncode): a DER SHA-256 DigestInfo.
        SignatureAlgorithm::RsaPkcs1v15Raw => sha256_from_digestinfo(data),
        other => Err(boxed(format!(
            "unsupported algorithm {other:?}; the Certum cloud cert signs SHA-256 RSA PKCS#1 v1.5 only"
        ))),
    }
}

/// Peel a SHA-256 `DigestInfo` (or accept a bare digest) down to 32 bytes.
fn sha256_from_digestinfo(data: &[u8]) -> Result<[u8; 32]> {
    if data.len() == SHA256_DIGESTINFO_PREFIX.len() + 32
        && data[..SHA256_DIGESTINFO_PREFIX.len()] == SHA256_DIGESTINFO_PREFIX
    {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&data[SHA256_DIGESTINFO_PREFIX.len()..]);
        Ok(digest)
    } else if let Ok(digest) = <[u8; 32]>::try_from(data) {
        // Some callers hand a bare digest even with CKM_RSA_PKCS.
        Ok(digest)
    } else {
        Err(boxed(format!(
            "expected a SHA-256 DigestInfo (51 bytes) or a bare 32-byte digest; got {} bytes (only SHA-256 is supported)",
            data.len()
        )))
    }
}

/// Resolve the current 6-digit code from the environment — only needed when
/// there's no valid cached session to reuse.
fn otp_code() -> Result<String> {
    if let Ok(code) = std::env::var("CERTUM_TOKEN") {
        return Ok(code);
    }
    let seed = std::env::var("CERTUM_OTP").map_err(|_| {
        boxed("no valid cached session; set CERTUM_OTP (TOTP seed) or CERTUM_TOKEN (6-digit code) to log in")
    })?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| boxed(format!("system clock before 1970: {e}")))?
        .as_secs();
    let code = ssign_core::otp::Totp::parse(&seed)
        .map_err(|e| boxed(format!("invalid CERTUM_OTP seed: {e:#}")))?
        .code_at(now);
    Ok(code)
}

// ---------------------------------------------------------------------------
// PKCS#11 entry point
// ---------------------------------------------------------------------------

static REGISTER: Once = Once::new();

/// `C_SignFinal`, which native-pkcs11 refuses without a signature buffer.
/// PKCS#11 lets a caller ask for the length that way first (OpenSC 0.27 does).
///
/// # Safety
/// As PKCS#11 requires: `signature_len` valid, and `signature` null or as long
/// as `*signature_len` says.
unsafe extern "C" fn sign_final(
    session: CK_SESSION_HANDLE,
    signature: CK_BYTE_PTR,
    signature_len: CK_ULONG_PTR,
) -> CK_RV {
    if !signature.is_null() || signature_len.is_null() {
        return native_pkcs11::C_SignFinal(session, signature, signature_len);
    }
    // A buffer that cannot hold it: native-pkcs11 makes the signature, says so,
    // and leaves the operation open for the real call.
    let (mut byte, mut none) = (0u8, 0);
    match native_pkcs11::C_SignFinal(session, &mut byte, &mut none) {
        CKR_BUFFER_TOO_SMALL => match LAST_SIGNATURE.lock().ok().as_deref() {
            Some(Some((_, _, signature))) => {
                *signature_len = signature.len() as _;
                CKR_OK
            }
            _ => CKR_ARGUMENTS_BAD,
        },
        other => other,
    }
}

/// The one exported PKCS#11 symbol. It registers our backend once, then hands
/// back native-pkcs11's function table (which routes every other call through
/// the backend), with our `C_SignFinal` in it.
///
/// # Safety
/// `pp_function_list` must be a valid, writable pointer as required by PKCS#11.
#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(pp_function_list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if pp_function_list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    REGISTER.call_once(|| {
        native_pkcs11_traits::register_backend(Box::new(CertumBackend::new()));
        (*std::ptr::addr_of_mut!(native_pkcs11::FUNC_LIST)).C_SignFinal = Some(sign_final);
    });
    *pp_function_list = std::ptr::addr_of_mut!(native_pkcs11::FUNC_LIST);
    CKR_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digestinfo(digest: &[u8; 32]) -> Vec<u8> {
        [&SHA256_DIGESTINFO_PREFIX[..], digest].concat()
    }

    #[test]
    fn sha256_rsa_pkcs_hashes_the_message() {
        let message = b"signed attributes of an Authenticode signature";
        let digest = digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Sha256, message).unwrap();
        assert_eq!(digest, ssign_core::authenticode::sha256(message));
    }

    /// A message that happens to look like a digest or a DigestInfo is still a
    /// message under CKM_SHA256_RSA_PKCS, and must be hashed.
    #[test]
    fn sha256_rsa_pkcs_never_guesses_from_the_length() {
        let message32 = [0x42u8; 32];
        let message51 = digestinfo(&[0x42u8; 32]);
        for message in [&message32[..], &message51[..]] {
            let digest = digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Sha256, message).unwrap();
            assert_eq!(digest, ssign_core::authenticode::sha256(message));
        }
    }

    /// Both mechanisms must end up signing the same digest for the same message,
    /// or osslsigncode and jsign would produce different signatures.
    #[test]
    fn both_mechanisms_sign_the_same_digest() {
        let message = b"same message, two mechanisms";
        let via_sha256 = digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Sha256, message).unwrap();
        let hashed = ssign_core::authenticode::sha256(message);
        let via_raw =
            digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Raw, &digestinfo(&hashed)).unwrap();
        assert_eq!(via_sha256, via_raw);
    }

    #[test]
    fn rsa_pkcs_accepts_a_bare_digest() {
        let digest = [7u8; 32];
        assert_eq!(
            digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Raw, &digest).unwrap(),
            digest
        );
    }

    /// A SHA-384 DigestInfo must be refused, not re-hashed into a signature
    /// that no verifier would accept.
    #[test]
    fn rsa_pkcs_rejects_other_digests() {
        let sha384_digestinfo = [
            &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ][..],
            &[0u8; 48],
        ]
        .concat();
        assert!(digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Raw, &sha384_digestinfo).is_err());
        assert!(digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Raw, b"not a digest").is_err());
    }

    #[test]
    fn other_algorithms_are_refused() {
        assert!(digest_to_sign(&SignatureAlgorithm::RsaPkcs1v15Sha384, b"x").is_err());
        assert!(digest_to_sign(&SignatureAlgorithm::Ecdsa, &[0u8; 32]).is_err());
    }

    const SIGNATURE: [u8; 256] = [0xa5; 256];
    static CLOUD_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A backend with one key that signs without the cloud.
    struct FakeBackend;
    #[derive(Debug)]
    struct FakeKey;

    impl PrivateKey for FakeKey {
        fn id(&self) -> Vec<u8> {
            vec![1]
        }
        fn label(&self) -> String {
            LABEL.into()
        }
        fn sign(&self, algorithm: &SignatureAlgorithm, data: &[u8]) -> Result<Vec<u8>> {
            sign_once(&[1], digest_to_sign(algorithm, data)?, || {
                CLOUD_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(SIGNATURE.to_vec())
            })
        }
        fn delete(&self) {}
        fn algorithm(&self) -> KeyAlgorithm {
            KeyAlgorithm::Rsa
        }
    }

    impl Backend for FakeBackend {
        fn name(&self) -> String {
            "fake".into()
        }
        fn find_all_certificates(&self) -> Result<Vec<Box<dyn Certificate>>> {
            Ok(vec![])
        }
        fn find_private_key(&self, _: KeySearchOptions) -> Result<Option<Arc<dyn PrivateKey>>> {
            Ok(Some(Arc::new(FakeKey)))
        }
        fn find_public_key(&self, _: KeySearchOptions) -> Result<Option<Box<dyn PublicKey>>> {
            Ok(None)
        }
        fn find_all_private_keys(&self) -> Result<Vec<Arc<dyn PrivateKey>>> {
            Ok(vec![Arc::new(FakeKey)])
        }
        fn find_all_public_keys(&self) -> Result<Vec<Arc<dyn PublicKey>>> {
            Ok(vec![])
        }
        fn generate_key(&self, _: KeyAlgorithm, _: Option<&str>) -> Result<Arc<dyn PrivateKey>> {
            Err(boxed("no"))
        }
    }

    /// The length query OpenSC 0.27 makes: C_SignFinal without a buffer, then
    /// with one. One cloud signature, and the operation ends.
    #[test]
    fn sign_final_gives_the_length_first() {
        use native_pkcs11::{
            C_FindObjects, C_FindObjectsFinal, C_FindObjectsInit, C_GetSlotList, C_Initialize,
            C_OpenSession, C_SignInit, C_SignUpdate,
        };
        use pkcs11_sys::*;
        use std::ptr::null_mut;

        native_pkcs11_traits::register_backend(Box::new(FakeBackend));
        unsafe {
            assert_eq!(C_Initialize(null_mut()), CKR_OK);
            let (mut slot, mut slots) = (0, 1);
            assert_eq!(C_GetSlotList(CK_TRUE, &mut slot, &mut slots), CKR_OK);
            let mut session = 0;
            let rv = C_OpenSession(slot, CKF_SERIAL_SESSION, null_mut(), None, &mut session);
            assert_eq!(rv, CKR_OK);

            let mut class = CKO_PRIVATE_KEY;
            let mut template = CK_ATTRIBUTE {
                type_: CKA_CLASS,
                pValue: std::ptr::addr_of_mut!(class).cast(),
                ulValueLen: std::mem::size_of_val(&class) as _,
            };
            assert_eq!(C_FindObjectsInit(session, &mut template, 1), CKR_OK);
            let (mut key, mut found) = (0, 0);
            assert_eq!(C_FindObjects(session, &mut key, 1, &mut found), CKR_OK);
            assert_eq!(found, 1);
            assert_eq!(C_FindObjectsFinal(session), CKR_OK);

            let mut len = 0;
            assert_ne!(sign_final(session, null_mut(), &mut len), CKR_OK); // no operation yet

            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_SHA256_RSA_PKCS,
                pParameter: null_mut(),
                ulParameterLen: 0,
            };
            assert_eq!(C_SignInit(session, &mut mechanism, key), CKR_OK);
            for part in [b"one ".to_vec(), b"two".to_vec()] {
                let mut part = part;
                assert_eq!(
                    C_SignUpdate(session, part.as_mut_ptr(), part.len() as _),
                    CKR_OK
                );
            }
            assert_eq!(sign_final(session, null_mut(), &mut len), CKR_OK);
            assert_eq!(len as usize, SIGNATURE.len());
            let mut signature = [0u8; 256];
            assert_eq!(
                sign_final(session, signature.as_mut_ptr(), &mut len),
                CKR_OK
            );
            assert_eq!(signature, SIGNATURE);
            assert_eq!(CLOUD_CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
            // the operation is over
            assert_ne!(
                sign_final(session, signature.as_mut_ptr(), &mut len),
                CKR_OK
            );
        }
    }
}
