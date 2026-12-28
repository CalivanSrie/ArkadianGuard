use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const KEY_LEN: usize = 32;
const MAX_PEM: usize = 4 * 1024;

pub const SIGNATURE_LEN: usize = 64;
pub const NAMESPACE_RELEASE: &str = "arkadianguard-release";
pub const NAMESPACE_UPDATE: &str = "arkguard-update";
pub const NAMESPACE_AI_CATALOG: &str = "arkguard-ai-catalog";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SigError {
    Malformed { detail: String },
    PrivateKey,
    BadSignature,
    Revoked { fingerprint: String },
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigError::Malformed { detail } => write!(f, "cannot read the signature/key: {detail}"),
            SigError::PrivateKey => write!(
                f,
                "this is a private key — it must never leave the owner's key folder · a check needs the public key only"
            ),
            SigError::BadSignature => write!(
                f,
                "the signature does not match any trusted key — the file was changed, the signature is forged, or someone else signed it; do not use this file"
            ),
            SigError::Revoked { fingerprint } => write!(
                f,
                "key {fingerprint} was revoked by the owner — do not use files signed with it"
            ),
        }
    }
}

impl std::error::Error for SigError {}

fn malformed(detail: impl Into<String>) -> SigError {
    SigError::Malformed {
        detail: detail.into(),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    key: [u8; KEY_LEN],
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

impl PublicKey {
    pub fn parse_pem(text: &str) -> Result<Self, SigError> {
        if text.len() > MAX_PEM {
            return Err(malformed("key file is unusually large"));
        }
        let text = text.trim().trim_start_matches('\u{feff}');
        if text.contains("PRIVATE KEY") {
            return Err(SigError::PrivateKey);
        }
        let body = text
            .strip_prefix(PEM_BEGIN)
            .and_then(|t| t.strip_suffix(PEM_END))
            .ok_or_else(|| malformed("not a public key file (no BEGIN/END PUBLIC KEY line)"))?;
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        Self::from_base64(&b64)
    }

    pub fn from_base64(text: &str) -> Result<Self, SigError> {
        let der = STANDARD
            .decode(text.trim())
            .map_err(|e| malformed(format!("broken key base64 ({e})")))?;
        Self::from_der(&der)
    }

    fn from_der(der: &[u8]) -> Result<Self, SigError> {
        let raw = der
            .strip_prefix(SPKI_PREFIX.as_slice())
            .ok_or_else(|| malformed("not an Ed25519 public key"))?;
        let key: [u8; KEY_LEN] = raw
            .try_into()
            .map_err(|_| malformed("an Ed25519 key must be 32 bytes"))?;
        VerifyingKey::from_bytes(&key).map_err(|_| malformed("invalid Ed25519 key"))?;
        Ok(PublicKey { key })
    }

    fn der(&self) -> Vec<u8> {
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(&self.key);
        der
    }

    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", hex(&Sha256::digest(self.der())))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.key)
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.der())
    }

    pub fn to_pem(&self) -> String {
        format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", self.to_base64())
    }

    pub fn signs(&self, signature: &[u8; SIGNATURE_LEN], data: &[u8]) -> bool {
        VerifyingKey::from_bytes(&self.key).is_ok_and(|key| {
            key.verify_strict(data, &Signature::from_bytes(signature))
                .is_ok()
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn signed_bytes(namespace: &str, message: &[u8]) -> Vec<u8> {
    if namespace == NAMESPACE_RELEASE {
        return message.to_vec();
    }
    let mut data = Vec::with_capacity(namespace.len() + 1 + message.len());
    data.extend_from_slice(namespace.as_bytes());
    data.push(0);
    data.extend_from_slice(message);
    data
}

pub fn parse_signature(signature: &[u8]) -> Result<[u8; SIGNATURE_LEN], SigError> {
    signature.try_into().map_err(|_| {
        malformed(format!(
            "an Ed25519 signature is {SIGNATURE_LEN} bytes, this is {}",
            signature.len()
        ))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verified {
    pub fingerprint: String,
}

pub fn verify(
    message: &[u8],
    signature: &[u8],
    namespace: &str,
    trusted: &[PublicKey],
) -> Result<Verified, SigError> {
    let signature = parse_signature(signature)?;
    let data = signed_bytes(namespace, message);
    trusted
        .iter()
        .find(|k| k.signs(&signature, &data))
        .map(|k| Verified {
            fingerprint: k.fingerprint(),
        })
        .ok_or(SigError::BadSignature)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::{Path, PathBuf};

    fn fx(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/signing")
            .join(name)
    }

    fn read(name: &str) -> String {
        std::fs::read_to_string(fx(name)).unwrap()
    }

    fn bytes(name: &str) -> Vec<u8> {
        std::fs::read(fx(name)).unwrap()
    }

    fn release_key() -> PublicKey {
        PublicKey::parse_pem(&read("release-test.pub.pem")).unwrap()
    }

    pub(crate) fn test_signer(seed: u8) -> (SigningKey, PublicKey) {
        let signer = SigningKey::from_bytes(&[seed; KEY_LEN]);
        let mut der = SPKI_PREFIX.to_vec();
        der.extend_from_slice(signer.verifying_key().as_bytes());
        let public = PublicKey::from_der(&der).unwrap();
        (signer, public)
    }

    pub(crate) fn test_sign(signer: &SigningKey, namespace: &str, message: &[u8]) -> Vec<u8> {
        signer
            .sign(&signed_bytes(namespace, message))
            .to_bytes()
            .to_vec()
    }

    #[test]
    fn dep_2_real_openssl_signature_and_fingerprint_verify() {
        let key = release_key();
        assert!(
            read("fingerprints.txt").contains(&key.fingerprint()),
            "{}",
            key.fingerprint()
        );
        let ok = verify(
            &bytes("message.txt"),
            &bytes("message.txt.sig"),
            NAMESPACE_RELEASE,
            std::slice::from_ref(&key),
        )
        .unwrap();
        assert_eq!(ok.fingerprint, key.fingerprint());
        assert_eq!(PublicKey::parse_pem(&key.to_pem()).unwrap(), key);
        assert_eq!(PublicKey::from_base64(&key.to_base64()).unwrap(), key);
        assert_eq!(key.to_hex().len(), 64);
    }

    #[test]
    fn dep_2_tampering_or_another_key_fail() {
        let key = release_key();
        let other = PublicKey::parse_pem(&read("other-test.pub.pem")).unwrap();
        let msg = bytes("message.txt");
        let sig = bytes("message.txt.sig");
        let fails = |m: &[u8], s: &[u8], k: &[PublicKey]| {
            matches!(
                verify(m, s, NAMESPACE_RELEASE, k),
                Err(SigError::BadSignature)
            )
        };
        let mut tampered = msg.clone();
        tampered[0] ^= 1;
        assert!(fails(&tampered, &sig, std::slice::from_ref(&key)));
        assert!(fails(&msg, &sig, std::slice::from_ref(&other)));
        assert!(fails(&msg, &sig, &[]));
        let mut flipped = sig.clone();
        flipped[5] ^= 1;
        assert!(fails(&msg, &flipped, std::slice::from_ref(&key)));
        verify(&msg, &sig, NAMESPACE_RELEASE, &[other, key]).unwrap();
    }

    #[test]
    fn dep_2_a_signature_for_one_purpose_never_passes_for_another() {
        let (signer, public) = test_signer(7);
        let trusted = std::slice::from_ref(&public);
        let msg = b"{\"format\":1}";
        let release = test_sign(&signer, NAMESPACE_RELEASE, msg);
        let update = test_sign(&signer, NAMESPACE_UPDATE, msg);
        let catalog = test_sign(&signer, NAMESPACE_AI_CATALOG, msg);
        verify(msg, &release, NAMESPACE_RELEASE, trusted).unwrap();
        verify(msg, &update, NAMESPACE_UPDATE, trusted).unwrap();
        verify(msg, &catalog, NAMESPACE_AI_CATALOG, trusted).unwrap();
        for (sig, namespace) in [
            (&release, NAMESPACE_UPDATE),
            (&release, NAMESPACE_AI_CATALOG),
            (&update, NAMESPACE_RELEASE),
            (&update, NAMESPACE_AI_CATALOG),
            (&catalog, NAMESPACE_RELEASE),
            (&catalog, NAMESPACE_UPDATE),
        ] {
            assert_eq!(
                verify(msg, sig, namespace, trusted),
                Err(SigError::BadSignature),
                "{namespace}"
            );
        }
        assert_eq!(signed_bytes(NAMESPACE_RELEASE, msg), msg);
        assert_eq!(&signed_bytes(NAMESPACE_UPDATE, b"x"), b"arkguard-update\0x");
    }

    #[test]
    fn io_2_malformed_keys_and_signatures_are_rejected_without_panic() {
        let key = release_key();
        for junk in [&b""[..], b"x", &[0u8; 63], &[0u8; 65]] {
            assert!(matches!(
                verify(b"x", junk, NAMESPACE_RELEASE, std::slice::from_ref(&key)),
                Err(SigError::Malformed { .. })
            ));
        }
        assert!(
            verify(
                b"x",
                &[0u8; 64],
                NAMESPACE_RELEASE,
                std::slice::from_ref(&key)
            )
            .is_err()
        );
        let spki = STANDARD.encode(SPKI_PREFIX);
        for bad in [
            String::new(),
            "hello".to_owned(),
            format!("{PEM_BEGIN}\n!!!\n{PEM_END}"),
            format!("{PEM_BEGIN}\n{spki}\n{PEM_END}"),
            format!("{PEM_BEGIN}\nAAAA\n{PEM_END}"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFwxPItuE0GbuFzsAV3CE3XjWWzKYu6ZkNmCwojYwhhJ"
                .to_owned(),
            format!("{PEM_BEGIN}\n{}\n{PEM_END}", "A".repeat(MAX_PEM + 1)),
        ] {
            assert!(matches!(
                PublicKey::parse_pem(&bad),
                Err(SigError::Malformed { .. })
            ));
        }
        let crlf = format!("\u{feff}{}", key.to_pem().replace('\n', "\r\n"));
        assert_eq!(PublicKey::parse_pem(&crlf).unwrap(), key);
    }

    #[test]
    fn dep_2_a_private_key_is_named_as_one() {
        for text in [
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----",
        ] {
            assert_eq!(PublicKey::parse_pem(text), Err(SigError::PrivateKey));
        }
    }

    #[cfg(windows)]
    #[test]
    fn dep_2_live_interop_with_openssl_in_both_directions() {
        use std::process::{Command, Stdio};
        let Some(openssl) = [
            r"C:\Program Files\Git\ucrt64\bin\openssl.exe",
            r"C:\Program Files\Git\mingw64\bin\openssl.exe",
            r"C:\Program Files\Git\usr\bin\openssl.exe",
        ]
        .iter()
        .find(|p| Path::new(p).is_file()) else {
            eprintln!("skipped: no openssl");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n);
        let run = |args: &[&str]| {
            Command::new(openssl)
                .current_dir(dir.path())
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(run(&["genpkey", "-algorithm", "ed25519", "-out", "k.pem"]));
        assert!(run(&["pkey", "-in", "k.pem", "-pubout", "-out", "p.pem"]));
        std::fs::write(path("m"), b"\x00binary\r\nmessage\xff").unwrap();
        assert!(run(&[
            "pkeyutl", "-sign", "-inkey", "k.pem", "-rawin", "-in", "m", "-out", "m.sig"
        ]));
        let public =
            PublicKey::parse_pem(&std::fs::read_to_string(path("p.pem")).unwrap()).unwrap();
        verify(
            &std::fs::read(path("m")).unwrap(),
            &std::fs::read(path("m.sig")).unwrap(),
            NAMESPACE_RELEASE,
            std::slice::from_ref(&public),
        )
        .unwrap();

        let (signer, ours) = test_signer(9);
        std::fs::write(path("arkadianguard.pub.pem"), ours.to_pem()).unwrap();
        std::fs::write(path("SHA256SUMS"), b"sums").unwrap();
        std::fs::write(
            path("SHA256SUMS.sig"),
            test_sign(&signer, NAMESPACE_RELEASE, b"sums"),
        )
        .unwrap();
        let check = [
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            "arkadianguard.pub.pem",
            "-rawin",
            "-in",
            "SHA256SUMS",
            "-sigfile",
            "SHA256SUMS.sig",
        ];
        assert!(run(&check));
        std::fs::write(path("SHA256SUMS"), b"sumz").unwrap();
        assert!(!run(&check));
    }
}
