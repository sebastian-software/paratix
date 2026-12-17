//! Unit tests of `auth.rs`: key decoding, passphrases, identity fingerprints.

use super::*;
use crate::secret::tests::assert_zeroize_on_drop;
use russh::keys::ssh_encoding::Mpint;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::{DsaKeypair, DsaPrivateKey, Ed25519Keypair, KeypairData};
use russh::keys::ssh_key::public::DsaPublicKey;
use russh::keys::ssh_key::{Cipher, Error as KeyError, Kdf, LineEnding};
use russh::keys::{encode_pkcs8_pem, encode_pkcs8_pem_encrypted, Certificate, EcdsaCurve};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Fingerprint of `ed25519_key(7)`, computed independently with Node's
/// crypto module: SHA-256 over the SSH public key blob, base64 without
/// padding, like `computeFingerprint` in packages/paratix/src/knownHosts.ts.
const SEED_7_FINGERPRINT: &str = "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE";

const PASSPHRASE: &[u8] = b"correct horse battery staple";
const WRONG_PASSPHRASE: &[u8] = b"not-the-passphrase-c0ffee";

#[test]
fn secrets_of_every_auth_request_are_zeroizing() {
    for request in [
        AuthRequest::KeyFile {
            file: KeyFile {
                key: SecretBytes::default(),
                passphrase: Some(SecretBytes::default()),
            },
            certificate: Some(SecretBytes::default()),
        },
        AuthRequest::Password(SecretBytes::default()),
    ] {
        match &request {
            AuthRequest::KeyFile { file, certificate } => {
                assert_zeroize_on_drop(&file.key);
                if let Some(passphrase) = &file.passphrase {
                    assert_zeroize_on_drop(passphrase);
                }
                if let Some(certificate) = certificate {
                    assert_zeroize_on_drop(certificate);
                }
            }
            AuthRequest::Password(bytes) => assert_zeroize_on_drop(bytes),
            AuthRequest::Agent(_) => {}
        }
    }
}

/// The preflight decodes the key file off the runtime workers and keeps the
/// error mapping of the synchronous decoder.
#[tokio::test]
async fn the_preflight_decrypts_on_the_blocking_pool() -> TestResult {
    let key = ed25519_key(7)?;
    let text = encrypted_openssh(&key, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let request = |passphrase: Option<&[u8]>| AuthRequest::KeyFile {
        file: KeyFile {
            key: Zeroizing::new(text.as_bytes().to_vec()),
            passphrase: passphrase.map(|p| Zeroizing::new(p.to_vec())),
        },
        certificate: None,
    };
    let prepared = prepare_auth(request(Some(PASSPHRASE)))
        .await
        .map_err(|err| err.to_string())?;
    assert!(
        matches!(&prepared, AuthInput::PrivateKey(decoded)
            if decoded.public_key().key_data() == key.public_key().key_data()),
        "the decoded key matches"
    );
    let code = |result: BindingResult<AuthInput>| result.err().map(|err| err.code);
    assert_eq!(
        code(prepare_auth(request(None)).await),
        Some(Code::EncryptedKey)
    );
    assert_eq!(
        code(prepare_auth(request(Some(WRONG_PASSPHRASE))).await),
        Some(Code::KeyDecryptFailed)
    );
    Ok(())
}

fn openssh_text(key_data: KeypairData) -> Result<Zeroizing<String>, KeyError> {
    PrivateKey::new(key_data, "ssh-native-unit")?.to_openssh(LineEnding::LF)
}

fn is_unsupported(result: &BindingResult<impl Sized>, detail: &str) -> bool {
    matches!(result, Err(err) if err.code == Code::UnsupportedKey && err.detail == detail)
}

fn ed25519_key(seed: u8) -> Result<PrivateKey, KeyError> {
    PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
        "ssh-native-unit",
    )
}

/// The OpenSSH format `ssh-keygen -N` writes (aes256-ctr, bcrypt-pbkdf);
/// one KDF round keeps the test fast.
fn encrypted_openssh(key: &PrivateKey, passphrase: &[u8]) -> Result<PrivateKey, KeyError> {
    let kdf = Kdf::Bcrypt {
        salt: vec![9; 16],
        rounds: 1,
    };
    key.encrypt_with(Cipher::Aes256Ctr, kdf, 0x1234_5678, passphrase)
}

/// Flips the first check integer of an encrypted OpenSSH key. aes256-ctr has
/// no authentication tag, so the ciphertext ends the file.
fn corrupted_openssh(encrypted: &PrivateKey) -> Result<Zeroizing<String>, KeyError> {
    let mut bytes = encrypted.to_bytes()?;
    let ciphertext = encrypted.key_data().encrypted().map_or(0, <[u8]>::len);
    let index = bytes.len() - ciphertext;
    bytes[index] ^= 0xff;
    PrivateKey::from_bytes(&bytes)?.to_openssh(LineEnding::LF)
}

fn code_of(result: &BindingResult<PrivateKey>) -> Option<Code> {
    result.as_ref().err().map(|err| err.code)
}

fn message_of(result: &BindingResult<PrivateKey>) -> String {
    result
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn assert_no_passphrase(message: &str) {
    for secret in [PASSPHRASE, WRONG_PASSPHRASE] {
        let secret = String::from_utf8_lossy(secret);
        assert!(!message.contains(secret.as_ref()), "{message}");
    }
}

fn same_public_key(result: &BindingResult<PrivateKey>, expected: &PrivateKey) -> bool {
    matches!(result, Ok(key) if key.public_key().key_data() == expected.public_key().key_data())
}

#[test]
fn rejects_an_openssh_dsa_key_as_unsupported() -> Result<(), KeyError> {
    // Arbitrary positive components: decoding does not check the DSA math.
    // `from_bytes` takes an unsigned big-endian magnitude, so any leading
    // byte yields a positive mpint.
    let mpint = |byte: u8| Mpint::from_bytes(&[byte; 20]);
    let public = DsaPublicKey::new(mpint(0x11)?, mpint(0x22)?, mpint(0x33)?, mpint(0x44)?)?;
    let private = DsaPrivateKey::new(mpint(0x55)?)?;
    let text = openssh_text(KeypairData::Dsa(DsaKeypair::new(public, private)?))?;
    assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

    let result = decode_private_key(&text, None);
    assert!(is_unsupported(&result, "ssh-dss"), "{:?}", result.err());
    Ok(())
}

#[test]
fn accepts_an_openssh_ed25519_key() -> Result<(), KeyError> {
    let keypair = Ed25519Keypair::from_seed(&[7; 32]);
    let text = openssh_text(KeypairData::Ed25519(keypair))?;
    let result = decode_private_key(&text, None);
    assert!(
        matches!(&result, Ok(key) if key.algorithm() == Algorithm::Ed25519),
        "{:?}",
        result.err()
    );
    Ok(())
}

#[test]
fn only_signable_algorithms_pass() -> Result<(), KeyError> {
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Rsa { hash: None },
    ] {
        assert!(ensure_signable(&algorithm).is_ok(), "{algorithm}");
    }
    for algorithm in [
        Algorithm::Dsa,
        Algorithm::SkEd25519,
        Algorithm::SkEcdsaSha2NistP256,
        Algorithm::new("ssh-unknown@example.com")?,
    ] {
        let result = ensure_signable(&algorithm);
        assert!(is_unsupported(&result, algorithm.as_str()), "{algorithm}");
    }
    Ok(())
}

#[test]
fn keyboard_interactive_answers_are_zeroizing() {
    let password = Zeroizing::new("secret".to_owned());
    let answers = keyboard_interactive_answers(2, &password);
    assert_zeroize_on_drop(&answers);
    assert_eq!(answers.len(), 2);
}

#[test]
fn decrypts_an_encrypted_openssh_key_with_the_passphrase() -> TestResult {
    let key = ed25519_key(7)?;
    let text = encrypted_openssh(&key, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    assert!(text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    let result = decode_private_key(&text, Some(PASSPHRASE));
    assert!(same_public_key(&result, &key), "{:?}", result.err());
    Ok(())
}

#[test]
fn an_encrypted_key_without_a_passphrase_is_encrypted_key() -> TestResult {
    let text = encrypted_openssh(&ed25519_key(7)?, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let result = decode_private_key(&text, None);
    assert_eq!(code_of(&result), Some(Code::EncryptedKey));
    let message = message_of(&result);
    assert!(message.contains("set the passphrase option"), "{message}");
    assert!(!message.contains("not supported"), "{message}");
    Ok(())
}

#[test]
fn a_wrong_passphrase_is_key_decrypt_failed() -> TestResult {
    let text = encrypted_openssh(&ed25519_key(7)?, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let result = decode_private_key(&text, Some(WRONG_PASSPHRASE));
    assert_eq!(code_of(&result), Some(Code::KeyDecryptFailed));
    let message = message_of(&result);
    assert!(
        message.starts_with("KEY_DECRYPT_FAILED||")
            && message.contains("wrong passphrase or corrupted key file"),
        "{message}"
    );
    assert_no_passphrase(&message);
    Ok(())
}

#[test]
fn a_non_utf8_passphrase_for_an_encrypted_key_is_key_decrypt_failed() -> TestResult {
    let text = encrypted_openssh(&ed25519_key(7)?, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let result = decode_private_key(&text, Some(&[0xff, 0xfe, 0x00]));
    assert_eq!(code_of(&result), Some(Code::KeyDecryptFailed));
    Ok(())
}

#[test]
fn a_corrupted_encrypted_key_with_the_passphrase_is_key_decrypt_failed() -> TestResult {
    let encrypted = encrypted_openssh(&ed25519_key(7)?, PASSPHRASE)?;
    let text = corrupted_openssh(&encrypted)?;
    let result = decode_private_key(&text, Some(PASSPHRASE));
    assert_eq!(code_of(&result), Some(Code::KeyDecryptFailed));
    assert_no_passphrase(&message_of(&result));
    // Without a passphrase the same file stays ENCRYPTED_KEY.
    assert_eq!(
        code_of(&decode_private_key(&text, None)),
        Some(Code::EncryptedKey)
    );
    Ok(())
}

#[test]
fn a_passphrase_for_an_unencrypted_key_is_ignored() -> TestResult {
    let key = ed25519_key(7)?;
    let openssh = key.to_openssh(LineEnding::LF)?;
    let result = decode_private_key(&openssh, Some(PASSPHRASE));
    assert!(same_public_key(&result, &key), "{:?}", result.err());

    // russh would try to decrypt a plain PKCS#8 file given a passphrase.
    let mut pkcs8 = Vec::new();
    encode_pkcs8_pem(&key, &mut pkcs8)?;
    let pkcs8 = String::from_utf8(pkcs8)?;
    assert!(pkcs8.starts_with("-----BEGIN PRIVATE KEY-----"));
    let result = decode_private_key(&pkcs8, Some(PASSPHRASE));
    assert!(same_public_key(&result, &key), "{:?}", result.err());
    Ok(())
}

#[test]
fn decrypts_an_encrypted_pkcs8_key_and_maps_its_failures() -> TestResult {
    let key = ed25519_key(7)?;
    let mut pem = Vec::new();
    encode_pkcs8_pem_encrypted(&key, PASSPHRASE, 1_000, &mut pem)?;
    let pem = String::from_utf8(pem)?;
    assert!(pem.starts_with(ENCRYPTED_PKCS8_HEADER));

    let result = decode_private_key(&pem, Some(PASSPHRASE));
    assert!(same_public_key(&result, &key), "{:?}", result.err());
    assert_eq!(
        code_of(&decode_private_key(&pem, None)),
        Some(Code::EncryptedKey)
    );
    let result = decode_private_key(&pem, Some(WRONG_PASSPHRASE));
    assert_eq!(code_of(&result), Some(Code::KeyDecryptFailed));
    assert_no_passphrase(&message_of(&result));
    Ok(())
}

#[test]
fn fingerprints_a_decrypted_key_file_like_openssh() -> TestResult {
    let key = ed25519_key(7)?;
    let text = encrypted_openssh(&key, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let file = KeyFile {
        key: Zeroizing::new(text.as_bytes().to_vec()),
        passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
    };
    let decoded = decode_key_bytes(file).map_err(|err| err.to_string())?;
    assert_eq!(
        fingerprint(decoded.public_key().key_data()),
        SEED_7_FINGERPRINT
    );
    Ok(())
}

#[test]
fn an_agent_key_identity_reports_kind_and_fingerprint() -> TestResult {
    let key = ed25519_key(7)?;
    let identity = AgentIdentity::PublicKey {
        key: key.public_key().clone(),
        comment: "agent-comment".into(),
    };
    assert_eq!(
        agent_identity(&identity),
        ("key", SEED_7_FINGERPRINT.to_owned())
    );
    Ok(())
}

fn user_certificate(subject: &PrivateKey, ca: &PrivateKey) -> Result<Certificate, KeyError> {
    let key_data = subject.public_key().key_data().clone();
    let mut builder = Builder::new(vec![0; 16], key_data, 0, u64::MAX)?;
    builder
        .cert_type(CertType::User)?
        .valid_principal("ssh-native-unit")?;
    builder.sign(ca)
}

#[test]
fn certificate_identities_report_the_certified_public_key() -> TestResult {
    let subject = ed25519_key(7)?;
    let ca = ed25519_key(8)?;
    let certificate = user_certificate(&subject, &ca)?;
    let (kind, agent_fingerprint) = agent_identity(&AgentIdentity::Certificate {
        certificate: certificate.clone(),
        comment: String::new(),
    });
    assert_eq!(kind, "certificate");
    assert_eq!(agent_fingerprint, SEED_7_FINGERPRINT);
    assert_ne!(agent_fingerprint, fingerprint(ca.public_key().key_data()));
    // certificate_auth fingerprints the same certified key.
    assert_eq!(fingerprint(certificate.public_key()), SEED_7_FINGERPRINT);
    Ok(())
}

#[test]
fn a_file_certificate_accepts_an_encrypted_key_with_its_passphrase() -> TestResult {
    let subject = ed25519_key(7)?;
    let ca = ed25519_key(8)?;
    let certificate = user_certificate(&subject, &ca)?.to_openssh()?;
    let encrypted = encrypted_openssh(&subject, PASSPHRASE)?.to_openssh(LineEnding::LF)?;
    let prepare = |passphrase: Option<&[u8]>| {
        FileCertificate::prepare(
            KeyFile {
                key: Zeroizing::new(encrypted.as_bytes().to_vec()),
                passphrase: passphrase.map(|p| Zeroizing::new(p.to_vec())),
            },
            Zeroizing::new(certificate.as_bytes().to_vec()),
        )
    };

    let prepared = prepare(Some(PASSPHRASE)).map_err(|err| err.to_string())?;
    assert_eq!(
        fingerprint(prepared.certificate.public_key()),
        SEED_7_FINGERPRINT
    );
    let missing = prepare(None).err().map(|err| err.code);
    assert_eq!(missing, Some(Code::EncryptedKey));
    let wrong = prepare(Some(WRONG_PASSPHRASE)).err().map(|err| err.code);
    assert_eq!(wrong, Some(Code::KeyDecryptFailed));
    Ok(())
}

/// A traditional encrypted PEM file with a placeholder body: the format
/// checks run before any decryption, so the body need not be a real key.
fn legacy_encrypted_pem(label: &str, cipher: &str) -> String {
    format!(
        "-----BEGIN {label} PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
         DEK-Info: {cipher},000102030405060708090A0B0C0D0E0F\n\n{}\n\
         -----END {label} PRIVATE KEY-----\n",
        "A".repeat(64)
    )
}

#[test]
fn unsupported_encrypted_pem_formats_fail_before_the_passphrase() {
    for (label, cipher) in [
        ("EC", "AES-128-CBC"),
        ("EC", "AES-256-CBC"),
        ("RSA", "AES-256-CBC"),
        ("RSA", "DES-EDE3-CBC"),
    ] {
        let pem = legacy_encrypted_pem(label, cipher);
        for passphrase in [None, Some(PASSPHRASE)] {
            let result = decode_private_key(&pem, passphrase);
            assert!(
                is_unsupported(&result, "encrypted-pem"),
                "{label} {cipher}: {:?}",
                result.err()
            );
        }
    }
}

#[test]
fn an_aes_128_cbc_rsa_pem_reaches_decryption() {
    let pem = legacy_encrypted_pem("RSA", "AES-128-CBC");
    assert_eq!(
        code_of(&decode_private_key(&pem, None)),
        Some(Code::EncryptedKey)
    );
    // The placeholder body cannot decrypt to a PKCS#1 key.
    let result = decode_private_key(&pem, Some(WRONG_PASSPHRASE));
    assert_eq!(code_of(&result), Some(Code::KeyDecryptFailed));
    assert_no_passphrase(&message_of(&result));
}

#[test]
fn an_unencrypted_pem_skips_the_legacy_format_check() -> TestResult {
    let key = ed25519_key(7)?;
    let mut pkcs8 = Vec::new();
    encode_pkcs8_pem(&key, &mut pkcs8)?;
    let pkcs8 = String::from_utf8(pkcs8)?;
    assert!(ensure_supported_encrypted_pem(&pkcs8).is_ok());
    let openssh = key.to_openssh(LineEnding::LF)?;
    assert!(ensure_supported_encrypted_pem(&openssh).is_ok());
    Ok(())
}
