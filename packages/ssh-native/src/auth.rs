//! Authentication flows: agent (keys and certificates), key file, password
//! with keyboard-interactive fallback.

use std::sync::Arc;

use napi_derive::napi;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use zeroize::Zeroizing;

use crate::error::{from_key_error, BindingError, BindingResult, Code};
use crate::file_certificate::FileCertificate;
use crate::handler::ClientHandler;
use crate::secret::{SecretAnswers, SecretBytes};

/// PEM header of an encrypted PKCS#8 key, matched per line like russh does.
const ENCRYPTED_PKCS8_HEADER: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

/// Marks an encrypted traditional ("legacy") PEM key (RFC 1421).
const ENCRYPTED_PEM_PROC_TYPE: &str = "Proc-Type: 4,ENCRYPTED";

/// PEM header of a PKCS#1 RSA key, the only legacy PEM russh can decrypt.
const RSA_PEM_HEADER: &str = "-----BEGIN RSA PRIVATE KEY-----";

/// The only legacy PEM cipher russh decrypts, matched as russh does.
const AES_128_CBC_DEK_INFO: &str = "DEK-Info: AES-128-CBC,";

/// A private key file and its optional passphrase, both copied out of the
/// JS buffers synchronously and zeroized on drop.
pub struct KeyFile {
    pub key: SecretBytes,
    /// Used only when the key file is encrypted; ignored otherwise, like
    /// OpenSSH does.
    pub passphrase: Option<SecretBytes>,
}

/// Authentication material as `connect` copies it out of the JS buffers,
/// before the key file is decoded.
pub enum AuthRequest {
    Agent(String),
    /// A key file and, for certificate login, the certificate bytes; all
    /// zeroized on drop.
    KeyFile {
        file: KeyFile,
        certificate: Option<SecretBytes>,
    },
    /// Copied out of the JS buffer synchronously; zeroized on drop.
    Password(SecretBytes),
}

/// Authentication material after the local preflight: key files are decoded
/// and decrypted, certificates verified.
pub enum AuthInput {
    Agent(String),
    /// Decoded (and decrypted) private key; ssh-key zeroizes it on drop.
    PrivateKey(Arc<PrivateKey>),
    /// Parsed, locally verified certificate and its zeroizing private key.
    Certificate(Box<FileCertificate>),
    /// Copied out of the JS buffer synchronously; zeroized on drop.
    Password(SecretBytes),
}

/// Local preflight before TCP: invalid local material fails with its own
/// code even when the host is unreachable. Decoding a key file can be slow
/// (bcrypt-pbkdf of an encrypted OpenSSH key), so it runs on the blocking
/// pool instead of a runtime worker.
pub async fn prepare_auth(request: AuthRequest) -> BindingResult<AuthInput> {
    match request {
        AuthRequest::Agent(socket) => Ok(AuthInput::Agent(socket)),
        AuthRequest::Password(bytes) => Ok(AuthInput::Password(bytes)),
        AuthRequest::KeyFile { file, certificate } => {
            tokio::task::spawn_blocking(move || prepare_key_file(file, certificate)).await?
        }
    }
}

/// Decodes the key file and, with a certificate, verifies it against the key.
/// Blocking: see [`prepare_auth`].
pub fn prepare_key_file(
    file: KeyFile,
    certificate: Option<SecretBytes>,
) -> BindingResult<AuthInput> {
    match certificate {
        Some(certificate) => Ok(AuthInput::Certificate(Box::new(FileCertificate::prepare(
            file,
            certificate,
        )?))),
        None => Ok(AuthInput::PrivateKey(Arc::new(decode_key_bytes(file)?))),
    }
}

#[napi(object, object_from_js = false)]
#[derive(Clone, Debug, Default)]
pub struct AuthInfo {
    /// `agent`, `publickey`, `password` or `keyboard-interactive`.
    #[napi(ts_type = "'agent' | 'publickey' | 'password' | 'keyboard-interactive'")]
    pub method: String,
    /// For agent/publickey: `key` or `certificate`.
    #[napi(ts_type = "'key' | 'certificate'")]
    pub identity_kind: Option<String>,
    /// Signature algorithm of the accepted key, e.g. `ssh-ed25519`.
    pub algorithm: Option<String>,
    /// Number of agent identities that were offered before success.
    pub attempts: u32,
    /// For agent/publickey: `SHA256:` fingerprint (unpadded base64, as
    /// OpenSSH prints it) of the public key the server accepted. For a
    /// certificate it is the certified public key, not the certificate.
    pub public_key_fingerprint: Option<String>,
}

/// `SHA256:` fingerprint over the SSH wire-format public key blob.
pub fn fingerprint(key: &KeyData) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// Identity kind and fingerprint of an agent identity; for a certificate the
/// fingerprint of the certified public key.
fn agent_identity(identity: &AgentIdentity) -> (&'static str, String) {
    match identity {
        AgentIdentity::Certificate { certificate, .. } => {
            ("certificate", fingerprint(certificate.public_key()))
        }
        AgentIdentity::PublicKey { key, .. } => ("key", fingerprint(key.key_data())),
    }
}

fn auth_failed() -> BindingError {
    BindingError::new(Code::AuthFailed, "authentication failed")
}

async fn rsa_hash(handle: &Handle<ClientHandler>) -> Option<HashAlg> {
    // Some(Some(h)): server-sig-algs lists rsa-sha2-*; Some(None): only ssh-rsa;
    // None: no server-sig-algs extension, try rsa-sha2-256 like OpenSSH does.
    match handle.best_supported_rsa_hash().await {
        Ok(Some(hash)) => hash,
        _ => Some(HashAlg::Sha256),
    }
}

pub async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    input: AuthInput,
) -> BindingResult<AuthInfo> {
    match input {
        AuthInput::Agent(socket) => agent_auth(handle, user, &socket).await,
        AuthInput::PrivateKey(key) => key_auth(handle, user, key).await,
        AuthInput::Certificate(identity) => certificate_auth(handle, user, *identity).await,
        AuthInput::Password(bytes) => password_auth(handle, user, bytes).await,
    }
}

async fn agent_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    socket: &str,
) -> BindingResult<AuthInfo> {
    let mut agent = AgentClient::connect_uds(socket).await.map_err(|_| {
        BindingError::with_detail(
            Code::AuthFailed,
            "agent-unavailable",
            "could not connect to the SSH agent socket",
        )
    })?;
    if let Some(binding) = handle.agent_session_binding().cloned() {
        // session-bind@openssh.com; agents without the extension answer FAILURE.
        let _ = agent.bind_session(&binding, false).await;
    }
    let identities = agent.request_identities().await.map_err(|_| {
        BindingError::with_detail(
            Code::AuthFailed,
            "agent-protocol",
            "the SSH agent did not list identities",
        )
    })?;
    if identities.is_empty() {
        return Err(BindingError::with_detail(
            Code::AuthFailed,
            "agent-empty",
            "the SSH agent holds no identities",
        ));
    }
    let rsa = rsa_hash(handle).await;
    for (index, identity) in identities.into_iter().enumerate() {
        let attempts = u32::try_from(index + 1).unwrap_or(u32::MAX);
        // Taken before the identity moves into russh: on success this is the
        // identity the server accepted.
        let (kind, public_key_fingerprint) = agent_identity(&identity);
        let (algorithm, result) = match identity {
            AgentIdentity::Certificate { certificate, .. } => {
                let algorithm = certificate.algorithm();
                let hash = if algorithm.clone().is_rsa() {
                    rsa
                } else {
                    None
                };
                let name = algorithm.to_certificate_type();
                let r = handle
                    .authenticate_certificate_with(user, certificate, hash, &mut agent)
                    .await;
                (name, r.map_err(|_| ()))
            }
            AgentIdentity::PublicKey { key, .. } => {
                let algorithm = key.algorithm();
                let is_rsa = algorithm.clone().is_rsa();
                let hash = if is_rsa { rsa } else { None };
                let name = if is_rsa {
                    russh::keys::Algorithm::Rsa { hash }.as_str().to_owned()
                } else {
                    algorithm.as_str().to_owned()
                };
                let r = handle
                    .authenticate_publickey_with(user, key, hash, &mut agent)
                    .await;
                (name, r.map_err(|_| ()))
            }
        };
        if let Ok(AuthResult::Success) = result {
            return Ok(AuthInfo {
                method: "agent".into(),
                identity_kind: Some(kind.into()),
                algorithm: Some(algorithm),
                attempts,
                public_key_fingerprint: Some(public_key_fingerprint),
            });
        }
        if handle.is_closed() {
            return Err(BindingError::disconnected());
        }
    }
    Err(auth_failed())
}

async fn key_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    key: Arc<PrivateKey>,
) -> BindingResult<AuthInfo> {
    let public_key_fingerprint = fingerprint(key.public_key().key_data());
    let algorithm = key.algorithm();
    let hash = if algorithm.clone().is_rsa() {
        rsa_hash(handle).await
    } else {
        None
    };
    let key = PrivateKeyWithHashAlg::new(key, hash);
    let name = key.algorithm().as_str().to_owned();
    match handle.authenticate_publickey(user, key).await? {
        AuthResult::Success => Ok(AuthInfo {
            method: "publickey".into(),
            identity_kind: Some("key".into()),
            algorithm: Some(name),
            attempts: 1,
            public_key_fingerprint: Some(public_key_fingerprint),
        }),
        AuthResult::Failure { .. } => Err(auth_failed()),
    }
}

pub fn decode_key_bytes(file: KeyFile) -> BindingResult<PrivateKey> {
    let text = std::str::from_utf8(&file.key).map_err(|_| {
        BindingError::new(
            Code::UnsupportedKey,
            "the private key is not a text (PEM/OpenSSH) key",
        )
    })?;
    let key = decode_private_key(text, file.passphrase.as_ref().map(|p| p.as_slice()))?;
    drop(file);
    Ok(key)
}

async fn certificate_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    identity: FileCertificate,
) -> BindingResult<AuthInfo> {
    let hash = if identity.certificate.algorithm().is_rsa() {
        rsa_hash(handle).await
    } else {
        None
    };
    let algorithm = if identity.certificate.algorithm().is_rsa() {
        Algorithm::Rsa { hash }
    } else {
        identity.certificate.algorithm()
    };
    // The certified public key, not the certificate blob.
    let public_key_fingerprint = fingerprint(identity.certificate.public_key());
    let mut signer = identity.signer;
    match handle
        .authenticate_certificate_with(user, identity.certificate, hash, &mut signer)
        .await?
    {
        AuthResult::Success => Ok(AuthInfo {
            method: "publickey".into(),
            identity_kind: Some("certificate".into()),
            algorithm: Some(algorithm.to_certificate_type()),
            attempts: 1,
            public_key_fingerprint: Some(public_key_fingerprint),
        }),
        AuthResult::Failure { .. } => Err(BindingError::new(
            Code::AuthFailed,
            "certificate authentication failed; check the server CA and principal configuration",
        )),
    }
}

/// Decodes a private key and rejects key types the binding cannot sign with,
/// so they fail as `UNSUPPORTED_KEY` before any login attempt.
///
/// The key is first decoded without a passphrase, so a passphrase given for
/// an unencrypted file is ignored. Only an encrypted file is decoded again
/// with the passphrase (see [`decrypt_private_key`] for the error mapping).
fn decode_private_key(text: &str, passphrase: Option<&[u8]>) -> BindingResult<PrivateKey> {
    ensure_supported_encrypted_pem(text)?;
    // russh keeps internal, non-zeroized copies while decoding (base64 String
    // and DER Vec in keys/format/mod.rs); the parsed ssh-key PrivateKey
    // zeroizes its key material on drop.
    let key = match decode_secret_key(text, None) {
        Ok(key) => key,
        Err(err) if is_encrypted(&err, text) => decrypt_private_key(text, passphrase)?,
        Err(err) => return Err(from_key_error(&err)),
    };
    ensure_signable(&key.algorithm())?;
    Ok(key)
}

/// russh reports encrypted OpenSSH and PKCS#5 PEM files as `KeyIsEncrypted`.
/// An encrypted PKCS#8 file decoded without a passphrase is parsed as a plain
/// one and fails with a parse error instead, so its PEM header decides.
fn is_encrypted(err: &russh::keys::Error, text: &str) -> bool {
    matches!(err, russh::keys::Error::KeyIsEncrypted)
        || text.lines().any(|line| line == ENCRYPTED_PKCS8_HEADER)
}

/// Rejects encrypted traditional ("legacy") PEM files that russh cannot
/// decrypt, before any passphrase is tried. russh reads a `DEK-Info:
/// AES-128-CBC` line under any PEM header and always decodes the plaintext as
/// PKCS#1 RSA; it ignores every other cipher and then parses the ciphertext
/// itself. Without this check an encrypted EC PEM would fail as
/// `KEY_DECRYPT_FAILED` with the correct passphrase, and an AES-256-CBC or
/// DES-EDE3-CBC file as an unparsable key. Only an RSA PEM encrypted with
/// AES-128-CBC passes.
fn ensure_supported_encrypted_pem(text: &str) -> BindingResult<()> {
    // Lines are matched exactly, like russh does.
    if !text.lines().any(|line| line == ENCRYPTED_PEM_PROC_TYPE) {
        return Ok(());
    }
    let rsa = text.lines().any(|line| line == RSA_PEM_HEADER);
    let aes_128_cbc = text
        .lines()
        .any(|line| line.starts_with(AES_128_CBC_DEK_INFO));
    if rsa && aes_128_cbc {
        Ok(())
    } else {
        Err(BindingError::with_detail(
            Code::UnsupportedKey,
            "encrypted-pem",
            "this encrypted PEM key format is not supported; convert it with ssh-keygen -p",
        ))
    }
}

/// Decrypts an encrypted key file. Without a passphrase it is
/// `ENCRYPTED_KEY`. With one, every decoding failure is `KEY_DECRYPT_FAILED`
/// (wrong passphrase or corrupted file), except a key type the decrypted file
/// names that is not supported, which keeps its `UNSUPPORTED_KEY` mapping.
fn decrypt_private_key(text: &str, passphrase: Option<&[u8]>) -> BindingResult<PrivateKey> {
    use russh::keys::Error as K;
    let Some(passphrase) = passphrase else {
        return Err(BindingError::encrypted_key());
    };
    // russh's decode_secret_key only takes the passphrase as `&str`, so a
    // passphrase that is not valid UTF-8 cannot be passed on at all; it is
    // reported like a wrong one. The option is documented as UTF-8 only.
    let passphrase =
        std::str::from_utf8(passphrase).map_err(|_| BindingError::key_decrypt_failed())?;
    decode_secret_key(text, Some(passphrase)).map_err(|err| match err {
        K::UnsupportedKeyType { .. } | K::UnknownAlgorithm(_) => from_key_error(&err),
        _ => BindingError::key_decrypt_failed(),
    })
}

/// russh signs through ssh-key, which this build compiles with Ed25519, ECDSA
/// (P-256, P-384, P-521) and RSA support only. `decode_secret_key` still parses
/// other key types, for example `ssh-dss` in OpenSSH format or security-key
/// (`sk-*`) keys whose private half lives on a hardware token; without this
/// check they would only fail at login and surface as `AUTH_FAILED`.
fn ensure_signable(algorithm: &Algorithm) -> BindingResult<()> {
    match algorithm {
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. } | Algorithm::Rsa { .. } => Ok(()),
        other => Err(BindingError::unsupported_key_type(other.as_str())),
    }
}

async fn password_auth(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    bytes: SecretBytes,
) -> BindingResult<AuthInfo> {
    let password = Zeroizing::new(
        std::str::from_utf8(&bytes)
            .map_err(|_| BindingError::new(Code::AuthFailed, "the password is not valid UTF-8"))?
            .to_owned(),
    );
    drop(bytes);
    // russh copies the password into `auth::Method::Password { password: String }`;
    // that copy is zeroized on drop (russh auth.rs `impl Drop for Method`). The
    // keyboard-interactive answers below live in a zeroizing `SecretAnswers`
    // here, but russh receives its own plain `Vec<String>` copy
    // (`Msg::AuthInfoResponse`) that is not zeroized: a documented limit.
    if let AuthResult::Success = handle
        .authenticate_password(user, password.as_str())
        .await?
    {
        return Ok(AuthInfo {
            method: "password".into(),
            attempts: 1,
            ..AuthInfo::default()
        });
    }
    if handle.is_closed() {
        return Err(BindingError::disconnected());
    }
    let mut response = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await?;
    for _ in 0..8 {
        match response {
            KeyboardInteractiveAuthResponse::Success => {
                return Ok(AuthInfo {
                    method: "keyboard-interactive".into(),
                    attempts: 2,
                    ..AuthInfo::default()
                });
            }
            KeyboardInteractiveAuthResponse::Failure { .. } => return Err(auth_failed()),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                // Every prompt (usually exactly one "Password:") gets the password;
                // empty info requests get an empty answer list.
                let answers = keyboard_interactive_answers(prompts.len(), &password);
                response = handle
                    .authenticate_keyboard_interactive_respond(answers.to_vec())
                    .await?;
            }
        }
    }
    Err(auth_failed())
}

/// One copy of the password per keyboard-interactive prompt, held in a
/// zeroizing container until russh has taken its own copy.
pub fn keyboard_interactive_answers(prompts: usize, password: &Zeroizing<String>) -> SecretAnswers {
    Zeroizing::new((0..prompts).map(|_| password.to_string()).collect())
}

#[cfg(test)]
#[path = "auth_tests.rs"]
mod tests;
