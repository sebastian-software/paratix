//! Authentication flows: agent (keys and certificates), key file, password
//! with keyboard-interactive fallback.

use std::sync::Arc;

use napi_derive::napi;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use zeroize::Zeroizing;

use crate::error::{from_key_error, BindingError, BindingResult, Code};
use crate::file_certificate::FileCertificate;
use crate::handler::ClientHandler;
use crate::secret::{SecretAnswers, SecretBytes};

pub enum AuthInput {
    Agent(String),
    /// Copied out of the JS buffer synchronously; zeroized on drop.
    PrivateKey(SecretBytes),
    /// Parsed, locally verified certificate and its zeroizing private key.
    Certificate(Box<FileCertificate>),
    /// Copied out of the JS buffer synchronously; zeroized on drop.
    Password(SecretBytes),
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
        AuthInput::PrivateKey(bytes) => key_auth(handle, user, bytes).await,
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
        let (kind, algorithm, result) = match identity {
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
                ("certificate", name, r.map_err(|_| ()))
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
                ("key", name, r.map_err(|_| ()))
            }
        };
        if let Ok(AuthResult::Success) = result {
            return Ok(AuthInfo {
                method: "agent".into(),
                identity_kind: Some(kind.into()),
                algorithm: Some(algorithm),
                attempts,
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
    bytes: SecretBytes,
) -> BindingResult<AuthInfo> {
    let key = decode_key_bytes(bytes)?;
    let algorithm = key.algorithm();
    let hash = if algorithm.clone().is_rsa() {
        rsa_hash(handle).await
    } else {
        None
    };
    let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
    let name = key.algorithm().as_str().to_owned();
    match handle.authenticate_publickey(user, key).await? {
        AuthResult::Success => Ok(AuthInfo {
            method: "publickey".into(),
            identity_kind: Some("key".into()),
            algorithm: Some(name),
            attempts: 1,
        }),
        AuthResult::Failure { .. } => Err(auth_failed()),
    }
}

pub fn decode_key_bytes(bytes: SecretBytes) -> BindingResult<PrivateKey> {
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        BindingError::new(
            Code::UnsupportedKey,
            "the private key is not a text (PEM/OpenSSH) key",
        )
    })?;
    let key = decode_private_key(text)?;
    drop(bytes);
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
        }),
        AuthResult::Failure { .. } => Err(BindingError::new(
            Code::AuthFailed,
            "certificate authentication failed; check the server CA and principal configuration",
        )),
    }
}

/// Decodes a private key and rejects key types the binding cannot sign with,
/// so they fail as `UNSUPPORTED_KEY` before any login attempt.
fn decode_private_key(text: &str) -> BindingResult<PrivateKey> {
    // russh keeps internal, non-zeroized copies while decoding (base64 String
    // and DER Vec in keys/format/mod.rs); the parsed ssh-key PrivateKey
    // zeroizes its key material on drop.
    let key = decode_secret_key(text, None).map_err(|e| from_key_error(&e))?;
    ensure_signable(&key.algorithm())?;
    Ok(key)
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
mod tests {
    use super::*;
    use crate::secret::tests::assert_zeroize_on_drop;
    use russh::keys::ssh_encoding::Mpint;
    use russh::keys::ssh_key::private::{DsaKeypair, DsaPrivateKey, Ed25519Keypair, KeypairData};
    use russh::keys::ssh_key::public::DsaPublicKey;
    use russh::keys::ssh_key::{Error as KeyError, LineEnding};
    use russh::keys::EcdsaCurve;

    #[test]
    fn secrets_of_every_auth_input_are_zeroizing() {
        for input in [
            AuthInput::PrivateKey(SecretBytes::default()),
            AuthInput::Password(SecretBytes::default()),
        ] {
            match &input {
                AuthInput::PrivateKey(bytes) | AuthInput::Password(bytes) => {
                    assert_zeroize_on_drop(bytes);
                }
                AuthInput::Agent(_) | AuthInput::Certificate(_) => {}
            }
        }
    }

    fn openssh_text(key_data: KeypairData) -> Result<Zeroizing<String>, KeyError> {
        PrivateKey::new(key_data, "ssh-native-unit")?.to_openssh(LineEnding::LF)
    }

    fn is_unsupported(result: &BindingResult<impl Sized>, detail: &str) -> bool {
        matches!(result, Err(err) if err.code == Code::UnsupportedKey && err.detail == detail)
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

        let result = decode_private_key(&text);
        assert!(is_unsupported(&result, "ssh-dss"), "{:?}", result.err());
        Ok(())
    }

    #[test]
    fn accepts_an_openssh_ed25519_key() -> Result<(), KeyError> {
        let keypair = Ed25519Keypair::from_seed(&[7; 32]);
        let text = openssh_text(KeypairData::Ed25519(keypair))?;
        let result = decode_private_key(&text);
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
}
