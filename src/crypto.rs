use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signer as _, Verifier as _};
use p256::pkcs8::spki::der::pem::LineEnding;
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _};
use pgp::composed::{
    Deserializable as _, KeyType as PgpKeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm as PgpHashAlgorithm;
use pgp::types::{Mpi, PublicKeyTrait as _, SecretKeyTrait as _, SignatureBytes};
use rsa::pkcs1::{DecodeRsaPrivateKey as _, DecodeRsaPublicKey as _};
use rsa::pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write as _;
use std::path::Path;

const SSH_NAMESPACE: &str = "pdf-sign-v1";

#[derive(Debug, Clone)]
pub struct KeyMetadata {
    pub format: String,
    pub algorithm: String,
    pub signer_identity: String,
    pub fingerprint: String,
    pub public_key_encoded: String,
}

pub enum LoadedPrivateKey {
    OpenSsh(ssh_key::PrivateKey),
    PemEd25519(ed25519_dalek::SigningKey),
    PemRsa(rsa::RsaPrivateKey),
    PemP256(p256::ecdsa::SigningKey),
    OpenPgp {
        secret_key: Box<SignedSecretKey>,
        passphrase: String,
    },
}

pub struct LoadedKeyBundle {
    pub metadata: KeyMetadata,
    pub private_key: LoadedPrivateKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyGenKind {
    OpenSshEd25519,
    PemEd25519,
    PemRsa2048,
    OpenPgpEd25519,
}

pub fn load_private_key_from_path(path: &Path, passphrase: &str) -> Result<LoadedKeyBundle> {
    let raw_bytes = fs::read(path)
        .with_context(|| format!("Failed to read private key file: {}", path.display()))?;
    load_private_key_from_bytes(&raw_bytes, passphrase)
}

pub fn load_private_key_from_bytes(raw_bytes: &[u8], passphrase: &str) -> Result<LoadedKeyBundle> {
    let text_opt = std::str::from_utf8(raw_bytes).ok();

    if let Some(text) = text_opt {
        let trimmed = text.trim();

        // 1. OpenSSH private key
        if trimmed.contains("BEGIN OPENSSH PRIVATE KEY") {
            let mut ssh_priv = ssh_key::PrivateKey::from_openssh(trimmed)
                .context("Failed to parse OpenSSH private key")?;
            if ssh_priv.is_encrypted() {
                if passphrase.is_empty() {
                    bail!("This OpenSSH private key is encrypted. Please provide its passphrase.");
                }
                ssh_priv = ssh_priv
                    .decrypt(passphrase.as_bytes())
                    .context("Failed to decrypt OpenSSH private key (wrong passphrase?)")?;
            }
            let pub_key = ssh_priv.public_key();
            let fp = pub_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            let comment = ssh_priv.comment().trim().to_string();
            let signer_identity = if comment.is_empty() {
                format!("SSH Key ({})", short_fingerprint(&fp))
            } else {
                comment
            };
            let pub_openssh = pub_key
                .to_openssh()
                .context("Failed to encode OpenSSH public key")?;

            return Ok(LoadedKeyBundle {
                metadata: KeyMetadata {
                    format: "OpenSSH".to_string(),
                    algorithm: ssh_priv.algorithm().to_string(),
                    signer_identity,
                    fingerprint: fp,
                    public_key_encoded: pub_openssh,
                },
                private_key: LoadedPrivateKey::OpenSsh(ssh_priv),
            });
        }

        // 2. OpenPGP armored secret key
        if trimmed.contains("BEGIN PGP PRIVATE KEY BLOCK") {
            let (secret_key, _headers) = SignedSecretKey::from_string(trimmed)
                .context("Failed to parse armored OpenPGP secret key")?;
            return build_openpgp_bundle(secret_key, passphrase);
        }

        // 3. PEM / PKCS#8 / PKCS#1 / SEC1 private keys
        if trimmed.contains("BEGIN ") && trimmed.contains("PRIVATE KEY") {
            // Try Ed25519 PKCS#8
            if let Ok(signing_key) = ed25519_dalek::SigningKey::from_pkcs8_pem(trimmed) {
                let verifying_key = signing_key.verifying_key();
                let pub_pem = verifying_key
                    .to_public_key_pem(LineEnding::LF)
                    .context("Failed to encode Ed25519 public key PEM")?;
                let fp = compute_sha256_fingerprint(verifying_key.as_bytes());
                return Ok(LoadedKeyBundle {
                    metadata: KeyMetadata {
                        format: "PEM-Ed25519".to_string(),
                        algorithm: "Ed25519".to_string(),
                        signer_identity: format!("Ed25519 ({})", short_fingerprint(&fp)),
                        fingerprint: fp,
                        public_key_encoded: pub_pem,
                    },
                    private_key: LoadedPrivateKey::PemEd25519(signing_key),
                });
            }

            // Try P-256 PKCS#8 or SEC1
            if let Ok(signing_key) = p256::ecdsa::SigningKey::from_pkcs8_pem(trimmed)
                .or_else(|_| {
                    p256::SecretKey::from_sec1_pem(trimmed)
                        .map(p256::ecdsa::SigningKey::from)
                })
            {
                let verifying_key = *signing_key.verifying_key();
                let pub_pem = verifying_key
                    .to_public_key_pem(LineEnding::LF)
                    .context("Failed to encode P-256 public key PEM")?;
                let fp = compute_sha256_fingerprint(&verifying_key.to_sec1_bytes());
                return Ok(LoadedKeyBundle {
                    metadata: KeyMetadata {
                        format: "PEM-P256".to_string(),
                        algorithm: "ECDSA-P256".to_string(),
                        signer_identity: format!("ECDSA-P256 ({})", short_fingerprint(&fp)),
                        fingerprint: fp,
                        public_key_encoded: pub_pem,
                    },
                    private_key: LoadedPrivateKey::PemP256(signing_key),
                });
            }

            // Try RSA PKCS#8 or PKCS#1
            if let Ok(rsa_priv) = rsa::RsaPrivateKey::from_pkcs8_pem(trimmed)
                .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(trimmed))
            {
                let rsa_pub = rsa::RsaPublicKey::from(&rsa_priv);
                let pub_pem = rsa_pub
                    .to_public_key_pem(LineEnding::LF)
                    .context("Failed to encode RSA public key PEM")?;
                let pub_der = rsa_pub
                    .to_public_key_der()
                    .context("Failed to encode RSA public key DER")?;
                let fp = compute_sha256_fingerprint(pub_der.as_bytes());
                return Ok(LoadedKeyBundle {
                    metadata: KeyMetadata {
                        format: "PEM-RSA".to_string(),
                        algorithm: "RSA-SHA256".to_string(),
                        signer_identity: format!("RSA ({})", short_fingerprint(&fp)),
                        fingerprint: fp,
                        public_key_encoded: pub_pem,
                    },
                    private_key: LoadedPrivateKey::PemRsa(rsa_priv),
                });
            }

            bail!("Unsupported or encrypted PEM private key format (supported: Ed25519, RSA, ECDSA P-256)");
        }
    }

    // 4. Try binary OpenPGP secret key
    if let Ok(secret_key) = SignedSecretKey::from_bytes(raw_bytes) {
        return build_openpgp_bundle(secret_key, passphrase);
    }

    bail!("Unrecognized private key format. Supported formats: OpenSSH, PEM/PKCS#8 (Ed25519, RSA, P-256), and GPG/OpenPGP secret keys.")
}

impl LoadedKeyBundle {
    pub fn sign_digest(&self, digest: &[u8]) -> Result<String> {
        match &self.private_key {
            LoadedPrivateKey::OpenSsh(ssh_priv) => {
                let sig = ssh_priv
                    .sign(SSH_NAMESPACE, ssh_key::HashAlg::Sha256, digest)
                    .context("Failed to sign PDF digest with OpenSSH key")?;
                let pem = sig
                    .to_pem(ssh_key::LineEnding::LF)
                    .context("Failed to encode SSH signature")?;
                Ok(BASE64.encode(pem.as_bytes()))
            }
            LoadedPrivateKey::PemEd25519(signing_key) => {
                let sig = signing_key.sign(digest);
                Ok(hex::encode(sig.to_bytes()))
            }
            LoadedPrivateKey::PemP256(signing_key) => {
                let sig: p256::ecdsa::Signature = signing_key.sign(digest);
                Ok(hex::encode(sig.to_der().as_bytes()))
            }
            LoadedPrivateKey::PemRsa(rsa_priv) => {
                let signing_key = RsaSigningKey::<Sha256>::new(rsa_priv.clone());
                let mut rng = rand::thread_rng();
                let sig = signing_key.sign_with_rng(&mut rng, digest);
                Ok(hex::encode(sig.to_bytes()))
            }
            LoadedPrivateKey::OpenPgp {
                secret_key,
                passphrase,
            } => {
                let pw = passphrase.clone();
                let sig = secret_key
                    .create_signature(move || pw.clone(), PgpHashAlgorithm::SHA2_256, digest)
                    .context("Failed to sign with OpenPGP secret key (check passphrase)")?;
                Ok(encode_pgp_signature_bytes(&sig))
            }
        }
    }

    pub fn cms_signing_key(&self) -> Result<crate::cms::CmsSigningKey> {
        use crate::cms::CmsSigningKey;
        match &self.private_key {
            LoadedPrivateKey::PemRsa(rsa_priv) => Ok(CmsSigningKey::Rsa(rsa_priv.clone())),
            LoadedPrivateKey::PemP256(p256_priv) => Ok(CmsSigningKey::P256(p256_priv.clone())),
            LoadedPrivateKey::PemEd25519(ed_priv) => {
                Ok(CmsSigningKey::P256(derive_p256_from_seed(&ed_priv.to_bytes())?))
            }
            LoadedPrivateKey::OpenSsh(ssh_priv) => {
                let seed = ssh_priv
                    .to_bytes()
                    .context("Failed to serialize OpenSSH private key for CMS derivation")?;
                Ok(CmsSigningKey::P256(derive_p256_from_seed(&seed)?))
            }
            LoadedPrivateKey::OpenPgp { .. } => {
                let sig_seed = self.sign_digest(b"PDF-SIGN-X509-CMS-DERIVATION-V1")?;
                Ok(CmsSigningKey::P256(derive_p256_from_seed(
                    sig_seed.as_bytes(),
                )?))
            }
        }
    }
}

fn derive_p256_from_seed(seed: &[u8]) -> Result<p256::ecdsa::SigningKey> {
    for counter in 0u32..256 {
        let mut hasher = Sha256::new();
        hasher.update(b"PDF-SIGN-P256-KEY-DERIVE-V1:");
        hasher.update(counter.to_be_bytes());
        hasher.update(seed);
        let candidate: [u8; 32] = hasher.finalize().into();
        if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&candidate) {
            return Ok(key);
        }
    }
    bail!("Failed to derive valid P-256 signing key from seed")
}

fn encode_pgp_signature_bytes(sig: &SignatureBytes) -> String {
    match sig {
        SignatureBytes::Native(bytes) => format!("N:{}", hex::encode(bytes)),
        SignatureBytes::Mpis(mpis) => {
            let parts: Vec<String> = mpis.iter().map(|m| hex::encode(m.as_bytes())).collect();
            format!("M:{}", parts.join(":"))
        }
    }
}

fn decode_pgp_signature_bytes(encoded: &str) -> Result<SignatureBytes> {
    let s = encoded.trim();
    if let Some(rest) = s.strip_prefix("N:") {
        let bytes = hex::decode(rest).context("Invalid hex in native OpenPGP signature")?;
        Ok(SignatureBytes::Native(bytes))
    } else if let Some(rest) = s.strip_prefix("M:") {
        let mut mpis = Vec::new();
        for part in rest.split(':').filter(|p| !p.is_empty()) {
            let bytes = hex::decode(part).context("Invalid hex in MPI OpenPGP signature")?;
            mpis.push(Mpi::from_slice(&bytes));
        }
        Ok(SignatureBytes::Mpis(mpis))
    } else {
        bail!("Unrecognized OpenPGP signature encoding format")
    }
}

pub fn verify_digest_signature(
    format: &str,
    public_key_encoded: &str,
    digest: &[u8],
    signature_encoded: &str,
) -> Result<()> {
    match format {
        "OpenSSH" => {
            let pub_key = ssh_key::PublicKey::from_openssh(public_key_encoded)
                .context("Failed to parse embedded OpenSSH public key")?;
            let sig_pem_bytes = BASE64
                .decode(signature_encoded.trim())
                .context("Invalid Base64 in OpenSSH signature")?;
            let sig_pem = std::str::from_utf8(&sig_pem_bytes)
                .context("Invalid UTF-8 in OpenSSH signature PEM")?;
            let ssh_sig = ssh_key::SshSig::from_pem(sig_pem.as_bytes())
                .context("Failed to parse OpenSSH signature structure")?;
            pub_key
                .verify(SSH_NAMESPACE, digest, &ssh_sig)
                .context("OpenSSH cryptographic signature verification failed")?;
            Ok(())
        }
        "PEM-Ed25519" => {
            let verifying_key =
                ed25519_dalek::VerifyingKey::from_public_key_pem(public_key_encoded)
                    .context("Failed to parse embedded Ed25519 public key PEM")?;
            let sig_bytes =
                hex::decode(signature_encoded.trim()).context("Invalid hex in Ed25519 signature")?;
            let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
                .context("Invalid Ed25519 signature length")?;
            verifying_key
                .verify(digest, &sig)
                .context("Ed25519 signature verification failed")?;
            Ok(())
        }
        "PEM-P256" => {
            let verifying_key =
                p256::ecdsa::VerifyingKey::from_public_key_pem(public_key_encoded)
                    .context("Failed to parse embedded P-256 public key PEM")?;
            let sig_bytes =
                hex::decode(signature_encoded.trim()).context("Invalid hex in P-256 signature")?;
            let sig = p256::ecdsa::Signature::from_der(&sig_bytes)
                .context("Invalid DER in P-256 signature")?;
            verifying_key
                .verify(digest, &sig)
                .context("ECDSA P-256 signature verification failed")?;
            Ok(())
        }
        "PEM-RSA" => {
            let rsa_pub = rsa::RsaPublicKey::from_public_key_pem(public_key_encoded)
                .or_else(|_| rsa::RsaPublicKey::from_pkcs1_pem(public_key_encoded))
                .context("Failed to parse embedded RSA public key PEM")?;
            let verifying_key = RsaVerifyingKey::<Sha256>::new(rsa_pub);
            let sig_bytes =
                hex::decode(signature_encoded.trim()).context("Invalid hex in RSA signature")?;
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice())
                .context("Invalid RSA signature bytes")?;
            verifying_key
                .verify(digest, &sig)
                .context("RSA signature verification failed")?;
            Ok(())
        }
        "OpenPGP" => {
            let pub_bytes = BASE64
                .decode(public_key_encoded.trim())
                .context("Invalid Base64 in OpenPGP public key")?;
            let pub_key = SignedPublicKey::from_bytes(pub_bytes.as_slice())
                .context("Failed to parse embedded OpenPGP public key")?;
            let sig_bytes = decode_pgp_signature_bytes(signature_encoded)
                .context("Failed to decode OpenPGP signature bytes")?;
            pub_key
                .verify_signature(PgpHashAlgorithm::SHA2_256, digest, &sig_bytes)
                .context("OpenPGP signature verification failed")?;
            Ok(())
        }
        other => bail!("Unsupported key format in PDF metadata: {}", other),
    }
}

fn build_openpgp_bundle(secret_key: SignedSecretKey, passphrase: &str) -> Result<LoadedKeyBundle> {
    // Validate that the passphrase can unlock the OpenPGP secret key immediately on load
    let pw_check = passphrase.to_string();
    let probe_digest = Sha256::digest(b"pdf-sign-openpgp-unlock-check");
    secret_key
        .create_signature(move || pw_check.clone(), PgpHashAlgorithm::SHA2_256, &probe_digest)
        .context("Failed to unlock OpenPGP secret key (missing or wrong passphrase?)")?;

    let fp_hex = hex::encode_upper(secret_key.fingerprint().as_bytes());
    let fingerprint = format!("PGP:{}", fp_hex);
    let user_id = secret_key
        .details
        .users
        .first()
        .and_then(|u| std::str::from_utf8(u.id.id()).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("PGP Key ({})", short_fingerprint(&fingerprint)));

    let signed_pub: SignedPublicKey = secret_key.clone().into();
    let pub_bytes = pgp::ser::Serialize::to_bytes(&signed_pub)
        .context("Failed to serialize OpenPGP public key")?;
    let pub_b64 = BASE64.encode(pub_bytes);

    Ok(LoadedKeyBundle {
        metadata: KeyMetadata {
            format: "OpenPGP".to_string(),
            algorithm: format!("OpenPGP-{:?}", secret_key.algorithm()),
            signer_identity: user_id,
            fingerprint,
            public_key_encoded: pub_b64,
        },
        private_key: LoadedPrivateKey::OpenPgp {
            secret_key: Box::new(secret_key),
            passphrase: passphrase.to_string(),
        },
    })
}

pub fn generate_keypair(
    kind: KeyGenKind,
    signer_comment: &str,
    passphrase: &str,
    private_out: &Path,
    public_out: &Path,
) -> Result<KeyMetadata> {
    let mut rng = rand::thread_rng();
    let comment = if signer_comment.trim().is_empty() {
        "PDF Signer"
    } else {
        signer_comment.trim()
    };

    match kind {
        KeyGenKind::OpenSshEd25519 => {
            let mut priv_key =
                ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
                    .context("Failed to generate OpenSSH Ed25519 key")?;
            priv_key.set_comment(comment);
            let pub_openssh = priv_key
                .public_key()
                .to_openssh()
                .context("Failed to serialize OpenSSH public key")?;

            let final_priv = if !passphrase.is_empty() {
                priv_key
                    .encrypt(&mut rng, passphrase.as_bytes())
                    .context("Failed to encrypt OpenSSH private key")?
            } else {
                priv_key
            };

            let priv_pem = final_priv
                .to_openssh(ssh_key::LineEnding::LF)
                .context("Failed to serialize OpenSSH private key")?;
            write_private_file(private_out, priv_pem.as_bytes())
                .with_context(|| format!("Failed to write {}", private_out.display()))?;
            fs::write(public_out, format!("{}\n", pub_openssh))
                .with_context(|| format!("Failed to write {}", public_out.display()))?;

            let loaded = load_private_key_from_path(private_out, passphrase)?;
            Ok(loaded.metadata)
        }
        KeyGenKind::PemEd25519 => {
            if !passphrase.is_empty() {
                bail!("Passphrase encryption is only supported for OpenSSH and OpenPGP keys. Leave passphrase empty for PEM Ed25519 or choose OpenSSH/OpenPGP.");
            }
            let signing_key = ed25519_dalek::SigningKey::generate(&mut rng);
            let verifying_key = signing_key.verifying_key();
            let priv_pem = signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .context("Failed to encode Ed25519 PKCS#8 PEM")?;
            let pub_pem = verifying_key
                .to_public_key_pem(LineEnding::LF)
                .context("Failed to encode Ed25519 public key PEM")?;

            write_private_file(private_out, priv_pem.as_bytes())
                .with_context(|| format!("Failed to write {}", private_out.display()))?;
            fs::write(public_out, pub_pem.as_bytes())
                .with_context(|| format!("Failed to write {}", public_out.display()))?;

            let loaded = load_private_key_from_path(private_out, passphrase)?;
            Ok(loaded.metadata)
        }
        KeyGenKind::PemRsa2048 => {
            if !passphrase.is_empty() {
                bail!("Passphrase encryption is only supported for OpenSSH and OpenPGP keys. Leave passphrase empty for PEM RSA-2048 or choose OpenSSH/OpenPGP.");
            }
            let rsa_priv = rsa::RsaPrivateKey::new(&mut rng, 2048)
                .context("Failed to generate RSA-2048 keypair")?;
            let rsa_pub = rsa::RsaPublicKey::from(&rsa_priv);
            let priv_pem = rsa_priv
                .to_pkcs8_pem(LineEnding::LF)
                .context("Failed to encode RSA PKCS#8 PEM")?;
            let pub_pem = rsa_pub
                .to_public_key_pem(LineEnding::LF)
                .context("Failed to encode RSA public key PEM")?;

            write_private_file(private_out, priv_pem.as_bytes())
                .with_context(|| format!("Failed to write {}", private_out.display()))?;
            fs::write(public_out, pub_pem.as_bytes())
                .with_context(|| format!("Failed to write {}", public_out.display()))?;

            let loaded = load_private_key_from_path(private_out, passphrase)?;
            Ok(loaded.metadata)
        }
        KeyGenKind::OpenPgpEd25519 => {
            let mut key_params = SecretKeyParamsBuilder::default();
            key_params
                .key_type(PgpKeyType::EdDSALegacy)
                .can_sign(true)
                .can_certify(true)
                .primary_user_id(comment.to_string());
            if !passphrase.is_empty() {
                key_params.passphrase(Some(passphrase.to_string()));
            }
            let secret_key_params = key_params
                .build()
                .map_err(|e| anyhow!("Failed to build OpenPGP key params: {}", e))?;
            let secret_key = secret_key_params
                .generate(&mut rng)
                .context("Failed to generate OpenPGP key")?;
            let passwd_fn = || passphrase.to_string();
            let signed_secret = secret_key
                .sign(&mut rng, passwd_fn)
                .context("Failed to self-sign OpenPGP secret key")?;
            let signed_public: SignedPublicKey = signed_secret.clone().into();

            let priv_armored = signed_secret
                .to_armored_string(None.into())
                .context("Failed to armor OpenPGP secret key")?;
            let pub_armored = signed_public
                .to_armored_string(None.into())
                .context("Failed to armor OpenPGP public key")?;

            write_private_file(private_out, priv_armored.as_bytes())
                .with_context(|| format!("Failed to write {}", private_out.display()))?;
            fs::write(public_out, pub_armored.as_bytes())
                .with_context(|| format!("Failed to write {}", public_out.display()))?;

            let loaded = load_private_key_from_path(private_out, passphrase)?;
            Ok(loaded.metadata)
        }
    }
}

/// Writes sensitive private key bytes creating the file directly with `0o600` permissions on Unix
/// to avoid a world-readable TOCTOU window.
#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // Also tighten permissions in case the file already existed with broader mode
    if let Ok(meta) = file.metadata() {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = fs::set_permissions(path, perms);
    }
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)
}

pub fn compute_sha256_fingerprint(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    format!("SHA256:{}", BASE64.encode(digest).trim_end_matches('='))
}

pub fn short_fingerprint(fp: &str) -> String {
    let clean = fp
        .strip_prefix("SHA256:")
        .or_else(|| fp.strip_prefix("PGP:"))
        .unwrap_or(fp);
    if clean.len() > 14 {
        format!("{}…{}", &clean[..8], &clean[clean.len() - 4..])
    } else {
        clean.to_string()
    }
}
