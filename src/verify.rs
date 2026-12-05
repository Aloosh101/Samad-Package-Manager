// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
use std::io::{IsTerminal, Write};

use ed25519_dalek::{Signature, VerifyingKey};

use crate::config::paths;
use crate::error::{SpmError, SpmResult};
use base64::Engine;

use crate::types::Manifest;

/// The v1 signature covers canonical manifest JSON and the complete compressed tail,
/// including the optional scripts frame. Legacy manifest-only signatures are rejected.
pub(crate) const SAM_SIGNATURE_ALGORITHM: &str = "ed25519-sam-v1";

fn signature_message(manifest: &Manifest, payload: &[u8]) -> SpmResult<Vec<u8>> {
    let mut unsigned = manifest.clone();
    unsigned.signature = None;
    let mut message = b"SPM-SAM-SIGNATURE-v1\0".to_vec();
    let json = serde_json::to_vec(&unsigned)?;
    message.extend_from_slice(&(json.len() as u64).to_le_bytes());
    message.extend_from_slice(&json);
    message.extend_from_slice(crate::util::hash::sha256_hex(payload).as_bytes());
    Ok(message)
}

pub(crate) fn sign_sam(manifest: &mut Manifest, payload: &[u8], key_path: &str) -> SpmResult<()> {
    use ed25519_dalek::{pkcs8::DecodePrivateKey, Signer, SigningKey};
    let bytes = fs::read(key_path)?;
    let key = if bytes.len() == 32 {
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SpmError::invalid_format("Invalid signing seed"))?;
        SigningKey::from_bytes(&seed)
    } else {
        let pem = std::str::from_utf8(&bytes).map_err(|_| {
            SpmError::invalid_format("Signing key must be a 32-byte seed or PKCS#8 PEM")
        })?;
        SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| SpmError::invalid_format(format!("Invalid signing key: {e}")))?
    };
    let signature = key.sign(&signature_message(manifest, payload)?);
    manifest.signature = Some(crate::types::PackageSignature {
        algorithm: SAM_SIGNATURE_ALGORITHM.into(),
        key_id: crate::util::hash::sha256_hex(key.verifying_key().as_bytes()),
        value: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    });
    Ok(())
}

/// Repository index uses a separate domain from package envelopes.
pub(crate) fn sign_repository_index(
    data: &[u8],
    key_path: &str,
) -> SpmResult<crate::types::PackageSignature> {
    let mut manifest = Manifest::default();
    let mut message = b"SPM-REPOSITORY-INDEX-v1\0".to_vec();
    message.extend_from_slice(data);
    sign_sam(&mut manifest, &message, key_path)?;
    manifest
        .signature
        .ok_or_else(|| SpmError::invalid_format("Missing generated signature"))
}

pub(crate) fn verify_repository_index(
    data: &[u8],
    signature: &crate::types::PackageSignature,
) -> SpmResult<()> {
    let manifest = Manifest {
        signature: Some(signature.clone()),
        ..Manifest::default()
    };
    let mut message = b"SPM-REPOSITORY-INDEX-v1\0".to_vec();
    message.extend_from_slice(data);
    verify_sam_with_policy(&manifest, &message, false, &paths::trusted_keys_dir())
}

pub(crate) fn verify_sam(manifest: &Manifest, payload: &[u8]) -> SpmResult<()> {
    verify_sam_with_policy(
        manifest,
        payload,
        std::env::var("SPM_UNSAFE").as_deref() == Ok("1"),
        &paths::trusted_keys_dir(),
    )
}

fn verify_sam_with_policy(
    manifest: &Manifest,
    payload: &[u8],
    unsafe_policy: bool,
    trusted_dir: &std::path::Path,
) -> SpmResult<()> {
    if manifest.signature.is_none() && unsafe_policy {
        return Ok(());
    }
    let sig = manifest.signature.as_ref().ok_or_else(|| SpmError::invalid_format("Unsigned SAM package; import a trusted key and use a signed package (SPM_UNSAFE=1 explicitly bypasses authentication)"))?;
    if sig.algorithm != SAM_SIGNATURE_ALGORITHM
        || sig.key_id.len() != 64
        || !sig.key_id.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(SpmError::invalid_format(
            "Unsupported signature algorithm or malformed key ID",
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&sig.value)
        .map_err(|e| SpmError::invalid_format(format!("Invalid signature encoding: {e}")))?;
    let signature = Signature::from_slice(&bytes)
        .map_err(|e| SpmError::invalid_format(format!("Invalid signature: {e}")))?;
    let key_path = trusted_dir.join(format!("{}.pub", sig.key_id));
    if !key_path.exists() && unsafe_policy {
        return Ok(());
    }
    let bytes = fs::read(key_path).map_err(|e| {
        SpmError::invalid_format(format!("Cannot read trusted key '{}': {e}", sig.key_id))
    })?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SpmError::invalid_format("Trusted Ed25519 key must contain 32 raw bytes"))?;
    if crate::util::hash::sha256_hex(&arr) != sig.key_id {
        return Err(SpmError::invalid_format("Trusted key fingerprint mismatch"));
    }
    let key = VerifyingKey::from_bytes(&arr)
        .map_err(|e| SpmError::invalid_format(format!("Invalid public key: {e}")))?;
    key.verify_strict(&signature_message(manifest, payload)?, &signature)
        .map_err(|e| SpmError::invalid_format(format!("SAM authentication failed: {e}")))
}

pub(crate) fn prompt_before_install(
    packages: &[&str],
    deps: &[&str],
    skip_prompt: bool,
) -> SpmResult<bool> {
    if skip_prompt || !std::io::stdout().is_terminal() {
        return Ok(true);
    }

    eprintln!(
        "\n  {} Packages to install:",
        crate::output::bold("Packages:")
    );
    for pkg in packages {
        eprintln!(
            "    {} {}",
            crate::output::cyan("⬇"),
            crate::output::bold(pkg)
        );
    }
    for dep in deps {
        if !packages.contains(dep) {
            eprintln!("      {} {}", crate::output::dim("└─"), dep);
        }
    }

    print!("  {} Continue? [Y/n]: ", crate::output::green("?"));
    let _ = std::io::stdout().flush();

    let mut input = String::new();
    let _ = std::io::stdin().read_line(&mut input);
    let input = input.trim().to_lowercase();
    Ok(input.is_empty() || input == "y" || input == "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_binds_manifest_payload_and_scripts() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut manifest = Manifest::default();
        let message = signature_message(&manifest, b"payload+scripts").unwrap();
        let signature = key.sign(&message);
        assert!(key
            .verifying_key()
            .verify_strict(&message, &signature)
            .is_ok());
        assert!(key
            .verifying_key()
            .verify_strict(
                &signature_message(&manifest, b"tampered").unwrap(),
                &signature
            )
            .is_err());
        manifest.name = "changed".into();
        assert!(key
            .verifying_key()
            .verify_strict(
                &signature_message(&manifest, b"payload+scripts").unwrap(),
                &signature
            )
            .is_err());
    }

    #[test]
    fn signed_package_roundtrip_and_unsafe_does_not_accept_invalid_signatures() {
        use ed25519_dalek::SigningKey;
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let private = dir.path().join("private");
        fs::write(&private, key.to_bytes()).unwrap();
        let id = crate::util::hash::sha256_hex(key.verifying_key().as_bytes());
        let public = dir.path().join(format!("{id}.pub"));
        fs::write(&public, key.verifying_key().as_bytes()).unwrap();
        let mut manifest = Manifest::default();
        sign_sam(
            &mut manifest,
            b"data-and-scripts",
            private.to_str().unwrap(),
        )
        .unwrap();
        assert!(verify_sam_with_policy(&manifest, b"data-and-scripts", false, dir.path()).is_ok());
        assert!(verify_sam_with_policy(&manifest, b"modified-script", false, dir.path()).is_err());
        assert!(verify_sam_with_policy(&manifest, b"modified-script", true, dir.path()).is_err());
        manifest.signature.as_mut().unwrap().value = "malformed".into();
        fs::remove_file(public).unwrap();
        assert!(verify_sam_with_policy(&manifest, b"data-and-scripts", true, dir.path()).is_err());
        manifest.signature = None;
        assert!(verify_sam_with_policy(&manifest, b"data-and-scripts", false, dir.path()).is_err());
        assert!(verify_sam_with_policy(&manifest, b"data-and-scripts", true, dir.path()).is_ok());
    }

    #[test]
    fn archive_signing_binds_compressed_payload_and_scripts() {
        use ed25519_dalek::SigningKey;
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[4; 32]);
        let private = dir.path().join("private");
        fs::write(&private, key.to_bytes()).unwrap();
        fs::write(
            dir.path().join(format!(
                "{}.pub",
                crate::util::hash::sha256_hex(key.verifying_key().as_bytes())
            )),
            key.verifying_key().as_bytes(),
        )
        .unwrap();
        let data = dir.path().join("data.tar");
        let meta = dir.path().join("meta.tar");
        let archive = dir.path().join("signed.sam");
        fs::write(&data, b"payload archive bytes").unwrap();
        fs::write(&meta, b"scripts archive bytes").unwrap();
        crate::package::sam::create_sam(
            &Manifest::default(),
            data.to_str().unwrap(),
            Some(meta.to_str().unwrap()),
            archive.to_str().unwrap(),
        )
        .unwrap();
        crate::package::sam::sign_archive(archive.to_str().unwrap(), private.to_str().unwrap())
            .unwrap();
        let manifest = crate::package::sam::read_manifest(archive.to_str().unwrap()).unwrap();
        let bytes = fs::read(archive).unwrap();
        let len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let mut tail = bytes[8 + len..].to_vec();
        assert!(verify_sam_with_policy(&manifest, &tail, false, dir.path()).is_ok());
        let last = tail.len() - 1;
        tail[last] ^= 1;
        assert!(verify_sam_with_policy(&manifest, &tail, false, dir.path()).is_err());
        tail.push(0);
        assert!(verify_sam_with_policy(&manifest, &tail, true, dir.path()).is_err());
    }

    #[test]
    fn test_prompt_skipped_with_flag() {
        let result = prompt_before_install(&["pkg-a"], &[], true).unwrap();
        assert!(result);
    }
}
