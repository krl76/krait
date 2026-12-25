//! Integration tests for encrypted quarantine, Ed25519 updater, opt-in cloud hash lookup,
//! and Download & USB Guard.

use std::fs;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use krait_common::i18n::LocalizedText;
use krait_common::security::{
    DetectionLayer, EvidenceItem, SecuritySettings, SignatureStatus, ThreatVerdict, VerdictKind,
};
use krait_common::store::LocalStore;
use krait_engine::cloud_lookup::{CloudLookupClient, validate_sha256_hex};
use krait_engine::guard::DownloadUsbGuard;
use krait_engine::hash_db::HashIocDb;
use krait_engine::quarantine::QuarantineVault;
use krait_engine::scanner::{ScanOptions, SecurityScanner};
use krait_engine::updater::{SignedDbUpdater, SignedManifest, canonical_manifest_bytes};
use krait_engine::yara_engine::YaraEngine;
use krait_platform::mock::MockPlatform;
use rand::TryRngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn target_tempdir(prefix: &str) -> TempDir {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&base).expect("create CARGO_TARGET_TMPDIR");
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(base)
        .expect("create tempdir")
}

fn synthetic_verdict(path: PathBuf, sha256: String, name: &str) -> ThreatVerdict {
    ThreatVerdict {
        target_path: Some(path),
        target_pid: None,
        target_name: name.to_owned(),
        sha256: Some(sha256),
        score: 90,
        verdict: VerdictKind::Malicious,
        signature_status: SignatureStatus::Unsigned,
        evidence: vec![EvidenceItem {
            layer: DetectionLayer::YaraX,
            weight: 90,
            summary: LocalizedText::new("evidence.yara_match").with_param("rule", "SynthRule"),
            technical_detail: "rule=SynthRule".to_owned(),
        }],
        scanned_unix_secs: 1_766_668_800,
    }
}

fn generate_signing_key() -> SigningKey {
    let mut seed = [0_u8; 32];
    OsRng.try_fill_bytes(&mut seed).expect("os rng");
    SigningKey::from_bytes(&seed)
}

fn write_signed_bundle(
    dir: &std::path::Path,
    signing_key: &SigningKey,
    manifest: &SignedManifest,
    rules: Option<(&str, &[u8])>,
    hashes: Option<(&str, &[u8])>,
    raw_sig: bool,
) {
    fs::create_dir_all(dir).expect("create bundle dir");
    if let Some((name, bytes)) = rules {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create rule parent");
        }
        fs::write(path, bytes).expect("write rule file");
    }
    if let Some((name, bytes)) = hashes {
        fs::write(dir.join(name), bytes).expect("write hashes file");
    }
    let manifest_json = serde_json::to_vec_pretty(manifest).expect("serialize manifest");
    fs::write(dir.join("manifest.json"), manifest_json).expect("write manifest.json");
    let canonical = canonical_manifest_bytes(manifest).expect("canonical bytes");
    let sig = signing_key.sign(&canonical);
    if raw_sig {
        fs::write(dir.join("manifest.sig"), sig.to_bytes()).expect("write raw sig");
    } else {
        fs::write(dir.join("manifest.sig"), hex::encode(sig.to_bytes())).expect("write hex sig");
    }
}

#[test]
fn test_quarantine_encrypts_restores_verifies_integrity_and_blocks_symlinks_and_overwrite() {
    let tmp = target_tempdir("krait_q_");
    let vault_dir = tmp.path().join("vault");
    let store_path = tmp.path().join("krait.db");
    let work_dir = tmp.path().join("samples");
    fs::create_dir_all(&work_dir).expect("create samples dir");

    let store = LocalStore::open(&store_path).expect("open store");
    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.secret_xor_key = Some(0xA5);
    });
    let secrets = Arc::new(mock);

    let vault = QuarantineVault::open(&vault_dir, secrets.clone()).expect("open vault");
    assert!(vault_dir.join("vault.key").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&vault_dir)
            .expect("vault dir meta")
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(vault_dir.join("vault.key"))
            .expect("vault key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(key_mode, 0o600);
    }

    let payload = b"KRAIT-SYNTHETIC-QUARANTINE-PAYLOAD-9876543210-NON-MALICIOUS";
    let expected_sha256 = hex::encode(Sha256::digest(payload));
    let sample_path = work_dir.join("synth_sample.bin");
    fs::write(&sample_path, payload).expect("write sample");

    let verdict = synthetic_verdict(
        sample_path.clone(),
        expected_sha256.clone(),
        "synth_sample.bin",
    );
    let entry = vault
        .quarantine_file(&sample_path, &verdict, &store, &[])
        .expect("quarantine sample");

    assert!(!sample_path.exists(), "original file must be removed");
    assert_eq!(entry.sha256, expected_sha256);
    assert_eq!(entry.size_bytes, payload.len() as u64);
    assert_eq!(entry.score, 90);
    assert_eq!(entry.verdict, VerdictKind::Malicious);

    let blob_path = vault_dir.join(format!("{}.kq", entry.id));
    assert!(blob_path.exists(), ".kq blob must exist");
    let blob_bytes = fs::read(&blob_path).expect("read .kq blob");
    assert!(blob_bytes.starts_with(b"KRV1"), ".kq must carry KRV1 magic");
    assert!(
        !blob_bytes
            .windows(b"QUARANTINE-PAYLOAD".len())
            .any(|w| w == b"QUARANTINE-PAYLOAD"),
        "ciphertext must not leak plaintext"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let blob_mode = fs::metadata(&blob_path)
            .expect("blob meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(blob_mode, 0o600);
    }

    // Refuse overwriting an existing file at restore destination.
    let blocker = b"DO-NOT-OVERWRITE-ME";
    fs::write(&sample_path, blocker).expect("write blocker");
    let overwrite_err = vault.restore_file(&entry.id, None, &store);
    assert!(overwrite_err.is_err(), "must refuse overwrite on restore");
    assert_eq!(fs::read(&sample_path).expect("read blocker"), blocker);
    assert!(
        blob_path.exists(),
        ".kq must stay intact after refused restore"
    );
    assert!(
        store
            .get_quarantine_entry(&entry.id)
            .expect("lookup entry")
            .is_some()
    );

    // Reopen vault from disk and restore cleanly.
    fs::remove_file(&sample_path).expect("remove blocker");
    let reopened = QuarantineVault::open(&vault_dir, secrets.clone()).expect("reopen vault");
    let restored_path = reopened
        .restore_file(&entry.id, None, &store)
        .expect("restore sample");
    assert_eq!(restored_path, sample_path);
    assert_eq!(fs::read(&restored_path).expect("read restored"), payload);
    assert!(!blob_path.exists(), ".kq must be deleted after restore");
    assert!(
        store
            .get_quarantine_entry(&entry.id)
            .expect("lookup entry after restore")
            .is_none()
    );

    // Tampered ciphertext must fail integrity check and leave destination absent.
    let entry2 = reopened
        .quarantine_file(&restored_path, &verdict, &store, &[])
        .expect("re-quarantine");
    let blob2 = vault_dir.join(format!("{}.kq", entry2.id));
    let mut tampered = fs::read(&blob2).expect("read blob2");
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    fs::write(&blob2, &tampered).expect("write tampered blob2");
    assert!(reopened.restore_file(&entry2.id, None, &store).is_err());
    assert!(
        !restored_path.exists(),
        "failed restore must not write file"
    );

    // Delete entry cleanly & reject path-traversal IDs.
    reopened
        .delete_entry(&entry2.id, &store)
        .expect("delete entry2");
    assert!(!blob2.exists());
    assert!(
        store
            .get_quarantine_entry(&entry2.id)
            .expect("lookup deleted")
            .is_none()
    );
    assert!(reopened.delete_entry("../vault", &store).is_err());
    assert!(reopened.restore_file("../vault", None, &store).is_err());

    // Refuse protected OS path.
    let protected = if cfg!(windows) {
        PathBuf::from(r"C:\Windows\System32\notepad.exe")
    } else {
        PathBuf::from("/etc/passwd")
    };
    assert!(
        reopened
            .quarantine_file(&protected, &verdict, &store, &[])
            .is_err()
    );

    // Refuse symlink (Unix) / NTFS junction (Windows).
    let real_target_dir = work_dir.join("real_dir");
    fs::create_dir_all(&real_target_dir).expect("create real_dir");
    let real_file = work_dir.join("real_file.txt");
    fs::write(&real_file, b"real").expect("write real file");

    #[cfg(unix)]
    {
        let link_path = work_dir.join("sym_sample.txt");
        std::os::unix::fs::symlink(&real_file, &link_path).expect("create symlink");
        assert!(
            reopened
                .quarantine_file(&link_path, &verdict, &store, &[])
                .is_err()
        );
        assert!(real_file.exists());
    }
    #[cfg(windows)]
    {
        let junction_path = work_dir.join("junction_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.to_string_lossy(),
                &real_target_dir.to_string_lossy(),
            ])
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "mklink /J must succeed");
        assert!(
            reopened
                .quarantine_file(&junction_path, &verdict, &store, &[])
                .is_err()
        );
        assert!(real_target_dir.exists());
    }

    // Encrypted secret storage round-trip.
    reopened
        .save_encrypted_secret("virustotal", "vt-secret-test-key-123")
        .expect("save secret");
    let secret_bytes = fs::read(vault_dir.join("secret_virustotal.enc")).expect("read secret file");
    assert!(
        !secret_bytes
            .windows(b"vt-secret-test-key".len())
            .any(|w| w == b"vt-secret-test-key")
    );
    let loaded = reopened
        .load_encrypted_secret("virustotal")
        .expect("load secret")
        .expect("secret should exist");
    assert_eq!(loaded.as_str(), "vt-secret-test-key-123");
    assert!(reopened.save_encrypted_secret("../escape", "x").is_err());
    reopened
        .delete_encrypted_secret("virustotal")
        .expect("delete secret");
    assert!(
        reopened
            .load_encrypted_secret("virustotal")
            .expect("load deleted secret")
            .is_none()
    );
}

#[test]
fn test_ed25519_updater_accepts_valid_bundle_and_rejects_tampered_unsigned_or_downgrade() {
    let tmp = target_tempdir("krait_upd_");
    let rules_dir = tmp.path().join("rules");
    let db_path = tmp.path().join("hashes.redb");
    let mut hash_db = HashIocDb::open(&db_path).expect("open hash db");

    let signing_key = generate_signing_key();
    let pub_key = signing_key.verifying_key().to_bytes();

    let rule_src = br#"
rule KraitUpdaterSynthRule {
    meta:
        severity = 80
        description = "Synthetic updater rule"
    strings:
        $m = "KRAIT_UPDATER_MARKER_V1"
    condition:
        $m
}
"#;
    let sample_digest: [u8; 32] = Sha256::digest(b"synthetic-ioc-entry-for-updater").into();
    let sample_hex = hex::encode(sample_digest);
    let hashes_txt = format!("# comment\n{sample_hex} SyntheticTestFamily\n");

    let manifest = SignedManifest {
        version: "1.1.0".to_owned(),
        key_id: "krait-test-key-1".to_owned(),
        created_unix_secs: 1_766_668_800,
        rules_file: Some("custom_update.yar".to_owned()),
        rules_sha256: Some(hex::encode(Sha256::digest(rule_src))),
        hashes_file: Some("hashes.txt".to_owned()),
        hashes_sha256: Some(hex::encode(Sha256::digest(hashes_txt.as_bytes()))),
    };
    let valid_bundle = tmp.path().join("bundle_valid");
    write_signed_bundle(
        &valid_bundle,
        &signing_key,
        &manifest,
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );

    let status = SignedDbUpdater::verify_and_apply_bundle(
        &valid_bundle,
        &pub_key,
        Some("1.0.0"),
        &rules_dir,
        &mut hash_db,
    )
    .expect("valid signed bundle should apply");
    assert_eq!(status.version, "1.1.0");
    assert_eq!(status.signed_by_key_id.as_deref(), Some("krait-test-key-1"));
    assert!(!status.using_bundled_starter);
    assert_eq!(status.hash_count, 1);
    assert_eq!(
        hash_db.lookup_sha256(&sample_digest).expect("lookup"),
        Some("SyntheticTestFamily".to_owned())
    );
    let compiled = YaraEngine::compile_with_extra_dir(Some(&rules_dir)).expect("compile installed");
    let hits = compiled
        .scan_bytes(
            b"hello KRAIT_UPDATER_MARKER_V1 world",
            Duration::from_secs(2),
        )
        .expect("scan");
    assert!(hits.iter().any(|h| h.rule_name == "KraitUpdaterSynthRule"));

    // Accept raw 64-byte Ed25519 signature with version bump (1.2.0).
    let manifest_raw = SignedManifest {
        version: "1.2.0".to_owned(),
        ..manifest.clone()
    };
    let raw_bundle = tmp.path().join("bundle_raw_sig");
    write_signed_bundle(
        &raw_bundle,
        &signing_key,
        &manifest_raw,
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        true,
    );
    let status2 = SignedDbUpdater::verify_and_apply_bundle(
        &raw_bundle,
        &pub_key,
        Some("1.1.0"),
        &rules_dir,
        &mut hash_db,
    )
    .expect("raw 64-byte signature should verify");
    assert_eq!(status2.version, "1.2.0");

    // Reject tampered rule byte.
    let tampered_bundle = tmp.path().join("bundle_tampered");
    let mut tampered_rule = rule_src.to_vec();
    tampered_rule.push(b' ');
    write_signed_bundle(
        &tampered_bundle,
        &signing_key,
        &SignedManifest {
            version: "1.3.0".to_owned(),
            ..manifest.clone()
        },
        Some(("custom_update.yar", &tampered_rule)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &tampered_bundle,
            &pub_key,
            Some("1.2.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );

    // Reject wrong signing key.
    let wrong_key = generate_signing_key();
    let wrong_sig_bundle = tmp.path().join("bundle_wrong_sig");
    write_signed_bundle(
        &wrong_sig_bundle,
        &wrong_key,
        &SignedManifest {
            version: "1.3.0".to_owned(),
            ..manifest.clone()
        },
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &wrong_sig_bundle,
            &pub_key,
            Some("1.2.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );

    // Reject missing signature file.
    let unsigned_bundle = tmp.path().join("bundle_unsigned");
    write_signed_bundle(
        &unsigned_bundle,
        &signing_key,
        &SignedManifest {
            version: "1.3.0".to_owned(),
            ..manifest.clone()
        },
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );
    fs::remove_file(unsigned_bundle.join("manifest.sig")).expect("remove sig");
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &unsigned_bundle,
            &pub_key,
            Some("1.2.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );

    // Reject path-traversal filename even when validly signed.
    let traversal_bundle = tmp.path().join("bundle_traversal");
    let trav_manifest = SignedManifest {
        version: "1.3.0".to_owned(),
        key_id: "krait-test-key-1".to_owned(),
        created_unix_secs: 1_766_668_800,
        rules_file: Some("../escape.yar".to_owned()),
        rules_sha256: Some(hex::encode(Sha256::digest(rule_src))),
        hashes_file: None,
        hashes_sha256: None,
    };
    write_signed_bundle(
        &traversal_bundle,
        &signing_key,
        &trav_manifest,
        None,
        None,
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &traversal_bundle,
            &pub_key,
            Some("1.2.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );

    // Reject malformed YARA rule so target_rules_dir is never poisoned.
    let bad_yara = b"rule Broken { condition: not_valid_syntax ??? }";
    let bad_rules_dir = tmp.path().join("rules_isolated");
    let bad_yara_bundle = tmp.path().join("bundle_bad_yara");
    write_signed_bundle(
        &bad_yara_bundle,
        &signing_key,
        &SignedManifest {
            version: "1.3.0".to_owned(),
            key_id: "krait-test-key-1".to_owned(),
            created_unix_secs: 1_766_668_800,
            rules_file: Some("broken.yar".to_owned()),
            rules_sha256: Some(hex::encode(Sha256::digest(bad_yara))),
            hashes_file: None,
            hashes_sha256: None,
        },
        Some(("broken.yar", bad_yara)),
        None,
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &bad_yara_bundle,
            &pub_key,
            Some("1.2.0"),
            &bad_rules_dir,
            &mut hash_db,
        )
        .is_err()
    );
    assert!(!bad_rules_dir.join("broken.yar").exists());

    // Reject downgrade and equal version.
    let downgrade_bundle = tmp.path().join("bundle_downgrade");
    write_signed_bundle(
        &downgrade_bundle,
        &signing_key,
        &SignedManifest {
            version: "1.0.0".to_owned(),
            ..manifest.clone()
        },
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &downgrade_bundle,
            &pub_key,
            Some("1.1.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );
    let equal_bundle = tmp.path().join("bundle_equal");
    write_signed_bundle(
        &equal_bundle,
        &signing_key,
        &manifest,
        Some(("custom_update.yar", rule_src)),
        Some(("hashes.txt", hashes_txt.as_bytes())),
        false,
    );
    assert!(
        SignedDbUpdater::verify_and_apply_bundle(
            &equal_bundle,
            &pub_key,
            Some("1.1.0"),
            &rules_dir,
            &mut hash_db,
        )
        .is_err()
    );
}

fn read_http_request(stream: &mut TcpStream) -> (String, Vec<(String, String)>, String) {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set read timeout");
    let mut buf = Vec::new();
    let mut temp = [0_u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut temp).expect("read request");
        if n == 0 {
            panic!("unexpected EOF reading HTTP request");
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut headers = Vec::new();
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut temp).expect("read body");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&temp[..n]);
    }
    (
        request_line,
        headers,
        String::from_utf8_lossy(&body[..content_length.min(body.len())]).into_owned(),
    )
}

#[test]
fn test_cloud_lookup_fails_closed_when_disabled_or_non_hash_input_and_parses_loopback_mock() {
    assert!(validate_sha256_hex(r"C:\Users\a\secret.docx").is_err());
    assert!(validate_sha256_hex("/etc/passwd").is_err());
    assert!(validate_sha256_hex("deadbeef").is_err());
    let sample_hash_upper = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    let sample_hash = validate_sha256_hex(sample_hash_upper).expect("valid sha256");
    assert_eq!(sample_hash, sample_hash_upper.to_ascii_lowercase());

    // Fail closed with zero socket connections.
    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind closed listener");
    let closed_addr = closed_listener.local_addr().expect("local addr");
    closed_listener
        .set_nonblocking(true)
        .expect("set nonblocking");
    let closed_client = CloudLookupClient::with_endpoints(
        format!("http://{closed_addr}/mb"),
        format!("http://{closed_addr}/vt"),
        Duration::from_secs(3),
    );
    let disabled = SecuritySettings {
        cloud_lookup_enabled: false,
        malwarebazaar_enabled: true,
        ..SecuritySettings::default()
    };
    assert!(
        closed_client
            .lookup_hash(&sample_hash, &disabled, Some("k"))
            .is_err()
    );

    let enabled = SecuritySettings {
        cloud_lookup_enabled: true,
        malwarebazaar_enabled: true,
        virustotal_api_key_configured: true,
        ..SecuritySettings::default()
    };
    assert!(
        closed_client
            .lookup_hash(r"C:\Users\a\secret.docx", &enabled, Some("k"))
            .is_err()
    );
    assert!(
        closed_listener.accept().is_err(),
        "no TCP connection may be opened when disabled or given non-hash input"
    );

    // Loopback mock server verifying both MalwareBazaar and VirusTotal protocols.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().expect("mock addr");
    let recorded = Arc::new(Mutex::new(
        Vec::<(String, Vec<(String, String)>, String)>::new(),
    ));
    let recorded_clone = recorded.clone();
    let expected_hash = sample_hash.clone();

    let server_handle = thread::spawn(move || {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().expect("accept");
            let (req_line, headers, body) = read_http_request(&mut stream);
            let (status, resp_body) = if req_line.starts_with("POST /mb ") {
                if body.contains(&expected_hash) {
                    (
                        "200 OK",
                        format!(
                            r#"{{"query_status":"ok","data":[{{"sha256_hash":"{expected_hash}","signature":"TestMiner"}}]}}"#
                        ),
                    )
                } else {
                    ("200 OK", r#"{"query_status":"hash_not_found"}"#.to_owned())
                }
            } else if req_line == format!("GET /vt/{expected_hash} HTTP/1.1") {
                (
                    "200 OK",
                    r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":2,"undetected":50,"harmless":6},"popular_threat_classification":{"suggested_threat_label":"miner.test/x"}}}}"#.to_owned(),
                )
            } else if req_line.starts_with("GET /vt/") {
                (
                    "404 Not Found",
                    r#"{"error":{"code":"NotFoundError"}}"#.to_owned(),
                )
            } else {
                ("400 Bad Request", r#"{}"#.to_owned())
            };
            recorded_clone
                .lock()
                .expect("lock recorded")
                .push((req_line, headers, body));
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(response.as_bytes()).expect("write resp");
        }
    });

    let client = CloudLookupClient::with_endpoints(
        format!("http://{addr}/mb"),
        format!("http://{addr}/vt"),
        Duration::from_secs(5),
    );
    let reports = client
        .lookup_hash(sample_hash_upper, &enabled, Some("mock-vt-key"))
        .expect("lookup hit");
    assert_eq!(reports.len(), 2);

    let mb = &reports[0];
    assert_eq!(mb.provider, "MalwareBazaar");
    assert_eq!(mb.sha256, sample_hash);
    assert!(mb.found);
    assert_eq!(mb.family.as_deref(), Some("TestMiner"));

    let vt = &reports[1];
    assert_eq!(vt.provider, "VirusTotal");
    assert_eq!(vt.sha256, sample_hash);
    assert!(vt.found);
    assert_eq!(vt.detections, Some(14));
    assert_eq!(vt.total_engines, Some(70));
    assert_eq!(vt.family.as_deref(), Some("miner.test/x"));

    // Also test not-found responses.
    let missing_hash = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let missing_reports = client
        .lookup_hash(missing_hash, &enabled, Some("mock-vt-key"))
        .expect("lookup miss");
    assert_eq!(missing_reports.len(), 2);
    assert!(!missing_reports[0].found);
    assert!(!missing_reports[1].found);

    server_handle.join().expect("join server");

    let reqs = recorded.lock().expect("lock recorded");
    assert_eq!(reqs[0].0, "POST /mb HTTP/1.1");
    assert_eq!(reqs[0].2, format!("query=get_info&hash={sample_hash}"));
    assert_eq!(reqs[1].0, format!("GET /vt/{sample_hash} HTTP/1.1"));
    assert!(
        reqs[1]
            .1
            .iter()
            .any(|(k, v)| k == "x-apikey" && v == "mock-vt-key")
    );
}

#[test]
fn test_download_usb_guard_alerts_on_new_malicious_file_without_deleting_and_stops_cleanly() {
    let tmp = target_tempdir("krait_guard_");
    let extra_rules_dir = tmp.path().join("extra_rules");
    let watch_dir = tmp.path().join("downloads");
    let hash_db_path = tmp.path().join("hashes.redb");
    fs::create_dir_all(&extra_rules_dir).expect("create rules dir");
    fs::create_dir_all(&watch_dir).expect("create watch dir");

    // Use a harmless custom synthetic rule so host AV never interferes with disk writes.
    let rule_part_a = black_box("KRAIT_SYNTH_GUARD_");
    let rule_part_b = black_box("TEST_MARKER_7391");
    let marker = format!("{rule_part_a}{rule_part_b}");
    let rule_text = format!(
        r#"
rule SynthGuardAlertRule {{
    meta:
        severity = 95
        critical = true
        description = "Harmless synthetic guard test rule"
    strings:
        $m = "{marker}"
    condition:
        $m
}}
"#
    );
    fs::write(extra_rules_dir.join("synth_guard.yar"), rule_text).expect("write synth rule");

    let yara =
        Arc::new(YaraEngine::compile_with_extra_dir(Some(&extra_rules_dir)).expect("compile yara"));
    let hash_db = Arc::new(Mutex::new(
        HashIocDb::open(&hash_db_path).expect("open hash db"),
    ));
    let mock = Arc::new(MockPlatform::new());
    mock.configure(|state| {
        state.default_signature_status = SignatureStatus::Unsigned;
    });
    let scanner = Arc::new(SecurityScanner::new(
        yara,
        hash_db,
        mock.clone(),
        mock,
        "test-1.0.0".to_owned(),
        ScanOptions::default(),
    ));

    let (tx, rx) = mpsc::channel();
    let guard = DownloadUsbGuard::start(vec![watch_dir.clone()], false, scanner, move |verdict| {
        let _ = tx.send(verdict);
    })
    .expect("start guard");

    // Clean file must not trigger an alert.
    let clean_path = watch_dir.join("readme_clean.txt");
    fs::write(&clean_path, b"perfectly benign readme text").expect("write clean file");

    // Matching synthetic file must trigger a Malicious alert without being deleted.
    let flagged_path = watch_dir.join("synth_flagged.txt");
    fs::write(&flagged_path, format!("prefix {marker} suffix")).expect("write flagged file");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut alert = None;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining.min(Duration::from_millis(500))) {
            Ok(v) => {
                alert = Some(v);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let verdict = alert.expect("expected guard alert within 5s");
    assert_eq!(verdict.verdict, VerdictKind::Malicious);
    assert_eq!(verdict.target_path.as_deref(), Some(flagged_path.as_path()));
    assert!(flagged_path.exists(), "guard must never auto-delete files");
    assert!(clean_path.exists(), "clean file must stay intact");
    assert!(
        rx.recv_timeout(Duration::from_millis(400)).is_err(),
        "clean file must not produce an alert"
    );

    guard.stop();
}

#[test]
fn test_quarantine_blocks_intermediate_symlink_to_protected_and_concurrent_open_preserves_key() {
    let tmp = target_tempdir("krait_q_r1_");
    let vault_dir = tmp.path().join("vault");
    let store_path = tmp.path().join("krait.db");
    let samples_dir = tmp.path().join("samples");
    let fake_ssh_dir = tmp.path().join("fake_home").join(".ssh");
    fs::create_dir_all(&samples_dir).expect("create samples");
    fs::create_dir_all(&fake_ssh_dir).expect("create fake .ssh");

    let secret_in_ssh = fake_ssh_dir.join("id_test_dummy");
    fs::write(&secret_in_ssh, b"dummy-ssh-key-bytes").expect("write dummy ssh file");

    let store = LocalStore::open(&store_path).expect("open store");
    let mock = MockPlatform::new();
    mock.configure(|state| {
        state.secret_xor_key = Some(0x5A);
    });
    let secrets = Arc::new(mock);

    // Concurrent QuarantineVault::open race must preserve one single vault.key for all callers.
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let vdir = vault_dir.clone();
            let sec = secrets.clone();
            let bar = barrier.clone();
            thread::spawn(move || {
                bar.wait();
                QuarantineVault::open(&vdir, sec).expect("concurrent open")
            })
        })
        .collect();
    let vaults: Vec<QuarantineVault> = handles
        .into_iter()
        .map(|h| h.join().expect("join open thread"))
        .collect();

    vaults[0]
        .save_encrypted_secret("shared", "consistent-key-check")
        .expect("save secret from vault 0");
    for (idx, v) in vaults.iter().enumerate().skip(1) {
        let loaded = v
            .load_encrypted_secret("shared")
            .expect("load secret")
            .expect("secret exists");
        assert_eq!(
            loaded.as_str(),
            "consistent-key-check",
            "vault {idx} must share the exact same vault.key"
        );
    }

    let vault = &vaults[0];
    let sample_path = samples_dir.join("normal_sample.bin");
    let payload = b"harmless-restore-test-payload";
    let sha = hex::encode(Sha256::digest(payload));
    fs::write(&sample_path, payload).expect("write normal sample");
    let verdict = synthetic_verdict(sample_path.clone(), sha, "normal_sample.bin");
    let entry = vault
        .quarantine_file(&sample_path, &verdict, &store, &[])
        .expect("quarantine normal sample");

    // Create intermediate symlink (Unix) / NTFS junction (Windows) to fake_home/.ssh and vault_dir.
    let link_to_ssh = samples_dir.join("link_to_ssh");
    let link_to_vault = samples_dir.join("link_to_vault");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&fake_ssh_dir, &link_to_ssh).expect("symlink to fake .ssh");
        std::os::unix::fs::symlink(&vault_dir, &link_to_vault).expect("symlink to vault");
    }
    #[cfg(windows)]
    {
        for (link, target) in [(&link_to_ssh, &fake_ssh_dir), (&link_to_vault, &vault_dir)] {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .status()
                .expect("run mklink /J");
            assert!(status.success(), "mklink /J must succeed");
        }
    }

    // Both quarantine_file and restore_file must reject intermediate links pointing to `.ssh`.
    let q_ssh_err =
        vault.quarantine_file(&link_to_ssh.join("id_test_dummy"), &verdict, &store, &[]);
    assert!(
        matches!(
            q_ssh_err,
            Err(krait_common::error::KraitError::SafetyViolation { .. })
        ),
        "quarantine through parent link to .ssh must fail with SafetyViolation, got {q_ssh_err:?}"
    );
    assert!(
        secret_in_ssh.exists(),
        "file inside .ssh must remain untouched"
    );

    let r_ssh_err = vault.restore_file(
        &entry.id,
        Some(&link_to_ssh.join("restored_into_ssh.bin")),
        &store,
    );
    assert!(
        matches!(
            r_ssh_err,
            Err(krait_common::error::KraitError::SafetyViolation { .. })
        ),
        "restore through parent link to .ssh must fail with SafetyViolation, got {r_ssh_err:?}"
    );
    assert!(!fake_ssh_dir.join("restored_into_ssh.bin").exists());

    // Even with a non-existent child directory under the linked parent, restore must reject it.
    let r_nested_err = vault.restore_file(
        &entry.id,
        Some(&link_to_ssh.join("new_sub").join("restored.bin")),
        &store,
    );
    assert!(
        matches!(
            r_nested_err,
            Err(krait_common::error::KraitError::SafetyViolation { .. })
        ),
        "restore through grandparent link to .ssh must fail with SafetyViolation, got {r_nested_err:?}"
    );
    assert!(!fake_ssh_dir.join("new_sub").exists());

    // Intermediate link pointing to vault_dir must also be rejected.
    let q_vault_err =
        vault.quarantine_file(&link_to_vault.join("vault.key"), &verdict, &store, &[]);
    assert!(
        matches!(
            q_vault_err,
            Err(krait_common::error::KraitError::SafetyViolation { .. })
        ),
        "quarantine through parent link to vault_dir must fail with SafetyViolation, got {q_vault_err:?}"
    );
    let r_vault_err =
        vault.restore_file(&entry.id, Some(&link_to_vault.join("escape.bin")), &store);
    assert!(
        matches!(
            r_vault_err,
            Err(krait_common::error::KraitError::SafetyViolation { .. })
        ),
        "restore through parent link to vault_dir must fail with SafetyViolation, got {r_vault_err:?}"
    );
    assert!(vault_dir.join(format!("{}.kq", entry.id)).exists());
    assert!(vault_dir.join("vault.key").exists());

    // Cleanly restore original file afterwards.
    let restored = vault
        .restore_file(&entry.id, None, &store)
        .expect("restore normal sample");
    assert_eq!(fs::read(restored).expect("read restored"), payload);
}
