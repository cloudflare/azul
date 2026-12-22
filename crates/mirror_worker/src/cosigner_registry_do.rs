// Copyright (c) 2025-2026 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet, HashMap};

use futures_util::TryStreamExt as _;
use ml_dsa::{MlDsa44, VerifyingKey as MlDsaVerifyingKey};
use pkcs8::{
    DecodePublicKey as _,
    der::{Document, oid::db::fips204::ID_ML_DSA_44},
    spki::SubjectPublicKeyInfoRef,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{CONFIG, LogKey, log_verifiers_for_keys};

pub(crate) const COSIGNER_REGISTRY_BINDING: &str = "COSIGNER_REGISTRY";
const REGISTRY_NAME: &str = "cosigners-v1";
const REGISTRY_KEY: &str = "registry";
const DEFAULT_COSIGNERS_JSON_URL: &str = "https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json";
const DEFAULT_COSIGNERS_PEM_URL: &str = "https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem";
const MAX_JSON_BYTES: usize = 1024 * 1024;
const MAX_PEM_BYTES: usize = 2 * 1024 * 1024;
const NORMALIZATION_VERSION: u32 = 1;
const REMOVAL_RETENTION_MILLIS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RegistryLog {
    pub(crate) description: Option<String>,
    pub(crate) origin: String,
    pub(crate) signer_name: String,
    pub(crate) public_key: Vec<u8>,
    /// Chrome's `realm` for the issuing CA. Retained in the snapshot so the
    /// configured allowlist is applied when the registry is read; filtering
    /// during normalization would make the stored content depend on local
    /// configuration, which `validate_replacement` rejects for a given version.
    pub(crate) realm: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RetainedLog {
    pub(crate) log: RegistryLog,
    pub(crate) absent_since_millis: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RegistryRecord {
    pub(crate) version: String,
    pub(crate) timestamp: Option<String>,
    #[serde(default)]
    pub(crate) normalization_version: u32,
    pub(crate) logs: Vec<RegistryLog>,
    #[serde(default)]
    pub(crate) retained: Vec<RetainedLog>,
}

#[derive(Deserialize)]
struct CosignerDocument {
    version: String,
    timestamp: Option<String>,
    #[serde(default)]
    issuers: Vec<Issuer>,
}

#[derive(Deserialize)]
struct Issuer {
    friendly_name: Option<String>,
    base_id: String,
    key_sha256: String,
    min_log_number: Option<u64>,
    realm: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[durable_object]
struct CosignerRegistry {
    state: State,
    env: Env,
    json_url: String,
    pem_url: String,
}

impl std::panic::RefUnwindSafe for CosignerRegistry {}

impl DurableObject for CosignerRegistry {
    fn new(state: State, env: Env) -> Self {
        crate::init_sentry(&env);
        let json_url = registry_url(&env, "COSIGNERS_JSON_URL", DEFAULT_COSIGNERS_JSON_URL);
        let pem_url = registry_url(&env, "COSIGNERS_PEM_URL", DEFAULT_COSIGNERS_PEM_URL);
        Self {
            state,
            env,
            json_url,
            pem_url,
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let operation = match req.path().as_str() {
            "/registry" => "read",
            "/sync" => "sync",
            _ => "unknown",
        };
        generic_log_worker::obs::sentry::catch_unwind_report_and_flush(
            &[("handler", "do_fetch"), ("do_type", "cosigner_registry")],
            async {
                let obs =
                    crate::observability::InvocationMetrics::new("cosigner_registry", operation);
                let result = self.fetch_inner(req, &obs).await;
                obs.response(&result);
                obs.flush_do(&self.state, &self.env);
                result
            },
        )
        .await
    }
}

fn registry_url(env: &Env, name: &str, default: &str) -> String {
    if env!("DEPLOY_ENV") != "dev" {
        return default.to_owned();
    }
    env.var(name)
        .map_or_else(|_| default.to_owned(), |var| var.to_string())
}

impl CosignerRegistry {
    async fn fetch_inner(
        &self,
        req: Request,
        obs: &crate::observability::InvocationMetrics,
    ) -> Result<Response> {
        match req.path().as_str() {
            "/registry" => {
                let record = self
                    .state
                    .storage()
                    .get::<RegistryRecord>(REGISTRY_KEY)
                    .await?;
                Response::from_json(&record)
            }
            "/sync" => {
                let (json, pem) = futures_util::try_join!(
                    fetch_bounded(&self.json_url, MAX_JSON_BYTES),
                    fetch_bounded(&self.pem_url, MAX_PEM_BYTES),
                )?;
                let candidate = normalize_registry(&json, &pem).map_err(Error::from)?;
                let current = self
                    .state
                    .storage()
                    .get::<RegistryRecord>(REGISTRY_KEY)
                    .await?;
                validate_replacement(current.as_ref(), &candidate).map_err(Error::from)?;
                let record = apply_retention(
                    current.as_ref(),
                    candidate,
                    generic_log_worker::util::now_millis(),
                );
                let log_count = record.logs.len();
                let retained_count = record.retained.len();
                let version = record.version.clone();
                self.state.storage().put(REGISTRY_KEY, &record).await?;
                obs.registry_sync();
                log::info!(
                    "cosigner registry synchronized version {version} with {log_count} logs and {retained_count} retained logs"
                );
                Response::ok("cosigner registry synchronized")
            }
            _ => Response::error("not found", 404),
        }
    }
}

async fn fetch_bounded(url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut response = Fetch::Url(url.parse()?).send().await?;
    if response.status_code() != 200 {
        return Err(format!("GET {url} returned HTTP {}", response.status_code()).into());
    }
    if let Some(length) = response.headers().get("content-length")?
        && length
            .parse::<usize>()
            .map_err(|e| Error::from(format!("invalid content-length from {url}: {e}")))?
            > limit
    {
        return Err(format!("GET {url} exceeds {limit} bytes").into());
    }
    response
        .stream()?
        .try_fold(Vec::new(), |mut body, chunk| async move {
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(Error::from(format!("GET {url} exceeds {limit} bytes")));
            }
            body.extend_from_slice(&chunk);
            Ok(body)
        })
        .await
}

fn normalize_registry(json: &[u8], pem: &[u8]) -> Result<RegistryRecord, String> {
    let document: CosignerDocument =
        serde_json::from_slice(json).map_err(|e| format!("cosigners JSON: {e}"))?;
    if document.version.is_empty()
        || document
            .timestamp
            .as_ref()
            .is_some_and(std::string::String::is_empty)
    {
        return Err(
            "cosigners JSON version must be non-empty and timestamp cannot be empty".to_owned(),
        );
    }
    let keys = parse_pem_keys(pem)?;
    let mut base_ids = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();
    let mut logs = Vec::new();
    for (index, issuer) in document.issuers.into_iter().enumerate() {
        if issuer.kind.as_deref().is_some_and(|kind| kind != "ISSUER") {
            return Err(format!("issuers[{index}].type must be ISSUER"));
        }
        if issuer.base_id.split('.').any(|arc| {
            arc.is_empty()
                || !arc.bytes().all(|byte| byte.is_ascii_digit())
                || (arc.len() > 1 && arc.starts_with('0'))
        }) {
            return Err(format!(
                "issuers[{index}].base_id is not a valid relative OID"
            ));
        }
        let oid = format!("1.3.6.1.4.1.{}", issuer.base_id);
        oid.parse::<pkcs8::ObjectIdentifier>()
            .map_err(|e| format!("issuers[{index}].base_id is invalid: {e}"))?;
        if !base_ids.insert(issuer.base_id.clone()) {
            return Err(format!("duplicate issuer base_id {:?}", issuer.base_id));
        }
        let min_log_number = issuer.min_log_number.unwrap_or(1);
        if !(1..=5).contains(&min_log_number) {
            return Err(format!(
                "issuers[{index}].min_log_number must be between 1 and 5"
            ));
        }
        if issuer.key_sha256.len() != 64
            || !issuer
                .key_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "issuers[{index}].key_sha256 must be 32 lowercase hex bytes"
            ));
        }
        let fingerprint: [u8; 32] = hex::decode(&issuer.key_sha256)
            .map_err(|e| format!("issuers[{index}].key_sha256: {e}"))?
            .try_into()
            .map_err(|_| format!("issuers[{index}].key_sha256 must be 32 bytes"))?;
        if !fingerprints.insert(fingerprint) {
            return Err(format!(
                "duplicate issuer key fingerprint {:?}",
                issuer.key_sha256
            ));
        }
        let public_key = keys
            .get(&fingerprint)
            .ok_or_else(|| format!("issuers[{index}] has no PEM key for {}", issuer.key_sha256))?;
        if Sha256::digest(public_key).as_slice() != fingerprint {
            return Err(format!(
                "issuers[{index}] PEM key does not match key_sha256 {}",
                issuer.key_sha256
            ));
        }
        let spki = SubjectPublicKeyInfoRef::try_from(public_key.as_slice())
            .map_err(|e| format!("issuers[{index}] SPKI: {e}"))?;
        if spki.algorithm.oid != ID_ML_DSA_44 || spki.algorithm.parameters.is_some() {
            return Err(format!("issuers[{index}] key is not pure ML-DSA-44"));
        }
        MlDsaVerifyingKey::<MlDsa44>::from_public_key_der(public_key)
            .map_err(|e| format!("issuers[{index}] ML-DSA-44 key: {e}"))?;
        let signer_name = format!("oid/{oid}");
        for log_number in min_log_number..=5 {
            logs.push(RegistryLog {
                description: issuer.friendly_name.clone(),
                origin: format!("{signer_name}.0.{log_number}"),
                signer_name: signer_name.clone(),
                public_key: public_key.clone(),
                realm: issuer.realm.clone(),
            });
        }
    }
    logs.sort_by(|a, b| a.origin.cmp(&b.origin));
    Ok(RegistryRecord {
        version: document.version,
        timestamp: document.timestamp,
        normalization_version: NORMALIZATION_VERSION,
        logs,
        retained: Vec::new(),
    })
}

fn apply_retention(
    current: Option<&RegistryRecord>,
    mut candidate: RegistryRecord,
    now_millis: u64,
) -> RegistryRecord {
    let active: BTreeSet<(String, Vec<u8>)> = candidate
        .logs
        .iter()
        .map(|log| (log.origin.clone(), log.public_key.clone()))
        .collect();
    let mut retained = BTreeMap::new();
    if let Some(current) = current {
        for entry in &current.retained {
            let id = (entry.log.origin.clone(), entry.log.public_key.clone());
            if active.contains(&id)
                || now_millis.saturating_sub(entry.absent_since_millis) >= REMOVAL_RETENTION_MILLIS
            {
                continue;
            }
            retained.insert(id, entry.clone());
        }
        for log in &current.logs {
            let id = (log.origin.clone(), log.public_key.clone());
            if active.contains(&id) || retained.contains_key(&id) {
                continue;
            }
            retained.insert(
                id,
                RetainedLog {
                    log: log.clone(),
                    absent_since_millis: now_millis,
                },
            );
        }
    }
    candidate.retained = retained.into_values().collect();
    candidate
}

fn validate_replacement(
    current: Option<&RegistryRecord>,
    candidate: &RegistryRecord,
) -> Result<(), String> {
    let Some(current) = current else {
        return Ok(());
    };
    if current.version == candidate.version
        && current.normalization_version == candidate.normalization_version
        && current.logs != candidate.logs
    {
        return Err(format!(
            "cosigner registry version {} has different normalized content",
            candidate.version
        ));
    }
    if let (Some(current), Some(candidate)) = (&current.timestamp, &candidate.timestamp)
        && let (Ok(current), Ok(candidate)) = (
            chrono::DateTime::parse_from_rfc3339(current),
            chrono::DateTime::parse_from_rfc3339(candidate),
        )
        && candidate < current
    {
        return Err("cosigner registry timestamp regressed".to_owned());
    }
    Ok(())
}

fn parse_pem_keys(pem: &[u8]) -> Result<HashMap<[u8; 32], Vec<u8>>, String> {
    let pem = std::str::from_utf8(pem).map_err(|e| format!("cosigners PEM is not UTF-8: {e}"))?;
    let begin = "-----BEGIN PUBLIC KEY-----";
    let end = "-----END PUBLIC KEY-----";
    let mut rest = pem;
    let mut keys = HashMap::new();
    while let Some(start) = rest.find(begin) {
        let fingerprint = rest[..start]
            .lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .and_then(|line| line.trim().strip_prefix("# "))
            .ok_or_else(|| {
                "cosigners PEM public key is missing its fingerprint comment".to_owned()
            })?;
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("cosigners PEM fingerprint must be 32 lowercase hex bytes".to_owned());
        }
        let fingerprint: [u8; 32] = hex::decode(fingerprint)
            .map_err(|e| format!("cosigners PEM fingerprint: {e}"))?
            .try_into()
            .map_err(|_| "cosigners PEM fingerprint must be 32 bytes".to_owned())?;
        let block_and_rest = &rest[start..];
        let finish = block_and_rest
            .find(end)
            .ok_or_else(|| "cosigners PEM has an unterminated public key".to_owned())?
            + end.len();
        let block = &block_and_rest[..finish];
        let (label, document) =
            Document::from_pem(block).map_err(|e| format!("cosigners PEM public key: {e}"))?;
        if label != "PUBLIC KEY" {
            return Err(format!("unexpected PEM label {label:?}"));
        }
        let der = document.as_bytes().to_vec();
        if keys.insert(fingerprint, der).is_some() {
            return Err("cosigners PEM contains a duplicate fingerprint".to_owned());
        }
        rest = &block_and_rest[finish..];
    }
    if keys.is_empty() {
        return Err("cosigners PEM contains no public keys".to_owned());
    }
    Ok(keys)
}

fn registry_stub(env: &Env) -> Result<Stub> {
    env.durable_object(COSIGNER_REGISTRY_BINDING)?
        .id_from_name(REGISTRY_NAME)?
        .get_stub()
}

pub(crate) async fn registry_record(env: &Env) -> Result<Option<RegistryRecord>> {
    if !CONFIG.enable_chrome_cosigners {
        return Ok(None);
    }
    if let Some(record) = stored_registry_record(env).await? {
        return Ok(Some(record));
    }
    // The snapshot is absent until the hourly cron first runs, which would
    // otherwise leave every dynamic origin unserved after a fresh deploy.
    // Populate it once; a failure here leaves the registry empty rather than
    // failing the request, since static logs remain servable.
    if let Err(error) = synchronize(env).await {
        log::warn!("initial cosigner registry synchronization failed: {error}");
        return Ok(None);
    }
    stored_registry_record(env).await
}

async fn stored_registry_record(env: &Env) -> Result<Option<RegistryRecord>> {
    let mut response = registry_stub(env)?
        .fetch_with_str("http://do/registry")
        .await?;
    if response.status_code() != 200 {
        return Err(format!(
            "cosigner registry DO returned HTTP {}",
            response.status_code()
        )
        .into());
    }
    response.json().await
}

pub(crate) async fn log_verifiers(
    env: &Env,
    origin: &str,
) -> Result<Option<signed_note::VerifierList>> {
    if let Some(keys) = crate::LOG_KEYS.get(origin) {
        return Ok(Some(log_verifiers_for_keys(keys)));
    }
    let logs: Vec<RegistryLog> = merged_registry_logs(registry_record(env).await?)
        .into_iter()
        .filter(|log| log.origin == origin)
        .collect();
    if logs.is_empty() {
        return Ok(None);
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    for log in logs {
        if !seen.insert(log.public_key.clone()) {
            continue;
        }
        let name = signed_note::KeyName::new(log.signer_name)
            .map_err(|e| Error::from(format!("stored cosigner signer name: {e:?}")))?;
        let verifying_key = MlDsaVerifyingKey::<MlDsa44>::from_public_key_der(&log.public_key)
            .map_err(|e| Error::from(format!("stored cosigner key: {e}")))?;
        keys.push(LogKey::SubtreeV1 {
            name,
            verifying_key,
        });
    }
    Ok(Some(log_verifiers_for_keys(&keys)))
}

pub(crate) fn merged_registry_logs(record: Option<RegistryRecord>) -> Vec<RegistryLog> {
    let mut logs = record.map_or_else(Vec::new, |record| {
        let mut logs = record.logs;
        logs.extend(record.retained.into_iter().map(|retained| retained.log));
        logs
    });
    logs.retain(|log| {
        log.realm
            .as_ref()
            .is_some_and(|realm| CONFIG.chrome_cosigner_realms.contains(realm))
            && !CONFIG
                .logs
                .keys()
                .any(|origin| origin.as_str() == log.origin)
    });
    logs
}

pub(crate) async fn synchronize(env: &Env) -> Result<()> {
    if !CONFIG.enable_chrome_cosigners {
        return Ok(());
    }
    let mut response = registry_stub(env)?.fetch_with_str("http://do/sync").await?;
    if response.status_code() == 200 {
        return Ok(());
    }
    let status = response.status_code();
    let message = response.text().await.unwrap_or_default();
    Err(format!("cosigner registry synchronization returned HTTP {status}: {message}").into())
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    crate::init_sentry(&env);
    if !CONFIG.enable_chrome_cosigners {
        return;
    }
    generic_log_worker::obs::sentry::catch_unwind_and_flush(async {
        let obs = crate::observability::InvocationMetrics::new("cosigner_registry", "scheduled");
        let result = synchronize(&env).await;
        obs.scheduled(&result);
        if result.is_ok() {
            obs.registry_sync();
        }
        if let Err(error) = result {
            log::error!("cosigner registry synchronization failed: {error}");
            generic_log_worker::obs::sentry::capture_error_and_flush(
                &error,
                sentry_core::Level::Error,
                &[("handler", "scheduled"), ("cron", "cosigner_registry")],
            )
            .await;
        }
        obs.flush(&env).await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::{
        NORMALIZATION_VERSION, REMOVAL_RETENTION_MILLIS, RegistryLog, RegistryRecord, RetainedLog,
        apply_retention, merged_registry_logs, normalize_registry, validate_replacement,
    };
    use ml_dsa::{Keypair as _, MlDsa44, SigningKey};
    use pkcs8::EncodePublicKey as _;
    use sha2::{Digest as _, Sha256};

    fn fixture(min_log_number: Option<u64>) -> (String, String, String) {
        let key = SigningKey::<MlDsa44>::from_seed(&ml_dsa::B32::from([7; 32]));
        let der = key.verifying_key().to_public_key_der().unwrap();
        let fingerprint = hex::encode(Sha256::digest(der.as_bytes()));
        let pem = key
            .verifying_key()
            .to_public_key_pem(pkcs8::LineEnding::LF)
            .unwrap();
        let pem = format!("# {fingerprint}\n{pem}");
        let min =
            min_log_number.map_or_else(String::new, |n| format!(r#", "min_log_number": {n}"#));
        let json = format!(
            r#"{{"version":"2.0.7","timestamp":"2026-09-10T22:00:00Z","future":true,"issuers":[{{"friendly_name":"Test CA","base_id":"11129.11.99.1","type":"ISSUER","cert_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","key_sha256":"{fingerprint}"{min},"future_field":{{"x":1}}}}]}}"#
        );
        (json, pem, fingerprint)
    }

    #[test]
    fn normalizes_current_document_and_ignores_unknown_fields() {
        let (json, pem, _) = fixture(Some(2));
        let registry = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        assert_eq!(registry.version, "2.0.7");
        assert_eq!(registry.logs.len(), 4);
        assert_eq!(
            registry.logs[0].signer_name,
            "oid/1.3.6.1.4.1.11129.11.99.1"
        );
        assert_eq!(registry.logs[0].origin, "oid/1.3.6.1.4.1.11129.11.99.1.0.2");
    }

    #[test]
    fn defaults_min_log_number_and_expands_through_five() {
        let (json, pem, _) = fixture(None);
        let registry = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        assert_eq!(registry.logs.len(), 5);
        assert!(registry.logs[4].origin.ends_with(".0.5"));
    }

    #[test]
    fn min_log_number_five_generates_log_five() {
        let (json, pem, _) = fixture(Some(5));
        let registry = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        assert_eq!(registry.logs.len(), 1);
        assert!(registry.logs[0].origin.ends_with(".0.5"));
    }

    #[test]
    fn rejects_min_log_number_outside_chrome_range() {
        for min in [0, 6] {
            let (json, pem, _) = fixture(Some(min));
            assert!(normalize_registry(json.as_bytes(), pem.as_bytes()).is_err());
        }
    }

    #[test]
    fn absent_timestamp_and_issuers_can_replace_with_empty_registry() {
        let (json, pem, _) = fixture(None);
        let current = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        let registry = normalize_registry(br#"{"version":"2.0.8"}"#, pem.as_bytes()).unwrap();
        assert_eq!(registry.timestamp, None);
        assert_eq!(registry.logs, Vec::<RegistryLog>::new());
        assert!(validate_replacement(Some(&current), &registry).is_ok());
    }

    #[test]
    fn rejects_key_hash_mismatch() {
        let (json, pem, fingerprint) = fixture(None);
        let other_key = SigningKey::<MlDsa44>::from_seed(&ml_dsa::B32::from([8; 32]));
        let other_pem = other_key
            .verifying_key()
            .to_public_key_pem(pkcs8::LineEnding::LF)
            .unwrap();
        let mismatched_pem = format!("# {fingerprint}\n{other_pem}");
        assert!(normalize_registry(json.as_bytes(), mismatched_pem.as_bytes()).is_err());
        assert!(normalize_registry(json.as_bytes(), pem.as_bytes()).is_ok());
    }

    #[test]
    fn rejects_missing_pem() {
        let (json, _, _) = fixture(None);
        assert!(normalize_registry(json.as_bytes(), b"not a PEM").is_err());
    }

    #[test]
    fn rejects_invalid_type_and_base_id() {
        let (json, pem, _) = fixture(None);
        assert!(
            normalize_registry(json.replace("ISSUER", "MIRROR").as_bytes(), pem.as_bytes())
                .is_err()
        );
        assert!(
            normalize_registry(
                json.replace("11129.11.99.1", "01.2").as_bytes(),
                pem.as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_duplicate_base_ids_and_fingerprints() {
        let (json, pem, fingerprint) = fixture(None);
        let issuer = format!(r#"{{"base_id":"11129.11.99.1","key_sha256":"{fingerprint}"}}"#);
        let duplicate_base = json.replace("]}", &format!(",{issuer}]}}"));
        assert!(normalize_registry(duplicate_base.as_bytes(), pem.as_bytes()).is_err());
        let duplicate_key = issuer.replace("11129.11.99.1", "11129.11.99.2");
        let duplicate_key = json.replace("]}", &format!(",{duplicate_key}]}}"));
        assert!(normalize_registry(duplicate_key.as_bytes(), pem.as_bytes()).is_err());
    }

    #[test]
    fn merge_removes_dynamic_origins_present_in_static_config() {
        let static_origin = crate::CONFIG
            .logs
            .keys()
            .next()
            .unwrap()
            .as_str()
            .to_owned();
        let (_, pem, _) = fixture(None);
        let dynamic = super::RegistryLog {
            description: None,
            origin: static_origin,
            signer_name: "oid/1.3.6.1.4.1.1".to_owned(),
            public_key: pem.into_bytes(),
            realm: Some(allowed_realm()),
        };
        let logs = merged_registry_logs(Some(RegistryRecord {
            version: "1".to_owned(),
            timestamp: None,
            normalization_version: NORMALIZATION_VERSION,
            logs: vec![dynamic],
            retained: Vec::new(),
        }));
        assert_eq!(logs, Vec::<RegistryLog>::new());
    }

    fn allowed_realm() -> String {
        crate::CONFIG
            .chrome_cosigner_realms
            .iter()
            .next()
            .expect("dev config allows at least one realm")
            .clone()
    }

    fn dynamic_log(realm: Option<&str>) -> super::RegistryLog {
        super::RegistryLog {
            description: None,
            origin: "oid/1.3.6.1.4.1.11129.11.99.1.0.1".to_owned(),
            signer_name: "oid/1.3.6.1.4.1.11129.11.99.1".to_owned(),
            public_key: Vec::new(),
            realm: realm.map(str::to_owned),
        }
    }

    fn merge_one(log: super::RegistryLog) -> Vec<RegistryLog> {
        merged_registry_logs(Some(RegistryRecord {
            version: "1".to_owned(),
            timestamp: None,
            normalization_version: NORMALIZATION_VERSION,
            logs: vec![log],
            retained: Vec::new(),
        }))
    }

    #[test]
    fn merge_keeps_logs_whose_realm_is_allowed() {
        let realm = allowed_realm();
        let logs = merge_one(dynamic_log(Some(&realm)));
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].realm.as_ref(), Some(&realm));
    }

    #[test]
    fn merge_removes_logs_with_unlisted_or_absent_realm() {
        assert_eq!(
            merge_one(dynamic_log(Some("PUBLIC_TRUST"))),
            Vec::<RegistryLog>::new(),
            "a realm outside the allowlist must not be trusted",
        );
        assert_eq!(
            merge_one(dynamic_log(None)),
            Vec::<RegistryLog>::new(),
            "an issuer without a realm must not be trusted",
        );
    }

    #[test]
    fn normalize_retains_issuer_realm() {
        let (json, pem, _) = fixture(Some(4));
        let json = json.replace(
            r#""type":"ISSUER""#,
            r#""type":"ISSUER","realm":"UNTRUSTED_VALIDATION_ONLY""#,
        );
        let registry = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        assert_eq!(
            registry.logs[0].realm.as_deref(),
            Some("UNTRUSTED_VALIDATION_ONLY"),
        );
    }

    #[test]
    fn retains_removed_logs_for_seven_days_and_clears_on_reappearance() {
        let (json, pem, _) = fixture(Some(1));
        let current = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        let empty = normalize_registry(
            br#"{"version":"2.0.8","timestamp":"2026-09-11T22:00:00Z","issuers":[]}"#,
            pem.as_bytes(),
        )
        .unwrap();
        let now = 1_000_000_000_000_u64;
        let retained = apply_retention(Some(&current), empty.clone(), now);
        assert!(retained.logs.is_empty());
        assert_eq!(retained.retained.len(), 5);
        assert!(
            retained
                .retained
                .iter()
                .all(|entry| entry.absent_since_millis == now)
        );

        let later = apply_retention(Some(&retained), empty.clone(), now + 60_000);
        assert!(
            later
                .retained
                .iter()
                .all(|entry| entry.absent_since_millis == now)
        );
        let almost = apply_retention(
            Some(&later),
            empty.clone(),
            now + REMOVAL_RETENTION_MILLIS - 1,
        );
        assert_eq!(almost.retained.len(), 5);
        let expired = apply_retention(Some(&almost), empty, now + REMOVAL_RETENTION_MILLIS);
        assert!(expired.retained.is_empty());

        let reappeared = apply_retention(Some(&retained), current, now + 60_000);
        assert!(reappeared.retained.is_empty());
        assert_eq!(reappeared.logs.len(), 5);
    }

    #[test]
    fn retains_old_key_when_same_origin_rotates_to_a_new_key() {
        let realm = allowed_realm();
        let mut old = dynamic_log(Some(&realm));
        old.public_key = vec![1];
        let mut new = dynamic_log(Some(&realm));
        new.public_key = vec![2];
        let current = RegistryRecord {
            version: "1".to_owned(),
            timestamp: None,
            normalization_version: NORMALIZATION_VERSION,
            logs: vec![old.clone()],
            retained: Vec::new(),
        };
        let candidate = RegistryRecord {
            version: "2".to_owned(),
            timestamp: None,
            normalization_version: NORMALIZATION_VERSION,
            logs: vec![new.clone()],
            retained: Vec::new(),
        };
        let retained = apply_retention(Some(&current), candidate, 100);
        assert_eq!(retained.logs, vec![new]);
        assert_eq!(retained.retained.len(), 1);
        assert_eq!(retained.retained[0].log, old);
        assert_eq!(merged_registry_logs(Some(retained)).len(), 2);
    }

    #[test]
    fn merge_includes_retained_logs() {
        let realm = allowed_realm();
        let record = RegistryRecord {
            version: "1".to_owned(),
            timestamp: None,
            normalization_version: NORMALIZATION_VERSION,
            logs: Vec::new(),
            retained: vec![RetainedLog {
                log: dynamic_log(Some(&realm)),
                absent_since_millis: 1,
            }],
        };
        let logs = merged_registry_logs(Some(record));
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].realm.as_ref(), Some(&realm));
    }

    #[test]
    fn allows_normalization_version_change_for_same_upstream_version() {
        let (json, pem, _) = fixture(None);
        let current = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        let mut old = current.clone();
        old.normalization_version = 0;
        old.logs.pop();
        assert!(validate_replacement(Some(&old), &current).is_ok());
    }

    #[test]
    fn rejects_same_version_with_different_normalized_content() {
        let (json, pem, _) = fixture(None);
        let current = normalize_registry(json.as_bytes(), pem.as_bytes()).unwrap();
        let mut candidate = current.clone();
        candidate.logs.pop();
        assert!(validate_replacement(Some(&current), &candidate).is_err());
        assert!(validate_replacement(Some(&current), &current).is_ok());
    }

    #[test]
    fn rejects_parseable_timestamp_regression() {
        let current = RegistryRecord {
            version: "opaque-a".to_owned(),
            timestamp: Some("2026-09-10T22:00:00Z".to_owned()),
            normalization_version: NORMALIZATION_VERSION,
            logs: Vec::new(),
            retained: Vec::new(),
        };
        let candidate = RegistryRecord {
            version: "opaque-b".to_owned(),
            timestamp: Some("2026-09-09T22:00:00Z".to_owned()),
            normalization_version: NORMALIZATION_VERSION,
            logs: Vec::new(),
            retained: Vec::new(),
        };
        assert!(validate_replacement(Some(&current), &candidate).is_err());

        let mut opaque_timestamp = candidate;
        opaque_timestamp.timestamp = Some("not-a-timestamp".to_owned());
        assert!(validate_replacement(Some(&current), &opaque_timestamp).is_ok());
    }
}
