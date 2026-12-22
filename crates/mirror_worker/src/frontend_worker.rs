// Copyright (c) 2025-2026 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! HTTP entry point and protocol handlers.

use std::collections::BTreeMap;

use crate::{
    CONFIG,
    cosigner_registry_do::{RegistryLog, log_verifiers, merged_registry_logs, registry_record},
    load_mirror_signers, load_witness_signers,
    mirror_state_do::{PendingCheckpoint, UpdatePendingRequest, UpdatePendingResponse, state_stub},
    storage::origin_hash,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use generic_log_worker::{
    frontend::request_metrics,
    init_logging,
    obs::{Wshim, metrics},
};
use serde::Serialize;
use serde_with::{base64::Base64 as Base64As, serde_as};
use signed_note::{Note, NoteSignature, VerifierList};
use tlog_witness::{
    CONTENT_TYPE_TLOG_SIZE, MAX_REQUEST_BODY_SIZE, TrustedSignatureError,
    serialize_sign_subtree_response, validate_add_checkpoint_request, validate_sign_subtree_proof,
    validate_sign_subtree_request, verify_trusted_checkpoint_signature,
};
use tower_service::Service as _;
#[allow(clippy::wildcard_imports)]
use worker::*;

const MAX_ADD_CHECKPOINT_BODY_SIZE: usize = 1_024 * 1_024 + 16 * 1_024;

#[event(start)]
fn start() {
    init_logging(CONFIG.logging_level.as_deref());
}

async fn add_accept_encoding(
    mut response: axum::http::Response<axum::body::Body>,
) -> axum::http::Response<axum::body::Body> {
    if CONFIG.mirror.is_some() {
        response
            .headers_mut()
            .insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    }
    response
}

#[event(fetch, respond_with_errors)]
async fn fetch(
    req: HttpRequest,
    env: Env,
    ctx: Context,
) -> Result<axum::http::Response<axum::body::Body>> {
    crate::init_sentry(&env);
    crate::validate_identity_keys(&env).await?;
    let wshim = Wshim::from_env(&env);
    let registry = metrics::registry();
    let response = generic_log_worker::obs::sentry::catch_unwind_and_flush(async {
        let mut router = Router::new()
            .route(
                "/add-checkpoint",
                post(add_checkpoint).layer(DefaultBodyLimit::max(MAX_ADD_CHECKPOINT_BODY_SIZE)),
            )
            .route(
                "/sign-subtree",
                post(sign_subtree).layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_SIZE)),
            )
            .route("/metadata", get(metadata))
            .route("/", get(root));
        if CONFIG.mirror.is_some() {
            router = router.route("/add-entries", post(crate::add_entries::add_entries));
        }
        router
            .layer(axum::middleware::map_response(add_accept_encoding))
            .layer(axum::middleware::from_fn_with_state(
                (env.clone(), metrics::FrontendWorkerMetrics::new(&registry)),
                request_metrics,
            ))
            .with_state(env)
            .call(req)
            .await
    })
    .await?;
    generic_log_worker::obs::sentry::flush().await;
    if let Ok(wshim) = wshim {
        ctx.wait_until(async move {
            wshim.flush(&generic_log_worker::obs::logs::LOGGER).await;
            wshim.flush(&registry).await;
        });
    }
    Ok(response)
}

async fn root() -> impl IntoResponse {
    let roles = CONFIG.mode().replace('-', " ");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("mirror worker: {roles}\n"),
    )
}

pub(crate) enum AppError {
    InternalServerError(String),
    BadRequest(String),
    UnsupportedMediaType(String),
    UnprocessableEntity(String),
    UnknownLogOrigin,
    NoValidSignatures,
    ReferenceCheckpointNotCosigned,
}

pub(crate) type ApiResult<T> = std::result::Result<T, AppError>;

impl From<worker::Error> for AppError {
    fn from(err: worker::Error) -> Self {
        Self::InternalServerError(err.to_string())
    }
}

impl From<crate::body::BodyError> for AppError {
    fn from(err: crate::body::BodyError) -> Self {
        match err {
            crate::body::BodyError::Decode(msg) => Self::BadRequest(msg),
            crate::body::BodyError::Transport(error) => {
                Self::InternalServerError(error.to_string())
            }
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::InternalServerError(error) => {
                log::error!("unhandled error: {error}");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
            Self::BadRequest(error) => {
                (StatusCode::BAD_REQUEST, format!("Bad request: {error}")).into_response()
            }
            Self::UnsupportedMediaType(error) => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, error).into_response()
            }
            Self::UnprocessableEntity(error) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Unprocessable Entity: {error}"),
            )
                .into_response(),
            Self::UnknownLogOrigin => (StatusCode::NOT_FOUND, "Unknown log origin").into_response(),
            Self::NoValidSignatures => (
                StatusCode::FORBIDDEN,
                "No valid signatures from trusted log keys",
            )
                .into_response(),
            Self::ReferenceCheckpointNotCosigned => (
                StatusCode::FORBIDDEN,
                "Reference checkpoint not cosigned by an enabled identity",
            )
                .into_response(),
        }
    }
}

#[serde_as]
#[derive(Serialize)]
struct MetadataResponse<'a> {
    mode: &'a str,
    submission_prefix: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness: Option<IdentityMetadata<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mirror: Option<IdentityMetadata<'a>>,
    logs: Vec<LogMetadata>,
    issuers: Vec<IssuerMetadata>,
}

#[serde_as]
#[derive(Serialize)]
struct IdentityMetadata<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    monitoring_prefix: &'a str,
    public_keys: Vec<PublicKeyMetadata>,
}

#[serde_as]
#[derive(Serialize)]
struct PublicKeyMetadata {
    #[serde_as(as = "Base64As")]
    public_key: Vec<u8>,
    algorithm: &'static str,
    supports_sign_subtree: bool,
}

#[derive(Serialize)]
struct LogMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    origin: String,
    origin_hash: String,
    checkpoint_signers: Vec<CheckpointSignerMetadata>,
}

#[derive(Serialize)]
struct IssuerMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    origins: Vec<String>,
    origin_hashes: BTreeMap<String, String>,
    checkpoint_signers: Vec<CheckpointSignerMetadata>,
}

#[serde_as]
#[derive(Serialize)]
struct CheckpointSignerMetadata {
    name: String,
    algorithm: &'static str,
    #[serde_as(as = "Base64As")]
    public_key: Vec<u8>,
}

fn metadata_logs() -> Vec<LogMetadata> {
    let mut logs = CONFIG
        .logs
        .iter()
        .map(|(origin, log)| LogMetadata {
            description: log.description.clone(),
            origin: origin.as_str().to_owned(),
            origin_hash: origin_hash(origin.as_str()),
            checkpoint_signers: log
                .checkpoint_signers
                .iter()
                .map(|signer| CheckpointSignerMetadata {
                    name: signer.name.as_str().to_owned(),
                    algorithm: signer.algorithm.as_str(),
                    public_key: signer.public_key.clone(),
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    logs.sort_by(|a, b| a.origin.cmp(&b.origin));
    logs
}

fn metadata_issuers(logs: Vec<RegistryLog>) -> Vec<IssuerMetadata> {
    let mut issuers = BTreeMap::new();
    for log in logs {
        let issuer = issuers
            .entry(log.signer_name.clone())
            .or_insert_with(|| IssuerMetadata {
                description: log.description.clone(),
                origins: Vec::new(),
                origin_hashes: BTreeMap::new(),
                checkpoint_signers: Vec::new(),
            });
        if issuer
            .origin_hashes
            .insert(log.origin.clone(), origin_hash(&log.origin))
            .is_none()
        {
            issuer.origins.push(log.origin);
        }
        if !issuer
            .checkpoint_signers
            .iter()
            .any(|signer| signer.public_key == log.public_key)
        {
            issuer.checkpoint_signers.push(CheckpointSignerMetadata {
                name: log.signer_name,
                algorithm: "subtree/v1",
                public_key: log.public_key,
            });
        }
    }
    issuers
        .into_values()
        .map(|mut issuer| {
            issuer.origins.sort();
            issuer
        })
        .collect()
}

#[worker::send]
async fn metadata(State(env): State<Env>) -> ApiResult<impl IntoResponse> {
    let witness = if CONFIG.witness_enabled() {
        let identity = CONFIG
            .witness
            .as_ref()
            .expect("validated witness mode has witness config");
        let signers = load_witness_signers(&env).await?;
        Some(IdentityMetadata {
            name: identity.name.as_str(),
            description: identity.description.as_deref(),
            monitoring_prefix: &identity.monitoring_prefix,
            public_keys: signers
                .iter()
                .map(|signer| PublicKeyMetadata {
                    public_key: signer.public_key_der().to_vec(),
                    algorithm: signer.algorithm(),
                    supports_sign_subtree: signer.supports_sign_subtree(),
                })
                .collect(),
        })
    } else {
        None
    };
    let mirror = if let Some(identity) = CONFIG.mirror.as_ref() {
        let signers = load_mirror_signers(&env).await?;
        Some(IdentityMetadata {
            name: identity.name.as_str(),
            description: identity.description.as_deref(),
            monitoring_prefix: &identity.monitoring_prefix,
            public_keys: signers
                .iter()
                .map(|signer| PublicKeyMetadata {
                    public_key: signer.public_key_der().to_vec(),
                    algorithm: signer.algorithm(),
                    supports_sign_subtree: signer.supports_sign_subtree(),
                })
                .collect(),
        })
    } else {
        None
    };
    let dynamic_logs = match registry_record(&env).await {
        Ok(record) => record,
        Err(error) => {
            log::error!("metadata: failed to read cosigner registry: {error}");
            generic_log_worker::obs::sentry::capture_error_and_flush(
                &error,
                sentry_core::Level::Error,
                &[("handler", "metadata"), ("dependency", "cosigner_registry")],
            )
            .await;
            None
        }
    };
    Ok((
        StatusCode::OK,
        Json(MetadataResponse {
            mode: CONFIG.mode(),
            submission_prefix: &CONFIG.submission_prefix,
            witness,
            mirror,
            logs: metadata_logs(),
            issuers: metadata_issuers(merged_registry_logs(dynamic_logs)),
        }),
    ))
}

#[worker::send]
async fn add_checkpoint(
    State(env): State<Env>,
    body: Bytes,
) -> ApiResult<axum::response::Response> {
    let validated = validate_add_checkpoint_request(&body).map_err(|error| {
        log::warn!("add-checkpoint: malformed request: {error}");
        AppError::BadRequest(error.to_string())
    })?;
    let (old_size, consistency_proof, checkpoint, checkpoint_text) = validated.into_parts();
    let origin = checkpoint_text.origin();
    let Some(verifiers) = log_verifiers(&env, origin).await? else {
        return Err(AppError::UnknownLogOrigin);
    };
    let verified = verify_source_checkpoint(&checkpoint, &verifiers, "add-checkpoint")?;
    // The note is stored as pending and later published with our witness or
    // mirror cosignature appended. Any other submitted line, such as a forged
    // one claiming our own identity, would be published with it and make the
    // checkpoint fail verification for clients that trust that key.
    let checkpoint = Note::new(checkpoint.text(), &verified).map_err(|error| {
        AppError::InternalServerError(format!("rebuild verified checkpoint: {error:?}"))
    })?;

    let update = UpdatePendingRequest {
        old_size,
        new_size: checkpoint_text.size(),
        new_hash: *checkpoint_text.hash(),
        proof: consistency_proof,
        signed_note_bytes: checkpoint.to_bytes(),
    };
    match dispatch_update_pending(&env, origin, &update).await? {
        UpdatePendingOutcome::Rejected(response) => Ok(response),
        UpdatePendingOutcome::Updated(update) if CONFIG.witness_enabled() => Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            update.witness_response_bytes,
        )
            .into_response()),
        UpdatePendingOutcome::Updated(_) => Ok(StatusCode::OK.into_response()),
    }
}

fn verify_source_checkpoint(
    checkpoint: &Note,
    verifiers: &VerifierList,
    handler: &str,
) -> ApiResult<Vec<NoteSignature>> {
    verify_trusted_checkpoint_signature(checkpoint, verifiers).map_err(|error| match error {
        TrustedSignatureError::NoValidSignature(error) => {
            log::info!("{handler}: rejecting note: {error:?}");
            AppError::NoValidSignatures
        }
        TrustedSignatureError::VerifierInvariant(error) => {
            AppError::InternalServerError(format!("{handler} verifier invariant: {error:?}"))
        }
    })
}

#[worker::send]
async fn sign_subtree(State(env): State<Env>, body: Bytes) -> ApiResult<axum::response::Response> {
    let witness_signers = if CONFIG.witness_enabled() {
        load_witness_signers(&env).await?
    } else {
        Vec::new()
    };
    let mirror_signers = if CONFIG.mirror.is_some() {
        load_mirror_signers(&env).await?
    } else {
        Vec::new()
    };
    let signers: Vec<_> = witness_signers
        .iter()
        .chain(mirror_signers.iter())
        .filter_map(|signer| signer.subtree_verifier().map(|verifier| (signer, verifier)))
        .collect();
    if signers.is_empty() {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }

    let validated = validate_sign_subtree_request(&body).map_err(|error| {
        log::warn!("sign-subtree: malformed request: {error}");
        AppError::BadRequest(error.to_string())
    })?;
    let origin = validated.checkpoint_text().origin();
    if log_verifiers(&env, origin).await?.is_none() {
        return Err(AppError::UnknownLogOrigin);
    }
    validate_sign_subtree_proof(&validated).map_err(|_| {
        AppError::UnprocessableEntity("subtree consistency proof failed".to_owned())
    })?;

    // The reference checkpoint carries exactly one signature, which selects
    // the key: the subtree is cosigned by the key that signed the checkpoint,
    // so a client that wants every key of a rotation asks once per key.
    let mut selected = None;
    for (signer, verifier) in signers {
        let verifiers = VerifierList::new(vec![verifier]);
        match verify_trusted_checkpoint_signature(validated.checkpoint(), &verifiers) {
            Ok(_) => {
                selected = Some(signer);
                break;
            }
            Err(TrustedSignatureError::NoValidSignature(_)) => {}
            Err(TrustedSignatureError::VerifierInvariant(error)) => {
                return Err(AppError::InternalServerError(format!(
                    "sign-subtree verifier invariant: {error:?}"
                )));
            }
        }
    }
    let Some(signer) = selected else {
        return Err(AppError::ReferenceCheckpointNotCosigned);
    };
    let signature = signer
        .sign_subtree(origin, validated.subtree(), validated.subtree_hash())
        .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        serialize_sign_subtree_response(signature.signature()),
    )
        .into_response())
}

async fn dispatch_update_pending(
    env: &Env,
    origin: &str,
    update: &UpdatePendingRequest,
) -> Result<UpdatePendingOutcome> {
    let stub = state_stub(env, origin)?;
    let mut response = stub
        .fetch_with_request(Request::new_with_init(
            "http://do/update-pending",
            &RequestInit {
                method: Method::Post,
                body: Some(serde_json::to_string(update)?.into()),
                headers: {
                    let headers = Headers::new();
                    headers.set("content-type", "application/json")?;
                    headers
                },
                ..Default::default()
            },
        )?)
        .await?;
    match response.status_code() {
        200 => Ok(UpdatePendingOutcome::Updated(response.json().await?)),
        409 => {
            let current: PendingCheckpoint = response.json().await?;
            Ok(UpdatePendingOutcome::Rejected(tlog_size_conflict(
                current.size,
            )))
        }
        422 => Ok(UpdatePendingOutcome::Rejected(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Unprocessable Entity: consistency proof failed",
            )
                .into_response(),
        )),
        400 => {
            let message = response
                .text()
                .await
                .unwrap_or_else(|_| "Bad request".into());
            Ok(UpdatePendingOutcome::Rejected(
                (StatusCode::BAD_REQUEST, message).into_response(),
            ))
        }
        status => Ok(UpdatePendingOutcome::Rejected(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Internal error: DO returned {status}"),
            )
                .into_response(),
        )),
    }
}

enum UpdatePendingOutcome {
    Updated(UpdatePendingResponse),
    Rejected(axum::response::Response),
}

fn tlog_size_conflict(size: u64) -> axum::response::Response {
    (
        StatusCode::CONFLICT,
        [(header::CONTENT_TYPE, CONTENT_TYPE_TLOG_SIZE)],
        format!("{size}\n"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{RegistryLog, add_accept_encoding, metadata_issuers, metadata_logs};
    use crate::storage::origin_hash;
    use axum::http::header::ACCEPT_ENCODING;

    fn issuer_log(signer_name: &str, number: u8) -> RegistryLog {
        RegistryLog {
            description: Some("Test CA".to_owned()),
            origin: format!("{signer_name}.0.{number}"),
            signer_name: signer_name.to_owned(),
            public_key: vec![1, 2, 3],
            realm: None,
        }
    }

    #[test]
    fn metadata_logs_include_origin_hashes() {
        let logs = metadata_logs();
        assert!(!logs.is_empty());
        for log in logs {
            assert_eq!(log.origin_hash, origin_hash(&log.origin));
        }
    }

    #[test]
    fn metadata_groups_by_issuer_even_when_descriptions_match() {
        let first = "oid/1.3.6.1.4.1.32473.1";
        let second = "oid/1.3.6.1.4.1.32473.2";
        let issuers = metadata_issuers(vec![
            issuer_log(first, 4),
            issuer_log(second, 2),
            issuer_log(first, 3),
        ]);
        assert_eq!(issuers.len(), 2);
        assert_eq!(issuers[0].description.as_deref(), Some("Test CA"));
        assert_eq!(issuers[0].checkpoint_signers[0].name, first);
        assert_eq!(issuers[0].checkpoint_signers[0].public_key, [1, 2, 3]);
        assert_eq!(
            issuers[0].origins,
            [format!("{first}.0.3"), format!("{first}.0.4")]
        );
        assert_eq!(issuers[1].checkpoint_signers[0].name, second);
        assert_eq!(issuers[1].origins, [format!("{second}.0.2")]);
        for issuer in &issuers {
            assert_eq!(issuer.origin_hashes.len(), issuer.origins.len());
            for origin in &issuer.origins {
                assert_eq!(issuer.origin_hashes[origin], origin_hash(origin));
            }
        }
    }

    #[test]
    fn metadata_lists_only_present_origins() {
        let signer = "oid/1.3.6.1.4.1.32473.1";
        let issuers = metadata_issuers(vec![issuer_log(signer, 1), issuer_log(signer, 3)]);
        assert_eq!(
            issuers[0].origins,
            [format!("{signer}.0.1"), format!("{signer}.0.3")]
        );
    }

    #[tokio::test]
    async fn combined_mode_advertises_gzip() {
        let response = axum::http::Response::new(axum::body::Body::empty());
        let response = add_accept_encoding(response).await;
        assert_eq!(response.headers()[ACCEPT_ENCODING], "gzip");
    }
}
