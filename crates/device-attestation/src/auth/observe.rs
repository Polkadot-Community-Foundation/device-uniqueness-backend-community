// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! Attestation metrics: the configured posture, and one outcome per verdict.
//!
//! Every label value is a `&'static str` chosen by server code from a closed
//! set. Nothing a client sends (packages, token fields, key ids, addresses)
//! ever becomes a label, so the series count is fixed at build time.
//!
//! A rejected verdict is counted whether or not it is enforced:
//! `dub_attestation_enforcement` tells whether it reached the client as a
//! rejection (hard) or was only logged (soft).

use super::app_attest::verify::AttestError;
use super::key_attest::verify::KeyAttestError;
use super::play_integrity::{verdict, PlayIntegrityError, PlayIntegrityMode};
use crate::config::Config;
use crate::http::error::AppResult;

const VERDICTS: &str = "dub_attestation_verdicts_total";
const REJECTED: &str = "dub_attestation_rejected_total";
const FAILED_CHECKS: &str = "dub_play_integrity_failed_checks_total";
const PLAY_INTEGRITY_MODE: &str = "dub_play_integrity_mode";
const ENFORCEMENT: &str = "dub_attestation_enforcement";

const OUTCOMES: [&str; 3] = ["accepted", "rejected", "error"];

const PLAY_INTEGRITY_MODES: [PlayIntegrityMode; 3] = [
    PlayIntegrityMode::Strict,
    PlayIntegrityMode::RelaxedDevice,
    PlayIntegrityMode::RelaxedAll,
];

const ENFORCEMENT_MODES: [&str; 3] = ["disabled", "soft", "hard"];

/// The Play Integrity checks [`verdict::validate`] can fail; anything else
/// is counted as `other`.
const PLAY_CHECKS: [&str; 5] = [
    verdict::APP_INTEGRITY_FAILED,
    verdict::DEVICE_INTEGRITY_FAILED,
    verdict::LICENSE_CHECK_FAILED,
    verdict::APK_FINGERPRINT_MISMATCH,
    verdict::PACKAGE_NAME_MISMATCH,
];
const OTHER_CHECK: &str = "other";

/// Which evidence a verdict was reached on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evidence {
    /// App Attest assertion on `/auth/token`.
    AppAttest,
    /// App Attest key registration on `/auth/app-attest/attestations`.
    AppAttestRegistration,
    PlayIntegrity,
    KeyAttestation,
    /// No evidence, or an `Auth-Attestation-Type` this server does not know.
    Unknown,
}

impl Evidence {
    const ALL: [Self; 5] = [
        Self::AppAttest,
        Self::AppAttestRegistration,
        Self::PlayIntegrity,
        Self::KeyAttestation,
        Self::Unknown,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::AppAttest => "app_attest",
            Self::AppAttestRegistration => "app_attest_registration",
            Self::PlayIntegrity => "play_integrity",
            Self::KeyAttestation => "key_attestation",
            Self::Unknown => "unknown",
        }
    }

    /// The reasons a verdict on this evidence can be rejected for; their
    /// series are created at zero on start-up.
    fn reasons(self) -> &'static [Reason] {
        use Reason::*;
        match self {
            Self::AppAttest => &[
                MissingPackage,
                UnknownPackage,
                MissingPayload,
                MissingKeyId,
                UnregisteredKey,
                PayloadMalformed,
                ChainInvalid,
                ChallengeMismatch,
                KeyIdMismatch,
                AppIdMismatch,
                CounterInvalid,
                AaguidUnrecognized,
                SignatureInvalid,
                SignCountNotMonotonic,
            ],
            Self::AppAttestRegistration => &[
                PayloadMalformed,
                ChainInvalid,
                ChallengeMismatch,
                KeyIdMismatch,
                AppIdMismatch,
                CounterInvalid,
                AaguidUnrecognized,
                SignatureInvalid,
                SignCountNotMonotonic,
            ],
            Self::PlayIntegrity => &[
                MissingPackage,
                UnknownPackage,
                MissingPayload,
                NotConfigured,
                PayloadMalformed,
                DecryptFailed,
                SignatureInvalid,
                ChallengeMismatch,
                VerdictRejected,
                GoogleDecodeFailed,
            ],
            Self::KeyAttestation => &[
                PayloadMalformed,
                NotConfigured,
                CrlUnavailable,
                ChainInvalid,
                RootNotTrusted,
                CertificateRevoked,
                ExtensionInvalid,
                SecurityLevel,
                RootOfTrust,
                ChallengeMismatch,
                UnknownPackage,
                SigningDigestMismatch,
            ],
            Self::Unknown => &[UnknownAttestationType, NoAttestationEvidence],
        }
    }
}

/// Why a verdict was rejected, as a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// The package header is absent or not visible ASCII.
    MissingPackage,
    UnknownPackage,
    /// Absent, or not valid base64 where the header must be.
    MissingPayload,
    /// Absent, or not valid base64.
    MissingKeyId,
    UnregisteredKey,
    /// The server lacks the configuration to decide; not the device's fault.
    NotConfigured,
    PayloadMalformed,
    DecryptFailed,
    SignatureInvalid,
    /// The evidence is not bound to the challenge this server issued.
    ChallengeMismatch,
    /// Play's verdict failed policy; the failed checks are counted separately.
    VerdictRejected,
    GoogleDecodeFailed,
    ChainInvalid,
    RootNotTrusted,
    CertificateRevoked,
    ExtensionInvalid,
    SecurityLevel,
    RootOfTrust,
    SigningDigestMismatch,
    CrlUnavailable,
    KeyIdMismatch,
    AppIdMismatch,
    CounterInvalid,
    AaguidUnrecognized,
    SignCountNotMonotonic,
    UnknownAttestationType,
    NoAttestationEvidence,
}

impl Reason {
    fn label(self) -> &'static str {
        match self {
            Self::MissingPackage => "missing_package",
            Self::UnknownPackage => "unknown_package",
            Self::MissingPayload => "missing_payload",
            Self::MissingKeyId => "missing_key_id",
            Self::UnregisteredKey => "unregistered_key",
            Self::NotConfigured => "not_configured",
            Self::PayloadMalformed => "payload_malformed",
            Self::DecryptFailed => "decrypt_failed",
            Self::SignatureInvalid => "signature_invalid",
            Self::ChallengeMismatch => "challenge_mismatch",
            Self::VerdictRejected => "verdict_rejected",
            Self::GoogleDecodeFailed => "google_decode_failed",
            Self::ChainInvalid => "chain_invalid",
            Self::RootNotTrusted => "root_not_trusted",
            Self::CertificateRevoked => "certificate_revoked",
            Self::ExtensionInvalid => "extension_invalid",
            Self::SecurityLevel => "security_level",
            Self::RootOfTrust => "root_of_trust",
            Self::SigningDigestMismatch => "signing_digest_mismatch",
            Self::CrlUnavailable => "crl_unavailable",
            Self::KeyIdMismatch => "key_id_mismatch",
            Self::AppIdMismatch => "app_id_mismatch",
            Self::CounterInvalid => "counter_invalid",
            Self::AaguidUnrecognized => "aaguid_unrecognized",
            Self::SignCountNotMonotonic => "sign_count_not_monotonic",
            Self::UnknownAttestationType => "unknown_attestation_type",
            Self::NoAttestationEvidence => "no_attestation_evidence",
        }
    }
}

impl From<&PlayIntegrityError> for Reason {
    fn from(err: &PlayIntegrityError) -> Self {
        match err {
            PlayIntegrityError::Malformed(_) => Self::PayloadMalformed,
            PlayIntegrityError::Decrypt(_) => Self::DecryptFailed,
            PlayIntegrityError::Signature => Self::SignatureInvalid,
            PlayIntegrityError::Nonce => Self::ChallengeMismatch,
            PlayIntegrityError::Rejected(_) => Self::VerdictRejected,
        }
    }
}

impl From<&KeyAttestError> for Reason {
    fn from(err: &KeyAttestError) -> Self {
        match err {
            KeyAttestError::Malformed(_) => Self::PayloadMalformed,
            KeyAttestError::Chain(_) => Self::ChainInvalid,
            KeyAttestError::RootNotTrusted => Self::RootNotTrusted,
            KeyAttestError::Revoked(_) => Self::CertificateRevoked,
            KeyAttestError::Extension(_) => Self::ExtensionInvalid,
            KeyAttestError::SecurityLevel { .. } => Self::SecurityLevel,
            KeyAttestError::RootOfTrust(_) => Self::RootOfTrust,
            KeyAttestError::Challenge => Self::ChallengeMismatch,
            KeyAttestError::Package(_) => Self::UnknownPackage,
            KeyAttestError::SigningDigest(_) => Self::SigningDigestMismatch,
        }
    }
}

impl From<&AttestError> for Reason {
    fn from(err: &AttestError) -> Self {
        match err {
            AttestError::Malformed(_) => Self::PayloadMalformed,
            AttestError::Chain(_) => Self::ChainInvalid,
            AttestError::Nonce => Self::ChallengeMismatch,
            AttestError::KeyId => Self::KeyIdMismatch,
            AttestError::AppId => Self::AppIdMismatch,
            AttestError::Counter => Self::CounterInvalid,
            AttestError::Aaguid => Self::AaguidUnrecognized,
            AttestError::Signature => Self::SignatureInvalid,
            AttestError::SignCount => Self::SignCountNotMonotonic,
        }
    }
}

/// A rejected verdict: the metric reason plus the exact message the
/// response and logs carry.
#[derive(Debug)]
pub(crate) struct Rejection {
    reason: Reason,
    message: String,
    failed_checks: Vec<&'static str>,
}

impl Rejection {
    pub(crate) fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            failed_checks: Vec::new(),
        }
    }

    pub(crate) fn into_message(self) -> String {
        self.message
    }
}

impl From<PlayIntegrityError> for Rejection {
    fn from(err: PlayIntegrityError) -> Self {
        let reason = Reason::from(&err);
        let message = err.to_string();
        let failed_checks = match err {
            PlayIntegrityError::Rejected(codes) => codes,
            _ => Vec::new(),
        };
        Self {
            reason,
            message,
            failed_checks,
        }
    }
}

impl From<KeyAttestError> for Rejection {
    fn from(err: KeyAttestError) -> Self {
        Self::new(Reason::from(&err), err.to_string())
    }
}

impl From<AttestError> for Rejection {
    fn from(err: AttestError) -> Self {
        Self::new(Reason::from(&err), err.to_string())
    }
}

fn play_integrity_mode_label(mode: PlayIntegrityMode) -> &'static str {
    match mode {
        PlayIntegrityMode::Strict => "strict",
        PlayIntegrityMode::RelaxedDevice => "relaxed_device",
        PlayIntegrityMode::RelaxedAll => "relaxed_all",
    }
}

fn enforcement_label(config: &Config) -> &'static str {
    match (config.auth_enabled, config.enforce_auth) {
        (false, _) => "disabled",
        (true, false) => "soft",
        (true, true) => "hard",
    }
}

fn failed_check_label(code: &str) -> &'static str {
    PLAY_CHECKS
        .into_iter()
        .find(|known| *known == code)
        .unwrap_or(OTHER_CHECK)
}

/// Publish the attestation posture and create every verdict series at zero.
///
/// The mode gauges are state sets: every mode is exported, 1 for the
/// configured one and 0 for the rest, so a mode change shows as a value
/// change rather than a series that silently stops.
pub(crate) fn record_config(config: &Config) {
    for mode in PLAY_INTEGRITY_MODES {
        let active = mode == config.play_integrity_mode;
        metrics::gauge!(PLAY_INTEGRITY_MODE, "mode" => play_integrity_mode_label(mode))
            .set(f64::from(u8::from(active)));
    }
    let enforcement = enforcement_label(config);
    for mode in ENFORCEMENT_MODES {
        metrics::gauge!(ENFORCEMENT, "mode" => mode).set(f64::from(u8::from(mode == enforcement)));
    }

    for attestation in Evidence::ALL {
        for outcome in OUTCOMES {
            metrics::counter!(VERDICTS, "attestation" => attestation.label(), "outcome" => outcome)
                .absolute(0);
        }
        for reason in attestation.reasons() {
            metrics::counter!(
                REJECTED,
                "attestation" => attestation.label(),
                "reason" => reason.label()
            )
            .absolute(0);
        }
    }
    for check in PLAY_CHECKS.into_iter().chain([OTHER_CHECK]) {
        metrics::counter!(FAILED_CHECKS, "check" => check).absolute(0);
    }
}

/// Count one verdict: `error` when it could not be reached (an
/// infrastructure failure, surfaced as a non-403 error), otherwise accepted
/// or rejected with its reason.
pub(crate) fn record_verdict<T>(attestation: Evidence, verdict: &AppResult<Result<T, Rejection>>) {
    match verdict {
        Ok(Ok(_)) => record_outcome(attestation, "accepted"),
        Ok(Err(rejection)) => record_rejection(attestation, rejection),
        Err(_) => record_outcome(attestation, "error"),
    }
}

/// Count one App Attest key registration verdict.
pub(crate) fn record_registration<T>(verdict: &Result<T, AttestError>) {
    let attestation = Evidence::AppAttestRegistration;
    match verdict {
        Ok(_) => record_outcome(attestation, "accepted"),
        Err(err) => record_rejected(attestation, Reason::from(err), &[]),
    }
}

fn record_rejection(attestation: Evidence, rejection: &Rejection) {
    record_rejected(attestation, rejection.reason, &rejection.failed_checks);
}

fn record_rejected(attestation: Evidence, reason: Reason, failed_checks: &[&'static str]) {
    record_outcome(attestation, "rejected");
    metrics::counter!(
        REJECTED,
        "attestation" => attestation.label(),
        "reason" => reason.label()
    )
    .increment(1);
    for code in failed_checks {
        metrics::counter!(FAILED_CHECKS, "check" => failed_check_label(code)).increment(1);
    }
}

fn record_outcome(attestation: Evidence, outcome: &'static str) {
    metrics::counter!(VERDICTS, "attestation" => attestation.label(), "outcome" => outcome)
        .increment(1);
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::sync::{Arc, Mutex};

    use metrics::atomics::AtomicU64;
    use metrics::{
        Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };

    use super::*;
    use crate::http::error::AppError;

    const ALL_REASONS: [Reason; 27] = [
        Reason::MissingPackage,
        Reason::UnknownPackage,
        Reason::MissingPayload,
        Reason::MissingKeyId,
        Reason::UnregisteredKey,
        Reason::NotConfigured,
        Reason::PayloadMalformed,
        Reason::DecryptFailed,
        Reason::SignatureInvalid,
        Reason::ChallengeMismatch,
        Reason::VerdictRejected,
        Reason::GoogleDecodeFailed,
        Reason::ChainInvalid,
        Reason::RootNotTrusted,
        Reason::CertificateRevoked,
        Reason::ExtensionInvalid,
        Reason::SecurityLevel,
        Reason::RootOfTrust,
        Reason::SigningDigestMismatch,
        Reason::CrlUnavailable,
        Reason::KeyIdMismatch,
        Reason::AppIdMismatch,
        Reason::CounterInvalid,
        Reason::AaguidUnrecognized,
        Reason::SignCountNotMonotonic,
        Reason::UnknownAttestationType,
        Reason::NoAttestationEvidence,
    ];

    /// Every error each verifier can return, one per variant.
    fn play_errors() -> Vec<PlayIntegrityError> {
        vec![
            PlayIntegrityError::Malformed("jwe: parts".into()),
            PlayIntegrityError::Decrypt("key unwrap".into()),
            PlayIntegrityError::Signature,
            PlayIntegrityError::Nonce,
            PlayIntegrityError::Rejected(vec![verdict::APP_INTEGRITY_FAILED]),
        ]
    }

    fn key_attest_errors() -> Vec<KeyAttestError> {
        vec![
            KeyAttestError::Malformed("certificate 0".into()),
            KeyAttestError::Chain("certificate 1".into()),
            KeyAttestError::RootNotTrusted,
            KeyAttestError::Revoked("0a".into()),
            KeyAttestError::Extension("missing".into()),
            KeyAttestError::SecurityLevel {
                attestation: 0,
                key: 0,
            },
            KeyAttestError::RootOfTrust("unlocked".into()),
            KeyAttestError::Challenge,
            KeyAttestError::Package("com.example".into()),
            KeyAttestError::SigningDigest("unknown".into()),
        ]
    }

    fn app_attest_errors() -> Vec<AttestError> {
        vec![
            AttestError::Malformed("cbor".into()),
            AttestError::Chain("expired".into()),
            AttestError::Nonce,
            AttestError::KeyId,
            AttestError::AppId,
            AttestError::Counter,
            AttestError::Aaguid,
            AttestError::Signature,
            AttestError::SignCount,
        ]
    }

    /// Counters and gauges by `name{label="value",...}`, labels sorted.
    #[derive(Default)]
    struct Capture {
        counters: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
        gauges: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
    }

    fn series(key: &Key) -> String {
        let mut labels: Vec<String> = key
            .labels()
            .map(|l| format!("{}=\"{}\"", l.key(), l.value()))
            .collect();
        labels.sort();
        format!("{}{{{}}}", key.name(), labels.join(","))
    }

    impl Recorder for Capture {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            let mut counters = self.counters.lock().unwrap();
            Counter::from_arc(counters.entry(series(key)).or_default().clone())
        }
        fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
            let mut gauges = self.gauges.lock().unwrap();
            Gauge::from_arc(gauges.entry(series(key)).or_default().clone())
        }
        fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }

    impl Capture {
        fn counters(&self) -> BTreeMap<String, u64> {
            let counters = self.counters.lock().unwrap();
            counters
                .iter()
                .map(|(k, v)| (k.clone(), v.load(std::sync::atomic::Ordering::Acquire)))
                .collect()
        }

        fn gauge(&self, series: &str) -> Option<f64> {
            let gauges = self.gauges.lock().unwrap();
            gauges
                .get(series)
                .map(|v| f64::from_bits(v.load(std::sync::atomic::Ordering::Acquire)))
        }

        /// The counters that moved, and by how much, while `f` ran.
        fn deltas(&self, f: impl FnOnce()) -> BTreeMap<String, u64> {
            let before = self.counters();
            metrics::with_local_recorder(self, f);
            self.counters()
                .into_iter()
                .filter_map(|(k, after)| {
                    let delta = after - before.get(&k).copied().unwrap_or(0);
                    (delta > 0).then_some((k, delta))
                })
                .collect()
        }
    }

    fn verdict_series(attestation: &str, outcome: &str) -> String {
        format!("{VERDICTS}{{attestation=\"{attestation}\",outcome=\"{outcome}\"}}")
    }

    fn rejected_series(attestation: &str, reason: &str) -> String {
        format!("{REJECTED}{{attestation=\"{attestation}\",reason=\"{reason}\"}}")
    }

    fn check_series(check: &str) -> String {
        format!("{FAILED_CHECKS}{{check=\"{check}\"}}")
    }

    fn is_snake_case(label: &str) -> bool {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }

    #[test]
    fn labels_are_unique_static_snake_case() {
        let reasons: HashSet<_> = ALL_REASONS.iter().map(|r| r.label()).collect();
        assert_eq!(reasons.len(), ALL_REASONS.len());
        let attestations: HashSet<_> = Evidence::ALL.iter().map(|a| a.label()).collect();
        assert_eq!(attestations.len(), Evidence::ALL.len());
        for label in reasons
            .iter()
            .chain(&attestations)
            .chain(&OUTCOMES)
            .chain(&ENFORCEMENT_MODES)
        {
            assert!(is_snake_case(label), "{label:?}");
        }
    }

    #[test]
    fn every_reason_belongs_to_some_attestation() {
        for reason in ALL_REASONS {
            assert!(
                Evidence::ALL.iter().any(|a| a.reasons().contains(&reason)),
                "{reason:?} is never created at zero"
            );
        }
    }

    #[test]
    fn verifier_errors_map_to_reasons_created_for_their_attestation() {
        for err in play_errors() {
            let reason = Reason::from(&err);
            assert!(
                Evidence::PlayIntegrity.reasons().contains(&reason),
                "{err:?}"
            );
        }
        for err in key_attest_errors() {
            let reason = Reason::from(&err);
            assert!(
                Evidence::KeyAttestation.reasons().contains(&reason),
                "{err:?}"
            );
        }
        for err in app_attest_errors() {
            let reason = Reason::from(&err);
            for attestation in [Evidence::AppAttest, Evidence::AppAttestRegistration] {
                assert!(attestation.reasons().contains(&reason), "{err:?}");
            }
        }
    }

    #[test]
    fn a_rejection_keeps_the_verifier_message_verbatim() {
        for err in play_errors() {
            let message = err.to_string();
            assert_eq!(Rejection::from(err).into_message(), message);
        }
        for err in key_attest_errors() {
            let message = err.to_string();
            assert_eq!(Rejection::from(err).into_message(), message);
        }
        for err in app_attest_errors() {
            let message = err.to_string();
            assert_eq!(Rejection::from(err).into_message(), message);
        }
        assert_eq!(
            Rejection::new(
                Reason::MissingPayload,
                "missing Auth-Payload integrity token"
            )
            .into_message(),
            "missing Auth-Payload integrity token"
        );
    }

    #[test]
    fn mode_labels_are_the_configuration_values() {
        for mode in PLAY_INTEGRITY_MODES {
            let label = play_integrity_mode_label(mode);
            assert_eq!(label.parse::<PlayIntegrityMode>(), Ok(mode));
        }
        let mut config = Config::test_default();
        for (auth_enabled, enforce_auth) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            config.auth_enabled = auth_enabled;
            config.enforce_auth = enforce_auth;
            assert!(
                config
                    .attestation_mode()
                    .starts_with(enforcement_label(&config)),
                "{auth_enabled} {enforce_auth}"
            );
        }
    }

    #[test]
    fn unknown_check_codes_are_counted_as_other() {
        for code in PLAY_CHECKS {
            assert_eq!(failed_check_label(code), code);
        }
        assert_eq!(failed_check_label("io.example.client-chosen"), OTHER_CHECK);
        assert_eq!(failed_check_label(""), OTHER_CHECK);
    }

    #[test]
    fn config_sets_one_mode_and_creates_every_series_at_zero() {
        let capture = Capture::default();
        let mut config = Config::test_default();
        config.auth_enabled = true;
        config.enforce_auth = true;
        config.play_integrity_mode = PlayIntegrityMode::RelaxedDevice;
        metrics::with_local_recorder(&capture, || record_config(&config));

        for (mode, want) in [
            ("strict", 0.0),
            ("relaxed_device", 1.0),
            ("relaxed_all", 0.0),
        ] {
            let series = format!("{PLAY_INTEGRITY_MODE}{{mode=\"{mode}\"}}");
            assert_eq!(capture.gauge(&series), Some(want), "{series}");
        }
        for (mode, want) in [("disabled", 0.0), ("soft", 0.0), ("hard", 1.0)] {
            let series = format!("{ENFORCEMENT}{{mode=\"{mode}\"}}");
            assert_eq!(capture.gauge(&series), Some(want), "{series}");
        }

        let counters = capture.counters();
        for attestation in Evidence::ALL {
            for outcome in OUTCOMES {
                let series = verdict_series(attestation.label(), outcome);
                assert_eq!(counters.get(&series), Some(&0), "{series}");
            }
            for reason in attestation.reasons() {
                let series = rejected_series(attestation.label(), reason.label());
                assert_eq!(counters.get(&series), Some(&0), "{series}");
            }
        }
        for check in PLAY_CHECKS.into_iter().chain([OTHER_CHECK]) {
            assert_eq!(counters.get(&check_series(check)), Some(&0), "{check}");
        }
        let expected = Evidence::ALL.len() * OUTCOMES.len()
            + Evidence::ALL
                .iter()
                .map(|a| a.reasons().len())
                .sum::<usize>()
            + PLAY_CHECKS.len()
            + 1;
        assert_eq!(counters.len(), expected, "no series beyond the closed set");
    }

    #[test]
    fn creating_series_again_keeps_their_counts() {
        let capture = Capture::default();
        let config = Config::test_default();
        let accepted: AppResult<Result<bool, Rejection>> = Ok(Ok(true));
        metrics::with_local_recorder(&capture, || {
            record_config(&config);
            record_verdict(Evidence::PlayIntegrity, &accepted);
            record_config(&config);
        });
        assert_eq!(
            capture.counters()[&verdict_series("play_integrity", "accepted")],
            1
        );
    }

    #[test]
    fn each_verdict_increments_exactly_one_outcome() {
        let capture = Capture::default();

        let accepted: AppResult<Result<bool, Rejection>> = Ok(Ok(false));
        assert_eq!(
            capture.deltas(|| record_verdict(Evidence::KeyAttestation, &accepted)),
            BTreeMap::from([(verdict_series("key_attestation", "accepted"), 1)])
        );

        let error: AppResult<Result<bool, Rejection>> = Err(AppError::CrlUnavailable);
        assert_eq!(
            capture.deltas(|| record_verdict(Evidence::KeyAttestation, &error)),
            BTreeMap::from([(verdict_series("key_attestation", "error"), 1)])
        );

        let rejected: AppResult<Result<(), Rejection>> = Ok(Err(Rejection::new(
            Reason::UnregisteredKey,
            "unregistered App Attest key",
        )));
        assert_eq!(
            capture.deltas(|| record_verdict(Evidence::AppAttest, &rejected)),
            BTreeMap::from([
                (verdict_series("app_attest", "rejected"), 1),
                (rejected_series("app_attest", "unregistered_key"), 1),
            ])
        );
    }

    #[test]
    fn every_rejection_path_counts_once_under_its_reason() {
        let capture = Capture::default();
        let mut cases: Vec<(Evidence, Rejection)> = Vec::new();
        cases.extend(
            play_errors()
                .into_iter()
                .map(|e| (Evidence::PlayIntegrity, Rejection::from(e))),
        );
        cases.extend(
            key_attest_errors()
                .into_iter()
                .map(|e| (Evidence::KeyAttestation, Rejection::from(e))),
        );
        for attestation in [Evidence::AppAttest, Evidence::AppAttestRegistration] {
            cases.extend(
                app_attest_errors()
                    .into_iter()
                    .map(|e| (attestation, Rejection::from(e))),
            );
        }
        for attestation in Evidence::ALL {
            for &reason in attestation.reasons() {
                cases.push((attestation, Rejection::new(reason, "detail")));
            }
        }

        for (attestation, rejection) in cases {
            let reason = rejection.reason;
            let checks = rejection.failed_checks.clone();
            let verdict: AppResult<Result<bool, Rejection>> = Ok(Err(rejection));
            let mut want = BTreeMap::from([
                (verdict_series(attestation.label(), "rejected"), 1),
                (rejected_series(attestation.label(), reason.label()), 1),
            ]);
            for check in checks {
                *want.entry(check_series(check)).or_default() += 1;
            }
            assert_eq!(
                capture.deltas(|| record_verdict(attestation, &verdict)),
                want,
                "{attestation:?} {reason:?}"
            );
        }
    }

    #[test]
    fn each_registration_verdict_increments_exactly_one_outcome() {
        let capture = Capture::default();
        assert_eq!(
            capture.deltas(|| record_registration::<()>(&Ok(()))),
            BTreeMap::from([(verdict_series("app_attest_registration", "accepted"), 1)])
        );
        for err in app_attest_errors() {
            let reason = Reason::from(&err).label();
            assert_eq!(
                capture.deltas(|| record_registration::<()>(&Err(err))),
                BTreeMap::from([
                    (verdict_series("app_attest_registration", "rejected"), 1),
                    (rejected_series("app_attest_registration", reason), 1),
                ]),
                "{reason}"
            );
        }
    }

    #[test]
    fn a_play_rejection_counts_each_failed_check_once() {
        let capture = Capture::default();
        let rejection = Rejection::from(PlayIntegrityError::Rejected(vec![
            verdict::DEVICE_INTEGRITY_FAILED,
            verdict::APK_FINGERPRINT_MISMATCH,
            "NOT_A_KNOWN_CHECK",
        ]));
        assert_eq!(
            capture.deltas(|| record_rejection(Evidence::PlayIntegrity, &rejection)),
            BTreeMap::from([
                (verdict_series("play_integrity", "rejected"), 1),
                (rejected_series("play_integrity", "verdict_rejected"), 1),
                (check_series("APK_FINGERPRINT_MISMATCH"), 1),
                (check_series("DEVICE_INTEGRITY_FAILED"), 1),
                (check_series("other"), 1),
            ])
        );
    }
}
