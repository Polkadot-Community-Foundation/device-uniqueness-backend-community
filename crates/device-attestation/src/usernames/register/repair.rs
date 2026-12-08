// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

//! The dotNS repair: a claim from an account `DOTNS_REPAIR_ACCOUNTS` lists,
//! for the base of the lite username it already holds on People, re-queues
//! that username's dotNS reservation with the claim's fresh signature instead
//! of registering a new name.
//!
//! It serves accounts whose People registration landed but whose
//! `DotnsGateway.reserve_name` never did: the reservation signature aged out
//! of the gateway's window first, and only the candidate can sign a new one.
//! The signed reservation message does not cover the digits, so a fresh claim
//! for the same base authorises the existing People label.
//!
//! Every condition is checked against the chain and the claim before anything
//! is written. A condition that does not hold leaves the claim to the
//! standard path, as if the account were not listed; a chain read that fails
//! answers `500` instead, so the claim is retried rather than sent down a path
//! that registers a new name.
//!
//! The only proof that the claimant holds the account is the fresh dotNS
//! reservation signature: every field `validate_register` checks, the
//! candidate signature included, is a fixed message that anyone can copy
//! from the account's `attest` on People. That signature is time-bounded and
//! covers the attester, base, chat key, reserved name and signing time, and
//! it must be verified before anything is written.

use std::collections::BTreeSet;
use std::fmt;

use axum::{
    http::StatusCode,
    response::{IntoResponse as _, Response},
    Json,
};
use sqlx::PgPool;

use crate::chain::asset_hub::{RepairState, ValidityWindow};
use crate::chain::outbox::{self, DotnsRepair, NewReservation};
use crate::chain::people::{ConsumerRecord, PeopleAt};
use crate::config::Config;
use crate::dotns;
use crate::http::state::AppState;
use crate::usernames::error::{UsernamesError, UsernamesResult};
use crate::usernames::is_valid_base;

use super::request::ParsedRegister;
use super::RegisterResponse;

/// The chain reads the repair makes, so its decisions can be tested without a
/// node.
pub(super) trait RepairChain {
    /// `account`'s `Resources::Consumers` record on People.
    async fn consumer(&self, account: [u8; 32]) -> anyhow::Result<Option<ConsumerRecord>>;

    /// What Asset Hub says about `account`, its lite label and the name the
    /// claim reserves.
    async fn asset_hub(
        &self,
        account: [u8; 32],
        lite_label: &str,
        reserved: Option<&str>,
    ) -> anyhow::Result<RepairState>;
}

/// The live chains: People at the block the claim was validated against,
/// Asset Hub at its current block.
pub(super) struct Chains<'a> {
    state: &'a AppState,
    at: &'a PeopleAt,
}

impl<'a> Chains<'a> {
    pub(super) fn new(state: &'a AppState, at: &'a PeopleAt) -> Self {
        Self { state, at }
    }
}

impl RepairChain for Chains<'_> {
    async fn consumer(&self, account: [u8; 32]) -> anyhow::Result<Option<ConsumerRecord>> {
        self.state.chain.consumer_at(account, self.at).await
    }

    async fn asset_hub(
        &self,
        account: [u8; 32],
        lite_label: &str,
        reserved: Option<&str>,
    ) -> anyhow::Result<RepairState> {
        self.state
            .asset_hub
            .repair_state(account, lite_label, reserved)
            .await
    }
}

/// Why a listed account's claim takes the standard path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unmet {
    NoReservation,
    NotConsumer,
    NoLiteUsername,
    OtherBase,
    OtherChatKey,
    OtherReservedName,
    HasDeviceName,
    LabelHeld,
    ReservedNameRefused,
    TooOld,
    BadSignature,
    Row(&'static str),
}

impl fmt::Display for Unmet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoReservation => "the claim carries no dotNS reservation",
            Self::NotConsumer => "the account is not a People consumer",
            Self::NoLiteUsername => {
                "the People consumer record has no lite username of the form the intake allocates"
            }
            Self::OtherBase => "the claimed base is not the base of the People lite username",
            Self::OtherChatKey => "the claim's identifier key is not the People identifier key",
            Self::OtherReservedName => {
                "the claim does not reserve the base of the People lite username"
            }
            Self::HasDeviceName => {
                "the account's AccountNames lite entry is not the People lite username"
            }
            Self::LabelHeld => "the People lite username is held in LiteLabelOwner",
            Self::ReservedNameRefused => {
                "the dotNS contracts would refuse the reserved name (owned, granted or queue full)"
            }
            Self::TooOld => "the reservation signature leaves too little of the gateway's window",
            Self::BadSignature => "the reservation signature does not verify",
            Self::Row(why) => why,
        })
    }
}

/// The parts of the claim the repair relies on.
#[derive(Debug)]
struct Claim<'a> {
    base: &'a str,
    chat_key: &'a [u8],
    signature: &'a [u8],
    signed_at: i64,
    reserved: Option<&'a str>,
}

/// The People lite username the repair re-queues.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Label {
    full: String,
    base: String,
    digits: String,
}

/// The claim's candidate account, when `accounts` lists it.
///
/// The candidate, not the JWT subject: the subject is a per-install client
/// key, new after every reinstall, while the candidate is the account the
/// People record and the reservation belong to. It is parsed as
/// `validate_register` parses it. Being listed proves nothing about the
/// claimant: possession is proven only by the reservation signature
/// [`check_asset_hub`] verifies.
fn listed(accounts: &BTreeSet<[u8; 32]>, parsed: &ParsedRegister) -> Option<[u8; 32]> {
    use std::str::FromStr as _;

    if accounts.is_empty() {
        return None;
    }
    let candidate = subxt::utils::AccountId32::from_str(&parsed.candidate_account_id).ok()?;
    accounts.contains(&candidate.0).then_some(candidate.0)
}

/// The claim, when it carries a reservation.
fn claim_of(parsed: &ParsedRegister) -> Result<Claim<'_>, Unmet> {
    let dotns = parsed.dotns.as_ref().ok_or(Unmet::NoReservation)?;
    Ok(Claim {
        base: &parsed.username,
        chat_key: &parsed.identifier_key,
        signature: &dotns.signature,
        signed_at: dotns.signed_at,
        reserved: dotns.reserved_username.as_deref(),
    })
}

/// The People label the claim repairs: the consumer's lite username, when its
/// base is the claimed one, it registered the claim's chat key, and the claim
/// reserves that base, as the client always does. Reserving any other name
/// would queue a personhood name reservation without the device gate the
/// standard path applies to that choice.
fn label_of(claim: &Claim<'_>, consumer: Option<&ConsumerRecord>) -> Result<Label, Unmet> {
    let consumer = consumer.ok_or(Unmet::NotConsumer)?;
    let full = consumer
        .lite_username
        .as_deref()
        .ok_or(Unmet::NoLiteUsername)?;
    // The outbox keeps `digits` as two decimal digits and the writer submits
    // the label as a `BaseLabel`, so only the shape the intake itself
    // allocates is taken.
    let (base, digits) = full
        .split_once('.')
        .filter(|(base, digits)| {
            is_valid_base(base) && digits.len() == 2 && digits.bytes().all(|b| b.is_ascii_digit())
        })
        .ok_or(Unmet::NoLiteUsername)?;
    if base != claim.base {
        return Err(Unmet::OtherBase);
    }
    if consumer.identifier_key != claim.chat_key {
        return Err(Unmet::OtherChatKey);
    }
    if claim.reserved != Some(base) {
        return Err(Unmet::OtherReservedName);
    }
    Ok(Label {
        full: full.to_string(),
        base: base.to_string(),
        digits: digits.to_string(),
    })
}

/// What Asset Hub says the repair should do for `label`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// `reserve_name` would take the claim's reservation: queue it.
    Queue,
    /// The account's `AccountNames` lite entry already is `label`: nothing
    /// to queue, and the claim is answered as if it had just been.
    Landed,
}

/// Whether `reserve_name` would take the claim's reservation for `label`, as
/// far as it can be known before submitting: the checks the gateway and the
/// controller make, with a quarter of the signature window kept for the
/// writer to submit in. An account whose lite entry already is `label` is
/// [`Verdict::Landed`], so a claim retried after the name landed (a lost
/// answer, a step the writer still submitted) gets the same answer; the
/// signature is checked for it all the same.
fn check_asset_hub(
    claim: &Claim<'_>,
    account: &[u8; 32],
    label: &Label,
    asset_hub: &RepairState,
    attester: &[u8; 32],
    now: i64,
) -> Result<Verdict, Unmet> {
    let verdict = match asset_hub.lite_label.as_deref() {
        Some(landed) if landed == label.full => Verdict::Landed,
        Some(_) => return Err(Unmet::HasDeviceName),
        None => Verdict::Queue,
    };
    if verdict == Verdict::Queue {
        if asset_hub.label_owner.is_some() {
            return Err(Unmet::LabelHeld);
        }
        if asset_hub.reservation.is_some_and(|state| state.rejects()) {
            return Err(Unmet::ReservedNameRefused);
        }
    }
    if claim.signed_at < usable_from(&asset_hub.window, now) {
        return Err(Unmet::TooOld);
    }
    // The proof that the claimant holds the account (see the module doc):
    // relaxing or skipping this lets anyone replaying the account's public
    // `attest` fields re-queue its reservation.
    let signed_at = u64::try_from(claim.signed_at).map_err(|_| Unmet::BadSignature)?;
    if !dotns::verify_reservation_signature(
        claim.signature,
        account,
        attester,
        label.base.as_bytes(),
        claim.chat_key,
        claim.reserved.map(str::as_bytes),
        signed_at,
        &asset_hub.signature_form,
    ) {
        return Err(Unmet::BadSignature);
    }
    Ok(verdict)
}

/// The oldest signing time a reservation can have and still leave the writer
/// a quarter of the gateway's window to submit it in.
fn usable_from(window: &ValidityWindow, now: i64) -> i64 {
    let max = window.max_validity_secs;
    now.saturating_sub_unsigned(max - max / 4)
}

/// Take the repair for this claim when its candidate account is listed and
/// every condition holds: re-queue the label's dotNS reservation and answer
/// `202` with the label, as the plain direct path answers, whatever digits
/// the claim preferred. `None` leaves the claim to the standard path; for an
/// account that is not listed, that is decided before anything is read. An
/// account whose name already landed as the People label gets the same `202`
/// without a write. A failed chain read, or a queued step whose stored
/// signature leaves less than the repair's margin, or a `RESERVED` step whose
/// name the Asset Hub read does not show yet, answers `500` so the client
/// retries.
///
/// `subject` is the JWT subject, recorded as the `account_id` of a row the
/// repair creates, as every intake path records it.
pub(super) async fn repair<C: RepairChain>(
    chain: &C,
    pool: &PgPool,
    config: &Config,
    subject: &str,
    parsed: &ParsedRegister,
    now: i64,
) -> UsernamesResult<Option<Response>> {
    let Some(account) = listed(&config.dotns_repair_accounts, parsed) else {
        return Ok(None);
    };
    let account_hex = format!("0x{}", hex::encode(account));
    let skip = |unmet: Unmet| -> UsernamesResult<Option<Response>> {
        tracing::warn!(
            account = %account_hex,
            condition = %unmet,
            "dotns repair not applied; the claim takes the standard path"
        );
        Ok(None)
    };

    let claim = match claim_of(parsed) {
        Ok(claim) => claim,
        Err(unmet) => return skip(unmet),
    };
    let consumer = chain.consumer(account).await?;
    let label = match label_of(&claim, consumer.as_ref()) {
        Ok(label) => label,
        Err(unmet) => return skip(unmet),
    };
    let asset_hub = chain
        .asset_hub(account, &label.full, claim.reserved)
        .await?;
    match check_asset_hub(
        &claim,
        &account,
        &label,
        &asset_hub,
        &config.attester_account,
        now,
    ) {
        Ok(Verdict::Queue) => {}
        Ok(Verdict::Landed) => {
            tracing::info!(
                account = %account_hex,
                label = %label.full,
                row = "landed",
                "dotns reservation repaired"
            );
            return Ok(Some(accepted(label)));
        }
        Err(unmet) => return skip(unmet),
    }

    let row = NewReservation {
        account_id: subject.to_string(),
        candidate_account_id: parsed.candidate_account_id.clone(),
        base: label.base.clone(),
        digits: label.digits.clone(),
        full_username: label.full.clone(),
        candidate_signature: parsed.candidate_signature.clone(),
        ring_vrf_key: parsed.ring_vrf_key.clone(),
        proof_of_ownership: parsed.proof_of_ownership.clone(),
        consumer_registration_signature: parsed.consumer_registration_signature.clone(),
        identifier_key: claim.chat_key.to_vec(),
        dotns_signature: Some(claim.signature.to_vec()),
        dotns_signed_at: Some(claim.signed_at),
        reserved_username: claim.reserved.map(str::to_string),
        payload_version: parsed.payload_version.into(),
    };
    let outcome = outbox::repair_dotns(pool, &row, &account, usable_from(&asset_hub.window, now))
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "dotns repair write failed");
            UsernamesError::PersistenceFailed
        })?;
    let (id, written, dotns_before) = match settle(outcome) {
        Settled::Answer { id, row, before } => (id, row, before),
        Settled::Defer { id, why } => {
            tracing::warn!(
                account = %account_hex,
                label = %label.full,
                id,
                "dotns repair deferred: {why}"
            );
            return Err(UsernamesError::Internal(anyhow::anyhow!(
                "dotns repair of row {id} deferred: {why}"
            )));
        }
        Settled::Skip(why) => return skip(Unmet::Row(why)),
    };
    tracing::info!(
        account = %account_hex,
        label = %label.full,
        id,
        row = written,
        dotns_before = dotns_before.as_deref().unwrap_or("NULL"),
        "dotns reservation repaired"
    );
    Ok(Some(accepted(label)))
}

/// What the claim gets for what [`outbox::repair_dotns`] found.
#[derive(Debug, PartialEq, Eq)]
enum Settled {
    /// The `202`, logged with the row and its dotNS step before.
    Answer {
        id: i64,
        row: &'static str,
        before: Option<String>,
    },
    /// A retryable `500`: the row is in a state the retry resolves, and
    /// success or the standard path now could each end with a name that
    /// never lands or a second one.
    Defer { id: i64, why: &'static str },
    /// The standard path.
    Skip(&'static str),
}

fn settle(outcome: DotnsRepair) -> Settled {
    match outcome {
        DotnsRepair::Created(id) => Settled::Answer {
            id,
            row: "created",
            before: None,
        },
        DotnsRepair::Updated { id, previous } => Settled::Answer {
            id,
            row: "updated",
            before: previous,
        },
        DotnsRepair::InLane { id, dotns_status } => Settled::Answer {
            id,
            row: "unchanged",
            before: Some(dotns_status),
        },
        // The writer may still submit the stored signature until its full
        // window has passed, or expire it. The retry, once the writer has
        // settled the step, is answered `Updated` or `Landed`.
        DotnsRepair::StaleInLane { id, .. } => Settled::Defer {
            id,
            why: "the queued step's signature leaves less than the repair's margin",
        },
        // The writer recorded the reservation as landed, but the Asset Hub
        // block read for this claim does not show it yet (another node, a
        // block behind). The retry finds it and is answered `Landed`.
        DotnsRepair::Reserved(id) => Settled::Defer {
            id,
            why: "the row is RESERVED but Asset Hub does not show the name yet",
        },
        DotnsRepair::Refused(why) => Settled::Skip(why),
    }
}

/// The plain direct path's `202`: the label, no outcome, no queue.
fn accepted(label: Label) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(RegisterResponse {
            base_username: label.base,
            digits: label.digits,
            username: label.full,
            device_check_available: None,
            registration_outcome: None,
            queue: None,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::str::FromStr as _;

    use serde_json::{json, Value};
    use subxt_signer::sr25519::Keypair;
    use subxt_signer::SecretUri;

    use super::*;
    use crate::chain::attest::PayloadVersion;
    use crate::chain::people::ReservationState;
    use crate::signature::AccountSignatureForm;
    use crate::usernames::register::request::ParsedDotns;
    use crate::usernames::Reservation;

    const NOW: i64 = 1_780_000_000;
    const WINDOW: u64 = 3_600;
    const BASE: &str = "alicex";
    const LABEL: &str = "alicex.07";

    fn alice() -> Keypair {
        Keypair::from_uri(&SecretUri::from_str("//Alice").unwrap()).unwrap()
    }

    fn account() -> [u8; 32] {
        alice().public_key().0
    }

    /// A per-install client key, unrelated to the account.
    const SUBJECT: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

    fn chat_key() -> Vec<u8> {
        vec![5; 65]
    }

    fn config() -> Config {
        let mut config = Config::test_default();
        config.dotns_repair_accounts = BTreeSet::from([account()]);
        config
    }

    /// A claim for `BASE` by Alice, with a reservation of `BASE` she signed
    /// `age` seconds before `NOW` for the test attester.
    fn parsed(age: i64) -> ParsedRegister {
        let signed_at = NOW - age;
        let reserved = Some(BASE.as_bytes());
        let message = dotns::reservation_message(
            &account(),
            &Config::test_default().attester_account,
            BASE.as_bytes(),
            &chat_key(),
            reserved,
            u64::try_from(signed_at).unwrap(),
        );
        ParsedRegister {
            candidate_account_id: alice().public_key().to_account_id().to_string(),
            username: BASE.to_string(),
            preferred_digits: Some(42),
            candidate_signature: vec![1; 64],
            ring_vrf_key: vec![2; 32],
            proof_of_ownership: vec![3; 64],
            consumer_registration_signature: vec![4; 64],
            identifier_key: chat_key(),
            payload_version: PayloadVersion::V1,
            voucher: None,
            dotns: Some(ParsedDotns {
                signature: alice().sign(&message).0.to_vec(),
                signed_at,
                reserved_username: Some(BASE.to_string()),
            }),
        }
    }

    fn consumer(lite: &str) -> ConsumerRecord {
        ConsumerRecord {
            lite_username: Some(lite.to_string()),
            identifier_key: chat_key(),
        }
    }

    fn open() -> ReservationState {
        ReservationState {
            personhood_name_unavailable: false,
            queue_len: 0,
            queue_capacity: 64,
        }
    }

    fn free_label() -> RepairState {
        RepairState {
            lite_label: None,
            label_owner: None,
            reservation: Some(open()),
            window: ValidityWindow {
                max_validity_secs: WINDOW,
                max_future_skew_secs: 30,
            },
            signature_form: AccountSignatureForm::Plain,
        }
    }

    fn label() -> Label {
        Label {
            full: LABEL.to_string(),
            base: BASE.to_string(),
            digits: "07".to_string(),
        }
    }

    /// The label a claim queues, or why it does not.
    fn decide(
        parsed: &ParsedRegister,
        consumer: Option<&ConsumerRecord>,
        ah: &RepairState,
    ) -> Result<Label, Unmet> {
        let (label, verdict) = verdict(parsed, consumer, ah)?;
        assert_eq!(verdict, Verdict::Queue);
        Ok(label)
    }

    fn verdict(
        parsed: &ParsedRegister,
        consumer: Option<&ConsumerRecord>,
        ah: &RepairState,
    ) -> Result<(Label, Verdict), Unmet> {
        let claim = claim_of(parsed)?;
        let label = label_of(&claim, consumer)?;
        let verdict = check_asset_hub(
            &claim,
            &account(),
            &label,
            ah,
            &Config::test_default().attester_account,
            NOW,
        )?;
        Ok((label, verdict))
    }

    /// Asset Hub once `label` has landed for the account.
    fn landed(label: &str) -> RepairState {
        RepairState {
            lite_label: Some(label.to_string()),
            label_owner: Some(account()),
            ..free_label()
        }
    }

    async fn body_of(response: Response) -> Value {
        use http_body_util::BodyExt as _;

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("read body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("json body")
    }

    /// A chain that answers from fixed facts and counts what was asked.
    struct Fake {
        consumer: Option<ConsumerRecord>,
        asset_hub: RepairState,
        consumer_reads: Cell<u32>,
        asset_hub_reads: Cell<u32>,
    }

    impl Fake {
        fn new(consumer: Option<ConsumerRecord>, asset_hub: RepairState) -> Self {
            Self {
                consumer,
                asset_hub,
                consumer_reads: Cell::new(0),
                asset_hub_reads: Cell::new(0),
            }
        }

        fn reads(&self) -> (u32, u32) {
            (self.consumer_reads.get(), self.asset_hub_reads.get())
        }
    }

    impl RepairChain for Fake {
        async fn consumer(&self, _: [u8; 32]) -> anyhow::Result<Option<ConsumerRecord>> {
            self.consumer_reads.set(self.consumer_reads.get() + 1);
            Ok(self.consumer.clone())
        }

        async fn asset_hub(
            &self,
            _: [u8; 32],
            lite_label: &str,
            _: Option<&str>,
        ) -> anyhow::Result<RepairState> {
            assert_eq!(
                lite_label, LABEL,
                "Asset Hub is asked about the People label"
            );
            self.asset_hub_reads.set(self.asset_hub_reads.get() + 1);
            Ok(self.asset_hub.clone())
        }
    }

    /// A pool that fails every query, so a test that reaches the database
    /// sees an error instead of a fall-through.
    fn no_database() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://nobody@127.0.0.1:1/nothing")
            .expect("lazy pool")
    }

    #[test]
    fn a_qualifying_claim_repairs_the_people_label() {
        assert_eq!(
            decide(&parsed(60), Some(&consumer(LABEL)), &free_label()),
            Ok(label()),
            "the People label, not the preferred digits, is what the repair re-queues"
        );
    }

    fn bob() -> String {
        Keypair::from_uri(&SecretUri::from_str("//Bob").unwrap())
            .unwrap()
            .public_key()
            .to_account_id()
            .to_string()
    }

    /// Listing is by the candidate account the claim proves it holds; the JWT
    /// subject, a per-install client key, plays no part.
    #[test]
    fn only_listed_candidate_accounts_are_considered() {
        let accounts = BTreeSet::from([account()]);
        assert_eq!(listed(&accounts, &parsed(60)), Some(account()));
        assert_eq!(
            listed(&BTreeSet::new(), &parsed(60)),
            None,
            "an empty list is off"
        );

        let mut other = parsed(60);
        other.candidate_account_id = bob();
        assert_eq!(listed(&accounts, &other), None);

        let mut polkadot_address = parsed(60);
        // Alice under the Polkadot prefix, 0.
        polkadot_address.candidate_account_id =
            "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5".to_string();
        assert_eq!(
            listed(&accounts, &polkadot_address),
            Some(account()),
            "the address format does not matter"
        );
    }

    #[test]
    fn the_claim_must_carry_a_reservation() {
        let mut no_dotns = parsed(60);
        no_dotns.dotns = None;
        assert_eq!(
            decide(&no_dotns, Some(&consumer(LABEL)), &free_label()),
            Err(Unmet::NoReservation)
        );
    }

    #[test]
    fn the_account_must_be_a_consumer_of_the_claimed_base_with_the_claimed_chat_key() {
        let claim = parsed(60);
        assert_eq!(decide(&claim, None, &free_label()), Err(Unmet::NotConsumer));
        assert_eq!(
            decide(
                &claim,
                Some(&ConsumerRecord {
                    lite_username: None,
                    identifier_key: chat_key(),
                }),
                &free_label()
            ),
            Err(Unmet::NoLiteUsername)
        );
        for malformed in [
            "alicex",
            "alicex.7",
            "alicex.107",
            "alicex.0a",
            "Alicex.07",
            "alice.07",
            ".07",
        ] {
            assert_eq!(
                decide(&claim, Some(&consumer(malformed)), &free_label()),
                Err(Unmet::NoLiteUsername),
                "{malformed}"
            );
        }
        assert_eq!(
            decide(&claim, Some(&consumer("bobbyx.07")), &free_label()),
            Err(Unmet::OtherBase)
        );
        assert_eq!(
            decide(
                &claim,
                Some(&ConsumerRecord {
                    lite_username: Some(LABEL.to_string()),
                    identifier_key: vec![6; 65],
                }),
                &free_label()
            ),
            Err(Unmet::OtherChatKey)
        );
    }

    #[test]
    fn an_account_with_another_device_name_takes_the_standard_path() {
        assert_eq!(
            decide(&parsed(60), Some(&consumer(LABEL)), &landed("alicex.08")),
            Err(Unmet::HasDeviceName)
        );
    }

    /// Whatever else holds once the name is there (the label owned, the
    /// reserved name now taken), a claim for it is answered as landed, and
    /// still only with a signature that verifies and is fresh.
    #[test]
    fn a_landed_people_label_is_answered_without_queueing() {
        let ah = RepairState {
            reservation: Some(ReservationState {
                personhood_name_unavailable: true,
                ..open()
            }),
            ..landed(LABEL)
        };
        assert_eq!(
            verdict(&parsed(60), Some(&consumer(LABEL)), &ah),
            Ok((label(), Verdict::Landed))
        );

        let mut forged = parsed(60);
        forged.dotns.as_mut().unwrap().signature = vec![0; 64];
        assert_eq!(
            verdict(&forged, Some(&consumer(LABEL)), &ah),
            Err(Unmet::BadSignature)
        );
        assert_eq!(
            verdict(&parsed(3_000), Some(&consumer(LABEL)), &ah),
            Err(Unmet::TooOld)
        );
    }

    #[tokio::test]
    async fn a_landed_label_gets_the_202_without_a_write() {
        let chain = Fake::new(Some(consumer(LABEL)), landed(LABEL));
        let response = repair(&chain, &no_database(), &config(), SUBJECT, &parsed(60), NOW)
            .await
            .expect("no database access")
            .expect("the claim is answered");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            body_of(response).await,
            json!({ "base_username": BASE, "digits": "07", "username": LABEL })
        );
        assert_eq!(chain.reads(), (1, 1));

        for (ah, claim) in [
            (landed("alicex.08"), parsed(60)),
            (landed(LABEL), {
                let mut forged = parsed(60);
                forged.dotns.as_mut().unwrap().signature = vec![0; 64];
                forged
            }),
        ] {
            let chain = Fake::new(Some(consumer(LABEL)), ah);
            let outcome = repair(&chain, &no_database(), &config(), SUBJECT, &claim, NOW)
                .await
                .expect("a fall-through writes nothing");
            assert!(outcome.is_none());
        }
    }

    #[test]
    fn a_label_held_on_asset_hub_is_never_repaired() {
        for owner in [account(), [9; 32]] {
            let ah = RepairState {
                label_owner: Some(owner),
                ..free_label()
            };
            assert_eq!(
                decide(&parsed(60), Some(&consumer(LABEL)), &ah),
                Err(Unmet::LabelHeld)
            );
        }
    }

    /// The account's own People reservation of the name is what makes the
    /// standard path answer `409`: the repair only asks the dotNS contracts,
    /// which `reserve_name` forwards to, and runs before that check.
    #[test]
    fn the_accounts_own_people_reservation_does_not_block_the_repair() {
        let own_people_reservation = ReservationState {
            personhood_name_unavailable: false,
            queue_len: 10,
            queue_capacity: 10,
        };
        let standard_path = Reservation {
            people: Some(own_people_reservation),
            dotns: open(),
        };
        assert!(
            standard_path.rejects(),
            "the standard path answers 409 here"
        );
        assert_eq!(
            decide(&parsed(60), Some(&consumer(LABEL)), &free_label()),
            Ok(label())
        );

        for refused in [
            ReservationState {
                personhood_name_unavailable: true,
                ..open()
            },
            ReservationState {
                queue_len: 64,
                ..open()
            },
        ] {
            let ah = RepairState {
                reservation: Some(refused),
                ..free_label()
            };
            assert_eq!(
                decide(&parsed(60), Some(&consumer(LABEL)), &ah),
                Err(Unmet::ReservedNameRefused),
                "a name the controller would refuse reverts reserve_name, label and all"
            );
        }
    }

    /// A claim signed for another reserved name, or for none, is refused
    /// even with a valid signature.
    #[test]
    fn only_the_people_labels_base_may_be_reserved() {
        for reserved in [Some("bobbyx"), None] {
            let mut claim = parsed(60);
            let signed_at = NOW - 60;
            let message = dotns::reservation_message(
                &account(),
                &Config::test_default().attester_account,
                BASE.as_bytes(),
                &chat_key(),
                reserved.map(str::as_bytes),
                u64::try_from(signed_at).unwrap(),
            );
            let dotns = claim.dotns.as_mut().unwrap();
            dotns.signature = alice().sign(&message).0.to_vec();
            dotns.reserved_username = reserved.map(str::to_string);
            assert_eq!(
                decide(&claim, Some(&consumer(LABEL)), &free_label()),
                Err(Unmet::OtherReservedName),
                "{reserved:?}"
            );
        }
    }

    #[test]
    fn the_signature_must_leave_the_writer_a_quarter_of_the_window() {
        let usable = i64::try_from(WINDOW - WINDOW / 4).unwrap();
        assert_eq!(
            decide(&parsed(usable), Some(&consumer(LABEL)), &free_label()),
            Ok(label())
        );
        assert_eq!(
            decide(&parsed(usable + 1), Some(&consumer(LABEL)), &free_label()),
            Err(Unmet::TooOld)
        );
    }

    #[test]
    fn the_reservation_signature_is_verified_as_the_gateway_verifies_it() {
        let mut forged = parsed(60);
        forged.dotns.as_mut().unwrap().signature = vec![0; 64];
        assert_eq!(
            decide(&forged, Some(&consumer(LABEL)), &free_label()),
            Err(Unmet::BadSignature)
        );

        let mut resigned_at = parsed(60);
        resigned_at.dotns.as_mut().unwrap().signed_at += 1;
        assert_eq!(
            decide(&resigned_at, Some(&consumer(LABEL)), &free_label()),
            Err(Unmet::BadSignature),
            "the stored reservation must be exactly the one signed"
        );

        let in_context = RepairState {
            signature_form: AccountSignatureForm::InContext([3; 32]),
            ..free_label()
        };
        assert_eq!(
            decide(&parsed(60), Some(&consumer(LABEL)), &in_context),
            Err(Unmet::BadSignature),
            "the Asset Hub runtime's signature form applies"
        );
    }

    #[tokio::test]
    async fn an_unlisted_account_reads_nothing() {
        let chain = Fake::new(Some(consumer(LABEL)), free_label());
        let claim = parsed(60);

        let mut off = config();
        off.dotns_repair_accounts.clear();
        let mut bobs = parsed(60);
        bobs.candidate_account_id = bob();
        for (config, claim) in [(off, &claim), (config(), &bobs)] {
            let outcome = repair(&chain, &no_database(), &config, SUBJECT, claim, NOW)
                .await
                .expect("an unlisted account never fails");
            assert!(outcome.is_none());
        }
        assert_eq!(
            chain.reads(),
            (0, 0),
            "no chain read for an unlisted account"
        );
    }

    #[tokio::test]
    async fn an_unmet_condition_falls_through_before_the_database() {
        let has_name = landed("alicex.08");
        let mut no_dotns = parsed(60);
        no_dotns.dotns = None;

        for (chain, claim, reads) in [
            (
                Fake::new(Some(consumer(LABEL)), free_label()),
                no_dotns,
                (0, 0),
            ),
            (Fake::new(None, free_label()), parsed(60), (1, 0)),
            (
                Fake::new(Some(consumer("bobbyx.07")), free_label()),
                parsed(60),
                (1, 0),
            ),
            (
                Fake::new(Some(consumer(LABEL)), has_name),
                parsed(60),
                (1, 1),
            ),
            (
                Fake::new(Some(consumer(LABEL)), free_label()),
                parsed(3_000),
                (1, 1),
            ),
        ] {
            let outcome = repair(&chain, &no_database(), &config(), SUBJECT, &claim, NOW)
                .await
                .expect("a fall-through writes nothing");
            assert!(outcome.is_none());
            assert_eq!(chain.reads(), reads);
        }
    }

    #[tokio::test]
    async fn a_qualifying_claim_reaches_the_outbox() {
        let chain = Fake::new(Some(consumer(LABEL)), free_label());
        let outcome = repair(&chain, &no_database(), &config(), SUBJECT, &parsed(60), NOW).await;
        assert!(
            matches!(outcome, Err(UsernamesError::PersistenceFailed)),
            "every condition held, so the repair wrote to the outbox"
        );
        assert_eq!(chain.reads(), (1, 1));
    }

    /// Rows the writer is about to settle, or settled where this claim's
    /// Asset Hub read cannot see it yet, are a retryable error: never the
    /// `202` and never the standard path.
    #[test]
    fn rows_the_retry_resolves_are_deferred() {
        assert!(matches!(
            settle(DotnsRepair::Reserved(4)),
            Settled::Defer { id: 4, .. }
        ));
        assert!(matches!(
            settle(DotnsRepair::StaleInLane {
                id: 5,
                dotns_status: "PENDING".to_string()
            }),
            Settled::Defer { id: 5, .. }
        ));
        assert_eq!(
            settle(DotnsRepair::InLane {
                id: 6,
                dotns_status: "SUBMITTING".to_string()
            }),
            Settled::Answer {
                id: 6,
                row: "unchanged",
                before: Some("SUBMITTING".to_string())
            }
        );
        assert_eq!(
            settle(DotnsRepair::Created(7)),
            Settled::Answer {
                id: 7,
                row: "created",
                before: None
            }
        );
        assert_eq!(settle(DotnsRepair::Refused("why")), Settled::Skip("why"));
    }

    /// The app maps a `2xx` without `registrationOutcome` to `Registered`
    /// and saves `username`; the body is the plain direct path's.
    #[tokio::test]
    async fn the_answer_is_the_plain_direct_paths_202() {
        let response = accepted(label());
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = body_of(response).await;
        assert_eq!(
            body,
            json!({ "base_username": BASE, "digits": "07", "username": LABEL })
        );
    }
}
