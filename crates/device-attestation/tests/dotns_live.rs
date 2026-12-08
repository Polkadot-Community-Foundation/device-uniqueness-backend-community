// Copyright (C) 2026 Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-only

use device_attestation::chain::lease;
use device_attestation::chain::outbox::{self, DotnsStatus, Guard, NewReservation, Status};
use sqlx::{Connection as _, PgConnection, PgPool, Row as _};
use std::time::Duration;

const LEASE: &str = "dotns-live-test-writer";

const EXCLUSIVE_LOCK: i64 = 0x0d07_1553;

async fn lock_exclusive(database_url: &str) -> PgConnection {
    let mut conn = PgConnection::connect(database_url)
        .await
        .expect("connect for advisory lock");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(EXCLUSIVE_LOCK)
        .execute(&mut conn)
        .await
        .expect("take the exclusive test lock");
    conn
}

fn reservation(base: &str, digits: &str, with_dotns: bool) -> NewReservation {
    NewReservation {
        account_id: format!("dotns-subject-{digits}"),
        candidate_account_id: "test-candidate".to_string(),
        base: base.to_string(),
        digits: digits.to_string(),
        full_username: format!("{base}.{digits}"),
        candidate_signature: vec![1; 64],
        ring_vrf_key: vec![2; 32],
        proof_of_ownership: vec![3; 64],
        consumer_registration_signature: vec![4; 64],
        identifier_key: vec![5; 65],
        dotns_signature: with_dotns.then(|| vec![6; 64]),
        dotns_signed_at: with_dotns.then_some(1_750_000_000),
        reserved_username: None,
        payload_version: 1,
    }
}

async fn dotns_status(pool: &PgPool, id: i64) -> Option<String> {
    sqlx::query("SELECT dotns_status FROM username_reservations WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read dotns_status")
        .try_get::<Option<String>, _>("dotns_status")
        .expect("decode dotns_status")
}

async fn people_status(pool: &PgPool, id: i64) -> String {
    sqlx::query("SELECT status FROM username_reservations WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read status")
        .try_get("status")
        .expect("decode status")
}

async fn assign_on_people(pool: &PgPool, id: i64) {
    sqlx::query("UPDATE username_reservations SET status = 'ASSIGNED' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("assign");
}

/// Where the fixture transactions were signed.
const SIGNING: outbox::DotnsSigning = outbox::DotnsSigning {
    nonce: 0,
    birth_block: 0,
    calls: 1,
};

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn the_dotns_lane_claims_only_assigned_rows_and_never_touches_people_status() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnstest{}", std::process::id());

    sqlx::query("DELETE FROM username_reservations WHERE dotns_status IS NOT NULL OR base LIKE 'dotnstest%'")
        .execute(&pool)
        .await
        .expect("pre-clean reservations");
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(&pool)
        .await
        .expect("pre-clean lease");

    let in_lane = outbox::insert(&pool, &reservation(&base, "11", true))
        .await
        .expect("insert with dotns");
    let no_block = outbox::insert(&pool, &reservation(&base, "12", false))
        .await
        .expect("insert without dotns");
    let not_yet_assigned = outbox::insert(&pool, &reservation(&base, "13", true))
        .await
        .expect("insert with dotns");

    assert_eq!(
        dotns_status(&pool, in_lane).await.as_deref(),
        Some(DotnsStatus::Pending.as_str())
    );
    assert_eq!(dotns_status(&pool, no_block).await, None);

    assert!(outbox::claim_dotns_due(&pool, 50)
        .await
        .expect("claim")
        .is_empty());

    assign_on_people(&pool, in_lane).await;
    assign_on_people(&pool, no_block).await;

    let due = outbox::claim_dotns_due(&pool, 50).await.expect("claim");
    assert_eq!(due.iter().map(|r| r.id).collect::<Vec<_>>(), vec![in_lane]);
    assert!(!due.iter().any(|r| r.id == no_block));
    assert!(!due.iter().any(|r| r.id == not_yet_assigned));

    let claimed = &due[0];
    assert_eq!(claimed.dotns_signature.as_deref(), Some(&[6u8; 64][..]));
    assert_eq!(claimed.dotns_signed_at, Some(1_750_000_000));
    assert_eq!(claimed.dotns_attempt, 0);

    let epoch = lease::try_acquire(&pool, LEASE, "holder-a", Duration::from_secs(30))
        .await
        .expect("acquire lease")
        .expect("lease is free");
    let guard = Guard {
        lease_name: LEASE.to_string(),
        holder_id: "holder-a".to_string(),
        epoch,
    };

    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, in_lane, "0xdeadbeef", 1, SIGNING)
            .await
            .expect("mark submitting")
    );
    assert_eq!(
        dotns_status(&pool, in_lane).await.as_deref(),
        Some(DotnsStatus::Submitting.as_str())
    );
    assert_eq!(
        outbox::dotns_submitting(&pool)
            .await
            .expect("submitting scan")
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        vec![in_lane]
    );

    assert!(
        outbox::mark_dotns_failed(&pool, &guard, in_lane, "dotns signature does not verify")
            .await
            .expect("mark failed")
    );
    assert_eq!(
        dotns_status(&pool, in_lane).await.as_deref(),
        Some(DotnsStatus::FailedTerminal.as_str())
    );
    assert_eq!(
        people_status(&pool, in_lane).await,
        Status::Assigned.as_str()
    );
    assert!(outbox::claim_dotns_due(&pool, 50)
        .await
        .expect("claim")
        .is_empty());

    let stale = Guard {
        lease_name: LEASE.to_string(),
        holder_id: "holder-b".to_string(),
        epoch: epoch + 99,
    };
    assert!(!outbox::mark_dotns_reserved(&pool, &stale, in_lane)
        .await
        .expect("stale write"));
    assert_eq!(
        dotns_status(&pool, in_lane).await.as_deref(),
        Some(DotnsStatus::FailedTerminal.as_str())
    );

    assign_on_people(&pool, not_yet_assigned).await;
    assert!(
        outbox::mark_dotns_expired(&pool, &guard, not_yet_assigned, "signature expired")
            .await
            .expect("mark expired")
    );
    assert_eq!(
        dotns_status(&pool, not_yet_assigned).await.as_deref(),
        Some(DotnsStatus::Expired.as_str())
    );

    let depths = outbox::dotns_depth_by_status(&pool)
        .await
        .expect("dotns depths");
    assert_eq!(depths.len(), DotnsStatus::ALL.len());
    let total: i64 = depths.iter().map(|(_, d)| d.depth).sum();
    assert_eq!(total, 2, "only the two rows carrying a dotns block");

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(&pool)
        .await
        .expect("clean up lease");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_terminal_people_failure_abandons_the_dotns_lane() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsdead{}", std::process::id());

    sqlx::query("DELETE FROM username_reservations WHERE base LIKE 'dotnsdead%'")
        .execute(&pool)
        .await
        .expect("pre-clean");
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(&pool)
        .await
        .expect("pre-clean lease");

    let pending = outbox::insert(&pool, &reservation(&base, "31", true))
        .await
        .expect("insert pending");
    let retrying = outbox::insert(&pool, &reservation(&base, "32", true))
        .await
        .expect("insert retrying");
    let submitting = outbox::insert(&pool, &reservation(&base, "33", true))
        .await
        .expect("insert submitting");
    let reserved = outbox::insert(&pool, &reservation(&base, "34", true))
        .await
        .expect("insert reserved");
    let no_block = outbox::insert(&pool, &reservation(&base, "35", false))
        .await
        .expect("insert without dotns");

    let epoch = lease::try_acquire(&pool, LEASE, "holder-a", Duration::from_secs(30))
        .await
        .expect("acquire lease")
        .expect("lease is free");
    let guard = Guard {
        lease_name: LEASE.to_string(),
        holder_id: "holder-a".to_string(),
        epoch,
    };

    for id in [retrying, submitting, reserved] {
        assign_on_people(&pool, id).await;
    }
    let later = time::OffsetDateTime::now_utc() + Duration::from_secs(600);
    assert!(
        outbox::mark_dotns_retry(&pool, &guard, retrying, later, 1, "transient")
            .await
            .expect("mark retry")
    );
    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, submitting, "0xfeed", 1, SIGNING)
            .await
            .expect("mark submitting")
    );
    assert!(outbox::mark_dotns_reserved(&pool, &guard, reserved)
        .await
        .expect("mark reserved"));

    for id in [pending, retrying, submitting, reserved, no_block] {
        assert!(
            outbox::mark_failed(&pool, &guard, id, "candidate signature rejected on chain")
                .await
                .expect("fail on people")
        );
        assert_eq!(
            people_status(&pool, id).await,
            Status::FailedTerminal.as_str()
        );
    }

    assert_eq!(
        dotns_status(&pool, pending).await.as_deref(),
        Some(DotnsStatus::Abandoned.as_str())
    );
    assert_eq!(
        dotns_status(&pool, retrying).await.as_deref(),
        Some(DotnsStatus::Abandoned.as_str())
    );
    let reason: Option<String> =
        sqlx::query("SELECT dotns_last_error FROM username_reservations WHERE id = $1")
            .bind(pending)
            .fetch_one(&pool)
            .await
            .expect("read dotns_last_error")
            .try_get("dotns_last_error")
            .expect("decode dotns_last_error");
    assert_eq!(
        reason.as_deref(),
        Some("People registration failed terminally; dotNS reservation never attempted")
    );
    let not_before: Option<time::OffsetDateTime> =
        sqlx::query("SELECT dotns_not_before FROM username_reservations WHERE id = $1")
            .bind(retrying)
            .fetch_one(&pool)
            .await
            .expect("read dotns_not_before")
            .try_get("dotns_not_before")
            .expect("decode dotns_not_before");
    assert!(
        not_before.is_none(),
        "an abandoned row is not waiting on a backoff"
    );

    assert_eq!(
        dotns_status(&pool, submitting).await.as_deref(),
        Some(DotnsStatus::Submitting.as_str())
    );
    assert_eq!(
        dotns_status(&pool, reserved).await.as_deref(),
        Some(DotnsStatus::Reserved.as_str())
    );
    assert_eq!(dotns_status(&pool, no_block).await, None);

    let depths = outbox::dotns_depth_by_status(&pool)
        .await
        .expect("dotns depths");
    let depth_of = |status: DotnsStatus| {
        depths
            .iter()
            .find(|(s, _)| *s == status)
            .map(|(_, d)| d.depth)
            .expect("every status is reported")
    };
    assert_eq!(depth_of(DotnsStatus::Pending), 0);
    assert_eq!(depth_of(DotnsStatus::RetryAfter), 0);
    assert_eq!(depth_of(DotnsStatus::Abandoned), 2);

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(&pool)
        .await
        .expect("clean up lease");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn rows_predating_the_lane_are_never_submitted() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsold{}", std::process::id());

    sqlx::query("DELETE FROM username_reservations WHERE base LIKE 'dotnsold%'")
        .execute(&pool)
        .await
        .expect("pre-clean");

    let id = outbox::insert(&pool, &reservation(&base, "21", true))
        .await
        .expect("insert");
    sqlx::query(
        "UPDATE username_reservations SET dotns_status = NULL, status = 'ASSIGNED' WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .expect("clear dotns_status");

    assert!(
        !outbox::claim_dotns_due(&pool, 50)
            .await
            .expect("claim")
            .iter()
            .any(|r| r.id == id),
        "a NULL dotns_status row must never enter the lane"
    );

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn fenced_writes_tell_a_moved_row_from_a_lost_lease() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsfence{}", std::process::id());
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(&pool)
        .await
        .expect("pre-clean lease");

    let id = outbox::insert(&pool, &reservation(&base, "41", true))
        .await
        .expect("insert with dotns");
    assign_on_people(&pool, id).await;
    let epoch = lease::try_acquire(&pool, LEASE, "holder-a", Duration::from_secs(30))
        .await
        .expect("acquire lease")
        .expect("lease is free");
    let guard = Guard {
        lease_name: LEASE.to_string(),
        holder_id: "holder-a".to_string(),
        epoch,
    };
    let signing = outbox::DotnsSigning {
        nonce: 7,
        birth_block: 1_000,
        calls: 1,
    };
    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, id, "0xaaaa", 1, signing)
            .await
            .expect("mark submitting")
    );

    // The sweep sees what the row was signed with.
    let in_flight = outbox::dotns_in_flight(&pool)
        .await
        .expect("read in flight");
    let row = in_flight
        .iter()
        .find(|row| row.reservation.id == id)
        .expect("the row is in flight");
    assert_eq!(row.tx_hash.as_deref(), Some("0xaaaa"));
    assert_eq!(row.signing, Some(signing));
    assert_eq!(row.included_block, None);

    assert_eq!(
        outbox::mark_dotns_included(&pool, &guard, "0xaaaa", "0xb10c")
            .await
            .expect("mark included"),
        outbox::Fenced::Written
    );

    // A late result for another transaction does not touch the row.
    assert_eq!(
        outbox::fenced_dotns_status(
            &pool,
            &guard,
            id,
            "0xbbbb",
            DotnsStatus::Reserved,
            None,
            None
        )
        .await
        .expect("fenced write"),
        outbox::Fenced::Moved
    );
    assert_eq!(
        dotns_status(&pool, id).await.as_deref(),
        Some(DotnsStatus::Submitting.as_str())
    );

    // A resend clears the inclusion hint of the previous transaction.
    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, id, "0xcccc", 2, signing)
            .await
            .expect("mark submitting again")
    );
    let in_flight = outbox::dotns_in_flight(&pool)
        .await
        .expect("read in flight");
    let row = in_flight
        .iter()
        .find(|row| row.reservation.id == id)
        .expect("the row is in flight");
    assert_eq!(row.included_block, None);

    assert_eq!(
        outbox::fenced_dotns_status(
            &pool,
            &guard,
            id,
            "0xcccc",
            DotnsStatus::Reserved,
            None,
            None
        )
        .await
        .expect("fenced write"),
        outbox::Fenced::Written
    );

    // A transaction's rows are found by its hash whatever their status now.
    let carried = outbox::dotns_rows_of_transaction(&pool, "0xcccc")
        .await
        .expect("read the transaction's rows");
    assert_eq!(
        carried
            .iter()
            .map(|row| row.reservation.id)
            .collect::<Vec<_>>(),
        vec![id]
    );
    assert!(outbox::dotns_rows_of_transaction(&pool, "0xaaaa")
        .await
        .expect("read the old transaction's rows")
        .is_empty());
    assert_eq!(
        dotns_status(&pool, id).await.as_deref(),
        Some(DotnsStatus::Reserved.as_str())
    );

    // Without the lease, the write reports the lease, not the row.
    let stale = Guard {
        epoch: epoch + 1,
        ..guard.clone()
    };
    assert_eq!(
        outbox::fenced_dotns_status(
            &pool,
            &stale,
            id,
            "0xcccc",
            DotnsStatus::Reserved,
            None,
            None
        )
        .await
        .expect("fenced write"),
        outbox::Fenced::LeaseLost
    );

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

/// The repairing claims' signing time, and the repair's threshold: the oldest
/// a stored signature may be and still leave the repair's margin, a quarter
/// of a 3600 s window. The writer itself may submit up to the full window.
const REPAIR_NOW: i64 = 1_780_000_000;
const USABLE_FROM: i64 = REPAIR_NOW - 2_700;

/// Alice, as the claim and the People record name her.
const REPAIR_CANDIDATE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

fn repair_candidate() -> [u8; 32] {
    hex::decode("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
        .unwrap()
        .try_into()
        .unwrap()
}

/// A repairing claim for `base.digits`, carrying a fresh reservation signed
/// at `signed_at`, from the per-install subject `subject`.
fn repair_claim(base: &str, digits: &str, subject: &str, signed_at: i64) -> NewReservation {
    NewReservation {
        account_id: subject.to_string(),
        candidate_account_id: REPAIR_CANDIDATE.to_string(),
        dotns_signature: Some(vec![8; 64]),
        dotns_signed_at: Some(signed_at),
        reserved_username: Some(base.to_string()),
        ..reservation(base, digits, false)
    }
}

/// The dotNS fields of row `id`.
async fn dotns_fields(pool: &PgPool, id: i64) -> sqlx::postgres::PgRow {
    sqlx::query(
        "SELECT account_id, status, dotns_status, dotns_signature, dotns_signed_at, \
                reserved_username, dotns_attempt, dotns_last_error, dotns_tx_hash, \
                dotns_nonce, dotns_not_before \
         FROM username_reservations WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("read row")
}

async fn lease_guard(pool: &PgPool) -> Guard {
    sqlx::query("DELETE FROM writer_lease WHERE name = $1")
        .bind(LEASE)
        .execute(pool)
        .await
        .expect("pre-clean lease");
    let epoch = lease::try_acquire(pool, LEASE, "holder-a", Duration::from_secs(30))
        .await
        .expect("acquire lease")
        .expect("lease is free");
    Guard {
        lease_name: LEASE.to_string(),
        holder_id: "holder-a".to_string(),
        epoch,
    }
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_repair_creates_an_assigned_row_the_people_lane_never_sees() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsrepairnew{}", letters());
    let subject = format!("0xrepair-new-{}", std::process::id());

    // The subject already holds as many open claims as the cap allows.
    for digits in ["61", "62", "63"] {
        outbox::insert(&pool, &reservation(&base, digits, false))
            .await
            .expect("an open claim");
    }
    sqlx::query("UPDATE username_reservations SET account_id = $2 WHERE base = $1")
        .bind(&base)
        .bind(&subject)
        .execute(&pool)
        .await
        .expect("own the open claims");
    let open_before = outbox::open_claims(&pool, &subject).await.expect("count");
    assert_eq!(open_before, 3);

    let now = 1_780_000_000;
    let claim = repair_claim(&base, "07", &subject, now);
    let id = match outbox::repair_dotns(&pool, &claim, &repair_candidate(), USABLE_FROM)
        .await
        .expect("repair")
    {
        outbox::DotnsRepair::Created(id) => id,
        other => panic!("expected a created row, got {other:?}"),
    };

    let row = dotns_fields(&pool, id).await;
    assert_eq!(row.get::<String, _>("status"), Status::Assigned.as_str());
    assert_eq!(
        row.get::<Option<String>, _>("dotns_status").as_deref(),
        Some(DotnsStatus::Pending.as_str())
    );
    assert_eq!(row.get::<String, _>("account_id"), subject);
    assert_eq!(
        outbox::open_claims(&pool, &subject).await.expect("count"),
        open_before,
        "an ASSIGNED row is not an open claim, so the cap neither refuses nor counts it"
    );
    assert!(
        outbox::claim_due(&pool, 1_000)
            .await
            .expect("People claim")
            .iter()
            .all(|r| r.id != id),
        "the People lane never picks the row up"
    );
    let due = outbox::claim_dotns_due(&pool, 1_000)
        .await
        .expect("dotNS claim");
    let queued = due
        .iter()
        .find(|r| r.id == id)
        .expect("the dotNS lane picks it up");
    assert_eq!(queued.full_username, format!("{base}.07"));
    assert_eq!(queued.candidate_account_id, REPAIR_CANDIDATE);
    assert_eq!(queued.identifier_key, vec![5; 65]);
    assert_eq!(queued.dotns_signature.as_deref(), Some(&[8u8; 64][..]));
    assert_eq!(queued.dotns_signed_at, Some(now));
    assert_eq!(queued.reserved_username.as_deref(), Some(base.as_str()));
    assert!(
        outbox::allocated_discriminators(&pool, &base)
            .await
            .expect("allocated")
            .contains(&7),
        "the label's digits are held against other claims"
    );

    // A second claim while the step waits is answered from the same row.
    let again = repair_claim(&base, "07", "0xanother-install", now + 30);
    assert_eq!(
        outbox::repair_dotns(&pool, &again, &repair_candidate(), USABLE_FROM)
            .await
            .expect("repeat"),
        outbox::DotnsRepair::InLane {
            id,
            dotns_status: DotnsStatus::Pending.as_str().to_string()
        }
    );
    assert_eq!(
        dotns_fields(&pool, id)
            .await
            .get::<Option<i64>, _>("dotns_signed_at"),
        Some(now),
        "a queued step is left as it is"
    );

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_repair_requeues_an_expired_step_and_never_disturbs_the_writer() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsrepairold{}", letters());
    let original_subject = "0xfirst-install";
    let guard = lease_guard(&pool).await;

    // The original claim: People landed, the dotNS step was sent once and
    // then expired.
    let original = NewReservation {
        account_id: original_subject.to_string(),
        candidate_account_id: REPAIR_CANDIDATE.to_string(),
        ..reservation(&base, "07", true)
    };
    let id = outbox::insert(&pool, &original).await.expect("insert");
    assign_on_people(&pool, id).await;
    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, id, "0xold", 1, SIGNING)
            .await
            .expect("submitting")
    );
    assert_eq!(
        outbox::fenced_dotns_status(
            &pool,
            &guard,
            id,
            "0xold",
            DotnsStatus::Expired,
            None,
            Some("expired")
        )
        .await
        .expect("expire"),
        outbox::Fenced::Written
    );

    // Another account's claim of the label is refused without a write.
    let mut stranger = repair_claim(&base, "07", "0xstranger", 1_780_000_000);
    stranger.candidate_account_id = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty".to_string();
    assert!(matches!(
        outbox::repair_dotns(&pool, &stranger, &[0x8e; 32], USABLE_FROM)
            .await
            .expect("stranger"),
        outbox::DotnsRepair::Refused(_)
    ));
    assert_eq!(
        dotns_status(&pool, id).await.as_deref(),
        Some(DotnsStatus::Expired.as_str())
    );

    let now = 1_780_000_000;
    let claim = repair_claim(&base, "07", "0xsecond-install", now);
    assert_eq!(
        outbox::repair_dotns(&pool, &claim, &repair_candidate(), USABLE_FROM)
            .await
            .expect("repair"),
        outbox::DotnsRepair::Updated {
            id,
            previous: Some(DotnsStatus::Expired.as_str().to_string())
        }
    );
    let row = dotns_fields(&pool, id).await;
    assert_eq!(
        row.get::<String, _>("account_id"),
        original_subject,
        "the row keeps the subject that claimed it"
    );
    assert_eq!(
        row.get::<Option<String>, _>("dotns_status").as_deref(),
        Some(DotnsStatus::Pending.as_str())
    );
    assert_eq!(
        row.get::<Option<Vec<u8>>, _>("dotns_signature"),
        Some(vec![8; 64])
    );
    assert_eq!(row.get::<Option<i64>, _>("dotns_signed_at"), Some(now));
    assert_eq!(
        row.get::<Option<String>, _>("reserved_username").as_deref(),
        Some(base.as_str())
    );
    assert_eq!(row.get::<i32, _>("dotns_attempt"), 0);
    assert_eq!(row.get::<Option<String>, _>("dotns_last_error"), None);
    assert_eq!(row.get::<Option<String>, _>("dotns_tx_hash"), None);
    assert_eq!(row.get::<Option<i64>, _>("dotns_nonce"), None);
    assert_eq!(people_status(&pool, id).await, Status::Assigned.as_str());

    // A late write for the transaction the row carried before cannot land.
    assert_eq!(
        outbox::fenced_dotns_status(
            &pool,
            &guard,
            id,
            "0xold",
            DotnsStatus::FailedTerminal,
            None,
            Some("late")
        )
        .await
        .expect("late fenced write"),
        outbox::Fenced::Moved
    );

    // The writer takes the row; a claim now leaves its transaction alone.
    assert!(
        outbox::mark_dotns_submitting(&pool, &guard, id, "0xnew", 1, SIGNING)
            .await
            .expect("submitting")
    );
    let late_claim = repair_claim(&base, "07", "0xthird-install", now + 60);
    assert_eq!(
        outbox::repair_dotns(&pool, &late_claim, &repair_candidate(), USABLE_FROM)
            .await
            .expect("in flight"),
        outbox::DotnsRepair::InLane {
            id,
            dotns_status: DotnsStatus::Submitting.as_str().to_string()
        }
    );
    let row = dotns_fields(&pool, id).await;
    assert_eq!(row.get::<Option<i64>, _>("dotns_signed_at"), Some(now));
    assert_eq!(
        row.get::<Option<String>, _>("dotns_tx_hash").as_deref(),
        Some("0xnew")
    );

    // Once reserved, the row is reported as such and left untouched.
    assert!(outbox::mark_dotns_reserved(&pool, &guard, id)
        .await
        .expect("reserved"));
    assert_eq!(
        outbox::repair_dotns(&pool, &late_claim, &repair_candidate(), USABLE_FROM)
            .await
            .expect("settled"),
        outbox::DotnsRepair::Reserved(id)
    );
    assert_eq!(
        dotns_status(&pool, id).await.as_deref(),
        Some(DotnsStatus::Reserved.as_str())
    );
    assert_eq!(
        dotns_fields(&pool, id)
            .await
            .get::<Option<String>, _>("dotns_tx_hash")
            .as_deref(),
        Some("0xnew")
    );

    // An abandoned step is refused without a write.
    sqlx::query("UPDATE username_reservations SET dotns_status = 'ABANDONED' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("abandon");
    assert!(matches!(
        outbox::repair_dotns(&pool, &late_claim, &repair_candidate(), USABLE_FROM)
            .await
            .expect("abandoned"),
        outbox::DotnsRepair::Refused(_)
    ));
    assert_eq!(
        dotns_status(&pool, id).await.as_deref(),
        Some(DotnsStatus::Abandoned.as_str())
    );

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_repair_refuses_a_row_people_has_not_assigned_and_races_to_one_row() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsrepairrace{}", letters());

    let unassigned = NewReservation {
        candidate_account_id: REPAIR_CANDIDATE.to_string(),
        ..reservation(&base, "08", true)
    };
    let id = outbox::insert(&pool, &unassigned).await.expect("insert");
    assert!(matches!(
        outbox::repair_dotns(
            &pool,
            &repair_claim(&base, "08", "0xs", 1_780_000_000),
            &repair_candidate(),
            USABLE_FROM,
        )
        .await
        .expect("unassigned"),
        outbox::DotnsRepair::Refused(_)
    ));
    assert_eq!(people_status(&pool, id).await, Status::Reserved.as_str());

    // Two claims for a label no row holds yet: one creates it, the other
    // finds it queued.
    let first = repair_claim(&base, "09", "0xa", 1_780_000_000);
    let second = repair_claim(&base, "09", "0xb", 1_780_000_001);
    let candidate = repair_candidate();
    let (a, b) = tokio::join!(
        outbox::repair_dotns(&pool, &first, &candidate, USABLE_FROM),
        outbox::repair_dotns(&pool, &second, &candidate, USABLE_FROM),
    );
    let mut outcomes = [a.expect("first"), b.expect("second")];
    outcomes.sort_by_key(|outcome| !matches!(outcome, outbox::DotnsRepair::Created(_)));
    let outbox::DotnsRepair::Created(created) = outcomes[0] else {
        panic!("one claim creates the row: {outcomes:?}");
    };
    assert_eq!(
        outcomes[1],
        outbox::DotnsRepair::InLane {
            id: created,
            dotns_status: DotnsStatus::Pending.as_str().to_string()
        }
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM username_reservations WHERE full_username = $1")
            .bind(format!("{base}.09"))
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(rows, 1);

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

/// Sets row `id`'s dotNS step and stored signing time directly, as the
/// writer would have left them.
async fn set_dotns(pool: &PgPool, id: i64, status: Option<DotnsStatus>, signed_at: i64) {
    sqlx::query(
        "UPDATE username_reservations \
         SET dotns_status = $2, dotns_signed_at = $3, \
             dotns_attempt = 2, dotns_last_error = 'earlier failure' \
         WHERE id = $1",
    )
    .bind(id)
    .bind(status.map(DotnsStatus::as_str))
    .bind(signed_at)
    .execute(pool)
    .await
    .expect("set the dotNS step");
}

/// An `ASSIGNED` row of Alice's for `base.digits`, its dotNS step `status`,
/// signed at `signed_at`.
async fn assigned_row(
    pool: &PgPool,
    base: &str,
    digits: &str,
    status: Option<DotnsStatus>,
    signed_at: i64,
) -> i64 {
    let row = NewReservation {
        candidate_account_id: REPAIR_CANDIDATE.to_string(),
        ..reservation(base, digits, true)
    };
    let id = outbox::insert(pool, &row).await.expect("insert");
    assign_on_people(pool, id).await;
    set_dotns(pool, id, status, signed_at).await;
    id
}

#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_repair_requeues_a_failed_or_absent_step() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsrepairfail{}", letters());

    for (digits, previous) in [("11", Some(DotnsStatus::FailedTerminal)), ("12", None)] {
        let id = assigned_row(&pool, &base, digits, previous, 1_750_000_000).await;
        let claim = repair_claim(&base, digits, "0xnew-install", REPAIR_NOW);
        assert_eq!(
            outbox::repair_dotns(&pool, &claim, &repair_candidate(), USABLE_FROM)
                .await
                .expect("repair"),
            outbox::DotnsRepair::Updated {
                id,
                previous: previous.map(|status| status.as_str().to_string())
            },
            "{digits}"
        );
        let row = dotns_fields(&pool, id).await;
        assert_eq!(
            row.get::<Option<String>, _>("dotns_status").as_deref(),
            Some(DotnsStatus::Pending.as_str())
        );
        assert_eq!(
            row.get::<Option<i64>, _>("dotns_signed_at"),
            Some(REPAIR_NOW)
        );
        assert_eq!(row.get::<i32, _>("dotns_attempt"), 0);
        assert_eq!(row.get::<Option<String>, _>("dotns_last_error"), None);
        assert_eq!(row.get::<String, _>("status"), Status::Assigned.as_str());
    }

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

/// A queued step is never rewritten: one whose signature leaves the repair's
/// margin is reported in lane, one whose signature leaves less is reported
/// stale, so the caller answers an error rather than success.
#[tokio::test]
#[ignore = "requires Postgres; set DEVICE_ATTESTATION_TEST_DATABASE_URL and run with --ignored"]
async fn a_repair_leaves_a_queued_step_alone_and_reports_a_stale_one() {
    let database_url = std::env::var("DEVICE_ATTESTATION_TEST_DATABASE_URL")
        .expect("DEVICE_ATTESTATION_TEST_DATABASE_URL is required");
    let _exclusive = lock_exclusive(&database_url).await;
    let pool = device_attestation::db::connect(&database_url)
        .await
        .expect("connect and migrate");
    let base = format!("dotnsrepairqueued{}", letters());

    let cases = [
        ("21", DotnsStatus::Pending, USABLE_FROM, true),
        ("22", DotnsStatus::Pending, USABLE_FROM - 1, false),
        ("23", DotnsStatus::RetryAfter, REPAIR_NOW - 60, true),
        ("24", DotnsStatus::RetryAfter, 1_750_000_000, false),
    ];
    for (digits, status, stored, fresh) in cases {
        let id = assigned_row(&pool, &base, digits, Some(status), stored).await;
        let claim = repair_claim(&base, digits, "0xnew-install", REPAIR_NOW);
        let dotns_status = status.as_str().to_string();
        let expected = if fresh {
            outbox::DotnsRepair::InLane { id, dotns_status }
        } else {
            outbox::DotnsRepair::StaleInLane { id, dotns_status }
        };
        assert_eq!(
            outbox::repair_dotns(&pool, &claim, &repair_candidate(), USABLE_FROM)
                .await
                .expect("repair"),
            expected,
            "{digits}"
        );
        let row = dotns_fields(&pool, id).await;
        assert_eq!(
            row.get::<Option<String>, _>("dotns_status").as_deref(),
            Some(status.as_str()),
            "{digits}: the step is untouched"
        );
        assert_eq!(
            row.get::<Option<i64>, _>("dotns_signed_at"),
            Some(stored),
            "{digits}: the stored signature is untouched"
        );
        assert_eq!(row.get::<i32, _>("dotns_attempt"), 2, "{digits}");
    }

    // Once the writer has expired the stale step, the same claim re-queues it.
    let stale = row_id(&pool, &format!("{base}.22")).await;
    set_dotns(&pool, stale, Some(DotnsStatus::Expired), USABLE_FROM - 1).await;
    assert_eq!(
        outbox::repair_dotns(
            &pool,
            &repair_claim(&base, "22", "0xnew-install", REPAIR_NOW),
            &repair_candidate(),
            USABLE_FROM
        )
        .await
        .expect("repair after expiry"),
        outbox::DotnsRepair::Updated {
            id: stale,
            previous: Some(DotnsStatus::Expired.as_str().to_string())
        }
    );

    sqlx::query("DELETE FROM username_reservations WHERE base = $1")
        .bind(&base)
        .execute(&pool)
        .await
        .expect("clean up");
}

async fn row_id(pool: &PgPool, full_username: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM username_reservations WHERE full_username = $1")
        .bind(full_username)
        .fetch_one(pool)
        .await
        .expect("row id")
}

/// The process id as letters, for a base the intake would accept.
fn letters() -> String {
    std::process::id()
        .to_string()
        .bytes()
        .map(|b| (b'a' + (b - b'0')) as char)
        .collect()
}
