//! One-off check of an account's stored outputs. Earlier versions stored every output the wallet could decrypt as
//! funds, including ones it cannot spend alone (see [`minotari_scanning::exclusive_spend`]). This takes those out of
//! the balance and coin selection, and rejects the incoming history entry for each. It needs the account's keys, so it
//! runs wherever they are first loaded: at scan start, daemon start, and the commands that select coins.

use std::collections::HashSet;

use log::{info, warn};
use minotari_scanning::exclusive_spend::stored_output_exclusively_spendable;
use rusqlite::{Connection, TransactionBehavior, named_params};
use serde::Deserialize;
use serde_rusqlite::from_rows;
use tari_transaction_components::{key_manager::TransactionKeyManagerInterface, transaction_components::WalletOutput};

use crate::{
    db::{self, AccountRow, NOT_EXCLUSIVE_REASON, WalletDbResult},
    models::{OutputStatus, PendingTransactionStatus, WalletEvent, WalletEventType},
    webhooks::{WebhookTriggerConfig, utils::trigger_webhook_with_balance},
};

#[derive(Deserialize)]
struct StoredOutputRow {
    id: i64,
    value: i64,
    status: String,
    locked_by_request_id: Option<String>,
    mined_in_block_height: i64,
    wallet_output_json: String,
}

fn is_checked(conn: &Connection, account_id: i64) -> WalletDbResult<bool> {
    db::is_exclusive_spend_checked(conn, account_id)
}

/// How many stored outputs the check reads at a time.
#[cfg(not(test))]
const PAGE_SIZE: i64 = 500;
#[cfg(test)]
const PAGE_SIZE: i64 = 2;

/// The next page of the account's outputs that could still be or become unspent, with ids above `after_id`, in id
/// order.
fn stored_outputs_page(conn: &Connection, account_id: i64, after_id: i64) -> WalletDbResult<Vec<StoredOutputRow>> {
    let mut stmt = conn.prepare_cached(
        r#"
        SELECT id, value, status, locked_by_request_id, mined_in_block_height, wallet_output_json
        FROM outputs
        WHERE account_id = :account_id AND status IN (:unspent, :locked, :spent_unconfirmed, :spent)
          AND deleted_at IS NULL AND id > :after_id
        ORDER BY id
        LIMIT :page_size
        "#,
    )?;
    let rows = stmt.query(named_params! {
        ":account_id": account_id,
        ":unspent": OutputStatus::Unspent.to_string(),
        ":locked": OutputStatus::Locked.to_string(),
        ":spent_unconfirmed": OutputStatus::SpentUnconfirmed.to_string(),
        ":spent": OutputStatus::Spent.to_string(),
        ":after_id": after_id,
        ":page_size": PAGE_SIZE,
    })?;
    Ok(from_rows::<StoredOutputRow>(rows).collect::<Result<Vec<_>, _>>()?)
}

/// Runs [`invalidate_not_exclusively_spendable_outputs`] for `account` unless it already ran, loading the account's
/// keys only if it has not.
pub fn check_stored_outputs(
    conn: &mut Connection,
    account: &AccountRow,
    password: &str,
    webhook_config: Option<&WebhookTriggerConfig>,
) -> WalletDbResult<usize> {
    if is_checked(conn, account.id)? {
        return Ok(0);
    }
    let key_manager = account.get_key_manager(password)?;
    invalidate_not_exclusively_spendable_outputs(conn, account.id, &key_manager, webhook_config)
}

/// Marks every output of `account_id` that this wallet cannot spend alone, and that could still be or become unspent,
/// as `INVALID`, and rejects each history entry whose received outputs are now all invalid. Each change is recorded as
/// a wallet event and sent to `webhook_config`. Returns how many outputs were marked.
///
/// Outputs the wallet has already spent are left alone, only flagged so they cannot come back. A locked one is
/// invalidated too and the still-pending send holding it is cancelled, so neither releasing nor retrying that send
/// brings it back. One locked by a send past pending that can still land is left with that send, since it may already
/// be on its way to the chain and settles by matching its inputs, but is flagged: whatever releases it invalidates it
/// instead (see `db::invalidate_revived_flagged_outputs`). The account is marked checked once the run completes.
pub fn invalidate_not_exclusively_spendable_outputs<KM: TransactionKeyManagerInterface>(
    conn: &mut Connection,
    account_id: i64,
    key_manager: &KM,
    webhook_config: Option<&WebhookTriggerConfig>,
) -> WalletDbResult<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if is_checked(&tx, account_id)? {
        return Ok(0);
    }

    let mut events = Vec::new();
    let mut invalidated = Vec::new();
    let mut left_to_sends = 0usize;
    let mut cancelled_sends = HashSet::new();
    // Rows are read a page at a time, in id order, so a large wallet's outputs are never all held in memory. A row's
    // decision only changes that row, so later pages are unaffected by earlier ones.
    let mut last_id = 0i64;
    loop {
        let rows = stored_outputs_page(&tx, account_id, last_id)?;
        let Some(last) = rows.last() else {
            break;
        };
        last_id = last.id;
        for row in rows {
            // A row that cannot be checked is left as it is rather than blocking every later scan
            let checked = serde_json::from_str::<WalletOutput>(&row.wallet_output_json)
                .map_err(|e| e.to_string())
                .and_then(|output| {
                    stored_output_exclusively_spendable(key_manager, &output)
                        .map(|result| (output, result))
                        .map_err(|e| e.to_string())
                });
            let (output, reason) = match checked {
                Ok((_, Ok(()))) => continue,
                Ok((output, Err(reason))) => (output, reason),
                Err(e) => {
                    warn!(output_id = row.id, error:% = e; "Exclusive spend check: output cannot be checked; leaving it");
                    continue;
                },
            };
            // A spent output stays as it is, but may not come back: whatever moves it back towards spendable
            // invalidates it (see `db::invalidate_revived_flagged_outputs`)
            if row.status == OutputStatus::Spent.to_string() {
                tx.execute(
                    "UPDATE outputs SET not_exclusively_spendable = 1 WHERE id = :id",
                    named_params! { ":id": row.id },
                )?;
                continue;
            }
            let lock_holder = row
                .locked_by_request_id
                .filter(|_| row.status == OutputStatus::Locked.to_string());
            if let Some(request_id) = &lock_holder
                && !cancelled_sends.contains(request_id)
            {
                // A send still pending cannot be built or retried without it, so it is cancelled
                if db::update_pending_transaction_status_if(
                    &tx,
                    request_id,
                    &PendingTransactionStatus::Pending,
                    PendingTransactionStatus::Cancelled,
                )? {
                    events.push(WalletEvent {
                        id: 0,
                        account_id,
                        event_type: WalletEventType::PendingTransactionCancelled {
                            tx_id: request_id.clone(),
                            reason: NOT_EXCLUSIVE_REASON.to_string(),
                        },
                        description: format!("Pending transaction {request_id} cancelled: {NOT_EXCLUSIVE_REASON}"),
                    });
                    cancelled_sends.insert(request_id.clone());
                } else if db::is_lock_holder_live(&tx, request_id)? {
                    warn!(
                        output_id = row.id;
                        "Exclusive spend check: output cannot be spent by this wallet alone but a send is using it; \
                         flagging it to be invalidated once the send lets it go"
                    );
                    tx.execute(
                        "UPDATE outputs SET not_exclusively_spendable = 1 WHERE id = :id",
                        named_params! { ":id": row.id },
                    )?;
                    left_to_sends = left_to_sends.saturating_add(1);
                    continue;
                } else {
                    // Nothing will ever release the lock of a send that can no longer land
                }
            }
            warn!(
                target: "audit",
                account_id = account_id,
                output_id = row.id,
                reason:% = reason;
                "Exclusive spend check: output cannot be spent by this wallet alone"
            );
            #[allow(clippy::cast_sign_loss)]
            let mined_height = row.mined_in_block_height as u64;
            #[allow(clippy::cast_sign_loss)]
            db::invalidate_output(&tx, account_id, row.id, row.value as u64, mined_height)?;
            // The closest existing event: the output is no longer part of the wallet's funds
            events.push(WalletEvent {
                id: 0,
                account_id,
                event_type: WalletEventType::OutputRolledBack {
                    hash: output.output_hash(),
                    original_block_height: mined_height,
                    rolled_back_at_height: mined_height,
                },
                description: format!(
                    "Output {} removed: {NOT_EXCLUSIVE_REASON} ({reason})",
                    output.output_hash()
                ),
            });
            invalidated.push(output.output_hash());
        }
    }

    if !invalidated.is_empty() {
        events.extend(db::reject_history_of_invalid_outputs(&tx, account_id, &invalidated)?);
    }
    for event in &mut events {
        event.id = db::insert_wallet_event(&tx, account_id, event)?;
    }

    if let Some(config) = webhook_config {
        for event in &events {
            trigger_webhook_with_balance(&tx, account_id, event.id, event, config)?;
        }
    }

    // Only after every row is checked, so a cancelled send's other invalid inputs are invalidated, not released. A
    // flagged output the release invalidates records its own events and queues their webhooks.
    for request_id in &cancelled_sends {
        db::unlock_outputs_for_request(&tx, request_id)?;
    }

    // Every output is now invalidated, flagged or fine, so the check never has to run again
    tx.execute(
        "UPDATE accounts SET exclusive_spend_checked = 1 WHERE id = :account_id",
        named_params! { ":account_id": account_id },
    )?;
    tx.commit()?;
    info!(
        account_id = account_id,
        invalidated = invalidated.len(),
        left_to_sends = left_to_sends;
        "Exclusive spend check complete"
    );
    Ok(invalidated.len())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use tari_common_types::{seeds::cipher_seed::CipherSeed, transaction::TxId, types::FixedHash};
    use tari_script::{TariScript, push_pubkey_script, script};
    use tari_transaction_components::{
        MicroMinotari,
        key_manager::{
            KeyManager,
            wallet_types::{SeedWordsWallet, WalletType},
        },
        test_helpers::{TestParams, create_wallet_output_with_data},
        transaction_components::{EncryptedData, OutputFeatures, OutputType},
    };
    use tempfile::tempdir;

    use super::*;
    use crate::{
        db::{
            create_account, get_account_by_name, get_balance, get_displayed_transaction_by_id, init_db,
            insert_balance_change, insert_displayed_transaction, unlock_outputs_for_request,
        },
        models::BalanceChange,
        transactions::displayed_transaction_processor::{
            DisplayedTransactionBuilder, TransactionDisplayStatus, TransactionOutput,
        },
    };

    /// Stores an output of `output_type` with `script` as `status`, credited in the ledger. Returns its row id and
    /// output hash.
    fn insert_credited_output(
        conn: &Connection,
        account_id: i64,
        key_manager: &KeyManager,
        output_type: OutputType,
        script: TariScript,
        value: u64,
        status: OutputStatus,
    ) -> (i64, FixedHash) {
        let features = OutputFeatures {
            output_type,
            ..Default::default()
        };
        let output = create_wallet_output_with_data(
            script,
            features,
            &TestParams::new(key_manager),
            MicroMinotari(value),
            key_manager,
        )
        .unwrap();
        conn.execute(
            r#"
            INSERT INTO outputs (
                account_id, tx_id, output_hash, mined_in_block_height, mined_in_block_hash, value,
                mined_timestamp, wallet_output_json, status, confirmed_height, confirmed_hash, is_burn, maturity,
                locked_by_request_id
            ) VALUES (:account_id, :value, :hash, 100, :hash, :value, :mined_ts, :json, :status, 100, :hash, 0, 0,
                :locked_by)
            "#,
            named_params! {
                ":account_id": account_id,
                ":hash": output.output_hash().to_vec(),
                ":value": i64::try_from(value).unwrap(),
                ":mined_ts": Utc::now(),
                ":json": serde_json::to_string(&output).unwrap(),
                ":status": status.to_string(),
                ":locked_by": (status == OutputStatus::Locked).then_some("send"),
            },
        )
        .unwrap();
        let output_id = conn.last_insert_rowid();
        insert_balance_change(
            conn,
            &BalanceChange {
                account_id,
                caused_by_output_id: Some(output_id),
                caused_by_input_id: None,
                description: "Output found in blockchain scan".to_string(),
                balance_credit: value.into(),
                balance_debit: 0.into(),
                effective_date: Utc::now().naive_utc(),
                effective_height: 100,
                claimed_recipient_address: None,
                claimed_sender_address: None,
                memo_parsed: None,
                memo_hex: None,
                claimed_fee: None,
                claimed_amount: None,
                is_reversal: false,
                reversal_of_balance_change_id: None,
                is_reversed: false,
            },
        )
        .unwrap();
        (output_id, output.output_hash())
    }

    fn status_of(conn: &Connection, output_id: i64) -> (String, bool) {
        conn.query_row(
            "SELECT status, deleted_at IS NOT NULL FROM outputs WHERE id = ?1",
            [output_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    }

    /// A history entry that received `outputs` and spent nothing, under an id not derived from them, as a console
    /// wallet migration leaves.
    fn insert_receiving_entry(conn: &Connection, account_id: i64, id: u64, outputs: &[FixedHash]) -> TxId {
        let entry = DisplayedTransactionBuilder::new()
            .account_id(account_id)
            .credits_and_debits(MicroMinotari(1), 0.into())
            .outputs(
                outputs
                    .iter()
                    .map(|hash| TransactionOutput {
                        hash: *hash,
                        amount: MicroMinotari(1),
                        status: OutputStatus::Unspent,
                        mined_in_block_height: 100,
                        mined_in_block_hash: FixedHash::zero(),
                        output_type: OutputType::Standard,
                        is_change: false,
                    })
                    .collect(),
            )
            .build(TxId::from(id))
            .unwrap();
        insert_displayed_transaction(conn, &entry).unwrap();
        entry.id
    }

    fn entry_status(conn: &Connection, id: TxId) -> TransactionDisplayStatus {
        get_displayed_transaction_by_id(conn, &id.to_string())
            .unwrap()
            .unwrap()
            .status
    }

    fn event_types(conn: &Connection, account_id: i64) -> Vec<String> {
        conn.prepare("SELECT event_type FROM events WHERE account_id = ?1 ORDER BY id")
            .unwrap()
            .query_map([account_id], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn setup() -> (
        tempfile::TempDir,
        crate::db::SqlitePool,
        crate::db::AccountRow,
        KeyManager,
    ) {
        let temp = tempdir().unwrap();
        let pool = init_db(temp.path().join("test.db")).unwrap();
        let conn = pool.get().unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "test", &wallet, "pass").unwrap();
        let account = get_account_by_name(&conn, "test").unwrap().unwrap();
        // As an account stored before the check existed, whose outputs these tests store
        conn.execute(
            "UPDATE accounts SET exclusive_spend_checked = 0 WHERE id = ?1",
            [account.id],
        )
        .unwrap();
        let key_manager = account.get_key_manager("pass").unwrap();
        (temp, pool, account, key_manager)
    }

    #[test]
    fn outputs_the_wallet_cannot_spend_alone_are_taken_out_of_the_balance_once() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let own_key = || push_pubkey_script(&key_manager.get_spend_key().pub_key);
        let nop = || script!(Nop).unwrap();
        let insert = |output_type, script, value, status| {
            insert_credited_output(&conn, account.id, &key_manager, output_type, script, value, status)
        };

        let (payment, payment_hash) = insert(OutputType::Standard, own_key(), 1_000, OutputStatus::Unspent);
        // A validator node deposit is paid one-sided to the wallet's own address
        let (deposit, _) = insert(
            OutputType::ValidatorNodeRegistration,
            own_key(),
            2_000,
            OutputStatus::Unspent,
        );
        // The sender of a Nop output knows its mask and can spend it back
        let (clawback, clawback_hash) = insert(OutputType::Standard, nop(), 50_000, OutputStatus::Unspent);
        let (_, other_clawback_hash) = insert(OutputType::Standard, nop(), 20_000, OutputStatus::Unspent);
        let (already_spent, _) = insert(OutputType::Standard, nop(), 7_000, OutputStatus::Spent);

        let all_invalid = insert_receiving_entry(&conn, account.id, 12_345, &[clawback_hash]);
        let partly_invalid = insert_receiving_entry(&conn, account.id, 67_890, &[payment_hash, other_clawback_hash]);
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(80_000));

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            2
        );
        assert_eq!(status_of(&conn, payment), ("UNSPENT".to_string(), false));
        assert_eq!(status_of(&conn, deposit), ("UNSPENT".to_string(), false));
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, already_spent), ("SPENT".to_string(), false));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(10_000));
        assert_eq!(entry_status(&conn, all_invalid), TransactionDisplayStatus::Rejected);
        assert_ne!(entry_status(&conn, partly_invalid), TransactionDisplayStatus::Rejected);
        assert_eq!(
            event_types(&conn, account.id),
            vec!["OutputRolledBack", "OutputRolledBack", "TransactionRejected"]
        );

        // It runs once per account
        insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            nop(),
            3,
            OutputStatus::Unspent,
        );
        assert_eq!(check_stored_outputs(&mut conn, &account, "pass", None).unwrap(), 0);
    }

    #[test]
    fn the_check_reads_outputs_a_page_at_a_time_and_sees_them_all() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let own_key = || push_pubkey_script(&key_manager.get_spend_key().pub_key);
        let mut clawbacks = Vec::new();
        let mut payments = Vec::new();
        // Interleaved across several pages
        // Each value is distinct: the helper derives the row's tx_id from it
        for i in 0..PAGE_SIZE.saturating_mul(2).saturating_add(1) {
            let i = u64::try_from(i).unwrap();
            let insert = |script, value| {
                insert_credited_output(
                    &conn,
                    account.id,
                    &key_manager,
                    OutputType::Standard,
                    script,
                    value,
                    OutputStatus::Unspent,
                )
                .0
            };
            clawbacks.push(insert(script!(Nop).unwrap(), 50_000 + i));
            payments.push(insert(own_key(), 1_000 + i));
        }
        let (spent, _) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            7_000,
            OutputStatus::Spent,
        );

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            clawbacks.len()
        );
        for clawback in clawbacks {
            assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        }
        for payment in &payments {
            assert_eq!(status_of(&conn, *payment), ("UNSPENT".to_string(), false));
        }
        assert!(is_flagged(&conn, spent));
        assert!(is_checked(&conn, account.id).unwrap());
    }

    #[test]
    fn coins_cannot_be_locked_until_the_stored_outputs_are_checked() {
        use crate::{
            db::insert_scanned_tip_block,
            transactions::{
                fund_locker::{ExclusiveSpendCheckPending, FundLocker},
                idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint},
            },
        };

        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        insert_scanned_tip_block(&conn, account.id, 200, &[0u8; 32]).unwrap();
        insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            push_pubkey_script(&key_manager.get_spend_key().pub_key),
            100_000,
            OutputStatus::Unspent,
        );
        let (_, clawback_hash) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            500_000,
            OutputStatus::Unspent,
        );
        let lock = |conn: &mut Connection, key: &str| {
            FundLocker::new().lock(
                conn,
                account.id,
                MicroMinotari(500),
                1,
                MicroMinotari(1),
                Some(1000),
                IdempotencyBinding::new(
                    Some(key.to_string()),
                    IdempotencyOperation::LockFunds,
                    RequestFingerprint::new(IdempotencyOperation::LockFunds),
                ),
                3600,
                0,
            )
        };

        let refused = lock(&mut conn, "before").unwrap_err();
        assert_eq!(
            refused.downcast_ref::<ExclusiveSpendCheckPending>(),
            Some(&ExclusiveSpendCheckPending { account_id: account.id })
        );
        assert!(refused.to_string().contains("Run a scan"), "{refused}");

        check_stored_outputs(&mut conn, &account, "pass", None).unwrap();
        let locked = lock(&mut conn, "after").unwrap();
        assert!(locked.utxos.iter().all(|utxo| utxo.output_hash() != clawback_hash));
    }

    #[test]
    fn a_new_account_starts_checked() {
        let temp = tempdir().unwrap();
        let pool = init_db(temp.path().join("test.db")).unwrap();
        let conn = pool.get().unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "new", &wallet, "pass").unwrap();
        let account = get_account_by_name(&conn, "new").unwrap().unwrap();
        assert!(is_checked(&conn, account.id).unwrap());
    }

    #[test]
    fn an_output_whose_live_reservation_expires_is_invalidated_and_its_webhook_queued() {
        use crate::db::{create_pending_transaction, expire_and_unlock_pending_transaction, lock_output};
        use crate::transactions::idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint};

        let (_temp, pool, account, key_manager) = setup();
        let conn = pool.get().unwrap();
        let (clawback, clawback_hash) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            50_000,
            OutputStatus::Unspent,
        );
        let entry = insert_receiving_entry(&conn, account.id, 4_242, &[clawback_hash]);
        let reservation = create_pending_transaction(
            &conn,
            "send",
            &IdempotencyBinding::new(
                Some("send".to_string()),
                IdempotencyOperation::LockFunds,
                RequestFingerprint::new(IdempotencyOperation::LockFunds),
            ),
            account.id,
            false,
            MicroMinotari(50_000),
            MicroMinotari(1),
            MicroMinotari(1),
            Utc::now() + chrono::TimeDelta::hours(1),
        )
        .unwrap();
        lock_output(&conn, clawback, &reservation, Utc::now()).unwrap();
        // Flagged while the reservation was live
        conn.execute(
            "UPDATE outputs SET not_exclusively_spendable = 1 WHERE id = ?1",
            [clawback],
        )
        .unwrap();
        assert!(crate::db::invalidate_revived_flagged_outputs(&conn).unwrap().is_empty());

        // The unlocker expires the reservation; no webhook configuration is at hand there
        assert!(expire_and_unlock_pending_transaction(&conn, &reservation).unwrap());

        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(entry_status(&conn, entry), TransactionDisplayStatus::Rejected);
        let queued: Vec<(String, String, String)> = conn
            .prepare("SELECT event_type, status, target_url FROM webhook_queue ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            queued,
            vec![
                ("OutputRolledBack".to_string(), "unaddressed".to_string(), String::new()),
                (
                    "TransactionRejected".to_string(),
                    "unaddressed".to_string(),
                    String::new()
                ),
            ]
        );

        // The worker addresses them to the configured URL
        assert_eq!(
            crate::db::address_unaddressed_webhooks(&conn, "http://localhost/hook", None).unwrap(),
            2
        );
        let due = crate::db::fetch_due_webhooks(&conn, 10).unwrap();
        assert_eq!(due.len(), 2);
        assert!(due.iter().all(|item| item.target_url == "http://localhost/hook"));
    }

    /// A clawback output credited and received by a history entry, locked by a send that was claimed for broadcast
    /// and can still land. Returns the output id, the send's request id and the history entry.
    fn clawback_held_by_a_live_send(
        conn: &Connection,
        account_id: i64,
        key_manager: &KeyManager,
    ) -> (i64, String, TxId) {
        use crate::db::{
            create_completed_transaction, create_pending_transaction, lock_output, update_pending_transaction_status,
        };
        use crate::transactions::idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint};

        let (clawback, clawback_hash) = insert_credited_output(
            conn,
            account_id,
            key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            50_000,
            OutputStatus::Unspent,
        );
        let entry = insert_receiving_entry(conn, account_id, 12_345, &[clawback_hash]);
        let binding = IdempotencyBinding::new(
            Some("send".to_string()),
            IdempotencyOperation::LockFunds,
            RequestFingerprint::new(IdempotencyOperation::LockFunds),
        );
        let reservation = create_pending_transaction(
            conn,
            "send",
            &binding,
            account_id,
            false,
            MicroMinotari(50_000),
            MicroMinotari(1),
            MicroMinotari(1),
            Utc::now() + chrono::TimeDelta::hours(1),
        )
        .unwrap();
        lock_output(conn, clawback, &reservation, Utc::now()).unwrap();
        // The send was claimed for broadcast and settles by matching its input
        update_pending_transaction_status(conn, &reservation, PendingTransactionStatus::Completed).unwrap();
        create_completed_transaction(conn, account_id, &reservation, &[1u8; 32], &[], None, TxId::from(7u64)).unwrap();
        (clawback, reservation, entry)
    }

    fn is_flagged(conn: &Connection, output_id: i64) -> bool {
        conn.query_row(
            "SELECT not_exclusively_spendable FROM outputs WHERE id = ?1",
            [output_id],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn queued_webhooks(conn: &Connection) -> Vec<String> {
        conn.prepare("SELECT event_type FROM webhook_queue ORDER BY id")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn an_output_a_live_send_is_using_is_flagged_and_invalidated_once_released() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, reservation, entry) = clawback_held_by_a_live_send(&conn, account.id, &key_manager);

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            0
        );
        // Left with the send, flagged, and the account is done with
        assert_eq!(status_of(&conn, clawback), ("LOCKED".to_string(), false));
        assert!(is_flagged(&conn, clawback));
        assert!(is_checked(&conn, account.id).unwrap());
        assert_ne!(entry_status(&conn, entry), TransactionDisplayStatus::Rejected);
        // Nothing else takes it from the live send
        assert!(crate::db::invalidate_revived_flagged_outputs(&conn).unwrap().is_empty());
        assert_eq!(status_of(&conn, clawback), ("LOCKED".to_string(), false));

        // Once the send lets it go it is invalidated, not handed back, and its history entry rejected
        let events = unlock_outputs_for_request(&conn, &reservation).unwrap();
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(0));
        assert_eq!(entry_status(&conn, entry), TransactionDisplayStatus::Rejected);
        let returned: Vec<String> = events.iter().map(|e| e.event_type.to_key_string()).collect();
        assert_eq!(returned.len(), 2);
        assert!(events.iter().all(|e| e.id > 0), "the events are recorded");
        assert_eq!(
            event_types(&conn, account.id),
            vec!["OutputRolledBack", "TransactionRejected"]
        );
    }

    #[test]
    fn a_flagged_output_whose_dead_lock_is_cleared_is_invalidated() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, reservation, _) = clawback_held_by_a_live_send(&conn, account.id, &key_manager);
        invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap();
        assert_eq!(status_of(&conn, clawback), ("LOCKED".to_string(), false));

        // The send can no longer land, but its lock was not released
        conn.execute(
            "UPDATE completed_transactions SET status = 'rejected' WHERE pending_tx_id = ?1",
            [&reservation],
        )
        .unwrap();
        assert!(!crate::db::is_lock_holder_live(&conn, &reservation).unwrap());
        let (cleared, events) = crate::db::clear_dead_lock(&conn, clawback).unwrap();
        assert!(cleared);
        assert_eq!(events.len(), 2);
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
    }

    #[test]
    fn a_flagged_output_a_pending_send_relocked_is_invalidated_and_sent_to_the_webhook() {
        use crate::db::{create_pending_transaction, lock_output};
        use crate::transactions::idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint};

        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let config = WebhookTriggerConfig {
            url: "http://localhost/hook".to_string(),
            send_only_event_types: None,
        };
        // A flagged spent output a still-pending send relocked after a reorg, and an invalid output of the same send;
        // the account is checked again
        let (spent, _) = flagged_spent_clawback(&mut conn, account.id, &key_manager);
        conn.execute(
            "UPDATE accounts SET exclusive_spend_checked = 0 WHERE id = ?1",
            [account.id],
        )
        .unwrap();
        let (clawback, _) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            20_000,
            OutputStatus::Unspent,
        );
        let binding = IdempotencyBinding::new(
            Some("send".to_string()),
            IdempotencyOperation::LockFunds,
            RequestFingerprint::new(IdempotencyOperation::LockFunds),
        );
        let reservation = create_pending_transaction(
            &conn,
            "send",
            &binding,
            account.id,
            false,
            MicroMinotari(70_000),
            MicroMinotari(1),
            MicroMinotari(1),
            Utc::now() + chrono::TimeDelta::hours(1),
        )
        .unwrap();
        lock_output(&conn, clawback, &reservation, Utc::now()).unwrap();
        conn.execute(
            "UPDATE outputs SET status = 'LOCKED', locked_by_request_id = ?1 WHERE id = ?2",
            rusqlite::params![reservation, spent],
        )
        .unwrap();

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, Some(&config)).unwrap(),
            2
        );
        assert_eq!(status_of(&conn, spent), ("INVALID".to_string(), true));
        assert_eq!(
            queued_webhooks(&conn),
            vec!["PendingTransactionCancelled", "OutputRolledBack", "OutputRolledBack"]
        );
    }

    #[test]
    fn a_send_holding_an_invalid_output_is_cancelled_and_never_hands_it_back() {
        use crate::{
            db::{create_pending_transaction, fetch_outputs_by_lock_request_id, insert_scanned_tip_block, lock_output},
            transactions::{
                fund_locker::FundLocker,
                idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint},
            },
        };

        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        insert_scanned_tip_block(&conn, account.id, 200, &[0u8; 32]).unwrap();
        let own_key = push_pubkey_script(&key_manager.get_spend_key().pub_key);
        let insert = |script, value| {
            insert_credited_output(
                &conn,
                account.id,
                &key_manager,
                OutputType::Standard,
                script,
                value,
                OutputStatus::Unspent,
            )
        };
        let (payment, _) = insert(own_key, 1_000);
        let (clawback, clawback_hash) = insert(script!(Nop).unwrap(), 50_000);
        let (other_clawback, other_clawback_hash) = insert(script!(Nop).unwrap(), 20_000);

        // A send that reserved both
        let binding = |key: &str| {
            IdempotencyBinding::new(
                Some(key.to_string()),
                IdempotencyOperation::LockFunds,
                RequestFingerprint::new(IdempotencyOperation::LockFunds),
            )
        };
        let expires_at = Utc::now() + chrono::TimeDelta::hours(1);
        let reservation = create_pending_transaction(
            &conn,
            "send",
            &binding("send"),
            account.id,
            false,
            MicroMinotari(71_000),
            MicroMinotari(1),
            MicroMinotari(1),
            expires_at,
        )
        .unwrap();
        for output_id in [payment, clawback, other_clawback] {
            lock_output(&conn, output_id, &reservation, Utc::now()).unwrap();
        }

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            2
        );
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, other_clawback), ("INVALID".to_string(), true));
        assert!(is_checked(&conn, account.id).unwrap());
        assert_eq!(
            event_types(&conn, account.id),
            vec!["PendingTransactionCancelled", "OutputRolledBack", "OutputRolledBack"]
        );
        let reservation_status: String = conn
            .query_row(
                "SELECT status FROM pending_transactions WHERE id = ?1",
                [&reservation],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reservation_status, PendingTransactionStatus::Cancelled.to_string());
        assert_eq!(status_of(&conn, payment), ("UNSPENT".to_string(), false));
        assert!(
            fetch_outputs_by_lock_request_id(&conn, &reservation)
                .unwrap()
                .is_empty()
        );

        // Retrying the send is refused, and a new send never selects the clawback output
        let lock = |conn: &mut Connection, key: &str| {
            FundLocker::new().lock(
                conn,
                account.id,
                MicroMinotari(500),
                1,
                MicroMinotari(1),
                Some(1000),
                binding(key),
                3600,
                0,
            )
        };
        let retry = lock(&mut conn, "send").unwrap_err().to_string();
        assert!(retry.contains("no longer active"), "{retry}");
        let locked = lock(&mut conn, "another send").unwrap();
        assert!(
            locked
                .utxos
                .iter()
                .all(|utxo| utxo.output_hash() != clawback_hash && utxo.output_hash() != other_clawback_hash)
        );
    }

    #[test]
    fn an_output_held_by_a_send_that_can_no_longer_land_is_invalidated() {
        use crate::db::{create_pending_transaction, lock_output, update_pending_transaction_status};
        use crate::transactions::idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint};

        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, _) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            50_000,
            OutputStatus::Unspent,
        );
        let binding = IdempotencyBinding::new(
            Some("send".to_string()),
            IdempotencyOperation::LockFunds,
            RequestFingerprint::new(IdempotencyOperation::LockFunds),
        );
        let reservation = create_pending_transaction(
            &conn,
            "send",
            &binding,
            account.id,
            false,
            MicroMinotari(50_000),
            MicroMinotari(1),
            MicroMinotari(1),
            Utc::now() + chrono::TimeDelta::hours(1),
        )
        .unwrap();
        lock_output(&conn, clawback, &reservation, Utc::now()).unwrap();
        // The reservation expired without its lock being released
        update_pending_transaction_status(&conn, &reservation, PendingTransactionStatus::Expired).unwrap();

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            1
        );
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert!(is_checked(&conn, account.id).unwrap());
    }

    #[test]
    fn a_received_burn_without_a_credit_is_invalidated_without_a_debit() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (payment, _) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Standard,
            push_pubkey_script(&key_manager.get_spend_key().pub_key),
            1_000,
            OutputStatus::Unspent,
        );
        let (burn, _) = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            OutputType::Burn,
            push_pubkey_script(&key_manager.get_spend_key().pub_key),
            5_000,
            OutputStatus::Unspent,
        );
        // Received from someone else: its encrypted data does not open with the wallet's view key. A burn never
        // credits the balance.
        let json: String = conn
            .query_row("SELECT wallet_output_json FROM outputs WHERE id = ?1", [burn], |row| {
                row.get(0)
            })
            .unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&json).unwrap();
        *json.get_mut("encrypted_data").unwrap() = serde_json::to_value(EncryptedData::default()).unwrap();
        conn.execute(
            "UPDATE outputs SET is_burn = 1, wallet_output_json = ?1 WHERE id = ?2",
            rusqlite::params![json.to_string(), burn],
        )
        .unwrap();
        conn.execute("DELETE FROM balance_changes WHERE caused_by_output_id = ?1", [burn])
            .unwrap();
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(1_000));

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager, None).unwrap(),
            1
        );
        assert_eq!(status_of(&conn, burn), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, payment), ("UNSPENT".to_string(), false));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(1_000));
    }

    /// A spent Nop output with its credit and the spend's debit, flagged by the cleanup. Returns its id and hash.
    fn flagged_spent_clawback(conn: &mut Connection, account_id: i64, key_manager: &KeyManager) -> (i64, FixedHash) {
        let (clawback, hash) = insert_credited_output(
            conn,
            account_id,
            key_manager,
            OutputType::Standard,
            script!(Nop).unwrap(),
            50_000,
            OutputStatus::Spent,
        );
        let input_id = crate::db::insert_input(conn, account_id, clawback, 150, &[2u8; 32], 1_700_000_000).unwrap();
        insert_balance_change(
            conn,
            &BalanceChange {
                account_id,
                caused_by_output_id: None,
                caused_by_input_id: Some(input_id),
                description: "Output spent".to_string(),
                balance_credit: 0.into(),
                balance_debit: 50_000.into(),
                effective_date: Utc::now().naive_utc(),
                effective_height: 150,
                claimed_recipient_address: None,
                claimed_sender_address: None,
                memo_parsed: None,
                memo_hex: None,
                claimed_fee: None,
                claimed_amount: None,
                is_reversal: false,
                reversal_of_balance_change_id: None,
                is_reversed: false,
            },
        )
        .unwrap();
        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(conn, account_id, key_manager, None).unwrap(),
            0
        );
        assert_eq!(status_of(conn, clawback), ("SPENT".to_string(), false));
        (clawback, hash)
    }

    #[test]
    fn a_flagged_spent_output_a_reorg_unspends_is_invalidated_not_revived() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, _) = flagged_spent_clawback(&mut conn, account.id, &key_manager);
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(0));

        // A reorg removes the spend. The output is not left for the node to report unspent, which would make it
        // spendable again.
        crate::db::soft_delete_inputs_from_height(&conn, account.id, 150).unwrap();
        crate::db::unsettle_spent_outputs_without_input(&conn, account.id).unwrap();
        for only_unsettled_by_reorg in [true, false] {
            assert!(
                crate::db::get_unresolved_spent_unconfirmed_outputs(&conn, account.id, only_unsettled_by_reorg)
                    .unwrap()
                    .is_empty()
            );
        }

        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(0));
        assert_eq!(event_types(&conn, account.id), vec!["OutputRolledBack"]);
    }

    #[test]
    fn the_guard_rejects_a_history_entry_whose_outputs_are_all_invalid_and_returns_its_events() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, hash) = flagged_spent_clawback(&mut conn, account.id, &key_manager);
        let all_invalid = insert_receiving_entry(&conn, account.id, 111, &[hash]);

        crate::db::soft_delete_inputs_from_height(&conn, account.id, 150).unwrap();
        let (_, events) = crate::db::unsettle_spent_outputs_without_input(&conn, account.id).unwrap();

        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(entry_status(&conn, all_invalid), TransactionDisplayStatus::Rejected);
        assert!(matches!(
            events.as_slice(),
            [
                WalletEvent { event_type: WalletEventType::OutputRolledBack { .. }, id: first, .. },
                WalletEvent { event_type: WalletEventType::TransactionRejected { tx_id, .. }, id: second, .. },
            ] if *first > 0 && *second > 0 && *tx_id == all_invalid
        ));
        assert_eq!(
            event_types(&conn, account.id),
            vec!["OutputRolledBack", "TransactionRejected"]
        );
    }

    #[test]
    fn a_flagged_spent_output_a_revived_send_relocks_is_invalidated_not_released() {
        let (_temp, pool, account, key_manager) = setup();
        let mut conn = pool.get().unwrap();
        let (clawback, hash) = flagged_spent_clawback(&mut conn, account.id, &key_manager);

        crate::db::soft_delete_inputs_from_height(&conn, account.id, 150).unwrap();
        crate::db::relock_inputs_for_revived_send(&conn, account.id, "send", &[hash]).unwrap();
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        // The send is rejected later and its inputs released
        unlock_outputs_for_request(&conn, "send").unwrap();
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(0));
    }
}
