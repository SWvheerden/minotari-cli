//! One-off check of each account's sends marked mined. Earlier versions also marked a send mined on the base node's
//! word; only the wallet's scan may, when it sees the send in a block (see `BlockProcessor::match_sends`). Every send
//! marked mined without the scan's evidence goes back to `Broadcast`, so the scan and monitor settle it again and it
//! can be abandoned. It needs no keys, so it runs whenever the database is opened.

use log::{trace, warn};
use rusqlite::{Connection, TransactionBehavior, named_params};
use tari_transaction_components::transaction_components::Transaction;

use crate::{
    db::{self, CompletedTransaction, CompletedTransactionStatus, WalletDbError, WalletDbResult},
    models::{WalletEvent, WalletEventType},
};

/// Runs [`check_account`] for every account not yet checked.
pub fn check_mined_sends(conn: &mut Connection) -> WalletDbResult<()> {
    let account_ids = conn
        .prepare("SELECT id FROM accounts WHERE mined_evidence_checked = 0")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<i64>, _>>()?;
    for account_id in account_ids {
        match check_account(conn, account_id) {
            // Left unchecked, so it is tried again on the next open
            Err(e) if is_unreadable_data(&e) => warn!(
                target: "audit",
                account_id = account_id,
                error:% = e;
                "Mined evidence check: account's sends cannot be read; leaving them"
            ),
            Err(e) => return Err(e),
            Ok(_) => {},
        }
    }
    Ok(())
}

/// Whether `e` comes from a stored value that cannot be decoded. Only these are skipped: any other error may have
/// ended the transaction or be passing, and skipping it could leave a send unchecked for good.
fn is_unreadable_data(e: &WalletDbError) -> bool {
    matches!(
        e,
        WalletDbError::Decoding(_)
            | WalletDbError::SerdeJson(_)
            | WalletDbError::Rusqlite(
                rusqlite::Error::InvalidColumnType(..)
                    | rusqlite::Error::FromSqlConversionFailure(..)
                    | rusqlite::Error::IntegralValueOutOfRange(..)
                    | rusqlite::Error::Utf8Error(..)
                    // What `map_row` returns for an unknown status
                    | rusqlite::Error::ExecuteReturnedResults
            )
    )
}

/// Puts every send of `account_id` marked mined that the scan has no evidence for back to `Broadcast`, with a
/// `TransactionReorged` event each, and marks the account checked. Returns how many were reset.
fn check_account(conn: &mut Connection, account_id: i64) -> WalletDbResult<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Setting the flag first also tells whether another process got here already
    if tx.execute(
        "UPDATE accounts SET mined_evidence_checked = 1 WHERE id = :account_id AND mined_evidence_checked = 0",
        named_params! { ":account_id": account_id },
    )? == 0
    {
        return Ok(0);
    }

    let mut sends =
        db::get_completed_transactions_by_status(&tx, account_id, CompletedTransactionStatus::MinedUnconfirmed)?;
    sends.extend(db::get_completed_transactions_by_status(
        &tx,
        account_id,
        CompletedTransactionStatus::MinedConfirmed,
    )?);

    let mut reset = 0usize;
    for send in sends {
        match has_scanned_evidence(&tx, &send) {
            Ok(Some(true)) => continue,
            Ok(Some(false)) => {},
            Ok(None) => {
                warn!(
                    target: "audit",
                    account_id = account_id;
                    "Mined evidence check: stored transaction cannot be decoded; leaving it"
                );
                continue;
            },
            Err(e) if is_unreadable_data(&e) => {
                warn!(
                    target: "audit",
                    account_id = account_id,
                    error:% = e;
                    "Mined evidence check: send cannot be checked; leaving it"
                );
                continue;
            },
            Err(e) => return Err(e),
        }
        if !db::reset_mined_completed_transaction_to_broadcast(&tx, send.id)? {
            continue;
        }
        #[allow(clippy::cast_sign_loss)]
        let original_mined_height = send.mined_height.unwrap_or_default() as u64;
        let event = WalletEvent {
            id: 0,
            account_id,
            event_type: WalletEventType::TransactionReorged {
                tx_id: send.id,
                original_mined_height,
            },
            description: format!(
                "Transaction {} is no longer treated as mined: the wallet's scan has no record of it in block {}",
                send.id, original_mined_height
            ),
        };
        db::insert_wallet_event(&tx, account_id, &event)?;
        trace!(
            target: "audit",
            id = send.id.to_string().as_str();
            "Mined evidence check: transaction reset to broadcast"
        );
        reset = reset.saturating_add(1);
    }
    tx.commit()?;

    if reset > 0 {
        warn!(
            target: "audit",
            account_id = account_id,
            reset = reset;
            "Mined evidence check: sends marked mined without the scan seeing them reset to broadcast"
        );
    }
    Ok(reset)
}

/// Whether the scan recorded `send` in the block it is marked mined in, by the rules `match_sends` uses: its change
/// output mined there or, for a send without a change row, every input spent there. `None` when a send without a
/// change row cannot be decoded.
fn has_scanned_evidence(conn: &Connection, send: &CompletedTransaction) -> WalletDbResult<Option<bool>> {
    let (Some(height), Some(block_hash)) = (send.mined_height, &send.mined_block_hash) else {
        return Ok(Some(false));
    };
    #[allow(clippy::cast_sign_loss)]
    let height = height as u64;
    if let Some(change) = db::get_change_output_hash_for_request(conn, &send.pending_tx_id)? {
        return Ok(Some(
            db::get_output_hashes_mined_in_block(conn, send.account_id, height, block_hash)?.contains(&change),
        ));
    }
    let Ok(transaction) = serde_json::from_slice::<Transaction>(&send.serialized_transaction) else {
        return Ok(None);
    };
    let inputs = transaction.body().inputs();
    if inputs.is_empty() {
        return Ok(Some(false));
    }
    for input in inputs {
        if db::get_output_spend(conn, send.account_id, &send.pending_tx_id, &input.output_hash())?
            != Some((height, block_hash.clone()))
        {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use tari_common_types::{seeds::cipher_seed::CipherSeed, transaction::TxId, types::FixedHash};
    use tari_transaction_components::{
        MicroMinotari,
        key_manager::wallet_types::{SeedWordsWallet, WalletType},
    };

    use super::*;
    use crate::{
        db::{create_account, get_account_by_name, init_db},
        scan::block_processor::tests::{
            TestSend, TestWallet, block, completed, input_statuses, process, processor, record_send,
            stored_event_types, test_wallet,
        },
        transactions::{
            abandon::abandon_send,
            idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint},
        },
    };

    const FORGED_HASH: [u8; 32] = [8u8; 32];

    fn mark_mined(conn: &Connection, tx_id: TxId, height: i64, block_hash: &[u8]) {
        db::mark_completed_transaction_as_mined_unconfirmed(conn, tx_id, height, block_hash).expect("mined");
    }

    fn mark_confirmed(conn: &Connection, tx_id: TxId, height: i64, block_hash: &[u8]) {
        mark_mined(conn, tx_id, height, block_hash);
        db::mark_completed_transaction_as_confirmed(conn, tx_id, height + 3, "payref".to_string()).expect("confirmed");
    }

    /// Records a send and has the scan see its inputs spent and its change mined in a block at `height`.
    fn scanned_send(
        wallet: &TestWallet,
        conn: &Connection,
        id: u64,
        inputs: &[u8],
        change: Option<u8>,
        height: u64,
    ) -> (TestSend, FixedHash) {
        let send = record_send(wallet, conn, id, inputs, change);
        let mined = block(height, send.change.iter().cloned().collect(), send.input_hashes.clone());
        process(
            &mut processor(wallet, true),
            conn,
            wallet.account_id,
            std::slice::from_ref(&mined),
        );
        assert_eq!(
            completed(conn, send.tx_id).status,
            CompletedTransactionStatus::MinedUnconfirmed
        );
        (send, mined.block_hash)
    }

    fn displayed_json(conn: &Connection, tx_id: TxId) -> serde_json::Value {
        let displayed = db::get_displayed_transaction_by_id(conn, &tx_id.to_string())
            .expect("query")
            .expect("displayed");
        serde_json::to_value(displayed).expect("json")
    }

    /// Runs the check on an account as one created before it existed: a new account is created checked.
    fn unchecked_then_check(conn: &mut Connection, account_id: i64) -> WalletDbResult<usize> {
        conn.execute(
            "UPDATE accounts SET mined_evidence_checked = 0 WHERE id = :id",
            named_params! { ":id": account_id },
        )?;
        check_account(conn, account_id)
    }

    #[test]
    fn a_send_confirmed_on_the_nodes_word_alone_is_reset_and_can_be_abandoned() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        let send = record_send(&wallet, &conn, 1, &[1, 2], Some(3));
        mark_confirmed(&conn, send.tx_id, 1, &FORGED_HASH);
        let displayed_before = displayed_json(&conn, send.tx_id);

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 1);

        let reset = completed(&conn, send.tx_id);
        assert_eq!(reset.status, CompletedTransactionStatus::Broadcast);
        assert_eq!(reset.mined_height, None);
        assert_eq!(reset.mined_block_hash, None);
        assert_eq!(reset.confirmation_height, None);
        assert_eq!(reset.sent_payref, None);
        assert_eq!(reset.broadcast_attempts, 0);
        assert!(stored_event_types(&conn, wallet.account_id).contains(&"TransactionReorged".to_string()));
        assert_eq!(input_statuses(&conn, &send), vec!["LOCKED", "LOCKED"]);
        assert_eq!(displayed_json(&conn, send.tx_id), displayed_before);

        abandon_send(&mut conn, wallet.account_id, send.tx_id, true, false, None).expect("abandoned");
        assert_eq!(input_statuses(&conn, &send), vec!["UNSPENT", "UNSPENT"]);
    }

    #[test]
    fn sends_the_scan_saw_in_their_block_are_kept() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        // Change mined and inputs spent in the block, then confirmed.
        let (full, full_hash) = scanned_send(&wallet, &conn, 1, &[1, 2], Some(3), 50);
        db::mark_completed_transaction_as_confirmed(&conn, full.tx_id, 53, "payref".to_string()).expect("confirmed");
        // Settled by its change alone: the inputs were never recorded spent.
        let by_change = record_send(&wallet, &conn, 2, &[4], Some(5));
        let change_block = block(60, vec![by_change.change.clone().unwrap()], Vec::new());
        process(
            &mut processor(&wallet, false),
            &conn,
            wallet.account_id,
            std::slice::from_ref(&change_block),
        );
        mark_mined(&conn, by_change.tx_id, 60, change_block.block_hash.as_slice());
        // Legacy send without a change row, all inputs spent in the block.
        let (legacy, legacy_hash) = scanned_send(&wallet, &conn, 3, &[6, 7], None, 70);

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 0);

        let kept = completed(&conn, full.tx_id);
        assert_eq!(kept.status, CompletedTransactionStatus::MinedConfirmed);
        assert_eq!(kept.mined_block_hash, Some(full_hash.to_vec()));
        assert!(kept.sent_payref.is_some());
        assert_eq!(
            completed(&conn, by_change.tx_id).status,
            CompletedTransactionStatus::MinedUnconfirmed
        );
        let kept = completed(&conn, legacy.tx_id);
        assert_eq!(kept.status, CompletedTransactionStatus::MinedUnconfirmed);
        assert_eq!(kept.mined_block_hash, Some(legacy_hash.to_vec()));
        assert!(!stored_event_types(&conn, wallet.account_id).contains(&"TransactionReorged".to_string()));
    }

    #[test]
    fn a_send_marked_mined_in_another_block_than_the_scan_saw_is_reset_and_settled_again() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        let (send, scanned_hash) = scanned_send(&wallet, &conn, 1, &[1, 2], Some(3), 50);
        conn.execute(
            "UPDATE completed_transactions SET mined_block_hash = :hash",
            named_params! { ":hash": FORGED_HASH.to_vec() },
        )
        .expect("other block");

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 1);
        assert_eq!(
            completed(&conn, send.tx_id).status,
            CompletedTransactionStatus::Broadcast
        );

        processor(&wallet, true)
            .settle_sends_in_passed_blocks(&conn, wallet.account_id, 51)
            .expect("settle");
        let settled = completed(&conn, send.tx_id);
        assert_eq!(settled.status, CompletedTransactionStatus::MinedUnconfirmed);
        assert_eq!(settled.mined_height, Some(50));
        assert_eq!(settled.mined_block_hash, Some(scanned_hash.to_vec()));
    }

    #[test]
    fn a_legacy_send_missing_an_input_spend_or_without_a_block_hash_is_reset() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        // Legacy send with only one of its two inputs recorded spent in the block.
        let partial = record_send(&wallet, &conn, 1, &[1, 2], None);
        let partial_block = block(50, Vec::new(), vec![partial.input_hashes[0]]);
        process(
            &mut processor(&wallet, false),
            &conn,
            wallet.account_id,
            std::slice::from_ref(&partial_block),
        );
        mark_mined(&conn, partial.tx_id, 50, partial_block.block_hash.as_slice());
        // Marked mined without a block hash.
        let no_hash = record_send(&wallet, &conn, 2, &[3], Some(4));
        mark_mined(&conn, no_hash.tx_id, 60, &FORGED_HASH);
        conn.execute(
            "UPDATE completed_transactions SET mined_block_hash = NULL WHERE id = :id",
            named_params! { ":id": no_hash.tx_id.as_i64_wrapped() },
        )
        .expect("no hash");

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 2);
        assert_eq!(
            completed(&conn, partial.tx_id).status,
            CompletedTransactionStatus::Broadcast
        );
        assert_eq!(
            completed(&conn, no_hash.tx_id).status,
            CompletedTransactionStatus::Broadcast
        );
    }

    #[test]
    fn an_undecodable_legacy_send_is_left_as_it_is() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        let send = record_send(&wallet, &conn, 1, &[1], None);
        mark_confirmed(&conn, send.tx_id, 1, &FORGED_HASH);
        conn.execute("UPDATE completed_transactions SET serialized_transaction = x'00ff'", [])
            .expect("corrupt");

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 0);
        assert_eq!(
            completed(&conn, send.tx_id).status,
            CompletedTransactionStatus::MinedConfirmed
        );
    }

    #[test]
    fn a_send_whose_change_row_cannot_be_read_is_left_and_the_others_are_still_checked() {
        let wallet = test_wallet();
        let mut conn = wallet.pool.get().expect("conn");
        let corrupt = record_send(&wallet, &conn, 1, &[1], Some(2));
        mark_confirmed(&conn, corrupt.tx_id, 1, &FORGED_HASH);
        conn.execute(
            "UPDATE outputs SET output_hash = x'0102' WHERE created_by_request_id = :req",
            named_params! { ":req": corrupt.request_id },
        )
        .expect("corrupt change hash");
        let forged = record_send(&wallet, &conn, 2, &[3], Some(4));
        mark_confirmed(&conn, forged.tx_id, 1, &FORGED_HASH);

        assert_eq!(unchecked_then_check(&mut conn, wallet.account_id).expect("check"), 1);

        assert_eq!(
            completed(&conn, corrupt.tx_id).status,
            CompletedTransactionStatus::MinedConfirmed
        );
        assert_eq!(
            completed(&conn, forged.tx_id).status,
            CompletedTransactionStatus::Broadcast
        );
        let checked: i64 = conn
            .query_row(
                "SELECT mined_evidence_checked FROM accounts WHERE id = :id",
                named_params! { ":id": wallet.account_id },
                |row| row.get(0),
            )
            .expect("flag");
        assert_eq!(checked, 1);
    }

    #[test]
    fn an_account_whose_mined_sends_cannot_be_read_is_left_unchecked_and_the_others_are_checked() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pool = init_db(dir.path().join("unreadable.db")).expect("init db");
        let mut conn = pool.get().expect("conn");
        let mut sends = Vec::new();
        for (n, name) in ["not_a_date", "not_utf8", "fine"].into_iter().enumerate() {
            let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
            create_account(&conn, name, &wallet, "password").unwrap();
            let account_id = get_account_by_name(&conn, name).unwrap().unwrap().id;
            sends.push((account_id, forged_send(&conn, account_id, n as u64 + 1)));
        }
        conn.execute("UPDATE accounts SET mined_evidence_checked = 0", [])
            .expect("unchecked");
        conn.execute(
            "UPDATE completed_transactions SET created_at = 'garbage' WHERE id = :id",
            named_params! { ":id": sends[0].1.as_i64_wrapped() },
        )
        .expect("not a date");
        conn.execute(
            "UPDATE completed_transactions SET created_at = CAST(x'ff' AS TEXT) WHERE id = :id",
            named_params! { ":id": sends[1].1.as_i64_wrapped() },
        )
        .expect("not utf-8");

        check_mined_sends(&mut conn).expect("check");

        let flag = |account_id: i64| -> i64 {
            conn.query_row(
                "SELECT mined_evidence_checked FROM accounts WHERE id = :id",
                named_params! { ":id": account_id },
                |row| row.get(0),
            )
            .expect("flag")
        };
        assert_eq!(flag(sends[0].0), 0);
        assert_eq!(flag(sends[1].0), 0);
        assert_eq!(flag(sends[2].0), 1);
        assert_eq!(status(&conn, sends[2].1), CompletedTransactionStatus::Broadcast);
    }

    /// Records a forged mined send without inputs or change in `account_id`.
    fn forged_send(conn: &Connection, account_id: i64, id: u64) -> TxId {
        let transaction = Transaction::new(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Default::default(),
            Default::default(),
        );
        let binding = IdempotencyBinding::new(
            Some(format!("send-{id}")),
            IdempotencyOperation::SendTransaction,
            RequestFingerprint::new(IdempotencyOperation::SendTransaction),
        );
        let request_id = db::create_pending_transaction(
            conn,
            &format!("send-{id}"),
            &binding,
            account_id,
            true,
            MicroMinotari(0),
            MicroMinotari(0),
            MicroMinotari(0),
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .expect("pending transaction");
        let tx_id = TxId::from(id);
        db::create_completed_transaction(
            conn,
            account_id,
            &request_id,
            &[],
            &serde_json::to_vec(&transaction).expect("serialize"),
            None,
            tx_id,
        )
        .expect("completed");
        mark_confirmed(conn, tx_id, 1, &FORGED_HASH);
        tx_id
    }

    fn status(conn: &Connection, tx_id: TxId) -> CompletedTransactionStatus {
        db::get_completed_transaction_by_id(conn, tx_id)
            .expect("query")
            .expect("exists")
            .status
    }

    #[test]
    fn each_account_is_checked_once_when_the_database_is_opened() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("accounts.db");
        let pool = init_db(path.clone()).expect("init db");
        let conn = pool.get().expect("conn");
        let mut sends = Vec::new();
        for (n, name) in ["first", "second", "third"].into_iter().enumerate() {
            let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
            create_account(&conn, name, &wallet, "password").unwrap();
            let account_id = get_account_by_name(&conn, name).unwrap().unwrap().id;
            sends.push((account_id, forged_send(&conn, account_id, n as u64 + 1)));
        }
        // The second and third accounts are still to be checked; the first one's row is not looked at.
        conn.execute(
            "UPDATE accounts SET mined_evidence_checked = 0 WHERE id IN (:second, :third)",
            named_params! { ":second": sends[1].0, ":third": sends[2].0 },
        )
        .expect("flag");
        drop(conn);
        drop(pool);

        let pool = init_db(path.clone()).expect("reopen");
        let conn = pool.get().expect("conn");
        assert_eq!(status(&conn, sends[0].1), CompletedTransactionStatus::MinedConfirmed);
        for (account_id, tx_id) in &sends[1..] {
            assert_eq!(status(&conn, *tx_id), CompletedTransactionStatus::Broadcast);
            let events = db::get_events_by_account_id(&conn, *account_id, 10, 0).expect("events");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_type, "TransactionReorged");
        }

        // Forged again after the check: a later open leaves it alone.
        mark_confirmed(&conn, sends[1].1, 1, &FORGED_HASH);
        drop(conn);
        drop(pool);
        let pool = init_db(path).expect("reopen");
        let conn = pool.get().expect("conn");
        assert_eq!(status(&conn, sends[1].1), CompletedTransactionStatus::MinedConfirmed);
    }
}
