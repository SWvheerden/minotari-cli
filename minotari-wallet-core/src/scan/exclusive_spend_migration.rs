//! One-off check of an account's stored outputs. Earlier versions stored every output the wallet could decrypt as
//! funds, including ones it cannot spend alone (see [`minotari_scanning::exclusive_spend`]). This takes those out of
//! the balance and coin selection, and rejects the incoming history entry for each. It needs the account's keys, so it
//! runs wherever they are first loaded: at scan start, daemon start, and the commands that select coins.

use log::{info, warn};
use minotari_scanning::exclusive_spend::stored_output_exclusively_spendable;
use rusqlite::{Connection, TransactionBehavior, named_params};
use serde::Deserialize;
use serde_rusqlite::from_rows;
use tari_transaction_components::{key_manager::TransactionKeyManagerInterface, transaction_components::WalletOutput};

use crate::{
    db::{self, AccountRow, WalletDbResult},
    models::{OutputStatus, PendingTransactionStatus},
};

#[derive(Deserialize)]
struct StoredOutputRow {
    id: i64,
    value: i64,
    locked_by_request_id: Option<String>,
    mined_in_block_height: i64,
    wallet_output_json: String,
}

fn is_checked(conn: &Connection, account_id: i64) -> WalletDbResult<bool> {
    Ok(conn.query_row(
        "SELECT exclusive_spend_checked FROM accounts WHERE id = :account_id",
        named_params! { ":account_id": account_id },
        |row| row.get(0),
    )?)
}

/// Runs [`invalidate_not_exclusively_spendable_outputs`] for `account` unless it already ran, loading the account's
/// keys only if it has not.
pub fn check_stored_outputs(conn: &mut Connection, account: &AccountRow, password: &str) -> WalletDbResult<usize> {
    if is_checked(conn, account.id)? {
        return Ok(0);
    }
    let key_manager = account.get_key_manager(password)?;
    invalidate_not_exclusively_spendable_outputs(conn, account.id, &key_manager)
}

/// Marks every output of `account_id` that this wallet cannot spend alone, and that could still be or become unspent,
/// as `INVALID`, once per account. Outputs the wallet has already spent are left alone. A locked one is invalidated
/// too and the still-pending send holding it is cancelled, so neither releasing nor retrying that send brings it back. Returns how many were marked.
pub fn invalidate_not_exclusively_spendable_outputs<KM: TransactionKeyManagerInterface>(
    conn: &mut Connection,
    account_id: i64,
    key_manager: &KM,
) -> WalletDbResult<usize> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if is_checked(&tx, account_id)? {
        return Ok(0);
    }

    let rows = {
        let mut stmt = tx.prepare(
            r#"
            SELECT id, value, locked_by_request_id, mined_in_block_height, wallet_output_json
            FROM outputs
            WHERE account_id = :account_id AND status IN (:unspent, :locked, :spent_unconfirmed) AND deleted_at IS NULL
            "#,
        )?;
        let rows = stmt.query(named_params! {
            ":account_id": account_id,
            ":unspent": OutputStatus::Unspent.to_string(),
            ":locked": OutputStatus::Locked.to_string(),
            ":spent_unconfirmed": OutputStatus::SpentUnconfirmed.to_string(),
        })?;
        from_rows::<StoredOutputRow>(rows).collect::<Result<Vec<_>, _>>()?
    };

    let history = db::receiving_displayed_transaction_ids(&tx, account_id)?;
    let mut invalidated = 0usize;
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
        warn!(
            target: "audit",
            account_id = account_id,
            output_id = row.id,
            reason:% = reason;
            "Exclusive spend check: output cannot be spent by this wallet alone"
        );
        #[allow(clippy::cast_sign_loss)]
        db::invalidate_output(
            &tx,
            account_id,
            row.id,
            row.value as u64,
            row.mined_in_block_height as u64,
        )?;
        // A send still holding it as an input cannot be built or retried; its other inputs go back to the wallet
        if let Some(request_id) = row.locked_by_request_id
            && db::update_pending_transaction_status_if(
                &tx,
                &request_id,
                &PendingTransactionStatus::Pending,
                PendingTransactionStatus::Cancelled,
            )?
        {
            db::unlock_outputs_for_request(&tx, &request_id)?;
        }
        match history.get(&output.output_hash()) {
            Some(tx_id) => {
                db::mark_displayed_transaction_rejected(&tx, *tx_id)?;
            },
            None => warn!(
                output_id = row.id;
                "Exclusive spend check: no history entry received the invalid output"
            ),
        }
        invalidated = invalidated.saturating_add(1);
    }

    tx.execute(
        "UPDATE accounts SET exclusive_spend_checked = 1 WHERE id = :account_id",
        named_params! { ":account_id": account_id },
    )?;
    tx.commit()?;
    info!(account_id = account_id, invalidated = invalidated; "Exclusive spend check complete");
    Ok(invalidated)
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
        transaction_components::{OutputFeatures, OutputType},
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

    #[test]
    fn outputs_the_wallet_cannot_spend_alone_are_taken_out_of_the_balance_once() {
        let temp = tempdir().unwrap();
        let pool = init_db(temp.path().join("test.db")).unwrap();
        let mut conn = pool.get().unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "test", &wallet, "pass").unwrap();
        let account = get_account_by_name(&conn, "test").unwrap().unwrap();
        let key_manager = account.get_key_manager("pass").unwrap();
        let own_key = || push_pubkey_script(&key_manager.get_spend_key().pub_key);
        let nop = || script!(Nop).unwrap();
        let insert = |output_type, script, value, status| {
            insert_credited_output(&conn, account.id, &key_manager, output_type, script, value, status)
        };

        let (payment, _) = insert(OutputType::Standard, own_key(), 1_000, OutputStatus::Unspent);
        // A validator node deposit is paid one-sided to the wallet's own address
        let (deposit, _) = insert(
            OutputType::ValidatorNodeRegistration,
            own_key(),
            2_000,
            OutputStatus::Unspent,
        );
        // The sender of a Nop output knows its mask and can spend it back
        let (clawback, clawback_hash) = insert(OutputType::Standard, nop(), 50_000, OutputStatus::Unspent);
        let (locked_clawback, _) = insert(OutputType::Standard, nop(), 30_000, OutputStatus::Locked);
        let (already_spent, _) = insert(OutputType::Standard, nop(), 7_000, OutputStatus::Spent);

        // A history entry under an id not derived from the output, as a console wallet migration leaves
        let history_id = TxId::from(12_345u64);
        let received = DisplayedTransactionBuilder::new()
            .account_id(account.id)
            .credits_and_debits(MicroMinotari(50_000), 0.into())
            .outputs(vec![TransactionOutput {
                hash: clawback_hash,
                amount: MicroMinotari(50_000),
                status: OutputStatus::Unspent,
                mined_in_block_height: 100,
                mined_in_block_hash: FixedHash::zero(),
                output_type: OutputType::Standard,
                is_change: false,
            }])
            .build(history_id)
            .unwrap();
        insert_displayed_transaction(&conn, &received).unwrap();
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(90_000));

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager).unwrap(),
            2
        );
        assert_eq!(status_of(&conn, payment), ("UNSPENT".to_string(), false));
        assert_eq!(status_of(&conn, deposit), ("UNSPENT".to_string(), false));
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, locked_clawback), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, already_spent), ("SPENT".to_string(), false));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(10_000));
        let history = get_displayed_transaction_by_id(&conn, &history_id.to_string())
            .unwrap()
            .unwrap();
        assert_eq!(history.status, TransactionDisplayStatus::Rejected);

        // Releasing the send's lock does not put the locked clawback back
        unlock_outputs_for_request(&conn, "send").unwrap();
        assert_eq!(status_of(&conn, locked_clawback), ("INVALID".to_string(), true));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(10_000));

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
        assert_eq!(check_stored_outputs(&mut conn, &account, "pass").unwrap(), 0);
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

        let temp = tempdir().unwrap();
        let pool = init_db(temp.path().join("test.db")).unwrap();
        let mut conn = pool.get().unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "test", &wallet, "pass").unwrap();
        let account = get_account_by_name(&conn, "test").unwrap().unwrap();
        insert_scanned_tip_block(&conn, account.id, 200, &[0u8; 32]).unwrap();
        let key_manager = account.get_key_manager("pass").unwrap();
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
            MicroMinotari(51_000),
            MicroMinotari(1),
            MicroMinotari(1),
            expires_at,
        )
        .unwrap();
        for output_id in [payment, clawback] {
            lock_output(&conn, output_id, &reservation, Utc::now()).unwrap();
        }

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager).unwrap(),
            1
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
        assert!(locked.utxos.iter().all(|utxo| utxo.output_hash() != clawback_hash));
    }
}
