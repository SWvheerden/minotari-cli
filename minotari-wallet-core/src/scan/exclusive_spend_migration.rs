//! One-off check of an account's stored outputs. Earlier versions stored every output the wallet could decrypt as
//! funds, including ones it cannot spend alone (see [`minotari_scanning::exclusive_spend`]). This takes those out of
//! the balance and coin selection, and rejects the incoming history entry for each.

use log::{info, warn};
use minotari_scanning::exclusive_spend::stored_output_exclusively_spendable;
use rusqlite::{Connection, named_params};
use serde::Deserialize;
use serde_rusqlite::from_rows;
use tari_common_types::transaction::TxId;
use tari_transaction_components::{key_manager::TransactionKeyManagerInterface, transaction_components::WalletOutput};

use crate::{
    db::{self, WalletDbResult},
    models::OutputStatus,
};

#[derive(Deserialize)]
struct StoredOutputRow {
    id: i64,
    tx_id: i64,
    value: i64,
    mined_in_block_height: i64,
    wallet_output_json: String,
}

/// Marks every unspent output of `account_id` that this wallet cannot spend alone as `INVALID`, once per account.
/// Outputs the wallet has already spent or locked for a send are left alone. Returns how many were marked.
pub fn invalidate_not_exclusively_spendable_outputs<KM: TransactionKeyManagerInterface>(
    conn: &mut Connection,
    account_id: i64,
    key_manager: &KM,
) -> WalletDbResult<usize> {
    let tx = conn.transaction()?;
    let checked: bool = tx.query_row(
        "SELECT exclusive_spend_checked FROM accounts WHERE id = :account_id",
        named_params! { ":account_id": account_id },
        |row| row.get(0),
    )?;
    if checked {
        return Ok(0);
    }

    let rows = {
        let mut stmt = tx.prepare(
            r#"
            SELECT id, tx_id, value, mined_in_block_height, wallet_output_json
            FROM outputs
            WHERE account_id = :account_id AND status = :unspent AND deleted_at IS NULL
            "#,
        )?;
        let rows = stmt.query(named_params! {
            ":account_id": account_id,
            ":unspent": OutputStatus::Unspent.to_string(),
        })?;
        from_rows::<StoredOutputRow>(rows).collect::<Result<Vec<_>, _>>()?
    };

    let mut invalidated = 0usize;
    for row in rows {
        // A row that cannot be checked is left as it is rather than blocking every later scan
        let reason = match serde_json::from_str::<WalletOutput>(&row.wallet_output_json)
            .map_err(|e| e.to_string())
            .and_then(|output| stored_output_exclusively_spendable(key_manager, &output).map_err(|e| e.to_string()))
        {
            Ok(Ok(())) => continue,
            Ok(Err(reason)) => reason,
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
        {
            db::invalidate_output(
                &tx,
                account_id,
                row.id,
                row.value as u64,
                row.mined_in_block_height as u64,
            )?;
            db::mark_displayed_transaction_rejected(&tx, TxId::from(row.tx_id as u64))?;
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
    use tari_common_types::seeds::cipher_seed::CipherSeed;
    use tari_script::{TariScript, push_pubkey_script, script};
    use tari_transaction_components::{
        MicroMinotari,
        key_manager::wallet_types::{SeedWordsWallet, WalletType},
        test_helpers::{TestParams, create_wallet_output_with_data},
        transaction_components::OutputFeatures,
    };
    use tempfile::tempdir;

    use super::*;
    use crate::{
        db::{create_account, get_account_by_name, get_balance, init_db, insert_balance_change},
        models::BalanceChange,
    };

    fn insert_credited_output(
        conn: &Connection,
        account_id: i64,
        key_manager: &impl TransactionKeyManagerInterface,
        script: TariScript,
        value: u64,
        status: OutputStatus,
    ) -> i64 {
        let output = create_wallet_output_with_data(
            script,
            OutputFeatures::default(),
            &TestParams::new(key_manager),
            MicroMinotari(value),
            key_manager,
        )
        .unwrap();
        conn.execute(
            r#"
            INSERT INTO outputs (
                account_id, tx_id, output_hash, mined_in_block_height, mined_in_block_hash, value,
                mined_timestamp, wallet_output_json, status, confirmed_height, confirmed_hash, is_burn, maturity
            ) VALUES (:account_id, :value, :hash, 100, :hash, :value, :mined_ts, :json, :status, 100, :hash, 0, 0)
            "#,
            named_params! {
                ":account_id": account_id,
                ":hash": output.output_hash().to_vec(),
                ":value": i64::try_from(value).unwrap(),
                ":mined_ts": Utc::now(),
                ":json": serde_json::to_string(&output).unwrap(),
                ":status": status.to_string(),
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
        output_id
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
    fn unspent_outputs_the_wallet_cannot_spend_alone_are_taken_out_of_the_balance_once() {
        let temp = tempdir().unwrap();
        let pool = init_db(temp.path().join("test.db")).unwrap();
        let mut conn = pool.get().unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "test", &wallet, "pass").unwrap();
        let account = get_account_by_name(&conn, "test").unwrap().unwrap();
        let key_manager = account.get_key_manager("pass").unwrap();

        let own_key = push_pubkey_script(&key_manager.get_spend_key().pub_key);
        let payment = insert_credited_output(&conn, account.id, &key_manager, own_key, 1_000, OutputStatus::Unspent);
        // The sender of a Nop output knows its mask and can spend it back
        let clawback = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            script!(Nop).unwrap(),
            50_000,
            OutputStatus::Unspent,
        );
        let already_spent = insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            script!(Nop).unwrap(),
            7_000,
            OutputStatus::Spent,
        );
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(58_000));

        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager).unwrap(),
            1
        );
        assert_eq!(status_of(&conn, payment), ("UNSPENT".to_string(), false));
        assert_eq!(status_of(&conn, clawback), ("INVALID".to_string(), true));
        assert_eq!(status_of(&conn, already_spent), ("SPENT".to_string(), false));
        assert_eq!(get_balance(&conn, account.id).unwrap().total, MicroMinotari(8_000));

        // It runs once per account
        insert_credited_output(
            &conn,
            account.id,
            &key_manager,
            script!(Nop).unwrap(),
            3,
            OutputStatus::Unspent,
        );
        assert_eq!(
            invalidate_not_exclusively_spendable_outputs(&mut conn, account.id, &key_manager).unwrap(),
            0
        );
    }
}
