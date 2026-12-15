use crate::db::SqliteConnectionManager;
use crate::{
    ScanError, WalletEvent,
    db::{SqlitePool, WalletDbError, is_other_block_scanned_at_height, prune_scanned_tip_blocks},
    scan::{
        EventSender,
        block_processor::{BlockProcessor, BlockProcessorError},
    },
    webhooks::WebhookTriggerConfig,
};
use log::{debug, error};
use r2d2::PooledConnection;
use rusqlite::TransactionBehavior;
use std::sync::Arc;

pub struct ScanDbHandler<E: EventSender + Clone + Send + 'static> {
    pool: SqlitePool,
    block_processor: Option<BlockProcessor<E>>,
}

impl<E: EventSender + Clone + Send + 'static> ScanDbHandler<E> {
    pub fn new(pool: SqlitePool, block_processor: BlockProcessor<E>) -> Self {
        Self {
            pool,
            block_processor: Some(block_processor),
        }
    }

    pub async fn get_connection(&self) -> Result<PooledConnection<SqliteConnectionManager>, ScanError> {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || pool.get().map_err(WalletDbError::from))
            .await
            .map_err(|e| {
                let err = anyhow::anyhow!("DB connection task failed: {}", e);
                error!("DB connection task failed: {}", e);
                ScanError::Fatal(err)
            })?
            .map_err(ScanError::DbError)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn process_blocks(
        &mut self,
        blocks: Arc<Vec<minotari_scanning::BlockScanResult>>,
        target_account_id: i64,
        has_pending_outbound: bool,
        webhook_config: Option<WebhookTriggerConfig>,
        next_block_to_scan: u64,
    ) -> Result<Vec<WalletEvent>, ScanError> {
        if blocks.is_empty() {
            return Ok(Vec::new());
        }

        debug!(
            count = blocks.len(),
            account_id = target_account_id;
            "Processing scanned blocks in DB task"
        );

        let pool = self.pool.clone();
        let mut block_processor = self
            .block_processor
            .take()
            .ok_or_else(|| ScanError::Fatal(anyhow::anyhow!("BlockProcessor not initialized")))?;

        block_processor.set_has_pending_outbound(has_pending_outbound);
        block_processor.set_webhook_config(webhook_config);

        let (processor, result) = tokio::task::spawn_blocking(move || {
            let mut processor = block_processor;
            let mut process = || {
            let mut conn = pool.get().map_err(WalletDbError::from)?;

            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(WalletDbError::from)?;

            // Heights must arrive in an unbroken run starting at `next_block_to_scan`.
            // `block.height` is taken as the current chain tip for this account: it
            // decides which outputs have reached the confirmation depth, which
            // coinbases have matured, and which UTXOs the input selector will hand
            // out. A base node that answers with a block claiming a height far ahead
            // of the last one therefore ages every pending output to "confirmed and
            // mature" in one step, and the wallet goes on to spend funds that were
            // never confirmed. A skipped height is the mirror image: the outputs and
            // inputs in it are never recorded, so the balance is wrong and the reorg
            // check has no hash to compare that height against.
            //
            // A repeat of the previous height is legitimate and must be allowed: a
            // block with more outputs than the node's chunk size is split across
            // several `BlockScanResult`s that all carry the same height.
            let mut last_height: Option<u64> = None;
            let mut last_hash = None;

            for block in blocks.iter() {
                // The base node never truncates a block: it sends every chunk of a
                // block before checking the page limit. When a page fills up it
                // drops the last block whole and starts the next page at it; a
                // first block larger than a page is sent whole, over-filling the
                // page. So results behind the resume point are never the rest of
                // a block and are skipped.
                if block.height < next_block_to_scan {
                    continue;
                }

                let permitted = match last_height {
                    None => block.height == next_block_to_scan,
                    Some(last) => block.height == last || block.height == last.saturating_add(1),
                };
                if !permitted {
                    // Not `Intermittent`, which the scan loop takes for a chain change under the scan
                    return Err(ScanError::InvalidNodeData(format!(
                        "Base node returned a non-contiguous block batch for account {}: expected height {}, got {}",
                        target_account_id,
                        last_height.map_or(next_block_to_scan, |h| h.saturating_add(1)),
                        block.height
                    )));
                }
                // Every result at a height is the block the wallet already has there,
                // or, for a repeat within the batch, the block of the previous result.
                // Another block at that height means the chain changed under the scan:
                // stop before recording anything, so a reorg check rolls back from
                // that height (the main scan loop runs one at once; other callers
                // return the error and the next scan's start-up check does). Recorded
                // next to the first block, the reorg check would stop at it and roll
                // back only above that height, keeping the first block's outputs.
                let other_block = if last_height == Some(block.height) {
                    last_hash != Some(block.block_hash)
                } else {
                    is_other_block_scanned_at_height(&tx, target_account_id, block.height, block.block_hash.as_slice())?
                };
                if other_block {
                    return Err(ScanError::Intermittent(format!(
                        "Base node returned a different block at height {} than the one already scanned there",
                        block.height
                    )));
                }
                last_height = Some(block.height);
                last_hash = Some(block.block_hash);

                processor
                    .process_block(&tx, block, target_account_id)
                    .map_err(processor_error)?;
            }

            // Match the wallet's sends in the last block of the batch. The node
            // sends blocks whole (see above), so that block is complete; still,
            // defensively, a mismatch there does not reject a send until the
            // scan has moved past the block.
            processor.match_sends(&tx, false).map_err(processor_error)?;

            // Blocks below the last one of this batch have been moved past, so
            // they are complete: decide the sends whose inputs were spent there
            // that an earlier batch's last block left undecided.
            if let Some(last) = last_height {
                processor
                    .settle_sends_in_passed_blocks(&tx, target_account_id, last)
                    .map_err(processor_error)?;
            }

            processor.warn_unmatched_inputs();
            let events = processor.take_wallet_events();
            tx.commit().map_err(WalletDbError::from)?;

            Ok::<Vec<WalletEvent>, ScanError>(events)
            };
            let result = process();
            // The processor outlives a failed batch, so the scan can carry on after
            // the reorg check; what it held of the rolled-back batch is dropped.
            if result.is_err() {
                processor.discard_batch();
            }
            (processor, result)
        })
        .await
        .map_err(|e| {
            let err = anyhow::anyhow!("Block processing task failed: {}", e);
            error!("Block processing task failed: {}", e);
            ScanError::Fatal(err)
        })?;
        self.block_processor = Some(processor);
        result
    }

    pub async fn prune_tips(&self, account_id: i64, height: u64) -> Result<(), ScanError> {
        let pool = self.pool.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get().map_err(WalletDbError::from)?;
            prune_scanned_tip_blocks(&conn, account_id, height)
        })
        .await
        .map_err(|e| {
            let err = anyhow::anyhow!("Pruning task failed: {}", e);
            error!("Pruning task failed: {}", e);
            ScanError::Fatal(err)
        })?
        .map_err(ScanError::DbError)
    }
}

/// Maps a block processor failure, keeping a database error as it is so that a briefly busy database is retried.
fn processor_error(e: BlockProcessorError) -> ScanError {
    match e {
        BlockProcessorError::DbError(e) => ScanError::DbError(e),
        e => ScanError::DbError(WalletDbError::Unexpected(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{create_account, get_account_by_name, init_db};
    use crate::scan::events::NoopEventSender;
    use minotari_scanning::BlockScanResult;
    use tari_common_types::seeds::cipher_seed::CipherSeed;
    use tari_common_types::types::FixedHash;
    use tari_transaction_components::key_manager::wallet_types::{SeedWordsWallet, WalletType};
    use tari_transaction_components::key_manager::{KeyManager, TransactionKeyManagerInterface};
    use tempfile::TempDir;

    fn block(height: u64) -> BlockScanResult {
        BlockScanResult {
            height,
            #[allow(clippy::cast_possible_truncation)]
            block_hash: FixedHash::from([height as u8; 32]),
            wallet_outputs: Vec::new(),
            inputs: Vec::new(),
            mined_timestamp: 1_700_000_000,
        }
    }

    fn handler(name: &str) -> (ScanDbHandler<NoopEventSender>, i64, TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let pool = init_db(dir.path().join(name)).expect("init db");
        let conn = pool.get().expect("conn");

        let seeds = CipherSeed::random();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(seeds).unwrap());
        create_account(&conn, "default", &wallet, "password").unwrap();
        let account = get_account_by_name(&conn, "default").unwrap().unwrap();
        let view_key = KeyManager::new(wallet).unwrap().get_private_view_key();
        drop(conn);

        let processor = BlockProcessor::with_event_sender(vec![(account.id, view_key)], NoopEventSender, false, 3);
        (ScanDbHandler::new(pool, processor), account.id, dir)
    }

    #[test]
    fn a_database_error_in_block_processing_keeps_its_type() {
        let busy = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None);
        let err = processor_error(BlockProcessorError::DbError(busy.into()));
        assert!(matches!(err, ScanError::DbError(WalletDbError::Rusqlite(_))), "{err:?}");
        assert!(err.is_retryable());

        let err = processor_error(BlockProcessorError::WalletEvent(anyhow::anyhow!("no event")));
        assert!(
            matches!(err, ScanError::DbError(WalletDbError::Unexpected(_))),
            "{err:?}"
        );
        assert!(!err.is_retryable());
    }

    #[tokio::test]
    async fn a_batch_that_skips_ahead_is_refused() {
        // `block.height` is treated as the chain tip: it drives confirmation depth and
        // coinbase maturity. A node that jumps the height forward would age every
        // pending output to "confirmed and mature" in one step, and the wallet would
        // then spend outputs that were never confirmed.
        let (mut handler, account_id, _dir) = handler("gap.db");

        let blocks = Arc::new(vec![block(100), block(1_000_000)]);
        let err = handler
            .process_blocks(blocks, account_id, false, None, 100)
            .await
            .expect_err("a height gap must abort the batch");
        assert!(
            matches!(&err, ScanError::InvalidNodeData(msg) if msg.contains("non-contiguous")),
            "the error should name the cause, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn a_batch_that_does_not_start_where_the_scan_resumes_is_refused() {
        let (mut handler, account_id, _dir) = handler("start.db");

        let blocks = Arc::new(vec![block(105), block(106)]);
        let err = handler
            .process_blocks(blocks, account_id, false, None, 100)
            .await
            .expect_err("a batch starting past the resume height must abort");
        assert!(
            matches!(&err, ScanError::InvalidNodeData(msg) if msg.contains("non-contiguous")),
            "got: {err:?}"
        );
    }

    fn tip_count(handler: &ScanDbHandler<NoopEventSender>, account_id: i64) -> i64 {
        let conn = handler.pool.get().expect("conn");
        conn.query_row(
            "SELECT COUNT(*) FROM scanned_tip_blocks WHERE account_id = ?1",
            [account_id],
            |row| row.get(0),
        )
        .expect("count")
    }

    fn other_block(height: u64) -> BlockScanResult {
        let mut other = block(height);
        other.block_hash = FixedHash::from([0xEE; 32]);
        other
    }

    #[tokio::test]
    async fn two_blocks_at_one_height_in_a_batch_are_refused_and_nothing_is_written() {
        let (mut handler, account_id, _dir) = handler("two_blocks.db");

        let err = handler
            .process_blocks(
                Arc::new(vec![block(100), other_block(100)]),
                account_id,
                false,
                None,
                100,
            )
            .await
            .expect_err("two blocks at one height");
        assert!(matches!(err, ScanError::Intermittent(_)), "got: {err}");
        assert_eq!(tip_count(&handler, account_id), 0);
    }

    #[tokio::test]
    async fn a_different_block_at_an_already_scanned_height_is_refused_and_the_handler_carries_on() {
        let (mut handler, account_id, _dir) = handler("changed_block.db");
        handler
            .process_blocks(Arc::new(vec![block(100)]), account_id, false, None, 100)
            .await
            .expect("first read");

        let err = handler
            .process_blocks(Arc::new(vec![other_block(100)]), account_id, false, None, 100)
            .await
            .expect_err("a different block at height 100");
        assert!(matches!(err, ScanError::Intermittent(_)), "got: {err}");
        assert_eq!(tip_count(&handler, account_id), 1);

        // The handler keeps its block processor: the same block read again is fine.
        handler
            .process_blocks(Arc::new(vec![block(100)]), account_id, false, None, 100)
            .await
            .expect("re-read");
    }

    #[tokio::test]
    async fn a_block_matching_any_of_two_stored_blocks_at_its_height_is_accepted() {
        // An older database can hold two blocks at one height; the stale one sorts first.
        let (mut handler, account_id, _dir) = handler("two_stored.db");
        {
            let conn = handler.pool.get().expect("conn");
            crate::db::insert_scanned_tip_block(&conn, account_id, 100, &[0x01; 32]).expect("stale");
            crate::db::insert_scanned_tip_block(&conn, account_id, 100, block(100).block_hash.as_slice())
                .expect("current");
        }

        handler
            .process_blocks(Arc::new(vec![block(100)]), account_id, false, None, 100)
            .await
            .expect("the block matches one of them");
    }

    #[tokio::test]
    async fn a_contiguous_batch_is_processed_including_repeated_heights() {
        // A block with more outputs than the node's chunk size arrives as several
        // results carrying the same height, so repeats are legitimate.
        let (mut handler, account_id, _dir) = handler("ok.db");

        let blocks = Arc::new(vec![block(100), block(100), block(101), block(102)]);
        handler
            .process_blocks(blocks, account_id, false, None, 100)
            .await
            .expect("a contiguous batch is accepted");

        // Blocks already behind the resume point are skipped, not rejected.
        let blocks = Arc::new(vec![block(99), block(103)]);
        handler
            .process_blocks(blocks, account_id, false, None, 103)
            .await
            .expect("already-scanned blocks are skipped");
    }
}
