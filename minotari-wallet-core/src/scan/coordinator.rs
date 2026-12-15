use log::{info, trace, warn};
use minotari_scanning::{
    HttpBlockchainScanner,
    errors::{ScanningError, WalletError},
    scanning::BlockchainScanner,
};
use std::{collections::VecDeque, path::PathBuf, sync::Arc, time::Instant};
use tari_common_types::{seeds::cipher_seed::BIRTHDAY_GENESIS_FROM_UNIX_EPOCH, types::PrivateKey};
use tari_transaction_components::key_manager::KeyManager;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    ScanStatusEvent,
    db::{self, AccountRow, SqlitePool, WalletDbError},
    http::{HttpError, WalletHttpClient},
    models::{OutputStatus, WalletEvent},
    scan::{
        DisplayedTransactionsEvent, ReorgDetectedEvent, ScanError, ScanMode, ScanRetryConfig, TransactionsUpdatedEvent,
        block_processor::BlockProcessor,
        config::OPTIMAL_SCANNING_THREADS,
        events::{ChannelEventSender, EventChannel, FastSyncPhase, ProcessingEvent},
        reorg,
        scan_db_handler::ScanDbHandler,
        scanner_state_manager::ScannerStateManager,
    },
    transactions::{MonitoringResult, MonitoringState, TransactionMonitor, monitor::NodeRequestError},
    webhooks::WebhookTriggerConfig,
};
use tari_transaction_components::key_manager::TransactionKeyManagerInterface;
use tari_utilities::hex::Hex;

const MAX_CONTINUOUS_BUFFERED_EVENTS: usize = 10_000;
/// Mid-pass rewinds in a row that may end no higher than the one before.
const MAX_REWINDS_WITHOUT_PROGRESS: u32 = 3;

/// Why a pass of the scan loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanStop {
    /// The scan reached the chain tip (or its end height).
    CaughtUp,
    /// The cancel token fired.
    Cancelled,
    /// `ScanMode::Partial` scanned its `max_blocks`.
    BlockLimit,
    /// The deadline passed.
    Deadline,
    /// The deadline of a Continuous scan passed. Never reported as `Completed`.
    ContinuousDeadline,
}

impl ScanStop {
    /// Whether the post-scan monitor runs when the scan stops this way.
    ///
    /// Transactions can only change state when there is a new tip, so the
    /// monitor runs once per pass rather than per batch: when the scan is
    /// caught up and when it stops at its block limit. A cancelled scan, or
    /// one out of time, stops without it.
    fn runs_post_scan(self) -> bool {
        match self {
            ScanStop::CaughtUp | ScanStop::BlockLimit => true,
            ScanStop::Cancelled | ScanStop::Deadline | ScanStop::ContinuousDeadline => false,
        }
    }
}

/// Represents an account that is part of the current global scan session.
/// This is an internal state object and should not be exposed publicly.
pub(crate) struct AccountSyncTarget {
    pub(crate) account: AccountRow,
    pub(crate) key_manager: KeyManager,
    pub(crate) view_key: PrivateKey,
    pub(crate) next_block_to_scan: u64,
    pub(crate) transaction_monitor: TransactionMonitor,
}

pub struct ScanCoordinator {
    pool: SqlitePool,
    base_url: String,
    client: WalletHttpClient,
    events: EventChannel,
    retry_config: ScanRetryConfig,
    required_confirmations: u64,
    webhook_config: Option<WebhookTriggerConfig>,
    processing_threads: usize,
    reorg_check_interval: u64,
    batch_size: u64,
    burn_proofs_dir: Option<PathBuf>,
    deadline: Option<Instant>,
}

impl ScanCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: SqlitePool,
        base_url: String,
        events: EventChannel,
        retry_config: ScanRetryConfig,
        required_confirmations: u64,
        webhook_config: Option<WebhookTriggerConfig>,
        processing_threads: usize,
        reorg_check_interval: u64,
        batch_size: u64,
    ) -> Result<Self, ScanError> {
        let client = WalletHttpClient::new(
            base_url
                .parse()
                .map_err(|e| ScanError::Fatal(anyhow::anyhow!("Invalid Base URL: {}", e)))?,
        )
        .map_err(ScanError::Fatal)?;
        Ok(Self {
            pool,
            base_url,
            client,
            events,
            retry_config,
            required_confirmations,
            webhook_config,
            processing_threads,
            reorg_check_interval,
            batch_size,
            burn_proofs_dir: None,
            deadline: None,
        })
    }

    pub fn with_burn_proofs_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.burn_proofs_dir = dir;
        self
    }

    pub fn with_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    fn deadline_passed(&self) -> bool {
        self.deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Whether the deadline has passed with some account still below `end_height`.
    /// A deadline that passes on the batch reaching the end does not stop the
    /// scan, so it finishes the normal way.
    fn deadline_short_of(&self, targets: &[AccountSyncTarget], end_height: u64) -> bool {
        self.deadline_passed() && targets.iter().any(|target| target.next_block_to_scan <= end_height)
    }

    /// The main entry point for the multi-account scan. A scan that fails sends
    /// [`ScanStatusEvent::Failed`] for each account before it returns the error.
    pub async fn run(
        &self,
        accounts: Vec<AccountRow>,
        password: &str,
        mode: ScanMode,
        scanning_offset: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let account_ids: Vec<i64> = accounts.iter().map(|account| account.id).collect();
        let result = self
            .run_accounts(accounts, password, mode, scanning_offset, cancel_token)
            .await;
        self.report_failure(&account_ids, result).await
    }

    async fn run_accounts(
        &self,
        accounts: Vec<AccountRow>,
        password: &str,
        mode: ScanMode,
        scanning_offset: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        if accounts.is_empty() {
            return Ok((Vec::new(), false));
        }

        let mut conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
        let account_ids: Vec<i64> = accounts.iter().map(|account| account.id).collect();

        let first_km = accounts
            .first()
            .expect("is already checked")
            .get_key_manager(password)?;
        let Some(shared_reorg_scanner) = unless_cancelled(&cancel_token, self.create_reorg_scanner(first_km)).await
        else {
            return self.cancelled_at_startup(&account_ids).await;
        };
        let mut shared_reorg_scanner = shared_reorg_scanner?;

        let mut sync_targets = Vec::with_capacity(accounts.len());

        for account in accounts {
            let target = self
                .prepare_target(
                    account,
                    password,
                    &self.client,
                    scanning_offset,
                    &mut conn,
                    &mut shared_reorg_scanner,
                    &cancel_token,
                )
                .await?;
            let Some(target) = target else {
                return self.cancelled_at_startup(&account_ids).await;
            };
            sync_targets.push(target);
        }

        match mode {
            ScanMode::FastSync { safety_buffer } => self.run_fast_sync(sync_targets, safety_buffer, cancel_token).await,
            _ => {
                self.unified_scan_loop(sync_targets, mode, scanning_offset, cancel_token)
                    .await
            },
        }
    }

    /// Resolves the block height corresponding to an account's birthday.
    ///
    /// Used to determine where a scan should begin when there is no existing
    /// scan state to resume from (and by the backfill, which always rescans from
    /// the birthday regardless of how far the fast-sync cursor advanced).
    async fn birthday_height(
        &self,
        account: &AccountRow,
        scanning_offset: u64,
        wallet_client: &WalletHttpClient,
    ) -> Result<u64, ScanError> {
        let timestamp = birthday_timestamp(account.birthday as u64, scanning_offset)?;
        let height = wallet_client
            .get_height_at_time(timestamp)
            .await
            .map_err(node_request_error)?;
        // Heights are stored as SQLite integers
        if i64::try_from(height).is_err() {
            return Err(ScanError::InvalidNodeData(format!(
                "Base node reported birthday height {height}, which is out of range"
            )));
        }
        Ok(height)
    }

    /// Prepares a scan context for an account, or returns `None` if `cancel` fires first.
    #[allow(clippy::too_many_arguments)]
    async fn prepare_target(
        &self,
        account: AccountRow,
        password: &str,
        wallet_client: &WalletHttpClient,
        scanning_offset: u64,
        conn: &mut rusqlite::Connection,
        scanner: &mut HttpBlockchainScanner<KeyManager>,
        cancel: &Option<CancellationToken>,
    ) -> Result<Option<AccountSyncTarget>, ScanError> {
        let key_manager = account.get_key_manager(password)?;
        let view_key = key_manager.get_private_view_key();
        super::exclusive_spend_migration::invalidate_not_exclusively_spendable_outputs(
            conn,
            account.id,
            &key_manager,
            self.webhook_config.as_ref(),
        )?;
        if let Some(info) = super::dh_memo_migration::strip_received_memo_claims(
            conn,
            account.id,
            &key_manager,
            self.webhook_config.clone(),
        )
        .map_err(local_error)?
        {
            // Reported at once, as the rollback is committed; the scan resumes above the highest tip left, unless the
            // reorg check below finds a fork under it and reports that too
            let resume_height = db::get_latest_scanned_tip_block_by_account(conn, account.id)?
                .map_or(0, |tip| tip.height.saturating_add(1));
            let reported = self
                .report_rollback(
                    &account,
                    info,
                    resume_height,
                    scanning_offset,
                    wallet_client,
                    scanner,
                    cancel,
                )
                .await?;
            if reported.is_none() {
                return Ok(None);
            }
        }
        let rescan = reorg::reset_pending_rescan(conn, account.id, self.webhook_config.clone()).map_err(local_error)?;
        let next_block = if let Some(info) = rescan {
            // No tips are left, so there is nothing for the reorg check to compare; the scan restarts at the birthday
            let Some(birthday) = self
                .report_rollback(&account, info, 0, scanning_offset, wallet_client, scanner, cancel)
                .await?
            else {
                return Ok(None);
            };
            birthday
        } else {
            let reorg_result = unless_cancelled(
                cancel,
                reorg::handle_reorgs(scanner, conn, account.id, self.webhook_config.clone()),
            )
            .await;
            let Some(reorg_result) = reorg_result else {
                return Ok(None);
            };
            let reorg_result = reorg_result?;

            match reorg_result.reorg_information {
                Some(info) => {
                    let resume_height = self
                        .report_rollback(
                            &account,
                            info,
                            reorg_result.resume_height,
                            scanning_offset,
                            wallet_client,
                            scanner,
                            cancel,
                        )
                        .await?;
                    let Some(resume_height) = resume_height else {
                        return Ok(None);
                    };
                    resume_height
                },
                // Use birthday logic
                None if reorg_result.resume_height == 0 => {
                    let birthday =
                        unless_cancelled(cancel, self.birthday_height(&account, scanning_offset, wallet_client)).await;
                    let Some(birthday) = birthday else {
                        return Ok(None);
                    };
                    birthday?
                },
                None => reorg_result.resume_height,
            }
        };

        let monitor_state = MonitoringState::new();
        monitor_state.initialize(conn, account.id).map_err(local_error)?;

        let transaction_monitor =
            TransactionMonitor::new(monitor_state, self.required_confirmations, self.webhook_config.clone());

        Ok(Some(AccountSyncTarget {
            account,
            key_manager,
            view_key,
            next_block_to_scan: next_block,
            transaction_monitor,
        }))
    }

    #[allow(clippy::too_many_lines)]
    async fn unified_scan_loop(
        &self,
        mut targets: Vec<AccountSyncTarget>,
        mode: ScanMode,
        scanning_offset: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let mut all_events = VecDeque::new();
        let max_buffered_events = match mode {
            ScanMode::Continuous { .. } => Some(MAX_CONTINUOUS_BUFFERED_EVENTS),
            _ => None,
        };
        let all_accounts: Vec<(i64, PrivateKey)> = targets
            .iter()
            .map(|target| (target.account.id, target.view_key.clone()))
            .collect();
        let (block_events_tx, mut block_events) = mpsc::unbounded_channel();
        let block_processor = BlockProcessor::with_event_sender(
            all_accounts,
            ChannelEventSender::new(block_events_tx),
            false,
            self.required_confirmations,
        );
        let mut db_handler = ScanDbHandler::new(self.pool.clone(), block_processor);
        let mut total_scanned_globally: u64 = 0;
        let mut blocks_since_reorg_check: u64 = 0;

        let mut state_manager = ScannerStateManager::new();
        // The tip is read once per pass: at the start and after each poll.
        let mut tip_height = 0;
        let mut refresh_tip = true;
        // A node that reports a reorg at every check must not keep the scan rescanning.
        let mut rewind_high_water: u64 = 0;
        let mut rewinds_without_progress: u32 = 0;
        let deadline_stop = match mode {
            ScanMode::Continuous { .. } => ScanStop::ContinuousDeadline,
            _ => ScanStop::Deadline,
        };
        loop {
            if let Some(token) = &cancel_token
                && token.is_cancelled()
            {
                return self
                    .stop_scan(
                        &targets,
                        ScanStop::Cancelled,
                        tip_height,
                        total_scanned_globally,
                        all_events,
                    )
                    .await;
            }

            let global_next_block = targets.iter().map(|t| t.next_block_to_scan).min().unwrap_or(0);

            // Determine which accounts are active at this height
            let active_account_ids: Vec<i64> = targets
                .iter()
                .filter(|target| target.next_block_to_scan == global_next_block)
                .map(|target| target.account.id)
                .collect();

            let next_horizon_height = targets
                .iter()
                .map(|t| t.next_block_to_scan)
                .filter(|&h| h > global_next_block)
                .min();

            let mut end_height = next_horizon_height.map(|h| h.saturating_sub(1));
            if let ScanMode::Partial { max_blocks } = mode {
                let max_height_to_scan = global_next_block
                    .saturating_add(max_blocks)
                    .saturating_sub(total_scanned_globally);
                end_height = match end_height {
                    Some(h) => Some(h.min(max_height_to_scan)),
                    None => Some(max_height_to_scan),
                };
            }

            let effective_batch_size = next_horizon_height
                .map(|h| h.saturating_sub(global_next_block).min(self.batch_size))
                .unwrap_or(self.batch_size);

            let scanner_and_config = unless_cancelled(
                &cancel_token,
                state_manager.get_scanner_and_config(
                    &active_account_ids,
                    global_next_block,
                    end_height,
                    effective_batch_size,
                    &targets,
                    &self.base_url,
                    self.processing_threads,
                    &self.retry_config,
                ),
            )
            .await;
            let Some(scanner_and_config) = scanner_and_config else {
                return self
                    .stop_scan(
                        &targets,
                        ScanStop::Cancelled,
                        tip_height,
                        total_scanned_globally,
                        all_events,
                    )
                    .await;
            };
            let (scanner, scanner_config) = scanner_and_config?;
            if refresh_tip {
                let Some(tip) = unless_cancelled(&cancel_token, scanner.get_tip_info()).await else {
                    return self
                        .stop_scan(
                            &targets,
                            ScanStop::Cancelled,
                            tip_height,
                            total_scanned_globally,
                            all_events,
                        )
                        .await;
                };
                tip_height = tip
                    .map_err(|e| ScanError::Intermittent(e.to_string()))?
                    .best_block_height;
                refresh_tip = false;
            }
            let mut utxo_stream = scanner.scan_blocks(&scanner_config).await.map_err(scanner_error)?;
            let mut is_batch_empty = false;
            let mut max_new_height_in_batch = 0;
            let mut scanned_in_pass = false;
            loop {
                // Cancelling must not wait for a slow or retrying block download.
                let Some(response) = unless_cancelled(&cancel_token, utxo_stream.recv()).await else {
                    return self
                        .stop_scan(
                            &targets,
                            ScanStop::Cancelled,
                            tip_height,
                            total_scanned_globally,
                            all_events,
                        )
                        .await;
                };
                let Some(response) = response else {
                    break;
                };
                let scanned_blocks = response.map_err(scanner_error)?;
                let new_blocks_count = scanned_blocks.len() as u64;
                is_batch_empty = scanned_blocks.is_empty();
                // Go on, if we stopped on artificial horizon
                if is_batch_empty {
                    break;
                }

                for account_id in &active_account_ids {
                    self.events
                        .send(ProcessingEvent::ScanStatus(ScanStatusEvent::MoreBlocksAvailable {
                            account_id: *account_id,
                            last_scanned_height: global_next_block.saturating_sub(1),
                        }))
                        .await;
                }

                max_new_height_in_batch = global_next_block;
                scanned_in_pass = true;

                let shared_blocks = Arc::new(scanned_blocks);

                let mut chain_changed = None;
                for account_id in &active_account_ids {
                    let Some(target) = targets.iter_mut().find(|target| target.account.id == *account_id) else {
                        return Err(ScanError::Fatal(anyhow::anyhow!(
                            "Unknown active account id: {}",
                            account_id
                        )));
                    };

                    let has_pending_outbound = target
                        .transaction_monitor
                        .refresh_pending_outbound(&self.pool, target.account.id)
                        .map_err(local_error)?;
                    let events = match db_handler
                        .process_blocks(
                            shared_blocks.clone(),
                            *account_id,
                            has_pending_outbound,
                            self.webhook_config.clone(),
                            target.next_block_to_scan,
                        )
                        .await
                    {
                        Ok(events) => events,
                        // A different block at a height already scanned: nothing of the
                        // batch was recorded. See the reorg check below.
                        Err(ScanError::Intermittent(e)) => {
                            chain_changed = Some(e);
                            break;
                        },
                        Err(e) => return Err(e),
                    };
                    self.forward_block_events(&mut block_events).await;
                    Self::push_events_with_limit(&mut all_events, events, max_buffered_events);
                    if let Some(last) = shared_blocks.last() {
                        target.next_block_to_scan = next_block_height(last.height)?;

                        if last.height > max_new_height_in_batch {
                            max_new_height_in_batch = last.height;
                        }

                        db_handler.prune_tips(target.account.id, last.height).await?;

                        self.events
                            .send(ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                                account_id: target.account.id,
                                current_height: last.height,
                                tip_height: tip_height.max(last.height),
                                blocks_scanned: total_scanned_globally,
                            }))
                            .await;
                    }
                }

                if chain_changed.is_none() {
                    blocks_since_reorg_check = blocks_since_reorg_check.saturating_add(new_blocks_count);
                    total_scanned_globally = total_scanned_globally.saturating_add(new_blocks_count);
                }

                // The chain changed under the scan: the reorg check rolls back from the
                // changed height, and the scan starts again there.
                if chain_changed.is_some() || blocks_since_reorg_check >= self.reorg_check_interval {
                    let rewound = self
                        .check_global_reorgs(&mut targets, &db_handler, scanner, scanning_offset, &cancel_token)
                        .await?;
                    if let Some(e) = chain_changed
                        && !rewound
                        && !cancel_token.as_ref().is_some_and(|token| token.is_cancelled())
                    {
                        return Err(ScanError::Intermittent(e));
                    }
                    blocks_since_reorg_check = 0;
                    // The stream still continues from the old heights: rescan from the fork.
                    if rewound {
                        if max_new_height_in_batch > rewind_high_water {
                            rewind_high_water = max_new_height_in_batch;
                            rewinds_without_progress = 0;
                        }
                        rewinds_without_progress = rewinds_without_progress.saturating_add(1);
                        if rewinds_without_progress > MAX_REWINDS_WITHOUT_PROGRESS {
                            return Err(ScanError::Intermittent(format!(
                                "Base node reported a reorg at every check without the scan getting past height \
                                 {rewind_high_water}"
                            )));
                        }
                        refresh_tip = true;
                        break;
                    }
                }

                if let Some(token) = &cancel_token
                    && token.is_cancelled()
                {
                    return self
                        .stop_scan(
                            &targets,
                            ScanStop::Cancelled,
                            tip_height,
                            total_scanned_globally,
                            all_events,
                        )
                        .await;
                }
                // A Partial scan that reached its block limit on this batch ends
                // through the block limit path below, which runs the post-scan monitor.
                let block_limit_reached =
                    matches!(mode, ScanMode::Partial { max_blocks } if total_scanned_globally >= max_blocks);
                if !block_limit_reached && self.deadline_short_of(&targets, tip_height) {
                    info!(last_scanned_block = max_new_height_in_batch; "Scan deadline reached");
                    return self
                        .stop_scan(&targets, deadline_stop, tip_height, total_scanned_globally, all_events)
                        .await;
                }
            }
            if let ScanMode::Partial { max_blocks } = mode
                && total_scanned_globally >= max_blocks
            {
                info!(last_scanned_block = max_new_height_in_batch; "Scan completed successfully up to stop height");
                self.finish_pass(&targets, ScanStop::BlockLimit, &mut all_events, max_buffered_events)
                    .await?;
                return self
                    .stop_scan(
                        &targets,
                        ScanStop::BlockLimit,
                        tip_height,
                        total_scanned_globally,
                        all_events,
                    )
                    .await;
            }
            if is_batch_empty {
                if let Some(token) = &cancel_token
                    && token.is_cancelled()
                {
                    return self
                        .stop_scan(
                            &targets,
                            ScanStop::Cancelled,
                            tip_height,
                            total_scanned_globally,
                            all_events,
                        )
                        .await;
                }
                // The pass stopped below an account further ahead: scan on from
                // there. Blocks were scanned, so the lagging cursors moved up.
                if next_horizon_height.is_some() && scanned_in_pass {
                    continue;
                }
                // Settle pending transactions before reporting completion, and
                // before `wait_for_next_poll_cycle` moves the cursor back a block.
                self.finish_pass(&targets, ScanStop::CaughtUp, &mut all_events, max_buffered_events)
                    .await?;

                if let ScanMode::Continuous { poll_interval } = mode {
                    if self.deadline_passed() {
                        return self
                            .stop_scan(
                                &targets,
                                ScanStop::ContinuousDeadline,
                                tip_height,
                                total_scanned_globally,
                                all_events,
                            )
                            .await;
                    }
                    // Wake up at the deadline rather than sleep past it.
                    let poll_interval = match self.deadline {
                        Some(deadline) => poll_interval.min(deadline.saturating_duration_since(Instant::now())),
                        None => poll_interval,
                    };
                    self.wait_for_next_poll_cycle(
                        &mut targets,
                        &db_handler,
                        poll_interval,
                        &cancel_token,
                        scanner,
                        scanning_offset,
                    )
                    .await?;
                    refresh_tip = true;
                    continue;
                }

                return self
                    .stop_scan(
                        &targets,
                        ScanStop::CaughtUp,
                        tip_height,
                        total_scanned_globally,
                        all_events,
                    )
                    .await;
            }
        }
    }

    /// Sends on the events the block processor emitted for the last batch.
    async fn forward_block_events(&self, block_events: &mut mpsc::UnboundedReceiver<ProcessingEvent>) {
        while let Ok(event) = block_events.try_recv() {
            self.events.send(event).await;
        }
    }

    fn push_events_with_limit(
        all_events: &mut VecDeque<WalletEvent>,
        events: Vec<WalletEvent>,
        max_buffered_events: Option<usize>,
    ) {
        all_events.extend(events);
        if let Some(limit) = max_buffered_events {
            while all_events.len() > limit {
                all_events.pop_front();
            }
        }
    }

    /// Rolls back reorged accounts and moves their cursors to the fork. Returns
    /// whether any cursor moved. A cancel stops the check; the caller then sees
    /// the cancelled token.
    async fn check_global_reorgs(
        &self,
        targets: &mut [AccountSyncTarget],
        db_handler: &ScanDbHandler<ChannelEventSender>,
        scanner: &mut HttpBlockchainScanner<KeyManager>,
        scanning_offset: u64,
        cancel: &Option<CancellationToken>,
    ) -> Result<bool, ScanError> {
        let mut rewound = false;
        if targets.is_empty() {
            return Ok(rewound);
        }

        for target in targets {
            // The connection is released before the reorg is reported, which can
            // wait on a slow consumer.
            let mut conn = db_handler.get_connection().await?;
            let res = unless_cancelled(
                cancel,
                reorg::handle_reorgs(scanner, &mut conn, target.account.id, self.webhook_config.clone()),
            )
            .await;
            drop(conn);
            let Some(res) = res else {
                return Ok(rewound);
            };
            let res = res?;

            if let Some(info) = res.reorg_information {
                let resume_height = self
                    .report_rollback(
                        &target.account,
                        info,
                        res.resume_height,
                        scanning_offset,
                        &self.client,
                        scanner,
                        cancel,
                    )
                    .await?;
                let Some(resume_height) = resume_height else {
                    return Ok(rewound);
                };
                target.next_block_to_scan = resume_height;
                rewound = true;
            }
        }
        Ok(rewound)
    }

    async fn wait_for_next_poll_cycle(
        &self,
        targets: &mut [AccountSyncTarget],
        db_handler: &ScanDbHandler<ChannelEventSender>,
        interval: std::time::Duration,
        cancel: &Option<CancellationToken>,
        scanner: &mut HttpBlockchainScanner<KeyManager>,
        scanning_offset: u64,
    ) -> Result<(), ScanError> {
        for target in targets.iter() {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::Waiting {
                    account_id: target.account.id,
                    resume_in: interval,
                }))
                .await;
        }

        // A cancel here is picked up at the top of the scan loop, with every
        // cursor still just past the last scanned block.
        if unless_cancelled(cancel, tokio::time::sleep(interval)).await.is_none() {
            return Ok(());
        }
        let before: Vec<u64> = targets.iter().map(|target| target.next_block_to_scan).collect();
        self.check_global_reorgs(targets, db_handler, scanner, scanning_offset, cancel)
            .await?;
        if cancel.as_ref().is_some_and(|token| token.is_cancelled()) {
            return Ok(());
        }
        // Rescan the last block of every account the reorg check did not move.
        for (target, height) in targets.iter_mut().zip(before) {
            if target.next_block_to_scan == height {
                target.next_block_to_scan = height.saturating_sub(1);
            }
        }
        Ok(())
    }

    /// Sends each account's terminal event and returns the scan result.
    async fn stop_scan(
        &self,
        targets: &[AccountSyncTarget],
        stop: ScanStop,
        tip_height: u64,
        total_blocks_scanned: u64,
        events: VecDeque<WalletEvent>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let more_blocks = self
            .send_terminal_events(targets, stop, tip_height, total_blocks_scanned)
            .await;
        Ok((events.into_iter().collect(), more_blocks))
    }

    /// Sends one terminal event per account and returns whether blocks remain.
    ///
    /// A Full or Partial budget stop at or past `tip_height` is reported as `Completed`.
    async fn send_terminal_events(
        &self,
        targets: &[AccountSyncTarget],
        stop: ScanStop,
        tip_height: u64,
        total_blocks_scanned: u64,
    ) -> bool {
        let mut more_blocks = false;
        for target in targets {
            let account_id = target.account.id;
            let last_scanned_height = target.next_block_to_scan.saturating_sub(1);
            let event = match stop {
                ScanStop::Cancelled => {
                    more_blocks = true;
                    ScanStatusEvent::Cancelled {
                        account_id,
                        last_scanned_height,
                    }
                },
                ScanStop::ContinuousDeadline => {
                    more_blocks = true;
                    ScanStatusEvent::BudgetExhausted {
                        account_id,
                        last_scanned_height,
                        tip_height,
                    }
                },
                ScanStop::BlockLimit | ScanStop::Deadline if last_scanned_height < tip_height => {
                    more_blocks = true;
                    ScanStatusEvent::BudgetExhausted {
                        account_id,
                        last_scanned_height,
                        tip_height,
                    }
                },
                _ => ScanStatusEvent::Completed {
                    account_id,
                    final_height: last_scanned_height,
                    total_blocks_scanned,
                },
            };
            self.events.send_always(ProcessingEvent::ScanStatus(event)).await;
        }
        more_blocks
    }

    /// Reports a scan cancelled before every account was prepared, each at the
    /// last block stored for it.
    async fn cancelled_at_startup(&self, account_ids: &[i64]) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let mut heights = Vec::with_capacity(account_ids.len());
        {
            let conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
            for account_id in account_ids {
                let last_scanned_height =
                    db::get_latest_scanned_tip_block_by_account(&conn, *account_id)?.map_or(0, |block| block.height);
                heights.push((*account_id, last_scanned_height));
            }
        }
        for (account_id, last_scanned_height) in heights {
            self.events
                .send_always(ProcessingEvent::ScanStatus(ScanStatusEvent::Cancelled {
                    account_id,
                    last_scanned_height,
                }))
                .await;
        }
        Ok((Vec::new(), true))
    }

    /// Sends [`ScanStatusEvent::Failed`] for every account if the scan failed, each at the last block stored for it (0
    /// if that cannot be read at once: the scan may have failed for want of a connection), and passes the result on.
    async fn report_failure(
        &self,
        account_ids: &[i64],
        result: Result<(Vec<WalletEvent>, bool), ScanError>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let Err(error) = &result else {
            return result;
        };
        let heights: Vec<(i64, u64)> = {
            let conn = self.pool.try_get();
            account_ids
                .iter()
                .map(|account_id| {
                    let tip = conn
                        .as_ref()
                        .and_then(|conn| db::get_latest_scanned_tip_block_by_account(conn, *account_id).ok())
                        .flatten();
                    (*account_id, tip.map_or(0, |block| block.height))
                })
                .collect()
        };
        for (account_id, last_scanned_height) in heights {
            self.events
                .send_always(ProcessingEvent::ScanStatus(ScanStatusEvent::Failed {
                    account_id,
                    last_scanned_height,
                    error: error.to_string(),
                    retryable: error.is_retryable(),
                }))
                .await;
        }
        result
    }

    /// Runs the post-scan monitor if the scan pass stopped in a way that calls
    /// for it (see [`ScanStop::runs_post_scan`]), buffering its wallet events.
    async fn finish_pass(
        &self,
        targets: &[AccountSyncTarget],
        stop: ScanStop,
        all_events: &mut VecDeque<WalletEvent>,
        max_buffered_events: Option<usize>,
    ) -> Result<(), ScanError> {
        if !stop.runs_post_scan() {
            return Ok(());
        }
        let events = self.run_post_scan(targets, stop == ScanStop::CaughtUp).await?;
        Self::push_events_with_limit(all_events, events, max_buffered_events);
        Ok(())
    }

    /// Runs the transaction monitor for every account at the height it has been
    /// scanned to, after a scan pass.
    ///
    /// The block scan has already marked mined sends; this updates displayed
    /// transaction confirmations, confirms mined transactions at depth,
    /// rebroadcasts `Completed` transactions and asks the node about the mempool
    /// status of `Broadcast` ones. Its events are emitted (see
    /// [`Self::emit_monitor_events`]) and its wallet events returned.
    ///
    /// A failed node request does not fail the pass: the monitor logs it and
    /// leaves that transaction for the next cycle, and every other transaction
    /// and account is still monitored, so the scan still reports `Completed` or
    /// pauses normally and a Continuous scan keeps running. Should a node error
    /// still reach this point, it is logged and the next account is monitored.
    /// A database failure is [`ScanError::DbError`] (retried if the database was only busy); any other local failure
    /// is [`ScanError::Fatal`].
    ///
    /// When `caught_up`, it first settles outputs a reorg left `SpentUnconfirmed`
    /// (see [`Self::resolve_spent_unconfirmed`]): only then has the rescan re-read
    /// every block that could spend them again. Not at a block limit.
    async fn run_post_scan(
        &self,
        targets: &[AccountSyncTarget],
        caught_up: bool,
    ) -> Result<Vec<WalletEvent>, ScanError> {
        let mut wallet_events = Vec::new();
        for target in targets {
            // This sends the hashes of outputs a reorg left SpentUnconfirmed to the
            // node, which shows it outputs the wallet owns. Kept to those rows, and
            // only when caught up, as the price of settling them.
            let settled = if caught_up {
                self.resolve_spent_unconfirmed(target, true).await
            } else {
                Ok(())
            };
            match settled {
                Ok(()) => {},
                Err(ScanError::Intermittent(e)) => warn!(
                    account_id = target.account.id,
                    error:% = e;
                    "Base node request failed while verifying SpentUnconfirmed outputs; retrying next cycle"
                ),
                Err(e) => return Err(e),
            }
            let scanned_height = target.next_block_to_scan.saturating_sub(1);
            let monitor_res = match target
                .transaction_monitor
                .monitor_if_needed(&self.client, &self.pool, target.account.id, scanned_height)
                .await
            {
                Ok(monitor_res) => monitor_res,
                Err(e) if e.downcast_ref::<NodeRequestError>().is_some() => {
                    warn!(
                        account_id = target.account.id,
                        error:% = e;
                        "Base node request failed while monitoring transactions; retrying next cycle"
                    );
                    continue;
                },
                Err(e) => return Err(local_error(e)),
            };

            wallet_events.extend(monitor_res.wallet_events.clone());
            self.emit_monitor_events(target.account.id, scanned_height, monitor_res)
                .await;
        }
        Ok(wallet_events)
    }

    /// Sends the displayed transactions the monitor updated.
    ///
    /// They go out twice: as [`ProcessingEvent::TransactionsUpdated`] and as
    /// [`ProcessingEvent::TransactionsReady`] with `is_initial_sync: false`.
    /// Consumers that treat `TransactionsReady` as "new transactions found" see
    /// every monitor update (a confirmation count, a status change) as a new
    /// transaction and must de-duplicate. This is the library's public event
    /// contract and is kept as is.
    async fn emit_monitor_events(&self, account_id: i64, height: u64, res: MonitoringResult) {
        if !res.updated_displayed_transactions.is_empty() {
            self.events
                .send(ProcessingEvent::TransactionsUpdated(TransactionsUpdatedEvent {
                    account_id,
                    updated_transactions: res.updated_displayed_transactions.clone(),
                }))
                .await;
            self.events
                .send(ProcessingEvent::TransactionsReady(DisplayedTransactionsEvent {
                    account_id,
                    transactions: res.updated_displayed_transactions,
                    block_height: Some(height),
                    is_initial_sync: false,
                }))
                .await;
        }
    }

    /// Reports a committed rollback and returns the height to resume from, or
    /// `None` if `cancel` fired first.
    ///
    /// A fork below every stored tip block (`resume_height == 0`) resumes at the
    /// birthday, which must not be above the chain tip. If that lookup fails or
    /// is cancelled, the reorg is still reported, with `new_height: 0`: the
    /// rolled back tip blocks are gone, so it could not be reported later.
    #[allow(clippy::too_many_arguments)]
    async fn report_rollback(
        &self,
        account: &AccountRow,
        info: reorg::ReorgInformation,
        resume_height: u64,
        scanning_offset: u64,
        wallet_client: &WalletHttpClient,
        scanner: &mut HttpBlockchainScanner<KeyManager>,
        cancel: &Option<CancellationToken>,
    ) -> Result<Option<u64>, ScanError> {
        if let Some(dir) = &self.burn_proofs_dir {
            for (claim_public_key, commitment) in &info.invalidated_burn_proof_files {
                if let Err(error) =
                    crate::transactions::burn::proof_files::remove_proof_file(dir, claim_public_key, commitment).await
                {
                    warn!(error:% = error; "Could not remove invalidated burn proof file");
                }
            }
        }
        if resume_height != 0 {
            self.emit_reorg_event(account.id, info, resume_height).await;
            return Ok(Some(resume_height));
        }
        let lookup = async {
            let birthday = self.birthday_height(account, scanning_offset, wallet_client).await?;
            let tip = scanner
                .get_tip_info()
                .await
                .map_err(|e| ScanError::Intermittent(e.to_string()))?
                .best_block_height;
            if birthday > tip {
                return Err(ScanError::Intermittent(format!(
                    "Base node reported birthday height {birthday} above its tip {tip}"
                )));
            }
            Ok(birthday)
        };
        match unless_cancelled(cancel, lookup).await {
            Some(Ok(birthday)) => {
                self.emit_reorg_event(account.id, info, birthday).await;
                Ok(Some(birthday))
            },
            Some(Err(e)) => {
                self.emit_reorg_event(account.id, info, 0).await;
                Err(e)
            },
            None => {
                self.emit_reorg_event(account.id, info, 0).await;
                Ok(None)
            },
        }
    }

    async fn emit_reorg_event(&self, account_id: i64, reorg_info: reorg::ReorgInformation, resume_height: u64) {
        self.events
            .send_always(ProcessingEvent::ReorgDetected(ReorgDetectedEvent {
                account_id,
                reorg_from_height: reorg_info.rolled_back_from_height,
                new_height: resume_height,
                blocks_rolled_back: reorg_info.rolled_back_blocks_count,
                invalidated_output_hashes: reorg_info.invalidated_output_hashes,
                cancelled_transaction_ids: reorg_info.cancelled_transaction_ids,
                reorganized_displayed_transactions: reorg_info.reorganized_displayed_transactions,
            }))
            .await;
    }

    /// Runs the three-phase fast sync strategy.
    #[allow(clippy::too_many_lines)]
    async fn run_fast_sync(
        &self,
        mut targets: Vec<AccountSyncTarget>,
        safety_buffer: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let mut all_events = Vec::new();

        // Get chain tip to compute fast_sync_target
        let tip_response = self.client.get_tip_info().await.map_err(node_request_error)?;
        let tip_height = tip_response
            .metadata
            .as_ref()
            .map(|m| m.best_block_height())
            .unwrap_or(0);
        let fast_sync_target = tip_height.saturating_sub(safety_buffer);

        info!(
            tip = tip_height,
            fast_sync_target = fast_sync_target,
            safety_buffer = safety_buffer;
            "Starting fast sync"
        );

        // --- Phase 1: Fast UTXO scan (birthday -> fast_sync_target, exclude_spent=true) ---
        for target in &targets {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseStarted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::FastUtxoScan,
                    from_height: target.next_block_to_scan,
                    to_height: Some(fast_sync_target),
                }))
                .await;
        }

        let (events, stop, fast_scanned) = self
            .fast_sync_loop(&mut targets, fast_sync_target, tip_height, &cancel_token)
            .await?;
        all_events.extend(events);
        if stop != ScanStop::CaughtUp {
            let more_blocks = self
                .send_terminal_events(&targets, stop, tip_height, fast_scanned)
                .await;
            return Ok((all_events, more_blocks));
        }

        for target in &targets {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseCompleted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::FastUtxoScan,
                }))
                .await;
        }

        // Phase 1 ended on its last batch after the deadline: do not start phase 2.
        // A phase 1 with nothing to scan does not count, or the scan could never progress.
        if fast_scanned > 0 && self.deadline_short_of(&targets, tip_height) {
            let more_blocks = self
                .send_terminal_events(&targets, ScanStop::Deadline, tip_height, fast_scanned)
                .await;
            return Ok((all_events, more_blocks));
        }

        // --- Phase 2: Recent full scan (fast_sync_target -> tip) ---
        // Targets already have next_block_to_scan set to fast_sync_target + 1
        // from Phase 1, so no reset needed.
        for target in &targets {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseStarted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::RecentFullScan,
                    from_height: fast_sync_target,
                    to_height: None,
                }))
                .await;
        }

        // Phase 2 uses the same simple loop pattern as fast_sync_loop but without
        // exclude_spent, effectively doing a full scan of recent blocks.
        let (events, stop, recent_scanned) = self
            .recent_full_scan_loop(&mut targets, tip_height, &cancel_token)
            .await?;
        all_events.extend(events);
        let total_scanned = fast_scanned.saturating_add(recent_scanned);
        if stop != ScanStop::CaughtUp {
            let more_blocks = self
                .send_terminal_events(&targets, stop, tip_height, total_scanned)
                .await;
            return Ok((all_events, more_blocks));
        }

        for target in &targets {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseCompleted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::RecentFullScan,
                }))
                .await;
        }

        info!("Fast sync completed (wallet is now usable; run backfill separately for full history)");
        let more_blocks = self
            .send_terminal_events(&targets, ScanStop::CaughtUp, tip_height, total_scanned)
            .await;
        Ok((all_events, more_blocks))
    }

    /// Runs the history backfill phase separately.
    ///
    /// Scans from each account's birthday to `backfill_to_height` with full block
    /// processing (outputs + inputs) using backfill mode (OR IGNORE for duplicates,
    /// SpentUnconfirmed status for new outputs). After scanning, resolves
    /// SpentUnconfirmed outputs by checking inputs and verifying against the base node.
    /// A backfill that fails sends [`ScanStatusEvent::Failed`] for each account before it returns the error.
    pub async fn run_backfill(
        &self,
        accounts: Vec<AccountRow>,
        password: &str,
        backfill_to_height: u64,
        scanning_offset: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        let account_ids: Vec<i64> = accounts.iter().map(|account| account.id).collect();
        let result = self
            .backfill_accounts(accounts, password, backfill_to_height, scanning_offset, cancel_token)
            .await;
        self.report_failure(&account_ids, result).await
    }

    async fn backfill_accounts(
        &self,
        accounts: Vec<AccountRow>,
        password: &str,
        backfill_to_height: u64,
        scanning_offset: u64,
        cancel_token: Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        if accounts.is_empty() {
            return Ok((Vec::new(), false));
        }

        let mut conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
        let account_ids: Vec<i64> = accounts.iter().map(|account| account.id).collect();

        let first_km = accounts
            .first()
            .expect("is already checked")
            .get_key_manager(password)?;
        let mut shared_reorg_scanner = self.create_reorg_scanner(first_km).await?;

        let mut targets = Vec::with_capacity(accounts.len());
        for account in accounts {
            let target = self
                .prepare_target(
                    account,
                    password,
                    &self.client,
                    scanning_offset,
                    &mut conn,
                    &mut shared_reorg_scanner,
                    &cancel_token,
                )
                .await?;
            let Some(mut target) = target else {
                return self.cancelled_at_startup(&account_ids).await;
            };

            // Backfill always rescans from the account birthday. prepare_target
            // resumes from the last scanned tip block, which after a fast sync
            // sits at (or near) the chain tip — that is past backfill_to_height,
            // so without this reset the backfill range would be empty and no
            // history would be filled in. Idempotent (OR IGNORE) inserts in
            // backfill mode make rescanning already-recorded blocks safe.
            target.next_block_to_scan = self
                .birthday_height(&target.account, scanning_offset, &self.client)
                .await?;
            targets.push(target);
        }

        let mut all_events = Vec::new();

        for target in &targets {
            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseStarted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::HistoryBackfill,
                    from_height: target.next_block_to_scan,
                    to_height: Some(backfill_to_height),
                }))
                .await;
        }

        let (events, stop, total_scanned) = self
            .backfill_loop(&mut targets, backfill_to_height, &cancel_token)
            .await?;
        all_events.extend(events);
        if stop != ScanStop::CaughtUp {
            let more_blocks = self
                .send_terminal_events(&targets, stop, backfill_to_height, total_scanned)
                .await;
            return Ok((all_events, more_blocks));
        }

        for target in &targets {
            self.resolve_spent_unconfirmed(target, false).await?;

            self.events
                .send(ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseCompleted {
                    account_id: target.account.id,
                    phase: FastSyncPhase::HistoryBackfill,
                }))
                .await;
        }

        info!("History backfill completed");
        let more_blocks = self
            .send_terminal_events(&targets, ScanStop::CaughtUp, backfill_to_height, total_scanned)
            .await;
        Ok((all_events, more_blocks))
    }

    /// Phase 1: Fast sync loop scanning only unspent outputs.
    async fn fast_sync_loop(
        &self,
        targets: &mut [AccountSyncTarget],
        end_height: u64,
        tip_height: u64,
        cancel_token: &Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, ScanStop, u64), ScanError> {
        let mut all_events = Vec::new();
        let mut state_manager = ScannerStateManager::new();
        let mut total_scanned = 0u64;

        let all_accounts: Vec<(i64, PrivateKey)> = targets
            .iter()
            .map(|target| (target.account.id, target.view_key.clone()))
            .collect();
        let (block_events_tx, mut block_events) = mpsc::unbounded_channel();
        let mut block_processor = BlockProcessor::with_event_sender(
            all_accounts,
            ChannelEventSender::new(block_events_tx),
            false,
            self.required_confirmations,
        );
        // This phase scans with `exclude_inputs`, so no send can be matched here.
        block_processor.set_inputs_excluded(true);
        let mut db_handler = ScanDbHandler::new(self.pool.clone(), block_processor);

        let global_next_block = targets.iter().map(|t| t.next_block_to_scan).min().unwrap_or(0);
        let active_account_ids: Vec<i64> = targets
            .iter()
            .filter(|t| t.next_block_to_scan <= end_height)
            .map(|t| t.account.id)
            .collect();

        if active_account_ids.is_empty() || global_next_block > end_height {
            return Ok((all_events, ScanStop::CaughtUp, 0));
        }

        let (scanner, mut scanner_config) = state_manager
            .get_scanner_and_config(
                &active_account_ids,
                global_next_block,
                Some(end_height),
                self.batch_size,
                targets,
                &self.base_url,
                self.processing_threads,
                &self.retry_config,
            )
            .await?;

        // Set exclude_spent and exclude_inputs for fast sync
        scanner_config.exclude_spent = true;
        scanner_config.exclude_inputs = true;

        let mut utxo_stream = scanner.scan_blocks(&scanner_config).await.map_err(scanner_error)?;

        let mut stop = ScanStop::CaughtUp;
        while let Some(response) = utxo_stream.recv().await {
            if let Some(token) = cancel_token
                && token.is_cancelled()
            {
                stop = ScanStop::Cancelled;
                break;
            }

            let scanned_blocks = response.map_err(scanner_error)?;
            if scanned_blocks.is_empty() {
                break;
            }
            total_scanned = total_scanned.saturating_add(scanned_blocks.len() as u64);

            let shared_blocks = Arc::new(scanned_blocks);

            for account_id in &active_account_ids {
                let Some(target) = targets.iter_mut().find(|t| t.account.id == *account_id) else {
                    continue;
                };

                let events = db_handler
                    .process_blocks(
                        shared_blocks.clone(),
                        *account_id,
                        false,
                        self.webhook_config.clone(),
                        target.next_block_to_scan,
                    )
                    .await?;
                self.forward_block_events(&mut block_events).await;
                all_events.extend(events);

                if let Some(last) = shared_blocks.last() {
                    target.next_block_to_scan = next_block_height(last.height)?;

                    self.events
                        .send(ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                            account_id: target.account.id,
                            current_height: last.height,
                            tip_height: tip_height.max(last.height),
                            blocks_scanned: total_scanned,
                        }))
                        .await;
                }
            }

            // Past the deadline, stop at this batch: out of budget if an account is
            // still below the end, otherwise done (the rest of the stream is past it).
            if self.deadline_passed() {
                if self.deadline_short_of(targets, end_height) {
                    stop = ScanStop::Deadline;
                }
                break;
            }
        }

        Ok((all_events, stop, total_scanned))
    }

    /// Phase 2: Full scan of recent blocks from fast_sync_target to tip.
    async fn recent_full_scan_loop(
        &self,
        targets: &mut [AccountSyncTarget],
        tip_height: u64,
        cancel_token: &Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, ScanStop, u64), ScanError> {
        let mut all_events = Vec::new();
        let mut state_manager = ScannerStateManager::new();
        let mut total_scanned = 0u64;

        let all_accounts: Vec<(i64, PrivateKey)> = targets
            .iter()
            .map(|target| (target.account.id, target.view_key.clone()))
            .collect();
        let (block_events_tx, mut block_events) = mpsc::unbounded_channel();
        let block_processor = BlockProcessor::with_event_sender(
            all_accounts,
            ChannelEventSender::new(block_events_tx),
            false,
            self.required_confirmations,
        );
        let mut db_handler = ScanDbHandler::new(self.pool.clone(), block_processor);

        let global_next_block = targets.iter().map(|t| t.next_block_to_scan).min().unwrap_or(0);
        let active_account_ids: Vec<i64> = targets.iter().map(|t| t.account.id).collect();

        let (scanner, scanner_config) = state_manager
            .get_scanner_and_config(
                &active_account_ids,
                global_next_block,
                None, // scan to tip
                self.batch_size,
                targets,
                &self.base_url,
                self.processing_threads,
                &self.retry_config,
            )
            .await?;

        let mut utxo_stream = scanner.scan_blocks(&scanner_config).await.map_err(scanner_error)?;

        let mut stop = ScanStop::CaughtUp;
        while let Some(response) = utxo_stream.recv().await {
            if let Some(token) = cancel_token
                && token.is_cancelled()
            {
                stop = ScanStop::Cancelled;
                break;
            }

            let scanned_blocks = response.map_err(scanner_error)?;
            if scanned_blocks.is_empty() {
                break;
            }
            total_scanned = total_scanned.saturating_add(scanned_blocks.len() as u64);

            let shared_blocks = Arc::new(scanned_blocks);

            for account_id in &active_account_ids {
                let Some(target) = targets.iter_mut().find(|t| t.account.id == *account_id) else {
                    continue;
                };

                let has_pending_outbound = target
                    .transaction_monitor
                    .refresh_pending_outbound(&self.pool, target.account.id)
                    .map_err(local_error)?;
                let events = db_handler
                    .process_blocks(
                        shared_blocks.clone(),
                        *account_id,
                        has_pending_outbound,
                        self.webhook_config.clone(),
                        target.next_block_to_scan,
                    )
                    .await?;
                self.forward_block_events(&mut block_events).await;
                all_events.extend(events);

                if let Some(last) = shared_blocks.last() {
                    target.next_block_to_scan = next_block_height(last.height)?;

                    self.events
                        .send(ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                            account_id: target.account.id,
                            current_height: last.height,
                            tip_height: tip_height.max(last.height),
                            blocks_scanned: total_scanned,
                        }))
                        .await;
                }
            }

            // Past the deadline, stop at this batch: out of budget if an account is
            // still below the end, otherwise done (the rest of the stream is past it).
            if self.deadline_passed() {
                if self.deadline_short_of(targets, tip_height) {
                    stop = ScanStop::Deadline;
                }
                break;
            }
        }

        // The end of the fast sync: settle pending transactions once, at the
        // height each account reached. Not when cancelled or out of time.
        if stop.runs_post_scan() {
            all_events.extend(self.run_post_scan(targets, stop == ScanStop::CaughtUp).await?);
        }

        Ok((all_events, stop, total_scanned))
    }

    /// Phase 3: Backfill loop scanning full blocks with OR IGNORE for existing data.
    async fn backfill_loop(
        &self,
        targets: &mut [AccountSyncTarget],
        end_height: u64,
        cancel_token: &Option<CancellationToken>,
    ) -> Result<(Vec<WalletEvent>, ScanStop, u64), ScanError> {
        let mut all_events = Vec::new();
        let mut state_manager = ScannerStateManager::new();
        let mut total_scanned = 0u64;

        let all_accounts: Vec<(i64, PrivateKey)> = targets
            .iter()
            .map(|target| (target.account.id, target.view_key.clone()))
            .collect();
        let (block_events_tx, mut block_events) = mpsc::unbounded_channel();
        let mut block_processor = BlockProcessor::with_event_sender(
            all_accounts,
            ChannelEventSender::new(block_events_tx),
            false,
            self.required_confirmations,
        );
        block_processor.set_backfill_mode(true);
        let mut db_handler = ScanDbHandler::new(self.pool.clone(), block_processor);

        let global_next_block = targets.iter().map(|t| t.next_block_to_scan).min().unwrap_or(0);
        let active_account_ids: Vec<i64> = targets
            .iter()
            .filter(|t| t.next_block_to_scan <= end_height)
            .map(|t| t.account.id)
            .collect();

        if active_account_ids.is_empty() || global_next_block > end_height {
            return Ok((all_events, ScanStop::CaughtUp, 0));
        }

        let (scanner, scanner_config) = state_manager
            .get_scanner_and_config(
                &active_account_ids,
                global_next_block,
                Some(end_height),
                self.batch_size,
                targets,
                &self.base_url,
                self.processing_threads,
                &self.retry_config,
            )
            .await?;

        let mut utxo_stream = scanner.scan_blocks(&scanner_config).await.map_err(scanner_error)?;

        let mut stop = ScanStop::CaughtUp;
        while let Some(response) = utxo_stream.recv().await {
            if let Some(token) = cancel_token
                && token.is_cancelled()
            {
                stop = ScanStop::Cancelled;
                break;
            }

            let scanned_blocks = response.map_err(scanner_error)?;
            if scanned_blocks.is_empty() {
                break;
            }
            total_scanned = total_scanned.saturating_add(scanned_blocks.len() as u64);

            let shared_blocks = Arc::new(scanned_blocks);

            for account_id in &active_account_ids {
                let Some(target) = targets.iter_mut().find(|t| t.account.id == *account_id) else {
                    continue;
                };

                let events = db_handler
                    .process_blocks(
                        shared_blocks.clone(),
                        *account_id,
                        false,
                        self.webhook_config.clone(),
                        target.next_block_to_scan,
                    )
                    .await?;
                self.forward_block_events(&mut block_events).await;
                all_events.extend(events);

                if let Some(last) = shared_blocks.last() {
                    target.next_block_to_scan = next_block_height(last.height)?;

                    self.events
                        .send(ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                            account_id: target.account.id,
                            current_height: last.height,
                            tip_height: end_height.max(last.height),
                            blocks_scanned: total_scanned,
                        }))
                        .await;
                }
            }

            // Past the deadline, stop at this batch: out of budget if an account is
            // still below the end, otherwise done (the rest of the stream is past it).
            if self.deadline_passed() {
                if self.deadline_short_of(targets, end_height) {
                    stop = ScanStop::Deadline;
                }
                break;
            }
        }

        Ok((all_events, stop, total_scanned))
    }

    /// Resolves the account's SpentUnconfirmed outputs (left by backfill, or by a
    /// reorg that removed their spends):
    /// 1. Mark outputs with matching inputs as Spent
    /// 2. Mark older copies of a re-created output as Spent
    /// 3. Verify remaining outputs against the base node
    ///
    /// With `only_unsettled_by_reorg`, steps 2 and 3 only take rows whose spend a
    /// reorg removed, leaving an unfinished backfill's rows to the backfill.
    async fn resolve_spent_unconfirmed(
        &self,
        target: &AccountSyncTarget,
        only_unsettled_by_reorg: bool,
    ) -> Result<(), ScanError> {
        let unresolved = {
            let mut conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
            let marked_spent = crate::db::resolve_spent_unconfirmed_with_inputs(&conn, target.account.id)
                .map_err(ScanError::DbError)?;
            info!(
                account_id = target.account.id,
                marked_spent = marked_spent;
                "Resolved SpentUnconfirmed outputs with matching inputs"
            );
            // Before asking the node: it answers per hash, for the copy on chain now. In one transaction so an
            // input is never left without its debit.
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| ScanError::DbError(WalletDbError::from(e)))?;
            let superseded =
                crate::db::resolve_spent_unconfirmed_with_newer_copy(&tx, target.account.id, only_unsettled_by_reorg)
                    .map_err(ScanError::DbError)?;
            tx.commit().map_err(|e| ScanError::DbError(WalletDbError::from(e)))?;
            info!(
                account_id = target.account.id,
                marked_spent = superseded;
                "Resolved SpentUnconfirmed outputs re-created later on chain"
            );
            crate::db::get_unresolved_spent_unconfirmed_outputs(&conn, target.account.id, only_unsettled_by_reorg)
                .map_err(ScanError::DbError)?
        };

        if !unresolved.is_empty() {
            info!(
                account_id = target.account.id,
                count = unresolved.len();
                "Verifying remaining SpentUnconfirmed outputs against base node"
            );
            self.verify_spent_unconfirmed_outputs(target, &unresolved).await?;
        }
        Ok(())
    }

    /// Verifies remaining SpentUnconfirmed outputs against the base node using
    /// the `get_utxos_deleted_info` endpoint. If `spent_in_header` is present,
    /// the output is confirmed Spent and an input record + debit balance change
    /// are created so the balance sums correctly. Otherwise it's marked Unspent.
    async fn verify_spent_unconfirmed_outputs(
        &self,
        target: &AccountSyncTarget,
        unresolved: &[crate::db::UnresolvedSpentOutput],
    ) -> Result<(), ScanError> {
        use std::collections::HashMap;

        // One per hash: an older copy with a newer active one was resolved without the node.
        let hash_to_output: HashMap<Vec<u8>, &crate::db::UnresolvedSpentOutput> =
            unresolved.iter().map(|o| (o.output_hash.clone(), o)).collect();

        let all_output_hashes: Vec<Vec<u8>> = unresolved.iter().map(|o| o.output_hash.clone()).collect();

        // A spend above the account's scanned tip is left to the scan, which
        // records it in the block it reads, with reorg detection.
        let scanned_height = {
            let conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
            crate::db::get_latest_scanned_tip_block_by_account(&conn, target.account.id)
                .map_err(ScanError::DbError)?
                .map_or(0, |tip| tip.height)
        };

        // Phase 1: Collect all network results before touching the database
        enum VerifyAction {
            ConfirmSpent {
                output_id: i64,
                value: u64,
                spent_height: u64,
                spent_block_hash: Vec<u8>,
            },
            MarkUnspent {
                output_id: i64,
            },
        }

        let mut actions = Vec::new();
        let mut answered = std::collections::HashSet::new();

        for output_hashes in all_output_hashes.chunks(50) {
            let response = self
                .client
                .get_utxos_deleted_info(output_hashes.to_vec())
                .await
                .map_err(|e| ScanError::Intermittent(format!("Failed to query UTXO deleted info: {}", e)))?;

            for utxo_info in &response.utxos {
                let Some(output) = hash_to_output.get(&utxo_info.utxo_hash) else {
                    continue;
                };
                // One answer per output: a hash listed twice is settled by its first answer.
                if !answered.insert(output.output_id) {
                    continue;
                }

                if let Some((spent_height, spent_block_hash)) = &utxo_info.spent_in_header {
                    if *spent_height > scanned_height {
                        continue;
                    }
                    actions.push(VerifyAction::ConfirmSpent {
                        output_id: output.output_id,
                        value: output.value,
                        spent_height: *spent_height,
                        spent_block_hash: spent_block_hash.clone(),
                    });
                } else if utxo_info.found_in_header.is_some() {
                    actions.push(VerifyAction::MarkUnspent {
                        output_id: output.output_id,
                    });
                } else {
                    trace!(
                        account = &*target.account.friendly_name,
                        output_hash = &*utxo_info.utxo_hash.to_hex();
                        "Output unknown by base node, status kept as SpentUnconfirmed"
                    );
                }
            }
        }

        // Phase 2: Apply all DB writes in a single transaction so a mid-loop
        // failure cannot leave a half-written spend (an input without its debit
        // balance change, or a status update without a matching input).
        let mut conn = self.pool.get().map_err(|e| ScanError::DbError(e.into()))?;
        // BEGIN IMMEDIATE for the same reason as everywhere else in this crate: a
        // deferred read->write upgrade can fail with SQLITE_BUSY_SNAPSHOT in WAL
        // mode, which `busy_timeout` does not retry.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| ScanError::DbError(WalletDbError::from(e)))?;
        let mut marked_unspent = 0u64;
        let mut confirmed_spent = 0u64;

        for action in &actions {
            match action {
                VerifyAction::ConfirmSpent {
                    output_id,
                    value,
                    spent_height,
                    spent_block_hash,
                } => {
                    let input_id = crate::db::insert_input(
                        &tx,
                        target.account.id,
                        *output_id,
                        *spent_height,
                        spent_block_hash,
                        0, // timestamp not available from deleted info
                    )
                    .map_err(ScanError::DbError)?;

                    let change = crate::models::BalanceChange {
                        account_id: target.account.id,
                        caused_by_output_id: None,
                        caused_by_input_id: Some(input_id),
                        description: "Output spent (verified by base node)".to_string(),
                        balance_credit: 0.into(),
                        balance_debit: (*value).into(),
                        effective_date: chrono::Utc::now().naive_utc(),
                        effective_height: *spent_height,
                        claimed_recipient_address: None,
                        claimed_sender_address: None,
                        memo_hex: None,
                        memo_parsed: None,
                        claimed_fee: None,
                        claimed_amount: None,
                        is_reversal: false,
                        reversal_of_balance_change_id: None,
                        is_reversed: false,
                    };
                    crate::db::insert_balance_change_if_not_exists(&tx, &change).map_err(ScanError::DbError)?;

                    crate::db::update_output_status(&tx, *output_id, OutputStatus::Spent)
                        .map_err(ScanError::DbError)?;
                    confirmed_spent = confirmed_spent.saturating_add(1);
                },
                VerifyAction::MarkUnspent { output_id } => {
                    // An output the wallet cannot spend alone is invalidated rather than made spendable, which
                    // queues its own webhook
                    crate::db::update_output_status(&tx, *output_id, OutputStatus::Unspent)
                        .map_err(ScanError::DbError)?;
                    marked_unspent = marked_unspent.saturating_add(1);
                },
            }
        }

        tx.commit().map_err(|e| ScanError::DbError(WalletDbError::from(e)))?;

        info!(
            account_id = target.account.id,
            marked_unspent = marked_unspent,
            confirmed_spent = confirmed_spent;
            "Verified SpentUnconfirmed outputs against base node"
        );

        Ok(())
    }

    async fn create_reorg_scanner(
        &self,
        key_manager: KeyManager,
    ) -> Result<HttpBlockchainScanner<KeyManager>, ScanError> {
        // Only reads headers for reorg checks and is shared by every account, so the output tag is never read
        HttpBlockchainScanner::new(self.base_url.clone(), vec![(0, key_manager)], OPTIMAL_SCANNING_THREADS)
            .await
            .map_err(|e| ScanError::Intermittent(e.to_string()))
    }
}

/// Unix timestamp (seconds) of the wallet birthday, moved back by `scanning_offset` days.
///
/// `birthday_days` counts days since `BIRTHDAY_GENESIS_FROM_UNIX_EPOCH`. Returns an error
/// instead of overflowing when the stored birthday is out of range (e.g. a negative value
/// read back from the database).
fn birthday_timestamp(birthday_days: u64, scanning_offset: u64) -> Result<u64, ScanError> {
    const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
    let days = birthday_days.saturating_sub(scanning_offset);
    days.checked_mul(SECONDS_PER_DAY)
        .and_then(|seconds| seconds.checked_add(BIRTHDAY_GENESIS_FROM_UNIX_EPOCH))
        .ok_or_else(|| {
            ScanError::Fatal(anyhow::anyhow!(
                "Wallet birthday of {birthday_days} days is out of range"
            ))
        })
}

/// Awaits `future`, or returns `None` if `cancel` fires first.
async fn unless_cancelled<T>(cancel: &Option<CancellationToken>, future: impl Future<Output = T>) -> Option<T> {
    match cancel {
        Some(token) => tokio::select! {
            output = future => Some(output),
            () = token.cancelled() => None,
        },
        None => Some(future.await),
    }
}

/// Maps a block scanner error to a scan error. Bad block data from the node is reported as
/// `InvalidNodeData` so the operator can tell it apart from connectivity trouble.
pub(crate) fn scanner_error(e: WalletError) -> ScanError {
    match e {
        WalletError::ScanningError(ScanningError::InvalidBlockData(msg)) => ScanError::InvalidNodeData(msg),
        e => ScanError::Intermittent(e.to_string()),
    }
}

/// Maps a local failure: a database error stays `DbError`, so that a briefly busy database is retried; anything else
/// is `Fatal`.
pub(crate) fn local_error(e: anyhow::Error) -> ScanError {
    let e = match e.downcast::<WalletDbError>() {
        Ok(e) => return ScanError::DbError(e),
        Err(e) => e,
    };
    let e = match e.downcast::<rusqlite::Error>() {
        Ok(e) => return ScanError::DbError(e.into()),
        Err(e) => e,
    };
    match e.downcast::<r2d2::Error>() {
        Ok(e) => ScanError::DbError(e.into()),
        Err(e) => ScanError::Fatal(e),
    }
}

/// Maps a failed [`WalletHttpClient`] request: an answer that does not parse is `InvalidNodeData`, any other failure
/// `Intermittent`.
fn node_request_error(e: anyhow::Error) -> ScanError {
    match e.downcast_ref::<HttpError>() {
        Some(HttpError::JsonError(_)) => ScanError::InvalidNodeData(e.to_string()),
        Some(HttpError::RequestFailed(request_error)) if request_error.is_decode() => {
            ScanError::InvalidNodeData(e.to_string())
        },
        _ => ScanError::Intermittent(e.to_string()),
    }
}

/// Height of the block after `height`.
///
/// Returns an error instead of overflowing if a base node reports a block at `u64::MAX`.
fn next_block_height(height: u64) -> Result<u64, ScanError> {
    height
        .checked_add(1)
        .ok_or_else(|| ScanError::InvalidNodeData(format!("Block height {height} has no next block height")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        create_account, get_account_by_name, get_displayed_transaction_by_id, get_scanned_tip_blocks_by_account,
        init_db, insert_displayed_transaction, insert_scanned_tip_block,
    };
    use crate::transactions::idempotency::{IdempotencyBinding, IdempotencyOperation, RequestFingerprint};
    use crate::transactions::{
        BlockchainInfo, DisplayedTransaction, TransactionDetails, TransactionDirection, TransactionDisplayStatus,
        TransactionSource,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;
    use tari_common_types::seeds::cipher_seed::CipherSeed;
    use tari_common_types::transaction::TxId;
    use tari_common_types::types::FixedHash;
    use tari_script::push_pubkey_script;
    use tari_transaction_components::MicroMinotari;
    use tari_transaction_components::key_manager::KeyManager;
    use tari_transaction_components::key_manager::TransactionKeyManagerInterface;
    use tari_transaction_components::key_manager::wallet_types::{SeedWordsWallet, WalletType};
    use tari_transaction_components::rpc::models::{
        BlockUtxoInfo, DeletedUtxoInfo, GetUtxosByBlockResponse, GetUtxosDeletedInfoResponse, MinimalUtxoSyncInfo,
        SyncUtxosByBlockResponseV0, SyncUtxosByBlockResponseV1,
    };
    use tari_transaction_components::test_helpers::{TestParams, create_wallet_output_with_data};
    use tari_transaction_components::transaction_components::{
        OutputFeatures, Transaction, TransactionKernel, TransactionOutput,
    };
    use tari_utilities::ByteArray;
    use tempfile::TempDir;
    use tokio::sync::mpsc::UnboundedReceiver;
    use wiremock::{MockServer, Request, Respond, ResponseTemplate};

    #[test]
    fn birthday_timestamp_applies_offset_in_days() {
        let timestamp = birthday_timestamp(10, 3).unwrap();
        assert_eq!(timestamp, 7 * 24 * 60 * 60 + BIRTHDAY_GENESIS_FROM_UNIX_EPOCH);
    }

    #[test]
    fn birthday_timestamp_offset_larger_than_birthday_is_genesis() {
        let timestamp = birthday_timestamp(2, 5).unwrap();
        assert_eq!(timestamp, BIRTHDAY_GENESIS_FROM_UNIX_EPOCH);
    }

    #[test]
    fn birthday_timestamp_out_of_range_is_error() {
        // A negative birthday cast to u64 becomes huge; this used to overflow.
        let result = birthday_timestamp(-1i64 as u64, 0);
        assert!(matches!(result, Err(ScanError::Fatal(_))));
    }

    #[test]
    fn next_block_height_increments() {
        assert_eq!(next_block_height(41).unwrap(), 42);
    }

    #[test]
    fn next_block_height_at_max_is_error() {
        assert!(matches!(
            next_block_height(u64::MAX),
            Err(ScanError::InvalidNodeData(_))
        ));
    }

    #[test]
    fn the_post_scan_monitor_runs_when_caught_up_or_at_the_block_limit_but_not_when_cancelled() {
        assert!(ScanStop::CaughtUp.runs_post_scan());
        assert!(ScanStop::BlockLimit.runs_post_scan());
        assert!(!ScanStop::Cancelled.runs_post_scan());
        assert!(!ScanStop::Deadline.runs_post_scan());
    }

    /// The hash the mock chain gives the block at `height`.
    fn block_hash(height: u64) -> Vec<u8> {
        let mut hash = vec![0x5A; 32];
        hash.splice(0..8, height.to_be_bytes());
        hash
    }

    fn height_of(hash_hex: &str) -> u64 {
        let bytes = hex::decode(hash_hex).expect("hex hash");
        let mut height = [0u8; 8];
        height.copy_from_slice(bytes.get(0..8).expect("hash is 32 bytes"));
        u64::from_be_bytes(height)
    }

    fn query_param(request: &Request, name: &str) -> String {
        request
            .url
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.to_string())
            .expect("query parameter")
    }

    /// The hash the mock chain gives the block at `height` once it is reorged out.
    fn forked_block_hash(height: u64) -> Vec<u8> {
        let mut hash = vec![0xA5; 32];
        hash.splice(0..8, height.to_be_bytes());
        hash
    }

    /// A base node whose chain has empty blocks up to `tip`. Blocks at or above
    /// `fork_from` have forked hashes. `fork_on_header: Some((height, from))`
    /// forks from `from` when the header at `height` is first asked for. Block
    /// downloads take `download_delay`, tip requests hang while `slow_tip` and
    /// header requests while `slow_headers`. The birthday is at `BIRTHDAY_HEIGHT`;
    /// its lookup fails if `fail_birthday` and hangs while `slow_birthday`.
    /// `refork_from: Some(from)` forks the chain anew from `from` whenever a
    /// header at or above it is asked for. While `fork_tip_on_reread` is set, the
    /// next block download starting at the tip forks the tip first, after the
    /// header check that came before it saw the old block. The block at
    /// `bad_timestamp_at` has an out-of-range mined timestamp and the one at
    /// `bad_hash_at` a malformed hash. `late_birthday: Some((time, height))` puts the birthday of accounts born at or
    /// after `time` at `height`. `birthday_body` replaces the birthday lookup's answer, `header_fault: Some((from,
    /// fault))` spoils the answer for headers at or above `from`, `fail_tip` fails tip requests with a 500, and
    /// `wrong_height_at: Some((height, reported))` reports the block at `height` as being at `reported`.
    struct MockChain {
        tip: u64,
        fork_from: Arc<AtomicU64>,
        fork_on_header: Option<(u64, u64)>,
        download_delay: Duration,
        slow_tip: Arc<AtomicBool>,
        slow_headers: Arc<AtomicBool>,
        fail_birthday: Arc<AtomicBool>,
        slow_birthday: Arc<AtomicBool>,
        refork_from: Option<u64>,
        forks: AtomicU64,
        /// The outputs and input hashes of the tip block.
        tip_utxos: Arc<std::sync::Mutex<TipUtxos>>,
        fork_tip_on_reread: Arc<AtomicBool>,
        /// The answer to `/get_utxos_deleted_info`; the request fails without one.
        deleted_info: Option<GetUtxosDeletedInfoResponse>,
        bad_timestamp_at: Option<u64>,
        bad_hash_at: Option<u64>,
        late_birthday: Option<(u64, u64)>,
        birthday_body: Option<String>,
        header_fault: Option<(u64, HeaderFault)>,
        fail_tip: bool,
        wrong_height_at: Option<(u64, u64)>,
    }

    #[derive(Clone, Copy)]
    enum HeaderFault {
        ServerError,
        Unparseable,
        ShortHash,
    }

    type TipUtxos = (Vec<TransactionOutput>, Vec<Vec<u8>>);

    const BIRTHDAY_HEIGHT: u64 = 1450;

    fn hang_while(flag: &AtomicBool) -> Duration {
        if flag.load(Ordering::SeqCst) {
            Duration::from_secs(20)
        } else {
            Duration::ZERO
        }
    }

    impl MockChain {
        fn new(tip: u64) -> Self {
            Self {
                tip,
                fork_from: Arc::new(AtomicU64::new(u64::MAX)),
                fork_on_header: None,
                download_delay: Duration::ZERO,
                slow_tip: Arc::new(AtomicBool::new(false)),
                slow_headers: Arc::new(AtomicBool::new(false)),
                fail_birthday: Arc::default(),
                slow_birthday: Arc::new(AtomicBool::new(false)),
                refork_from: None,
                forks: AtomicU64::new(0),
                tip_utxos: Arc::default(),
                fork_tip_on_reread: Arc::default(),
                deleted_info: None,
                bad_timestamp_at: None,
                bad_hash_at: None,
                late_birthday: None,
                birthday_body: None,
                header_fault: None,
                fail_tip: false,
                wrong_height_at: None,
            }
        }

        fn hash(&self, height: u64) -> Vec<u8> {
            if height >= self.fork_from.load(Ordering::SeqCst) {
                let mut hash = forked_block_hash(height);
                let forks = self.forks.load(Ordering::SeqCst);
                if forks > 0 {
                    hash.splice(8..16, forks.to_be_bytes());
                }
                hash
            } else {
                block_hash(height)
            }
        }
    }

    impl Respond for MockChain {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            match request.url.path() {
                "/get_height_at_time" if self.fail_birthday.load(Ordering::SeqCst) => ResponseTemplate::new(400),
                "/get_height_at_time" if self.birthday_body.is_some() => {
                    ResponseTemplate::new(200).set_body_string(self.birthday_body.clone().expect("checked"))
                },
                "/get_tip_info" if self.fail_tip => ResponseTemplate::new(500),
                "/get_height_at_time" => ResponseTemplate::new(200)
                    .set_body_json(match self.late_birthday {
                        Some((time, height)) if query_param(request, "time").parse::<u64>().expect("time") >= time => {
                            height
                        },
                        _ => BIRTHDAY_HEIGHT,
                    })
                    .set_delay(hang_while(&self.slow_birthday)),
                "/get_tip_info" => {
                    let delay = hang_while(&self.slow_tip);
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "metadata": {
                                "best_block_height": self.tip,
                                "best_block_hash": self.hash(self.tip),
                                "accumulated_difficulty": "0x0",
                                "pruning_horizon": 0,
                                "pruned_height": 0,
                                "timestamp": 0,
                            },
                            "is_synced": true,
                        }))
                        .set_delay(delay)
                },
                "/get_header_by_height" => {
                    let height: u64 = query_param(request, "height").parse().expect("height");
                    if let Some((trigger, from)) = self.fork_on_header
                        && height == trigger
                    {
                        self.fork_from.store(from, Ordering::SeqCst);
                    }
                    if let Some(from) = self.refork_from
                        && height >= from
                    {
                        self.fork_from.store(from, Ordering::SeqCst);
                        self.forks.fetch_add(1, Ordering::SeqCst);
                    }
                    if height > self.tip {
                        return ResponseTemplate::new(404);
                    }
                    let mut hash = self.hash(height);
                    match self.header_fault {
                        Some((from, HeaderFault::ServerError)) if height >= from => return ResponseTemplate::new(500),
                        Some((from, HeaderFault::Unparseable)) if height >= from => {
                            return ResponseTemplate::new(200).set_body_string("{\"height\": ");
                        },
                        Some((from, HeaderFault::ShortHash)) if height >= from => hash.truncate(31),
                        _ => {},
                    }
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "height": height,
                            "hash": hash,
                            "timestamp": 1_700_000_000u64,
                        }))
                        .set_delay(hang_while(&self.slow_headers))
                },
                "/sync_utxos_by_block" => {
                    let start = height_of(&query_param(request, "start_header_hash"));
                    if start == self.tip && self.fork_tip_on_reread.swap(false, Ordering::SeqCst) {
                        self.fork_from.store(self.tip, Ordering::SeqCst);
                    }
                    let limit: u64 = query_param(request, "limit").parse().expect("limit");
                    let last = (start + limit - 1).min(self.tip);
                    let mut blocks = Vec::new();
                    for height in start..=last {
                        let (outputs, inputs) = if height == self.tip {
                            let tip_utxos = self.tip_utxos.lock().expect("tip utxos");
                            let outputs = tip_utxos
                                .0
                                .iter()
                                .map(|output| MinimalUtxoSyncInfo {
                                    output_hash: output.hash().to_vec(),
                                    commitment: output.commitment.as_bytes().to_vec(),
                                    encrypted_data: output.encrypted_data.as_bytes().to_vec(),
                                    sender_offset_public_key: output.sender_offset_public_key.as_bytes().to_vec(),
                                })
                                .collect();
                            (outputs, tip_utxos.1.clone())
                        } else {
                            (Vec::new(), Vec::new())
                        };
                        blocks.push(BlockUtxoInfo {
                            header_hash: if self.bad_hash_at == Some(height) {
                                vec![1; 3]
                            } else {
                                self.hash(height)
                            },
                            height: match self.wrong_height_at {
                                Some((at, reported)) if at == height => reported,
                                _ => height,
                            },
                            outputs,
                            inputs,
                            mined_timestamp: if self.bad_timestamp_at == Some(height) {
                                u64::MAX
                            } else {
                                1_700_000_000
                            },
                        });
                    }
                    let next_header_to_scan = if last < self.tip {
                        self.hash(last + 1)
                    } else {
                        Vec::new()
                    };
                    let response = SyncUtxosByBlockResponseV1::from(SyncUtxosByBlockResponseV0 {
                        blocks,
                        has_next_page: false,
                        next_header_to_scan,
                    });
                    ResponseTemplate::new(200)
                        .set_body_json(response)
                        .set_delay(self.download_delay)
                },
                "/get_utxos_deleted_info" => match &self.deleted_info {
                    Some(info) => ResponseTemplate::new(200).set_body_json(info),
                    None => ResponseTemplate::new(500),
                },
                "/get_utxos_by_block" => {
                    let height = height_of(&query_param(request, "header_hash"));
                    let outputs = if height == self.tip {
                        self.tip_utxos.lock().expect("tip utxos").0.clone()
                    } else {
                        Vec::new()
                    };
                    ResponseTemplate::new(200).set_body_json(GetUtxosByBlockResponse {
                        header_hash: self.hash(height),
                        height,
                        outputs,
                        mined_timestamp: 1_700_000_000,
                    })
                },
                _ => ResponseTemplate::new(404),
            }
        }
    }

    struct Setup {
        coordinator: ScanCoordinator,
        events: UnboundedReceiver<ProcessingEvent>,
        pool: SqlitePool,
        account_id: i64,
        server: MockServer,
        _dir: TempDir,
    }

    /// A wallet scanned to `scanned_to` (with an old tip block at height 1
    /// that pruning should remove) on a chain whose tip is `tip`, holding a
    /// displayed send mined at `scanned_to - 100` that is still `Pending`.
    async fn setup(scanned_to: u64, tip: u64) -> Setup {
        setup_chain(scanned_to, MockChain::new(tip), 1_000).await
    }

    async fn setup_chain(scanned_to: u64, chain: MockChain, reorg_check_interval: u64) -> Setup {
        let server = MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(chain)
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().expect("temp dir");
        let pool = init_db(dir.path().join("coordinator.db")).expect("init db");
        let conn = pool.get().expect("conn");
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        create_account(&conn, "default", &wallet, "password").unwrap();
        let account = get_account_by_name(&conn, "default").unwrap().unwrap();

        insert_scanned_tip_block(&conn, account.id, 1, &block_hash(1)).expect("old tip");
        #[allow(clippy::cast_possible_wrap)]
        insert_scanned_tip_block(&conn, account.id, scanned_to as i64, &block_hash(scanned_to)).expect("tip");
        insert_displayed_transaction(&conn, &mined_pending_send(account.id, scanned_to - 100)).expect("displayed");
        drop(conn);

        let (sender, events) = tokio::sync::mpsc::unbounded_channel();
        let coordinator = new_coordinator(&pool, &server, EventChannel::Unbounded(sender), reorg_check_interval);

        Setup {
            coordinator,
            events,
            pool,
            account_id: account.id,
            server,
            _dir: dir,
        }
    }

    /// A coordinator scanning 10 blocks per batch with one processing thread.
    fn new_coordinator(
        pool: &SqlitePool,
        server: &MockServer,
        events: EventChannel,
        reorg_check_interval: u64,
    ) -> ScanCoordinator {
        ScanCoordinator::new(
            pool.clone(),
            server.uri(),
            events,
            ScanRetryConfig {
                timeout: std::time::Duration::from_secs(5),
                max_timeout_retries: 1,
                max_error_retries: 1,
                error_backoff_base_secs: 1,
            },
            3,
            None,
            1,
            reorg_check_interval,
            10,
        )
        .expect("coordinator")
    }

    fn mined_pending_send(account_id: i64, block_height: u64) -> DisplayedTransaction {
        DisplayedTransaction {
            id: TxId::from(1u64),
            direction: TransactionDirection::Outgoing,
            source: TransactionSource::OneSided,
            status: TransactionDisplayStatus::Pending,
            amount: MicroMinotari::from(1_000),
            message: None,
            counterparty: None,
            blockchain: BlockchainInfo {
                block_height,
                timestamp: chrono::Utc::now().naive_utc(),
                confirmations: 0,
                block_hash: FixedHash::zero(),
            },
            fee: None,
            details: TransactionDetails {
                account_id,
                total_credit: MicroMinotari::from(0),
                total_debit: MicroMinotari::from(1_000),
                inputs: Vec::new(),
                outputs: Vec::new(),
                output_type: None,
                coinbase_extra: None,
                memo_hex: None,
                sent_output_hashes: Vec::new(),
                sent_payrefs: Vec::new(),
            },
            lock_height: 0,
        }
    }

    fn account(pool: &SqlitePool) -> AccountRow {
        let conn = pool.get().expect("conn");
        get_account_by_name(&conn, "default").expect("query").expect("account")
    }

    fn drain(events: &mut UnboundedReceiver<ProcessingEvent>) -> Vec<ProcessingEvent> {
        let mut drained = Vec::new();
        while let Ok(event) = events.try_recv() {
            drained.push(event);
        }
        drained
    }

    fn position(events: &[ProcessingEvent], matches: impl Fn(&ProcessingEvent) -> bool) -> Option<usize> {
        events.iter().position(matches)
    }

    fn displayed_status(pool: &SqlitePool) -> TransactionDisplayStatus {
        let conn = pool.get().expect("conn");
        get_displayed_transaction_by_id(&conn, &TxId::from(1u64).to_string())
            .expect("query")
            .expect("displayed")
            .status
    }

    #[tokio::test]
    async fn a_full_scan_prunes_tips_reports_progress_and_runs_the_post_scan_monitor_when_caught_up() {
        let mut setup = setup(1500, 1505).await;

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        // Per batch: progress is reported and old tip blocks are pruned.
        assert!(
            events.iter().any(|e| matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                    current_height: 1505,
                    ..
                })
            )),
            "a Progress event must be emitted for a non-empty batch"
        );
        let conn = setup.pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, setup.account_id).expect("tips");
        assert!(tips.iter().all(|t| t.height != 1), "the old tip block must be pruned");
        assert!(tips.iter().any(|t| t.height == 1505));

        // Caught up: the monitor ran at the scanned height before completion was reported.
        assert_eq!(displayed_status(&setup.pool), TransactionDisplayStatus::Confirmed);
        let updated = position(&events, |e| matches!(e, ProcessingEvent::TransactionsUpdated(_)))
            .expect("the post-scan monitor must emit the updated transaction");
        let completed = position(&events, |e| {
            matches!(e, ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { .. }))
        })
        .expect("completed");
        assert!(updated < completed, "monitor events come before Completed");
        assert_eq!(terminal_count(&events), 1);
    }

    fn max_tip_height(pool: &SqlitePool, account_id: i64) -> u64 {
        let conn = pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, account_id).expect("tips");
        tips.iter().map(|t| t.height).max().expect("a tip")
    }

    #[tokio::test]
    async fn a_scan_past_its_deadline_stops_after_one_batch_and_the_next_run_resumes_there() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        assert!(more_blocks);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        let stopped_at = events
            .iter()
            .find_map(|e| match e {
                ProcessingEvent::ScanStatus(ScanStatusEvent::BudgetExhausted {
                    last_scanned_height,
                    tip_height,
                    ..
                }) => Some((*last_scanned_height, *tip_height)),
                _ => None,
            })
            .expect("budget exhausted");
        assert_eq!(stopped_at, (1510, 1600), "one batch of 10 blocks is scanned");
        assert_eq!(max_tip_height(&setup.pool, setup.account_id), 1510);

        setup.coordinator.deadline = None;
        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        let events = drain(&mut setup.events);
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::MoreBlocksAvailable {
                last_scanned_height: 1510,
                ..
            })
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1600, .. })
        )));
        assert_eq!(terminal_count(&events), 1);
    }

    fn is_phase_completed(event: &ProcessingEvent) -> bool {
        matches!(
            event,
            ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseCompleted { .. })
        )
    }

    fn budget_exhausted_tip(events: &[ProcessingEvent]) -> Option<u64> {
        events.iter().find_map(|e| match e {
            ProcessingEvent::ScanStatus(ScanStatusEvent::BudgetExhausted { tip_height, .. }) => Some(*tip_height),
            _ => None,
        })
    }

    const FAST_SYNC: ScanMode = ScanMode::FastSync { safety_buffer: 20 };
    const BACKFILL_TO: u64 = 1520;

    /// Runs `scan` and cancels it once the (slow) block download has been asked for.
    async fn cancel_during_download(
        setup: &Setup,
        token: &CancellationToken,
        scan: impl Future<Output = Result<(Vec<WalletEvent>, bool), ScanError>>,
    ) -> bool {
        let cancel = cancel_once_requested(&setup.server, "/sync_utxos_by_block", 0, token);
        let (result, _) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, cancel) })
            .await
            .expect("the scan stops when cancelled");
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        more_blocks
    }

    fn slow_download_chain() -> MockChain {
        let mut chain = MockChain::new(1600);
        chain.download_delay = Duration::from_millis(500);
        chain
    }

    #[tokio::test]
    async fn a_fast_sync_completes_once_after_both_phases() {
        let mut setup = setup(1500, 1600).await;

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", FAST_SYNC, 0, None)
            .await
            .expect("scan");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 1);
        let completed = position(&events, |e| {
            matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1600, .. })
            )
        })
        .expect("completed");
        assert_eq!(events.iter().filter(|e| is_phase_completed(e)).count(), 2);
        let last_phase = events.iter().rposition(is_phase_completed).expect("phase completed");
        assert!(last_phase < completed, "Completed comes after the phases");
    }

    #[tokio::test]
    async fn a_fast_sync_past_its_deadline_ends_out_of_budget() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", FAST_SYNC, 0, None)
            .await
            .expect("scan");
        assert!(more_blocks);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        assert_eq!(budget_exhausted_tip(&events), Some(1600));
    }

    #[tokio::test]
    async fn a_fast_sync_whose_deadline_passes_at_the_end_of_phase_one_does_not_start_phase_two() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());
        // Phase 1 covers 1501..=1510, one batch; the tip is at 1600.
        let mode = ScanMode::FastSync { safety_buffer: 90 };

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", mode, 0, None)
            .await
            .expect("scan");
        assert!(more_blocks);
        let events = drain(&mut setup.events);

        let progress: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                ProcessingEvent::ScanStatus(ScanStatusEvent::Progress { current_height, .. }) => Some(*current_height),
                _ => None,
            })
            .collect();
        assert_eq!(progress, vec![1510], "exactly one batch is scanned");
        assert!(
            !events.iter().any(|e| matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseStarted {
                    phase: FastSyncPhase::RecentFullScan,
                    ..
                })
            )),
            "phase 2 never starts"
        );
        assert_eq!(terminal_count(&events), 1);
        assert_eq!(budget_exhausted_tip(&events), Some(1600));
    }

    #[tokio::test]
    async fn a_fast_sync_past_its_deadline_with_phase_one_done_still_scans_a_phase_two_batch() {
        // Phase 1 ends at 1510, below where the wallet already is.
        let mut setup = setup(1550, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());
        let mode = ScanMode::FastSync { safety_buffer: 90 };

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", mode, 0, None)
            .await
            .expect("scan");
        assert!(more_blocks);
        let events = drain(&mut setup.events);

        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::FastSyncPhaseStarted {
                phase: FastSyncPhase::RecentFullScan,
                ..
            })
        )));
        let progress: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                ProcessingEvent::ScanStatus(ScanStatusEvent::Progress { current_height, .. }) => Some(*current_height),
                _ => None,
            })
            .collect();
        assert_eq!(progress, vec![1560], "exactly one phase 2 batch is scanned");
        assert_eq!(terminal_count(&events), 1);
        assert_eq!(budget_exhausted_tip(&events), Some(1600));
    }

    #[tokio::test]
    async fn a_cancelled_fast_sync_reports_cancelled_once() {
        let mut setup = setup_chain(1500, slow_download_chain(), 1_000).await;
        let token = CancellationToken::new();

        let scan = setup.coordinator.run(
            vec![account(&setup.pool)],
            "password",
            FAST_SYNC,
            0,
            Some(token.clone()),
        );
        assert!(cancel_during_download(&setup, &token, scan).await);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        assert!(events.iter().any(is_cancelled));
    }

    #[tokio::test]
    async fn a_backfill_completes_once_after_its_phase() {
        let mut setup = setup(1500, 1600).await;

        let (_, more_blocks) = setup
            .coordinator
            .run_backfill(vec![account(&setup.pool)], "password", BACKFILL_TO, 0, None)
            .await
            .expect("backfill");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 1);
        // The mock chain serves whole pages, so the scan can end past BACKFILL_TO.
        let completed = position(&events, |e| {
            matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height, .. }) if *final_height >= BACKFILL_TO
            )
        })
        .expect("completed");
        let phase = position(&events, is_phase_completed).expect("phase completed");
        assert!(phase < completed, "Completed comes after the phase");
    }

    #[tokio::test]
    async fn a_backfill_past_its_deadline_ends_out_of_budget() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());

        let (_, more_blocks) = setup
            .coordinator
            .run_backfill(vec![account(&setup.pool)], "password", BACKFILL_TO, 0, None)
            .await
            .expect("backfill");
        assert!(more_blocks);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        assert_eq!(budget_exhausted_tip(&events), Some(BACKFILL_TO));
        assert!(!events.iter().any(is_phase_completed));
    }

    #[tokio::test]
    async fn a_backfill_whose_deadline_passes_on_its_last_batch_still_finishes() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());
        // Inside the first 10-block batch from the birthday (1450).
        let backfill_to = 1455;

        let (_, more_blocks) = setup
            .coordinator
            .run_backfill(vec![account(&setup.pool)], "password", backfill_to, 0, None)
            .await
            .expect("backfill");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 1);
        let phase = position(&events, is_phase_completed).expect("the backfill's resolve step and phase end run");
        let completed = position(&events, |e| {
            matches!(e, ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { .. }))
        })
        .expect("completed");
        assert!(phase < completed);
    }

    #[tokio::test]
    async fn a_full_scan_whose_deadline_passes_on_its_last_batch_still_runs_the_post_scan_monitor() {
        let mut setup = setup(1500, 1505).await;
        setup.coordinator.deadline = Some(Instant::now());

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 1);
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1505, .. })
        )));
        assert_eq!(
            displayed_status(&setup.pool),
            TransactionDisplayStatus::Confirmed,
            "the post-scan monitor ran"
        );
    }

    #[tokio::test]
    async fn a_partial_scan_whose_deadline_passes_on_its_block_limit_still_runs_the_post_scan_monitor() {
        let mut setup = setup(1500, 1600).await;
        setup.coordinator.deadline = Some(Instant::now());

        let (_, more_blocks) = setup
            .coordinator
            .run(
                vec![account(&setup.pool)],
                "password",
                ScanMode::Partial { max_blocks: 10 },
                0,
                None,
            )
            .await
            .expect("scan");
        assert!(more_blocks, "the scan stopped before the tip");
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 1);
        assert_ne!(displayed_status(&setup.pool), TransactionDisplayStatus::Pending);
        let updated = position(&events, |e| matches!(e, ProcessingEvent::TransactionsUpdated(_)))
            .expect("the post-scan monitor must emit the updated transaction");
        let exhausted = position(&events, |e| {
            matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::BudgetExhausted { tip_height: 1600, .. })
            )
        })
        .expect("budget exhausted");
        assert!(updated < exhausted);
    }

    #[tokio::test]
    async fn a_full_scan_of_accounts_at_different_heights_takes_both_to_the_tip() {
        let mut setup = setup(1500, 1600).await;
        let accounts = {
            let conn = setup.pool.get().expect("conn");
            let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
            create_account(&conn, "second", &wallet, "password").unwrap();
            let second = get_account_by_name(&conn, "second").unwrap().unwrap();
            insert_scanned_tip_block(&conn, second.id, 1550, &block_hash(1550)).expect("tip");
            vec![get_account_by_name(&conn, "default").unwrap().unwrap(), second]
        };
        let account_ids: Vec<i64> = accounts.iter().map(|account| account.id).collect();

        let (_, more_blocks) = setup
            .coordinator
            .run(accounts, "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        assert_eq!(terminal_count(&events), 2, "one terminal event per account");
        for account_id in account_ids {
            let completed_at_tip = events
                .iter()
                .filter(|e| {
                    matches!(
                        e,
                        ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { account_id: id, final_height: 1600, .. })
                            if *id == account_id
                    )
                })
                .count();
            assert_eq!(completed_at_tip, 1, "account {account_id} completes at the tip");
            assert_eq!(max_tip_height(&setup.pool, account_id), 1600);
        }
    }

    #[tokio::test]
    async fn a_cancelled_backfill_reports_cancelled_once() {
        let mut setup = setup_chain(1500, slow_download_chain(), 1_000).await;
        let token = CancellationToken::new();

        let scan = setup.coordinator.run_backfill(
            vec![account(&setup.pool)],
            "password",
            BACKFILL_TO,
            0,
            Some(token.clone()),
        );
        assert!(cancel_during_download(&setup, &token, scan).await);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        assert!(events.iter().any(is_cancelled));
    }

    #[tokio::test]
    async fn a_bounded_event_channel_delivers_every_event_in_order_to_a_slow_consumer() {
        let setup = setup(1500, 1550).await;
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        let coordinator = new_coordinator(
            &setup.pool,
            &setup.server,
            EventChannel::Bounded { sender, cancel: None },
            1_000,
        );

        let scan = async {
            let result = coordinator
                .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
                .await;
            drop(coordinator);
            result
        };
        let consume = async {
            let mut events = Vec::new();
            while let Some(event) = receiver.recv().await {
                assert!(receiver.len() <= 2, "the channel holds at most its capacity");
                events.push(event);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            events
        };
        let (result, events) = tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, consume) })
            .await
            .expect("the scan finishes");
        result.expect("scan");

        let heights: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                ProcessingEvent::ScanStatus(ScanStatusEvent::Progress { current_height, .. }) => Some(*current_height),
                _ => None,
            })
            .collect();
        assert_eq!(heights, vec![1510, 1520, 1530, 1540, 1550]);
        let blocks = events
            .iter()
            .filter(|e| matches!(e, ProcessingEvent::BlockProcessed(_)))
            .count();
        assert_eq!(blocks, 50, "every block is reported");
        assert!(matches!(
            events.last(),
            Some(ProcessingEvent::ScanStatus(ScanStatusEvent::Completed {
                final_height: 1550,
                ..
            }))
        ));
        assert_eq!(terminal_count(&events), 1);
    }

    #[tokio::test]
    async fn cancelling_a_scan_blocked_on_a_full_event_channel_stops_it() {
        let setup = setup(1500, 1600).await;
        let token = CancellationToken::new();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let coordinator = new_coordinator(
            &setup.pool,
            &setup.server,
            EventChannel::Bounded {
                sender,
                cancel: Some(token.clone()),
            },
            1_000,
        );

        let scan = async {
            let result = coordinator
                .run(
                    vec![account(&setup.pool)],
                    "password",
                    ScanMode::Full,
                    0,
                    Some(token.clone()),
                )
                .await;
            (result, std::time::Instant::now())
        };
        // Read nothing until the channel is full and the scan waits on it, then
        // cancel and read every event up to the terminal one.
        let cancel_then_drain = async {
            while receiver.capacity() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            token.cancel();
            let cancelled_at = std::time::Instant::now();
            let mut events = Vec::new();
            while let Some(event) = receiver.recv().await {
                let terminal = is_cancelled(&event);
                events.push(event);
                if terminal {
                    break;
                }
            }
            (cancelled_at, events)
        };
        let ((result, stopped_at), (cancelled_at, mut events)) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, cancel_then_drain) })
                .await
                .expect("the scan stops when cancelled");
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        assert!(more_blocks);
        assert!(
            stopped_at.duration_since(cancelled_at) < Duration::from_secs(2),
            "cancelling must not wait for the block download or the full channel"
        );
        while let Ok(event) = receiver.try_recv() {
            events.push(event);
        }
        assert_eq!(events.iter().filter(|e| is_cancelled(e)).count(), 1);
        assert_eq!(terminal_count(&events), 1);
        assert!(
            max_tip_height(&setup.pool, setup.account_id) <= 1510,
            "the scan stops within one batch"
        );
    }

    #[tokio::test]
    async fn a_partial_scan_runs_the_post_scan_monitor_when_it_reaches_its_block_limit() {
        let mut setup = setup(1500, 1600).await;

        let (_, more_blocks) = setup
            .coordinator
            .run(
                vec![account(&setup.pool)],
                "password",
                ScanMode::Partial { max_blocks: 2 },
                0,
                None,
            )
            .await
            .expect("scan");
        assert!(more_blocks, "the scan paused before the tip");
        let events = drain(&mut setup.events);

        assert_ne!(displayed_status(&setup.pool), TransactionDisplayStatus::Pending);
        let updated = position(&events, |e| matches!(e, ProcessingEvent::TransactionsUpdated(_)))
            .expect("the post-scan monitor must emit the updated transaction");
        let exhausted = position(&events, |e| {
            matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::BudgetExhausted { tip_height: 1600, .. })
            )
        })
        .expect("budget exhausted");
        assert!(updated < exhausted, "monitor events come before the terminal event");
        assert_eq!(terminal_count(&events), 1);
    }

    /// Records a send for `account_id`, in `Broadcast` with a kernel the node can
    /// be asked about, and returns its id.
    fn record_broadcast_send(conn: &rusqlite::Connection, account_id: i64, id: u64) -> TxId {
        let key = format!("send-{id}");
        let binding = IdempotencyBinding::new(
            Some(key.clone()),
            IdempotencyOperation::SendTransaction,
            RequestFingerprint::new(IdempotencyOperation::SendTransaction),
        );
        let request_id = crate::db::create_pending_transaction(
            conn,
            &key,
            &binding,
            account_id,
            true,
            MicroMinotari(0),
            MicroMinotari(0),
            MicroMinotari(0),
            chrono::Utc::now() + chrono::Duration::hours(1),
        )
        .expect("pending transaction");
        let transaction = Transaction::new(
            Vec::new(),
            Vec::new(),
            vec![TransactionKernel::default()],
            PrivateKey::default(),
            PrivateKey::default(),
        );
        let tx_id = TxId::from(id);
        crate::db::create_completed_transaction(
            conn,
            account_id,
            &request_id,
            &[],
            &serde_json::to_vec(&transaction).expect("serialize"),
            Some(hex::encode([9u8; 32])),
            tx_id,
        )
        .expect("completed");
        crate::db::mark_completed_transaction_as_broadcasted(conn, tx_id, 1).expect("broadcast");
        tx_id
    }

    #[tokio::test]
    async fn a_node_error_for_one_account_does_not_stop_the_others_or_the_scan() {
        // The mock chain does not answer `/transactions`, so asking about the
        // first account's broadcast send fails. The second account's mined send
        // must still be confirmed, and the scan must still complete.
        let mut setup = setup(1500, 1505).await;
        let (first_send, second_send, second_id) = {
            let conn = setup.pool.get().expect("conn");
            let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
            create_account(&conn, "second", &wallet, "password").unwrap();
            let second = get_account_by_name(&conn, "second").unwrap().unwrap();
            insert_scanned_tip_block(&conn, second.id, 1500, &block_hash(1500)).expect("tip");

            let first_send = record_broadcast_send(&conn, setup.account_id, 1);
            let second_send = record_broadcast_send(&conn, second.id, 2);
            crate::db::mark_completed_transaction_as_mined_unconfirmed(&conn, second_send, 1400, &[7u8; 32])
                .expect("mined");
            (first_send, second_send, second.id)
        };

        let accounts = {
            let conn = setup.pool.get().expect("conn");
            vec![
                get_account_by_name(&conn, "default").unwrap().unwrap(),
                get_account_by_name(&conn, "second").unwrap().unwrap(),
            ]
        };
        setup
            .coordinator
            .run(accounts, "password", ScanMode::Full, 0, None)
            .await
            .expect("a node error does not fail the scan");
        let events = drain(&mut setup.events);

        let conn = setup.pool.get().expect("conn");
        let first = crate::db::get_completed_transaction_by_id(&conn, first_send)
            .expect("query")
            .expect("first");
        assert_eq!(first.status, crate::db::CompletedTransactionStatus::Broadcast);
        let second = crate::db::get_completed_transaction_by_id(&conn, second_send)
            .expect("query")
            .expect("second");
        assert_eq!(
            second.status,
            crate::db::CompletedTransactionStatus::MinedConfirmed,
            "the second account is still monitored"
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { account_id, .. }) if *account_id == second_id
            )),
            "the scan still reports Completed"
        );
    }

    const POLL_INTERVAL: Duration = Duration::from_millis(200);

    fn is_waiting(event: &ProcessingEvent) -> bool {
        matches!(event, ProcessingEvent::ScanStatus(ScanStatusEvent::Waiting { .. }))
    }

    fn terminal_count(events: &[ProcessingEvent]) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    ProcessingEvent::ScanStatus(
                        ScanStatusEvent::Completed { .. }
                            | ScanStatusEvent::Cancelled { .. }
                            | ScanStatusEvent::BudgetExhausted { .. }
                    )
                )
            })
            .count()
    }

    fn is_cancelled(event: &ProcessingEvent) -> bool {
        matches!(event, ProcessingEvent::ScanStatus(ScanStatusEvent::Cancelled { .. }))
    }

    /// Runs a continuous scan, handing each event to `on_event` until it returns
    /// `true`, then cancels the scan and returns every event it sent.
    async fn run_continuous_until(
        setup: &mut Setup,
        mut on_event: impl FnMut(&ProcessingEvent) -> bool,
    ) -> Vec<ProcessingEvent> {
        let token = CancellationToken::new();
        let scan = setup.coordinator.run(
            vec![account(&setup.pool)],
            "password",
            ScanMode::Continuous {
                poll_interval: POLL_INTERVAL,
            },
            0,
            Some(token.clone()),
        );
        let events = &mut setup.events;
        let watch = async {
            let mut seen = Vec::new();
            while let Some(event) = events.recv().await {
                let stop = on_event(&event);
                seen.push(event);
                if stop {
                    token.cancel();
                    break;
                }
            }
            seen
        };
        let ((_, more_blocks), mut seen) = tokio::time::timeout(Duration::from_secs(30), async {
            let (result, seen) = tokio::join!(scan, watch);
            (result.expect("scan"), seen)
        })
        .await
        .expect("the continuous scan stops when cancelled");
        assert!(more_blocks, "a cancelled scan reports that it paused");
        seen.extend(drain(events));
        seen
    }

    #[tokio::test]
    async fn a_continuous_scan_reports_progress_then_caught_up_then_stops_when_cancelled() {
        let mut setup = setup(1500, 1505).await;

        let events = run_continuous_until(&mut setup, is_waiting).await;

        let progress = position(&events, |e| {
            matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Progress {
                    current_height: 1505,
                    tip_height: 1505,
                    ..
                })
            )
        })
        .expect("progress up to the tip");
        let waiting = position(&events, is_waiting).expect("waiting for the next poll");
        let cancelled = position(&events, is_cancelled).expect("cancelled");
        assert!(progress < waiting && waiting < cancelled);
        // Caught up is `Waiting`; the only terminal event is the cancel.
        assert_eq!(terminal_count(&events), 1);
        assert!(
            events.iter().any(|e| matches!(
                e,
                ProcessingEvent::ScanStatus(ScanStatusEvent::Cancelled {
                    last_scanned_height: 1505,
                    ..
                })
            )),
            "a cancel during the poll wait reports the tip as scanned"
        );
    }

    #[tokio::test]
    async fn a_continuous_scan_re_reading_the_tip_records_its_output_and_spend_once() {
        let chain = MockChain::new(1505);
        let tip_utxos = chain.tip_utxos.clone();
        let mut setup = setup_chain(1500, chain, 1_000).await;
        let account = account(&setup.pool);
        let key_manager = account.get_key_manager("password").expect("key manager");
        let new_output = |value| {
            create_wallet_output_with_data(
                push_pubkey_script(&key_manager.get_spend_key().pub_key),
                OutputFeatures::default(),
                &TestParams::new(&key_manager),
                MicroMinotari(value),
                &key_manager,
            )
            .expect("wallet output")
        };
        let spent = new_output(1_000_000);
        let conn = setup.pool.get().expect("conn");
        let (spent_id, _) = crate::db::insert_output(
            &conn,
            account.id,
            &key_manager.get_private_view_key(),
            &spent.output_hash(),
            &spent,
            1400,
            &FixedHash::from([1u8; 32]),
            1_700_000_000,
            None,
            None,
            FixedHash::zero(),
            false,
        )
        .expect("spent output");
        let received = new_output(2_000_000)
            .to_transaction_output()
            .expect("transaction output");
        *tip_utxos.lock().expect("tip utxos") = (vec![received.clone()], vec![spent.output_hash().to_vec()]);

        // The first wait follows the tip; the second follows its re-read on the next poll. A scan error fails
        // `run_continuous_until`.
        let mut waits = 0;
        run_continuous_until(&mut setup, |e| {
            waits += usize::from(is_waiting(e));
            waits == 2
        })
        .await;

        let (credits, debits): (i64, i64) = conn
            .query_row(
                r#"
                SELECT
                    COUNT(*) FILTER (WHERE caused_by_output_id IN (SELECT id FROM outputs WHERE output_hash = :hash)),
                    COUNT(*) FILTER (WHERE caused_by_input_id IN (SELECT id FROM inputs WHERE output_id = :spent_id))
                FROM balance_changes
                "#,
                rusqlite::named_params! { ":hash": received.hash().to_vec(), ":spent_id": spent_id },
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("ledger");
        assert_eq!((credits, debits), (1, 1));
    }

    #[tokio::test]
    async fn a_continuous_scan_whose_tip_block_changes_before_its_re_read_rolls_the_old_block_back() {
        let chain = MockChain::new(1505);
        let tip_utxos = chain.tip_utxos.clone();
        let fork_on_reread = chain.fork_tip_on_reread.clone();
        let mut setup = setup_chain(1500, chain, 1_000).await;
        let account = account(&setup.pool);
        let key_manager = account.get_key_manager("password").expect("key manager");
        let received = create_wallet_output_with_data(
            push_pubkey_script(&key_manager.get_spend_key().pub_key),
            OutputFeatures::default(),
            &TestParams::new(&key_manager),
            MicroMinotari(2_000_000),
            &key_manager,
        )
        .expect("wallet output")
        .to_transaction_output()
        .expect("transaction output");
        *tip_utxos.lock().expect("tip utxos") = (vec![received.clone()], Vec::new());

        // After the tip is scanned, the next poll's header check still sees its block, but the
        // re-read finds another block at that height, without the wallet output.
        let mut waits = 0;
        run_continuous_until(&mut setup, |e| {
            if is_waiting(e) {
                waits += 1;
                if waits == 1 {
                    tip_utxos.lock().expect("tip utxos").0.clear();
                    fork_on_reread.store(true, Ordering::SeqCst);
                }
            }
            waits == 2
        })
        .await;

        let conn = setup.pool.get().expect("conn");
        let (active, total): (i64, i64) = conn
            .query_row(
                r#"
                SELECT
                    (SELECT COUNT(*) FROM outputs WHERE output_hash = :hash AND deleted_at IS NULL),
                    (SELECT COALESCE(SUM(balance_credit), 0) - COALESCE(SUM(balance_debit), 0)
                     FROM balance_changes WHERE account_id = :account_id)
                "#,
                rusqlite::named_params! { ":hash": received.hash().to_vec(), ":account_id": setup.account_id },
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("ledger");
        assert_eq!((active, total), (0, 0), "the replaced block's output is rolled back");
        let tips: Vec<Vec<u8>> = get_scanned_tip_blocks_by_account(&conn, setup.account_id)
            .expect("tips")
            .into_iter()
            .filter(|t| t.height == 1505)
            .map(|t| t.hash)
            .collect();
        assert_eq!(tips, vec![forked_block_hash(1505)]);
    }

    /// A wallet output, not keyed to any account in the test database. Its script ends in a key, as every output
    /// the wallet keeps as funds does.
    fn test_output(value: u64) -> tari_transaction_components::transaction_components::WalletOutput {
        let key_manager = KeyManager::new(WalletType::SeedWords(
            SeedWordsWallet::construct_new(CipherSeed::random()).unwrap(),
        ))
        .unwrap();
        create_wallet_output_with_data(
            push_pubkey_script(&key_manager.get_spend_key().pub_key),
            OutputFeatures::default(),
            &TestParams::new(&key_manager),
            MicroMinotari(value),
            &key_manager,
        )
        .expect("wallet output")
    }

    /// `(status, active debits)` of output row `output_id`.
    fn settlement(pool: &SqlitePool, output_id: i64) -> (String, i64) {
        let conn = pool.get().expect("conn");
        conn.query_row(
            "SELECT o.status, (SELECT COUNT(*) FROM balance_changes bc JOIN inputs i ON bc.caused_by_input_id = i.id
                               WHERE i.output_id = o.id AND bc.balance_debit > 0
                                 AND NOT bc.is_reversal AND NOT bc.is_reversed)
             FROM outputs o WHERE o.id = :id",
            rusqlite::named_params! { ":id": output_id },
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("row")
    }

    /// A wallet output mined at 1400 and spent at 1450 by an earlier scan, with
    /// that spend then removed by a reorg: the row is left `SpentUnconfirmed`.
    fn output_unsettled_by_a_reorg(
        pool: &SqlitePool,
        account_id: i64,
        output: &tari_transaction_components::transaction_components::WalletOutput,
    ) -> i64 {
        let mut conn = pool.get().expect("conn");
        let view_key = KeyManager::new(WalletType::SeedWords(
            SeedWordsWallet::construct_new(CipherSeed::random()).unwrap(),
        ))
        .unwrap()
        .get_private_view_key();
        let mut processor = BlockProcessor::new(vec![(account_id, view_key)], 3);
        let scanned = |height: u64, outputs: Vec<_>, inputs: Vec<FixedHash>| minotari_scanning::BlockScanResult {
            height,
            block_hash: FixedHash::try_from(block_hash(height)).unwrap(),
            wallet_outputs: outputs,
            inputs,
            mined_timestamp: 1_700_000_000,
        };
        processor
            .process_block(
                &conn,
                &scanned(
                    1400,
                    vec![(output.output_hash(), output.clone(), account_id)],
                    Vec::new(),
                ),
                account_id,
            )
            .expect("mined");
        processor
            .process_block(
                &conn,
                &scanned(1450, Vec::new(), vec![output.output_hash()]),
                account_id,
            )
            .expect("spent");
        let tx = conn.transaction().expect("tx");
        crate::scan::reorg::rollback_from_height(&tx, account_id, 1450, None).expect("rollback");
        tx.commit().expect("commit");
        insert_scanned_tip_block(&conn, account_id, 1500, &block_hash(1500)).expect("tip");
        conn.query_row(
            "SELECT id FROM outputs WHERE output_hash = :hash AND status = 'SPENT_UNCONFIRMED'",
            rusqlite::named_params! { ":hash": output.output_hash().as_slice() },
            |row| row.get(0),
        )
        .expect("unsettled row")
    }

    fn spent_at(
        output: &tari_transaction_components::transaction_components::WalletOutput,
        height: u64,
    ) -> GetUtxosDeletedInfoResponse {
        GetUtxosDeletedInfoResponse {
            utxos: vec![DeletedUtxoInfo {
                utxo_hash: output.output_hash().to_vec(),
                found_in_header: Some((1400, block_hash(1400))),
                spent_in_header: Some((height, block_hash(height))),
            }],
            best_block_hash: block_hash(1505),
            best_block_height: 1505,
        }
    }

    #[tokio::test]
    async fn a_caught_up_scan_settles_an_output_a_reorg_left_spent_unconfirmed() {
        let output = test_output(5_000);
        let mut chain = MockChain::new(1505);
        chain.deleted_info = Some(spent_at(&output, 1460));
        let mut setup = setup_chain(1500, chain, 1_000).await;
        let output_id = output_unsettled_by_a_reorg(&setup.pool, setup.account_id, &output);

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");

        assert_eq!(settlement(&setup.pool, output_id), ("SPENT".to_string(), 1));
        assert_eq!(terminal_count(&drain(&mut setup.events)), 1);
    }

    #[tokio::test]
    async fn a_scan_stopped_at_its_block_limit_leaves_the_output_for_later() {
        let output = test_output(5_000);
        let mut chain = MockChain::new(1600);
        chain.deleted_info = Some(spent_at(&output, 1460));
        let setup = setup_chain(1500, chain, 1_000).await;
        let output_id = output_unsettled_by_a_reorg(&setup.pool, setup.account_id, &output);

        setup
            .coordinator
            .run(
                vec![account(&setup.pool)],
                "password",
                ScanMode::Partial { max_blocks: 10 },
                0,
                None,
            )
            .await
            .expect("scan");

        assert_eq!(count_requests(&setup.server, "/get_utxos_deleted_info").await, 0);
        assert_eq!(settlement(&setup.pool, output_id), ("SPENT_UNCONFIRMED".to_string(), 0));
    }

    #[tokio::test]
    async fn a_spend_the_node_reports_above_the_scanned_tip_is_left_to_the_scan() {
        let output = test_output(5_000);
        let mut chain = MockChain::new(1505);
        chain.deleted_info = Some(spent_at(&output, 1600));
        let setup = setup_chain(1500, chain, 1_000).await;
        let output_id = output_unsettled_by_a_reorg(&setup.pool, setup.account_id, &output);

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");

        assert_eq!(count_requests(&setup.server, "/get_utxos_deleted_info").await, 1);
        assert_eq!(settlement(&setup.pool, output_id), ("SPENT_UNCONFIRMED".to_string(), 0));
    }

    #[tokio::test]
    async fn a_failed_spend_query_does_not_fail_the_scan() {
        let output = test_output(5_000);
        let mut setup = setup_chain(1500, MockChain::new(1505), 1_000).await;
        let output_id = output_unsettled_by_a_reorg(&setup.pool, setup.account_id, &output);

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("the scan still completes");

        let events = drain(&mut setup.events);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { .. })))
        );
        assert_eq!(settlement(&setup.pool, output_id), ("SPENT_UNCONFIRMED".to_string(), 0));
    }

    #[tokio::test]
    async fn a_caught_up_scan_leaves_an_unfinished_backfills_outputs_to_the_backfill() {
        let output = test_output(5_000);
        let mut chain = MockChain::new(1505);
        chain.deleted_info = Some(spent_at(&output, 1460));
        let setup = setup_chain(1500, chain, 1_000).await;
        let output_id = {
            let conn = setup.pool.get().expect("conn");
            crate::db::insert_spent_output_if_not_exists(
                &conn,
                setup.account_id,
                &tari_common_types::types::PrivateKey::default(),
                &output.output_hash(),
                &output,
                1400,
                &FixedHash::try_from(block_hash(1400)).unwrap(),
                1_700_000_000,
                None,
                None,
                FixedHash::zero(),
                false,
            )
            .expect("insert")
            .expect("new row")
        };

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");

        assert_eq!(count_requests(&setup.server, "/get_utxos_deleted_info").await, 0);
        assert_eq!(settlement(&setup.pool, output_id), ("SPENT_UNCONFIRMED".to_string(), 0));
    }

    #[tokio::test]
    async fn an_output_the_node_answers_for_twice_is_settled_by_the_first_answer() {
        let output = test_output(5_000);
        let mut chain = MockChain::new(1505);
        chain.deleted_info = Some(GetUtxosDeletedInfoResponse {
            utxos: vec![
                DeletedUtxoInfo {
                    utxo_hash: output.output_hash().to_vec(),
                    found_in_header: Some((1455, block_hash(1455))),
                    spent_in_header: Some((1458, block_hash(1458))),
                },
                DeletedUtxoInfo {
                    utxo_hash: output.output_hash().to_vec(),
                    found_in_header: Some((1455, block_hash(1455))),
                    spent_in_header: None,
                },
            ],
            best_block_hash: block_hash(1505),
            best_block_height: 1505,
        });
        let setup = setup_chain(1500, chain, 1_000).await;
        let output_id = {
            let conn = setup.pool.get().expect("conn");
            crate::db::insert_spent_output_if_not_exists(
                &conn,
                setup.account_id,
                &tari_common_types::types::PrivateKey::default(),
                &output.output_hash(),
                &output,
                1455,
                &FixedHash::try_from(block_hash(1455)).unwrap(),
                1_700_000_000,
                None,
                None,
                FixedHash::zero(),
                false,
            )
            .expect("insert")
            .expect("new row")
        };

        setup
            .coordinator
            .run_backfill(vec![account(&setup.pool)], "password", 1460, 0, None)
            .await
            .expect("backfill");

        assert_eq!(settlement(&setup.pool, output_id), ("SPENT".to_string(), 1));
    }

    #[tokio::test]
    async fn a_continuous_scan_past_its_deadline_ends_out_of_budget_not_completed() {
        let mut setup = setup(1500, 1505).await;
        setup.coordinator.deadline = Some(Instant::now() + POLL_INTERVAL);

        let (_, more_blocks) = tokio::time::timeout(
            Duration::from_secs(30),
            setup.coordinator.run(
                vec![account(&setup.pool)],
                "password",
                ScanMode::Continuous {
                    poll_interval: POLL_INTERVAL * 10,
                },
                0,
                None,
            ),
        )
        .await
        .expect("the deadline stops the continuous scan")
        .expect("scan");
        assert!(more_blocks);
        let events = drain(&mut setup.events);
        assert_eq!(terminal_count(&events), 1);
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::BudgetExhausted {
                last_scanned_height: 1505,
                tip_height: 1505,
                ..
            })
        )));
    }

    #[tokio::test]
    async fn a_continuous_scan_reports_a_reorg_found_between_polls_and_rescans_the_new_block() {
        let chain = MockChain::new(1505);
        let fork_from = chain.fork_from.clone();
        let mut setup = setup_chain(1500, chain, 1_000).await;

        // Fork the tip block while the scan waits for its first poll, and stop
        // at the wait that follows the reorg.
        let mut reorged = false;
        let events = run_continuous_until(&mut setup, |event| {
            if matches!(event, ProcessingEvent::ReorgDetected(_)) {
                reorged = true;
            }
            if is_waiting(event) {
                fork_from.store(1505, Ordering::SeqCst);
                return reorged;
            }
            false
        })
        .await;

        let reorg = events
            .iter()
            .find_map(|e| match e {
                ProcessingEvent::ReorgDetected(reorg) => Some(reorg),
                _ => None,
            })
            .expect("a ReorgDetected event");
        assert_eq!(reorg.account_id, setup.account_id);
        assert_eq!(reorg.reorg_from_height, 1505);
        assert_eq!(reorg.new_height, 1505);
        assert_eq!(reorg.blocks_rolled_back, 1);

        let conn = setup.pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, setup.account_id).expect("tips");
        let tip = tips.iter().find(|t| t.height == 1505).expect("the tip is rescanned");
        assert_eq!(tip.hash, forked_block_hash(1505), "the rescanned tip is the new block");
    }

    async fn count_requests(server: &MockServer, path: &str) -> usize {
        let requests = server.received_requests().await.unwrap_or_default();
        requests.iter().filter(|r| r.url.path() == path).count()
    }

    /// Cancels `token` once the server has had more than `seen` requests for
    /// `path`, and returns when it did.
    async fn cancel_once_requested(
        server: &MockServer,
        path: &str,
        seen: usize,
        token: &CancellationToken,
    ) -> std::time::Instant {
        while count_requests(server, path).await <= seen {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        token.cancel();
        std::time::Instant::now()
    }

    fn continuous_scan<'a>(
        coordinator: &'a ScanCoordinator,
        pool: &SqlitePool,
        token: &CancellationToken,
    ) -> impl Future<Output = Result<(Vec<WalletEvent>, bool), ScanError>> + 'a {
        coordinator.run(
            vec![account(pool)],
            "password",
            ScanMode::Continuous {
                poll_interval: POLL_INTERVAL,
            },
            0,
            Some(token.clone()),
        )
    }

    #[tokio::test]
    async fn cancelling_a_continuous_scan_mid_batch_stops_it_and_its_download_tasks() {
        let mut chain = MockChain::new(1600);
        chain.download_delay = Duration::from_secs(3);
        let mut setup = setup_chain(1500, chain, 1_000).await;

        let token = CancellationToken::new();
        let scan = continuous_scan(&setup.coordinator, &setup.pool, &token);
        let cancel = cancel_once_requested(&setup.server, "/sync_utxos_by_block", 0, &token);
        let (result, cancelled_at) = tokio::join!(scan, cancel);
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        assert!(more_blocks);
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(1),
            "cancelling must not wait for the block download"
        );

        // Had the download task outlived the scan, it would ask for the next page
        // once the slow one answered.
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(count_requests(&setup.server, "/sync_utxos_by_block").await, 1);

        let events = drain(&mut setup.events);
        assert!(events.iter().any(is_cancelled));
        assert_eq!(terminal_count(&events), 1);
        let conn = setup.pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, setup.account_id).expect("tips");
        assert_eq!(
            tips.iter().map(|t| t.height).max(),
            Some(1500),
            "nothing from the cancelled batch is written"
        );
    }

    #[tokio::test]
    async fn cancelling_a_continuous_scan_while_it_reads_the_tip_stops_it() {
        let chain = MockChain::new(1505);
        let slow_tip = chain.slow_tip.clone();
        let mut setup = setup_chain(1500, chain, 1_000).await;

        let token = CancellationToken::new();
        let scan = continuous_scan(&setup.coordinator, &setup.pool, &token);
        let server = &setup.server;
        let events = &mut setup.events;
        // Make the tip read after the first poll hang, and cancel while it does.
        let cancel = async {
            while let Some(event) = events.recv().await {
                if is_waiting(&event) {
                    break;
                }
            }
            slow_tip.store(true, Ordering::SeqCst);
            let seen = count_requests(server, "/get_tip_info").await;
            cancel_once_requested(server, "/get_tip_info", seen, &token).await
        };
        let (result, cancelled_at) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, cancel) })
                .await
                .expect("the scan stops when cancelled");
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        assert!(more_blocks);
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(2),
            "cancelling must not wait for the tip"
        );
        assert!(drain(events).iter().any(is_cancelled));
    }

    #[tokio::test]
    async fn a_reorg_found_mid_pass_rescans_from_the_fork_and_the_scan_completes() {
        // Reorg checks run after every 10-block page. The one after the page
        // ending at 1530 finds the chain forked from 1525.
        let mut chain = MockChain::new(1560);
        chain.fork_on_header = Some((1530, 1525));
        let mut setup = setup_chain(1500, chain, 10).await;

        let (_, more_blocks) = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("the scan survives the reorg");
        assert!(!more_blocks);
        let events = drain(&mut setup.events);

        let reorg = events
            .iter()
            .find_map(|e| match e {
                ProcessingEvent::ReorgDetected(reorg) => Some(reorg),
                _ => None,
            })
            .expect("a ReorgDetected event");
        assert_eq!(reorg.reorg_from_height, 1525);
        assert_eq!(reorg.new_height, 1525);
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1560, .. })
        )));

        let conn = setup.pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, setup.account_id).expect("tips");
        for height in [1525, 1560] {
            let tip = tips.iter().find(|t| t.height == height).expect("scanned tip");
            assert_eq!(
                tip.hash,
                forked_block_hash(height),
                "block {height} is from the new chain"
            );
        }
    }

    #[tokio::test]
    async fn cancelling_a_scan_while_its_startup_reorg_check_hangs_stops_it() {
        let chain = MockChain::new(1505);
        chain.slow_headers.store(true, Ordering::SeqCst);
        let mut setup = setup_chain(1500, chain, 1_000).await;

        let token = CancellationToken::new();
        let scan = continuous_scan(&setup.coordinator, &setup.pool, &token);
        let cancel = cancel_once_requested(&setup.server, "/get_header_by_height", 0, &token);
        let (result, cancelled_at) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, cancel) })
                .await
                .expect("the scan stops when cancelled");
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        assert!(more_blocks);
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(2),
            "cancelling must not wait for the startup reorg check"
        );
        // The account is reported at the last block stored for it.
        let events = drain(&mut setup.events);
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Cancelled {
                last_scanned_height: 1500,
                ..
            })
        )));
        assert_eq!(terminal_count(&events), 1);
    }

    fn first_reorg(events: &[ProcessingEvent]) -> &ReorgDetectedEvent {
        events
            .iter()
            .find_map(|e| match e {
                ProcessingEvent::ReorgDetected(reorg) => Some(reorg),
                _ => None,
            })
            .expect("a ReorgDetected event")
    }

    /// Asserts a scan of a chain with its tip at 1500 rolled every stored block
    /// back and rescanned from the birthday.
    fn assert_rescanned_from_birthday(setup: &Setup, events: &[ProcessingEvent]) {
        let reorg = first_reorg(events);
        assert_eq!(reorg.reorg_from_height, 0, "every stored block was reorged out");
        assert_eq!(reorg.new_height, BIRTHDAY_HEIGHT, "the scan resumes at the birthday");
        assert!(events.iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1500, .. })
        )));
        let conn = setup.pool.get().expect("conn");
        let tips = get_scanned_tip_blocks_by_account(&conn, setup.account_id).expect("tips");
        assert!(
            tips.iter().all(|t| t.height >= BIRTHDAY_HEIGHT),
            "nothing below the birthday is scanned"
        );
        let birthday = tips
            .iter()
            .find(|t| t.height == BIRTHDAY_HEIGHT)
            .expect("birthday block");
        assert_eq!(birthday.hash, forked_block_hash(BIRTHDAY_HEIGHT));
    }

    #[tokio::test]
    async fn a_reorg_below_every_stored_block_mid_pass_rescans_from_the_birthday() {
        let mut chain = MockChain::new(1500);
        chain.fork_on_header = Some((1490, 0));
        let mut setup = setup_chain(1480, chain, 10).await;

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("the scan survives the reorg");
        let events = drain(&mut setup.events);
        assert_rescanned_from_birthday(&setup, &events);
    }

    #[tokio::test]
    async fn a_reorg_below_every_stored_block_at_startup_rescans_from_the_birthday() {
        let chain = MockChain::new(1500);
        chain.fork_from.store(0, Ordering::SeqCst);
        let mut setup = setup_chain(1480, chain, 1_000).await;

        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
            .expect("scan");
        let events = drain(&mut setup.events);
        assert_rescanned_from_birthday(&setup, &events);
    }

    /// Runs a full scan that rolls back every stored block, with the birthday
    /// lookup failing, and checks the reorg is still reported.
    async fn assert_reorg_reported_when_the_birthday_lookup_fails(chain: MockChain, reorg_check_interval: u64) {
        chain.fail_birthday.store(true, Ordering::SeqCst);
        assert_reorg_reported_when_no_resume_height_is_found(chain, 1480, reorg_check_interval).await;
    }

    async fn assert_reorg_reported_when_no_resume_height_is_found(
        chain: MockChain,
        scanned_to: u64,
        reorg_check_interval: u64,
    ) {
        let mut setup = setup_chain(scanned_to, chain, reorg_check_interval).await;

        let result = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await;
        assert!(result.is_err(), "the scan stops without a resume height");

        let events = drain(&mut setup.events);
        let reorg = first_reorg(&events);
        assert_eq!(reorg.reorg_from_height, 0);
        assert_eq!(reorg.new_height, 0, "no resume height was chosen");
    }

    #[tokio::test]
    async fn a_reorg_below_every_stored_block_at_startup_is_reported_when_the_birthday_lookup_fails() {
        let chain = MockChain::new(1500);
        chain.fork_from.store(0, Ordering::SeqCst);
        assert_reorg_reported_when_the_birthday_lookup_fails(chain, 1_000).await;
    }

    #[tokio::test]
    async fn a_reorg_below_every_stored_block_mid_pass_is_reported_when_the_birthday_lookup_fails() {
        let mut chain = MockChain::new(1500);
        chain.fork_on_header = Some((1490, 0));
        assert_reorg_reported_when_the_birthday_lookup_fails(chain, 10).await;
    }

    #[tokio::test]
    async fn a_birthday_above_the_tip_after_a_reorg_below_every_stored_block_fails_closed() {
        let chain = MockChain::new(BIRTHDAY_HEIGHT - 10);
        chain.fork_from.store(0, Ordering::SeqCst);
        assert_reorg_reported_when_no_resume_height_is_found(chain, BIRTHDAY_HEIGHT - 20, 1_000).await;
    }

    #[tokio::test]
    async fn cancelling_while_the_birthday_lookup_after_a_full_rollback_hangs_still_reports_the_reorg() {
        let chain = MockChain::new(1500);
        chain.fork_from.store(0, Ordering::SeqCst);
        chain.slow_birthday.store(true, Ordering::SeqCst);
        let mut setup = setup_chain(1480, chain, 1_000).await;

        let token = CancellationToken::new();
        let scan = continuous_scan(&setup.coordinator, &setup.pool, &token);
        let cancel = cancel_once_requested(&setup.server, "/get_height_at_time", 0, &token);
        let (result, cancelled_at) =
            tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(scan, cancel) })
                .await
                .expect("the scan stops when cancelled");
        let (_, more_blocks) = result.expect("a cancelled scan is not an error");
        assert!(more_blocks);
        assert!(
            cancelled_at.elapsed() < Duration::from_secs(2),
            "cancelling must not wait for the birthday lookup"
        );
        let events = drain(&mut setup.events);
        let reorg = first_reorg(&events);
        assert_eq!(reorg.reorg_from_height, 0);
        assert_eq!(reorg.new_height, 0, "no resume height was chosen");
    }

    #[test]
    fn invalid_block_data_maps_to_invalid_node_data_and_other_scanner_errors_stay_intermittent() {
        let invalid = scanner_error(ScanningError::InvalidBlockData("bad".to_string()).into());
        assert!(
            matches!(invalid, ScanError::InvalidNodeData(ref msg) if msg == "bad"),
            "{invalid:?}"
        );
        let other = scanner_error(ScanningError::BlockNotFound("gone".to_string()).into());
        assert!(matches!(other, ScanError::Intermittent(_)), "{other:?}");
        let other = scanner_error(WalletError::NetworkError("down".to_string()));
        assert!(matches!(other, ScanError::Intermittent(_)), "{other:?}");
    }

    #[tokio::test]
    async fn a_block_with_an_out_of_range_timestamp_fails_the_scan_without_advancing() {
        let mut chain = MockChain::new(1500);
        chain.bad_timestamp_at = Some(1485);
        let setup = setup_chain(1480, chain, 1_000).await;

        let result = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await;
        assert!(matches!(result, Err(ScanError::InvalidNodeData(_))), "{result:?}");
        assert!(max_tip_height(&setup.pool, setup.account_id) < 1485);
    }

    #[tokio::test]
    async fn an_out_of_range_timestamp_is_reported_over_other_bad_data_in_the_same_batch() {
        let mut chain = MockChain::new(1500);
        chain.bad_hash_at = Some(1482);
        chain.bad_timestamp_at = Some(1485);
        let setup = setup_chain(1480, chain, 1_000).await;

        let result = setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await;
        assert!(matches!(result, Err(ScanError::InvalidNodeData(_))), "{result:?}");
    }

    #[tokio::test]
    async fn a_node_reporting_a_reorg_at_every_check_stops_the_scan_with_an_error() {
        let mut chain = MockChain::new(1500);
        chain.refork_from = Some(1485);
        let mut setup = setup_chain(1480, chain, 10).await;

        let result = tokio::time::timeout(
            Duration::from_secs(30),
            setup
                .coordinator
                .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None),
        )
        .await
        .expect("the scan does not rescan forever");
        assert!(matches!(result, Err(ScanError::Intermittent(_))), "{result:?}");
        let reorgs = drain(&mut setup.events)
            .iter()
            .filter(|e| matches!(e, ProcessingEvent::ReorgDetected(_)))
            .count();
        assert_eq!(reorgs, MAX_REWINDS_WITHOUT_PROGRESS as usize + 2);
    }

    /// The account's stored tip blocks as (height, hash), read as `i64` so a wrapped height shows.
    fn stored_tips(pool: &SqlitePool) -> Vec<(i64, Vec<u8>)> {
        let conn = pool.get().expect("conn");
        let mut stmt = conn
            .prepare("SELECT height, hash FROM scanned_tip_blocks ORDER BY height")
            .expect("prepare");
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("rows")
    }

    fn row_count(pool: &SqlitePool, table: &str) -> i64 {
        let conn = pool.get().expect("conn");
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
            .expect("count")
    }

    async fn full_scan(setup: &Setup) -> Result<(Vec<WalletEvent>, bool), ScanError> {
        setup
            .coordinator
            .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
            .await
    }

    /// Scans a wallet scanned to 1480 whose node spoils headers at or above `from` with `fault`, and returns the error.
    async fn failed_reorg_check(fault: HeaderFault, from: u64, reorg_check_interval: u64) -> (Setup, ScanError) {
        let mut chain = MockChain::new(1500);
        chain.header_fault = Some((from, fault));
        let setup = setup_chain(1480, chain, reorg_check_interval).await;
        let err = full_scan(&setup).await.expect_err("the reorg check fails");
        assert!(err.is_retryable(), "{err:?}");
        (setup, err)
    }

    #[tokio::test]
    async fn a_failed_reorg_check_at_startup_is_retryable_and_changes_nothing() {
        for (fault, is_expected) in [
            (
                HeaderFault::ServerError,
                (|e| matches!(e, ScanError::Intermittent(_))) as fn(&ScanError) -> bool,
            ),
            (HeaderFault::Unparseable, |e| matches!(e, ScanError::Intermittent(_))),
            (HeaderFault::ShortHash, |e| matches!(e, ScanError::InvalidNodeData(_))),
        ] {
            let (setup, err) = failed_reorg_check(fault, 0, 1_000).await;
            assert!(is_expected(&err), "{err:?}");
            assert_eq!(
                stored_tips(&setup.pool),
                vec![(1, block_hash(1)), (1480, block_hash(1480))]
            );
        }
    }

    #[tokio::test]
    async fn a_failed_reorg_check_mid_pass_is_retryable_and_rolls_nothing_back() {
        for (fault, is_expected) in [
            (
                HeaderFault::ServerError,
                (|e| matches!(e, ScanError::Intermittent(_))) as fn(&ScanError) -> bool,
            ),
            (HeaderFault::Unparseable, |e| matches!(e, ScanError::Intermittent(_))),
            (HeaderFault::ShortHash, |e| matches!(e, ScanError::InvalidNodeData(_))),
        ] {
            // The startup check reads the header at 1480; the one after the first page reads 1490
            let (mut setup, err) = failed_reorg_check(fault, 1485, 10).await;
            assert!(is_expected(&err), "{err:?}");
            assert_eq!(max_tip_height(&setup.pool, setup.account_id), 1490);
            assert!(
                !drain(&mut setup.events)
                    .iter()
                    .any(|e| matches!(e, ProcessingEvent::ReorgDetected(_)))
            );
        }
    }

    /// A wallet without scanned blocks, so the scan starts at the birthday the node gives.
    async fn fresh_wallet(chain: MockChain) -> Setup {
        let setup = setup_chain(1480, chain, 1_000).await;
        let conn = setup.pool.get().expect("conn");
        conn.execute("DELETE FROM scanned_tip_blocks", []).expect("delete");
        drop(conn);
        setup
    }

    #[tokio::test]
    async fn a_failed_birthday_lookup_is_retryable() {
        let chain = MockChain::new(1500);
        chain.fail_birthday.store(true, Ordering::SeqCst);
        let err = full_scan(&fresh_wallet(chain).await).await.expect_err("no birthday");
        assert!(matches!(err, ScanError::Intermittent(_)), "{err:?}");

        let mut chain = MockChain::new(1500);
        chain.birthday_body = Some("not a height".to_string());
        let err = full_scan(&fresh_wallet(chain).await).await.expect_err("no birthday");
        assert!(matches!(err, ScanError::InvalidNodeData(_)), "{err:?}");
    }

    #[tokio::test]
    async fn a_birthday_above_the_storable_heights_is_refused_and_nothing_is_stored() {
        for birthday in [u64::MAX, i64::MAX as u64 + 1] {
            let mut chain = MockChain::new(1500);
            chain.birthday_body = Some(birthday.to_string());
            let setup = fresh_wallet(chain).await;
            let err = full_scan(&setup).await.expect_err("the birthday is refused");
            assert!(matches!(err, ScanError::InvalidNodeData(_)), "{err:?}");
            assert_eq!(row_count(&setup.pool, "scanned_tip_blocks"), 0);
        }
    }

    #[tokio::test]
    async fn a_failed_tip_lookup_in_a_fast_sync_is_retryable() {
        let mut chain = MockChain::new(1500);
        chain.fail_tip = true;
        let setup = setup_chain(1480, chain, 1_000).await;
        let err = setup
            .coordinator
            .run(
                vec![account(&setup.pool)],
                "password",
                ScanMode::FastSync { safety_buffer: 10 },
                0,
                None,
            )
            .await
            .expect_err("no tip");
        assert!(matches!(err, ScanError::Intermittent(_)), "{err:?}");
    }

    /// Asserts the scan stopped with `InvalidNodeData` and stored nothing new.
    async fn assert_refused_without_storing(setup: &Setup) {
        let tips = stored_tips(&setup.pool);
        let err = full_scan(setup).await.expect_err("the batch is refused");
        assert!(matches!(err, ScanError::InvalidNodeData(_)), "{err:?}");
        assert_eq!(stored_tips(&setup.pool), tips);
        assert_eq!(row_count(&setup.pool, "outputs"), 0);
        assert_eq!(row_count(&setup.pool, "inputs"), 0);
    }

    #[tokio::test]
    async fn a_block_above_the_storable_heights_is_refused_and_nothing_is_stored() {
        // Heights are stored as SQLite integers: the block after `i64::MAX` would be stored as a negative height
        let scanned_to = i64::MAX as u64;
        let setup = setup_chain(scanned_to, MockChain::new(scanned_to + 5), 1_000).await;
        assert_refused_without_storing(&setup).await;

        let mut chain = MockChain::new(1500);
        chain.wrong_height_at = Some((1485, u64::MAX));
        assert_refused_without_storing(&setup_chain(1480, chain, 1_000).await).await;
    }

    #[tokio::test]
    async fn a_non_contiguous_batch_is_invalid_node_data_and_does_not_start_a_reorg_check() {
        let mut chain = MockChain::new(1500);
        chain.wrong_height_at = Some((1485, 1_000_000));
        let mut setup = setup_chain(1480, chain, 1_000).await;
        assert_refused_without_storing(&setup).await;
        let stored_headers_read = setup
            .server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| {
                r.url.path() == "/get_header_by_height"
                    && query_param(r, "height").parse::<u64>().expect("height") <= 1480
            })
            .count();
        assert_eq!(
            stored_headers_read, 1,
            "only the startup reorg check reads a stored block's header"
        );
        assert!(
            !drain(&mut setup.events)
                .iter()
                .any(|e| matches!(e, ProcessingEvent::ReorgDetected(_)))
        );
    }

    #[tokio::test]
    async fn a_local_database_fault_still_ends_the_scan_for_good() {
        let setup = setup(1480, 1500).await;
        let conn = setup.pool.get().expect("conn");
        conn.execute("DROP TABLE scanned_tip_blocks", []).expect("drop");
        drop(conn);
        let err = full_scan(&setup).await.expect_err("no tip blocks table");
        assert!(matches!(err, ScanError::DbError(_) | ScanError::Fatal(_)), "{err:?}");
        assert!(!err.is_retryable(), "{err:?}");
    }

    #[tokio::test]
    async fn a_database_busy_at_the_start_of_a_scan_is_retryable() {
        let setup = setup(1480, 1500).await;
        let lock = setup.pool.get().expect("conn");
        lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
        let err = full_scan(&setup).await.expect_err("the database is busy");
        assert!(matches!(err, ScanError::DbError(_)), "{err:?}");
        assert!(err.is_retryable(), "{err:?}");
    }

    #[tokio::test]
    async fn a_database_busy_during_the_received_memo_check_is_retryable() {
        let setup = setup(1480, 1500).await;
        let account = account(&setup.pool);
        let key_manager = account.get_key_manager("password").expect("key manager");
        let lock = setup.pool.get().expect("conn");
        lock.execute_batch("BEGIN IMMEDIATE").expect("lock");
        let mut conn = setup.pool.get().expect("conn");
        let err =
            super::super::dh_memo_migration::strip_received_memo_claims(&mut conn, account.id, &key_manager, None)
                .expect_err("the database is busy");
        let err = local_error(err);
        assert!(matches!(err, ScanError::DbError(_)), "{err:?}");
        assert!(err.is_retryable(), "{err:?}");
    }

    fn failures(events: &[ProcessingEvent]) -> Vec<(i64, u64, String, bool)> {
        events
            .iter()
            .filter_map(|e| match e {
                ProcessingEvent::ScanStatus(ScanStatusEvent::Failed {
                    account_id,
                    last_scanned_height,
                    error,
                    retryable,
                }) => Some((*account_id, *last_scanned_height, error.clone(), *retryable)),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_failed_scan_reports_the_failure_once_per_account() {
        let (mut retried, err) = failed_reorg_check(HeaderFault::ServerError, 0, 1_000).await;
        assert_eq!(
            failures(&drain(&mut retried.events)),
            vec![(retried.account_id, 1480, err.to_string(), true)]
        );

        let mut broken = setup(1480, 1500).await;
        let conn = broken.pool.get().expect("conn");
        conn.execute("DROP TABLE scanned_tip_blocks", []).expect("drop");
        drop(conn);
        let err = full_scan(&broken).await.expect_err("no tip blocks table");
        // The last scanned height cannot be read without the table
        assert_eq!(
            failures(&drain(&mut broken.events)),
            vec![(broken.account_id, 0, err.to_string(), false)]
        );
    }

    #[tokio::test]
    async fn a_scan_after_a_failed_birthday_lookup_resumes_from_the_birthday() {
        let chain = MockChain::new(1500);
        chain.fork_from.store(0, Ordering::SeqCst);
        chain.fail_birthday.store(true, Ordering::SeqCst);
        let fail_birthday = chain.fail_birthday.clone();
        let mut setup = setup_chain(1480, chain, 1_000).await;
        let err = full_scan(&setup).await.expect_err("no birthday");
        assert!(err.is_retryable(), "{err:?}");
        assert_eq!(first_reorg(&drain(&mut setup.events)).new_height, 0);

        fail_birthday.store(false, Ordering::SeqCst);
        full_scan(&setup).await.expect("the node answers again");
        assert!(drain(&mut setup.events).iter().any(|e| matches!(
            e,
            ProcessingEvent::ScanStatus(ScanStatusEvent::Completed { final_height: 1500, .. })
        )));
        let tips = stored_tips(&setup.pool);
        assert_eq!(tips.first().map(|t| t.0), Some(BIRTHDAY_HEIGHT.cast_signed()));
    }

    /// Accounts scanned together while their scan cursors differ: the first is already scanned to the tip, the other
    /// two start at the birthday and are each paid in the tip block.
    mod accounts_at_different_heights {
        use super::*;
        use crate::scan::dh_memo_migration::output_with_memo;
        use tari_transaction_components::transaction_components::MemoField;

        const TIP: u64 = 1460;
        /// The first account's birthday in days, which the mock chain puts above the tip, so the backfill leaves the
        /// account out too
        const LATE_BIRTHDAY_DAYS: u64 = 100_000;

        struct Accounts {
            setup: Setup,
            /// The account each output in the tip block is paid to, with the output and its value
            paid: Vec<(i64, TransactionOutput, u64)>,
        }

        /// The accounts, ahead first, and the rows to scan them with.
        async fn accounts() -> (Accounts, Vec<AccountRow>) {
            let wallets = [1_000, 2_000].map(|value| {
                let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
                let key_manager = KeyManager::new(wallet.clone()).unwrap();
                (
                    wallet,
                    output_with_memo(&key_manager, value, MemoField::new_empty(), true),
                    value,
                )
            });
            let mut chain = MockChain::new(TIP);
            chain.late_birthday = Some((birthday_timestamp(LATE_BIRTHDAY_DAYS, 0).unwrap(), TIP + 1));
            chain.tip_utxos.lock().expect("tip utxos").0 =
                wallets.iter().map(|(_, output, _)| output.clone()).collect();
            // For the backfill, which checks the outputs it finds are still unspent
            chain.deleted_info = Some(GetUtxosDeletedInfoResponse {
                utxos: wallets
                    .iter()
                    .map(|(_, output, _)| DeletedUtxoInfo {
                        utxo_hash: output.hash().to_vec(),
                        found_in_header: Some((TIP, block_hash(TIP))),
                        spent_in_header: None,
                    })
                    .collect(),
                best_block_hash: block_hash(TIP),
                best_block_height: TIP,
            });
            let setup = setup_chain(TIP, chain, 1_000).await;
            let conn = setup.pool.get().expect("conn");
            conn.execute(
                "UPDATE accounts SET birthday = ?1 WHERE id = ?2",
                [LATE_BIRTHDAY_DAYS.cast_signed(), setup.account_id],
            )
            .expect("birthday");
            let mut accounts = vec![account(&setup.pool)];
            let mut paid = Vec::new();
            for ((wallet, output, value), name) in wallets.into_iter().zip(["beta", "gamma"]) {
                create_account(&conn, name, &wallet, "password").unwrap();
                let account = get_account_by_name(&conn, name).unwrap().unwrap();
                paid.push((account.id, output, value));
                accounts.push(account);
            }
            drop(conn);
            (Accounts { setup, paid }, accounts)
        }

        fn assert_each_output_is_held_by_its_own_account(accounts: &Accounts) {
            let conn = accounts.setup.pool.get().expect("conn");
            let held = |account_id: i64| -> Vec<Vec<u8>> {
                let mut stmt = conn
                    .prepare("SELECT output_hash FROM outputs WHERE account_id = ?1 AND deleted_at IS NULL")
                    .unwrap();
                stmt.query_map([account_id], |row| row.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            };
            let credits = |account_id: i64| -> Vec<i64> {
                let mut stmt = conn
                    .prepare("SELECT balance_credit FROM balance_changes WHERE account_id = ?1 AND balance_credit > 0")
                    .unwrap();
                stmt.query_map([account_id], |row| row.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            };
            let detected = |account_id: i64| -> i64 {
                conn.query_row(
                    "SELECT COUNT(*) FROM events WHERE account_id = ?1 AND event_type = 'OutputDetected'",
                    [account_id],
                    |row| row.get(0),
                )
                .unwrap()
            };

            let ahead = accounts.setup.account_id;
            assert!(held(ahead).is_empty());
            assert!(credits(ahead).is_empty());
            assert_eq!(detected(ahead), 0);
            for (account_id, output, value) in &accounts.paid {
                assert_eq!(held(*account_id), vec![output.hash().to_vec()], "account {account_id}");
                assert_eq!(credits(*account_id), vec![value.cast_signed()], "account {account_id}");
                assert_eq!(detected(*account_id), 1, "account {account_id}");
                assert_eq!(
                    crate::db::get_balance(&conn, *account_id).unwrap().total,
                    MicroMinotari(*value)
                );
            }
        }

        #[tokio::test]
        async fn a_full_scan_credits_each_output_to_the_account_it_pays() {
            let (accounts, to_scan) = accounts().await;
            accounts
                .setup
                .coordinator
                .run(to_scan, "password", ScanMode::Full, 0, None)
                .await
                .expect("scan");
            assert_each_output_is_held_by_its_own_account(&accounts);
        }

        #[tokio::test]
        async fn a_fast_sync_credits_each_output_to_the_account_it_pays() {
            let (accounts, to_scan) = accounts().await;
            accounts
                .setup
                .coordinator
                .run(to_scan, "password", ScanMode::FastSync { safety_buffer: 0 }, 0, None)
                .await
                .expect("scan");
            assert_each_output_is_held_by_its_own_account(&accounts);
        }

        #[tokio::test]
        async fn a_backfill_credits_each_output_to_the_account_it_pays() {
            let (accounts, to_scan) = accounts().await;
            accounts
                .setup
                .coordinator
                .run_backfill(to_scan, "password", TIP, 0, None)
                .await
                .expect("backfill");
            assert_each_output_is_held_by_its_own_account(&accounts);
        }
    }

    /// A wallet of two accounts stored by a release at migration 41, whose scans may have stored outputs under the
    /// wrong account.
    mod pending_rescan {
        #![allow(clippy::indexing_slicing)]
        use super::*;
        use crate::db::{get_accounts, is_account_rescan_pending};
        use crate::scan::dh_memo_migration::output_with_memo;
        use crate::transactions::fund_locker::{AccountRescanPending, FundLocker, LockFundsResult};
        use tari_transaction_components::transaction_components::MemoField;

        const TIP: u64 = 1500;

        /// What each account held before the upgrade.
        struct Stored {
            account_id: i64,
            output_id: i64,
            pending_send: String,
        }

        /// The wallet after the upgrade, and what each account stored before it. The chain's tip block pays the
        /// first account.
        async fn wallet_from_migration_41() -> (Setup, Vec<Stored>) {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = dir.path().join("coordinator.db");
            // The accounts as `create_account` stores them, which writes columns of later migrations
            let scratch = init_db(dir.path().join("scratch.db")).expect("scratch db");
            let scratch = scratch.get().expect("conn");
            let mut key_managers = Vec::new();
            for name in ["alpha", "beta"] {
                let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
                create_account(&scratch, name, &wallet, "password").unwrap();
                key_managers.push(KeyManager::new(wallet).unwrap());
            }

            let mut conn = rusqlite::Connection::open(&path).expect("open");
            conn.execute_batch("PRAGMA foreign_keys = ON;").expect("pragma");
            crate::db::migrate_to_version(&mut conn, 41).expect("migration 41");
            conn.execute(
                "ATTACH DATABASE ?1 AS scratch",
                [dir.path().join("scratch.db").to_str().unwrap()],
            )
            .expect("attach");
            conn.execute(
                "INSERT INTO accounts (friendly_name, fingerprint, encrypted_wallet, cipher_nonce, salt, birthday,
                                       exclusive_spend_checked, dh_memo_checked)
                 SELECT friendly_name, fingerprint, encrypted_wallet, cipher_nonce, salt, birthday, 1, 1
                 FROM scratch.accounts ORDER BY id",
                [],
            )
            .expect("accounts");
            conn.execute("DETACH DATABASE scratch", []).expect("detach");

            let mut stored = Vec::new();
            for (account_id, key_manager) in (1..).zip(&key_managers) {
                for height in [1, TIP] {
                    insert_scanned_tip_block(&conn, account_id, height.cast_signed(), &block_hash(height))
                        .expect("tip");
                }
                insert_displayed_transaction(
                    &conn,
                    &DisplayedTransaction {
                        id: TxId::from(account_id.cast_unsigned()),
                        ..mined_pending_send(account_id, TIP - 100)
                    },
                )
                .expect("displayed");
                let output = create_wallet_output_with_data(
                    push_pubkey_script(&key_manager.get_spend_key().pub_key),
                    OutputFeatures::default(),
                    &TestParams::new(key_manager),
                    MicroMinotari(50_000),
                    key_manager,
                )
                .expect("wallet output");
                let (output_id, _) = crate::db::insert_output(
                    &conn,
                    account_id,
                    &key_manager.get_private_view_key(),
                    &output.output_hash(),
                    &output,
                    1400,
                    &FixedHash::try_from(block_hash(1400)).unwrap(),
                    1_700_000_000,
                    None,
                    None,
                    FixedHash::zero(),
                    false,
                )
                .expect("output");
                let key = format!("send-{account_id}");
                let binding = IdempotencyBinding::new(
                    Some(key.clone()),
                    IdempotencyOperation::SendTransaction,
                    RequestFingerprint::new(IdempotencyOperation::SendTransaction),
                );
                let pending_send = crate::db::create_pending_transaction(
                    &conn,
                    &key,
                    &binding,
                    account_id,
                    true,
                    MicroMinotari(0),
                    MicroMinotari(0),
                    MicroMinotari(0),
                    chrono::Utc::now() + chrono::Duration::hours(1),
                )
                .expect("pending send");
                crate::db::lock_output(&conn, output_id, &pending_send, chrono::Utc::now()).expect("lock");
                stored.push(Stored {
                    account_id,
                    output_id,
                    pending_send,
                });
            }
            drop(conn);

            let chain = MockChain::new(TIP);
            chain.tip_utxos.lock().expect("tip utxos").0 = vec![output_with_memo(
                &key_managers[0],
                100_000,
                MemoField::new_empty(),
                true,
            )];
            let server = MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::any())
                .respond_with(chain)
                .mount(&server)
                .await;
            let pool = init_db(path).expect("init db");
            let (sender, events) = tokio::sync::mpsc::unbounded_channel();
            let coordinator = new_coordinator(&pool, &server, EventChannel::Unbounded(sender), 1_000);
            let setup = Setup {
                coordinator,
                events,
                pool,
                account_id: stored[0].account_id,
                server,
                _dir: dir,
            };
            (setup, stored)
        }

        async fn scan_all(setup: &mut Setup) -> Vec<ProcessingEvent> {
            let accounts = get_accounts(&setup.pool.get().expect("conn"), None).expect("accounts");
            setup
                .coordinator
                .run(accounts, "password", ScanMode::Full, 0, None)
                .await
                .expect("scan");
            drain(&mut setup.events)
        }

        fn is_pending(setup: &Setup, account_id: i64) -> bool {
            is_account_rescan_pending(&setup.pool.get().expect("conn"), account_id).expect("flag")
        }

        fn lock(setup: &Setup, account_id: i64, key: &str) -> Result<LockFundsResult, anyhow::Error> {
            FundLocker::new().lock(
                &mut setup.pool.get().expect("conn"),
                account_id,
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
        }

        #[tokio::test]
        async fn every_account_is_rescanned_once_from_its_birthday() {
            let (mut setup, stored) = wallet_from_migration_41().await;
            for account in &stored {
                assert!(is_pending(&setup, account.account_id));
            }
            let refused = lock(&setup, stored[0].account_id, "before").unwrap_err();
            assert_eq!(
                refused.downcast_ref::<AccountRescanPending>(),
                Some(&AccountRescanPending {
                    account_id: stored[0].account_id
                })
            );

            let events = scan_all(&mut setup).await;

            let conn = setup.pool.get().expect("conn");
            for account in &stored {
                let reorgs: Vec<_> = events
                    .iter()
                    .filter_map(|e| match e {
                        ProcessingEvent::ReorgDetected(reorg) if reorg.account_id == account.account_id => Some(reorg),
                        _ => None,
                    })
                    .collect();
                assert_eq!(reorgs.len(), 1, "account {}", account.account_id);
                assert_eq!(reorgs[0].reorg_from_height, 0);
                assert_eq!(reorgs[0].new_height, BIRTHDAY_HEIGHT);
                assert!(!is_pending(&setup, account.account_id));
                let tips = get_scanned_tip_blocks_by_account(&conn, account.account_id).expect("tips");
                assert_eq!(tips.iter().map(|t| t.height).min(), Some(BIRTHDAY_HEIGHT));
                let deleted: bool = conn
                    .query_row(
                        "SELECT deleted_at IS NOT NULL FROM outputs WHERE id = ?1",
                        [account.output_id],
                        |row| row.get(0),
                    )
                    .expect("output");
                assert!(deleted, "the old output is rolled back");
                let status: String = conn
                    .query_row(
                        "SELECT status FROM pending_transactions WHERE id = ?1",
                        [&account.pending_send],
                        |row| row.get(0),
                    )
                    .expect("pending send");
                assert_eq!(status, "CANCELLED");
            }
            drop(conn);

            let events = scan_all(&mut setup).await;
            assert!(!events.iter().any(|e| matches!(e, ProcessingEvent::ReorgDetected(_))));
            // Its only funds now are the tip block's output, still unconfirmed, so the lock is refused for that alone
            let refused = lock(&setup, stored[0].account_id, "after").unwrap_err();
            assert!(refused.downcast_ref::<AccountRescanPending>().is_none(), "{refused}");
        }

        #[tokio::test]
        async fn a_reset_that_fails_before_its_commit_changes_nothing() {
            let (setup, stored) = wallet_from_migration_41().await;
            let account = &stored[0];
            let mut conn = setup.pool.get().expect("conn");
            conn.execute_batch(
                "CREATE TRIGGER fail_flag BEFORE UPDATE OF mapping_rescan_pending ON accounts
                 BEGIN SELECT RAISE(ABORT, 'forced'); END;",
            )
            .unwrap();

            assert!(reorg::reset_pending_rescan(&mut conn, account.account_id, None).is_err());

            assert!(is_pending(&setup, account.account_id));
            let tips = get_scanned_tip_blocks_by_account(&conn, account.account_id).expect("tips");
            assert_eq!(tips.len(), 2);
            let (deleted, status): (bool, String) = conn
                .query_row(
                    "SELECT (SELECT deleted_at IS NOT NULL FROM outputs WHERE id = ?1),
                            (SELECT status FROM pending_transactions WHERE id = ?2)",
                    rusqlite::params![account.output_id, account.pending_send],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .expect("rows");
            assert!(!deleted);
            assert_eq!(status, "PENDING");
        }
    }

    /// Memos of outputs paid to the wallet: the transaction details in one are claims by whoever sent it.
    mod received_memo_claims {
        #![allow(clippy::indexing_slicing)]
        use super::*;
        use crate::db::{
            get_completed_transaction_by_payref, get_displayed_transactions_by_payref,
            get_displayed_transactions_from_height, get_transaction_id_by_historical_payref,
        };
        use crate::scan::block_processor::BlockProcessor;
        use crate::scan::dh_memo_migration::{output_with_memo, recovered_with_raw_memo, strip_received_memo_claims};
        use crate::transactions::TransactionDirection;
        use tari_common_types::payment_reference::generate_payment_reference;
        use tari_common_types::tari_address::TariAddress;
        use tari_transaction_components::transaction_components::WalletOutput;
        use tari_transaction_components::transaction_components::{MemoField, memo_field::TxType};
        use tari_utilities::hex::Hex;

        /// The block the tests are about, the mock chain's tip.
        const B: u64 = 1505;

        /// The output hash a claim says was sent.
        fn sent_hash() -> FixedHash {
            FixedHash::from([0x58; 32])
        }

        fn claim(amount: u64, fee: u64, tx_type: TxType, sent: Vec<FixedHash>, payment_id: &[u8]) -> MemoField {
            MemoField::new_transaction_info(
                TariAddress::default(),
                amount.into(),
                fee.into(),
                false,
                tx_type,
                sent,
                payment_id.to_vec(),
            )
            .expect("memo")
        }

        /// Stores an output of the wallet mined at 1400 and returns its hash.
        fn store_spendable(
            conn: &rusqlite::Connection,
            account_id: i64,
            key_manager: &KeyManager,
            value: u64,
        ) -> FixedHash {
            let output = create_wallet_output_with_data(
                push_pubkey_script(&key_manager.get_spend_key().pub_key),
                OutputFeatures::default(),
                &TestParams::new(key_manager),
                MicroMinotari(value),
                key_manager,
            )
            .expect("wallet output");
            crate::db::insert_output(
                conn,
                account_id,
                &key_manager.get_private_view_key(),
                &output.output_hash(),
                &output,
                1400,
                &FixedHash::from([1u8; 32]),
                1_700_000_000,
                None,
                None,
                FixedHash::zero(),
                false,
            )
            .expect("stored output");
            output.output_hash()
        }

        struct Block {
            setup: Setup,
            key_manager: KeyManager,
            inputs: Vec<FixedHash>,
            outputs: Vec<TransactionOutput>,
        }

        /// Stores the wallet's 60_000 and 40_000 (`with_spend`) and returns the inputs and outputs of block `B`: it
        /// spends both with no pending entry for the send and holds their change of 89_000, whose memo says 100_000
        /// left the wallet (all only `with_spend`), and a 1 uT output from anyone whose memo claims a 60_000 burn
        /// that sent `sent_hash()`.
        fn block_b_utxos(
            conn: &rusqlite::Connection,
            account_id: i64,
            key_manager: &KeyManager,
            with_spend: bool,
        ) -> (Vec<FixedHash>, Vec<TransactionOutput>) {
            let mut inputs = Vec::new();
            let mut outputs = Vec::new();
            if with_spend {
                inputs.push(store_spendable(conn, account_id, key_manager, 60_000));
                inputs.push(store_spendable(conn, account_id, key_manager, 40_000));
                let change_memo = claim(10_000, 1_000, TxType::PaymentToOther, Vec::new(), b"");
                outputs.push(output_with_memo(key_manager, 89_000, change_memo, true));
            }
            let claimed = claim(59_999, 0, TxType::Burn, vec![sent_hash()], b"ref-42");
            outputs.push(output_with_memo(key_manager, 1, claimed, false));
            (inputs, outputs)
        }

        /// A wallet scanned to 1500 on a chain whose tip is block `B` (see [`block_b_utxos`]).
        async fn block_b(with_spend: bool) -> Block {
            let chain = MockChain::new(B);
            let tip_utxos = chain.tip_utxos.clone();
            let setup = setup_chain(1500, chain, 1_000).await;
            let key_manager = account(&setup.pool).get_key_manager("password").expect("key manager");
            let conn = setup.pool.get().expect("conn");
            let (inputs, outputs) = block_b_utxos(&conn, setup.account_id, &key_manager, with_spend);
            *tip_utxos.lock().expect("tip utxos") = (outputs.clone(), inputs.iter().map(|h| h.to_vec()).collect());
            drop(conn);
            Block {
                setup,
                key_manager,
                inputs,
                outputs,
            }
        }

        /// As [`block_b`] with spend, but the wallet's database is built, scanned to `B` and given its history as a
        /// release at migration 40 left it, and only then opened by this one. With `second_account`, the wallet holds
        /// another account.
        async fn block_b_from_migration_40(second_account: bool) -> Block {
            let dir = tempfile::tempdir().expect("temp dir");
            let path = dir.path().join("coordinator.db");
            // The account as `create_account` stores it, which writes columns of later migrations
            let scratch = init_db(dir.path().join("scratch.db")).expect("scratch db");
            let scratch = scratch.get().expect("conn");
            let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
            create_account(&scratch, "default", &wallet, "password").unwrap();
            if second_account {
                let other = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
                create_account(&scratch, "second", &other, "password").unwrap();
            }
            let key_manager = get_account_by_name(&scratch, "default")
                .unwrap()
                .unwrap()
                .get_key_manager("password")
                .unwrap();

            let mut conn = rusqlite::Connection::open(&path).expect("open");
            conn.execute_batch("PRAGMA foreign_keys = ON;").expect("pragma");
            crate::db::migrate_to_version(&mut conn, 40).expect("migration 40");
            conn.execute(
                "ATTACH DATABASE ?1 AS scratch",
                [dir.path().join("scratch.db").to_str().unwrap()],
            )
            .expect("attach");
            conn.execute(
                "INSERT INTO accounts (friendly_name, fingerprint, encrypted_wallet, cipher_nonce, salt, birthday,
                                       exclusive_spend_checked)
                 SELECT friendly_name, fingerprint, encrypted_wallet, cipher_nonce, salt, birthday, 1
                 FROM scratch.accounts",
                [],
            )
            .expect("account");
            conn.execute("DETACH DATABASE scratch", []).expect("detach");
            let account_id = conn
                .query_row("SELECT id FROM accounts WHERE friendly_name = 'default'", [], |row| {
                    row.get(0)
                })
                .expect("account id");
            for height in [1, 1500] {
                insert_scanned_tip_block(&conn, account_id, height, &block_hash(height as u64)).expect("tip");
            }
            let (inputs, outputs) = block_b_utxos(&conn, account_id, &key_manager, true);
            process_as_before(&mut conn, account_id, &key_manager, &inputs, &outputs);
            drop(conn);

            let chain = MockChain::new(B);
            *chain.tip_utxos.lock().expect("tip utxos") =
                (outputs.clone(), inputs.iter().map(|h| h.to_vec()).collect());
            let server = MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::any())
                .respond_with(chain)
                .mount(&server)
                .await;
            let pool = init_db(path).expect("init db");
            let (sender, events) = tokio::sync::mpsc::unbounded_channel();
            let coordinator = new_coordinator(&pool, &server, EventChannel::Unbounded(sender), 1_000);
            Block {
                setup: Setup {
                    coordinator,
                    events,
                    pool,
                    account_id,
                    server,
                    _dir: dir,
                },
                key_manager,
                inputs,
                outputs,
            }
        }

        async fn scan(setup: &mut Setup) {
            setup
                .coordinator
                .run(vec![account(&setup.pool)], "password", ScanMode::Full, 0, None)
                .await
                .expect("scan");
        }

        fn entries_at_b(setup: &Setup) -> Vec<DisplayedTransaction> {
            let conn = setup.pool.get().expect("conn");
            get_displayed_transactions_from_height(&conn, setup.account_id, B)
                .expect("entries")
                .into_iter()
                .filter(|entry| entry.blockchain.block_height == B)
                .collect()
        }

        fn payref_b_x() -> String {
            let block = FixedHash::try_from(block_hash(B)).expect("hash");
            generate_payment_reference(&block, &sent_hash()).to_hex()
        }

        fn assert_no_entry_has_the_claimed_payref(setup: &Setup) {
            let conn = setup.pool.get().expect("conn");
            let payref = payref_b_x();
            assert!(
                get_displayed_transactions_by_payref(&conn, setup.account_id, &payref)
                    .expect("lookup")
                    .is_empty()
            );
            assert!(
                get_completed_transaction_by_payref(&conn, setup.account_id, &payref)
                    .expect("lookup")
                    .is_none()
            );
            assert!(
                get_transaction_id_by_historical_payref(&conn, setup.account_id, &payref)
                    .expect("lookup")
                    .is_none()
            );
        }

        /// The received 1 uT output is a plain receipt without payment references.
        fn assert_plain_receipt(entry: &DisplayedTransaction, output: &TransactionOutput) {
            assert_eq!(entry.direction, TransactionDirection::Incoming);
            assert_eq!(entry.details.outputs.len(), 1);
            assert_eq!(entry.details.outputs[0].hash, output.hash());
            assert!(entry.details.sent_payrefs.is_empty());
            assert!(entry.details.inputs.is_empty());
        }

        /// One send of both inputs with its change, and the received output as a plain receipt. Returns the send.
        fn assert_send_and_receipt(block: &Block) -> DisplayedTransaction {
            let mut entries = entries_at_b(&block.setup);
            entries.sort_by_key(|entry| entry.details.inputs.is_empty());
            assert_eq!(entries.len(), 2, "{entries:?}");
            let send = &entries[0];
            assert_eq!(send.direction, TransactionDirection::Outgoing);
            let mut spent: Vec<_> = send.details.inputs.iter().map(|i| i.output_hash).collect();
            spent.sort();
            let mut inputs = block.inputs.clone();
            inputs.sort();
            assert_eq!(spent, inputs);
            let change: Vec<_> = send.details.outputs.iter().map(|o| o.hash).collect();
            assert_eq!(change, vec![block.outputs[0].hash()]);
            assert_plain_receipt(&entries[1], &block.outputs[1]);
            send.clone()
        }

        #[tokio::test]
        async fn a_received_output_claiming_to_be_change_does_not_take_the_wallets_inputs() {
            let mut block = block_b(true).await;
            scan(&mut block.setup).await;
            assert_send_and_receipt(&block);
            assert_no_entry_has_the_claimed_payref(&block.setup);
        }

        #[tokio::test]
        async fn a_received_output_claiming_sent_outputs_gives_no_payment_reference() {
            let mut block = block_b(false).await;
            scan(&mut block.setup).await;
            let entries = entries_at_b(&block.setup);
            assert_eq!(entries.len(), 1);
            assert_plain_receipt(&entries[0], &block.outputs[0]);
            assert_no_entry_has_the_claimed_payref(&block.setup);
        }

        /// Processes block `B` as earlier versions did: memos as decrypted, and history built from them.
        fn process_as_before(
            conn: &mut rusqlite::Connection,
            account_id: i64,
            key_manager: &KeyManager,
            inputs: &[FixedHash],
            outputs: &[TransactionOutput],
        ) {
            let result = minotari_scanning::BlockScanResult {
                height: B,
                block_hash: FixedHash::try_from(block_hash(B)).expect("hash"),
                wallet_outputs: outputs
                    .iter()
                    .map(|output| {
                        let output = recovered_with_raw_memo(key_manager, output.clone());
                        (output.output_hash(), output, account_id)
                    })
                    .collect(),
                inputs: inputs.to_vec(),
                mined_timestamp: 1_700_000_000,
            };
            let tx = conn.transaction().expect("tx");
            let mut processor = BlockProcessor::new(vec![(account_id, key_manager.get_private_view_key())], 3);
            processor.set_has_pending_outbound(true);
            processor.process_block(&tx, &result, account_id).expect("process");
            processor.match_sends(&tx, false).expect("match");
            tx.commit().expect("commit");
            assert_eq!(
                get_displayed_transactions_by_payref(conn, account_id, &payref_b_x())
                    .expect("lookup")
                    .len(),
                1,
                "earlier versions gave an entry the claimed payment reference"
            );
        }

        /// [`process_as_before`] for `block`, in an account stored before the clean-up existed.
        fn store_as_before(block: &Block) {
            let mut conn = block.setup.pool.get().expect("conn");
            process_as_before(
                &mut conn,
                block.setup.account_id,
                &block.key_manager,
                &block.inputs,
                &block.outputs,
            );
            conn.execute(
                "UPDATE accounts SET dh_memo_checked = 0 WHERE id = ?1",
                [block.setup.account_id],
            )
            .expect("flag");
        }

        fn is_checked(setup: &Setup) -> bool {
            let conn = setup.pool.get().expect("conn");
            conn.query_row(
                "SELECT dh_memo_checked FROM accounts WHERE id = ?1",
                [setup.account_id],
                |row| row.get(0),
            )
            .expect("flag")
        }

        /// Balance changes of the received output still carrying claimed details.
        fn claimed_balance_changes(block: &Block) -> i64 {
            let conn = block.setup.pool.get().expect("conn");
            conn.query_row(
                "SELECT COUNT(*) FROM balance_changes WHERE caused_by_output_id IN
                     (SELECT id FROM outputs WHERE output_hash = ?1)
                   AND (claimed_amount IS NOT NULL OR claimed_fee IS NOT NULL OR claimed_recipient_address IS NOT NULL)",
                [block.outputs[1].hash().to_vec()],
                |row| row.get(0),
            )
            .expect("claims")
        }

        /// Runs the clean-up and checks the state it leaves block `B` in, and that it runs once.
        fn clean_up_block_b(block: &Block) {
            assert!(
                entries_at_b(&block.setup)
                    .iter()
                    .any(|entry| entry.source == TransactionSource::Burn),
                "earlier versions took the received output for a burn"
            );
            assert_eq!(claimed_balance_changes(block), 1);
            let mut conn = block.setup.pool.get().expect("conn");

            let rollback = strip_received_memo_claims(&mut conn, block.setup.account_id, &block.key_manager, None)
                .expect("clean-up")
                .expect("rolled back");

            assert_eq!(rollback.rolled_back_from_height, B);
            let json: String = conn
                .query_row(
                    "SELECT wallet_output_json FROM outputs WHERE output_hash = ?1",
                    [block.outputs[1].hash().to_vec()],
                    |row| row.get(0),
                )
                .expect("row");
            let memo = serde_json::from_str::<WalletOutput>(&json)
                .expect("output")
                .payment_id()
                .clone();
            assert!(memo.is_open());
            assert_eq!(memo.get_payment_id(), b"ref-42".to_vec());
            assert_eq!(claimed_balance_changes(block), 0);
            assert!(entries_at_b(&block.setup).is_empty());
            assert_no_entry_has_the_claimed_payref(&block.setup);
            let tips = get_scanned_tip_blocks_by_account(&conn, block.setup.account_id).expect("tips");
            assert!(tips.iter().all(|tip| tip.height < B));
            let active_at_b: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM outputs WHERE mined_in_block_height >= ?1 AND deleted_at IS NULL",
                    [B.cast_signed()],
                    |row| row.get(0),
                )
                .expect("count");
            assert_eq!(active_at_b, 0);
            assert!(is_checked(&block.setup));
            assert!(
                strip_received_memo_claims(&mut conn, block.setup.account_id, &block.key_manager, None)
                    .expect("clean-up")
                    .is_none(),
                "it runs once"
            );
        }

        #[tokio::test]
        async fn history_built_from_received_claims_is_deleted_and_rebuilt_once() {
            let mut block = block_b(true).await;
            store_as_before(&block);
            clean_up_block_b(&block);

            scan(&mut block.setup).await;
            assert_send_and_receipt(&block);
            assert_no_entry_has_the_claimed_payref(&block.setup);
        }

        #[tokio::test]
        async fn a_database_from_migration_40_is_cleaned_up_after_upgrading() {
            let mut block = block_b_from_migration_40(false).await;
            assert!(!is_checked(&block.setup), "an existing account is left to the clean-up");
            clean_up_block_b(&block);

            scan(&mut block.setup).await;
            assert_send_and_receipt(&block);
            assert_no_entry_has_the_claimed_payref(&block.setup);
        }

        #[tokio::test]
        async fn a_multi_account_database_from_migration_40_keeps_no_claimed_payref_after_its_rescan() {
            let mut block = block_b_from_migration_40(true).await;
            scan(&mut block.setup).await;

            assert_no_entry_has_the_claimed_payref(&block.setup);
            let events = drain(&mut block.setup.events);
            assert!(events.iter().any(|e| matches!(
                e,
                ProcessingEvent::ReorgDetected(reorg) if reorg.reorg_from_height == 0 && reorg.new_height == BIRTHDAY_HEIGHT
            )));
            let conn = block.setup.pool.get().expect("conn");
            let tips = get_scanned_tip_blocks_by_account(&conn, block.setup.account_id).expect("tips");
            assert_eq!(tips.iter().map(|t| t.height).min(), Some(BIRTHDAY_HEIGHT));
        }

        #[tokio::test]
        async fn a_rollback_below_the_block_before_the_clean_up_still_rebuilds_its_history() {
            // As `minotari rescan --from`, or a reorg, before the first scan with the clean-up
            let mut block = block_b(true).await;
            store_as_before(&block);
            {
                let mut conn = block.setup.pool.get().expect("conn");
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .expect("tx");
                reorg::rollback_from_height(&tx, block.setup.account_id, 1501, None).expect("rollback");
                tx.commit().expect("commit");
                assert!(
                    get_transaction_id_by_historical_payref(&conn, block.setup.account_id, &payref_b_x())
                        .expect("lookup")
                        .is_some(),
                    "the rollback kept the claimed payment reference as history"
                );
            }

            scan(&mut block.setup).await;

            assert_send_and_receipt(&block);
            assert_no_entry_has_the_claimed_payref(&block.setup);
            assert!(is_checked(&block.setup));
        }

        /// Records a send of this wallet spending `block`'s inputs with its change, with the pending entry
        /// `TransactionManager` records for it, and returns its id.
        fn record_own_send(block: &Block) -> TxId {
            let conn = block.setup.pool.get().expect("conn");
            let account_id = block.setup.account_id;
            let binding = IdempotencyBinding::new(
                Some("send-77".to_string()),
                IdempotencyOperation::SendTransaction,
                RequestFingerprint::new(IdempotencyOperation::SendTransaction),
            );
            let request_id = crate::db::create_pending_transaction(
                &conn,
                "send-77",
                &binding,
                account_id,
                true,
                MicroMinotari(0),
                MicroMinotari(0),
                MicroMinotari(0),
                chrono::Utc::now() + chrono::Duration::hours(1),
            )
            .expect("pending transaction");
            let mut spent = Vec::new();
            let mut entry_inputs = Vec::new();
            for hash in &block.inputs {
                let (row, value): (i64, i64) = conn
                    .query_row(
                        "SELECT id, value FROM outputs WHERE output_hash = ?1",
                        [hash.to_vec()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .expect("input row");
                crate::db::lock_output(&conn, row, &request_id, chrono::Utc::now()).expect("lock");
                spent.push(
                    tari_transaction_components::transaction_components::TransactionInput::new_with_output_hash(
                        *hash,
                        tari_script::ExecutionStack::default(),
                        tari_common_types::types::ComAndPubSignature::default(),
                    ),
                );
                entry_inputs.push(crate::transactions::TransactionInput {
                    output_hash: *hash,
                    amount: MicroMinotari(value.cast_unsigned()),
                    matched_output_id: row,
                    mined_in_block_hash: FixedHash::zero(),
                });
            }
            let transaction = Transaction::new(
                spent,
                Vec::new(),
                Vec::new(),
                PrivateKey::default(),
                PrivateKey::default(),
            );
            let tx_id = TxId::from(77u64);
            crate::db::create_completed_transaction(
                &conn,
                account_id,
                &request_id,
                &[],
                &serde_json::to_vec(&transaction).expect("serialize"),
                None,
                tx_id,
            )
            .expect("completed");
            crate::db::mark_completed_transaction_as_broadcasted(&conn, tx_id, 1).expect("broadcast");
            let mut entry = mined_pending_send(account_id, 0);
            entry.id = tx_id;
            entry.details.inputs = entry_inputs;
            entry.details.outputs = vec![crate::transactions::TransactionOutput {
                hash: block.outputs[0].hash(),
                amount: MicroMinotari(89_000),
                status: OutputStatus::Unspent,
                mined_in_block_height: 0,
                mined_in_block_hash: FixedHash::zero(),
                output_type: tari_transaction_components::transaction_components::OutputType::Standard,
                is_change: true,
            }];
            insert_displayed_transaction(&conn, &entry).expect("displayed");
            tx_id
        }

        #[tokio::test]
        async fn the_entry_of_an_own_send_in_the_block_is_kept_and_matched_again() {
            let mut block = block_b(true).await;
            let own_send = record_own_send(&block);
            store_as_before(&block);
            let entries = entries_at_b(&block.setup);
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.id == own_send && entry.details.inputs.len() == 2)
            );

            scan(&mut block.setup).await;

            let send = assert_send_and_receipt(&block);
            assert_eq!(send.id, own_send);
            assert!(
                !matches!(
                    send.status,
                    TransactionDisplayStatus::Reorganized | TransactionDisplayStatus::Pending
                ),
                "{:?}",
                send.status
            );
            assert_no_entry_has_the_claimed_payref(&block.setup);
        }

        #[tokio::test]
        async fn a_scan_first_rebuilds_history_built_from_received_claims() {
            let mut block = block_b(false).await;
            store_as_before(&block);

            scan(&mut block.setup).await;

            let entries = entries_at_b(&block.setup);
            assert_eq!(entries.len(), 1);
            assert_plain_receipt(&entries[0], &block.outputs[0]);
            assert_no_entry_has_the_claimed_payref(&block.setup);
            assert!(is_checked(&block.setup));
            let events = drain(&mut block.setup.events);
            let reorg = first_reorg(&events);
            assert_eq!((reorg.reorg_from_height, reorg.new_height), (B, 1501));
        }
    }
}
