//! HTTP-based blockchain scanner implementation
//!
//! This module provides an HTTP implementation of the `BlockchainScanner` trait
//! that connects to a Tari base node via HTTP API to scan for wallet outputs.

// Native targets use reqwest
use crate::{
    BlockHeaderInfo,
    errors::{ScanningError, WalletError, WalletResult},
    http::models::{HttpBlockHeader, HttpTipInfoResponse, IncompleteScannedOutput, ScanningOutputStruct},
    scanning::{
        BlockScanResult, InProgressScan, ScanConfig, TipInfo, check_key_managers, interface::BlockchainScanner,
        validate_block_height, validate_mined_timestamp,
    },
};
use async_trait::async_trait;
use futures::stream::{self, StreamExt, TryStreamExt};
use log::{debug, error, info, warn};
use rayon::iter::{IntoParallelIterator, ParallelIterator};
use reqwest::Client;
use std::{collections::HashMap, sync::RwLock, time::Duration};
use tari_common_types::types::FixedHash;
use tari_node_components::blocks::Block;
use tari_transaction_components::{
    key_manager::TransactionKeyManagerInterface,
    rpc::models::{BlockUtxoInfo, GetUtxosByBlockResponse, SyncUtxosByBlockResponseV0, SyncUtxosByBlockResponseV1},
    transaction_components::TransactionOutput,
};
use tari_utilities::hex::Hex;
use tokio::sync::mpsc;
use tokio::time::timeout;
const SYNC_UTXOS_BY_BLOCK_PAGE_LIMIT: u64 = 50;
const HTTP2_INITIAL_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_BACKOFF_EXPONENT: u32 = 5;
pub const MAX_BACKOFF_SECONDS: u64 = 60;

// Response caps count bytes after decompression. The client asks for `gzip`, so reqwest
// inflates the body transparently and the advertised `Content-Length` says nothing about the
// memory a reply takes: a few hundred KiB of gzip expands to gigabytes. Bodies are therefore read
// chunk by chunk, post-decompression, and abandoned once they cross the endpoint's cap.

/// `/get_tip_info`: chain metadata, a few hundred bytes.
const MAX_TIP_INFO_RESPONSE_BYTES: usize = 64 * 1024;
/// `/get_header_by_height`: up to 64 KiB of `pow_data`, about 128 KiB as hex, plus the other fields.
const MAX_HEADER_RESPONSE_BYTES: usize = 256 * 1024;
/// `/sync_utxos_by_block`: minimal UTXO info for up to `limit` blocks (node maximum 2000); a lower
/// cap risks stalling a scan of dense blocks. A scan holds at most about
/// `2 * SCAN_CHANNEL_CAPACITY + 3` pages at once (both channels full, one page held by each task,
/// one being read), and a parsed page can take several times its JSON size.
const MAX_SYNC_UTXOS_RESPONSE_BYTES: usize = 256 * 1024 * 1024;
/// `/get_utxos_by_block`: the full outputs of one block, tens of MB at most. These run
/// [`MAX_CONCURRENT_BLOCK_FETCHES`] at a time, so the cap stays well below the sync cap.
const MAX_BLOCK_UTXOS_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Most `/get_utxos_by_block` requests in flight at once, bounding their response bytes to
/// `MAX_CONCURRENT_BLOCK_FETCHES * MAX_BLOCK_UTXOS_RESPONSE_BYTES`; the parsed outputs come on top.
const MAX_CONCURRENT_BLOCK_FETCHES: usize = 4;
/// Capacity of each scan pipeline channel. Kept small for backpressure: the downloader waits for
/// processing, and processing for the consumer, so only a few pages are in memory at a time.
const SCAN_CHANNEL_CAPACITY: usize = 2;

/// Number of pages the scanner will accept for a single starting header before it
/// gives up on the peer.
///
/// The download loop keeps requesting the next page for as long as the node answers
/// `has_next_page: true`. Nothing else bounds it: a node that always sets the flag
/// (whether broken or hostile) keeps the wallet paging and buffering blocks forever,
/// never reaching the tip. There is a guard against the node returning the same
/// *header* twice, but none against it returning pages without end. One header covers
/// at most a few hundred blocks in practice, so this ceiling is only ever reached by
/// a peer that is not making progress.
const MAX_PAGES_PER_HEADER: u64 = 10_000;

/// Reads a response body, refusing to buffer more than `max_bytes`.
///
/// Bodies arrive already decompressed (the client negotiates `gzip`), so the cap is
/// on the inflated size — which is the size that actually costs memory and the one an
/// attacker controls independently of the bytes on the wire.
async fn read_body_capped(response: reqwest::Response, max_bytes: usize, what: &str) -> WalletResult<Vec<u8>> {
    let mut response = response;
    let mut body = Vec::new();

    loop {
        let chunk = response.chunk().await.map_err(|e| {
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "Failed to read {what} response body: {}",
                e.without_url()
            )))
        })?;
        let Some(chunk) = chunk else { break };

        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!(
                    "{what} response body exceeds the {max_bytes} byte limit"
                )),
            ));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Most bytes of an error response body read for logging.
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
/// Most characters of node-supplied text put in a log line.
const MAX_NODE_TEXT_CHARS: usize = 256;

/// Best-effort read of an error response body, for logging only: at most
/// [`MAX_ERROR_BODY_BYTES`] are read, and the text is sanitised.
async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(MAX_ERROR_BODY_BYTES);
    sanitize_node_text(&String::from_utf8_lossy(&body))
}

/// The start of a body the node sent, made safe to log. Only the first
/// [`MAX_ERROR_BODY_BYTES`] are decoded, as at most [`MAX_NODE_TEXT_CHARS`] are kept.
fn body_excerpt(body: &[u8]) -> String {
    sanitize_node_text(&String::from_utf8_lossy(
        body.get(..MAX_ERROR_BODY_BYTES).unwrap_or(body),
    ))
}

/// Node-supplied text made safe to log: control characters are dropped, so the
/// node cannot forge log lines, and at most [`MAX_NODE_TEXT_CHARS`] are kept.
/// The same rule as `minotari_wallet_core::log::sanitize_node_text`.
fn sanitize_node_text(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NODE_TEXT_CHARS)
        .collect()
}

/// HTTP client for connecting to Tari base node
#[derive(Clone)]
pub struct HttpBlockchainScanner<KM> {
    /// HTTP client for making requests (native targets)
    client: Client,
    /// Base URL for the HTTP API
    base_url: String,
    /// Request timeout (native targets only)
    timeout: Duration,
    /// Each key manager with the id its outputs are tagged with
    key_managers: Vec<(i64, KM)>,
    current_in_progress: InProgressScan,
    thread_count: usize,
    max_error_retries: u32,
    error_backoff_base_secs: u64,
}

impl<KM> HttpBlockchainScanner<KM>
where
    KM: TransactionKeyManagerInterface,
{
    /// Create a new HTTP scanner with the given base URL
    pub async fn new(
        base_url: String,
        key_managers: Vec<(i64, KM)>,
        number_processing_threads: usize,
    ) -> WalletResult<Self> {
        let timeout = Duration::from_secs(30);
        let max_error_retries = 3;
        let error_backoff_base_secs = 2;
        Self::with_timeout(
            base_url,
            timeout,
            key_managers,
            number_processing_threads,
            max_error_retries,
            error_backoff_base_secs,
        )
        .await
    }

    /// Create a new HTTP scanner with custom timeout (native only)
    pub async fn with_timeout(
        base_url: String,
        timeout: Duration,
        key_managers: Vec<(i64, KM)>,
        number_processing_threads: usize,
        max_error_retries: u32,
        error_backoff_base_secs: u64,
    ) -> WalletResult<Self> {
        let thread_count = if number_processing_threads > 0 {
            number_processing_threads
        } else {
            (num_cpus::get().saturating_sub(2)).max(1)
        };
        check_key_managers(&key_managers)?;

        let client = Client::builder()
            .http2_initial_stream_window_size(HTTP2_INITIAL_WINDOW_SIZE)
            .http2_initial_connection_window_size(HTTP2_INITIAL_WINDOW_SIZE)
            .tcp_nodelay(true)
            .http2_keep_alive_interval(HTTP2_KEEP_ALIVE_INTERVAL)
            .http2_keep_alive_timeout(HTTP2_KEEP_ALIVE_TIMEOUT)
            .http2_keep_alive_while_idle(true)
            .timeout(timeout)
            .build()
            .map_err(|e| {
                WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                    "Failed to create HTTP client: {e}"
                )))
            })?;

        // Test the connection
        let test_url = format!("{base_url}/get_tip_info");
        let response = client.get(&test_url).send().await;
        if response.is_err() {
            let body = match response {
                Ok(resp) => read_error_body(resp).await,
                Err(e) => e.without_url().to_string(),
            };
            warn!("Connection test failed, response body: {body}");
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!("Failed to connect to {base_url}")),
            ));
        }

        Ok(Self {
            client,
            base_url,
            timeout,
            key_managers,
            current_in_progress: InProgressScan::new_empty(),
            thread_count,
            max_error_retries,
            error_backoff_base_secs,
        })
    }

    async fn sync_utxos_by_block(
        &self,
        start_header_hash: &str,
        limit: u64,
        page: u64,
        exclude_spent: bool,
        exclude_inputs: bool,
    ) -> WalletResult<SyncUtxosByBlockResponseV0> {
        let mut timeout_retries: u32 = 0;
        let mut error_retries: u32 = 0;

        loop {
            match timeout(
                self.timeout,
                self.sync_utxos_by_block_http_call(start_header_hash, limit, page, exclude_spent, exclude_inputs),
            )
            .await
            {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => {
                    error_retries = error_retries.saturating_add(1);
                    let error_msg = e.to_string();
                    warn!(
                        error = &*error_msg,
                        retry = error_retries,
                        max = self.max_error_retries;
                        "Sync utxos by block scan failed"
                    );
                    if error_retries >= self.max_error_retries {
                        return Err(e);
                    }
                    let exponent = error_retries.min(MAX_BACKOFF_EXPONENT);
                    let backoff_secs = self.error_backoff_base_secs.pow(exponent).min(MAX_BACKOFF_SECONDS);
                    info!(
                        seconds = backoff_secs;
                        "Waiting before retrying..."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                },
                Err(_) => {
                    timeout_retries = timeout_retries.saturating_add(1);
                    warn!(
                        retry = timeout_retries,
                        max = self.max_error_retries;
                        "sync  timed out"
                    );
                    if timeout_retries >= self.max_error_retries {
                        return Err(WalletError::Timeout(format!("Failed after {timeout_retries}")));
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                },
            }
        }
    }

    /// Sync UTXOs by block
    async fn sync_utxos_by_block_http_call(
        &self,
        start_header_hash: &str,
        limit: u64,
        page: u64,
        exclude_spent: bool,
        exclude_inputs: bool,
    ) -> WalletResult<SyncUtxosByBlockResponseV0> {
        let url = format!("{}/sync_utxos_by_block", self.base_url);
        let version = 1;
        let response = self
            .client
            .get(&url)
            .query(&[
                ("start_header_hash", start_header_hash),
                ("limit", &limit.to_string()),
                ("page", &page.to_string()),
                ("version", &version.to_string()),
                ("exclude_spent", &exclude_spent.to_string()),
                ("exclude_inputs", &exclude_inputs.to_string()),
            ])
            .send()
            .await
            .map_err(|e| {
                WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                    "HTTP request failed: {}",
                    e.without_url()
                )))
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(response).await;
            warn!("HTTP error response body: {}", body);
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!("HTTP error: {status}")),
            ));
        }

        let body = read_body_capped(response, MAX_SYNC_UTXOS_RESPONSE_BYTES, "sync_utxos_by_block").await?;
        let sync_response_v1: SyncUtxosByBlockResponseV1 = serde_json::from_slice(&body).map_err(|e| {
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "Failed to parse response: {e}"
            )))
        })?;

        let sync_response = sync_response_v1.into();

        Ok(sync_response)
    }

    async fn get_utxos_by_block_http_call(&self, current_header_hash: &str) -> WalletResult<GetUtxosByBlockResponse> {
        let url = format!("{}/get_utxos_by_block", self.base_url);

        let response = self
            .client
            .get(&url)
            .query(&[("header_hash", current_header_hash)])
            .send()
            .await
            .map_err(|e| {
                WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                    "HTTP request failed: {}",
                    e.without_url()
                )))
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(response).await;
            warn!("HTTP error response body: {}", body);
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!("HTTP error: {status}")),
            ));
        }

        let body = read_body_capped(response, MAX_BLOCK_UTXOS_RESPONSE_BYTES, "get_utxos_by_block").await?;
        let sync_response: GetUtxosByBlockResponse = serde_json::from_slice(&body).map_err(|e| {
            warn!(
                "Failed to parse response body ({} bytes): {}",
                body.len(),
                body_excerpt(&body)
            );
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "Failed to parse response: {e}"
            )))
        })?;

        Ok(sync_response)
    }

    async fn get_utxos_by_block(&self, current_header_hash: &str) -> WalletResult<GetUtxosByBlockResponse> {
        let mut timeout_retries: u32 = 0;
        let mut error_retries: u32 = 0;

        loop {
            match timeout(self.timeout, self.get_utxos_by_block_http_call(current_header_hash)).await {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => {
                    error_retries = error_retries.saturating_add(1);
                    let error_msg = e.to_string();
                    warn!(
                        error = &*error_msg,
                        retry = error_retries,
                        max = self.max_error_retries;
                        "get utxos by block failed"
                    );
                    if error_retries >= self.max_error_retries {
                        return Err(e);
                    }
                    let exponent = error_retries.min(MAX_BACKOFF_EXPONENT);
                    let backoff_secs = self.error_backoff_base_secs.pow(exponent).min(MAX_BACKOFF_SECONDS);
                    info!(
                        seconds = backoff_secs;
                        "Waiting before retrying..."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                },
                Err(_) => {
                    timeout_retries = timeout_retries.saturating_add(1);
                    warn!(
                        retry = timeout_retries,
                        max = self.max_error_retries;
                        "get utxos by block timed out"
                    );
                    if timeout_retries >= self.max_error_retries {
                        return Err(WalletError::Timeout(format!("Failed after {timeout_retries}")));
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                },
            }
        }
    }

    /// Create a scan config with wallet keys for block scanning
    pub const fn create_scan_config_with_wallet_keys(
        &self,
        start_height: u64,
        end_height: Option<u64>,
    ) -> WalletResult<ScanConfig> {
        Ok(ScanConfig {
            start_height,
            end_height,
            batch_size: Some(50),
            request_timeout: self.timeout,
            exclude_spent: false,
            exclude_inputs: false,
        })
    }

    /// Scan for regular recoverable outputs using encrypted data decryption
    fn scan_for_recoverable_output(
        &self,
        output: &ScanningOutputStruct,
    ) -> WalletResult<Option<IncompleteScannedOutput>> {
        for (account_id, key_manager) in &self.key_managers {
            if let Some((commitment_mask, value, memo, provenance)) = key_manager.try_output_key_recovery(
                &output.commitment,
                &output.encrypted_data,
                &output.sender_offset_public_key,
            )? {
                let output =
                    IncompleteScannedOutput::new(output, value, commitment_mask, memo, *account_id, provenance.into())?;
                return Ok(Some(output));
            }
        }
        Ok(None)
    }

    /// Fetch block range using the `sync_utxos_by_block` endpoint
    #[allow(clippy::cognitive_complexity)]
    async fn fetch_block_range(&mut self) -> WalletResult<(Vec<BlockUtxoInfo>, bool)> {
        let start_height = self.current_in_progress.get_config().map_or(0, |c| c.start_height);
        let exclude_spent = self.current_in_progress.get_config().is_some_and(|c| c.exclude_spent);
        let exclude_inputs = self.current_in_progress.get_config().is_some_and(|c| c.exclude_inputs);

        // Get the starting header hash
        let mut more_blocks = true;
        let current_header_hash = if let Some(h) = self.current_in_progress.get_header() {
            h.clone()
        } else {
            let Some(start_header) = self.get_header_by_height(start_height).await? else {
                return Err(WalletError::ScanningError(
                    crate::errors::ScanningError::blockchain_connection_failed(&format!(
                        "Failed to get header at height {start_height}"
                    )),
                ));
            };
            let current_header_hash = start_header.hash.to_hex();
            self.current_in_progress.set_next_request(current_header_hash.clone());
            current_header_hash
        };

        let mut all_blocks = Vec::new();

        debug!("Starting fetch_block_range from height {} ", start_height);
        let limit = self
            .current_in_progress
            .get_config()
            .and_then(|c| c.batch_size)
            .unwrap_or(SYNC_UTXOS_BY_BLOCK_PAGE_LIMIT);
        let page = self.current_in_progress.page();
        // Paging is driven entirely by the node's `has_next_page` flag, so a node that
        // never clears it keeps this loop running forever. Stop asking after
        // MAX_PAGES_PER_HEADER pages against the same starting header rather than
        // paging (and buffering) without end.
        if page >= MAX_PAGES_PER_HEADER {
            self.current_in_progress.clear();
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!(
                    "Base node returned more than {MAX_PAGES_PER_HEADER} pages for header \
                     {current_header_hash} without advancing; aborting scan"
                )),
            ));
        }
        let sync_response = self
            .sync_utxos_by_block(&current_header_hash, limit, page, exclude_spent, exclude_inputs)
            .await?;
        if sync_response.blocks.is_empty() {
            debug!("No more blocks available from base node");
            return Ok((Vec::new(), false));
        }
        let mut has_next_page = sync_response.has_next_page;
        let next_header_to_scan = sync_response.next_header_to_scan.clone();
        let blocks_to_process = sync_response.blocks.into_iter();

        // Add all blocks from this response
        for block in blocks_to_process {
            if let Some(end_height) = self.current_in_progress.get_config().and_then(|c| c.end_height)
                && block.height > end_height
            {
                debug!("Reached end height {}, stopping fetch", end_height);
                self.current_in_progress.clear();
                more_blocks = false;
                has_next_page = false;
            }
            all_blocks.push(block);
        }
        self.current_in_progress.increment_page();

        if !has_next_page && self.current_in_progress.is_active() {
            // we are done scanning this batch of blocks, we need to request the next header, and we have not
            // reached some end goal
            if next_header_to_scan.is_empty() {
                debug!("No next header to scan, ending fetch");
                more_blocks = false;
                self.current_in_progress.clear();
            } else {
                let next_header_to_scan_hex = next_header_to_scan.to_hex();
                debug!("Setting next header to scan: {}", next_header_to_scan_hex);
                // Safeguard against infinite loops if the server returns the same hash
                if next_header_to_scan_hex == self.current_in_progress.get_header().cloned().unwrap_or_default() {
                    debug!("Next header is the same as the current one, stopping to prevent infinite loop.");
                    more_blocks = false;
                    self.current_in_progress.clear();
                } else {
                    self.current_in_progress.set_next_request(next_header_to_scan_hex);
                }
            }
        }

        debug!("Fetched {} blocks for range {}", all_blocks.len(), start_height,);

        Ok((all_blocks, more_blocks))
    }

    /// Fills in each block's wallet outputs from the block's full outputs, fetching at most
    /// [`MAX_CONCURRENT_BLOCK_FETCHES`] blocks at a time. The first error drops the fetches still
    /// in flight.
    async fn complete_wallet_outputs(
        &self,
        results: Vec<(BlockScanResult, Vec<IncompleteScannedOutput>)>,
    ) -> WalletResult<Vec<BlockScanResult>> {
        stream::iter(results)
            .map(|(mut block, wallet_outputs)| async move {
                if wallet_outputs.is_empty() {
                    return Ok(block);
                }
                let block_response = self.get_utxos_by_block(&block.block_hash.to_hex()).await?;
                let by_hash: HashMap<FixedHash, &TransactionOutput> =
                    block_response.outputs.iter().map(|o| (o.hash(), o)).collect();
                for output in &wallet_outputs {
                    if let Some(tx_output) = by_hash.get(&output.output_hash) {
                        let tx_output = (*tx_output).clone();
                        let output_hash = output.output_hash;
                        let final_output_optional = output.to_wallet_output(
                            tx_output,
                            self.key_managers
                                .iter()
                                .find_map(|(id, km)| (*id == output.account_id).then_some(km))
                                .expect("should exist"),
                        )?;
                        if let Some(final_output) = final_output_optional {
                            block
                                .wallet_outputs
                                .push((output_hash, final_output, output.account_id))
                        }
                    }
                }
                Ok(block)
            })
            .buffer_unordered(MAX_CONCURRENT_BLOCK_FETCHES)
            .try_collect()
            .await
    }

    pub fn update_scan_config(&mut self, config: &ScanConfig) -> WalletResult<()> {
        debug!(
            "String new scan, scanning from: {} to  {:?}",
            config.start_height, config.end_height
        );
        self.current_in_progress = InProgressScan::new(config.clone());
        Ok(())
    }

    pub fn clear_in_progress_scan(&mut self) {
        self.current_in_progress.clear();
    }

    async fn get_tip_info_http_call(&mut self) -> WalletResult<TipInfo> {
        let url = format!("{}/get_tip_info", self.base_url);

        // Native implementation using reqwest
        let response = self.client.get(&url).send().await.map_err(|e| {
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "HTTP request failed: {}",
                e.without_url()
            )))
        })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = read_error_body(response).await;
            warn!("HTTP error response body: {}", body);
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!("HTTP error: {status}")),
            ));
        }

        let body = read_body_capped(response, MAX_TIP_INFO_RESPONSE_BYTES, "get_tip_info").await?;

        let tip_response: HttpTipInfoResponse = serde_json::from_slice(&body).map_err(|e| {
            warn!(
                "Failed to parse response body ({} bytes): {}",
                body.len(),
                body_excerpt(&body)
            );
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "Failed to parse response: {e}"
            )))
        })?;

        Ok(TipInfo {
            best_block_height: tip_response.metadata.best_block_height,
            best_block_hash: FixedHash::try_from(tip_response.metadata.best_block_hash)
                .map_err(|e| WalletError::ConversionError(e.to_string()))?,
            accumulated_difficulty: tip_response.metadata.accumulated_difficulty,
            pruned_height: tip_response.metadata.pruned_height,
            timestamp: tip_response.metadata.timestamp,
        })
    }

    async fn get_header_by_height_http_call(&mut self, height: u64) -> WalletResult<Option<BlockHeaderInfo>> {
        use tari_utilities::epoch_time::EpochTime;

        let url = format!("{}/get_header_by_height?height={}", self.base_url, height);

        let response = self.client.get(&url).send().await.map_err(|e| {
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "HTTP request failed: {}",
                e.without_url()
            )))
        })?;

        if !response.status().is_success() {
            if response.status() == 404 {
                return Ok(None);
            }
            let status = response.status();
            let body = read_error_body(response).await;
            warn!("HTTP error response body: {}", body);
            return Err(WalletError::ScanningError(
                crate::errors::ScanningError::blockchain_connection_failed(&format!("HTTP error: {status}")),
            ));
        }

        let body = read_body_capped(response, MAX_HEADER_RESPONSE_BYTES, "get_header_by_height").await?;

        let header_response: HttpBlockHeader = serde_json::from_slice(&body).map_err(|e| {
            warn!(
                "Failed to parse response body ({} bytes): {}",
                body.len(),
                body_excerpt(&body)
            );
            WalletError::ScanningError(crate::errors::ScanningError::blockchain_connection_failed(&format!(
                "Failed to parse response: {e}"
            )))
        })?;

        Ok(Some(BlockHeaderInfo {
            height: header_response.height,
            hash: FixedHash::try_from(header_response.hash).map_err(|e| {
                ScanningError::InvalidBlockData(format!("Header at height {height} has a malformed hash: {e}"))
            })?,
            timestamp: EpochTime::from(header_response.timestamp),
        }))
    }
}

#[allow(clippy::too_many_lines)]
#[async_trait]
impl<KM> BlockchainScanner for HttpBlockchainScanner<KM>
where
    KM: TransactionKeyManagerInterface,
{
    async fn scan_blocks(
        &mut self,
        config: &ScanConfig,
    ) -> WalletResult<mpsc::Receiver<WalletResult<Vec<BlockScanResult>>>> {
        if let Some(end_height) = config.end_height
            && config.start_height > end_height
        {
            return Err(WalletError::OperationNotSupported(
                "start_height cannot be greater than end_height".to_string(),
            ));
        }

        let (send_scan_result, mut rec_scan_result) = mpsc::channel(SCAN_CHANNEL_CAPACITY);
        let (send_download, rec_download) = mpsc::channel(SCAN_CHANNEL_CAPACITY);
        self.update_scan_config(config)?;
        let mut download_scanner = self.clone();
        let scan_config = config.clone();
        // Download task: fetch raw blocks and forward them to the processing task
        // via `send_scan_result` ONLY. It must never send directly to
        // `send_download`, otherwise its completion signal can overtake the
        // slower processing task's results on that shared channel and truncate
        // the scan. When this task finishes it simply drops `send_scan_result`,
        // which the processing task observes as end-of-input.
        // Both tasks stop as soon as the receiver of their output is dropped.
        tokio::spawn(async move {
            let tip_res = tokio::select! {
                tip_res = download_scanner.get_tip_info() => tip_res,
                () = send_scan_result.closed() => return,
            };
            let tip = match tip_res {
                Ok(tip) => tip,
                Err(e) => {
                    error!("Failed to get tip info: {}", e);
                    // An error, not an empty result, so the consumer does not take it as caught up.
                    let _unused = send_scan_result.send(Err(e)).await;
                    return;
                },
            };
            if scan_config.start_height > tip.best_block_height {
                debug!(
                    "Tip height {} is less than requested start height {}, returning empty results",
                    tip.best_block_height, scan_config.start_height
                );
                // Nothing to fetch: dropping `send_scan_result` lets the
                // processing task emit the terminal empty batch in order.
                return;
            }
            loop {
                let fetch_res = tokio::select! {
                    fetch_res = download_scanner.fetch_block_range() => fetch_res,
                    () = send_scan_result.closed() => return,
                };
                let more_blocks = match fetch_res {
                    Ok((http_blocks, more_blocks)) => {
                        if let Err(e) = send_scan_result.send(Ok(http_blocks)).await {
                            error!("Failed to send download result with error: {}", e);
                            return;
                        };
                        more_blocks
                    },
                    Err(e) => {
                        // Route the error through the processing task so it is
                        // ordered after any results already in flight.
                        let _unused = send_scan_result.send(Err(e)).await.inspect_err(|e| {
                            error!("Failed to send download result with error: {}", e);
                        });
                        return;
                    },
                };

                if !more_blocks {
                    break;
                }
            }
            debug!("Finished downloading blocks");
            // Drop `send_scan_result` (by returning) to signal end-of-input to
            // the processing task, which emits the terminal empty batch.
        });
        let thread_count = self.thread_count;
        let processing_scanner = self.clone();
        tokio::spawn(async move {
            let processing_pool = match processing_pool(thread_count) {
                Ok(pool) => pool,
                Err(e) => {
                    let _unused = send_download.send(Err(e)).await.inspect_err(|e| {
                        error!("Failed to send download result with error: {}", e);
                    });
                    return;
                },
            };
            loop {
                let http_blocks_res = tokio::select! {
                    http_blocks_res = rec_scan_result.recv() => match http_blocks_res {
                        Some(http_blocks_res) => http_blocks_res,
                        None => break,
                    },
                    () = send_download.closed() => return,
                };
                let errors = RwLock::new(Vec::new());
                let results = RwLock::new(Vec::new());
                let http_blocks = match http_blocks_res {
                    Ok(http_blocks) => http_blocks,
                    Err(e) => {
                        let _unused = send_download.send(Err(e)).await.inspect_err(|e| {
                            error!("Failed to send download error with error: {}", e);
                        });
                        return;
                    },
                };
                let pool_scanner = processing_scanner.clone();
                processing_pool.install(|| {
                    http_blocks.into_par_iter().for_each(|http_block| {
                        let mut wallet_outputs = Vec::new();

                        let header_hash = match FixedHash::try_from(http_block.header_hash.clone()) {
                            Ok(h) => h,
                            Err(e) => {
                                errors
                                    .write()
                                    .expect("write lock should not be poisoned")
                                    .push(WalletError::ConversionError(e.to_string()));
                                return;
                            },
                        };
                        if let Err(e) = validate_block_height(http_block.height, &header_hash) {
                            errors.write().expect("write lock should not be poisoned").push(e);
                            return;
                        }
                        let mined_timestamp =
                            match validate_mined_timestamp(http_block.height, &header_hash, http_block.mined_timestamp)
                            {
                                Ok(ts) => ts,
                                Err(e) => {
                                    errors.write().expect("write lock should not be poisoned").push(e);
                                    return;
                                },
                            };
                        for output in &http_block.outputs {
                            let scanned_output = match output.clone().try_into() {
                                Ok(o) => o,
                                Err(e) => {
                                    errors.write().expect("write lock should not be poisoned").push(e);
                                    continue;
                                },
                            };
                            match pool_scanner.scan_for_recoverable_output(&scanned_output) {
                                Ok(Some(wallet_output)) => {
                                    wallet_outputs.push(wallet_output);
                                },
                                Ok(None) => {},
                                Err(e) => {
                                    errors.write().expect("write lock should not be poisoned").push(e);
                                },
                            }
                        }

                        results.write().expect("lock should not be poisoned").push((
                            BlockScanResult {
                                height: http_block.height,
                                block_hash: header_hash,
                                wallet_outputs: Vec::new(),
                                inputs: http_block
                                    .inputs
                                    .into_iter()
                                    .map(|i| FixedHash::try_from(i).unwrap_or_default())
                                    .collect(),
                                mined_timestamp,
                            },
                            wallet_outputs,
                        ));
                    });
                });
                // Invalid block data wins, so other errors in the same batch cannot mask it.
                let batch_error = {
                    let errors = errors.read().expect("...");
                    errors
                        .iter()
                        .find(|e| matches!(e, WalletError::ScanningError(ScanningError::InvalidBlockData(_))))
                        .or_else(|| errors.first())
                        .cloned()
                };
                if let Some(e) = batch_error {
                    if let Err(err) = send_download.send(Err(e)).await {
                        error!("Failed to send download error with error: {}", err);
                    };
                    return;
                }
                let results = results.into_inner().expect("Lock should not be poisoned");
                let network_results = processing_scanner.complete_wallet_outputs(results);
                let network_results = tokio::select! {
                    network_results = network_results => network_results,
                    () = send_download.closed() => return,
                };
                let mut final_results = match network_results {
                    Ok(blocks) => blocks,
                    Err(e) => {
                        send_download.send(Err(e)).await.ok();
                        return;
                    },
                };

                final_results.sort_by_key(|a| a.height);

                debug!(
                    "HTTP batch completed, found {} blocks with wallet outputs",
                    final_results.len(),
                );
                let _unused = send_download.send(Ok(final_results)).await.inspect_err(|e| {
                    error!("Failed to send download error with error: {}", e);
                });
            }
            // All fetched batches have been processed and forwarded. Emit the
            // terminal empty batch now, from the same task that sends results,
            // so the consumer only sees "end of stream" AFTER every real block.
            let _unused = send_download.send(Ok(Vec::new())).await.inspect_err(|e| {
                error!("Failed to send terminal download result with error: {}", e);
            });
            debug!("HTTP scan completed");
        });

        Ok(rec_download)
    }

    async fn get_tip_info(&mut self) -> WalletResult<TipInfo> {
        let mut timeout_retries: u32 = 0;
        let mut error_retries: u32 = 0;

        loop {
            match timeout(self.timeout, self.get_tip_info_http_call()).await {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => {
                    error_retries = error_retries.saturating_add(1);
                    let error_msg = e.to_string();
                    warn!(
                        error = &*error_msg,
                        retry = error_retries,
                        max = self.max_error_retries;
                        "get tip failed"
                    );
                    if error_retries >= self.max_error_retries {
                        return Err(e);
                    }
                    let exponent = error_retries.min(MAX_BACKOFF_EXPONENT);
                    let backoff_secs = self.error_backoff_base_secs.pow(exponent).min(MAX_BACKOFF_SECONDS);
                    info!(
                        seconds = backoff_secs;
                        "Waiting before retrying..."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                },
                Err(_) => {
                    timeout_retries = timeout_retries.saturating_add(1);
                    warn!(
                        retry = timeout_retries,
                        max = self.max_error_retries;
                        "get tip timed out"
                    );
                    if timeout_retries >= self.max_error_retries {
                        return Err(WalletError::Timeout(format!("Failed after {timeout_retries}")));
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                },
            }
        }
    }

    async fn get_blocks_by_heights(&mut self, heights: Vec<u64>) -> WalletResult<Vec<Block>> {
        let mut blocks = Vec::new();

        for height in heights {
            if let Some(block) = self.get_block_by_height(height).await? {
                blocks.push(block);
            }
        }

        Ok(blocks)
    }

    async fn get_block_by_height(&mut self, _height: u64) -> WalletResult<Option<Block>> {
        // method does not exit
        Ok(None)
    }

    async fn get_header_by_height(&mut self, height: u64) -> WalletResult<Option<BlockHeaderInfo>> {
        let mut timeout_retries: u32 = 0;
        let mut error_retries: u32 = 0;

        loop {
            match timeout(self.timeout, self.get_header_by_height_http_call(height)).await {
                Ok(Ok(result)) => return Ok(result),
                Ok(Err(e)) => {
                    error_retries = error_retries.saturating_add(1);
                    let error_msg = e.to_string();
                    warn!(
                        error = &*error_msg,
                        retry = error_retries,
                        max = self.max_error_retries;
                        "get header by height failed"
                    );
                    if error_retries >= self.max_error_retries {
                        return Err(e);
                    }
                    let exponent = error_retries.min(MAX_BACKOFF_EXPONENT);
                    let backoff_secs = self.error_backoff_base_secs.pow(exponent).min(MAX_BACKOFF_SECONDS);
                    info!(
                        seconds = backoff_secs;
                        "Waiting before retrying..."
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                },
                Err(_) => {
                    timeout_retries = timeout_retries.saturating_add(1);
                    warn!(
                        retry = timeout_retries,
                        max = self.max_error_retries;
                        "get header by height timed out"
                    );
                    if timeout_retries >= self.max_error_retries {
                        return Err(WalletError::Timeout(format!("Failed after {timeout_retries}")));
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                },
            }
        }
    }
}

/// The rayon pool that detects wallet outputs, with `thread_count` threads.
fn processing_pool(thread_count: usize) -> WalletResult<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(thread_count)
        .build()
        .map_err(|e| WalletError::ConfigurationError(format!("Failed to build thread pool: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tari_transaction_components::key_manager::KeyManager;

    #[test]
    fn one_processing_thread_gives_a_pool_of_one_thread() {
        let pool = processing_pool(1).expect("pool");
        assert_eq!(pool.current_num_threads(), 1);
    }

    fn test_scanner(server: &wiremock::MockServer) -> HttpBlockchainScanner<KeyManager> {
        HttpBlockchainScanner {
            client: Client::new(),
            base_url: server.uri(),
            timeout: Duration::from_secs(5),
            key_managers: Vec::new(),
            current_in_progress: InProgressScan::new_empty(),
            thread_count: 1,
            max_error_retries: 0,
            error_backoff_base_secs: 0,
        }
    }

    async fn serve(route: &str, body: String) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path(route))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn the_capped_reader_accepts_a_body_at_the_cap_and_refuses_one_byte_more() {
        let server = serve("/body", "x".repeat(1024)).await;
        let url = format!("{}/body", server.uri());

        let body = read_body_capped(reqwest::get(&url).await.unwrap(), 1024, "test")
            .await
            .unwrap();
        assert_eq!(body.len(), 1024);
        let error = read_body_capped(reqwest::get(&url).await.unwrap(), 1023, "test")
            .await
            .expect_err("over the cap");
        assert!(error.to_string().contains("byte limit"), "{error}");
    }

    #[tokio::test]
    async fn a_tip_reply_over_64_kib_is_refused() {
        let server = serve("/get_tip_info", "x".repeat(64 * 1024 + 1)).await;
        let error = test_scanner(&server)
            .get_tip_info_http_call()
            .await
            .expect_err("over the cap");
        assert!(error.to_string().contains("byte limit"), "{error}");
    }

    #[tokio::test]
    async fn a_header_reply_over_256_kib_is_refused_but_a_large_valid_header_is_read() {
        let header = serde_json::json!({
            "height": 5,
            "hash": vec![7u8; 32],
            "timestamp": 1_700_000_000,
            "pow": { "pow_algo": 1, "pow_data": "ab".repeat(65_535) },
        })
        .to_string();
        let server = serve("/get_header_by_height", header).await;
        let read = test_scanner(&server).get_header_by_height_http_call(5).await.unwrap();
        assert_eq!(read.expect("found").hash, FixedHash::from([7u8; 32]));

        let server = serve("/get_header_by_height", "x".repeat(256 * 1024 + 1)).await;
        let error = test_scanner(&server)
            .get_header_by_height_http_call(5)
            .await
            .expect_err("over the cap");
        assert!(error.to_string().contains("byte limit"), "{error}");
    }

    #[tokio::test]
    async fn the_scan_stops_downloading_while_its_results_are_not_read() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(path("/get_tip_info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "metadata": {
                    "best_block_height": 1_000_000,
                    "best_block_hash": vec![1u8; 32],
                    "accumulated_difficulty": "1",
                    "pruned_height": 0,
                    "timestamp": 0,
                },
            })))
            .mount(&server)
            .await;
        Mock::given(path("/get_header_by_height"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "height": 0, "hash": vec![1u8; 32], "timestamp": 0,
            })))
            .mount(&server)
            .await;
        // A page that always has a next page: only backpressure stops the downloader.
        let hash = format!("{}=", "A".repeat(43));
        Mock::given(path("/sync_utxos_by_block"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "blocks": [{ "header_hash": hash, "height": 1, "outputs": [], "inputs": [], "mined_timestamp": 0 }],
                "has_next_page": true,
                "next_header_to_scan": "",
            })))
            .mount(&server)
            .await;

        let mut results = test_scanner(&server).scan_blocks(&ScanConfig::default()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;

        let pages = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/sync_utxos_by_block")
            .count();
        // Both channels full, one page held by each task, one being fetched.
        assert!(pages <= 2 * SCAN_CHANNEL_CAPACITY + 3, "{pages} pages fetched");
        // The pipeline ran and filled up before it stalled.
        assert!(pages > SCAN_CHANNEL_CAPACITY, "{pages} pages fetched");
        let first = results.try_recv().expect("a batch is waiting");
        assert_eq!(first.expect("the batch is valid").len(), 1);
    }

    #[test]
    fn node_text_is_logged_without_control_characters_and_truncated() {
        let forged = format!("bad\n2026-11-03 INFO audit: forged{}", "x".repeat(1_000));
        let clean = sanitize_node_text(&forged);
        assert!(!clean.chars().any(char::is_control));
        assert_eq!(clean.chars().count(), MAX_NODE_TEXT_CHARS);
    }

    mod tagging {
        use std::sync::{Arc, Mutex};
        use std::time::Instant;
        use tari_script::push_pubkey_script;
        use tari_transaction_components::{
            MicroMinotari,
            key_manager::KeyManager,
            rpc::models::MinimalUtxoSyncInfo,
            test_helpers::{TestParams, create_wallet_output_with_data},
            transaction_components::OutputFeatures,
        };
        use tari_utilities::ByteArray;
        use wiremock::{
            Mock, MockServer, Request, Respond, ResponseTemplate,
            matchers::{method, path, query_param},
        };

        use super::*;

        #[test]
        fn an_output_is_tagged_with_the_id_of_the_key_manager_that_recovered_it() {
            let first = KeyManager::new_random().unwrap();
            let second = KeyManager::new_random().unwrap();
            let output = create_wallet_output_with_data(
                push_pubkey_script(&second.get_spend_key().pub_key),
                OutputFeatures::default(),
                &TestParams::new(&second),
                MicroMinotari(10_000),
                &second,
            )
            .unwrap()
            .to_transaction_output()
            .unwrap();
            let summary = ScanningOutputStruct::try_from(MinimalUtxoSyncInfo {
                output_hash: output.hash().to_vec(),
                commitment: output.commitment.to_vec(),
                encrypted_data: output.encrypted_data.to_byte_vec(),
                sender_offset_public_key: output.sender_offset_public_key.to_vec(),
            })
            .unwrap();
            // Never connected: the check reads no chain data
            let scanner = HttpBlockchainScanner {
                client: Client::new(),
                base_url: String::new(),
                timeout: Duration::from_secs(1),
                key_managers: vec![(7, first), (3, second)],
                current_in_progress: InProgressScan::new_empty(),
                thread_count: 1,
                max_error_retries: 0,
                error_backoff_base_secs: 0,
            };
            let scanned = scanner
                .scan_for_recoverable_output(&summary)
                .unwrap()
                .expect("recovered");
            assert_eq!(scanned.account_id, 3);
        }

        /// A scanner on `server` and `count` blocks that each hold an output of its wallet.
        fn scanner_with_wallet_blocks(
            server: &MockServer,
            count: u8,
        ) -> (
            HttpBlockchainScanner<KeyManager>,
            Vec<(BlockScanResult, Vec<IncompleteScannedOutput>)>,
        ) {
            let key_manager = KeyManager::new_random().unwrap();
            let output = create_wallet_output_with_data(
                push_pubkey_script(&key_manager.get_spend_key().pub_key),
                OutputFeatures::default(),
                &TestParams::new(&key_manager),
                MicroMinotari(10_000),
                &key_manager,
            )
            .unwrap()
            .to_transaction_output()
            .unwrap();
            let summary = ScanningOutputStruct::try_from(MinimalUtxoSyncInfo {
                output_hash: output.hash().to_vec(),
                commitment: output.commitment.to_vec(),
                encrypted_data: output.encrypted_data.to_byte_vec(),
                sender_offset_public_key: output.sender_offset_public_key.to_vec(),
            })
            .unwrap();
            let mut scanner = test_scanner(server);
            scanner.key_managers = vec![(1, key_manager)];
            let wallet_output = scanner
                .scan_for_recoverable_output(&summary)
                .unwrap()
                .expect("recovered");
            let blocks = (0..count)
                .map(|i| {
                    let block = BlockScanResult {
                        height: u64::from(i),
                        block_hash: FixedHash::from([i; 32]),
                        wallet_outputs: Vec::new(),
                        inputs: Vec::new(),
                        mined_timestamp: 0,
                    };
                    (block, vec![wallet_output.clone()])
                })
                .collect();
            (scanner, blocks)
        }

        #[tokio::test]
        async fn a_failed_block_fetch_ends_the_batch_without_waiting_for_the_others() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/get_utxos_by_block"))
                .and(query_param("header_hash", FixedHash::from([0u8; 32]).to_hex()))
                .respond_with(ResponseTemplate::new(500))
                .with_priority(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/get_utxos_by_block"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "header_hash": [], "height": 0, "outputs": [], "mined_timestamp": 0,
                        }))
                        .set_delay(Duration::from_secs(10)),
                )
                .mount(&server)
                .await;
            let (mut scanner, blocks) = scanner_with_wallet_blocks(&server, 4);
            scanner.timeout = Duration::from_secs(30);

            let started = Instant::now();
            let result = scanner.complete_wallet_outputs(blocks).await;
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "took {:?}",
                started.elapsed()
            );
            assert!(result.is_err());
        }

        #[tokio::test]
        async fn block_outputs_are_fetched_at_most_four_at_a_time() {
            // Each reply is held back for `DELAY`, so requests that arrive closer together than that
            // were in flight at the same time.
            const DELAY: Duration = Duration::from_millis(400);
            struct Arrivals(Arc<Mutex<Vec<Instant>>>);
            impl Respond for Arrivals {
                fn respond(&self, _: &Request) -> ResponseTemplate {
                    self.0.lock().unwrap().push(Instant::now());
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "header_hash": [], "height": 0, "outputs": [], "mined_timestamp": 0,
                        }))
                        .set_delay(DELAY)
                }
            }
            let arrivals = Arc::new(Mutex::new(Vec::new()));
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/get_utxos_by_block"))
                .respond_with(Arrivals(arrivals.clone()))
                .mount(&server)
                .await;

            let (scanner, blocks) = scanner_with_wallet_blocks(&server, 10);

            scanner.complete_wallet_outputs(blocks).await.unwrap();
            let mut arrivals = arrivals.lock().unwrap().clone();
            assert_eq!(arrivals.len(), 10);
            arrivals.sort();
            let most_in_flight = arrivals
                .iter()
                .map(|start| {
                    arrivals
                        .iter()
                        .filter(|a| *a >= start && **a < *start + DELAY / 2)
                        .count()
                })
                .max()
                .unwrap();
            assert!(
                (2..=MAX_CONCURRENT_BLOCK_FETCHES).contains(&most_in_flight),
                "{most_in_flight} requests in flight at once"
            );
        }

        #[tokio::test]
        async fn duplicate_key_manager_ids_are_rejected() {
            let key_managers = vec![
                (5, KeyManager::new_random().unwrap()),
                (5, KeyManager::new_random().unwrap()),
            ];
            let err = HttpBlockchainScanner::new("http://127.0.0.1:1".to_string(), key_managers, 1)
                .await
                .err()
                .expect("duplicate ids are rejected");
            assert!(
                matches!(err, WalletError::ConfigurationError(_)),
                "unexpected error: {err}"
            );
        }
    }
}
