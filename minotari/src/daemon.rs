//! Background daemon mode for continuous blockchain scanning.
//!
//! This module provides the [`Daemon`] struct that orchestrates long-running wallet operations,
//! including periodic blockchain scanning, API server hosting, and background task management.
//!
//! # Features
//!
//! - **Periodic Scanning**: Automatically scans the blockchain at configurable intervals
//! - **API Server**: Runs an HTTP API server for wallet operations
//! - **Background Tasks**: Manages transaction unlocker and other periodic tasks
//! - **Graceful Shutdown**: Handles Ctrl+C signals and coordinates shutdown across all tasks
//! - **Error Recovery**: Distinguishes between fatal and intermittent errors, retrying when appropriate
//!
//! # Usage Example
//!
//! ```ignore
//! use minotari::daemon::Daemon;
//! use tari_common::configuration::Network;
//! use std::path::PathBuf;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! let (token, _generated) = minotari::api::resolve_api_token(None, None)?;
//! let auth = minotari::api::ApiAuth::Required(token);
//! let daemon = Daemon::new(
//!     "password".to_string(),
//!     "https://rpc.tari.com".to_string(),
//!     PathBuf::from("wallet.db"),
//!     100,    // max_blocks per scan
//!     10,     // batch_size
//!     60,     // scan_interval_secs
//!     ApiServerConfig { bind_address: "127.0.0.1".to_string(), port: 3000, auth },
//!     Network::Esmeralda,
//! );
//!
//! daemon.run().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Architecture
//!
//! The daemon coordinates three main components:
//!
//! 1. **Scanner Loop**: Periodically scans the blockchain for new outputs
//! 2. **API Server**: Serves HTTP endpoints for wallet operations
//! 3. **Transaction Unlocker**: Automatically unlocks expired transaction locks
//!
//! All components listen for shutdown signals and terminate gracefully.

use std::{path::PathBuf, time::Duration};

use anyhow::anyhow;
use log::{debug, error, info, warn};
use tokio::{signal, sync::broadcast, time::sleep};

use tari_common::configuration::Network;

use crate::{
    api::{self, ApiAuth},
    db,
    http::WalletHttpClient,
    scan::{self, ScanError, ScanMode},
    tasks::{burn_proof_worker::BurnProofWorker, unlocker::TransactionUnlocker},
    transactions::burn::proof_files::remove_proof_file,
    webhooks::{
        WebhookTriggerConfig,
        worker::{WebhookWorker, WebhookWorkerConfig},
    },
};
use zeroize::Zeroizing;

/// Longest the daemon waits before retrying a scan that keeps failing with a retryable error, unless the scan
/// interval is longer.
const MAX_SCAN_RETRY_BACKOFF: Duration = Duration::from_secs(300);

/// How the daemon's REST API is exposed.
///
/// Bundled into one struct so the bind address and the authentication that guards
/// it are always configured together - how far the API reaches and who may call it
/// are one decision, not two.
#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    /// Interface to bind, e.g. `127.0.0.1` (default) or `0.0.0.0`.
    pub bind_address: String,
    /// TCP port to bind.
    pub port: u16,
    /// Token every caller must present, or [`ApiAuth::Disabled`].
    pub auth: ApiAuth,
}

impl ApiServerConfig {
    /// Socket address to bind, as `<address>:<port>`.
    ///
    /// A bare IPv6 address is wrapped in brackets, since `::1:9000` is itself a
    /// valid IPv6 address and would otherwise be parsed as one rather than as an
    /// address and a port.
    fn socket_addr(&self) -> String {
        let address = self.host();
        if address.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", address, self.port)
        } else {
            format!("{}:{}", address, self.port)
        }
    }

    /// Whether the API will be reachable from outside this host.
    ///
    /// A hostname that does not parse as an IP is treated as network-exposed:
    /// it resolves through DNS and we cannot assume it is loopback.
    fn is_network_exposed(&self) -> bool {
        match self.host().parse::<std::net::IpAddr>() {
            Ok(ip) => !ip.is_loopback(),
            Err(_) => true,
        }
    }

    /// The configured address with any surrounding IPv6 brackets removed, so
    /// `::1` and `[::1]` are treated as the same address.
    fn host(&self) -> &str {
        let address = self.bind_address.trim();
        address
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(address)
    }
}

/// Daemon for running the wallet in continuous background mode.
///
/// The daemon orchestrates multiple concurrent tasks including blockchain scanning,
/// API server hosting, and transaction management. It handles graceful shutdown
/// and error recovery for long-running operation.
pub struct Daemon {
    /// Held for the daemon's whole lifetime, so it lives in a buffer that wipes
    /// itself on shutdown rather than being left in freed heap memory.
    password: Zeroizing<String>,
    base_url: String,
    database_file: PathBuf,
    max_blocks: u64,
    batch_size: u64,
    scan_interval: Duration,
    api: ApiServerConfig,
    network: Network,
    required_confirmations: u64,
    webhook_config: WebhookWorkerConfig,
    webhook_trigger_config: Option<WebhookTriggerConfig>,
    burn_proofs_dir: PathBuf,
}

impl Daemon {
    /// Creates a new daemon instance with the specified configuration.
    ///
    /// # Parameters
    ///
    /// * `password` - Password for decrypting wallet keys
    /// * `base_url` - Base URL of the Tari RPC endpoint (e.g., "<https://rpc.tari.com>")
    /// * `database_file` - Path to the SQLite database file
    /// * `max_blocks` - Maximum number of blocks to scan per iteration
    /// * `batch_size` - Number of blocks to scan per batch
    /// * `scan_interval_secs` - Seconds to wait between scan cycles
    /// * `api` - Bind address, port and authentication for the HTTP API server
    /// * `network` - Tari network configuration (Esmeralda, Nextnet, Mainnet, etc.)
    /// * `required_confirmations` - Required confirmations
    /// * `webhook_url` - Webhook URL
    /// * `webhook_secret` - Webhook signing secret
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        password: Zeroizing<String>,
        base_url: String,
        database_file: PathBuf,
        max_blocks: u64,
        batch_size: u64,
        scan_interval_secs: u64,
        api: ApiServerConfig,
        network: Network,
        required_confirmations: u64,
        webhook_url: Option<String>,
        webhook_secret: Option<String>,
        send_only_event_types: Option<Vec<String>>,
        burn_proofs_dir: PathBuf,
    ) -> Self {
        let webhook_worker_config = WebhookWorkerConfig {
            enabled: webhook_url.is_some() && webhook_secret.is_some(),
            secret: webhook_secret.map(Zeroizing::new),
            send_only_event_types: send_only_event_types.clone(),
            url: webhook_url.clone(),
        };
        let webhook_trigger_config = webhook_url.map(|url| WebhookTriggerConfig {
            url,
            send_only_event_types,
        });

        Self {
            password,
            base_url,
            database_file,
            max_blocks,
            batch_size,
            scan_interval: Duration::from_secs(scan_interval_secs),
            api,
            network,
            required_confirmations,
            webhook_config: webhook_worker_config,
            webhook_trigger_config,
            burn_proofs_dir,
        }
    }

    /// Runs the daemon until a shutdown signal is received.
    ///
    /// This method starts all daemon components and blocks until Ctrl+C is pressed
    /// or a local fault stops the scanner. A failing or misbehaving base node does not
    /// stop it: the scanner retries with a backoff while the other tasks keep running.
    /// It coordinates:
    ///
    /// - Blockchain scanner loop (periodic scanning)
    /// - HTTP API server (wallet operations)
    /// - Transaction unlocker task (background cleanup)
    /// - Graceful shutdown on SIGINT (Ctrl+C)
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` on graceful shutdown or `Err(ScanError)` if a fatal error occurs.
    ///
    /// # Errors
    ///
    /// - `ScanError::Fatal` - Invalid configuration, API binding errors, or task panics
    /// - `ScanError::DbError` - A database fault other than a briefly busy database
    /// - Scan errors that [`ScanError::is_retryable`] accepts are retried and never returned
    pub async fn run(&self) -> Result<(), ScanError> {
        info!("Daemon started. Press Ctrl+C to stop.");

        let (shutdown_tx, _) = broadcast::channel(1);

        let db_pool = db::init_db(self.database_file.clone())?;
        {
            // Before the API serves a balance, fee estimate or send
            let mut conn = db_pool.get().map_err(|e| ScanError::DbError(e.into()))?;
            for account in db::get_accounts(&conn, None)? {
                crate::check_stored_outputs(
                    &mut conn,
                    &account,
                    &self.password,
                    self.webhook_trigger_config.as_ref(),
                )?;
                // Before the API serves history: a scan may not reach this for as long as the node is unreachable
                let rollback = crate::check_received_memos(
                    &mut conn,
                    &account,
                    &self.password,
                    self.webhook_trigger_config.clone(),
                )
                .map_err(ScanError::Fatal)?;
                for (claim_public_key, commitment) in rollback.iter().flat_map(|r| &r.invalidated_burn_proof_files) {
                    if let Err(error) = remove_proof_file(&self.burn_proofs_dir, claim_public_key, commitment).await {
                        warn!(error:% = error; "Could not remove invalidated burn proof file");
                    }
                }
            }
        }

        let unlocker = TransactionUnlocker::new(db_pool.clone());
        let unlocker_task_handle = unlocker.run(shutdown_tx.subscribe());

        let http_client = WalletHttpClient::new(self.base_url.parse().map_err(|e| {
            ScanError::Fatal(anyhow!(
                "Invalid base URL '{}': {}",
                crate::log::node_url_for_log(&self.base_url),
                e
            ))
        })?)?;
        let burn_proof_worker = BurnProofWorker::new(
            db_pool.clone(),
            http_client,
            self.burn_proofs_dir.clone(),
            self.network,
            self.required_confirmations,
        )?;
        let burn_proof_handle = burn_proof_worker.run(shutdown_tx.subscribe());

        let webhook_worker = std::sync::Arc::new(WebhookWorker::new(db_pool.clone(), self.webhook_config.clone()));
        let worker_rx = shutdown_tx.subscribe();
        let webhook_handle = tokio::spawn(async move {
            webhook_worker.run(worker_rx).await;
        });

        let router = api::create_router(
            db_pool.clone(),
            self.network,
            self.password.clone(),
            self.required_confirmations,
            self.base_url.clone(),
            self.api.auth.clone(),
        );
        let addr = self.api.socket_addr();
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|e| ScanError::Fatal(anyhow!("Failed to bind API server to {}: {}", addr, e)))?;

        let authenticated = !self.api.auth.is_disabled();
        if self.api.is_network_exposed() {
            warn!(
                target: "audit",
                address = &*addr,
                authenticated = authenticated;
                "API server is bound to a non-loopback address and is reachable from the network. Ensure access is \
                 restricted (firewall or TLS-terminating reverse proxy)."
            );
        }
        if !authenticated {
            // Loud on both channels: this is the one configuration in which anyone
            // who can reach the port can drain the wallet.
            warn!(
                target: "audit",
                address = &*addr;
                "API authentication is DISABLED. Every endpoint, including burn and transaction creation, will \
                 answer any caller that can reach this address."
            );
            eprintln!(
                "WARNING: API authentication is disabled ({addr}). Anyone who can reach this address can spend from \
                 this wallet. Remove `--api-disable-auth` / `api_disable_auth` to re-enable it."
            );
        }
        info!(
            address = &*addr,
            authenticated = authenticated;
            "API server listening"
        );

        let mut shutdown_rx_api = shutdown_tx.subscribe();
        let api_server_handle = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    shutdown_rx_api.recv().await.ok();
                })
                .await
                .unwrap();
        });

        let shutdown_rx_scanner = shutdown_tx.subscribe();

        let shutdown_tx_clone = shutdown_tx.clone();
        let ctrlc_handle = tokio::spawn(async move {
            signal::ctrl_c().await.expect("Failed to listen for ctrl_c");
            info!("Received shutdown signal, stopping all tasks...");
            let _ = shutdown_tx_clone.send(());
            Ok::<(), ()>(())
        });

        // HttpBlockchainScanner is marked as "NOT Send", so it is not possible to launch it in a new thread.
        // #[async_trait(?Send)]
        // impl<KM> BlockchainScanner for HttpBlockchainScanner<KM>
        let scanner_res = self.scan_and_sleep_loop(shutdown_rx_scanner).await;

        if let Err(e) = scanner_res {
            if shutdown_tx.send(()).is_err() {
                error!("Failed to send shutdown signal. All tasks may not have received it.");
            }
            return Err(e);
        }

        if shutdown_tx.send(()).is_err() {
            error!("Failed to send shutdown signal. All tasks may not have received it.");
        }

        let join_res = tokio::try_join!(
            api_server_handle,
            unlocker_task_handle,
            burn_proof_handle,
            webhook_handle,
            ctrlc_handle
        )
        .map_err(|e| ScanError::Fatal(anyhow!("A task panicked during shutdown: {}", e)))?;

        let (_api_res, _unlocker_res, _burn_proof_res, _webhook_res, _ctrlc_res) = join_res;

        info!("Daemon stopped gracefully.");
        Ok(())
    }

    /// Performs a single scan cycle followed by a sleep interval.
    ///
    /// Scans up to `max_blocks` in batches of `batch_size`, then sleeps for
    /// `scan_interval` before returning. This method is called repeatedly by
    /// the scan loop.
    ///
    /// # Returns
    ///
    /// - `Ok(())` - Scan completed successfully and sleep finished
    /// - `Err(ScanError)` - Scan failed, without sleeping; the scan loop logs it and decides whether to retry
    async fn scan_and_sleep(&self) -> Result<(), ScanError> {
        info!("Starting wallet scan...");
        let mut scanner = scan::Scanner::new(
            &self.password,
            &self.base_url,
            self.database_file.clone(),
            self.batch_size,
            self.required_confirmations,
        )
        .mode(ScanMode::Partial {
            max_blocks: self.max_blocks,
        })
        .burn_proofs_dir(self.burn_proofs_dir.clone());
        if let Some(cfg) = &self.webhook_trigger_config {
            scanner = scanner.webhook_config(cfg.clone());
        }

        let result = scanner.run().await;
        match result {
            Ok((events, _are_there_more_blocks_to_scan)) => {
                info!(event_count = events.len(); "Scan completed successfully");
            },
            Err(e) => {
                debug!(error:% = e; "Scan failed");
                return Err(e);
            },
        }

        sleep(self.scan_interval).await;
        Ok(())
    }

    /// Main scanning loop that runs until shutdown or a local fault.
    ///
    /// This loop continuously calls `scan_and_sleep()` while listening for shutdown signals.
    /// An error that [`ScanError::is_retryable`] accepts (the base node failed or sent data the
    /// wallet refused, or the database was briefly busy) is logged and the scan retried, after
    /// the scan interval doubled for every failure in a row up to [`MAX_SCAN_RETRY_BACKOFF`]
    /// (or the scan interval, if longer). A successful scan resets the backoff. Any other error
    /// is returned.
    ///
    /// # Parameters
    ///
    /// * `shutdown_rx` - Broadcast receiver for shutdown signals from other tasks
    ///
    /// # Returns
    ///
    /// - `Ok(())` - Shutdown signal received, exiting gracefully
    /// - `Err(ScanError)` - A local fault occurred, daemon should stop
    async fn scan_and_sleep_loop(&self, mut shutdown_rx: broadcast::Receiver<()>) -> Result<(), ScanError> {
        let mut consecutive_failures = 0;
        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    info!("Scanner task received shutdown signal. Exiting gracefully.");
                    break;
                }
                res = self.scan_and_sleep() => {
                    if let Some(retry_in) = self.after_scan(res, &mut consecutive_failures)?
                        && self.wait_for_next_cycle(&mut shutdown_rx, retry_in).await
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }

    /// Accounts for the result of a scan cycle: `None` after a successful one, which resets
    /// `consecutive_failures`; after a retryable error, logs it and returns how long to wait
    /// before retrying; returns any other error.
    fn after_scan(
        &self,
        result: Result<(), ScanError>,
        consecutive_failures: &mut u32,
    ) -> Result<Option<Duration>, ScanError> {
        let Err(e) = result else {
            *consecutive_failures = 0;
            return Ok(None);
        };
        if !e.is_retryable() {
            error!(error:% = e; "A fatal error occurred during the scan cycle");
            return Err(e);
        }
        *consecutive_failures = consecutive_failures.saturating_add(1);
        let backoff = self
            .scan_interval
            .saturating_mul(2u32.saturating_pow(consecutive_failures.saturating_sub(1)));
        let retry_in = backoff.min(self.scan_interval.max(MAX_SCAN_RETRY_BACKOFF));
        if let ScanError::InvalidNodeData(err_msg) = &e {
            error!(
                error:% = err_msg,
                base_url:% = crate::log::node_url_for_log(&self.base_url),
                consecutive_failures = *consecutive_failures,
                retry_in:? = retry_in;
                "The base node sent invalid block data; scanning cannot advance until it serves valid data or the wallet is pointed at another node"
            );
        } else {
            warn!(
                error:% = e,
                consecutive_failures = *consecutive_failures,
                retry_in:? = retry_in;
                "The scan cycle failed; retrying"
            );
        }
        Ok(Some(retry_in))
    }

    /// Sleeps for `delay`, but returns `true` immediately if a shutdown signal arrives first.
    async fn wait_for_next_cycle(&self, shutdown_rx: &mut broadcast::Receiver<()>, delay: Duration) -> bool {
        tokio::select! {
            _ = sleep(delay) => false,
            _ = shutdown_rx.recv() => {
                info!("Scanner task received shutdown signal. Exiting gracefully.");
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn config(bind_address: &str) -> ApiServerConfig {
        ApiServerConfig {
            bind_address: bind_address.to_string(),
            port: 9000,
            auth: ApiAuth::Required(crate::api::ApiToken::new(TOKEN).unwrap()),
        }
    }

    #[test]
    fn loopback_addresses_are_not_network_exposed() {
        assert!(!config("127.0.0.1").is_network_exposed());
        assert!(!config("127.0.0.2").is_network_exposed());
        assert!(!config("::1").is_network_exposed());
    }

    #[test]
    fn routable_and_unresolved_addresses_are_network_exposed() {
        assert!(config("0.0.0.0").is_network_exposed());
        assert!(config("192.168.1.10").is_network_exposed());
        assert!(config("::").is_network_exposed());
        // A hostname could resolve anywhere, so it is treated as exposed.
        assert!(config("wallet.internal").is_network_exposed());
    }

    #[test]
    fn socket_addr_joins_address_and_port() {
        assert_eq!(config("127.0.0.1").socket_addr(), "127.0.0.1:9000");
        assert_eq!(config("localhost").socket_addr(), "localhost:9000");
    }

    #[test]
    fn socket_addr_brackets_ipv6_addresses() {
        assert_eq!(config("::1").socket_addr(), "[::1]:9000");
        assert_eq!(config("::").socket_addr(), "[::]:9000");
        // Already bracketed input is left alone rather than double-wrapped.
        assert_eq!(config("[::1]").socket_addr(), "[::1]:9000");
    }

    #[test]
    fn socket_addr_parses_as_a_socket_address() {
        for address in ["127.0.0.1", "0.0.0.0", "::1", "::"] {
            let addr = config(address).socket_addr();
            assert!(
                addr.parse::<std::net::SocketAddr>().is_ok(),
                "{addr} should parse as a socket address"
            );
        }
    }

    const TIP: u64 = 5;
    const TOKEN: &str = "daemon-test-token-0123456789";

    fn block_hash(height: u64) -> Vec<u8> {
        let mut hash = vec![0x5A; 32];
        hash.splice(0..8, height.to_be_bytes());
        hash
    }

    fn query_param(request: &wiremock::Request, name: &str) -> String {
        request
            .url
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.to_string())
            .expect("query parameter")
    }

    type Requests = Arc<Mutex<Vec<String>>>;

    /// A base node with a short chain whose blocks all carry an out-of-range mined timestamp. Header requests fail
    /// with a 500 if `failing_headers`. Records the path of every request.
    struct TestNode {
        requests: Requests,
        failing_headers: bool,
    }

    impl wiremock::Respond for TestNode {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            use tari_transaction_components::rpc::models::{
                BlockUtxoInfo, SyncUtxosByBlockResponseV0, SyncUtxosByBlockResponseV1,
            };
            let path = request.url.path();
            self.requests.lock().expect("requests").push(path.to_string());
            let ok = wiremock::ResponseTemplate::new(200);
            match path {
                "/get_tip_info" => ok.set_body_json(serde_json::json!({
                    "metadata": {
                        "best_block_height": TIP,
                        "best_block_hash": block_hash(TIP),
                        "accumulated_difficulty": "0",
                        "pruned_height": 0,
                        "timestamp": 0,
                    }
                })),
                "/get_height_at_time" => ok.set_body_json(0u64),
                "/get_header_by_height" if self.failing_headers => wiremock::ResponseTemplate::new(500),
                "/get_header_by_height" => {
                    let height: u64 = query_param(request, "height").parse().expect("height");
                    if height > TIP {
                        return wiremock::ResponseTemplate::new(404);
                    }
                    ok.set_body_json(serde_json::json!({
                        "height": height,
                        "hash": block_hash(height),
                        "timestamp": 1_700_000_000u64,
                    }))
                },
                "/sync_utxos_by_block" => {
                    let blocks = (0..=TIP)
                        .map(|height| BlockUtxoInfo {
                            header_hash: block_hash(height),
                            height,
                            outputs: Vec::new(),
                            inputs: Vec::new(),
                            mined_timestamp: u64::MAX,
                        })
                        .collect();
                    ok.set_body_json(SyncUtxosByBlockResponseV1::from(SyncUtxosByBlockResponseV0 {
                        blocks,
                        has_next_page: false,
                        next_header_to_scan: Vec::new(),
                    }))
                },
                _ => wiremock::ResponseTemplate::new(404),
            }
        }
    }

    fn daemon(base_url: String, dir: &std::path::Path, port: u16) -> Daemon {
        Daemon::new(
            Zeroizing::new("password".to_string()),
            base_url,
            dir.join("daemon.db"),
            100,
            10,
            0,
            ApiServerConfig {
                port,
                ..config("127.0.0.1")
            },
            Network::Esmeralda,
            3,
            None,
            None,
            None,
            dir.join("burn_proofs"),
        )
    }

    /// A wallet with one account and its daemon, which scans every 0 s and serves its API on `port`.
    struct Setup {
        daemon: Daemon,
        requests: Requests,
        _server: wiremock::MockServer,
        _dir: tempfile::TempDir,
    }

    async fn setup(failing_headers: bool, port: u16) -> Setup {
        use tari_common_types::seeds::cipher_seed::CipherSeed;
        use tari_transaction_components::key_manager::wallet_types::{SeedWordsWallet, WalletType};

        let requests = Requests::default();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(TestNode {
                requests: requests.clone(),
                failing_headers,
            })
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(server.uri(), dir.path(), port);
        let pool = db::init_db(daemon.database_file.clone()).unwrap();
        let wallet = WalletType::SeedWords(SeedWordsWallet::construct_new(CipherSeed::random()).unwrap());
        db::create_account(&pool.get().unwrap(), "default", &wallet, "password").unwrap();
        Setup {
            daemon,
            requests,
            _server: server,
            _dir: dir,
        }
    }

    fn request_count(requests: &Requests, path: &str) -> usize {
        requests.lock().expect("requests").iter().filter(|p| *p == path).count()
    }

    async fn wait_for_requests(requests: &Requests, path: &str, count: usize) {
        while request_count(requests, path) < count {
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Runs the scan loop until the node has had `count` requests for `path`, failing if the loop stops first.
    async fn scan_until_requested(setup: &Setup, path: &str, count: usize) {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        tokio::time::timeout(Duration::from_secs(120), async {
            tokio::select! {
                result = setup.daemon.scan_and_sleep_loop(shutdown_rx) => panic!("the scan loop stopped: {result:?}"),
                () = wait_for_requests(&setup.requests, path, count) => {},
            }
        })
        .await
        .expect("the scan loop keeps retrying");
    }

    #[tokio::test]
    async fn invalid_node_data_is_retried_without_stopping_the_scan_loop() {
        let setup = setup(false, 9000).await;

        // One cycle must end in `InvalidNodeData`, so the loop below exercises that arm and not a
        // download retried inside the scanner.
        let result = setup.daemon.scan_and_sleep().await;
        assert!(matches!(result, Err(ScanError::InvalidNodeData(_))), "{result:?}");
        let cycle_downloads = request_count(&setup.requests, "/sync_utxos_by_block");

        // Two loop cycles on top of the one above, so the loop must have retried after the first.
        scan_until_requested(&setup, "/sync_utxos_by_block", cycle_downloads * 3).await;
    }

    #[tokio::test]
    async fn a_failing_reorg_check_keeps_the_daemon_and_its_api_running() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let setup = setup(true, port).await;
        let pool = db::init_db(setup.daemon.database_file.clone()).unwrap();
        let conn = pool.get().unwrap();
        let account = db::get_account_by_name(&conn, "default").unwrap().unwrap();
        #[allow(clippy::cast_possible_wrap)]
        db::insert_scanned_tip_block(&conn, account.id, TIP as i64, &block_hash(TIP)).unwrap();
        drop(conn);

        let api_answers = async {
            // The reorg check reads a header three times before a cycle gives up
            wait_for_requests(&setup.requests, "/get_header_by_height", 9).await;
            reqwest::Client::new()
                .get(format!("http://127.0.0.1:{port}/version"))
                .bearer_auth(TOKEN)
                .send()
                .await
                .expect("the API answers")
                .status()
        };
        let status = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::select! {
                result = setup.daemon.run() => panic!("the daemon stopped: {result:?}"),
                status = api_answers => status,
            }
        })
        .await
        .expect("the daemon keeps retrying");
        assert_eq!(status, reqwest::StatusCode::OK);
    }

    fn busy() -> ScanError {
        ScanError::DbError(
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None).into(),
        )
    }

    #[test]
    fn retryable_failures_back_off_until_a_scan_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = daemon("http://127.0.0.1:1".to_string(), dir.path(), 9000);
        daemon.scan_interval = Duration::from_secs(60);
        let mut failures = 0;
        let mut wait = |result: Result<(), ScanError>| {
            daemon
                .after_scan(result, &mut failures)
                .expect("retryable")
                .map(|wait| wait.as_secs())
        };
        let down = || Err(ScanError::Intermittent("down".to_string()));
        assert_eq!(wait(down()), Some(60));
        assert_eq!(wait(Err(ScanError::InvalidNodeData("bad".to_string()))), Some(120));
        assert_eq!(wait(Err(ScanError::Timeout(3))), Some(240));
        assert_eq!(wait(Err(busy())), Some(300));
        assert_eq!(wait(down()), Some(300));
        assert_eq!(wait(Ok(())), None);
        assert_eq!(wait(down()), Some(60));

        // A scan interval above the cap is never shortened
        daemon.scan_interval = Duration::from_secs(600);
        let mut failures = u32::MAX - 1;
        for _ in 0..3 {
            let wait = daemon.after_scan(down(), &mut failures).expect("retryable");
            assert_eq!(wait, Some(Duration::from_secs(600)));
        }
    }

    #[test]
    fn a_local_fault_stops_the_scan_loop() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon("http://127.0.0.1:1".to_string(), dir.path(), 9000);
        let constraint =
            rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT), None);
        for error in [
            ScanError::DbError(constraint.into()),
            ScanError::Fatal(anyhow!("broken")),
        ] {
            let mut failures = 2;
            assert!(daemon.after_scan(Err(error), &mut failures).is_err());
        }
    }

    #[tokio::test]
    async fn a_shutdown_during_a_retry_wait_stops_the_scan_loop_at_once() {
        let mut setup = setup(false, 9000).await;
        setup.daemon.scan_interval = Duration::from_secs(600);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let shutdown = async {
            wait_for_requests(&setup.requests, "/sync_utxos_by_block", 1).await;
            sleep(Duration::from_millis(500)).await;
            shutdown_tx.send(()).unwrap();
            std::time::Instant::now()
        };
        let (result, sent_at) = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(setup.daemon.scan_and_sleep_loop(shutdown_rx), shutdown)
        })
        .await
        .expect("the wait ends at the shutdown");
        assert!(result.is_ok(), "{result:?}");
        assert!(sent_at.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_busy_database_is_retried() {
        let setup = setup(false, 9000).await;
        let lock = rusqlite::Connection::open(&setup.daemon.database_file).unwrap();
        lock.execute_batch("BEGIN IMMEDIATE").unwrap();

        let result = setup.daemon.scan_and_sleep().await;
        assert!(
            matches!(&result, Err(e @ ScanError::DbError(_)) if e.is_retryable()),
            "{result:?}"
        );
        // Each scan first opens a connection to the node, which asks for its tip
        scan_until_requested(&setup, "/get_tip_info", 3).await;
    }

    #[tokio::test]
    async fn a_local_database_fault_still_stops_the_scan_loop() {
        let setup = setup(false, 9000).await;
        rusqlite::Connection::open(&setup.daemon.database_file)
            .unwrap()
            .execute_batch("DROP TABLE scanned_tip_blocks")
            .unwrap();
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let result = tokio::time::timeout(Duration::from_secs(120), setup.daemon.scan_and_sleep_loop(shutdown_rx))
            .await
            .expect("the scan loop stops");
        assert!(matches!(&result, Err(e) if !e.is_retryable()), "{result:?}");
    }
}
