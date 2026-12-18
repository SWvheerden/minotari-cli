//! Low-level HTTP client with retry logic and latency tracking.
//!
//! This module provides the internal [`HttpClient`] struct that handles
//! the actual HTTP communication. It is not exposed publicly; use
//! [`WalletHttpClient`](super::WalletHttpClient) for high-level operations.

use std::time::{Duration, Instant};

use log::{debug, trace};
use reqwest::Method;
use serde::de::DeserializeOwned;
use tokio::sync::RwLock;
use url::Url;

use super::error::HttpError;

/// Default request timeout in seconds.
///
/// Requests that do not complete within this duration will fail.
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Default maximum number of retry attempts for transient failures.
///
/// The client uses exponential backoff between retries.
const DEFAULT_MAX_RETRIES: u32 = 3;

/// Most bytes of a non-2xx body read. It is only a preview for the error message, so a longer
/// body is truncated rather than refused, and the status code is kept.
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;

/// Low-level HTTP client for Tari base node communication.
///
/// This struct wraps a `reqwest` client with middleware for automatic retries
/// using exponential backoff. It also tracks the latency of the most recent
/// request for monitoring purposes.
///
/// # Thread Safety
///
/// `HttpClient` is safe to share across threads. The latency tracking uses
/// an async `RwLock` to allow concurrent reads while ensuring safe updates.
///
/// # Retry Behavior
///
/// Transient failures (network timeouts, 5xx errors) are automatically retried
/// using exponential backoff. The default configuration allows up to 3 retries.
/// Non-transient errors (4xx responses, parse errors) are not retried.
pub(crate) struct HttpClient {
    /// The base URL for all requests (e.g., `http://localhost:18142`).
    base_url: Url,
    /// The underlying HTTP client with retry middleware.
    client: reqwest_middleware::ClientWithMiddleware,
    /// Tracks the most recent request latency and when it was recorded.
    last_latency: RwLock<Option<(Duration, Instant)>>,
}

impl HttpClient {
    /// Creates a new HTTP client with default configuration.
    ///
    /// Uses the default timeout of 30 seconds and 3 maximum retries.
    ///
    /// # Arguments
    ///
    /// * `base_url` - The base URL for the Tari base node RPC endpoint
    ///
    /// # Returns
    ///
    /// Returns a configured `HttpClient` instance, or an error if the
    /// underlying HTTP client could not be initialized.
    ///
    /// # Errors
    ///
    /// Returns an error if the reqwest client fails to build (e.g., due to
    /// TLS backend initialization failure).
    pub fn new(base_url: Url) -> Result<Self, anyhow::Error> {
        Self::with_config(base_url, DEFAULT_MAX_RETRIES, Duration::from_secs(DEFAULT_TIMEOUT_SECS))
    }

    /// Creates a new HTTP client with custom configuration.
    ///
    /// # Arguments
    ///
    /// * `base_url` - The base URL for the Tari base node RPC endpoint
    /// * `max_retries` - Maximum number of retry attempts for transient failures.
    ///   Set to 0 to disable retries.
    /// * `timeout` - Maximum duration to wait for a response before timing out
    ///
    /// # Returns
    ///
    /// Returns a configured `HttpClient` instance, or an error if the
    /// underlying HTTP client could not be initialized.
    ///
    /// # Errors
    ///
    /// Returns an error if the reqwest client fails to build.
    pub fn with_config(base_url: Url, max_retries: u32, timeout: Duration) -> Result<Self, anyhow::Error> {
        let retry_policy = reqwest_retry::policies::ExponentialBackoff::builder().build_with_max_retries(max_retries);

        let inner_client = reqwest::Client::builder().timeout(timeout).build()?;

        let client = reqwest_middleware::ClientBuilder::new(inner_client)
            .with(reqwest_retry::RetryTransientMiddleware::new_with_policy(retry_policy))
            .build();

        Ok(Self {
            base_url,
            client,
            last_latency: RwLock::new(None),
        })
    }

    /// Returns a reference to the base URL.
    ///
    /// This can be used to inspect or display the server address.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Sends an HTTP request and deserializes the JSON response.
    ///
    /// This method handles the full request lifecycle:
    /// 1. Constructs the full URL by joining the base URL with the path
    /// 2. Builds the request with the appropriate method and body
    /// 3. Sends the request (with automatic retries for transient failures)
    /// 4. Records the request latency
    /// 5. Validates the response status
    /// 6. Reads at most `max_bytes` of the decompressed body and deserializes it as JSON
    ///
    /// # Type Parameters
    ///
    /// * `T` - The type to deserialize the response into. Must implement
    ///   [`DeserializeOwned`].
    ///
    /// # Arguments
    ///
    /// * `method` - The HTTP method (GET or POST)
    /// * `path` - The URL path to append to the base URL (e.g., `/get_tip_info`)
    /// * `body` - Optional JSON body for POST requests
    /// * `max_bytes` - Largest success body accepted, counted after decompression
    ///
    /// # Returns
    ///
    /// Returns the deserialized response on success.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError`] in the following cases:
    /// - [`HttpError::UrlError`] - Invalid path that cannot be joined with base URL
    /// - [`HttpError::UnsupportedMethod`] - Method other than GET or POST
    /// - [`HttpError::JsonError`] - Failed to serialize body or deserialize response
    /// - [`HttpError::RequestFailed`] - Network error during request
    /// - [`HttpError::MiddlewareError`] - Retry middleware error
    /// - [`HttpError::ServerError`] - Server returned non-success status code
    /// - [`HttpError::ResponseTooLarge`] - The success body is over `max_bytes`
    pub async fn send_request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
        max_bytes: usize,
    ) -> Result<T, HttpError> {
        let start = Instant::now();
        let url = self.base_url.join(path)?;

        // The query string can carry kernel signatures and commitments.
        debug!(
            method = method.as_str(),
            path = url.path();
            "HTTP: Sending request"
        );
        trace!(url:% = url; "HTTP: Request URL");

        let req = match method {
            Method::GET => self.client.get(url),
            Method::POST => {
                let req = self.client.post(url);
                if let Some(body) = body {
                    req.body(serde_json::to_string(&body)?)
                        .header("Content-Type", "application/json")
                } else {
                    req
                }
            },
            _ => return Err(HttpError::UnsupportedMethod),
        };

        let resp = req.send().await?;
        let latency = start.elapsed();
        self.update_latency(latency).await;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = read_error_body(resp).await;
            return Err(HttpError::ServerError { status, body });
        }

        let bytes = read_response_capped(resp, max_bytes).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Updates the stored latency measurement.
    ///
    /// Called internally after each successful request to track response times.
    async fn update_latency(&self, duration: Duration) {
        debug!(
            latency:? = duration;
            "HTTP: Request completed"
        );
        *self.last_latency.write().await = Some((duration, Instant::now()));
    }

    /// Returns the latency of the most recent request.
    ///
    /// This can be used for monitoring and diagnostics to track
    /// the responsiveness of the base node.
    ///
    /// # Returns
    ///
    /// Returns `Some(duration)` if a request has been made, or `None` if
    /// no requests have been sent yet.
    pub async fn get_latency(&self) -> Option<Duration> {
        self.last_latency.read().await.map(|(d, _)| d)
    }
}

async fn read_response_capped(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, HttpError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(HttpError::ResponseTooLarge { limit });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Best-effort preview of an error body: at most [`MAX_ERROR_BODY_BYTES`] are read, a read error
/// keeps what was read, and the text is sanitised because it ends up in logs and on the terminal.
async fn read_error_body(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(MAX_ERROR_BODY_BYTES);
    crate::log::sanitize_node_text(&String::from_utf8_lossy(&body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn forged_text() -> String {
        format!(
            "bad\n2026-10-14 INFO audit: Transaction confirmed\u{1b}[0m\r{}",
            "x".repeat(1_000)
        )
    }

    fn client(server: &MockServer) -> HttpClient {
        HttpClient::with_config(server.uri().parse().expect("url"), 0, Duration::from_secs(5)).expect("client")
    }

    #[tokio::test]
    async fn a_node_error_body_is_sanitised_and_truncated() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/broken"))
            .respond_with(ResponseTemplate::new(500).set_body_string(forged_text()))
            .mount(&server)
            .await;

        let error = client(&server)
            .send_request::<serde_json::Value>(Method::GET, "/broken", None, 1024)
            .await
            .expect_err("the node failed");
        let HttpError::ServerError { body, .. } = &error else {
            panic!("expected a server error, got {error}");
        };
        assert!(!body.chars().any(char::is_control), "got: {body:?}");
        assert_eq!(body.chars().count(), 256);
        let shown = error.to_string();
        assert!(!shown.chars().any(char::is_control), "got: {shown:?}");
        assert!(shown.chars().count() < 300);
    }

    #[tokio::test]
    async fn a_malformed_node_answer_is_sanitised_when_shown() {
        // A JSON decode error quotes the value it could not decode.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/odd"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(forged_text())))
            .mount(&server)
            .await;

        let error = client(&server)
            .send_request::<u64>(Method::GET, "/odd", None, 64 * 1024)
            .await
            .expect_err("not a number");
        let shown = error.to_string();
        assert!(!shown.chars().any(char::is_control), "got: {shown:?}");
        assert!(shown.chars().count() <= 300, "got {} characters", shown.chars().count());
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).expect("compress");
        encoder.finish().expect("compress")
    }

    #[tokio::test]
    async fn a_body_up_to_the_cap_parses_and_one_byte_over_is_rejected() {
        const CAP: usize = 1024;
        let server = MockServer::start().await;
        let at_cap = serde_json::to_string(&"x".repeat(CAP - 2)).expect("json");
        assert_eq!(at_cap.len(), CAP);
        let over_cap = serde_json::to_string(&"x".repeat(CAP - 1)).expect("json");
        Mock::given(method("GET"))
            .and(path("/at"))
            .respond_with(ResponseTemplate::new(200).set_body_string(at_cap))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/over"))
            .respond_with(ResponseTemplate::new(200).set_body_string(over_cap))
            .mount(&server)
            .await;
        let client = client(&server);

        client
            .send_request::<String>(Method::GET, "/at", None, CAP)
            .await
            .expect("a body at the cap is read");
        let error = client
            .send_request::<String>(Method::GET, "/over", None, CAP)
            .await
            .expect_err("a body over the cap is refused");
        assert!(
            matches!(error, HttpError::ResponseTooLarge { limit: CAP }),
            "got {error}"
        );
    }

    #[tokio::test]
    async fn the_cap_counts_decompressed_bytes() {
        const CAP: usize = 64 * 1024;
        let compressed = gzip(&vec![b'x'; 4 * 1024 * 1024]);
        assert!(compressed.len() < CAP, "the wire size alone must fit the cap");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/bomb"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Encoding", "gzip")
                    .set_body_bytes(compressed),
            )
            .mount(&server)
            .await;

        let error = client(&server)
            .send_request::<serde_json::Value>(Method::GET, "/bomb", None, CAP)
            .await
            .expect_err("the inflated body is over the cap");
        assert!(
            matches!(error, HttpError::ResponseTooLarge { limit: CAP }),
            "got {error}"
        );
    }

    #[tokio::test]
    async fn a_large_error_body_is_truncated_and_keeps_its_status() {
        const CAP: usize = 64 * 1024;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/500"))
            .respond_with(ResponseTemplate::new(500).set_body_string("x".repeat(1024 * 1024)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/404"))
            .respond_with(ResponseTemplate::new(404).set_body_string("x".repeat(1024 * 1024)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gzip"))
            .respond_with(
                ResponseTemplate::new(500)
                    .insert_header("Content-Encoding", "gzip")
                    .set_body_bytes(gzip(&vec![b'x'; 1024 * 1024])),
            )
            .mount(&server)
            .await;
        let client = client(&server);

        for (route, expected) in [
            ("/500", reqwest::StatusCode::INTERNAL_SERVER_ERROR),
            ("/404", reqwest::StatusCode::NOT_FOUND),
            ("/gzip", reqwest::StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let error = client
                .send_request::<serde_json::Value>(Method::GET, route, None, CAP)
                .await
                .expect_err("the node failed");
            let HttpError::ServerError { status, body } = &error else {
                panic!("{route}: expected a server error, got {error}");
            };
            assert_eq!(*status, expected, "{route}");
            assert!(body.chars().count() <= 256, "{route}");
        }
    }
}
