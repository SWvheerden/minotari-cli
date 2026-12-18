use hmac::{Hmac, Mac};
use reqwest::Client;
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const HTTP_TIMEOUT: u64 = 20;
/// Most bytes of a 4xx body read, counted after decompression. The preview keeps 200
/// characters, which never need more than this.
const MAX_WEBHOOK_ERROR_BODY_BYTES: usize = 4 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Result of a delivery attempt
#[derive(Debug)]
pub enum DeliveryResult {
    Success,
    /// 5xx errors or network issues (should retry)
    RetryableFailure(String),
    /// 4xx errors or signing issues (should stop)
    PermanentFailure(String),
}

pub struct WebhookSender {
    client: Client,
}

impl Default for WebhookSender {
    fn default() -> Self {
        Self::new()
    }
}

impl WebhookSender {
    pub fn new() -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(HTTP_TIMEOUT))
            .user_agent("minotari-wallet/1.0")
            // Never follow redirects. reqwest replays the request — method, body and
            // all headers, including `X-Minotari-Signature` — at whatever `Location`
            // the endpoint names. That turns the configured webhook URL into an
            // open request forwarder running inside the daemon's own network
            // namespace: a 302 to `http://127.0.0.1:9000/accounts/default/burn`, to a
            // cloud metadata endpoint, or to anything else only this host can reach,
            // and the valid signature header travels with it. The operator picked one
            // destination; deliver to that destination or fail.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Failed to build HTTP client");

        Self { client }
    }

    /// Sends a signed webhook payload to the target URL.
    pub async fn send(&self, url: &str, secret: &str, payload: &str) -> DeliveryResult {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(0))
            .as_secs();

        // Generate Signature (HMAC-SHA256)
        // Format: t=TIMESTAMP,v1=SIGNATURE
        let signature = match self.sign_payload(secret, now, payload) {
            Ok(s) => s,
            Err(e) => return DeliveryResult::PermanentFailure(format!("Signing error: {}", e)),
        };

        let request = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Minotari-Signature", signature)
            .header("X-Minotari-Timestamp", now.to_string())
            .body(payload.to_string());

        match request.send().await {
            Ok(response) => {
                let status = response.status();
                if status.is_success() {
                    DeliveryResult::Success
                } else if status.is_redirection() {
                    // Redirects are not followed (see `new`). Retrying cannot change
                    // the answer, so fail permanently and say why.
                    DeliveryResult::PermanentFailure(format!(
                        "Endpoint responded with redirect {}; webhooks are delivered only to the configured URL",
                        status
                    ))
                } else if status.is_client_error() {
                    // 400-499: The receiver rejected us
                    let body = read_error_preview(response).await.chars().take(200).collect::<String>();
                    DeliveryResult::PermanentFailure(format!("Client Error {}: {}", status, body))
                } else {
                    // 500-599: Server error
                    DeliveryResult::RetryableFailure(format!("Server Error {}", status))
                }
            },
            Err(e) => {
                // Network timeout, DNS error, connection refused
                DeliveryResult::RetryableFailure(format!("Network Error: {}", e))
            },
        }
    }

    /// Generates the HMAC-SHA256 signature.
    fn sign_payload(&self, secret: &str, timestamp: u64, payload: &str) -> Result<String, String> {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| "Invalid key length".to_string())?;

        let to_sign = format!("{}.{}", timestamp, payload);
        mac.update(to_sign.as_bytes());

        let result = mac.finalize();
        let code_bytes = result.into_bytes();
        let sig_hex = hex::encode(code_bytes);

        Ok(format!("t={},v1={}", timestamp, sig_hex))
    }
}

/// Reads at most [`MAX_WEBHOOK_ERROR_BODY_BYTES`] of the body; a read error keeps what was read.
async fn read_error_preview(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_WEBHOOK_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(MAX_WEBHOOK_ERROR_BODY_BYTES);
    String::from_utf8_lossy(&body).into_owned()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    type HmacSha256 = Hmac<Sha256>;

    #[tokio::test]
    async fn test_send_webhook_success_with_valid_signature() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/webhook"))
            .and(header("Content-Type", "application/json"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let sender = WebhookSender::new();
        let secret = "my_super_secret_key";
        let payload = r#"{"event":"test"}"#;
        let target_url = format!("{}/webhook", mock_server.uri());

        let result = sender.send(&target_url, secret, payload).await;

        assert!(matches!(result, DeliveryResult::Success));

        let requests = mock_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];

        let sig_header = request.headers.get("X-Minotari-Signature").unwrap().to_str().unwrap();
        let ts_header = request.headers.get("X-Minotari-Timestamp").unwrap().to_str().unwrap();

        // Verify Signature format: t=TIMESTAMP,v1=SIGNATURE
        let parts: Vec<&str> = sig_header.split(',').collect();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].starts_with("t="));
        assert!(parts[1].starts_with("v1="));

        let timestamp = &parts[0][2..];
        let signature_hex = &parts[1][3..];

        // Ensure timestamp in header matches the one in the signature
        assert_eq!(timestamp, ts_header);

        // Cryptographic Verification
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        let to_sign = format!("{}.{}", timestamp, payload);
        mac.update(to_sign.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());

        assert_eq!(signature_hex, expected_sig, "HMAC signature mismatch!");
    }

    #[tokio::test]
    async fn test_send_webhook_retryable_failure() {
        let mock_server = MockServer::start().await;

        // Return 500 Internal Server Error
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;

        let sender = WebhookSender::new();
        let result = sender.send(&mock_server.uri(), "secret", "{}").await;

        // Should be Retryable
        assert!(matches!(result, DeliveryResult::RetryableFailure(_)));
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed_and_is_not_retried() {
        // reqwest replays a redirected request in full — method, body and every
        // header, including the valid `X-Minotari-Signature`. Following one would let
        // whoever controls the webhook endpoint aim a signed request at anything the
        // daemon can reach, its own unauthenticated API included.
        let redirect_target = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&redirect_target)
            .await;

        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", &*format!("{}/", redirect_target.uri())))
            .mount(&mock_server)
            .await;

        let sender = WebhookSender::new();
        let result = sender.send(&mock_server.uri(), "secret", "{}").await;

        assert!(
            matches!(result, DeliveryResult::PermanentFailure(_)),
            "a redirect must fail permanently, got: {result:?}"
        );
        assert!(
            redirect_target.received_requests().await.unwrap().is_empty(),
            "the signed request must never reach the redirect target"
        );
    }

    #[tokio::test]
    async fn test_send_webhook_permanent_failure() {
        let mock_server = MockServer::start().await;

        // Return 400 Bad Request
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&mock_server)
            .await;

        let sender = WebhookSender::new();
        let result = sender.send(&mock_server.uri(), "secret", "{}").await;

        // Should be Permanent
        assert!(matches!(result, DeliveryResult::PermanentFailure(_)));
    }

    fn client_error_body(result: &DeliveryResult) -> &str {
        let DeliveryResult::PermanentFailure(text) = result else {
            panic!("expected a permanent failure, got: {result:?}");
        };
        text.strip_prefix("Client Error 400 Bad Request: ")
            .expect("client error text")
    }

    #[tokio::test]
    async fn a_large_client_error_body_is_cut_to_200_characters() {
        use std::io::Write;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gzip.write_all(&vec![b'x'; 1024 * 1024]).unwrap();
        let gzip = gzip.finish().unwrap();

        let plain = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string("x".repeat(1024 * 1024)))
            .mount(&plain)
            .await;
        let inflating = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(400)
                    .insert_header("Content-Encoding", "gzip")
                    .set_body_bytes(gzip),
            )
            .mount(&inflating)
            .await;

        let sender = WebhookSender::new();
        for server in [&plain, &inflating] {
            let result = sender.send(&server.uri(), "secret", "{}").await;
            assert_eq!(client_error_body(&result), "x".repeat(200));
        }
    }

    #[tokio::test]
    async fn a_client_error_body_is_not_read_to_the_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The body never ends: reading all of it would wait for the 20 s request timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _unused = socket.read(&mut request).await.unwrap();
            let chunk = "x".repeat(8 * 1024);
            let head = "HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n";
            let chunk = format!("{:x}\r\n{chunk}\r\n", chunk.len());
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(chunk.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let sender = WebhookSender::new();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            sender.send(&format!("http://{address}/"), "secret", "{}"),
        )
        .await
        .expect("the preview stops reading once it has enough");
        assert_eq!(client_error_body(&result), "x".repeat(200));
    }
}
