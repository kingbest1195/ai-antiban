use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::responses::{is_absolute_http_target, send_gateway_info};
use super::{FIRST_REQUEST_TIMEOUT_SECS, ProxyServer, cancel, preflight_page, responses};

impl ProxyServer {
    /// Runs the proxy accept loop in the background.
    pub async fn run(self: Arc<Self>) {
        // Move TcpListener out so stopping the accept loop drops the listening socket immediately
        // even while active handle_connection tasks still hold Arc<ProxyServer>.
        let Some(listener) = self
            .listener
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        let mut stop_rx = self.alias_stop_rx.clone();
        loop {
            let accept_res = tokio::select! {
                res = listener.accept() => res,
                _ = cancel::wait_optional_stop(&mut stop_rx) => return,
            };
            match accept_res {
                Ok((stream, client_addr)) => {
                    let permit = match Arc::clone(&self.conn_limiter).try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            eprintln!(
                                "Proxy connection limit reached, returning 503 to {client_addr}"
                            );
                            tokio::spawn(async move {
                                let mut stream = stream;
                                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                    let mut discard = [0u8; 1024];
                                    let _ = stream.try_read(&mut discard);
                                    let _ = responses::send_status(
                                        &mut stream,
                                        "503 Service Unavailable",
                                        "Превышен лимит одновременных подключений шлюза Заставы.",
                                    )
                                    .await;
                                    let _ = stream.try_read(&mut discard);
                                    let _ = stream.shutdown().await;
                                })
                                .await;
                            });
                            continue;
                        }
                    };
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(err) = server.handle_connection(stream, client_addr).await {
                            eprintln!("Proxy connection error from {client_addr}: {err}");
                        }
                    });
                }
                Err(e) => {
                    eprintln!("Proxy accept error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    async fn handle_connection(
        &self,
        mut client: TcpStream,
        client_addr: SocketAddr,
    ) -> Result<(), std::io::Error> {
        let mut buffer = [0u8; 4096];
        let bytes_read = match tokio::time::timeout(
            Duration::from_secs(FIRST_REQUEST_TIMEOUT_SECS),
            client.read(&mut buffer),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => return Ok(()), // idle / slow client: drop silently
        };
        if bytes_read == 0 {
            return Ok(());
        }

        let request_str = String::from_utf8_lossy(&buffer[..bytes_read]);
        let mut lines = request_str.lines();
        let request_line = match lines.next() {
            Some(l) => l,
            None => return Ok(()),
        };

        let user_agent = lines
            .find(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
            .and_then(|line| line.split_once(':').map(|(_, v)| v.trim().to_string()));

        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        if let Some(res) = preflight_page::maybe_handle(
            self,
            &mut client,
            client_addr,
            method,
            target,
            &request_str,
        )
        .await
        {
            return res;
        }

        // 1. Route GET /proxy.pac or /pac.js (supports relative "/proxy.pac" or full "http://127.0.0.1:8899/proxy.pac").
        // An absolute URI counts only when it points at the gateway itself: a request for some
        // other site's /proxy.pac is plain HTTP to forward.
        if method == "GET" && self.is_pac_target(target) {
            self.coverage.record_incoming(
                client_addr.port(),
                user_agent,
                crate::proxy::coverage::TrafficKind::PacFetch,
            );
            return self.handle_pac_request(&mut client).await;
        }

        // 2. Route CONNECT <host>:<port>
        if method == "CONNECT" {
            return self
                .handle_connect_request(&mut client, target, client_addr.port(), user_agent)
                .await;
        }

        // 3. Absolute-form request (`GET http://host/path`): plain HTTP through the gateway.
        if is_absolute_http_target(target) {
            return self
                .handle_plain_http(&mut client, &buffer[..bytes_read], client_addr.port())
                .await;
        }

        // 4. Generic HTTP health / info response: only for requests to the gateway itself
        // (origin-form `GET /` and the like).
        send_gateway_info(&mut client).await
    }
}
