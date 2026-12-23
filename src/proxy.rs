use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Context;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

use crate::config::ProxyConfig;
use crate::protocol::handshake::{Handshake, parse_handshake, parse_login_start};
use crate::protocol::packet::{encode_packet, encode_string, read_packet};
use crate::protocol::varint::encode_varint;
use crate::state::{ServerState, SharedState};
use crate::status::{encode_login_disconnect, encode_login_plugin_request, encode_status_response};

pub async fn handle_connection(stream: TcpStream, state: Arc<SharedState>) {
    if let Err(error) = handle_connection_inner(stream, state).await {
        tracing::debug!("Connection closed: {error:#}");
    }
}

async fn handle_connection_inner(stream: TcpStream, state: Arc<SharedState>) -> anyhow::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    let hello_timeout = Duration::from_secs(state.config.proxy.handshake_timeout_secs);

    let (handshake_packet, handshake_raw) = timeout(hello_timeout, read_packet(&mut reader))
        .await
        .context("timed out reading handshake")??;
    let handshake = parse_handshake(&handshake_packet.data).context("parsing handshake")?;

    let expected = state.config.proxy.server_address.to_lowercase();
    if handshake.server_address.to_lowercase() != expected {
        tracing::warn!(
            got = %handshake.server_address,
            expected = %expected,
            "Unknown server address"
        );
        return Ok(());
    }

    match handshake.next_state {
        1 => handle_ping(&mut reader, &mut writer, &state).await,
        2 => handle_login(reader, writer, handshake, handshake_raw, state).await,
        next_state => anyhow::bail!("Unknown next_state: {next_state}"),
    }
}

async fn handle_ping<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &SharedState,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let hello_timeout = Duration::from_secs(state.config.proxy.handshake_timeout_secs);
    let (status_request, _) = timeout(hello_timeout, read_packet(reader))
        .await
        .context("timed out reading status request")??;
    anyhow::ensure!(
        status_request.id == 0x00,
        "Expected status request packet, got {}",
        status_request.id
    );

    let base_motd = &state.config.status.online_motd;
    let motd = match state.current_state() {
        ServerState::Stopped => base_motd.clone(),
        ServerState::Starting => format!("{base_motd} §7(starting...)"),
        ServerState::Running => base_motd.clone(),
        ServerState::Stopping => format!("{base_motd} §7(stopping...)"),
    };

    let mut effective_status = state.config.status.clone();
    effective_status.protocol_version = state.protocol_version();
    effective_status.version_name = state.version_name().await;
    let response = encode_status_response(&motd, &effective_status, state.player_count() as i32);
    writer.write_all(&response).await?;

    if let Ok((ping, raw)) = read_packet(reader).await {
        anyhow::ensure!(ping.id == 0x01, "Expected ping packet, got {}", ping.id);
        writer.write_all(&raw).await?;
    }

    Ok(())
}

async fn handle_login<R, W>(
    mut reader: R,
    mut writer: W,
    handshake: Handshake,
    handshake_raw: Vec<u8>,
    state: Arc<SharedState>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let hello_timeout = Duration::from_secs(state.config.proxy.handshake_timeout_secs);
    let (login_start_packet, login_raw) = timeout(hello_timeout, read_packet(&mut reader))
        .await
        .context("timed out reading login start")??;
    anyhow::ensure!(
        login_start_packet.id == 0x00,
        "Expected login start packet, got {}",
        login_start_packet.id
    );
    let username = parse_login_start(&login_start_packet.data).context("parsing login start")?;

    tracing::info!(
        username = %username,
        protocol = handshake.protocol_version,
        "Login attempt"
    );
    state.cancel_idle_shutdown().await;
    // Held for the rest of this function, including the call into forward()
    // below — covers "client disconnects mid-boot" and "client disconnects
    // after joining" with the same mechanism (see SessionGuard's doc comment).
    let _session = state.begin_session();

    // Atomic Stopped→Starting: hold the lock while checking and transitioning
    // so concurrent logins don't both spawn docker.start().
    {
        let _guard = state.start_mutex.lock().await;

        // An idle-triggered stop may already be in flight (cancel_idle_shutdown
        // deliberately doesn't abort it — see its doc comment). Forwarding
        // this login into a container that's mid-shutdown would break it, so
        // wait for the stop to resolve (to Stopped, or back to Running if the
        // stop failed) before deciding whether to start.
        if matches!(state.current_state(), ServerState::Stopping) {
            let mut state_rx = state.subscribe();
            while matches!(state.current_state(), ServerState::Stopping) {
                if state_rx.changed().await.is_err() {
                    break;
                }
            }
        }

        if matches!(state.current_state(), ServerState::Stopped) {
            state.set_state(ServerState::Starting);
            let state_clone = state.clone();
            tokio::spawn(async move {
                if let Err(error) = state_clone.docker.start().await {
                    tracing::error!("Failed to start container: {error:#}");
                    state_clone.set_state(ServerState::Stopped);
                }
            });
        }
    }

    if !matches!(state.current_state(), ServerState::Running) {
        wait_for_server(&mut reader, &mut writer, &state).await?;
    }

    forward(reader, writer, handshake_raw, login_raw, state).await
}

/// Intervals used while a login waits for the backend. Only tests override
/// the defaults, to keep them fast.
struct WaitTiming {
    probe_every: Duration,
    probe_timeout: Duration,
    keepalive_every: Duration,
    /// How long to wait for the client to answer outstanding keepalives once
    /// the backend is ready.
    answer_timeout: Duration,
}

impl Default for WaitTiming {
    fn default() -> Self {
        Self {
            probe_every: Duration::from_secs(2),
            probe_timeout: Duration::from_secs(5),
            keepalive_every: Duration::from_secs(10),
            answer_timeout: Duration::from_secs(5),
        }
    }
}

async fn wait_for_server<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &Arc<SharedState>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    wait_for_server_with(reader, writer, state, &WaitTiming::default()).await
}

async fn wait_for_server_with<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &Arc<SharedState>,
    timing: &WaitTiming,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::time::interval;

    let deadline =
        std::time::Instant::now() + Duration::from_secs(state.config.docker.startup_timeout_secs);
    let mut probe_interval = interval(timing.probe_every);
    let mut keepalive_interval = interval(timing.keepalive_every);
    // Fire first keepalive after one period, not immediately
    keepalive_interval.tick().await;
    let mut keepalive_id = 0i32;
    // Keepalives the client hasn't answered yet. Each answer must be consumed
    // here: forwarded to the real server, an answer to a query it never sent
    // gets the login kicked ("Unexpected custom data from client").
    let mut unanswered = 0usize;
    let target = format!("{}:{}", state.config.target.host, state.config.target.port);
    let mut state_rx = state.subscribe();

    // docker.start() runs in a separately spawned task and may already have
    // failed (set_state(Stopped)) before this task reaches subscribe() above
    // — watch::Receiver::changed() only fires on transitions *after*
    // subscribing, so a failure that already happened would otherwise never
    // wake the select loop below and this would wait out the full deadline.
    // Check the snapshot captured at subscribe time before entering the loop.
    if matches!(*state_rx.borrow_and_update(), ServerState::Stopped) {
        let _ = writer
            .write_all(&encode_login_disconnect(
                "Server failed to start. Contact admin.",
            ))
            .await;
        anyhow::bail!("Server start failed");
    }

    loop {
        if std::time::Instant::now() >= deadline {
            let _ = writer
                .write_all(&encode_login_disconnect(
                    "Server failed to start. Contact admin.",
                ))
                .await;
            anyhow::bail!("Startup timeout");
        }

        tokio::select! {
            _ = probe_interval.tick() => {
                // An open port isn't readiness: the server binds it seconds
                // before it serves anything, and a login forwarded into that
                // window is dropped without a word. Wait for a status reply.
                if let Ok(Some((protocol, version))) =
                    timeout(timing.probe_timeout, probe_server_version(&target)).await
                {
                    state.update_version_info(protocol, version).await;
                    state.set_state(ServerState::Running);
                    tracing::info!("Server is up, forwarding connection");
                    break;
                }
            }
            _ = keepalive_interval.tick() => {
                let packet = encode_login_plugin_request(keepalive_id, "redoxide:keepalive");
                writer.write_all(&packet).await?;
                tracing::trace!(id = keepalive_id, "Sent keepalive");
                keepalive_id += 1;
                unanswered += 1;
            }
            changed = state_rx.changed() => {
                match changed {
                    Ok(()) => {
                        // Clone out of the borrow before awaiting below — a
                        // held `watch::Ref` isn't `Send` across an `.await`.
                        let current = state_rx.borrow().clone();
                        match current {
                            ServerState::Running => break,
                            ServerState::Stopped => {
                                let _ = writer
                                    .write_all(&encode_login_disconnect(
                                        "Server failed to start. Contact admin.",
                                    ))
                                    .await;
                                anyhow::bail!("Server start failed");
                            }
                            // Not expected while this login already forced
                            // Starting via the start_mutex-guarded block
                            // above, but exhaustive match requires handling
                            // it: treat like Starting, keep waiting.
                            ServerState::Starting | ServerState::Stopping => {}
                        }
                    }
                    Err(_) => anyhow::bail!("State channel closed"),
                }
            }
            // Drain Login Plugin Responses (and any other client packets) so they
            // don't accumulate and get forwarded to the real server after the wait.
            result = read_packet(reader) => {
                match result {
                    Ok((pkt, _)) => {
                        if pkt.id == LOGIN_PLUGIN_RESPONSE {
                            unanswered = unanswered.saturating_sub(1);
                        }
                        tracing::trace!(id = pkt.id, "Discarded client packet during wait");
                    }
                    Err(_) => anyhow::bail!("Client disconnected while waiting for server"),
                }
            }
        }
    }

    // A keepalive sent just before the backend came up is still in flight:
    // consume its answer here so forward() starts the client stream cleanly.
    // A client that never answers is dropped rather than forwarded: a late
    // answer would reach the server and get the login kicked anyway.
    while unanswered > 0 {
        let (pkt, _) = timeout(timing.answer_timeout, read_packet(reader))
            .await
            .context("timed out waiting for keepalive answer")?
            .context("client disconnected while answering keepalive")?;
        if pkt.id == LOGIN_PLUGIN_RESPONSE {
            unanswered -= 1;
        }
        tracing::trace!(id = pkt.id, "Discarded client packet before forwarding");
    }

    Ok(())
}

/// Serverbound Login Plugin Response (answer to redoxide's keepalive query).
const LOGIN_PLUGIN_RESPONSE: i32 = 0x02;

async fn forward<R, W>(
    mut client_reader: R,
    mut client_writer: W,
    handshake_raw: Vec<u8>,
    login_raw: Vec<u8>,
    state: Arc<SharedState>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let target = format!("{}:{}", state.config.target.host, state.config.target.port);
    let server_stream = TcpStream::connect(&target)
        .await
        .context("connecting to target server")?;
    let (mut server_reader, mut server_writer) = server_stream.into_split();

    server_writer.write_all(&handshake_raw).await?;
    server_writer.write_all(&login_raw).await?;

    tracing::info!(players = state.player_count(), "Player joined");

    // Run both copy directions concurrently. When either side closes (client
    // disconnects or server kicks the player), shut down both halves cleanly so
    // each peer receives a proper EOF rather than an abrupt RST.
    let result = tokio::try_join!(
        async {
            tokio::io::copy(&mut client_reader, &mut server_writer).await?;
            server_writer.shutdown().await
        },
        async {
            tokio::io::copy(&mut server_reader, &mut client_writer).await?;
            client_writer.shutdown().await
        },
    );

    result?;
    Ok(())
}

/// Connect to the real server, send a status ping, and extract protocol version + version name.
pub async fn probe_server_version(target: &str) -> Option<(i32, String)> {
    let host = target.split(':').next().unwrap_or("localhost");
    let port: u16 = target
        .split(':')
        .nth(1)
        .and_then(|p| p.parse().ok())
        .unwrap_or(25565);
    match probe_status(target, host, port, Duration::from_secs(8)).await {
        Ok(version) => Some(version),
        Err(e) => {
            tracing::debug!("Version probe failed: {e:#}");
            None
        }
    }
}

/// Container health probe: ask the running proxy for its own status. The proxy
/// answers a status ping itself, so this never wakes the Minecraft server.
pub async fn healthcheck(config: &ProxyConfig) -> anyhow::Result<()> {
    let mut addr: SocketAddr = config
        .bind
        .parse()
        .with_context(|| format!("parsing proxy.bind {:?}", config.bind))?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    probe_status(
        &addr.to_string(),
        &config.server_address,
        addr.port(),
        Duration::from_secs(3),
    )
    .await?;
    Ok(())
}

/// Status-ping `target`, naming `host`:`port` in the handshake.
async fn probe_status(
    target: &str,
    host: &str,
    port: u16,
    max_wait: Duration,
) -> anyhow::Result<(i32, String)> {
    timeout(max_wait, async {
        let mut stream = TcpStream::connect(target).await?;

        let mut hs_data = Vec::new();
        hs_data.extend_from_slice(&encode_varint(0));
        hs_data.extend_from_slice(&encode_string(host));
        hs_data.extend_from_slice(&port.to_be_bytes());
        hs_data.extend_from_slice(&encode_varint(1));
        stream.write_all(&encode_packet(0x00, &hs_data)).await?;
        stream.write_all(&encode_packet(0x00, &[])).await?;

        // Read the status response packet using our proper framing
        let (pkt, _) = read_packet(&mut stream).await?;
        anyhow::ensure!(pkt.id == 0x00, "unexpected packet id {}", pkt.id);

        // Packet data is a Minecraft String (varint length + UTF-8)
        let mut cursor = std::io::Cursor::new(&pkt.data);
        let json_len = crate::protocol::varint::read_varint_sync(&mut cursor)? as usize;
        let json_start = cursor.position() as usize;
        let json_bytes = pkt
            .data
            .get(json_start..json_start + json_len)
            .context("json out of bounds")?;
        let json: serde_json::Value = serde_json::from_slice(json_bytes)?;

        let protocol = json["version"]["protocol"]
            .as_i64()
            .context("no protocol")? as i32;
        let version = json["version"]["name"]
            .as_str()
            .context("no version")?
            .to_string();
        anyhow::Ok((protocol, version))
    })
    .await
    .context("status probe timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, DockerConfig, ProxyConfig, StatusConfig, TargetConfig};
    use crate::docker::DockerClient;
    use tokio::net::TcpListener;

    fn test_config(startup_timeout_secs: u64) -> Config {
        Config {
            proxy: ProxyConfig {
                bind: "0.0.0.0:0".to_string(),
                server_address: "test".to_string(),
                handshake_timeout_secs: 10,
            },
            target: TargetConfig {
                host: "127.0.0.1".to_string(),
                port: 0,
            },
            docker: DockerConfig {
                container_name: "redoxide-test-nonexistent-container".to_string(),
                startup_timeout_secs,
                idle_shutdown_secs: 0,
            },
            status: StatusConfig {
                protocol_version: 0,
                max_players: 20,
                online_motd: "test".to_string(),
                version_name: "test".to_string(),
                server_properties: None,
            },
            rcon: None,
        }
    }

    fn test_state(startup_timeout_secs: u64) -> Arc<SharedState> {
        let docker = DockerClient::new("redoxide-test-nonexistent-container".to_string()).unwrap();
        SharedState::new(test_config(startup_timeout_secs), docker)
    }

    #[tokio::test]
    async fn healthcheck_passes_on_a_live_proxy_without_waking_the_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut proxy = test_config(1).proxy;
        // Unspecified bind, as shipped in config.example.toml.
        proxy.bind = format!("0.0.0.0:{}", listener.local_addr().unwrap().port());
        let state = test_state(1);
        let shared = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, shared).await;
        });

        healthcheck(&proxy).await.unwrap();
        assert!(matches!(state.current_state(), ServerState::Stopped));

        server.await.unwrap();
        assert!(
            healthcheck(&proxy).await.is_err(),
            "nothing listens any more"
        );
    }

    #[tokio::test]
    async fn test_wait_for_server_bails_immediately_when_state_goes_stopped() {
        // Long startup_timeout_secs — if the fix regresses, this test would
        // hang for the full timeout instead of returning promptly.
        let state = test_state(120);
        state.set_state(ServerState::Starting);

        let (mut client_side, server_side) = tokio::io::duplex(4096);
        let (mut server_reader, mut server_writer) = tokio::io::split(server_side);

        // Simulate the spawned docker.start() task failing shortly after boot begins.
        let state_for_failure = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            state_for_failure.set_state(ServerState::Stopped);
        });

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            wait_for_server(&mut server_reader, &mut server_writer, &state),
        )
        .await
        .expect("wait_for_server must return well before the 120s startup timeout");

        assert!(
            result.is_err(),
            "wait_for_server must fail when the server start fails"
        );

        // A disconnect packet should have been written to the client side.
        let mut buf = [0u8; 1];
        let read_result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::io::AsyncReadExt::read(&mut client_side, &mut buf),
        )
        .await;
        assert!(
            matches!(read_result, Ok(Ok(n)) if n > 0),
            "client should receive a disconnect packet, not silence"
        );
    }

    #[tokio::test]
    async fn test_wait_for_server_bails_immediately_when_already_stopped_before_subscribe() {
        // Regression test for the subscribe-timing race: docker.start() runs
        // in a separately spawned task and can fail (set_state(Stopped))
        // before this function ever calls state.subscribe(). Unlike
        // test_wait_for_server_bails_immediately_when_state_goes_stopped
        // above (which flips state *after* wait_for_server has started and
        // subscribed), this sets Stopped up front — watch::Receiver::changed()
        // never fires for a transition that already happened before
        // subscribing, so this only passes if wait_for_server checks the
        // initial snapshot instead of relying solely on the select loop.
        let state = test_state(120);
        state.set_state(ServerState::Stopped);

        let (mut client_side, server_side) = tokio::io::duplex(4096);
        let (mut server_reader, mut server_writer) = tokio::io::split(server_side);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            wait_for_server(&mut server_reader, &mut server_writer, &state),
        )
        .await
        .expect("must bail immediately, not wait for a state change that will never come");

        assert!(result.is_err());

        let mut buf = [0u8; 1];
        let read_result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            tokio::io::AsyncReadExt::read(&mut client_side, &mut buf),
        )
        .await;
        assert!(
            matches!(read_result, Ok(Ok(n)) if n > 0),
            "client should receive a disconnect packet"
        );
    }

    /// Backend whose port accepts connections at once but only answers status
    /// pings from `serving_after` on, like a server still loading its world.
    async fn spawn_slow_backend(serving_after: Duration) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving_at = std::time::Instant::now() + serving_after;
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                if std::time::Instant::now() < serving_at {
                    drop(socket);
                    continue;
                }
                tokio::spawn(async move {
                    read_packet(&mut socket).await.unwrap();
                    read_packet(&mut socket).await.unwrap();
                    let status = StatusConfig {
                        protocol_version: 777,
                        max_players: 20,
                        online_motd: "test".to_string(),
                        version_name: "26.3".to_string(),
                        server_properties: None,
                    };
                    socket
                        .write_all(&encode_status_response("test", &status, 0))
                        .await
                        .unwrap();
                });
            }
        });
        addr
    }

    fn state_for_backend(addr: std::net::SocketAddr) -> Arc<SharedState> {
        let mut config = test_config(120);
        config.target.host = addr.ip().to_string();
        config.target.port = addr.port();
        let docker = DockerClient::new("redoxide-test-nonexistent-container".to_string()).unwrap();
        let state = SharedState::new(config, docker);
        state.set_state(ServerState::Starting);
        state
    }

    fn fast_timing() -> WaitTiming {
        WaitTiming {
            probe_every: Duration::from_millis(50),
            probe_timeout: Duration::from_millis(500),
            keepalive_every: Duration::from_millis(100),
            answer_timeout: Duration::from_secs(2),
        }
    }

    #[tokio::test]
    async fn test_wait_for_server_needs_a_status_reply_not_just_an_open_port() {
        let addr = spawn_slow_backend(Duration::from_millis(300)).await;
        let state = state_for_backend(addr);

        let (_client_side, server_side) = tokio::io::duplex(4096);
        let (mut server_reader, mut server_writer) = tokio::io::split(server_side);

        // No keepalives: this client never answers them.
        let timing = WaitTiming {
            keepalive_every: Duration::from_secs(60),
            ..fast_timing()
        };
        let started = std::time::Instant::now();
        wait_for_server_with(&mut server_reader, &mut server_writer, &state, &timing)
            .await
            .unwrap();

        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "returned after {:?}, before the backend served status",
            started.elapsed()
        );
        assert_eq!(state.protocol_version(), 777);
        assert_eq!(state.version_name().await, "26.3");
    }

    #[tokio::test]
    async fn test_wait_for_server_consumes_keepalive_answers_still_in_flight() {
        // Keepalive goes out at 100ms, the backend serves from 150ms, and the
        // client answers 200ms after each query. Readiness is seen while the
        // answer is still in flight; returning then would hand the answer to
        // forward(), and the real server kicks a login that sends one.
        let addr = spawn_slow_backend(Duration::from_millis(150)).await;
        let state = state_for_backend(addr);

        let (client_side, server_side) = tokio::io::duplex(4096);
        let (mut server_reader, mut server_writer) = tokio::io::split(server_side);
        let (mut client_reader, mut client_writer) = tokio::io::split(client_side);

        tokio::spawn(async move {
            while let Ok((query, _)) = read_packet(&mut client_reader).await {
                assert_eq!(query.id, 0x04);
                let message_id = crate::protocol::varint::read_varint_sync(
                    &mut std::io::Cursor::new(&query.data),
                )
                .unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                let mut answer = encode_varint(message_id);
                answer.push(0); // not understood, no payload
                if client_writer
                    .write_all(&encode_packet(LOGIN_PLUGIN_RESPONSE, &answer))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        wait_for_server_with(
            &mut server_reader,
            &mut server_writer,
            &state,
            &fast_timing(),
        )
        .await
        .unwrap();

        let mut leftover = [0u8; 1];
        let read = tokio::time::timeout(
            Duration::from_millis(400),
            tokio::io::AsyncReadExt::read(&mut server_reader, &mut leftover),
        )
        .await;
        assert!(
            read.is_err(),
            "a keepalive answer was left for forward() to pass to the server"
        );
    }

    #[tokio::test]
    async fn test_abandoned_session_schedules_idle_shutdown() {
        // idle_shutdown_secs = 0 so the scheduled timer resolves almost
        // immediately once armed, letting the test observe it without a
        // real sleep.
        let state = test_state(120);
        state.set_state(ServerState::Starting);

        {
            // Simulates handle_login's `let _session = state.begin_session();`
            // followed by the client disconnecting before forward() is ever
            // reached (wait_for_server returning Err, or any other early exit).
            let _session = state.begin_session();
            assert_eq!(state.player_count(), 1);
        }
        // Guard dropped without ever calling forward()/add_player() again —
        // this is the exact "abandoned during boot" scenario from finding #2.

        tokio::task::yield_now().await;
        assert_eq!(
            state.player_count(),
            0,
            "player count must drop even though forward() was never reached"
        );

        // Give the spawned schedule_idle_shutdown + its 0s sleep a moment to run.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            state.idle_timer.lock().await.is_some(),
            "an idle shutdown must have been scheduled for the abandoned session"
        );
    }

    #[tokio::test]
    async fn test_real_backend_forward_still_works_end_to_end() {
        // Sanity check that the raw-forwarding change (Task 2) and the
        // session-guard change (Task 3) didn't break the happy path: spin up
        // a fake backend that echoes whatever it receives, then confirm
        // forward() relays the handshake+login bytes to it and streams the
        // response back to the client. Drive it with an in-memory duplex
        // whose other end this test controls directly.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut buf)
                .await
                .unwrap();
            tokio::io::AsyncWriteExt::write_all(&mut socket, &buf)
                .await
                .unwrap();
        });

        let mut state_config = test_config(120);
        state_config.target.host = backend_addr.ip().to_string();
        state_config.target.port = backend_addr.port();
        let docker = DockerClient::new("redoxide-test-nonexistent-container".to_string()).unwrap();
        let state = SharedState::new(state_config, docker);

        let (client_conn, mut test_harness) = tokio::io::duplex(4096);
        let (client_reader, client_writer) = tokio::io::split(client_conn);

        let forward_handle = tokio::spawn(forward(
            client_reader,
            client_writer,
            b"hello".to_vec(),
            b"world".to_vec(),
            state,
        ));

        let mut echoed = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut test_harness, &mut echoed)
            .await
            .unwrap();
        assert_eq!(&echoed, b"hello");

        drop(test_harness);
        let _ = forward_handle.await.unwrap();
    }
}
