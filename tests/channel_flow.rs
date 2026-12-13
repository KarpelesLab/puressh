//! Deterministic channel ordering tests. A memory transport runs the server
//! driver synchronously, so the peer controls exactly which packets arrive
//! before a window adjustment or a transport EOF.

#![cfg(all(feature = "client", feature = "server"))]

use puressh::auth::{AuthAttempt, AuthDecision, Authenticator, ServerAuth, ServerStep};
use puressh::client::{Client, Config, Transport};
use puressh::driver::{Event, ServerDriver};
use puressh::hazmat::channel::{
    ChannelEvent, ChannelRequest, ConnectionState, SSH_EXTENDED_DATA_STDERR,
};
use puressh::hostkey::Ed25519HostKey;
use puressh::server::{CommandHandler, Config as ServerConfig, ExecResult, SessionEnv};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Fixture;

impl Authenticator for Fixture {
    fn evaluate(&mut self, attempt: AuthAttempt) -> AuthDecision {
        match attempt {
            AuthAttempt::Password { user, password, .. }
                if user == "fixture" && password == "demo" =>
            {
                AuthDecision::Accept
            }
            _ => AuthDecision::Reject,
        }
    }
}

impl CommandHandler for Fixture {
    fn handle(&self, _: &str, _: &SessionEnv, _: &str) -> ExecResult {
        unreachable!("the test peer handles commands directly")
    }
}

struct Peer {
    driver: ServerDriver,
    auth: Option<ServerAuth>,
    conn: ConnectionState,
    buf: VecDeque<u8>,
    half_close: bool,
    disconnect: bool,
    closed: bool,
    #[cfg(feature = "mio")]
    probes: usize,
}

impl Peer {
    fn new() -> Self {
        let cfg = ServerConfig::new(
            vec![Box::new(Ed25519HostKey::from_seed([123; 32]))],
            Arc::new(|| Box::new(Fixture) as Box<dyn Authenticator>),
            vec!["password"],
            Arc::new(Fixture),
        );
        let mut driver = ServerDriver::new(Arc::new(cfg));
        driver.start(Instant::now()).unwrap();
        let mut conn = ConnectionState::new();
        conn.default_window = 4;
        Self {
            driver,
            auth: None,
            conn,
            buf: VecDeque::new(),
            half_close: false,
            disconnect: false,
            closed: false,
            #[cfg(feature = "mio")]
            probes: 0,
        }
    }

    fn reply(&mut self, packet: Vec<u8>) {
        self.driver.enqueue_payload(&packet).unwrap();
    }

    fn finish_output(&mut self, channel: u32) {
        let status = self
            .conn
            .send_request(channel, ChannelRequest::ExitStatus { code: 7 }, false)
            .unwrap();
        self.reply(status);
        let eof = self.conn.send_eof(channel).unwrap();
        self.reply(eof);
    }

    fn finish(&mut self, channel: u32) {
        if !self.conn.channel(channel).unwrap().local_eof {
            self.finish_output(channel);
        }
        let close = self.conn.send_close(channel).unwrap();
        self.reply(close);
        self.closed = true;
    }

    fn dispatch(&mut self, event: ChannelEvent) {
        match event {
            ChannelEvent::OpenRequest { channel, .. } => {
                let reply = self.conn.accept_open(channel).unwrap();
                self.reply(reply);
            }
            ChannelEvent::Request {
                channel,
                request,
                want_reply,
                ..
            } => {
                if want_reply {
                    let reply = self.conn.send_request_success(channel).unwrap();
                    self.reply(reply);
                }
                if matches!(request, ChannelRequest::Exec { command, .. } if command == "instant") {
                    let (out, _) = self.conn.send_data(channel, b"final output").unwrap();
                    self.reply(out);
                    self.finish(channel);
                }
            }
            ChannelEvent::Data { channel, data } => {
                assert!(!data.is_empty(), "client wrote without window credit");
                if !self.conn.channel(channel).unwrap().local_eof {
                    let (out, _) = self.conn.send_data(channel, &data).unwrap();
                    self.reply(out);
                    let (err, _) = self
                        .conn
                        .send_extended_data(channel, SSH_EXTENDED_DATA_STDERR, b"!")
                        .unwrap();
                    self.reply(err);
                    if self.half_close {
                        self.finish_output(channel);
                    }
                }
                // Echo *before* granting credit to send the next chunk.
                if let Some(p) = self
                    .conn
                    .replenish_window(channel, data.len() as u32)
                    .unwrap()
                {
                    self.reply(p);
                }
            }
            ChannelEvent::Eof { channel } if !self.closed => self.finish(channel),
            #[cfg(feature = "mio")]
            ChannelEvent::GlobalRequest {
                request: puressh::hazmat::channel::GlobalRequest::Keepalive,
                want_reply: true,
            } => self.probes += 1,
            _ => {}
        }
    }
}

impl Write for Peer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        assert!(
            !(self.closed && self.disconnect),
            "write after transport EOF"
        );
        self.driver.handle_input(buf, Instant::now()).unwrap();
        while let Some(event) = self.driver.poll_event() {
            match event {
                Event::HandshakeComplete => {
                    self.auth = Some(ServerAuth::new(
                        self.driver.session_id().to_vec(),
                        vec!["password"],
                        Box::new(Fixture),
                    ))
                }
                Event::AppData(p) => {
                    if let Some(auth) = &mut self.auth {
                        match auth.on_packet(&p).unwrap() {
                            ServerStep::Send(p) => self.reply(p),
                            ServerStep::Authenticated { payload, .. } => {
                                self.reply(payload);
                                self.driver.notify_auth_success();
                                self.auth = None;
                            }
                            _ => panic!("authentication failed"),
                        }
                    } else {
                        let event = self.conn.on_packet(&p).unwrap();
                        self.dispatch(event);
                    }
                }
                _ => unreachable!(),
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Peer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(frame) = self.driver.poll_transmit() {
            self.buf.extend(frame);
        }
        if self.buf.is_empty() && !(self.disconnect && self.closed) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.buf.read(buf)
    }
}

impl Transport for Peer {
    fn set_read_timeout(&mut self, _: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

fn blocking(peer: Peer) -> Client {
    let mut client =
        Client::connect_via(Box::new(peer), "fixture", 22, Config::insecure()).unwrap();
    client.authenticate_password("fixture", "demo").unwrap();
    client
}

#[test]
fn blocking_exec_closes_stdin() {
    let out = blocking(Peer::new()).exec("wait-for-eof").unwrap();
    assert_eq!(out.exit_status, Some(7));
}

#[test]
fn blocking_sessions_keep_output_during_window_waits() {
    let out = blocking(Peer::new())
        .shell_with_stdin("xterm", 80, 24, b"abcdefgh")
        .unwrap();
    assert_eq!(out.stdout, b"abcdefgh");
    assert_eq!(out.stderr, b"!!");
    assert_eq!(out.exit_status, Some(7));

    let out = blocking(Peer::new())
        .subsystem_once("echo", b"abcdefgh")
        .unwrap();
    assert_eq!(out, b"abcdefgh");
}

#[test]
fn peer_may_end_output_while_still_consuming_input() {
    let mut peer = Peer::new();
    peer.half_close = true;
    let out = blocking(peer)
        .shell_with_stdin("xterm", 80, 24, b"abcdefgh")
        .unwrap();
    assert_eq!(out.stdout, b"abcd");
    assert_eq!(out.stderr, b"!");
    assert_eq!(out.exit_status, Some(7));
}

#[cfg(feature = "async")]
#[test]
fn async_exec_closes_stdin_and_channels_keep_output() {
    use futures_util::io::AllowStdIo;
    use puressh::client_async::AsyncClient;
    use std::task::{Context, Waker};

    let mut task = std::pin::pin!(async {
        let mut client = AsyncClient::connect(
            AllowStdIo::new(Peer::new()),
            "fixture",
            22,
            Config::insecure(),
        )
        .await
        .unwrap();
        client
            .authenticate_password("fixture", "demo")
            .await
            .unwrap();
        let out = client.exec("wait-for-eof").await.unwrap();
        assert_eq!(out.exit_status, Some(7));

        for half_close in [false, true] {
            let mut peer = Peer::new();
            peer.half_close = half_close;
            let mut client =
                AsyncClient::connect(AllowStdIo::new(peer), "fixture", 22, Config::insecure())
                    .await
                    .unwrap();
            client
                .authenticate_password("fixture", "demo")
                .await
                .unwrap();
            let mut channel = client.open_stdio_forward("echo", 7).await.unwrap();
            channel.write(b"abcdefgh").await.unwrap();
            channel.send_eof().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0; 3];
            loop {
                let n = channel.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(
                got,
                if half_close {
                    &b"abcd"[..]
                } else {
                    b"abcdefgh"
                }
            );
        }
    });
    assert!(
        task.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    );
}

#[cfg(feature = "mio")]
mod mio {
    use super::*;
    use puressh::client_mio::{MioClient, MioEvent};

    fn authenticated() -> MioClient<Peer> {
        let mut client = MioClient::new(Peer::new(), "fixture", 22, Config::insecure()).unwrap();
        assert!(client.next_timeout().is_none());
        client.pump_writable().unwrap();
        for _ in 0..30 {
            client.pump_readable().unwrap();
            while let Some(event) = client.poll_event() {
                match event {
                    MioEvent::HandshakeComplete => {
                        client.authenticate_password("fixture", "demo").unwrap()
                    }
                    MioEvent::Authenticated => return client,
                    other => panic!("unexpected event {other:?}"),
                }
            }
        }
        panic!("authentication did not finish")
    }

    #[test]
    fn keepalive_runs_without_socket_readiness() {
        let mut client = authenticated();
        let rekey = client.next_timeout().unwrap();
        let interval = Duration::from_secs(5);
        client.set_keepalive(interval, 1);
        let first = client.next_timeout().unwrap();
        assert!(first < rekey);
        client
            .handle_timeout(first - Duration::from_millis(1))
            .unwrap();
        assert_eq!(client.get_ref().probes, 0);
        assert_eq!(client.next_timeout(), Some(first));
        client.handle_timeout(first).unwrap();
        assert_eq!(client.get_ref().probes, 1);
        assert_eq!(client.next_timeout(), Some(first + interval));
        assert!(client.handle_timeout(first + interval).is_err());
    }

    #[test]
    fn earlier_rekey_deadline_starts_exchange_on_idle_connection() {
        let mut client = authenticated();
        let initial = client.next_timeout().unwrap();
        let mut policy = puressh::driver::RekeyPolicy::default();
        policy.max_duration = Duration::from_secs(60);
        client.set_rekey_policy(policy);
        client.set_keepalive(Duration::from_secs(90), 3);
        let rekey = client.next_timeout().unwrap();
        assert!(rekey < initial);
        client.handle_timeout(rekey).unwrap();
        assert!(client.get_ref().driver.is_kexing());
        assert_eq!(client.get_ref().probes, 0);
        assert!(client.next_timeout().is_none());
    }

    #[test]
    fn exec_closes_stdin() {
        let mut client = authenticated();
        client.exec("wait-for-eof").unwrap();
        for _ in 0..3 {
            client.pump_readable().unwrap();
        }
        assert!(matches!(client.poll_event(), Some(MioEvent::ExitStatus(7))));
        assert!(matches!(client.poll_event(), Some(MioEvent::ExecClosed)));
    }

    #[test]
    fn final_response_precedes_transport_eof() {
        for disconnect in [false, true] {
            let mut client = authenticated();
            client.get_mut().disconnect = disconnect;
            client.exec("instant").unwrap();
            client.pump_readable().unwrap();
            client.pump_readable().unwrap();
            assert!(
                matches!(client.poll_event(), Some(MioEvent::Data { data, stderr: false }) if data == b"final output")
            );
            assert!(matches!(client.poll_event(), Some(MioEvent::ExitStatus(7))));
            assert!(matches!(client.poll_event(), Some(MioEvent::ExecClosed)));
            if disconnect {
                assert!(matches!(client.poll_event(), Some(MioEvent::Disconnected)));
                assert!(client.next_timeout().is_none());
                client.pump_readable().unwrap();
                client.pump_writable().unwrap();
            }
            assert!(client.poll_event().is_none());
        }
    }
}
