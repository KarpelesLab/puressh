//! High-level blocking SSH server over `std::net::TcpListener`.
//!
//! ```ignore
//! use std::sync::Arc;
//! use puressh::server::{Server, Config, CommandHandler, ExecResult, SessionEnv};
//!
//! struct H;
//! impl CommandHandler for H {
//!     fn handle(&self, _user: &str, _env: &SessionEnv, _cmd: &str) -> ExecResult {
//!         ExecResult { stdout: b"ok\n".to_vec(), stderr: Vec::new(), exit_status: 0 }
//!     }
//! }
//!
//! let cfg = Config {
//!     host_keys: vec![/* load_host_key()? */],
//!     authenticator: /* Arc::new(my_auth) */,
//!     allowed_auth_methods: vec!["publickey"],
//!     command_handler: Arc::new(H),
//! };
//! let mut srv = Server::bind("127.0.0.1:2222", cfg)?;
//! srv.serve()?;
//! ```

#![cfg(feature = "std")]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use purecrypto::rng::RngCore;

use crate::auth::{Authenticator, ServerAuth, ServerStep};
use crate::channel::{
    ChannelEvent, ChannelOpen, ChannelRequest, ConnectionState, SSH_EXTENDED_DATA_STDERR,
    SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, SSH_OPEN_RESOURCE_SHORTAGE,
};
use crate::driver::{Event, ServerDriver};
use crate::error::{Error, Result};
use crate::format::Writer;
use crate::hostkey::HostKey;
use crate::transport::kex::{defaults, is_strict_kex_marker};
use crate::transport::rekey::RekeyPolicy;
use crate::transport::{ExtInfo, KexAlgorithmsOwned, KexInit};

// Banner-scanning, inbound-buffer, KEX-step and re-key-deferral bounds now
// live inside the sans-IO `ServerDriver`; the frontend keeps only the
// auth-step and connection/drain loop caps.
const MAX_AUTH_STEPS: usize = 64;

/// Default `MaxAuthTries` when neither [`Config::max_auth_tries`] nor an
/// `sshd_config` `MaxAuthTries` says otherwise. Matches OpenSSH's default of
/// 6 failed attempts per connection.
pub const DEFAULT_MAX_AUTH_TRIES: u32 = 6;

/// Default per-connection ceiling on live `tcpip-forward` /
/// `streamlocal-forward@openssh.com` bindings (see
/// [`Config::max_forward_bindings`]). Each binding costs a listener plus an
/// accept thread, so an authenticated peer must not be able to request an
/// unbounded number of them.
pub const DEFAULT_MAX_FORWARD_BINDINGS: usize = 64;
/// Largest stderr piece a buffered exec result queues at once.
const EXEC_STDERR_CHUNK: usize = 32 * 1024;

/// Bound on the per-subsystem egress queue. Handlers self-throttle when
/// the dispatcher can't ship `CHANNEL_DATA` fast enough (remote window
/// exhausted).
const SUBSYSTEM_EGRESS_BACKLOG: usize = 32;

/// Bound on the per-handler ingress queue, in chunks (each at most one
/// `CHANNEL_DATA` packet). Peer data beyond it waits in
/// [`SubsystemRuntime::pending_ingress`] and its receive window is not
/// replenished until the handler takes it, so a handler that stops reading
/// (a `direct-tcpip` target that never reads) stalls the peer instead of
/// growing server memory without bound.
const SUBSYSTEM_INGRESS_BACKLOG: usize = 64;

/// High-water mark on a shell's held-over stdout (`pending_stdout`). When a
/// client stops reading, the remote window stays exhausted and unsent shell
/// output accumulates here. Without a cap, `drain_shells` would keep pulling
/// fresh bytes from the PTY/pipe every tick and grow this buffer unbounded —
/// an authenticated memory-exhaustion DoS. Once the backlog reaches this
/// ceiling we stop reading from the shell; reads resume on the next tick
/// after a window adjustment drains the buffer back below the mark. Mirrors
/// the spirit of `SUBSYSTEM_EGRESS_BACKLOG` (a few-MiB egress ceiling) in a
/// byte-counted form appropriate to the raw stdout buffer.
const SHELL_EGRESS_BACKLOG: usize = 4 * 1024 * 1024;

/// Maximum number of `"env"` channel requests we'll accept on a single
/// session channel. A peer can ship `env` requests for free before any
/// `shell` / `exec` / `subsystem` claim — without a cap, tens of
/// thousands of accepted vars would sit in the per-channel `SessionEnv`
/// bag forever. Mirrors the OpenSSH default ballpark of a few dozen.
const MAX_ENV_PER_CHANNEL: usize = 64;

/// Aggregate byte budget for one channel's `SessionEnv` bag, counted as
/// `name.len() + value.len()` summed across all currently-stored pairs.
/// Refuses further accepts once an insert would push the total over this
/// ceiling, even if `MAX_ENV_PER_CHANNEL` has not yet been hit.
const MAX_ENV_BYTES_PER_CHANNEL: usize = 16 * 1024;

const SSH_DISCONNECT_BY_APPLICATION: u32 = 11;
const SSH_DISCONNECT_HOST_NOT_ALLOWED: u32 = 9;
const SSH_DISCONNECT_PROTOCOL_ERROR: u32 = 2;

/// What OpenSSH's sshd says (and disconnects with) when a client opens a
/// `session` channel after `no-more-sessions@openssh.com`.
const NO_MORE_SESSIONS_VIOLATION: &str =
    "Possible attack: attempt to open a session after additional sessions disabled";

/// Result returned by a [`CommandHandler`] after running a command.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ExecResult {
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
    /// POSIX-style exit code.
    pub exit_status: u32,
}

impl ExecResult {
    /// Build a result from the captured output streams and the exit code.
    pub fn new(stdout: Vec<u8>, stderr: Vec<u8>, exit_status: u32) -> Self {
        Self {
            stdout,
            stderr,
            exit_status,
        }
    }
}

/// Per-session environment-variable bag, surfaced to every handler that
/// spawns or runs anything on behalf of `user`.
///
/// Three things populate it: client-sent `"env"` channel requests, the
/// server's own injection points (currently agent-forwarding's
/// `SSH_AUTH_SOCK`), and nothing else. Handlers read it via [`Self::get`] or
/// [`Self::iter`] and apply the variables when they `fork+exec` or spawn an
/// in-process subsystem. Implementations decide which keys to honour — the
/// type itself does not filter.
#[derive(Debug, Default, Clone)]
pub struct SessionEnv {
    vars: BTreeMap<String, String>,
    /// The forwarded display's `(protocol, cookie, xauth display)`, set by
    /// an accepted `x11-req` ([`Self::x11_auth`]).
    x11: Option<(String, String, String)>,
    /// `~/.ssh/rc` refused by policy ([`Self::user_rc_allowed`]).
    no_user_rc: bool,
    /// `SetEnv` ([`Self::admin_env`]).
    admin_env: Vec<(String, String)>,
    /// `PermitUserEnvironment` patterns ([`Self::user_environment_permits`]).
    user_env: Option<String>,
}

impl SessionEnv {
    /// An empty environment.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or overwrite a key. Returns the previous value if any.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) -> Option<String> {
        self.vars.insert(key.into(), value.into())
    }

    /// The session's forwarded X11 display, for the programs that set up
    /// its authority at session start (OpenSSH's do_rc_files): the
    /// authorization protocol and hex cookie the client sent, and the
    /// display as `xauth` names it (`unix:10.0`). `None` without `x11-req`.
    pub fn x11_auth(&self) -> Option<(&str, &str, &str)> {
        self.x11
            .as_ref()
            .map(|(p, c, d)| (p.as_str(), c.as_str(), d.as_str()))
    }

    /// Record the session's forwarded X11 display (see [`Self::x11_auth`]).
    pub fn set_x11_auth(
        &mut self,
        protocol: impl Into<String>,
        cookie: impl Into<String>,
        display: impl Into<String>,
    ) {
        self.x11 = Some((protocol.into(), cookie.into(), display.into()));
    }

    /// Whether the session may run the user's `~/.ssh/rc`: `PermitUserRC`,
    /// the key's `no-user-rc` / the certificate's `permit-user-rc`, and no
    /// admin `ForceCommand`. `/etc/ssh/sshrc` is not affected.
    pub fn user_rc_allowed(&self) -> bool {
        !self.no_user_rc
    }

    /// Set [`Self::user_rc_allowed`].
    pub fn set_user_rc_allowed(&mut self, allowed: bool) {
        self.no_user_rc = !allowed;
    }

    /// The administrator's `SetEnv` variables, to set last: they override
    /// the client's ([`Self::iter`]) and the user's `~/.ssh/environment`.
    pub fn admin_env(&self) -> impl Iterator<Item = (&str, &str)> {
        self.admin_env.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Set [`Self::admin_env`] from `NAME=value` entries (the first value of
    /// a name wins, as in OpenSSH).
    pub fn set_admin_env<'a>(&mut self, entries: impl IntoIterator<Item = &'a str>) {
        self.admin_env.clear();
        for e in entries {
            if let Some((k, v)) = e.split_once('=')
                && !self.admin_env.iter().any(|(n, _)| n == k)
            {
                self.admin_env.push((k.to_string(), v.to_string()));
            }
        }
    }

    /// Whether `PermitUserEnvironment` lets `~/.ssh/environment` (or an
    /// `environment=` key option) set `name`.
    pub fn user_environment_permits(&self, name: &str) -> bool {
        match self.user_env.as_deref() {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("no") => false,
            Some(v) if v.eq_ignore_ascii_case("yes") => true,
            Some(v) => {
                let pats: Vec<String> = v.split(',').map(|p| p.trim().to_string()).collect();
                crate::config::glob::host_matches(
                    &crate::config::glob::HostPattern::parse_all(&pats),
                    name,
                )
            }
        }
    }

    /// Whether `PermitUserEnvironment` is on at all (`~/.ssh/environment`
    /// is read).
    pub fn user_environment_enabled(&self) -> bool {
        self.user_env
            .as_deref()
            .is_some_and(|v| !v.eq_ignore_ascii_case("no"))
    }

    /// Set [`Self::user_environment_permits`] (`PermitUserEnvironment`).
    ///
    /// ```
    /// let mut env = puressh::server::SessionEnv::new();
    /// assert!(!env.user_environment_permits("LANG"));
    /// env.set_user_environment(Some("LANG,!LC_ALL,LC_*"));
    /// assert!(env.user_environment_permits("LANG") && env.user_environment_permits("LC_TIME"));
    /// assert!(!env.user_environment_permits("LC_ALL") && !env.user_environment_permits("PATH"));
    /// env.set_admin_env(["A=1", "B=2", "A=3"]);
    /// assert_eq!(env.admin_env().collect::<Vec<_>>(), [("A", "1"), ("B", "2")]);
    /// ```
    pub fn set_user_environment(&mut self, setting: Option<&str>) {
        self.user_env = setting.map(str::to_string);
    }

    /// Borrow a value by key.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(|s| s.as_str())
    }

    /// Iterate over `(key, value)` pairs in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.vars.len()
    }

    /// True when nothing has been set.
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }
}

/// Server-side hook called when a client sends a `"exec"` channel request.
pub trait CommandHandler: Send + Sync {
    /// Run `command` on behalf of `user` and return its full output and exit
    /// code. Called inside the per-connection thread. `env` carries every
    /// variable accumulated on this session (client `"env"` requests +
    /// server-side injections like agent forwarding's `SSH_AUTH_SOCK`).
    fn handle(&self, user: &str, env: &SessionEnv, command: &str) -> ExecResult;
}

/// Per-channel state for an interactive shell session, owned by
/// `do_connection_phase` and threaded into the request handler so each
/// `pty-req` / `shell` / `window-change` lands on the right channel.
struct ShellRuntime {
    /// Captured `pty-req` spec waiting for the matching `shell` request.
    pending_pty: Option<PtySpec>,
    /// The live session, populated after `shell` succeeds.
    session: Option<Box<dyn ShellSession>>,
    /// Cached exit status once `try_exit` first returns `Some`.
    exited: Option<ShellExitStatus>,
    /// Whether we've already sent exit-status / EOF / CLOSE to the client.
    exit_sent: bool,
    /// Stdout bytes held over from a previous poll because the remote
    /// window was full or a re-KEX was in flight.
    pending_stdout: Vec<u8>,
    /// A `pty-req` was granted on the channel (`IPQoS`: an interactive
    /// session).
    has_pty: bool,
    /// The peer's EOF has been passed to the session (`close_stdin`); a
    /// repeated `CHANNEL_EOF` is not passed on again.
    stdin_closed: bool,
}

impl ShellRuntime {
    fn new() -> Self {
        Self {
            has_pty: false,
            stdin_closed: false,
            pending_pty: None,
            session: None,
            exited: None,
            exit_sent: false,
            pending_stdout: Vec::new(),
        }
    }
}

/// Decode a `pty-req`'s terminal modes (RFC 4254 §8) into `(opcode,
/// value)` pairs, up to `TTY_OP_END` or the first opcode the RFC leaves
/// undefined (160–255), where parsing stops.
pub fn decode_terminal_modes(modes: &[u8]) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    let mut rest = modes;
    while let Some((&op, tail)) = rest.split_first() {
        if op == 0 || op >= 160 {
            break;
        }
        let Some(v) = tail.get(..4) else {
            break;
        };
        out.push((op, u32::from_be_bytes([v[0], v[1], v[2], v[3]])));
        rest = &tail[4..];
    }
    out
}

/// Pseudo-terminal allocation request captured from `"pty-req"`.
///
/// The library never decodes [`modes`] — RFC 4254 §8 mode opcodes are a
/// backend concern. The concrete `ShellHandler` (e.g. the `nix`-based one
/// in `sshd`) parses what it can and falls back to kernel defaults for the
/// rest.
///
/// [`modes`]: Self::modes
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PtySpec {
    /// Value for the `TERM` environment variable, e.g. `"xterm-256color"`.
    pub term: String,
    /// Terminal width in characters.
    pub cols: u32,
    /// Terminal height in characters.
    pub rows: u32,
    /// Terminal width in pixels (0 if not specified).
    pub px_w: u32,
    /// Terminal height in pixels (0 if not specified).
    pub px_h: u32,
    /// Encoded terminal modes — the verbatim `modes` field from `pty-req`.
    pub modes: Vec<u8>,
}

/// How a [`ShellSession`]'s child process terminated.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ShellExitStatus {
    /// Process exited normally with this status code.
    Exited(u32),
    /// Process was killed by a signal.
    Signalled {
        /// Signal name without the `SIG` prefix (e.g. `"TERM"`).
        name: String,
        /// Whether the kernel dumped a core for the process.
        core_dumped: bool,
        /// Optional human-readable description.
        message: String,
    },
}

/// Server-side hook called when a client sends `"shell"` (or `"pty-req"`
/// then `"shell"`). One [`ShellSession`] backs one SSH channel.
///
/// The trait is intentionally OS-agnostic: it never names `forkpty`,
/// `pipe`, or `nix` types. A concrete implementation lives in the `sshd`
/// binary, where the `unsafe` syscall plumbing is allowed; the library
/// stays no-std-friendly and keeps `forbid(unsafe_code)`.
pub trait ShellHandler: Send + Sync {
    /// Spawn a new shell process on behalf of `user`. If `pty` is `Some`,
    /// the implementation must allocate a pseudo-terminal and apply the
    /// requested geometry / modes (best-effort). If `pty` is `None`, the
    /// implementation may run the shell with bare pipes — that path is
    /// what `ssh -T` triggers. `env` carries every accumulated session
    /// variable, which the implementation is responsible for forwarding to
    /// the child process.
    fn spawn(
        &self,
        user: &str,
        env: &SessionEnv,
        pty: Option<PtySpec>,
    ) -> Result<Box<dyn ShellSession>>;

    /// Run `command` (as `exec` would: through the user's shell, `-c`) on a
    /// pseudo-terminal allocated from `pty` — what `ssh -t host command`
    /// asks for. The returned session is driven exactly like a shell.
    ///
    /// The default returns [`Error::Unsupported`], in which case the
    /// server runs the command without a terminal, as before.
    fn spawn_command(
        &self,
        user: &str,
        env: &SessionEnv,
        pty: PtySpec,
        command: &str,
    ) -> Result<Box<dyn ShellSession>> {
        let _ = (user, env, pty, command);
        Err(crate::Error::Unsupported("exec on a pseudo-terminal"))
    }
}

/// One running shell process. All methods are non-blocking; the server
/// loop polls them with a ~50 ms cadence.
pub trait ShellSession: Send {
    /// Read up to `buf.len()` bytes from the shell's stdout / PTY master.
    ///
    /// `Ok(0)` means "no bytes available right now" (NOT EOF). True EOF
    /// is signalled by [`try_exit`] returning `Some(_)`.
    ///
    /// [`try_exit`]: Self::try_exit
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
    /// Write `buf` to the shell's stdin / PTY master. `Ok(0)` on EAGAIN;
    /// the caller will retry on the next poll tick.
    fn write(&mut self, buf: &[u8]) -> Result<usize>;
    /// Signal end-of-input on the shell's stdin. For PTY backends this is
    /// the EOT character; for pipe backends it closes the write half.
    fn close_stdin(&mut self) -> Result<()>;
    /// Apply a new terminal geometry. Best-effort: pipe backends ignore.
    fn resize(&mut self, cols: u32, rows: u32, px_w: u32, px_h: u32) -> Result<()>;
    /// Non-blocking exit poll. Returns `Some` once the child has reaped.
    fn try_exit(&mut self) -> Option<ShellExitStatus>;
}

pub use crate::stream::{ChannelEgress, ChannelStream};

/// Per-channel state for an in-process subsystem (e.g. SFTP) — parallel to
/// [`ShellRuntime`], owned by `do_connection_phase`.
struct SubsystemRuntime {
    /// Push peer-sent bytes (or `None` for EOF) to the handler thread.
    /// Bounded and only ever fed with `try_send`, so the dispatcher never
    /// blocks on its own dispatch path; overflow waits in `pending_ingress`.
    ingress_tx: SyncSender<Option<Vec<u8>>>,
    /// Peer-sent chunks (or the EOF marker) not yet accepted by
    /// `ingress_tx`. The receive window for these bytes is replenished only
    /// once they move into the handler's queue, so this is bounded by the
    /// SSH receive window: only non-empty chunks (which cost the peer
    /// window) and a single EOF marker are ever queued.
    pending_ingress: VecDeque<Option<Vec<u8>>>,
    /// The peer's EOF has been queued for the handler. Nothing is queued
    /// after it: a repeated `CHANNEL_EOF` costs the peer no window, so it
    /// must not cost the server a queue entry either.
    eof_queued: bool,
    /// Drain bytes the handler wants to ship out.
    egress_rx: Receiver<ChannelEgress>,
    /// Egress data that didn't fit in the remote window on the last tick;
    /// re-tried before pulling more from `egress_rx`.
    pending_data: Vec<u8>,
    /// EOF has been pulled from the handler but not yet emitted on the wire.
    pending_eof: bool,
    /// Close has been pulled from the handler but not yet emitted on the wire.
    pending_close: bool,
    /// Whether we've already sent `CHANNEL_EOF` on the wire.
    eof_sent: bool,
    /// Whether we've already sent `CHANNEL_CLOSE` on the wire.
    close_sent: bool,
    /// Stderr bytes (`CHANNEL_EXTENDED_DATA`) waiting for window space.
    pending_stderr: Vec<u8>,
    /// Exit status from the handler, sent once all output has shipped.
    pending_exit: Option<u32>,
}

impl SubsystemRuntime {
    /// Queue a peer chunk (or `None` for EOF) for the handler, in order
    /// behind anything already waiting, and move what fits into the handler's
    /// queue. Returns the number of data bytes moved — the amount the
    /// channel's receive window may be replenished by.
    ///
    /// Only what the peer paid window for takes a queue slot. An empty chunk
    /// (a zero-length `CHANNEL_DATA` is free to send, and carries nothing
    /// for the handler) is dropped, and so is anything after the first EOF,
    /// which is queued once.
    fn push_ingress(&mut self, item: Option<Vec<u8>>) -> usize {
        let queue = match &item {
            Some(data) => !data.is_empty() && !self.eof_queued,
            None => !core::mem::replace(&mut self.eof_queued, true),
        };
        if queue {
            self.pending_ingress.push_back(item);
        }
        self.flush_ingress()
    }

    /// Move waiting chunks into the handler's bounded queue until it is full.
    /// Returns the number of data bytes moved. Chunks for a handler that has
    /// gone away are discarded and counted as moved, so the peer's window
    /// keeps flowing as it did before (the data is dropped either way).
    fn flush_ingress(&mut self) -> usize {
        let mut moved = 0usize;
        while let Some(item) = self.pending_ingress.pop_front() {
            let len = item.as_ref().map_or(0, Vec::len);
            match self.ingress_tx.try_send(item) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => {
                    moved = moved.saturating_add(len);
                }
                Err(TrySendError::Full(item)) => {
                    self.pending_ingress.push_front(item);
                    break;
                }
            }
        }
        moved
    }
}

/// Per-connection context handed to the [`Config::on_session_open`] hook.
///
/// Carries the values resolved from the per-connection [`EffectivePolicy`]
/// that the hook must act on while the server may still hold root.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct SessionOpenContext<'a> {
    /// The authenticated username.
    pub user: &'a str,
    /// Resolved `ChrootDirectory`, if any. An implementation that drops
    /// privileges (`setuid`) must `chroot()` to this *first*, while still root.
    pub chroot_directory: Option<&'a str>,
    /// Resolved `PrintMotd`. When `true`, an interactive (PTY) shell should
    /// print `/etc/motd` at startup. Defaults to `false`.
    pub print_motd: bool,
}

/// Callback type for [`Config::on_session_open`].
///
/// Called once per connection, post-auth, while the server may still hold
/// root. See [`SessionOpenContext`] for the supplied per-connection policy.
pub type SessionOpenCallback = Arc<dyn Fn(&SessionOpenContext<'_>) -> Result<()> + Send + Sync>;

/// Server-side hook called when a client sends a `"subsystem"` channel
/// request (e.g. `"sftp"`).
///
/// Implementations get a [`ChannelStream`] they can treat as a normal
/// `Read+Write` and run their protocol loop on. The handler runs on a
/// dedicated thread per channel so blocking reads don't stall the rest of
/// the connection. Return `Ok(())` to close the channel gracefully — the
/// dispatcher emits EOF + Close when the stream drops.
pub trait SubsystemHandler: Send + Sync {
    /// Run subsystem `name` on behalf of `user` over `stream`. `env`
    /// reflects the accumulated session environment at the moment the
    /// subsystem was requested; it is captured by-value into the handler
    /// thread so subsequent client `"env"` requests don't race the
    /// running subsystem.
    fn handle(&self, user: &str, env: &SessionEnv, name: &str, stream: ChannelStream)
    -> Result<()>;

    /// Whether a `subsystem` request for `name` is served; one that is not
    /// is answered with a failure. The default serves every name.
    fn serves(&self, name: &str) -> bool {
        let _ = name;
        true
    }

    /// Whether a `Subsystem sftp` line naming OpenSSH's *external*
    /// `sftp-server` binary may be served in-process for `user` (instead of
    /// running that command through the user's shell, as OpenSSH does). An
    /// `internal-sftp` command is always served in-process. The default
    /// allows it.
    fn serves_external_sftp_server(&self, user: &str) -> bool {
        let _ = user;
        true
    }

    /// Run the SFTP server for a forced `internal-sftp` command line
    /// (`ForceCommand internal-sftp -d /srv`), with its arguments as
    /// OpenSSH's in-process sftp-server takes them; `name` is `"sftp"`.
    /// This is called instead of [`Self::handle`] (which serves `subsystem`
    /// requests); the default ignores `args` and calls it.
    fn handle_with_args(
        &self,
        user: &str,
        env: &SessionEnv,
        name: &str,
        args: &[String],
        stream: ChannelStream,
    ) -> Result<()> {
        let _ = args;
        self.handle(user, env, name, stream)
    }
}

/// The arguments of a `Subsystem` command that is an sftp server
/// (`internal-sftp`, or OpenSSH's `sftp-server` binary, served in-process),
/// or `None` for any other command.
fn sftp_server_args(command: &str) -> Option<Vec<String>> {
    let mut words = command.split_whitespace();
    let first = words.next()?;
    let base = first.rsplit('/').next().unwrap_or(first);
    if !first.eq_ignore_ascii_case("internal-sftp") && base != "sftp-server" {
        return None;
    }
    Some(words.map(str::to_string).collect())
}

/// The arguments of an `internal-sftp` command line (as `ForceCommand`
/// gives it), or `None` when `command` runs something else.
fn internal_sftp_args(command: &str) -> Option<Vec<String>> {
    let mut words = command.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("internal-sftp") {
        return None;
    }
    Some(words.map(str::to_string).collect())
}

/// Server-side hook called when a client sends an `"exec"` channel request,
/// **before** the synchronous [`CommandHandler`] runs. Lets a stream-mode
/// handler (SCP, custom RPC) claim the channel and drive it as a real
/// bidirectional pipe rather than the buffer-and-return shape of
/// [`CommandHandler::handle`].
///
/// The dispatcher consults the overlay in two phases:
///
/// 1. [`claims`] is called synchronously in the connection thread with
///    just the command string. Return `true` to claim the request — the
///    dispatcher then sends `request_success`, registers a per-channel
///    runtime, and hands off to [`run`].
/// 2. [`run`] executes on a dedicated thread per claimed channel, with
///    a live [`ChannelStream`] it can `Read`/`Write` until the
///    transaction finishes. Dropping the stream emits `EOF`+`Close` to
///    the peer.
///
/// Both hooks run in the per-connection process after the
/// [`Config::on_session_open`] drop-to-user has already happened, so
/// handlers see the authenticated user's filesystem permissions.
///
/// [`claims`]: ExecStreamHandler::claims
/// [`run`]: ExecStreamHandler::run
pub trait ExecStreamHandler: Send + Sync {
    /// Cheap synchronous decision based on the command string only.
    /// Return `true` to claim; `false` to fall through to the buffered
    /// [`CommandHandler`].
    fn claims(&self, command: &str) -> bool;
    /// Execute the claimed command on a dedicated thread. The handler
    /// owns `stream` until it returns; on return the stream drops,
    /// emitting `EOF`+`Close` automatically. `env` is a snapshot of the
    /// session-level environment at the time of the claim.
    fn run(&self, user: &str, env: &SessionEnv, command: &str, stream: ChannelStream)
    -> Result<()>;

    /// Whether [`Self::run_login_shell`] serves a `shell` request that came
    /// without a `pty-req` (`ssh host < script`). Default: no.
    fn claims_login_shell(&self) -> bool {
        false
    }

    /// Run the user's login shell over pipes (stdin from the channel,
    /// stdout / stderr as data / extended data), as OpenSSH does for a shell
    /// without a terminal. Called on a dedicated thread, like [`Self::run`].
    fn run_login_shell(&self, user: &str, env: &SessionEnv, stream: ChannelStream) -> Result<()> {
        let _ = (user, env, stream);
        Err(Error::Unsupported("login shell without a terminal"))
    }
}

/// Decoded `direct-tcpip` channel-open request (RFC 4254 §7.2).
///
/// The wire fields are `string dest_host, uint32 dest_port,
/// string orig_host, uint32 orig_port`. We deliberately surface them
/// borrowed (`&str`) so handlers don't need to take ownership.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DirectTcpipRequest<'a> {
    /// Destination hostname/IP the client wants the server to dial.
    pub dest_host: &'a str,
    /// Destination TCP port (carried as `u32` on the wire; in practice
    /// always 1–65535).
    pub dest_port: u32,
    /// Client-supplied originating address; informational only.
    pub orig_host: &'a str,
    /// Client-supplied originating port.
    pub orig_port: u32,
}

/// Server-side hook called when a client opens a `direct-tcpip` channel
/// (used by `ssh -L LPORT:rhost:rport`).
///
/// The handler runs on a dedicated thread per channel. Return `Ok(())` to
/// close the channel gracefully — the dispatcher emits EOF + Close when
/// the stream drops, unless the handler has explicitly torn it down via
/// [`ChannelStream::into_raw`].
///
/// Without a handler attached to [`Config::direct_tcpip_handler`] every
/// `direct-tcpip` open is rejected with
/// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
pub trait DirectTcpipHandler: Send + Sync {
    /// Bridge `request` to whatever transport the implementation wants.
    /// The default in [`crate::forwarding::direct::DefaultDirectTcpipHandler`]
    /// connects via TCP and splices.
    fn handle(
        &self,
        user: &str,
        request: DirectTcpipRequest<'_>,
        stream: ChannelStream,
    ) -> Result<()>;
}

/// Decoded `direct-streamlocal@openssh.com` channel-open request (OpenSSH
/// extension; the Unix-socket analog of [`DirectTcpipRequest`]).
///
/// The wire fields are `string socket_path, string reserved, uint32
/// reserved`; only the socket path is meaningful, and it is surfaced
/// borrowed so handlers don't need to take ownership.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DirectStreamlocalRequest<'a> {
    /// Filesystem path of the Unix-domain socket the client wants the server
    /// to connect to.
    pub socket_path: &'a str,
}

/// Server-side hook called when a client opens a `direct-streamlocal@openssh.com`
/// channel (used by `ssh -L local:/path/to/remote.sock`).
///
/// The handler runs on a dedicated thread per channel. Return `Ok(())` to
/// close the channel gracefully — the dispatcher emits EOF + Close when the
/// stream drops, unless the handler has explicitly torn it down via
/// [`ChannelStream::into_raw`].
///
/// Without a handler attached to [`Config::direct_streamlocal_handler`] every
/// `direct-streamlocal@openssh.com` open is rejected with
/// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
pub trait DirectStreamlocalHandler: Send + Sync {
    /// Bridge `request` to whatever transport the implementation wants. The
    /// default in
    /// [`crate::forwarding::direct_streamlocal::DefaultDirectStreamlocalHandler`]
    /// connects to the Unix socket and splices.
    fn handle(
        &self,
        user: &str,
        request: DirectStreamlocalRequest<'_>,
        stream: ChannelStream,
    ) -> Result<()>;
}

/// Server-side hook opening the tun / tap device a client forwards
/// (`tun@openssh.com`, `ssh -w`).
///
/// Without a handler attached to [`Config::tun_handler`] every tunnel open
/// is rejected. Once the device is open, the dispatcher moves packets
/// between it and the channel (see [`crate::forwarding::tun`]).
pub trait TunHandler: Send + Sync {
    /// Open the device for `mode` (`1` point-to-point / tun, `2` Ethernet /
    /// tap) and unit `unit` (`0x7fffffff`: any) on behalf of `user`,
    /// returning it and its interface name. An error refuses the channel.
    fn open(&self, user: &str, mode: u32, unit: u32) -> std::io::Result<(std::fs::File, String)>;
}

/// Per-binding handle a [`TcpipForwardHandler`] uses to ask the per-connection
/// server loop to open a `forwarded-tcpip` channel back to the client
/// (RFC 4254 §7.2; the wire side of `ssh -R`).
///
/// One instance is supplied to each successful call to
/// [`TcpipForwardHandler::bind`]; it stays valid for the lifetime of that
/// binding (i.e. until [`TcpipForwardHandler::unbind`] or the connection
/// closes). The handler's accept-loop calls
/// [`ForwardContext::open_forwarded_tcpip`] for every accepted TCP
/// connection on the bound port. The call blocks until the client confirms
/// (returns a [`ChannelStream`] wired to the new channel) or rejects
/// (returns `Err`). After that the handler is free to splice between the
/// `TcpStream` and the `ChannelStream` until either side hangs up.
#[derive(Clone)]
pub struct ForwardContext {
    /// Sender into the per-connection forward-open mpsc queue. The loop on
    /// the receiver end translates each request into a wire-level
    /// `SSH_MSG_CHANNEL_OPEN forwarded-tcpip` and parks a reply slot until
    /// the matching `OPEN_CONFIRMATION` / `OPEN_FAILURE` lands.
    req_tx: Sender<ForwardOpenRequest>,
    /// The address the client asked to listen on, which each open names
    /// whatever the listener was bound to (GatewayPorts may have rewritten
    /// it): clients match their forwards on it, as OpenSSH's sshd sends it.
    requested_address: Option<String>,
}

/// One pending server-initiated `forwarded-tcpip` open. Carries the wire
/// arguments and a reply slot for the resulting [`ChannelStream`].
pub(crate) struct ForwardOpenRequest {
    /// Address that was being listened on (per RFC 4254 §7.2 echoed back).
    bound_address: String,
    /// Port that was being listened on (always a u16 in practice).
    bound_port: u32,
    /// Originator's address (the peer of the TCP listener).
    orig_address: String,
    /// Originator's port.
    orig_port: u32,
    /// One-shot reply slot. `Ok(stream)` after `OPEN_CONFIRMATION`,
    /// `Err(_)` after `OPEN_FAILURE` or connection teardown.
    reply: std::sync::mpsc::SyncSender<Result<ChannelStream>>,
}

impl ForwardContext {
    /// Used by the connection loop; not for user code.
    pub(crate) fn new(req_tx: Sender<ForwardOpenRequest>) -> Self {
        Self {
            req_tx,
            requested_address: None,
        }
    }

    /// Name `address` (the client's `tcpip-forward` request) in each open.
    pub(crate) fn with_requested_address(mut self, address: String) -> Self {
        self.requested_address = Some(address);
        self
    }

    /// Build a [`ForwardContext`] whose [`Self::open_forwarded_tcpip`]
    /// calls always fail (the request mpsc has no receiver). Useful for
    /// unit tests that only exercise `bind` / `unbind` and never dial the
    /// listener — the accept-loop never actually has to issue an open.
    #[doc(hidden)]
    pub fn for_test_no_opens() -> Self {
        // Drop the receiver immediately; the sender becomes a perpetual
        // "send fails" sink, which `open_forwarded_tcpip` turns into
        // `Error::Protocol`.
        let (tx, _rx) = mpsc::channel();
        drop(_rx);
        Self {
            req_tx: tx,
            requested_address: None,
        }
    }

    /// Ask the connection loop to open a `forwarded-tcpip` channel toward
    /// the client. Blocks until the client confirms or rejects the open.
    ///
    /// On success returns a [`ChannelStream`] connected to the new channel.
    /// Drop the stream (or send EOF/Close via [`ChannelStream::into_raw`])
    /// when the TCP side hangs up.
    ///
    /// Returns `Err(Error::Protocol(_))` if the underlying SSH connection
    /// has gone away or the client rejected the open.
    pub fn open_forwarded_tcpip(
        &self,
        bound_address: &str,
        bound_port: u16,
        orig_address: &str,
        orig_port: u16,
    ) -> Result<ChannelStream> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.req_tx
            .send(ForwardOpenRequest {
                bound_address: self
                    .requested_address
                    .clone()
                    .unwrap_or_else(|| bound_address.to_string()),
                bound_port: bound_port as u32,
                orig_address: orig_address.to_string(),
                orig_port: orig_port as u32,
                reply: tx,
            })
            .map_err(|_| Error::Protocol("forwarded-tcpip: connection closed"))?;
        rx.recv()
            .map_err(|_| Error::Protocol("forwarded-tcpip: reply dropped"))?
    }
}

/// Server-side hook for `tcpip-forward` and `cancel-tcpip-forward` global
/// requests (RFC 4254 §7.1; the inbound bookend of `ssh -R`).
///
/// The default implementation in
/// [`crate::forwarding::reverse::DefaultTcpipForwardHandler`] binds a real
/// TCP listener, tracks it per-connection so cancel actually unbinds, and
/// — via the [`ForwardContext`] passed to `bind` — opens a server-initiated
/// `forwarded-tcpip` channel back to the client for every accepted TCP
/// connection.
///
/// When `bind_port == 0` the handler must pick a free port and return it
/// in `bind`; the server echoes the value back to the client as part of
/// `REQUEST_SUCCESS` (per RFC 4254 §7.1).
pub trait TcpipForwardHandler: Send + Sync {
    /// Bind `bind_address:bind_port`. Return the actually-bound port. An
    /// `Err` causes the server to reply `REQUEST_FAILURE`.
    ///
    /// `ctx` is a per-binding handle the implementation typically clones
    /// into its accept-loop thread so it can request `forwarded-tcpip`
    /// channel-opens back toward the client.
    fn bind(
        &self,
        user: &str,
        bind_address: &str,
        bind_port: u16,
        ctx: ForwardContext,
    ) -> Result<u16>;
    /// Tear down a previously-bound listener. `Err` causes the server to
    /// reply `REQUEST_FAILURE`.
    fn unbind(&self, user: &str, bind_address: &str, bind_port: u16) -> Result<()>;
}

/// Per-binding handle a [`StreamlocalForwardHandler`] uses to ask the
/// per-connection server loop to open a `forwarded-streamlocal@openssh.com`
/// channel back to the client (OpenSSH extension; the Unix-socket analog of
/// [`ForwardContext`] / the wire side of `ssh -R /path/to/remote.sock:...`).
///
/// One instance is supplied to each successful call to
/// [`StreamlocalForwardHandler::bind`]; it stays valid for the lifetime of
/// that binding. The handler's accept-loop calls
/// [`StreamlocalForwardContext::open_forwarded_streamlocal`] for every
/// accepted Unix socket connection on the bound path. The call blocks until
/// the client confirms (returns a [`ChannelStream`]) or rejects (returns
/// `Err`).
#[derive(Clone)]
pub struct StreamlocalForwardContext {
    /// Sender into the per-connection streamlocal-open mpsc queue. The loop on
    /// the receiver end translates each request into a wire-level
    /// `SSH_MSG_CHANNEL_OPEN forwarded-streamlocal@openssh.com` and parks a
    /// reply slot until the matching `OPEN_CONFIRMATION` / `OPEN_FAILURE`
    /// lands.
    req_tx: Sender<StreamlocalOpenRequest>,
}

/// One pending server-initiated `forwarded-streamlocal@openssh.com` open.
/// Carries the bound socket path (echoed back per the extension) and a reply
/// slot for the resulting [`ChannelStream`].
pub(crate) struct StreamlocalOpenRequest {
    /// Path that was being listened on (echoed back to the client).
    socket_path: String,
    /// One-shot reply slot. `Ok(stream)` after `OPEN_CONFIRMATION`,
    /// `Err(_)` after `OPEN_FAILURE` or connection teardown.
    reply: std::sync::mpsc::SyncSender<Result<ChannelStream>>,
}

impl StreamlocalForwardContext {
    /// Used by the connection loop; not for user code.
    pub(crate) fn new(req_tx: Sender<StreamlocalOpenRequest>) -> Self {
        Self { req_tx }
    }

    /// Build a [`StreamlocalForwardContext`] whose
    /// [`Self::open_forwarded_streamlocal`] calls always fail (the request
    /// mpsc has no receiver). Useful for unit tests that only exercise
    /// `bind` / `unbind` and never dial the listener.
    #[doc(hidden)]
    pub fn for_test_no_opens() -> Self {
        let (tx, _rx) = mpsc::channel();
        drop(_rx);
        Self { req_tx: tx }
    }

    /// Ask the connection loop to open a `forwarded-streamlocal@openssh.com`
    /// channel toward the client. Blocks until the client confirms or rejects
    /// the open.
    ///
    /// On success returns a [`ChannelStream`] connected to the new channel.
    /// Drop the stream (or send EOF/Close via [`ChannelStream::into_raw`])
    /// when the Unix socket side hangs up.
    ///
    /// Returns `Err(Error::Protocol(_))` if the underlying SSH connection has
    /// gone away or the client rejected the open.
    pub fn open_forwarded_streamlocal(&self, socket_path: &str) -> Result<ChannelStream> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.req_tx
            .send(StreamlocalOpenRequest {
                socket_path: socket_path.to_string(),
                reply: tx,
            })
            .map_err(|_| Error::Protocol("forwarded-streamlocal: connection closed"))?;
        rx.recv()
            .map_err(|_| Error::Protocol("forwarded-streamlocal: reply dropped"))?
    }
}

/// Server-side hook for `streamlocal-forward@openssh.com` and
/// `cancel-streamlocal-forward@openssh.com` global requests (OpenSSH
/// extension; the inbound bookend of `ssh -R /path/to/remote.sock:...`, the
/// Unix-socket analog of [`TcpipForwardHandler`]).
///
/// The default implementation in
/// [`crate::forwarding::streamlocal::DefaultStreamlocalForwardHandler`] binds
/// a real Unix-domain socket, tracks it per-connection so cancel actually
/// unbinds, and — via the [`StreamlocalForwardContext`] passed to `bind` —
/// opens a server-initiated `forwarded-streamlocal@openssh.com` channel back
/// to the client for every accepted connection.
pub trait StreamlocalForwardHandler: Send + Sync {
    /// Bind a listener on `socket_path`. An `Err` causes the server to reply
    /// `REQUEST_FAILURE`.
    ///
    /// `ctx` is a per-binding handle the implementation typically clones into
    /// its accept-loop thread so it can request
    /// `forwarded-streamlocal@openssh.com` channel-opens back toward the
    /// client.
    fn bind(&self, user: &str, socket_path: &str, ctx: StreamlocalForwardContext) -> Result<()>;
    /// Tear down a previously-bound listener. `Err` causes the server to
    /// reply `REQUEST_FAILURE`.
    fn unbind(&self, user: &str, socket_path: &str) -> Result<()>;
}

/// Per-session-channel handle used by an [`AgentForwardHandler`] to ask the
/// per-connection server loop to open an `auth-agent@openssh.com` channel
/// back toward the client (OpenSSH pseudo-extension; same mechanism as
/// `forwarded-tcpip` but for ssh-agent traffic).
///
/// One instance is supplied to each successful
/// [`AgentForwardHandler::setup`]; it stays valid for the lifetime of that
/// session channel (i.e. until the channel closes and the dispatcher drops
/// the matching [`AgentForwardHandle`]).
#[derive(Clone)]
pub struct AgentForwardContext {
    /// Sender into the per-connection agent-open mpsc queue. The connection
    /// loop on the receiver end translates each request into an
    /// `SSH_MSG_CHANNEL_OPEN auth-agent@openssh.com` and parks the reply slot
    /// until the matching `OPEN_CONFIRMATION` / `OPEN_FAILURE` lands.
    req_tx: Sender<AgentOpenRequest>,
}

/// One pending server-initiated `auth-agent@openssh.com` open. Carries only
/// the reply slot — the channel-open itself has no extra payload per the
/// OpenSSH wire format.
pub(crate) struct AgentOpenRequest {
    /// One-shot reply slot. `Ok(stream)` after `OPEN_CONFIRMATION`,
    /// `Err(_)` after `OPEN_FAILURE` or connection teardown.
    reply: std::sync::mpsc::SyncSender<Result<ChannelStream>>,
}

impl AgentForwardContext {
    /// Used by the connection loop; not for user code.
    pub(crate) fn new(req_tx: Sender<AgentOpenRequest>) -> Self {
        Self { req_tx }
    }

    /// Build an [`AgentForwardContext`] whose [`Self::open_auth_agent`]
    /// calls always fail (the request mpsc has no receiver). Useful for
    /// unit tests that only exercise `setup` and never accept on the
    /// agent socket.
    #[doc(hidden)]
    pub fn for_test_no_opens() -> Self {
        let (tx, _rx) = mpsc::channel();
        drop(_rx);
        Self { req_tx: tx }
    }

    /// Ask the connection loop to open an `auth-agent@openssh.com` channel
    /// back toward the client. Blocks until the client confirms or rejects.
    ///
    /// On success returns a [`ChannelStream`] connected to the new channel.
    /// Drop the stream when the local Unix socket connection hangs up.
    ///
    /// Returns `Err(Error::Protocol(_))` if the underlying SSH connection
    /// has gone away or the client rejected the open.
    pub fn open_auth_agent(&self) -> Result<ChannelStream> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.req_tx
            .send(AgentOpenRequest { reply: tx })
            .map_err(|_| Error::Protocol("auth-agent: connection closed"))?;
        rx.recv()
            .map_err(|_| Error::Protocol("auth-agent: reply dropped"))?
    }
}

/// Handle returned by [`AgentForwardHandler::setup`]. The connection loop
/// inserts the handle into a per-session-channel map and drops it when the
/// session closes. Dropping the handle must tear down the listener thread
/// and unlink the on-disk socket.
#[non_exhaustive]
pub struct AgentForwardHandle {
    /// Path that should be exposed as `SSH_AUTH_SOCK` in the environment of
    /// programs spawned on this session. Typically inside `$XDG_RUNTIME_DIR`
    /// or `/tmp` with mode 0700.
    pub auth_sock_path: std::path::PathBuf,
    /// Stop guard: any `Send`/`Sync` value whose `Drop` impl terminates the
    /// accept loop and removes the socket. The dispatcher does not look
    /// inside this box — it just drops it on session close.
    pub stopper: Box<dyn core::any::Any + Send + Sync>,
}

impl AgentForwardHandle {
    /// Pair the `SSH_AUTH_SOCK` path with the guard whose `Drop` tears the
    /// listener down.
    pub fn new(
        auth_sock_path: std::path::PathBuf,
        stopper: Box<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        Self {
            auth_sock_path,
            stopper,
        }
    }
}

/// Server-side hook for `auth-agent-req@openssh.com`
/// (the channel request OpenSSH sends when the client asked for `-A`).
///
/// The default implementation in
/// [`crate::forwarding::agent::DefaultAgentForwardHandler`] binds a Unix
/// socket under `$XDG_RUNTIME_DIR` (or `/tmp` fallback) with mode 0600 and
/// — via the [`AgentForwardContext`] passed to `setup` — opens a
/// server-initiated `auth-agent@openssh.com` channel back to the client for
/// every accepted Unix socket connection.
///
/// Implementations must be safe to share across connections.
pub trait AgentForwardHandler: Send + Sync {
    /// Establish agent forwarding for a single session channel. Return a
    /// handle whose `auth_sock_path` is injected into the session's
    /// `SSH_AUTH_SOCK` env, and whose `stopper` is dropped (terminating the
    /// listener) when the session channel closes. An `Err` causes the
    /// server to reply `CHANNEL_FAILURE` and leave the env unchanged.
    fn setup(&self, user: &str, ctx: AgentForwardContext) -> Result<AgentForwardHandle>;
}

/// Per-session-channel handle used by an [`X11ForwardHandler`] to ask the
/// per-connection server loop to open an `x11` channel back toward the
/// client (RFC 4254 §6.3).
///
/// One instance is supplied to each successful
/// [`X11ForwardHandler::setup`]; it stays valid for the lifetime of that
/// session channel (i.e. until the channel closes and the dispatcher drops
/// the matching [`X11ForwardHandle`]).
#[derive(Clone)]
pub struct X11ForwardContext {
    /// Sender into the per-connection x11-open mpsc queue. The connection
    /// loop on the receiver end translates each request into an
    /// `SSH_MSG_CHANNEL_OPEN x11` and parks the reply slot until the
    /// matching `OPEN_CONFIRMATION` / `OPEN_FAILURE` lands.
    req_tx: Sender<X11OpenRequest>,
}

/// One pending server-initiated `x11` open. Carries the originator address
/// (reported back to the client in the `OPEN` payload) and a one-shot reply
/// slot.
pub(crate) struct X11OpenRequest {
    /// Originator host as advertised to the client.
    pub orig_host: String,
    /// Originator TCP port.
    pub orig_port: u32,
    /// One-shot reply slot. `Ok(stream)` after `OPEN_CONFIRMATION`,
    /// `Err(_)` after `OPEN_FAILURE` or connection teardown.
    pub reply: std::sync::mpsc::SyncSender<Result<ChannelStream>>,
}

impl X11ForwardContext {
    /// Used by the connection loop; not for user code.
    pub(crate) fn new(req_tx: Sender<X11OpenRequest>) -> Self {
        Self { req_tx }
    }

    /// Build an [`X11ForwardContext`] whose [`Self::open_x11`] calls always
    /// fail (the request mpsc has no receiver). Useful for unit tests that
    /// only exercise `setup` and never accept on the display socket.
    #[doc(hidden)]
    pub fn for_test_no_opens() -> Self {
        let (tx, _rx) = mpsc::channel();
        drop(_rx);
        Self { req_tx: tx }
    }

    /// Ask the connection loop to open an `x11` channel back toward the
    /// client. Blocks until the client confirms or rejects.
    ///
    /// `orig_host` / `orig_port` are advertised to the client as the
    /// originator of the X11 connection (per RFC 4254 §6.3.2).
    ///
    /// On success returns a [`ChannelStream`] connected to the new channel.
    /// Drop the stream when the local X-client TCP connection hangs up.
    ///
    /// Returns `Err(Error::Protocol(_))` if the underlying SSH connection
    /// has gone away or the client rejected the open.
    pub fn open_x11(&self, orig_host: String, orig_port: u32) -> Result<ChannelStream> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.req_tx
            .send(X11OpenRequest {
                orig_host,
                orig_port,
                reply: tx,
            })
            .map_err(|_| Error::Protocol("x11: connection closed"))?;
        rx.recv()
            .map_err(|_| Error::Protocol("x11: reply dropped"))?
    }
}

/// Handle returned by [`X11ForwardHandler::setup`]. The connection loop
/// inserts the handle into a per-session-channel map and drops it when the
/// session closes. Dropping the handle must tear down the listener thread
/// and release the display number.
#[non_exhaustive]
pub struct X11ForwardHandle {
    /// Display string to expose as `DISPLAY` in the environment of programs
    /// spawned on this session, typically `"localhost:<N>.<screen>"` where
    /// `N` is `display_number` and `screen` matches the request.
    pub display_env: String,
    /// X display number bound by this handle (e.g. `10` → TCP port `6010`).
    /// Useful for diagnostics; the dispatcher does not consume it.
    pub display_number: u16,
    /// Stop guard: any `Send`/`Sync` value whose `Drop` impl terminates the
    /// accept loop and releases the display. The dispatcher does not look
    /// inside this box — it just drops it on session close.
    pub stopper: Box<dyn core::any::Any + Send + Sync>,
}

impl X11ForwardHandle {
    /// Pair the `DISPLAY` string and display number with the guard whose
    /// `Drop` releases the listener.
    pub fn new(
        display_env: impl Into<String>,
        display_number: u16,
        stopper: Box<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        Self {
            display_env: display_env.into(),
            display_number,
            stopper,
        }
    }
}

/// Server-side hook for `x11-req` (the channel request OpenSSH sends when
/// the client asked for `-X` / `-Y`).
///
/// The default implementation in
/// [`crate::forwarding::x11::DefaultX11ForwardHandler`] binds a TCP listener
/// on `127.0.0.1:6000+N` for a fresh display number `N`, and — via the
/// [`X11ForwardContext`] passed to `setup` — opens a server-initiated
/// `x11` channel back to the client for every accepted X-client connection.
///
/// Implementations must be safe to share across connections. The
/// `auth_protocol` and `auth_cookie` fields of the original
/// `x11-req` are passed through so the handler can validate / store the
/// client's MIT-MAGIC-COOKIE-1 (used for cookie substitution on the wire).
pub trait X11ForwardHandler: Send + Sync {
    /// Establish X11 forwarding for a single session channel. Return a
    /// handle whose `display_env` is injected as `DISPLAY` in the session's
    /// env, and whose `stopper` is dropped (terminating the listener) when
    /// the session channel closes. An `Err` causes the server to reply
    /// `CHANNEL_FAILURE` and leave the env unchanged.
    fn setup(
        &self,
        user: &str,
        single_connection: bool,
        auth_protocol: &str,
        auth_cookie: &str,
        screen: u32,
        ctx: X11ForwardContext,
    ) -> Result<X11ForwardHandle>;
}

/// Server configuration: host keys, authentication, and the exec hook.
#[non_exhaustive]
pub struct Config {
    /// Host keys the server presents and signs the KEX with. At least one
    /// required.
    pub host_keys: Vec<Box<dyn HostKey + Send + Sync>>,
    /// User-authentication policy.
    pub authenticator: Arc<dyn AuthenticatorFactory>,
    /// Auth methods advertised in `USERAUTH_FAILURE`.
    pub allowed_auth_methods: Vec<&'static str>,
    /// Command handler invoked on `"exec"` channel requests when no
    /// [`ExecStreamHandler`] claims them.
    pub command_handler: Arc<dyn CommandHandler>,
    /// Optional stream-mode `"exec"` overlay. When set, the dispatcher
    /// calls [`ExecStreamHandler::claims`] *before* the synchronous
    /// [`CommandHandler`]; commands the overlay claims are dispatched on
    /// their own thread with a live [`ChannelStream`] via
    /// [`ExecStreamHandler::run`]. Used by sshd's in-process SCP handler
    /// to drive `scp -t` / `scp -f` without going through the
    /// buffered-then-flushed [`CommandHandler`].
    pub exec_stream_handler: Option<Arc<dyn ExecStreamHandler>>,
    /// Optional interactive-shell hook. When `None` (the default),
    /// `"pty-req"` and `"shell"` are rejected, matching the historical
    /// behaviour of this server.
    pub shell_handler: Option<Arc<dyn ShellHandler>>,
    /// Optional `"subsystem"` hook. When `None` (the default), all
    /// `subsystem` channel requests are rejected with `CHANNEL_FAILURE`.
    /// A typical implementation dispatches by `name` (`"sftp"`, …) and
    /// runs the protocol on the supplied [`ChannelStream`].
    pub subsystem_handler: Option<Arc<dyn SubsystemHandler>>,
    /// Subsystems served by running a command (`Subsystem name command` in
    /// `sshd_config`): a request for `name` runs `command` as an `exec`
    /// would. Consulted before [`Self::subsystem_handler`].
    pub subsystem_commands: BTreeMap<String, String>,
    /// Optional `direct-tcpip` hook. When `None` (the default), every
    /// `direct-tcpip` channel open is rejected with
    /// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`. Set this to
    /// [`crate::forwarding::direct::DefaultDirectTcpipHandler`] (or your
    /// own filter) to enable client-side `ssh -L` forwarding through this
    /// server.
    pub direct_tcpip_handler: Option<Arc<dyn DirectTcpipHandler>>,
    /// Optional `tcpip-forward` / `cancel-tcpip-forward` global-request
    /// hook (i.e. the server side of `ssh -R`). When `None` (the
    /// default), both requests reply `REQUEST_FAILURE`. Set this to
    /// [`crate::forwarding::reverse::DefaultTcpipForwardHandler`] to
    /// have the server bind a real listener; until the matching
    /// server-initiated `forwarded-tcpip` channel-open lands in a
    /// follow-up phase, accepted connections are dropped.
    pub tcpip_forward_handler: Option<Arc<dyn TcpipForwardHandler>>,
    /// Optional `direct-streamlocal@openssh.com` hook (the Unix-socket analog
    /// of [`Self::direct_tcpip_handler`]; `ssh -L local:/remote.sock`). When
    /// `None` (the default), every `direct-streamlocal@openssh.com` channel
    /// open is rejected with `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`. Set this
    /// to [`crate::forwarding::direct_streamlocal::DefaultDirectStreamlocalHandler`]
    /// (or your own filter) to enable it.
    pub direct_streamlocal_handler: Option<Arc<dyn DirectStreamlocalHandler>>,
    /// Optional `tun@openssh.com` hook (`ssh -w`). When `None` (the
    /// default), every tunnel open is rejected.
    pub tun_handler: Option<Arc<dyn TunHandler>>,
    /// Optional `streamlocal-forward@openssh.com` /
    /// `cancel-streamlocal-forward@openssh.com` global-request hook (the
    /// Unix-socket analog of [`Self::tcpip_forward_handler`]; the server side
    /// of `ssh -R /remote.sock:...`). When `None` (the default), both
    /// requests reply `REQUEST_FAILURE`. Set this to
    /// [`crate::forwarding::streamlocal::DefaultStreamlocalForwardHandler`] to
    /// have the server bind a real Unix-socket listener and open
    /// server-initiated `forwarded-streamlocal@openssh.com` channels back to
    /// the client.
    pub streamlocal_forward_handler: Option<Arc<dyn StreamlocalForwardHandler>>,
    /// Optional `auth-agent-req@openssh.com` channel-request hook (i.e. the
    /// server side of `ssh -A`). When `None` (the default), every
    /// `auth-agent-req@openssh.com` request is answered with `CHANNEL_FAILURE`
    /// and no agent socket is created. Set this to
    /// [`crate::forwarding::agent::DefaultAgentForwardHandler`] to bind a
    /// per-session Unix socket and proxy connections to the client's local
    /// agent via server-initiated `auth-agent@openssh.com` channel-opens.
    pub agent_forward_handler: Option<Arc<dyn AgentForwardHandler>>,
    /// Optional `x11-req` channel-request hook (i.e. the server side of
    /// `ssh -X` / `ssh -Y`). When `None` (the default), every `x11-req`
    /// request is answered with `CHANNEL_FAILURE` and no display is created.
    /// Set this to
    /// [`crate::forwarding::x11::DefaultX11ForwardHandler`] to bind a
    /// per-session TCP listener on `127.0.0.1:6000+N` and proxy accepted
    /// connections to the client via server-initiated `x11` channel-opens.
    pub x11_forward_handler: Option<Arc<dyn X11ForwardHandler>>,
    /// Optional callback invoked once per connection, after authentication
    /// has succeeded but before any channel request is processed. Returning
    /// `Err` aborts the connection. Typical use: drop privileges (setgid /
    /// initgroups / setuid) to `user` so all subsequent shell / exec /
    /// subsystem code runs as the authenticated user.
    pub on_session_open: Option<SessionOpenCallback>,
    /// Thresholds that trigger a re-key (RFC 4253 §9). Defaults to 1 GiB /
    /// 1 hour / `1u32 << 31` packets per direction.
    pub rekey_policy: RekeyPolicy,
    /// Allow-list of glob patterns matched against client-supplied
    /// `"env"` channel-request names (RFC 4254 §6.4). When empty (the
    /// default), every client env request is silently dropped.
    /// Patterns use the OpenSSH `AcceptEnv` syntax: literal names, with
    /// `*` and `?` wildcards. Matches against the names in
    /// [`HARD_BLOCKED_ENV_NAMES`] are always refused regardless of the
    /// allow-list. See [`Config::with_accept_env`].
    pub accept_env: Vec<String>,
    /// Pre-authentication inactivity timeout, applied to the socket
    /// between TCP accept and `userauth-success` (RFC 4252 — OpenSSH's
    /// `LoginGraceTime`). A peer that doesn't get past auth in this
    /// window has the connection dropped with `Error::Io`/`TimedOut`.
    /// Defaults to 120 seconds. Set to [`Duration::ZERO`] to disable.
    pub login_grace_time: Duration,
    /// Maximum number of connections handled concurrently by [`Server::serve`]
    /// (OpenSSH's `MaxStartups`-style ceiling, applied to fully-accepted
    /// connections rather than just unauthenticated ones). When the live
    /// handler count is at or above this cap, a freshly-accepted connection is
    /// closed immediately instead of spawning another handler thread — a
    /// pre-auth backpressure valve against thread-exhaustion floods. `None`
    /// means unlimited. Defaults to `Some(256)`. Has no effect on
    /// [`Server::accept_one`], which never spawns.
    pub max_connections: Option<usize>,
    /// `MaxAuthTries` fallback — the number of failed authentication attempts
    /// a peer may make on one connection before it is disconnected. An
    /// `sshd_config` `MaxAuthTries` in [`Config::policy`] (global or
    /// `Match`-scoped) takes precedence; this value applies when the policy
    /// doesn't set one, or when there is no policy at all. Defaults to
    /// `Some(`[`DEFAULT_MAX_AUTH_TRIES`]`)` (6, as in OpenSSH). `None` means
    /// unlimited and must be requested explicitly via
    /// [`Config::with_max_auth_tries`] — it lets a peer spend the whole
    /// `LoginGraceTime` guessing passwords, so only use it behind another
    /// rate limiter.
    pub max_auth_tries: Option<u32>,
    /// Per-connection ceiling on live remote-forward bindings — the sum of
    /// `tcpip-forward` and `streamlocal-forward@openssh.com` global requests
    /// accepted and not yet cancelled. Requests past the ceiling fail with
    /// `REQUEST_FAILURE` without touching the handler. `None` means
    /// unlimited. Defaults to `Some(`[`DEFAULT_MAX_FORWARD_BINDINGS`]`)`.
    pub max_forward_bindings: Option<usize>,
    /// `Ciphers` override (sshd_config) — advertised cipher preference list
    /// for both directions. `None` ⇒ built-in default.
    pub ciphers: Option<Vec<String>>,
    /// `MACs` override — advertised MAC preference list.
    pub macs: Option<Vec<String>>,
    /// `KexAlgorithms` override — advertised key-exchange list (no markers).
    pub kex_algorithms: Option<Vec<String>>,
    /// `HostKeyAlgorithms` override — preferred order for the advertised
    /// host-key algorithms. Intersected with the algorithms the loaded host
    /// keys can actually produce, so naming an algorithm we have no key for
    /// is a no-op rather than an error.
    pub host_key_algorithms: Option<Vec<String>>,
    /// `PubkeyAcceptedAlgorithms`, as far as `server-sig-algs` reflects it:
    /// an opt-in algorithm (the ML-DSA composite) named here is advertised
    /// there, as OpenSSH's sshd does. Acceptance itself is the
    /// [`Authenticator`]'s.
    pub pubkey_accepted_algorithms: Option<Vec<String>>,
    /// `PubkeyPostQuantumOnly`: accept publickey authentication only with
    /// post-quantum keys (`ssh-mldsa87-p384`, `ssh-mldsa44-ed25519` and its
    /// certificate), and user certificates only with a post-quantum CA
    /// signature. Enforced by the server itself, before the
    /// [`Authenticator`] is asked, and reflected in `server-sig-algs`.
    /// Default `false`.
    pub pubkey_post_quantum_only: bool,
    /// Parsed `sshd_config` policy (global options + `Match` blocks). When
    /// set, it is resolved per-connection — twice — to gate capabilities:
    /// once pre-auth with an address-only context (auth method set),
    /// once post-auth with the user/groups context (an [`EffectivePolicy`]).
    /// `None` ⇒ no policy gating beyond [`Self::allowed_auth_methods`] (the
    /// historical behaviour).
    pub policy: Option<Arc<crate::config::SshServerConfig>>,
    /// Resolves an authenticated user's supplementary group names for
    /// `Match group` / `AllowGroups` / `DenyGroups`. Called once per
    /// connection (post-auth) for every user uniformly. `None` ⇒ groups are
    /// unknown, so any group-dependent criterion never matches.
    pub group_resolver: Option<GroupResolver>,
    /// `Compression` (sshd_config) — startup-only. `Some(Compression::No)`
    /// advertises `none` only; `Delayed` (and `None`, the default) offers
    /// `zlib@openssh.com` (post-auth) then `none`; `Yes` additionally offers
    /// immediate `zlib`. Requires the `compress` feature to have any effect
    /// beyond `none`.
    pub compression: Option<crate::config::Compression>,
    /// Connection-wide `AuthenticationMethods` default (space-separated
    /// alternatives, each a comma-chain — e.g. `["publickey,password"]`). Empty
    /// ⇒ single-factor (any one advertised method suffices). A `Match` block may
    /// override this per user; the resolved value is handed to the authenticator
    /// via [`crate::auth::Authenticator::on_user_resolved`]. Set with
    /// [`Config::with_auth_methods`].
    pub default_auth_methods: Vec<String>,
    /// `CASignatureAlgorithms` — the signature algorithms a CA may use when
    /// signing a user certificate. Empty ⇒ the built-in default set
    /// (`config::algos::CA_SIGNATURE_DEFAULTS`). Threaded into the
    /// per-connection [`ServerAuth`] for certificate verification.
    pub ca_signature_algorithms: Vec<String>,
    /// `PubkeyAuthOptions` outside any `Match` block: `(touch-required,
    /// verify-required)` for security-key signatures.
    pub pubkey_auth_options: (bool, bool),
    /// `PubkeyAuthOptions max-pk-ok:N` outside any `Match` block: rejected
    /// public key queries that do not count against `MaxAuthTries`.
    pub max_pk_ok: u32,
    /// `VersionAddendum` — text appended (after a space) to the
    /// identification string the server sends. Empty ⇒ none.
    pub version_addendum: String,
    /// `ModuliFile` — picks the group a group-exchange key exchange offers.
    /// `None` ⇒ the built-in RFC 3526 groups.
    pub gex_group_selector: Option<crate::transport::GexGroupSelector>,
    /// Called after each completed key exchange with what it negotiated and
    /// whether it was a re-key (`WarnWeakCrypto` logging).
    pub on_kex: Option<KexCallback>,
    /// Looked up once per connection (after the key exchange): the peer's
    /// host name and the connection's routing domain, for `Match Host`
    /// (`UseDNS`) and `Match RDomain`. `None` ⇒ the host is the address and
    /// there is no routing domain.
    pub peer_names: Option<PeerNamesResolver>,
    /// `IPQoS`: told `true` when the connection is interactive (no channel,
    /// or only sessions with a pty), `false` once it carries bulk traffic
    /// (anything else), so it can set the socket's DSCP. Called with the
    /// first state once channels can open, then on every change.
    pub on_qos: Option<QosCallback>,
}

/// See [`Config::on_kex`].
pub type KexCallback = Arc<dyn Fn(&crate::transport::Negotiated, bool) + Send + Sync>;

/// See [`Config::on_qos`].
pub type QosCallback = Arc<dyn Fn(bool) + Send + Sync>;

/// What a [`PeerNamesResolver`] found out about a connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerNames {
    /// The peer's host name (`UseDNS yes`, forward-confirmed), `None` to
    /// use its address.
    pub host: Option<String>,
    /// The routing domain the connection arrived in, if any.
    pub rdomain: Option<String>,
}

impl PeerNames {
    /// Names for a connection.
    pub fn new(host: Option<String>, rdomain: Option<String>) -> Self {
        PeerNames { host, rdomain }
    }
}

/// See [`Config::peer_names`]: given the connection's socket and peer.
pub type PeerNamesResolver = Arc<dyn Fn(&TcpStream, SocketAddr) -> PeerNames + Send + Sync>;

/// Resolver from a user name to its supplementary group names. Boxed so the
/// binary can plug in an OS-backed implementation (e.g. `getgrouplist`)
/// without the library taking a `nix`/`libc` dependency.
pub type GroupResolver = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// Per-connection capability ceiling resolved from the `sshd_config` policy
/// after authentication. Built once per connection from the matching global +
/// `Match` options and consulted at the existing channel-dispatch points; it
/// never rebuilds handlers, it only gates the maximal set attached at startup.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EffectivePolicy {
    /// `AllowAgentForwarding` — when `Some(false)`, `auth-agent-req` is
    /// refused even if an agent-forward handler is attached.
    pub allow_agent_forwarding: Option<bool>,
    /// `X11Forwarding` — when `Some(false)`, `x11-req` is refused even if an
    /// X11 handler is attached.
    pub x11_forwarding: Option<bool>,
    /// `MaxSessions` — cap on simultaneously-open `session` channels. `None`
    /// ⇒ no cap.
    pub max_sessions: Option<u32>,
    /// `AllowTcpForwarding` — which TCP forwarding directions are permitted.
    /// `None` ⇒ default-allow (subject to a handler being attached).
    pub allow_tcp_forwarding: Option<crate::config::TcpForwarding>,
    /// `PermitOpen` — allowed `direct-tcpip` destinations. `None` ⇒ any;
    /// `Some(vec![])` ⇒ none.
    pub permit_open: Option<Vec<crate::config::HostPort>>,
    /// `PermitListen` — allowed `tcpip-forward` bind targets. `None` ⇒ any;
    /// `Some(vec![])` ⇒ none.
    pub permit_listen: Option<Vec<crate::config::HostPort>>,
    /// `GatewayPorts` — bind-interface policy for remote forwards. `None` ⇒
    /// default (`no`).
    pub gateway_ports: Option<crate::config::ServerGatewayPorts>,
    /// `ForceCommand` — overrides the client's exec/shell command. The
    /// original command is exposed as `SSH_ORIGINAL_COMMAND`.
    pub force_command: Option<String>,
    /// `PermitUserRC` — `Some(false)` ⇒ `~/.ssh/rc` never runs.
    pub permit_user_rc: Option<bool>,
    /// `SetEnv` — `NAME=value` set in every session, overriding the
    /// client's and the user's variables (first value of a name wins).
    pub set_env: Vec<String>,
    /// `PermitUserEnvironment` — `None` / `no` ⇒ `~/.ssh/environment` and
    /// `environment=` key options are ignored.
    pub permit_user_environment: Option<String>,
    /// `ChrootDirectory` — the directory the session is confined to. Passed to
    /// the [`Config::on_session_open`] hook so it can `chroot()` (while still
    /// root, before any `setuid`) — confining shell, exec, and the in-process
    /// SFTP subsystem alike. `None` ⇒ no chroot.
    pub chroot_directory: Option<String>,
    /// `ClientAliveInterval` in seconds. `None`/`0` ⇒ keepalive disabled.
    pub client_alive_interval: Option<u32>,
    /// `ClientAliveCountMax` — unanswered keepalives tolerated. `None` ⇒
    /// default 3.
    pub client_alive_count_max: Option<u32>,
    /// `UnusedConnectionTimeout` in seconds (`None`/`0` ⇒ never): close a
    /// connection with no open channel after this long.
    pub unused_connection_timeout: Option<u32>,
    /// `PrintMotd` — print `/etc/motd` for interactive shells. `None` ⇒
    /// default (no).
    pub print_motd: Option<bool>,
    /// `PermitTTY` — when `Some(false)`, `pty-req` is refused.
    pub permit_tty: Option<bool>,
    /// `DisableForwarding` — when `Some(true)`, every kind of forwarding (TCP,
    /// StreamLocal, agent, X11) is refused regardless of the other gates.
    pub disable_forwarding: Option<bool>,
    /// `AllowStreamLocalForwarding` — Unix-socket forwarding directions. It
    /// narrows, never widens, the `AllowTcpForwarding` ceiling that
    /// StreamLocal forwarding has always shared here. `None` ⇒ no extra gate.
    pub allow_stream_local_forwarding: Option<crate::config::TcpForwarding>,
    /// Capability gates from an authenticating **user certificate**. `Some`
    /// only when the connection authenticated with an OpenSSH user certificate;
    /// its extensions are *default-deny* — an absent `permit-*` extension
    /// refuses the corresponding capability (`pty-req`, port forwarding, agent
    /// forwarding, X11) for the whole connection, on top of (logically ANDed
    /// with) the `sshd_config` gates above. `None` ⇒ plain-key / password /
    /// keyboard-interactive auth: certificates impose no extra restriction.
    pub cert_caps: Option<crate::auth::AuthCertCaps>,
    /// This connection's `Subsystem` lines (name, command): a `Match`
    /// block's ahead of the global ones.
    pub subsystems: Option<Vec<(String, String)>>,
    /// `ExposeAuthInfo`: sessions get `SSH_USER_AUTH`.
    pub expose_auth_info: Option<bool>,
    /// The `SSH_USER_AUTH` file written for this connection, if any.
    pub auth_info_file: Option<String>,
    /// `ChannelTimeout`: `(type pattern, seconds)`, first match wins;
    /// `global` covers all channels together.
    pub channel_timeouts: Vec<(String, u32)>,
    /// `PermitTunnel`: the tun device modes that may be forwarded, as a
    /// mask (`1` point-to-point, `2` Ethernet). `None` ⇒ any, subject to a
    /// [`TunHandler`] being attached.
    pub permit_tunnel: Option<u32>,
}

impl EffectivePolicy {
    /// A policy that gates nothing (used when no `sshd_config` policy is set).
    pub fn unrestricted() -> Self {
        EffectivePolicy {
            allow_agent_forwarding: None,
            x11_forwarding: None,
            max_sessions: None,
            allow_tcp_forwarding: None,
            permit_open: None,
            permit_listen: None,
            gateway_ports: None,
            force_command: None,
            permit_user_rc: None,
            set_env: Vec::new(),
            permit_user_environment: None,
            chroot_directory: None,
            client_alive_interval: None,
            client_alive_count_max: None,
            unused_connection_timeout: None,
            print_motd: None,
            permit_tty: None,
            disable_forwarding: None,
            allow_stream_local_forwarding: None,
            cert_caps: None,
            subsystems: None,
            expose_auth_info: None,
            auth_info_file: None,
            channel_timeouts: Vec::new(),
            permit_tunnel: None,
        }
    }

    /// True iff a `pty-req` may be honoured. Plain-key/password auth always
    /// permits a PTY (subject to a shell handler being attached); a user
    /// certificate must carry the `permit-pty` extension (default-deny).
    fn pty_allowed(&self) -> bool {
        self.permit_tty != Some(false) && self.cert_caps.as_ref().is_none_or(|c| c.permit_pty)
    }

    /// True iff `~/.ssh/rc` may run (OpenSSH's do_rc_files): not refused by
    /// `PermitUserRC no` or the key / certificate, and no admin
    /// `ForceCommand`.
    fn user_rc_allowed(&self) -> bool {
        self.permit_user_rc != Some(false)
            && self.force_command.is_none()
            && self.cert_caps.as_ref().is_none_or(|c| c.permit_user_rc)
    }

    /// `DisableForwarding yes` in force.
    fn forwarding_disabled(&self) -> bool {
        self.disable_forwarding == Some(true)
    }

    /// True iff a `direct-streamlocal` open is permitted: the local TCP
    /// forwarding gate AND `AllowStreamLocalForwarding`.
    fn local_streamlocal_allowed(&self) -> bool {
        self.local_forwarding_allowed()
            && self
                .allow_stream_local_forwarding
                .is_none_or(|p| p.local_allowed())
    }

    /// True iff a `streamlocal-forward` bind is permitted: the remote TCP
    /// forwarding gate AND `AllowStreamLocalForwarding`.
    fn remote_streamlocal_allowed(&self) -> bool {
        self.remote_forwarding_allowed()
            && self
                .allow_stream_local_forwarding
                .is_none_or(|p| p.remote_allowed())
    }

    /// True iff agent forwarding is permitted: not refused by
    /// `AllowAgentForwarding no`, AND (for a user cert) the `permit-agent-
    /// forwarding` extension is present.
    fn agent_forwarding_allowed(&self) -> bool {
        !self.forwarding_disabled()
            && self.allow_agent_forwarding != Some(false)
            && self
                .cert_caps
                .as_ref()
                .is_none_or(|c| c.permit_agent_forwarding)
    }

    /// True iff X11 forwarding is permitted: not refused by `X11Forwarding no`,
    /// AND (for a user cert) the `permit-X11-forwarding` extension is present.
    fn x11_forwarding_allowed(&self) -> bool {
        !self.forwarding_disabled()
            && self.x11_forwarding != Some(false)
            && self
                .cert_caps
                .as_ref()
                .is_none_or(|c| c.permit_x11_forwarding)
    }

    /// True iff `direct-tcpip` (`ssh -L`) opens are permitted by
    /// `AllowTcpForwarding`, AND (for a user cert) the `permit-port-forwarding`
    /// extension is present. Default-allow when unset.
    fn local_forwarding_allowed(&self) -> bool {
        !self.forwarding_disabled()
            && self.allow_tcp_forwarding.is_none_or(|p| p.local_allowed())
            && self
                .cert_caps
                .as_ref()
                .is_none_or(|c| c.permit_port_forwarding)
    }

    /// True iff `tcpip-forward` (`ssh -R`) requests are permitted by
    /// `AllowTcpForwarding`, AND (for a user cert) the `permit-port-forwarding`
    /// extension is present. Default-allow when unset.
    fn remote_forwarding_allowed(&self) -> bool {
        !self.forwarding_disabled()
            && self.allow_tcp_forwarding.is_none_or(|p| p.remote_allowed())
            && self
                .cert_caps
                .as_ref()
                .is_none_or(|c| c.permit_port_forwarding)
    }

    /// True iff a `direct-tcpip` open to `(host, port)` is permitted by
    /// `PermitOpen`. Unset ⇒ any; empty list ⇒ none.
    fn permit_open_allows(&self, host: &str, port: u16) -> bool {
        let ok = |l: &Option<Vec<crate::config::HostPort>>| {
            l.as_ref()
                .is_none_or(|list| list.iter().any(|e| e.matches(host, port)))
        };
        ok(&self.permit_open) && self.cert_caps.as_ref().is_none_or(|c| ok(&c.permit_open))
    }

    /// True iff a `direct-tcpip` open to `(host, port)`, with the port as it
    /// came off the wire (a uint32), is permitted. A port that is not a TCP
    /// port (above 65535) never is — not even with `PermitOpen` unset, where
    /// the key's or certificate's `permitopen=` would otherwise go unasked.
    fn direct_tcpip_allows(&self, host: &str, port: u32) -> bool {
        u16::try_from(port).is_ok_and(|p| self.permit_open_allows(host, p))
    }

    /// True iff a `tcpip-forward` bind to `(host, port)` is permitted by
    /// `PermitListen`. Unset ⇒ any; empty list ⇒ none.
    fn permit_listen_allows(&self, host: &str, port: u16) -> bool {
        let ok = |l: &Option<Vec<crate::config::HostPort>>| {
            l.as_ref()
                .is_none_or(|list| list.iter().any(|e| e.matches(host, port)))
        };
        ok(&self.permit_listen) && self.cert_caps.as_ref().is_none_or(|c| ok(&c.permit_listen))
    }
}

/// Environment variable names that no [`Config::accept_env`] glob may
/// override. Mirrors the set OpenSSH refuses to import even with
/// `AcceptEnv *`: dynamic-linker preload knobs, shell init scripts that
/// run before the parent can sanitize the env, and identity names that
/// must follow `/etc/passwd` (not the peer).
pub const HARD_BLOCKED_ENV_NAMES: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_BIND_NOT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PATH",
    "SHELL",
    "HOME",
    "USER",
    "LOGNAME",
];

/// True when `name` matches `pattern` under the OpenSSH `AcceptEnv`
/// glob syntax: literal byte-match plus `*` (zero or more) / `?` (one).
/// No bracket sets, no escapes — same minimal grammar OpenSSH uses.
fn env_glob_match(pattern: &str, name: &str) -> bool {
    let pb = pattern.as_bytes();
    let nb = name.as_bytes();
    fn rec(p: &[u8], n: &[u8]) -> bool {
        let mut pi = 0usize;
        let mut ni = 0usize;
        while pi < p.len() {
            match p[pi] {
                b'*' => {
                    // Collapse runs of `*` so the recursion isn't quadratic.
                    while pi < p.len() && p[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == p.len() {
                        return true;
                    }
                    while ni <= n.len() {
                        if rec(&p[pi..], &n[ni..]) {
                            return true;
                        }
                        ni += 1;
                    }
                    return false;
                }
                b'?' => {
                    if ni >= n.len() {
                        return false;
                    }
                    pi += 1;
                    ni += 1;
                }
                c => {
                    if ni >= n.len() || n[ni] != c {
                        return false;
                    }
                    pi += 1;
                    ni += 1;
                }
            }
        }
        ni == n.len()
    }
    rec(pb, nb)
}

/// Decide whether a client-supplied `(name, _)` env pair should be
/// honoured. Returns `true` only when:
/// - `name` is a well-formed variable name (non-empty, no `=`, no NUL), AND
/// - `name` is not in [`HARD_BLOCKED_ENV_NAMES`], AND
/// - at least one pattern in `accept_env` matches it.
///
/// A name carrying `=` would otherwise smuggle a different variable into the
/// child's environment: `LD_PRELOAD=/x.so:FOO` is not the blocked name
/// `LD_PRELOAD`, yet lands in `environ` as `LD_PRELOAD=/x.so:FOO=<value>`.
pub(crate) fn env_name_accepted(name: &str, accept_env: &[String]) -> bool {
    if name.is_empty() || name.bytes().any(|b| b == b'=' || b == 0) {
        return false;
    }
    if HARD_BLOCKED_ENV_NAMES.contains(&name) {
        return false;
    }
    accept_env.iter().any(|pat| env_glob_match(pat, name))
}

impl Config {
    /// Build a minimal `Config` with the three required fields filled in
    /// and the re-key policy left at its RFC-default thresholds.
    pub fn new(
        host_keys: Vec<Box<dyn HostKey + Send + Sync>>,
        authenticator: Arc<dyn AuthenticatorFactory>,
        allowed_auth_methods: Vec<&'static str>,
        command_handler: Arc<dyn CommandHandler>,
    ) -> Self {
        Self {
            host_keys,
            authenticator,
            allowed_auth_methods,
            command_handler,
            exec_stream_handler: None,
            shell_handler: None,
            subsystem_handler: None,
            subsystem_commands: BTreeMap::new(),
            direct_tcpip_handler: None,
            tcpip_forward_handler: None,
            direct_streamlocal_handler: None,
            tun_handler: None,
            streamlocal_forward_handler: None,
            agent_forward_handler: None,
            x11_forward_handler: None,
            on_session_open: None,
            rekey_policy: RekeyPolicy::default(),
            accept_env: Vec::new(),
            login_grace_time: Duration::from_secs(120),
            max_connections: Some(256),
            max_auth_tries: Some(DEFAULT_MAX_AUTH_TRIES),
            max_forward_bindings: Some(DEFAULT_MAX_FORWARD_BINDINGS),
            ciphers: None,
            macs: None,
            kex_algorithms: None,
            host_key_algorithms: None,
            pubkey_accepted_algorithms: None,
            pubkey_post_quantum_only: false,
            policy: None,
            group_resolver: None,
            compression: None,
            default_auth_methods: Vec::new(),
            ca_signature_algorithms: Vec::new(),
            pubkey_auth_options: (false, false),
            max_pk_ok: crate::auth::DEFAULT_MAX_PK_OK,
            version_addendum: String::new(),
            gex_group_selector: None,
            on_kex: None,
            peer_names: None,
            on_qos: None,
        }
    }

    /// The identification string this server sends (without CR LF):
    /// [`crate::transport::version::LOCAL_VERSION`], plus the
    /// `VersionAddendum`.
    pub fn local_version(&self) -> String {
        let base = crate::transport::version::LOCAL_VERSION;
        if self.version_addendum.is_empty() {
            base.to_string()
        } else {
            alloc::format!("{base} {}", self.version_addendum)
        }
    }

    /// Set the connection-wide `AuthenticationMethods` default — the
    /// multi-factor chain set handed to the authenticator's
    /// [`crate::auth::Authenticator::on_user_resolved`] hook. Each entry is one
    /// space-separated alternative, itself a comma-separated chain of required
    /// factors (e.g. `"publickey,password"`). Empty (the default) ⇒
    /// single-factor: any one advertised method suffices.
    pub fn with_auth_methods(mut self, methods: Vec<String>) -> Self {
        self.default_auth_methods = methods;
        self
    }

    /// Attach a parsed `sshd_config` policy. The policy is resolved
    /// per-connection (pre- and post-auth) to gate the auth method set,
    /// banner, and forwarding capabilities. Without it, only
    /// [`Self::allowed_auth_methods`] applies.
    pub fn with_policy(mut self, policy: Arc<crate::config::SshServerConfig>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Attach a [`GroupResolver`] used by `Match group` / `AllowGroups` /
    /// `DenyGroups`. Invoked once per connection (post-auth) for every user.
    pub fn with_group_resolver(mut self, resolver: GroupResolver) -> Self {
        self.group_resolver = Some(resolver);
        self
    }

    /// Override the advertised crypto-algorithm preference lists (from
    /// `sshd_config`: `Ciphers`, `MACs`, `KexAlgorithms`,
    /// `HostKeyAlgorithms`). Each argument is an already-resolved list (list
    /// modifiers applied, names validated) or `None` to keep the built-in
    /// default for that category.
    ///
    /// The strict-kex markers are re-appended by the KEXINIT builder
    /// regardless of any `KexAlgorithms` override; `HostKeyAlgorithms` is
    /// used as a preference order and then intersected with the host-key
    /// algorithms the loaded keys can actually produce.
    pub fn with_algorithms(
        mut self,
        ciphers: Option<Vec<String>>,
        macs: Option<Vec<String>>,
        kex_algorithms: Option<Vec<String>>,
        host_key_algorithms: Option<Vec<String>>,
    ) -> Self {
        self.ciphers = ciphers;
        self.macs = macs;
        self.kex_algorithms = kex_algorithms;
        self.host_key_algorithms = host_key_algorithms;
        self
    }

    /// Replace the env-request allow-list. Each entry is a name pattern
    /// matched against the `name` field of incoming `"env"` channel
    /// requests (RFC 4254 §6.4); the pattern grammar is the OpenSSH
    /// `AcceptEnv` subset (`*`, `?`). Names in
    /// [`HARD_BLOCKED_ENV_NAMES`] (`LD_PRELOAD`, `PATH`, `HOME`, …) are
    /// always refused — they cannot be re-enabled by listing them.
    ///
    /// The default is empty, i.e. every client env request is dropped.
    pub fn with_accept_env(mut self, patterns: Vec<String>) -> Self {
        self.accept_env = patterns;
        self
    }

    /// Set the pre-authentication inactivity timeout (OpenSSH's
    /// `LoginGraceTime`). The socket carries this read-timeout from
    /// banner exchange through to `userauth-success`; after auth the
    /// timeout is cleared. Defaults to 120 seconds. Pass
    /// [`Duration::ZERO`] to disable.
    pub fn with_login_grace_time(mut self, dur: Duration) -> Self {
        self.login_grace_time = dur;
        self
    }

    /// Set the maximum number of connections [`Server::serve`] will handle
    /// concurrently. When the live handler count reaches this cap, newly
    /// accepted connections are closed immediately (the accept loop keeps
    /// running) rather than spawning an unbounded number of handler threads.
    /// `None` disables the cap (unlimited). Defaults to `Some(256)`.
    pub fn with_max_connections(mut self, max: Option<usize>) -> Self {
        self.max_connections = max;
        self
    }

    /// Set the fallback `MaxAuthTries` (failed auth attempts tolerated per
    /// connection) used when the `sshd_config` policy doesn't set one. Defaults
    /// to `Some(`[`DEFAULT_MAX_AUTH_TRIES`]`)`. Passing `None` removes the cap
    /// entirely — see [`Config::max_auth_tries`] for why that is a bad idea on
    /// an exposed listener.
    pub fn with_max_auth_tries(mut self, max: Option<u32>) -> Self {
        self.max_auth_tries = max;
        self
    }

    /// Set the per-connection ceiling on live `tcpip-forward` /
    /// `streamlocal-forward` bindings. Defaults to
    /// `Some(`[`DEFAULT_MAX_FORWARD_BINDINGS`]`)`; `None` disables the cap.
    pub fn with_max_forward_bindings(mut self, max: Option<usize>) -> Self {
        self.max_forward_bindings = max;
        self
    }

    /// Attach a `ShellHandler` to this config. Without a handler, `"shell"`
    /// (and `"pty-req"`) channel requests are rejected with
    /// `CHANNEL_FAILURE`; with one, the server invokes
    /// [`ShellHandler::spawn`] when the client sends `"shell"`.
    pub fn with_shell(mut self, handler: Arc<dyn ShellHandler>) -> Self {
        self.shell_handler = Some(handler);
        self
    }

    /// Serve subsystem `name` by running `command` (through the
    /// [`CommandHandler`] / shell path an `exec` request takes).
    pub fn with_subsystem_command(mut self, name: &str, command: &str) -> Self {
        self.subsystem_commands
            .insert(name.to_string(), command.to_string());
        self
    }

    /// Attach a `SubsystemHandler` to this config. Without a handler, any
    /// `"subsystem"` channel request is rejected.
    pub fn with_subsystem(mut self, handler: Arc<dyn SubsystemHandler>) -> Self {
        self.subsystem_handler = Some(handler);
        self
    }

    /// Attach an `ExecStreamHandler` overlay. The dispatcher consults it
    /// **before** the synchronous [`CommandHandler`] on every `"exec"`
    /// channel request; handlers that return `None` fall through to
    /// the existing buffered path. Used by sshd's in-process SCP support.
    pub fn with_exec_stream_handler(mut self, handler: Arc<dyn ExecStreamHandler>) -> Self {
        self.exec_stream_handler = Some(handler);
        self
    }

    /// Attach a `DirectTcpipHandler`. Without one, all `direct-tcpip`
    /// channel opens (i.e. `ssh -L`) are rejected with
    /// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
    pub fn with_direct_tcpip(mut self, handler: Arc<dyn DirectTcpipHandler>) -> Self {
        self.direct_tcpip_handler = Some(handler);
        self
    }

    /// Attach a `TcpipForwardHandler`. Without one, every
    /// `tcpip-forward` / `cancel-tcpip-forward` global request (i.e.
    /// `ssh -R`) is answered with `REQUEST_FAILURE`.
    pub fn with_tcpip_forward(mut self, handler: Arc<dyn TcpipForwardHandler>) -> Self {
        self.tcpip_forward_handler = Some(handler);
        self
    }

    /// Attach a [`TunHandler`]: tunnel forwarding (`ssh -w`) is then
    /// allowed where `PermitTunnel` allows it.
    pub fn with_tun(mut self, handler: Arc<dyn TunHandler>) -> Self {
        self.tun_handler = Some(handler);
        self
    }

    /// Attach a `DirectStreamlocalHandler`. Without one, every
    /// `direct-streamlocal@openssh.com` channel open (i.e.
    /// `ssh -L local:/remote.sock`) is rejected with
    /// `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
    pub fn with_direct_streamlocal(mut self, handler: Arc<dyn DirectStreamlocalHandler>) -> Self {
        self.direct_streamlocal_handler = Some(handler);
        self
    }

    /// Attach a `StreamlocalForwardHandler`. Without one, every
    /// `streamlocal-forward@openssh.com` / `cancel-streamlocal-forward@openssh.com`
    /// global request (i.e. `ssh -R /remote.sock:...`) is answered with
    /// `REQUEST_FAILURE`.
    pub fn with_streamlocal_forward(mut self, handler: Arc<dyn StreamlocalForwardHandler>) -> Self {
        self.streamlocal_forward_handler = Some(handler);
        self
    }

    /// Attach an `AgentForwardHandler`. Without one, every
    /// `auth-agent-req@openssh.com` channel request (i.e. `ssh -A`) is
    /// answered with `CHANNEL_FAILURE` and no agent forwarding is set up.
    pub fn with_agent_forward(mut self, handler: Arc<dyn AgentForwardHandler>) -> Self {
        self.agent_forward_handler = Some(handler);
        self
    }

    /// Attach an `X11ForwardHandler`. Without one, every `x11-req` channel
    /// request (i.e. `ssh -X` / `ssh -Y`) is answered with `CHANNEL_FAILURE`
    /// and no display is bound.
    pub fn with_x11_forward(mut self, handler: Arc<dyn X11ForwardHandler>) -> Self {
        self.x11_forward_handler = Some(handler);
        self
    }

    /// Register a callback fired once per connection between
    /// `userauth_success` and the channel loop. Use this to drop privileges
    /// to the authenticated user. The [`SessionOpenContext`] carries the
    /// resolved `ChrootDirectory` (an implementation that `setuid`s should
    /// `chroot()` to it first, while still root) and `PrintMotd`. Returning
    /// `Err` aborts the connection.
    pub fn on_session_open<F>(mut self, f: F) -> Self
    where
        F: Fn(&SessionOpenContext<'_>) -> Result<()> + Send + Sync + 'static,
    {
        self.on_session_open = Some(Arc::new(f));
        self
    }
}

/// Per-connection authenticator factory.
///
/// `ServerAuth` owns its `Box<dyn Authenticator>`, and `Authenticator`
/// itself is `&mut self`-stateful (rate limits, partial accepts, ...).
/// Building a fresh authenticator per connection avoids cross-connection
/// state bleed and the `Sync` requirement on user code.
pub trait AuthenticatorFactory: Send + Sync {
    /// Build a fresh authenticator for one connection.
    fn build(&self) -> Box<dyn Authenticator>;

    /// Build a fresh authenticator for one connection, told the peer's
    /// resolved address. The default ignores `peer` and delegates to
    /// [`Self::build`]; factories that match `AllowUsers`/`DenyUsers`
    /// `user@host` patterns override this to capture the peer for the
    /// host half of the match. `peer` is `None` when the address is the
    /// unspecified placeholder (e.g. an in-process test transport).
    fn build_with_peer(&self, peer: Option<&str>) -> Box<dyn Authenticator> {
        let _ = peer;
        self.build()
    }
}

impl<F> AuthenticatorFactory for F
where
    F: Fn() -> Box<dyn Authenticator> + Send + Sync,
{
    fn build(&self) -> Box<dyn Authenticator> {
        (self)()
    }
}

/// A blocking SSH server.
pub struct Server {
    listener: TcpListener,
    cfg: Arc<Config>,
}

impl Server {
    /// Bind the server to `addr`. Validates that at least one host key is
    /// configured.
    pub fn bind<A: ToSocketAddrs>(addr: A, cfg: Config) -> Result<Self> {
        if cfg.host_keys.is_empty() {
            return Err(Error::Protocol("server: no host keys configured"));
        }
        let listener = TcpListener::bind(addr)?;
        Ok(Self {
            listener,
            cfg: Arc::new(cfg),
        })
    }

    /// Local socket address (useful when binding to port 0).
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one connection and handle it on the current thread, blocking
    /// until the session closes. Intended for single-connection test harnesses.
    pub fn accept_one(&mut self) -> Result<()> {
        let (stream, peer) = self.listener.accept()?;
        handle_session_with_peer(stream, peer, self.cfg.clone())
    }

    /// Accept connections forever, spawning a fresh thread per connection.
    ///
    /// Two pre-auth DoS guards apply here (neither affects [`accept_one`],
    /// which never spawns):
    ///
    /// * **Bounded concurrency** — at most [`Config::max_connections`] handler
    ///   threads run at once. When the live count is at the cap, a newly
    ///   accepted connection is dropped (closed) immediately and the accept
    ///   loop continues, instead of spawning unboundedly.
    /// * **Non-panicking spawn** — the OS refusing a new thread
    ///   (`thread::Builder::spawn` returning `Err`, e.g. `EAGAIN` under a
    ///   thread/PID-exhaustion flood) drops that one connection and continues
    ///   accepting, rather than panicking and killing the whole accept loop.
    ///
    /// A failed `accept()` ends the loop only when the listener itself is
    /// unusable (a bad or non-socket descriptor, an invalid argument). A
    /// connection that went away before it was accepted is skipped, and
    /// running out of descriptors or memory pauses the loop briefly before it
    /// tries again, so load on the host cannot stop the server for good.
    ///
    /// [`accept_one`]: Server::accept_one
    pub fn serve(&mut self) -> Result<()> {
        let live = Arc::new(AtomicUsize::new(0));
        loop {
            let (stream, peer) = match self.listener.accept() {
                Ok(accepted) => accepted,
                Err(e) => match classify_accept_error(&e) {
                    AcceptFailure::Retry => continue,
                    AcceptFailure::Backoff => {
                        thread::sleep(ACCEPT_BACKOFF);
                        continue;
                    }
                    AcceptFailure::Fatal => return Err(e.into()),
                },
            };

            // Backpressure: refuse (close) once we're at the concurrency cap.
            // We reserve the slot up front so the check and the increment are a
            // single atomic step; the reservation is rolled back if the cap is
            // exceeded or the spawn fails.
            if let Some(max) = self.cfg.max_connections {
                let prev = live.fetch_add(1, Ordering::AcqRel);
                if prev >= max {
                    live.fetch_sub(1, Ordering::AcqRel);
                    // Drop `stream`: closes the socket, refusing the peer.
                    drop(stream);
                    continue;
                }
            } else {
                live.fetch_add(1, Ordering::AcqRel);
            }

            let cfg = self.cfg.clone();
            // `ConnGuard::Drop` decrements `live` whether the handler returns
            // normally, errors, or panics — keeping the counter accurate.
            let guard = ConnGuard { live: live.clone() };
            let spawn = thread::Builder::new()
                .name("puressh-conn".into())
                .spawn(move || {
                    let _guard = guard;
                    let _ = handle_session_with_peer(stream, peer, cfg);
                });

            if spawn.is_err() {
                // The OS refused the thread (e.g. EAGAIN). The handler never
                // ran, so its `ConnGuard` was consumed by the closure and
                // dropped here on the spawn failure path, releasing the slot.
                // `stream` was moved into the closure and is dropped with it,
                // closing the socket. Keep accepting rather than panicking.
                continue;
            }
        }
    }
}

/// How long [`Server::serve`] waits before retrying `accept()` after an error
/// that retrying at once would only repeat (descriptor or memory exhaustion).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// What [`Server::serve`] does about a failed `accept()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptFailure {
    /// The error concerns one connection (or a signal): accept the next.
    Retry,
    /// The host is short of a resource, or the error is not one we know:
    /// wait [`ACCEPT_BACKOFF`], then accept again.
    Backoff,
    /// The listener is unusable: stop serving.
    Fatal,
}

/// Classify an `accept()` error for [`Server::serve`]. Only errors that mean
/// the listening socket itself is broken are fatal; anything unrecognised is
/// retried after a pause, so it can neither stop the server nor spin it.
fn classify_accept_error(e: &std::io::Error) -> AcceptFailure {
    match e.kind() {
        // The peer gave up (or the network dropped it) while the connection
        // sat in the backlog, or a signal arrived. Each such error uses up a
        // backlog entry or a signal, so retrying at once cannot spin.
        ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::Interrupted
        | ErrorKind::NetworkDown
        | ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable => return AcceptFailure::Retry,
        // Nothing to accept on a listener that does not block (or has a
        // timeout): wait rather than spin.
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::OutOfMemory => {
            return AcceptFailure::Backoff;
        }
        ErrorKind::InvalidInput => return AcceptFailure::Fatal,
        _ => {}
    }
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        if matches!(
            e.raw_os_error().map(Errno::from_raw),
            Some(Errno::EBADF | Errno::ENOTSOCK | Errno::EINVAL)
        ) {
            return AcceptFailure::Fatal;
        }
    }
    #[cfg(windows)]
    if let Some(code) = e.raw_os_error() {
        // WSAEBADF, WSAEINVAL, WSAENOTSOCK, WSANOTINITIALISED.
        const FATAL: [i32; 4] = [10009, 10022, 10038, 10093];
        if FATAL.contains(&code) {
            return AcceptFailure::Fatal;
        }
    }
    // EMFILE / ENFILE / ENOBUFS / ENOMEM and whatever else the platform
    // reports: the listener is still good, but retrying at once would fail
    // the same way.
    AcceptFailure::Backoff
}

/// RAII slot guard for [`Server::serve`]'s bounded-concurrency counter.
/// Decrements the live-connection count on drop, so the slot is released
/// exactly once whether the handler thread returns, errors, or unwinds.
struct ConnGuard {
    live: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Run one SSH session on `stream` to completion (handshake, auth, channel
/// loop). Returns when the peer disconnects or an error is fatal.
///
/// Exposed primarily for binaries that want their own accept loop — for
/// example, an `sshd` that `fork()`s before invoking this so the daemon
/// can be restarted independently of live sessions.
pub fn handle_session(stream: TcpStream, cfg: Arc<Config>) -> Result<()> {
    // Derive the peer from the socket itself so the historical entry point
    // keeps working; callers that already have the accepted peer address
    // should prefer `handle_session_with_peer` to avoid the extra syscall.
    let peer = stream
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    handle_session_with_peer(stream, peer, cfg)
}

/// Like [`handle_session`] but takes the already-known peer address (as
/// returned by `TcpListener::accept`). The peer address and the socket's
/// local address feed the per-connection `sshd_config` `Match` resolution
/// (`Match address` / `localaddress` / `localport`).
pub fn handle_session_with_peer(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: Arc<Config>,
) -> Result<()> {
    let local = stream.local_addr().ok();
    handle_connection_inner(stream, peer, local, cfg)
}

/// Like [`handle_session_with_peer`] with the local address given too:
/// `None` when the stream is a stand-in for a connection whose own
/// addresses are unknown (`sshd -i` on a pipe), so that `Match
/// LocalAddress` / `LocalPort` match nothing.
pub fn handle_session_with_addrs(
    stream: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    cfg: Arc<Config>,
) -> Result<()> {
    handle_connection_inner(stream, peer, local, cfg)
}

/// Normalize a pre-auth I/O outcome into something the caller can treat
/// as "clean disconnect" without conflating it with a true protocol
/// error. Read-timeouts (the socket-level `LoginGraceTime` deadline) and
/// the would-block flavour of the same arrive as `io::ErrorKind::TimedOut`
/// or `WouldBlock`; we rewrap them as a fresh `TimedOut` so call sites
/// don't have to know the platform's spelling.
fn map_preauth_timeout<T>(r: Result<T>) -> Result<T> {
    match r {
        Err(Error::Io(e)) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Err(Error::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "pre-auth inactivity timeout (LoginGraceTime)",
            )))
        }
        other => other,
    }
}

fn handle_connection_inner(
    mut stream: TcpStream,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    cfg: Arc<Config>,
) -> Result<()> {
    stream.set_nodelay(true)?;

    // RFC 4252 / OpenSSH "LoginGraceTime": cap the time the peer can
    // sit between TCP accept and userauth-success. This is an ABSOLUTE
    // deadline for the whole pre-auth phase, not a per-read inactivity
    // window — a slow-loris peer that dribbles one byte per (grace-ε)
    // interval must not be able to extend the budget forever. Each
    // blocking pre-auth read (banner exchange, KEX, auth) re-arms the
    // socket read timeout to the time *remaining* until `deadline`; once
    // the deadline elapses the read fails with the pre-auth timeout error.
    // `grace.is_zero()` ⇒ no budget (`deadline` stays `None`).
    let grace = cfg.login_grace_time;
    let deadline = if grace.is_zero() {
        None
    } else {
        Some(Instant::now() + grace)
    };

    // Sans-IO transport engine: owns the codec, KEX runner, re-key, and all
    // transport-message routing (version exchange, EXT_INFO, PING/PONG, KEX).
    // The frontend pumps it via `srv_send` / `srv_read` and supplies the clock
    // and the pre-auth deadline.
    let mut driver = ServerDriver::new(cfg.clone());
    driver.start(Instant::now())?;
    map_preauth_timeout(srv_drive_handshake(&mut stream, &mut driver, deadline))?;
    let session_id = driver.session_id().to_vec();

    // An IPv4 peer of a dual-stack listener arrives IPv4-mapped; everything
    // below (name lookup, `Match`, the authenticator) wants the IPv4 form.
    let peer = canonical_addr(peer);

    // The peer's host name (`UseDNS`) and routing domain, for `Match`.
    let names = cfg
        .peer_names
        .as_ref()
        .map(|resolve| resolve(&stream, peer))
        .unwrap_or_default();
    let _names = ConnNamesGuard::set(names);

    // Phase 1 (pre-auth): resolve the policy with an address-only context.
    // This yields the auth method set advertised to the client. `None`
    // policy ⇒ fall back to the static `allowed_auth_methods`.
    let peer_ip = ip_string(&peer);
    let local_ip = local.and_then(|a| ip_string(&a));
    let local_port = local.map(|a| a.port());
    let preauth = resolve_preauth_policy(&cfg, peer_ip.as_deref(), local_ip.as_deref(), local_port);

    let (user, cert_caps, auth_info) = map_preauth_timeout(do_server_auth(
        &mut stream,
        &mut driver,
        &cfg,
        session_id,
        &preauth,
        peer_ip.as_deref(),
        local_ip.as_deref(),
        local_port,
        deadline,
    ))?;

    // Past userauth-success: lift the grace timeout. The connection
    // loop installs its own short read timeout (50 ms) on demand when
    // it has work to drain; we don't want the grace deadline tripping
    // mid-session on a keep-alive lull.
    if !grace.is_zero() {
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
    }

    // Phase 2 (post-auth): resolve the policy with the full user/groups
    // context to build the per-connection capability ceiling. Resolved
    // *before* the privilege-drop hook so the hook can act on policy that
    // must take effect while we are still root — notably `ChrootDirectory`,
    // which must `chroot()` before `setuid` (chroot needs root).
    let groups = resolve_user_groups(&cfg, &user);
    let mut effective = resolve_effective_policy(
        &cfg,
        &user,
        groups.as_deref(),
        peer_ip.as_deref(),
        local_ip.as_deref(),
        local_port,
    );

    // Fold the authenticating user certificate's capability gates into the
    // per-connection ceiling (see `fold_cert_caps`). Plain-key / password auth
    // leaves `cert_caps` `None`, so nothing here changes their behaviour.
    if let Some(caps) = cert_caps {
        fold_cert_caps(&mut effective, caps);
    }

    // Connection-level hook: drop privileges to the authenticated user
    // before any shell / exec / subsystem runs. After this call all I/O on
    // this connection happens as `user`, including the in-process SFTP
    // subsystem and any forked exec children. The hook is also told the
    // resolved `ChrootDirectory` (if any) so it can `chroot()` while still
    // root, before its own `setuid`.
    if let Some(hook) = cfg.on_session_open.clone() {
        let ctx = SessionOpenContext {
            user: &user,
            chroot_directory: effective.chroot_directory.as_deref(),
            print_motd: effective.print_motd.unwrap_or(false),
        };
        hook(&ctx)?;
    }

    // `ExposeAuthInfo`: the methods that succeeded, in a file of the user's
    // own (written after the privilege drop), removed with the connection.
    if effective.expose_auth_info == Some(true) && !auth_info.is_empty() {
        effective.auth_info_file = write_auth_info_file(&auth_info);
    }
    let _remove_auth_info = RemoveOnDrop(effective.auth_info_file.clone());

    // RFC 4253 §6.2: zlib@openssh.com starts compressing here.
    driver.notify_auth_success();

    driver.set_rekey_policy(cfg.rekey_policy);
    let r = do_connection_phase(&mut stream, &mut driver, &cfg, &user, &effective);

    let _ = srv_send_disconnect(
        &mut stream,
        &mut driver,
        SSH_DISCONNECT_BY_APPLICATION,
        "closing session",
    );
    r
}

/// Write `info` to a new `/tmp/sshauth.XXXXXXXXXXXXXXX` file readable by
/// its owner only (OpenSSH's `prepare_auth_info_file`); its path, or `None`
/// when it could not be written.
fn write_auth_info_file(info: &str) -> Option<String> {
    use purecrypto::rng::{OsRng, RngCore};
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for _ in 0..8 {
        let mut raw = [0u8; 15];
        OsRng.fill_bytes(&mut raw);
        let name: String = raw
            .iter()
            .map(|b| CHARS[*b as usize % CHARS.len()] as char)
            .collect();
        let path = alloc::format!("/tmp/sshauth.{name}");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&path) {
            Ok(mut f) => {
                if f.write_all(info.as_bytes()).is_ok() {
                    return Some(path);
                }
                let _ = std::fs::remove_file(&path);
                return None;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Removes a file when dropped.
struct RemoveOnDrop(Option<String>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// `addr` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) turned back
/// into the IPv4 address it stands for; any other address unchanged.
fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// The textual form of a socket address's IP (no port). Returns `None` for
/// the unspecified placeholder so a `Match address` never matches a missing
/// address.
///
/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, how an IPv4 peer appears on
/// a dual-stack listener) is given in its IPv4 form, so that `Match Address
/// 198.51.100.0/24`, `LocalAddress` and an authenticator's `from=` see the
/// address they were written for.
fn ip_string(addr: &SocketAddr) -> Option<String> {
    let ip = addr.ip().to_canonical();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

/// Fold an authenticating user certificate's capability gates into the
/// per-connection ceiling.
///
/// The certificate's extensions are default-deny (an absent `permit-*` refuses
/// pty/forwarding/agent/X11) and AND with the `sshd_config` gates already
/// resolved into `effective`. Its `force-command` critical option converges
/// with the config `ForceCommand` machinery with OpenSSH's precedence
/// (`session.c` `do_exec`): the administrator's `ForceCommand`
/// (`adm_forced_command`) wins; the certificate's `force-command` only applies
/// when the config sets none. A cert can therefore never *loosen* what the
/// operator forced.
fn fold_cert_caps(effective: &mut EffectivePolicy, caps: crate::auth::AuthCertCaps) {
    if effective.force_command.is_none()
        && let Some(forced) = caps.force_command.clone()
    {
        effective.force_command = Some(forced);
    }
    effective.cert_caps = Some(caps);
}

std::thread_local! {
    /// The [`PeerNames`] of the connection this thread is serving (one
    /// connection's handshake, authentication and policy resolution run on
    /// one thread).
    static CONN_NAMES: core::cell::RefCell<PeerNames> =
        core::cell::RefCell::new(PeerNames::default());
}

/// This thread's connection's [`PeerNames`].
fn conn_names() -> PeerNames {
    CONN_NAMES.with(|n| n.borrow().clone())
}

/// Holds a connection's [`PeerNames`] in [`CONN_NAMES`] while it is served.
struct ConnNamesGuard;

impl ConnNamesGuard {
    fn set(names: PeerNames) -> Self {
        CONN_NAMES.with(|n| *n.borrow_mut() = names);
        ConnNamesGuard
    }
}

impl Drop for ConnNamesGuard {
    fn drop(&mut self) {
        CONN_NAMES.with(|n| *n.borrow_mut() = PeerNames::default());
    }
}

/// Pre-auth (Phase 1) resolution result: the auth method set to advertise.
/// (The banner waits for the first request: see [`ReResolvedUserPolicy`].)
struct PreAuthPolicy {
    /// Auth methods to advertise. Empty ⇒ guaranteed lockout (every attempt
    /// fails) — this is how `PubkeyAuthentication no` is honoured.
    methods: Vec<&'static str>,
    /// Resolved `MaxAuthTries`, if the policy set one.
    max_auth_tries: Option<u32>,
}

/// Phase 1: resolve the policy with an address-only context. Without a policy
/// this reproduces the historical behaviour (static `allowed_auth_methods`)
/// with `MaxAuthTries` taken from [`Config::max_auth_tries`]; with a
/// policy, its `MaxAuthTries` (if set) wins over the config fallback.
fn resolve_preauth_policy(
    cfg: &Config,
    address: Option<&str>,
    local_address: Option<&str>,
    local_port: Option<u16>,
) -> PreAuthPolicy {
    let Some(policy) = cfg.policy.as_ref() else {
        return PreAuthPolicy {
            methods: cfg.allowed_auth_methods.clone(),
            max_auth_tries: cfg.max_auth_tries,
        };
    };
    let rdomain = conn_names().rdomain;
    let ctx = crate::config::MatchContext {
        // `Match host`: the client's address, as OpenSSH's before the user
        // is known (it looks the name up, with `UseDNS yes`, only then).
        host: address.unwrap_or("UNKNOWN"),
        address,
        local_address,
        local_port,
        rdomain: rdomain.as_deref(),
        ..crate::config::MatchContext::default()
    };
    let opts = policy.resolve(&ctx, crate::config::match_block::ExecPolicy::Deny);
    let methods = resolve_auth_methods(&cfg.allowed_auth_methods, &opts);
    PreAuthPolicy {
        methods,
        max_auth_tries: opts.max_auth_tries.or(cfg.max_auth_tries),
    }
}

/// Compute the advertised auth method set from the static config default and
/// the resolved policy options. The base set is what the binary computed at
/// startup (e.g. `["publickey", "password"]`); a `Match` block can only ever
/// *subtract* from it by turning a method off:
///
/// - `PubkeyAuthentication no` ⇒ drop `publickey`.
/// - `PasswordAuthentication no` ⇒ drop `password`.
/// - `KbdInteractiveAuthentication no` ⇒ drop `keyboard-interactive`.
///
/// A method is never *added* here — the base set already reflects whether a
/// PAM backend is compiled in, so a `Match` block enabling password auth on a
/// non-PAM build cannot conjure a method the server cannot satisfy.
fn resolve_auth_methods(
    base: &[&'static str],
    opts: &crate::config::ServerOptions,
) -> Vec<&'static str> {
    let mut methods: Vec<&'static str> = base.to_vec();
    if opts.pubkey_authentication == Some(false) {
        methods.retain(|m| *m != "publickey");
    }
    if opts.password_authentication == Some(false) {
        methods.retain(|m| *m != "password");
    }
    if opts.kbd_interactive_authentication == Some(false) {
        methods.retain(|m| *m != "keyboard-interactive");
    }
    methods
}

/// Resolve `user`'s supplementary group names via the configured
/// [`GroupResolver`], if any. Called once per connection for *every* user
/// uniformly (no early-out for unknown users) so the lookup cannot become a
/// user-enumeration timing oracle. `None` ⇒ no resolver configured.
fn resolve_user_groups(cfg: &Config, user: &str) -> Option<Vec<String>> {
    cfg.group_resolver.as_ref().map(|r| r(user))
}

/// Phase 2: resolve the policy with the full user/groups context into the
/// per-connection [`EffectivePolicy`]. Without a policy this returns
/// [`EffectivePolicy::unrestricted`].
fn resolve_effective_policy(
    cfg: &Config,
    user: &str,
    groups: Option<&[String]>,
    address: Option<&str>,
    local_address: Option<&str>,
    local_port: Option<u16>,
) -> EffectivePolicy {
    let Some(policy) = cfg.policy.as_ref() else {
        return EffectivePolicy::unrestricted();
    };
    let names = conn_names();
    let ctx = crate::config::MatchContext {
        // `Match host`: the client's host name (`UseDNS yes`), else its
        // address.
        host: names.host.as_deref().or(address).unwrap_or("UNKNOWN"),
        user: Some(user),
        groups,
        address,
        local_address,
        local_port,
        rdomain: names.rdomain.as_deref(),
        ..crate::config::MatchContext::default()
    };
    let opts = policy.resolve(&ctx, crate::config::match_block::ExecPolicy::Deny);
    EffectivePolicy {
        allow_agent_forwarding: opts.allow_agent_forwarding,
        x11_forwarding: opts.x11_forwarding,
        max_sessions: opts.max_sessions,
        allow_tcp_forwarding: opts.allow_tcp_forwarding,
        permit_open: opts.permit_open,
        permit_listen: opts.permit_listen,
        gateway_ports: opts.gateway_ports,
        force_command: opts.force_command,
        permit_user_rc: opts.permit_user_rc,
        set_env: opts.set_env,
        permit_user_environment: opts.permit_user_environment,
        chroot_directory: opts.chroot_directory,
        client_alive_interval: opts.client_alive_interval,
        client_alive_count_max: opts.client_alive_count_max,
        unused_connection_timeout: opts.unused_connection_timeout,
        print_motd: opts.print_motd,
        permit_tty: opts.permit_tty,
        disable_forwarding: opts.disable_forwarding,
        allow_stream_local_forwarding: opts.allow_stream_local_forwarding,
        // Certificate caps are not a `sshd_config` concept; they are folded in
        // post-auth by the caller from the authenticating user certificate.
        cert_caps: None,
        subsystems: opts.subsystems,
        expose_auth_info: opts.expose_auth_info,
        auth_info_file: None,
        channel_timeouts: opts.channel_timeouts.unwrap_or_default(),
        // `PermitTunnel no` is sshd's default.
        permit_tunnel: Some(opts.permit_tunnel.unwrap_or(0)),
    }
}

#[allow(clippy::too_many_arguments)]
fn do_server_auth(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    cfg: &Config,
    session_id: Vec<u8>,
    preauth: &PreAuthPolicy,
    peer_ip: Option<&str>,
    local_ip: Option<&str>,
    local_port: Option<u16>,
    deadline: Option<Instant>,
) -> Result<(String, Option<crate::auth::AuthCertCaps>, String)> {
    let methods = preauth.methods.clone();
    let auth_impl = cfg.authenticator.build_with_peer(peer_ip);
    let mut server_auth = ServerAuth::new(session_id, methods, auth_impl);
    server_auth.set_max_auth_tries(preauth.max_auth_tries);
    // Certificate verification context: current time + the resolved
    // CASignatureAlgorithms. `now` is read from the wall clock at the std edge.
    server_auth.set_now(unix_now());
    server_auth.set_ca_signature_algorithms(cfg.ca_signature_algorithms.clone());
    server_auth.set_pubkey_post_quantum_only(cfg.pubkey_post_quantum_only);
    server_auth.set_pubkey_auth_options(cfg.pubkey_auth_options.0, cfg.pubkey_auth_options.1);
    server_auth.set_max_pk_ok(cfg.max_pk_ok);
    // The host key the key exchange presented, which a hostbound publickey
    // request must name.
    if let Some(neg) = driver.negotiated()
        && let Some(hk) = pick_host_key(&cfg.host_keys, &neg.host_key)
    {
        server_auth.set_host_key(hk.public_blob());
    }

    // Phase 1.5 (mid-userauth): the first USERAUTH_REQUEST exposes the
    // username. We re-resolve the policy *once* with the user/groups context
    // so a `Match User`/`Match Group` block can change the advertised method
    // set (`PubkeyAuthentication` / `AuthenticationMethods`) and deliver a
    // user-matched banner. `resolved_user` records that we've done it so the
    // re-resolve never runs twice.
    let mut resolved_user: Option<String> = None;

    for _ in 0..MAX_AUTH_STEPS {
        let payload = srv_read(stream, driver, deadline)?;

        // Re-resolve on the first request that carries a username, before the
        // attempt is evaluated. Subsequent requests reuse the resolved set.
        if let Some((user, method)) = ServerAuth::peek_request(&payload) {
            if resolved_user.is_none() {
                let reres = reresolve_user_policy(
                    cfg,
                    &preauth.methods,
                    &user,
                    peer_ip,
                    local_ip,
                    local_port,
                );
                server_auth.set_accepted_methods(reres.methods);
                server_auth.set_max_pk_ok(reres.max_pk_ok);
                server_auth.set_pubkey_auth_options(
                    reres.pubkey_auth_options.0,
                    reres.pubkey_auth_options.1,
                );
                // Let the authenticator install per-user multi-factor chains
                // (resolved from `AuthenticationMethods` in any matched block)
                // before the first attempt is evaluated.
                server_auth.notify_user_resolved(&user, &reres.auth_methods);
                // The banner goes out here, as OpenSSH's does: once the first
                // request shows the user (a `Match User` block may set it),
                // and never before — OpenSSH's client refuses a banner that
                // precedes its first USERAUTH_REQUEST.
                if let Some(text) = reres.banner.as_deref() {
                    let banner = crate::auth::message::UserauthBanner {
                        message: text.to_string(),
                        language: String::new(),
                    };
                    srv_send_until(stream, driver, &banner.encode(), deadline)?;
                }
                resolved_user = Some(user.clone());
            }

            // If the re-resolved policy forbids the method the client is
            // attempting (e.g. `PubkeyAuthentication no` for this user), the
            // attempt is rejected without consulting the authenticator. The
            // `none` probe is always allowed through so the client still
            // learns the (possibly empty) advertised set.
            if method != "none" && !server_auth.accepted_methods().contains(&method) {
                match server_auth.reject_unadvertised(&user)? {
                    ServerStep::Send(p) => {
                        srv_send_until(stream, driver, &p, deadline)?;
                        continue;
                    }
                    ServerStep::Disconnect(reason) => {
                        let _ = srv_send_disconnect(
                            stream,
                            driver,
                            SSH_DISCONNECT_HOST_NOT_ALLOWED,
                            reason,
                        );
                        return Err(Error::AuthFailed);
                    }
                    ServerStep::Authenticated { .. } => unreachable!(),
                }
            }
        }

        match server_auth.on_packet(&payload)? {
            ServerStep::Send(p) => srv_send_until(stream, driver, &p, deadline)?,
            ServerStep::Authenticated {
                payload,
                user,
                cert_caps,
                auth_info,
            } => {
                srv_send_until(stream, driver, &payload, deadline)?;
                return Ok((user, cert_caps, auth_info));
            }
            ServerStep::Disconnect(reason) => {
                let _ =
                    srv_send_disconnect(stream, driver, SSH_DISCONNECT_HOST_NOT_ALLOWED, reason);
                return Err(Error::AuthFailed);
            }
        }
    }
    Err(Error::Protocol("auth: too many steps"))
}

/// Phase 1.5 re-resolution result: the auth method set to advertise once the
/// username is known, plus a user-matched banner (if any).
struct ReResolvedUserPolicy {
    methods: Vec<&'static str>,
    banner: Option<String>,
    /// Resolved `AuthenticationMethods` for this user (space-separated
    /// alternatives, each a comma-chain). Empty ⇒ single-factor.
    auth_methods: Vec<String>,
    /// `PubkeyAuthOptions` for this user.
    pubkey_auth_options: (bool, bool),
    /// `PubkeyAuthOptions max-pk-ok:N` for this user.
    max_pk_ok: u32,
}

/// Re-resolve the policy with the full user/groups context (the first
/// USERAUTH_REQUEST exposed the username). Yields the user-conditioned method
/// set and banner. Without a policy this reproduces the pre-auth method set and
/// no banner. The group context reuses the same [`GroupResolver`] the
/// post-auth access checks use, so `Match Group` is honoured uniformly.
fn reresolve_user_policy(
    cfg: &Config,
    base_methods: &[&'static str],
    user: &str,
    address: Option<&str>,
    local_address: Option<&str>,
    local_port: Option<u16>,
) -> ReResolvedUserPolicy {
    let Some(policy) = cfg.policy.as_ref() else {
        return ReResolvedUserPolicy {
            methods: base_methods.to_vec(),
            banner: None,
            auth_methods: cfg.default_auth_methods.clone(),
            pubkey_auth_options: cfg.pubkey_auth_options,
            max_pk_ok: cfg.max_pk_ok,
        };
    };
    let groups = resolve_user_groups(cfg, user);
    let names = conn_names();
    let ctx = crate::config::MatchContext {
        // `Match host`: the client's host name (`UseDNS yes`), else its
        // address.
        host: names.host.as_deref().or(address).unwrap_or("UNKNOWN"),
        user: Some(user),
        groups: groups.as_deref(),
        address,
        local_address,
        local_port,
        rdomain: names.rdomain.as_deref(),
        ..crate::config::MatchContext::default()
    };
    let opts = policy.resolve(&ctx, crate::config::match_block::ExecPolicy::Deny);
    let methods = resolve_auth_methods(&cfg.allowed_auth_methods, &opts);
    // Unreadable banner file → skip (never fail auth on a bad banner).
    let banner = opts
        .banner
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok());
    // A `Match` block may override `AuthenticationMethods`; fall back to the
    // connection-wide default when it doesn't.
    let auth_methods = opts
        .authentication_methods
        .clone()
        .unwrap_or_else(|| cfg.default_auth_methods.clone());
    ReResolvedUserPolicy {
        methods,
        banner,
        auth_methods,
        pubkey_auth_options: opts.pubkey_auth_options.unwrap_or(cfg.pubkey_auth_options),
        // A `PubkeyAuthOptions` line without `max-pk-ok` leaves no free
        // queries, as OpenSSH's (its -1); without the keyword the default.
        max_pk_ok: match opts.pubkey_auth_options {
            Some(_) => opts.max_pk_ok.unwrap_or(0),
            None => cfg.max_pk_ok,
        },
    }
}

/// Per-connection state for server-initiated `forwarded-tcpip` channel
/// opens (i.e. `ssh -R` traffic). The accept-loops inside
/// [`TcpipForwardHandler`] implementations push [`ForwardOpenRequest`]s
/// here; the connection loop drains them, emits `SSH_MSG_CHANNEL_OPEN`,
/// and parks the reply slot in `pending_opens` until the client confirms
/// or rejects.
struct ForwardConn {
    req_tx: Sender<ForwardOpenRequest>,
    req_rx: Receiver<ForwardOpenRequest>,
    /// Local channel id -> reply slot for that open.
    pending_opens: BTreeMap<u32, std::sync::mpsc::SyncSender<Result<ChannelStream>>>,
    /// `(bind_address, bind_port)` pairs we've handed to the handler, so
    /// we can unbind them on connection teardown.
    owned_bindings: Vec<(String, u16)>,
}

impl ForwardConn {
    fn new() -> Self {
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        Self {
            req_tx,
            req_rx,
            pending_opens: BTreeMap::new(),
            owned_bindings: Vec::new(),
        }
    }

    /// Emit one `SSH_MSG_CHANNEL_OPEN forwarded-tcpip` per queued request,
    /// returning early on a hard write error. Pending-reply entries land
    /// in `self.pending_opens` keyed by the freshly-allocated local id.
    fn drain_pending(
        &mut self,
        stream: &mut TcpStream,
        driver: &mut ServerDriver,
        conn: &mut ConnectionState,
    ) -> Result<()> {
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    let kind = ChannelOpen::ForwardedTcpip {
                        dest_host: req.bound_address.clone(),
                        dest_port: req.bound_port,
                        orig_host: req.orig_address.clone(),
                        orig_port: req.orig_port,
                    };
                    let (local_id, payload) = conn.open(kind)?;
                    srv_send(stream, driver, &payload)?;
                    self.pending_opens.insert(local_id, req.reply);
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}

/// Per-connection state for server-initiated `forwarded-streamlocal@openssh.com`
/// channel opens (the Unix-socket analog of [`ForwardConn`]; the inbound
/// half of `ssh -R /remote.sock:...`). [`StreamlocalForwardHandler`]
/// implementations push [`StreamlocalOpenRequest`]s here; the connection loop
/// drains them, emits `SSH_MSG_CHANNEL_OPEN`, and parks the reply slot in
/// `pending_opens` until the client confirms or rejects.
struct StreamlocalForwardConn {
    req_tx: Sender<StreamlocalOpenRequest>,
    req_rx: Receiver<StreamlocalOpenRequest>,
    /// Local channel id -> reply slot for that open.
    pending_opens: BTreeMap<u32, std::sync::mpsc::SyncSender<Result<ChannelStream>>>,
    /// Socket paths we've handed to the handler, so we can unbind them on
    /// connection teardown.
    owned_bindings: Vec<String>,
}

impl StreamlocalForwardConn {
    fn new() -> Self {
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        Self {
            req_tx,
            req_rx,
            pending_opens: BTreeMap::new(),
            owned_bindings: Vec::new(),
        }
    }

    /// Emit one `SSH_MSG_CHANNEL_OPEN forwarded-streamlocal@openssh.com` per
    /// queued request. Pending-reply entries land in `self.pending_opens`
    /// keyed by the freshly-allocated local id.
    fn drain_pending(
        &mut self,
        stream: &mut TcpStream,
        driver: &mut ServerDriver,
        conn: &mut ConnectionState,
    ) -> Result<()> {
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    let kind = ChannelOpen::ForwardedStreamlocal {
                        socket_path: req.socket_path.clone(),
                    };
                    let (local_id, payload) = conn.open(kind)?;
                    srv_send(stream, driver, &payload)?;
                    self.pending_opens.insert(local_id, req.reply);
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}

/// Per-connection state for server-initiated `auth-agent@openssh.com`
/// channel opens (`ssh -A` traffic). Mirrors [`ForwardConn`] but for the
/// payload-free OpenSSH agent extension: the accept loop inside an
/// [`AgentForwardHandler`] pushes [`AgentOpenRequest`]s here; the connection
/// loop drains them, emits `SSH_MSG_CHANNEL_OPEN`, and parks the reply slot
/// in `pending_opens` until the client confirms or rejects.
///
/// `active` keys [`AgentForwardHandle`]s by **session** channel id, not by
/// the agent-channel id — the handle is the per-session listener and we
/// drop it when the session channel closes (not when an individual agent
/// channel closes; one session can pump many agent connections).
struct AgentForwardConn {
    req_tx: Sender<AgentOpenRequest>,
    req_rx: Receiver<AgentOpenRequest>,
    /// Local channel id of an in-flight agent channel-open -> reply slot.
    pending_opens: BTreeMap<u32, std::sync::mpsc::SyncSender<Result<ChannelStream>>>,
    /// Per-session-channel handles keeping listener threads alive.
    active: BTreeMap<u32, AgentForwardHandle>,
}

impl AgentForwardConn {
    fn new() -> Self {
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        Self {
            req_tx,
            req_rx,
            pending_opens: BTreeMap::new(),
            active: BTreeMap::new(),
        }
    }

    /// Emit one `SSH_MSG_CHANNEL_OPEN auth-agent@openssh.com` per queued
    /// request. Pending-reply entries land in `self.pending_opens` keyed by
    /// the freshly-allocated local id.
    fn drain_pending(
        &mut self,
        stream: &mut TcpStream,
        driver: &mut ServerDriver,
        conn: &mut ConnectionState,
    ) -> Result<()> {
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    let (local_id, payload) = conn.open(ChannelOpen::AuthAgent)?;
                    srv_send(stream, driver, &payload)?;
                    self.pending_opens.insert(local_id, req.reply);
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}

/// Per-connection state for server-initiated `x11` channel opens (`ssh -X`
/// / `ssh -Y` traffic). Mirrors [`AgentForwardConn`] but for the RFC 4254
/// §6.3 X11 forwarding wire form: the accept loop inside an
/// [`X11ForwardHandler`] pushes [`X11OpenRequest`]s here; the connection
/// loop drains them, emits `SSH_MSG_CHANNEL_OPEN`, and parks the reply
/// slot in `pending_opens` until the client confirms or rejects.
///
/// `active` keys [`X11ForwardHandle`]s by **session** channel id; the
/// handle is the per-session display listener and we drop it when the
/// session channel closes (one session can pump many `x11` channels).
struct X11ForwardConn {
    req_tx: Sender<X11OpenRequest>,
    req_rx: Receiver<X11OpenRequest>,
    /// Local channel id of an in-flight x11 channel-open -> reply slot.
    pending_opens: BTreeMap<u32, std::sync::mpsc::SyncSender<Result<ChannelStream>>>,
    /// Per-session-channel handles keeping display listener threads alive.
    active: BTreeMap<u32, X11ForwardHandle>,
}

impl X11ForwardConn {
    fn new() -> Self {
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        Self {
            req_tx,
            req_rx,
            pending_opens: BTreeMap::new(),
            active: BTreeMap::new(),
        }
    }

    /// Emit one `SSH_MSG_CHANNEL_OPEN x11` per queued request. Pending-reply
    /// entries land in `self.pending_opens` keyed by the freshly-allocated
    /// local id.
    fn drain_pending(
        &mut self,
        stream: &mut TcpStream,
        driver: &mut ServerDriver,
        conn: &mut ConnectionState,
    ) -> Result<()> {
        loop {
            match self.req_rx.try_recv() {
                Ok(req) => {
                    let kind = ChannelOpen::X11 {
                        orig_host: req.orig_host.clone(),
                        orig_port: req.orig_port,
                    };
                    let (local_id, payload) = conn.open(kind)?;
                    srv_send(stream, driver, &payload)?;
                    self.pending_opens.insert(local_id, req.reply);
                }
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn do_connection_phase(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    cfg: &Config,
    user: &str,
    effective: &EffectivePolicy,
) -> Result<()> {
    let mut conn = ConnectionState::new();
    // As OpenSSH's sshd: tell the client all our host keys, so one with
    // UpdateHostKeys can learn those it lacks (proving them with
    // `hostkeys-prove-00@openssh.com`).
    let announced = host_keys_announcement(cfg);
    if !announced.is_empty() {
        let p = conn.send_global_request(
            crate::channel::GlobalRequest::Other {
                name: "hostkeys-00@openssh.com".into(),
                raw: announced,
            },
            false,
        );
        srv_send(stream, driver, &p)?;
    }
    let mut any_channel_opened = false;
    // Per-channel interactive-shell state. Empty when no `shell` request
    // has been served — in that case the loop stays in pure blocking-read
    // mode and behaves exactly like the historical exec-only path.
    let mut shells: BTreeMap<u32, ShellRuntime> = BTreeMap::new();
    // Per-channel in-process subsystem state (e.g. SFTP). Parallel to
    // `shells`: same polling cadence, same dispatch routing for Data /
    // EOF / Close.
    let mut subsystems: BTreeMap<u32, SubsystemRuntime> = BTreeMap::new();
    // Per-session-channel environment bag. Populated by client `"env"`
    // requests; handed by reference to every CommandHandler / ShellHandler /
    // SubsystemHandler / ExecStreamHandler call. Lives at session-channel
    // granularity because RFC 4254 §6.4 scopes env to the channel.
    let mut envs: BTreeMap<u32, SessionEnv> = BTreeMap::new();
    let mut forward = ForwardConn::new();
    // Per-connection agent-forward queue + active handles. Empty until at
    // least one session channel requests `auth-agent-req@openssh.com`.
    let mut agent_forward = AgentForwardConn::new();
    // Per-connection X11-forward queue + active handles. Empty until at
    // least one session channel requests `x11-req`.
    let mut x11_forward = X11ForwardConn::new();
    // Per-connection streamlocal-forward queue + bindings. Empty until the
    // client sends a `streamlocal-forward@openssh.com` global request.
    let mut streamlocal_forward = StreamlocalForwardConn::new();
    let mut polling_active = false;
    let mut extras = ConnExtras::new();
    let result = do_connection_loop(
        stream,
        driver,
        cfg,
        user,
        effective,
        &mut conn,
        &mut any_channel_opened,
        &mut shells,
        &mut subsystems,
        &mut envs,
        &mut forward,
        &mut agent_forward,
        &mut x11_forward,
        &mut streamlocal_forward,
        &mut polling_active,
        &mut extras,
    );
    // The client going away while we write (it closed right after the
    // session) ends the connection as cleanly as when we notice it reading.
    let result = match result {
        Err(e) if is_peer_close(&e) => Ok(()),
        r => r,
    };
    // On teardown — successful or otherwise — release every binding so the
    // TCP listener threads inside the handler exit cleanly.
    if let Some(handler) = cfg.tcpip_forward_handler.clone() {
        for (addr, port) in forward.owned_bindings.drain(..) {
            let _ = handler.unbind(user, &addr, port);
        }
    }
    // Cancel any in-flight forward opens.
    for (_id, reply) in forward.pending_opens.drain_filter_compat() {
        let _ = reply.send(Err(Error::Protocol(
            "forwarded-tcpip: connection torn down",
        )));
    }
    // Tear down every agent-forward listener (their handles' Drop impls do
    // the actual unlink + thread-stop) and notify in-flight agent opens
    // that we're gone.
    agent_forward.active.clear();
    for (_id, reply) in agent_forward.pending_opens.drain_filter_compat() {
        let _ = reply.send(Err(Error::Protocol("auth-agent: connection torn down")));
    }
    // Same for X11-forward listeners.
    x11_forward.active.clear();
    for (_id, reply) in x11_forward.pending_opens.drain_filter_compat() {
        let _ = reply.send(Err(Error::Protocol("x11: connection torn down")));
    }
    // Release every streamlocal binding so the Unix-socket listener threads
    // inside the handler exit cleanly and unlink their sockets.
    if let Some(handler) = cfg.streamlocal_forward_handler.clone() {
        for path in streamlocal_forward.owned_bindings.drain(..) {
            let _ = handler.unbind(user, &path);
        }
    }
    for (_id, reply) in streamlocal_forward.pending_opens.drain_filter_compat() {
        let _ = reply.send(Err(Error::Protocol(
            "forwarded-streamlocal: connection torn down",
        )));
    }
    result
}

/// Per-connection bookkeeping for the W7 session/forwarding policy gates that
/// the dispatcher needs to mutate across calls: the set of currently-open
/// `session` channels (for `MaxSessions`) and the server-keepalive state (for
/// `ClientAliveInterval` / `ClientAliveCountMax`).
struct ConnExtras {
    /// Local ids of `session` channels currently open. `len()` is the live
    /// session count checked against `MaxSessions`.
    session_channels: BTreeSet<u32>,
    /// Last instant we observed inbound traffic from the peer (reset on every
    /// packet read). Drives the keepalive timer.
    last_activity: Instant,
    /// Last instant we sent a `keepalive@openssh.com` request.
    last_keepalive: Instant,
    /// Number of keepalive requests sent without a matching reply.
    missed_keepalives: u32,
    /// While traffic flows, the loop polls at [`FAST_TICK`] instead of
    /// [`IDLE_TICK`] until this instant, so a reply produced by a handler
    /// thread (sftp, exec, a shell's echo) goes out at once instead of
    /// waiting out a read timeout.
    fast_until: Option<Instant>,
    /// Read timeout currently set on the socket while polling.
    tick: Duration,
    /// Since when the connection has had no open channel (for
    /// `UnusedConnectionTimeout`).
    unused_since: Option<Instant>,
    /// `ChannelTimeout`: each channel's activity count when last seen to
    /// change, and since when it has not.
    channel_idle: BTreeMap<u32, (u64, Instant)>,
    /// The same for all channels together (the `global` timeout).
    global_idle: (u64, Instant),
    /// What [`Config::on_qos`] was last told: interactive or not.
    qos_interactive: Option<bool>,
    /// Interfaces of the tunnels opened so far, for sessions'
    /// `SSH_TUNNEL`.
    tun_ifnames: Vec<String>,
    /// The client sent `no-more-sessions@openssh.com`: a further `session`
    /// open ends the connection.
    no_more_sessions: bool,
}

/// Poll interval while traffic flows (see [`ConnExtras::fast_until`]).
const FAST_TICK: Duration = Duration::from_millis(1);
/// Poll interval when the connection is quiet.
const IDLE_TICK: Duration = Duration::from_millis(50);
/// How long after the last traffic the loop keeps the fast tick.
const FAST_WINDOW: Duration = Duration::from_millis(250);

impl ConnExtras {
    fn new() -> Self {
        let now = Instant::now();
        ConnExtras {
            session_channels: BTreeSet::new(),
            last_activity: now,
            fast_until: None,
            tick: IDLE_TICK,
            unused_since: Some(now),
            channel_idle: BTreeMap::new(),
            global_idle: (0, now),
            qos_interactive: None,
            last_keepalive: now,
            missed_keepalives: 0,
            tun_ifnames: Vec::new(),
            no_more_sessions: false,
        }
    }
}

/// Helper trait to drain a `BTreeMap` in-place without using the unstable
/// `BTreeMap::drain_filter` API. Yields `(key, value)` pairs in key order
/// and empties the map.
trait DrainFilterCompat<K, V> {
    fn drain_filter_compat(&mut self) -> alloc::vec::IntoIter<(K, V)>;
}

impl<K: Ord + Clone, V> DrainFilterCompat<K, V> for BTreeMap<K, V> {
    fn drain_filter_compat(&mut self) -> alloc::vec::IntoIter<(K, V)> {
        let keys: Vec<K> = self.keys().cloned().collect();
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(v) = self.remove(&k) {
                out.push((k, v));
            }
        }
        out.into_iter()
    }
}

/// The type `ChannelTimeout` matches a channel by: what it became
/// (`session:command`, …) or its type, OpenSSH's names for agent and X11
/// channels.
fn channel_timeout_type(ch: &crate::channel::ChannelState) -> &str {
    match ch.xtype.as_deref() {
        Some(x) => x,
        None => match ch.kind.as_str() {
            "auth-agent@openssh.com" => "agent-connection",
            "x11" => "x11-connection",
            other => other,
        },
    }
}

/// Close the channels idle for longer than their `ChannelTimeout` (or all
/// of them, idle together past the `global` one), as OpenSSH's sshd.
#[allow(clippy::too_many_arguments)]
fn close_idle_channels(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    effective: &EffectivePolicy,
    extras: &mut ConnExtras,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
) -> Result<()> {
    let now = Instant::now();
    let limit_for = |ty: &str| {
        effective
            .channel_timeouts
            .iter()
            .find(|(pat, _)| pat != "global" && crate::config::glob::glob_match(pat, ty))
            .map_or(0, |(_, secs)| *secs)
    };
    let global = effective
        .channel_timeouts
        .iter()
        .find(|(pat, _)| pat == "global")
        .map_or(0, |(_, secs)| *secs);
    let mut expired: Vec<u32> = Vec::new();
    let mut total = 0u64;
    let mut open = Vec::new();
    for ch in conn.channels().filter(|c| c.is_open()) {
        open.push(ch.local_id);
        total = total.wrapping_add(ch.activity);
        let entry = extras
            .channel_idle
            .entry(ch.local_id)
            .or_insert((ch.activity, now));
        if entry.0 != ch.activity {
            *entry = (ch.activity, now);
        }
        let limit = limit_for(channel_timeout_type(ch));
        if limit > 0 && now.duration_since(entry.1) >= Duration::from_secs(u64::from(limit)) {
            expired.push(ch.local_id);
        }
    }
    extras.channel_idle.retain(|id, _| open.contains(id));
    if extras.global_idle.0 != total || open.is_empty() {
        extras.global_idle = (total, now);
    } else if global > 0
        && now.duration_since(extras.global_idle.1) >= Duration::from_secs(u64::from(global))
    {
        expired = open;
    }
    for id in expired {
        // The runtime goes first, so nothing is sent on the channel after
        // its close.
        if let Some(mut rt) = shells.remove(&id) {
            rt.session = None;
        }
        subsystems.remove(&id);
        extras.channel_idle.remove(&id);
        let (eof, close) = match conn.channel(id) {
            Some(c) => (!c.local_eof && !c.local_closed, !c.local_closed),
            None => (false, false),
        };
        if eof {
            let p = conn.send_eof(id)?;
            srv_send(stream, driver, &p)?;
        }
        if close {
            let p = conn.send_close(id)?;
            srv_send(stream, driver, &p)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn do_connection_loop(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    cfg: &Config,
    user: &str,
    effective: &EffectivePolicy,
    conn: &mut ConnectionState,
    any_channel_opened: &mut bool,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    envs: &mut BTreeMap<u32, SessionEnv>,
    forward: &mut ForwardConn,
    agent_forward: &mut AgentForwardConn,
    x11_forward: &mut X11ForwardConn,
    streamlocal_forward: &mut StreamlocalForwardConn,
    polling_active: &mut bool,
    extras: &mut ConnExtras,
) -> Result<()> {
    loop {
        // Shells, subsystems, and live `tcpip-forward` bindings all need
        // the loop to spin: switch the socket to a 50 ms read timeout so
        // we can interleave their I/O with packet reads. Revert when
        // everything goes quiet.
        let any_shell_alive = shells.values().any(|rt| rt.session.is_some());
        let any_subsystem_alive = !subsystems.is_empty();
        let any_forward_alive = !forward.owned_bindings.is_empty();
        // An active agent-forwarder pumps `auth-agent@openssh.com` opens
        // asynchronously from a listener thread; keep the loop polling so
        // its `drain_pending` runs on the same 50 ms tick.
        let any_agent_fwd_alive = !agent_forward.active.is_empty();
        // Same for X11 forwarding: each active display listener spins up
        // `x11` channel-opens asynchronously and needs the 50 ms polling
        // tick to flush them.
        let any_x11_fwd_alive = !x11_forward.active.is_empty();
        // Same for streamlocal reverse forwarding: each active Unix-socket
        // listener spins up `forwarded-streamlocal@openssh.com` opens
        // asynchronously and needs the 50 ms polling tick to flush them.
        let any_streamlocal_fwd_alive = !streamlocal_forward.owned_bindings.is_empty();
        // ClientAliveInterval: the keepalive timer needs the loop to spin on
        // the 50 ms tick even when nothing else is draining, so it can notice
        // a silent peer and emit `keepalive@openssh.com`.
        let keepalive_enabled = effective.client_alive_interval.is_some_and(|i| i > 0);
        // No channel open: the connection stays up until the client closes
        // it, as with OpenSSH, unless UnusedConnectionTimeout says otherwise.
        // Forwarding listeners do not count (OpenSSH's), only channels.
        let unused = !conn.channels().any(|c| !c.is_fully_closed());
        // IPQoS, as OpenSSH classifies channels: the connection is
        // interactive while every open channel is a session with a pty.
        if let Some(qos) = &cfg.on_qos {
            let interactive = conn.channels().filter(|c| !c.is_fully_closed()).all(|c| {
                extras.session_channels.contains(&c.local_id)
                    && shells.get(&c.local_id).is_some_and(|rt| rt.has_pty)
            });
            if extras.qos_interactive != Some(interactive) {
                extras.qos_interactive = Some(interactive);
                qos(interactive);
            }
        }
        let unused_timeout = effective
            .unused_connection_timeout
            .filter(|t| *t > 0)
            .map(|t| Duration::from_secs(u64::from(t)));
        if !unused {
            extras.unused_since = None;
        } else if let Some(limit) = unused_timeout {
            let since = *extras.unused_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= limit {
                // SSH_DISCONNECT_BY_APPLICATION.
                let _ = srv_send_disconnect(stream, driver, 11, "unused connection timeout");
                return Ok(());
            }
        }
        if !effective.channel_timeouts.is_empty() {
            close_idle_channels(stream, driver, conn, effective, extras, shells, subsystems)?;
        }
        let want_polling = (unused && unused_timeout.is_some())
            || (!unused && !effective.channel_timeouts.is_empty())
            || any_shell_alive
            || any_subsystem_alive
            || any_forward_alive
            || any_agent_fwd_alive
            || any_x11_fwd_alive
            || any_streamlocal_fwd_alive
            || keepalive_enabled;
        let tick = if extras.fast_until.is_some_and(|t| Instant::now() < t) {
            FAST_TICK
        } else {
            IDLE_TICK
        };
        if want_polling && (!*polling_active || extras.tick != tick) {
            let _ = stream.set_read_timeout(Some(tick));
            extras.tick = tick;
            *polling_active = true;
        } else if !want_polling && *polling_active {
            let _ = stream.set_read_timeout(None);
            *polling_active = false;
        }

        // Per-tick I/O: shell drains, subsystem egress, and any server-
        // initiated `forwarded-tcpip` opens queued by `TcpipForwardHandler`
        // accept-loops. Only when no KEX is in flight.
        if *polling_active && !driver.is_kexing() {
            let sent_before = driver.payloads_enqueued();
            drain_shells(stream, driver, conn, shells)?;
            finalize_exited_shells(stream, driver, conn, shells)?;
            let ingress_moved = drain_subsystems(stream, driver, conn, subsystems)?;
            forward.drain_pending(stream, driver, conn)?;
            agent_forward.drain_pending(stream, driver, conn)?;
            x11_forward.drain_pending(stream, driver, conn)?;
            streamlocal_forward.drain_pending(stream, driver, conn)?;
            if driver.payloads_enqueued() != sent_before || ingress_moved {
                extras.fast_until = Some(Instant::now() + FAST_WINDOW);
            }
        }

        // ClientAliveInterval / ClientAliveCountMax (OpenSSH server keepalive).
        // After `interval` seconds with no inbound traffic, send a
        // `keepalive@openssh.com` global request (want_reply) and bump the
        // missed counter; the peer's REQUEST_SUCCESS/FAILURE resets it. After
        // CountMax unanswered probes, drop the connection.
        if keepalive_enabled && !driver.is_kexing() {
            let interval = Duration::from_secs(effective.client_alive_interval.unwrap_or(0) as u64);
            let count_max = effective.client_alive_count_max.unwrap_or(3);
            let now = Instant::now();
            if now.duration_since(extras.last_activity) >= interval
                && now.duration_since(extras.last_keepalive) >= interval
            {
                if extras.missed_keepalives >= count_max {
                    return Err(Error::Protocol(
                        "client keepalive: ClientAliveCountMax exceeded",
                    ));
                }
                let p = conn.send_global_request(crate::channel::GlobalRequest::Keepalive, true);
                srv_send(stream, driver, &p)?;
                extras.last_keepalive = now;
                extras.missed_keepalives = extras.missed_keepalives.saturating_add(1);
            }
        }

        let _ = &any_channel_opened;

        // The driver handles re-key (in `handle_timeout`, ticked by `srv_read`),
        // EXT_INFO, PING/PONG, and KEX routing internally — and buffers app
        // packets received mid-re-key. `srv_read` therefore only ever surfaces
        // an application-layer payload.
        // The client ending the connection (EOF, SSH_MSG_DISCONNECT, reset)
        // is the normal way a session finishes.
        let read = if *polling_active {
            srv_read_maybe_timeout(stream, driver, extras.tick)
        } else {
            srv_read(stream, driver, None).map(Some)
        };
        let payload = match read {
            Ok(Some(p)) => p,
            Ok(None) => continue, // poll tick; re-enter drain checks
            Err(e) if is_peer_close(&e) => return Ok(()),
            Err(e) => return Err(e),
        };

        // Any inbound packet proves the peer is alive: reset the keepalive
        // activity clock and clear the unanswered-probe counter (a reply to our
        // keepalive arrives as REQUEST_SUCCESS/FAILURE, but any traffic counts).
        extras.last_activity = Instant::now();
        extras.missed_keepalives = 0;
        extras.fast_until = Some(extras.last_activity + FAST_WINDOW);

        dispatch_app_packet(
            stream,
            driver,
            conn,
            cfg,
            effective,
            user,
            &payload,
            any_channel_opened,
            extras,
            shells,
            subsystems,
            envs,
            forward,
            agent_forward,
            x11_forward,
            streamlocal_forward,
        )?;
    }
}

/// Per-tick: read non-blocking from each live shell and emit CHANNEL_DATA.
/// Bytes that can't ship right now (remote window exhausted) stay in the
/// runtime's `pending_stdout` for the next tick.
fn drain_shells(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    shells: &mut BTreeMap<u32, ShellRuntime>,
) -> Result<()> {
    let mut buf = [0u8; 8 * 1024];
    let channels: Vec<u32> = shells.keys().copied().collect();
    for ch in channels {
        let Some(rt) = shells.get_mut(&ch) else {
            continue;
        };
        if rt.session.is_none() {
            continue;
        }
        // First flush any leftover stdout, then pull fresh bytes from the
        // shell (up to ~64 KiB per tick).
        if !rt.pending_stdout.is_empty() {
            let leftover = core::mem::take(&mut rt.pending_stdout);
            emit_channel_data(stream, driver, conn, ch, &leftover, rt)?;
        }
        // Back-pressure: if the held-over stdout is still at/over the high-
        // water mark after the flush attempt (remote window exhausted because
        // the client stopped reading), do NOT pull more from the shell this
        // tick. The PTY/pipe blocks the user's program instead of letting us
        // buffer unbounded. Reads resume automatically on a later tick once a
        // window adjustment drains `pending_stdout` below the mark. We still
        // ran the exit poll below so a shell that finishes is reaped.
        let mut pulled = 0usize;
        while rt.pending_stdout.len() < SHELL_EGRESS_BACKLOG && pulled < 64 * 1024 {
            if let Some(sess) = rt.session.as_mut() {
                let n = sess.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                pulled += n;
                let bytes = buf[..n].to_vec();
                emit_channel_data(stream, driver, conn, ch, &bytes, rt)?;
            } else {
                break;
            }
        }
        // Poll for exit without blocking; cache the status for finalize_*.
        if rt.exited.is_none()
            && let Some(sess) = rt.session.as_mut()
            && let Some(status) = sess.try_exit()
        {
            rt.exited = Some(status);
        }
    }
    Ok(())
}

/// Send as much of `bytes` over `CHANNEL_DATA` as the remote window allows;
/// stash the remainder on `rt.pending_stdout`.
fn emit_channel_data(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    channel: u32,
    bytes: &[u8],
    rt: &mut ShellRuntime,
) -> Result<()> {
    let mut off = 0usize;
    while off < bytes.len() {
        let (payload, taken) = conn.send_data(channel, &bytes[off..])?;
        if taken == 0 {
            // Remote window is exhausted — buffer the rest for next tick.
            rt.pending_stdout.extend_from_slice(&bytes[off..]);
            return Ok(());
        }
        srv_send(stream, driver, &payload)?;
        off += taken;
    }
    Ok(())
}

/// Per-tick: any shell whose `try_exit` returned `Some` and whose stdout
/// has been flushed gets its `exit-status` / `exit-signal` request, then
/// EOF and CHANNEL_CLOSE.
fn finalize_exited_shells(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    shells: &mut BTreeMap<u32, ShellRuntime>,
) -> Result<()> {
    let channels: Vec<u32> = shells.keys().copied().collect();
    for ch in channels {
        let Some(rt) = shells.get_mut(&ch) else {
            continue;
        };
        if rt.exit_sent {
            continue;
        }
        if !rt.pending_stdout.is_empty() {
            // Wait for the remote window to open before announcing exit.
            continue;
        }
        let Some(status) = rt.exited.take() else {
            continue;
        };
        let req = match status {
            ShellExitStatus::Exited(code) => ChannelRequest::ExitStatus { code },
            ShellExitStatus::Signalled {
                name,
                core_dumped,
                message,
            } => ChannelRequest::ExitSignal {
                name,
                core_dumped,
                message,
                language: String::new(),
            },
        };
        let p = conn.send_request(ch, req, false)?;
        srv_send(stream, driver, &p)?;
        let p = conn.send_eof(ch)?;
        srv_send(stream, driver, &p)?;
        let p = conn.send_close(ch)?;
        srv_send(stream, driver, &p)?;
        rt.exit_sent = true;
        // Drop the session here so the backend can close fds and reap the
        // child process immediately, even before the peer's CLOSE arrives.
        rt.session = None;
    }
    Ok(())
}

/// Per-tick: ship any pending egress from each subsystem onto the wire.
/// Pulls `Data` / `Eof` / `Close` from the handler's `egress_rx`, respecting
/// the remote SSH window — bytes that don't fit go into `pending_data` and
/// are re-attempted on the next tick.
///
/// Also moves peer data waiting in `pending_ingress` into each handler's
/// queue as the handler makes room, replenishing the receive window for it.
/// Returns whether any such ingress moved (so the caller keeps the fast
/// tick while a backlog drains).
fn drain_subsystems(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
) -> Result<bool> {
    let mut ingress_moved = false;
    let channels: Vec<u32> = subsystems.keys().copied().collect();
    for ch in channels {
        let Some(rt) = subsystems.get_mut(&ch) else {
            continue;
        };
        if rt.close_sent {
            continue;
        }

        // 0) Peer data the handler's queue had no room for on arrival.
        if !rt.pending_ingress.is_empty() {
            let moved = rt.flush_ingress();
            if moved > 0 {
                ingress_moved = true;
                if conn.channel(ch).is_some_and(|c| !c.local_closed)
                    && let Some(adj) = conn.replenish_window(ch, moved as u32)?
                {
                    srv_send(stream, driver, &adj)?;
                }
            }
        }

        // 1) Re-attempt any leftover bytes from last tick.
        if !rt.pending_data.is_empty() {
            let leftover = core::mem::take(&mut rt.pending_data);
            emit_subsystem_data(stream, driver, conn, ch, &leftover, rt)?;
            if !rt.pending_data.is_empty() {
                // Still window-blocked; skip this tick's drain entirely.
                continue;
            }
        }
        if !rt.pending_stderr.is_empty() {
            let leftover = core::mem::take(&mut rt.pending_stderr);
            emit_subsystem_stderr(stream, driver, conn, ch, &leftover, rt)?;
            if !rt.pending_stderr.is_empty() {
                continue;
            }
        }

        // 2) Pull as many egress messages as we can without blocking. Stop
        // as soon as a write window-blocks (pending_data populated again).
        loop {
            if !rt.pending_data.is_empty() || !rt.pending_stderr.is_empty() {
                break;
            }
            match rt.egress_rx.try_recv() {
                Ok(ChannelEgress::Data(bytes)) => {
                    emit_subsystem_data(stream, driver, conn, ch, &bytes, rt)?;
                }
                Ok(ChannelEgress::Stderr(bytes)) => {
                    emit_subsystem_stderr(stream, driver, conn, ch, &bytes, rt)?;
                }
                Ok(ChannelEgress::ExitStatus(code)) => {
                    rt.pending_exit = Some(code);
                }
                Ok(ChannelEgress::Datagram(bytes)) => {
                    // Sent whole or dropped, never split or held back.
                    if let Some(p) = conn.send_datagram(ch, &bytes)? {
                        srv_send(stream, driver, &p)?;
                    }
                }
                Ok(ChannelEgress::Eof) => {
                    rt.pending_eof = true;
                    break;
                }
                Ok(ChannelEgress::Close) => {
                    rt.pending_close = true;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // Handler thread vanished without an explicit Close;
                    // synthesise one so the channel still tears down cleanly.
                    rt.pending_close = true;
                    break;
                }
            }
        }

        // 3) Emit EOF / exit-status / Close once all output has shipped.
        if rt.pending_data.is_empty() && rt.pending_stderr.is_empty() {
            if let Some(code) = rt.pending_exit.take() {
                let p = conn.send_request(ch, ChannelRequest::ExitStatus { code }, false)?;
                srv_send(stream, driver, &p)?;
            }
            if rt.pending_eof && !rt.eof_sent {
                let p = conn.send_eof(ch)?;
                srv_send(stream, driver, &p)?;
                rt.eof_sent = true;
            }
            if rt.pending_close && !rt.close_sent {
                if !rt.eof_sent {
                    let p = conn.send_eof(ch)?;
                    srv_send(stream, driver, &p)?;
                    rt.eof_sent = true;
                }
                let p = conn.send_close(ch)?;
                srv_send(stream, driver, &p)?;
                rt.close_sent = true;
            }
        }
    }
    Ok(ingress_moved)
}

/// Send `bytes` over `CHANNEL_DATA`, stashing anything the remote window
/// can't accept onto `rt.pending_data` for next tick.
fn emit_subsystem_data(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    channel: u32,
    bytes: &[u8],
    rt: &mut SubsystemRuntime,
) -> Result<()> {
    let mut off = 0usize;
    while off < bytes.len() {
        let (payload, taken) = conn.send_data(channel, &bytes[off..])?;
        if taken == 0 {
            rt.pending_data.extend_from_slice(&bytes[off..]);
            return Ok(());
        }
        srv_send(stream, driver, &payload)?;
        off += taken;
    }
    Ok(())
}

/// Like [`emit_subsystem_data`], for stderr (`CHANNEL_EXTENDED_DATA`).
fn emit_subsystem_stderr(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    channel: u32,
    bytes: &[u8],
    rt: &mut SubsystemRuntime,
) -> Result<()> {
    let mut off = 0usize;
    while off < bytes.len() {
        let (payload, taken) =
            conn.send_extended_data(channel, SSH_EXTENDED_DATA_STDERR, &bytes[off..])?;
        if taken == 0 {
            rt.pending_stderr.extend_from_slice(&bytes[off..]);
            return Ok(());
        }
        srv_send(stream, driver, &payload)?;
        off += taken;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn dispatch_app_packet(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    cfg: &Config,
    effective: &EffectivePolicy,
    user: &str,
    payload: &[u8],
    any_channel_opened: &mut bool,
    extras: &mut ConnExtras,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    envs: &mut BTreeMap<u32, SessionEnv>,
    forward: &mut ForwardConn,
    agent_forward: &mut AgentForwardConn,
    x11_forward: &mut X11ForwardConn,
    streamlocal_forward: &mut StreamlocalForwardConn,
) -> Result<()> {
    let ev = conn.on_packet(payload)?;
    match ev {
        ChannelEvent::OpenConfirmed { channel } => {
            // Server-initiated open landing back. Build a fresh
            // SubsystemRuntime + ChannelStream pair, register the runtime
            // in `subsystems` so the existing dispatch routes
            // Data/Eof/Close, and hand the stream to the handler thread
            // via the reply slot. Three open paths feed into this branch:
            // `forwarded-tcpip` (ssh -R), `auth-agent@openssh.com`
            // (ssh -A), and `x11` (ssh -X / -Y).
            if let Some(reply) = forward.pending_opens.remove(&channel) {
                let (ingress_tx, ingress_rx) =
                    mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                let (egress_tx, egress_rx) =
                    mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                let cs = ChannelStream::new(ingress_rx, egress_tx);
                subsystems.insert(
                    channel,
                    SubsystemRuntime {
                        ingress_tx,
                        pending_ingress: VecDeque::new(),
                        eof_queued: false,
                        egress_rx,
                        pending_data: Vec::new(),
                        pending_eof: false,
                        pending_close: false,
                        pending_stderr: Vec::new(),
                        pending_exit: None,
                        eof_sent: false,
                        close_sent: false,
                    },
                );
                // Best-effort: if the requester has gone away by now,
                // we already mapped the channel into `subsystems`; the
                // dispatcher will tear it down when egress goes
                // disconnected.
                let _ = reply.send(Ok(cs));
            } else if let Some(reply) = agent_forward.pending_opens.remove(&channel) {
                // Symmetric with the `forwarded-tcpip` arm: register a
                // SubsystemRuntime so Data/Eof/Close on the agent channel
                // ride the same dispatch path, then hand the user-facing
                // ChannelStream to the waiting accept-loop thread.
                let (ingress_tx, ingress_rx) =
                    mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                let (egress_tx, egress_rx) =
                    mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                let cs = ChannelStream::new(ingress_rx, egress_tx);
                subsystems.insert(
                    channel,
                    SubsystemRuntime {
                        ingress_tx,
                        pending_ingress: VecDeque::new(),
                        eof_queued: false,
                        egress_rx,
                        pending_data: Vec::new(),
                        pending_eof: false,
                        pending_close: false,
                        pending_stderr: Vec::new(),
                        pending_exit: None,
                        eof_sent: false,
                        close_sent: false,
                    },
                );
                let _ = reply.send(Ok(cs));
            } else if let Some(reply) = x11_forward.pending_opens.remove(&channel) {
                // Symmetric with the agent-forward arm, for `x11`.
                let (ingress_tx, ingress_rx) =
                    mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                let (egress_tx, egress_rx) =
                    mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                let cs = ChannelStream::new(ingress_rx, egress_tx);
                subsystems.insert(
                    channel,
                    SubsystemRuntime {
                        ingress_tx,
                        pending_ingress: VecDeque::new(),
                        eof_queued: false,
                        egress_rx,
                        pending_data: Vec::new(),
                        pending_eof: false,
                        pending_close: false,
                        pending_stderr: Vec::new(),
                        pending_exit: None,
                        eof_sent: false,
                        close_sent: false,
                    },
                );
                let _ = reply.send(Ok(cs));
            } else if let Some(reply) = streamlocal_forward.pending_opens.remove(&channel) {
                // Symmetric with the `forwarded-tcpip` arm, for
                // `forwarded-streamlocal@openssh.com`.
                let (ingress_tx, ingress_rx) =
                    mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                let (egress_tx, egress_rx) =
                    mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                let cs = ChannelStream::new(ingress_rx, egress_tx);
                subsystems.insert(
                    channel,
                    SubsystemRuntime {
                        ingress_tx,
                        pending_ingress: VecDeque::new(),
                        eof_queued: false,
                        egress_rx,
                        pending_data: Vec::new(),
                        pending_eof: false,
                        pending_close: false,
                        pending_stderr: Vec::new(),
                        pending_exit: None,
                        eof_sent: false,
                        close_sent: false,
                    },
                );
                let _ = reply.send(Ok(cs));
            }
        }
        ChannelEvent::OpenFailed {
            channel,
            reason: _reason,
            description: _description,
        } => {
            if let Some(reply) = forward.pending_opens.remove(&channel) {
                let _ = reply.send(Err(Error::Protocol(
                    "forwarded-tcpip: open rejected by peer",
                )));
            } else if let Some(reply) = agent_forward.pending_opens.remove(&channel) {
                let _ = reply.send(Err(Error::Protocol("auth-agent: open rejected by peer")));
            } else if let Some(reply) = x11_forward.pending_opens.remove(&channel) {
                let _ = reply.send(Err(Error::Protocol("x11: open rejected by peer")));
            } else if let Some(reply) = streamlocal_forward.pending_opens.remove(&channel) {
                let _ = reply.send(Err(Error::Protocol(
                    "forwarded-streamlocal: open rejected by peer",
                )));
            }
        }
        ChannelEvent::OpenRejected {
            payload: failure_payload,
            reason: _reason,
        } => {
            // Per-connection channel cap (RFC 4254 §5.1 resource-shortage).
            // `ConnectionState::on_packet` already built the
            // SSH_MSG_CHANNEL_OPEN_FAILURE bytes and did NOT allocate a
            // local channel id; we just ship the payload so the peer can
            // back off without us tearing down the transport.
            srv_send(stream, driver, &failure_payload)?;
        }
        ChannelEvent::OpenRequest { channel, kind } => match kind {
            // After `no-more-sessions@openssh.com`, OpenSSH's sshd answers a
            // `session` open by disconnecting (serverloop.c), not with an
            // open failure.
            ChannelOpen::Session if extras.no_more_sessions => {
                let _ = srv_send_disconnect(
                    stream,
                    driver,
                    SSH_DISCONNECT_PROTOCOL_ERROR,
                    NO_MORE_SESSIONS_VIOLATION,
                );
                return Err(Error::Protocol(NO_MORE_SESSIONS_VIOLATION));
            }
            ChannelOpen::Session => {
                *any_channel_opened = true;
                // MaxSessions (capability ceiling): reject the open with
                // resource-shortage once the live session-channel count would
                // exceed the cap. `0` ⇒ no sessions at all.
                if let Some(cap) = effective.max_sessions
                    && extras.session_channels.len() as u64 >= cap as u64
                {
                    let p = conn.reject_open(
                        channel,
                        SSH_OPEN_RESOURCE_SHORTAGE,
                        "MaxSessions limit reached",
                        "",
                    )?;
                    srv_send(stream, driver, &p)?;
                } else {
                    let p = conn.accept_open(channel)?;
                    srv_send(stream, driver, &p)?;
                    extras.session_channels.insert(channel);
                    // Allocate an empty per-channel env bag. Client `"env"`
                    // requests append to it; handlers read it on `exec` /
                    // `shell` / `subsystem` dispatch.
                    envs.insert(channel, SessionEnv::new());
                }
            }
            ChannelOpen::DirectTcpip {
                dest_host,
                dest_port,
                orig_host,
                orig_port,
            } => {
                // AllowTcpForwarding / PermitOpen capability ceiling. A
                // policy that forbids local forwarding, or whose PermitOpen
                // list excludes this destination, rejects the open even when
                // a direct-tcpip handler is attached.
                let forwarding_ok = effective.local_forwarding_allowed();
                // The port is a uint32 on the wire but only 0..=65535 name a
                // TCP port: anything else is refused outright, before (and
                // whatever) `PermitOpen` and the key's `permitopen=` say.
                let port_ok = u16::try_from(dest_port).is_ok();
                let dest_ok = effective.direct_tcpip_allows(&dest_host, dest_port);
                if !forwarding_ok || !dest_ok {
                    let reason = if !forwarding_ok {
                        "local forwarding administratively prohibited"
                    } else if !port_ok {
                        "direct-tcpip destination port out of range"
                    } else {
                        "direct-tcpip destination not permitted by PermitOpen"
                    };
                    let p = conn.reject_open(
                        channel,
                        SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        reason,
                        "",
                    )?;
                    srv_send(stream, driver, &p)?;
                } else if let Some(handler) = cfg.direct_tcpip_handler.clone() {
                    // Accept first, then hand off to the handler thread. The
                    // dispatcher routes subsequent Data/Eof/Close into the
                    // SubsystemRuntime mpsc just like for subsystems.
                    let p = conn.accept_open(channel)?;
                    srv_send(stream, driver, &p)?;

                    let (ingress_tx, ingress_rx) =
                        mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                    let (egress_tx, egress_rx) =
                        mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                    let cs = ChannelStream::new(ingress_rx, egress_tx);
                    let user_owned = user.to_string();
                    thread::spawn(move || {
                        let req = DirectTcpipRequest {
                            dest_host: &dest_host,
                            dest_port,
                            orig_host: &orig_host,
                            orig_port,
                        };
                        let _ = handler.handle(&user_owned, req, cs);
                    });
                    subsystems.insert(
                        channel,
                        SubsystemRuntime {
                            ingress_tx,
                            pending_ingress: VecDeque::new(),
                            eof_queued: false,
                            egress_rx,
                            pending_data: Vec::new(),
                            pending_eof: false,
                            pending_close: false,
                            pending_stderr: Vec::new(),
                            pending_exit: None,
                            eof_sent: false,
                            close_sent: false,
                        },
                    );
                } else {
                    let p = conn.reject_open(
                        channel,
                        SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        "direct-tcpip not enabled",
                        "",
                    )?;
                    srv_send(stream, driver, &p)?;
                }
            }
            ChannelOpen::DirectStreamlocal { socket_path } => {
                // StreamLocal capability ceiling: the local TCP forwarding
                // gate AND `AllowStreamLocalForwarding`. PermitOpen is
                // host:port-based and does not apply to Unix-socket paths, so
                // destination filtering is left to the handler's own policy.
                let forwarding_ok = effective.local_streamlocal_allowed();
                if !forwarding_ok {
                    let p = conn.reject_open(
                        channel,
                        SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        "local forwarding administratively prohibited",
                        "",
                    )?;
                    srv_send(stream, driver, &p)?;
                } else if let Some(handler) = cfg.direct_streamlocal_handler.clone() {
                    let p = conn.accept_open(channel)?;
                    srv_send(stream, driver, &p)?;

                    let (ingress_tx, ingress_rx) =
                        mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                    let (egress_tx, egress_rx) =
                        mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                    let cs = ChannelStream::new(ingress_rx, egress_tx);
                    let user_owned = user.to_string();
                    thread::spawn(move || {
                        let req = DirectStreamlocalRequest {
                            socket_path: &socket_path,
                        };
                        let _ = handler.handle(&user_owned, req, cs);
                    });
                    subsystems.insert(
                        channel,
                        SubsystemRuntime {
                            ingress_tx,
                            pending_ingress: VecDeque::new(),
                            eof_queued: false,
                            egress_rx,
                            pending_data: Vec::new(),
                            pending_eof: false,
                            pending_close: false,
                            pending_stderr: Vec::new(),
                            pending_exit: None,
                            eof_sent: false,
                            close_sent: false,
                        },
                    );
                } else {
                    let p = conn.reject_open(
                        channel,
                        SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                        "direct-streamlocal not enabled",
                        "",
                    )?;
                    srv_send(stream, driver, &p)?;
                }
            }
            ChannelOpen::Tun { mode, unit } => {
                // PermitTunnel (and DisableForwarding), then a `tunnel="n"`
                // key option pinning the unit, as OpenSSH's
                // server_request_tun.
                let mode_ok = mode == crate::forwarding::tun::MODE_POINTOPOINT
                    || mode == crate::forwarding::tun::MODE_ETHERNET;
                let permitted = mode_ok
                    && effective.permit_tunnel.is_none_or(|m| m & mode != 0)
                    && !effective.forwarding_disabled();
                let forced = effective
                    .cert_caps
                    .as_ref()
                    .and_then(|c| c.force_tun_device);
                let unit = match forced {
                    Some(f) if unit != crate::forwarding::tun::UNIT_ANY && unit != f => None,
                    Some(f) => Some(f),
                    None => Some(unit),
                };
                let opened = match (permitted, unit, cfg.tun_handler.as_ref()) {
                    (true, Some(unit), Some(h)) if unit <= i32::MAX as u32 => {
                        h.open(user, mode, unit).ok()
                    }
                    _ => None,
                };
                match opened {
                    Some((dev, ifname)) => {
                        let p = conn.accept_open(channel)?;
                        srv_send(stream, driver, &p)?;
                        extras.tun_ifnames.push(ifname);
                        let (ingress_tx, ingress_rx) =
                            mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                        let (egress_tx, egress_rx) =
                            mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                        thread::spawn(move || {
                            let send_tx = egress_tx.clone();
                            let _ = crate::forwarding::tun::splice(
                                dev,
                                mode,
                                || ingress_rx.recv().ok().flatten(),
                                move |msg| send_tx.send(ChannelEgress::Datagram(msg)).is_ok(),
                            );
                            let _ = egress_tx.send(ChannelEgress::Close);
                        });
                        subsystems.insert(
                            channel,
                            SubsystemRuntime {
                                ingress_tx,
                                pending_ingress: VecDeque::new(),
                                eof_queued: false,
                                egress_rx,
                                pending_data: Vec::new(),
                                pending_eof: false,
                                pending_close: false,
                                pending_stderr: Vec::new(),
                                pending_exit: None,
                                eof_sent: false,
                                close_sent: false,
                            },
                        );
                    }
                    None => {
                        let p = conn.reject_open(
                            channel,
                            SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                            "open failed",
                            "",
                        )?;
                        srv_send(stream, driver, &p)?;
                    }
                }
            }
            _ => {
                let p = conn.reject_open(
                    channel,
                    SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                    "channel type not supported",
                    "",
                )?;
                srv_send(stream, driver, &p)?;
            }
        },
        ChannelEvent::Request {
            channel,
            request,
            want_reply,
        } => {
            handle_channel_request(
                stream,
                driver,
                conn,
                cfg,
                effective,
                &extras.tun_ifnames,
                &extras.session_channels,
                user,
                channel,
                request,
                want_reply,
                shells,
                subsystems,
                envs,
                agent_forward,
                x11_forward,
            )?;
        }
        ChannelEvent::Data { channel, data } => {
            // Forward stdin into the shell, if one is active on this channel.
            // EAGAIN-equivalent (`Ok(0)`) just drops the byte for this tick;
            // a well-behaved client retries by sending more stdin later. A
            // hard write error tears the session down.
            if let Some(rt) = shells.get_mut(&channel)
                && let Some(sess) = rt.session.as_mut()
            {
                let mut off = 0usize;
                let mut retries = 0u32;
                while off < data.len() {
                    let n = sess.write(&data[off..])?;
                    if n == 0 {
                        retries += 1;
                        if retries > 4 {
                            break;
                        }
                        continue;
                    }
                    off += n;
                }
            }
            // Handler-thread ingress: queue the chunk for the handler and
            // replenish the receive window only for the bytes its bounded
            // queue actually took. The rest is credited by the per-tick
            // `drain_subsystems` as the handler reads, so a handler that stops
            // reading stalls the peer at the window instead of buffering an
            // unbounded flood. Shell stdin (written synchronously above) and
            // data for channels with no runtime are credited at once. A
            // zero-length chunk is not queued and credits nothing.
            let credit = match subsystems.get_mut(&channel) {
                Some(rt) => rt.push_ingress(Some(data)),
                None => data.len(),
            };
            if let Some(adj) = conn.replenish_window(channel, credit as u32)? {
                srv_send(stream, driver, &adj)?;
            }
        }
        ChannelEvent::ExtendedData { channel, data, .. } => {
            if let Some(adj) = conn.replenish_window(channel, data.len() as u32)? {
                srv_send(stream, driver, &adj)?;
            }
        }
        ChannelEvent::Eof { channel } => {
            // A peer may repeat CHANNEL_EOF at will (it costs no window), so
            // only the first one acts: one `close_stdin` (on a PTY that is
            // a written EOT each time), one queued EOF marker.
            if let Some(rt) = shells.get_mut(&channel)
                && !rt.stdin_closed
                && let Some(sess) = rt.session.as_mut()
            {
                rt.stdin_closed = true;
                let _ = sess.close_stdin();
            }
            if let Some(rt) = subsystems.get_mut(&channel) {
                // None = EOF marker; the handler's `Read::read` returns
                // `Ok(0)` next time it drains its buffer.
                // Queued behind any data still waiting for the handler;
                // `push_ingress` ignores a second one.
                let _ = rt.push_ingress(None);
            }
        }
        ChannelEvent::Close { channel } => {
            if let Some(ch) = conn.channel(channel)
                && !ch.local_closed
            {
                let p = conn.send_close(channel)?;
                srv_send(stream, driver, &p)?;
            }
            // Drop the runtime so the backend can reap its child / close fds.
            shells.remove(&channel);
            // Dropping the SubsystemRuntime closes `ingress_tx`; the handler
            // thread's next `Read` returns `Ok(0)` and the thread exits.
            subsystems.remove(&channel);
            envs.remove(&channel);
            // Decrement the MaxSessions counter if this was a session channel.
            extras.session_channels.remove(&channel);
            // Tear down any agent-forward listener bound to this session
            // channel. The handle's `Drop` impl stops the accept thread and
            // unlinks the on-disk socket.
            agent_forward.active.remove(&channel);
            // Same for X11: drop the display listener and unlink any
            // associated state.
            x11_forward.active.remove(&channel);
        }
        ChannelEvent::WindowAdjust { .. } => {}
        ChannelEvent::GlobalRequest {
            request,
            want_reply,
        } => {
            handle_global_request(
                stream,
                driver,
                conn,
                cfg,
                effective,
                user,
                request,
                want_reply,
                extras,
                forward,
                streamlocal_forward,
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// True iff this connection may add one more remote-forward binding under
/// [`Config::max_forward_bindings`]. Counts `tcpip-forward` and
/// `streamlocal-forward` bindings together: both cost a listener plus an
/// accept thread, and the cap exists to bound that per connection.
fn forward_bindings_below_cap(
    cfg: &Config,
    forward: &ForwardConn,
    streamlocal_forward: &StreamlocalForwardConn,
) -> bool {
    match cfg.max_forward_bindings {
        None => true,
        Some(cap) => forward.owned_bindings.len() + streamlocal_forward.owned_bindings.len() < cap,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_global_request(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    cfg: &Config,
    effective: &EffectivePolicy,
    user: &str,
    request: crate::channel::GlobalRequest,
    want_reply: bool,
    extras: &mut ConnExtras,
    forward: &mut ForwardConn,
    streamlocal_forward: &mut StreamlocalForwardConn,
) -> Result<()> {
    use crate::channel::GlobalRequest;
    use crate::format::Writer;
    match request {
        GlobalRequest::TcpipForward {
            bind_address,
            bind_port,
        } => {
            // AllowTcpForwarding / PermitListen / GatewayPorts capability
            // ceiling. `remote` forwarding disabled, or a bind target outside
            // PermitListen, fails the request without touching the kernel.
            // GatewayPorts rewrites the bind address the handler will use.
            let policy_ok = effective.remote_forwarding_allowed()
                && (bind_port > u16::MAX as u32
                    || effective.permit_listen_allows(&bind_address, bind_port as u16))
                && forward_bindings_below_cap(cfg, forward, streamlocal_forward);
            let effective_bind = crate::forwarding::reverse::apply_gateway_ports(
                effective.gateway_ports,
                &bind_address,
            );
            // Refuse non-uint16 ports up front (the spec allows uint32 on the
            // wire but only 0..=65535 are meaningful).
            let bound = if !policy_ok || bind_port > u16::MAX as u32 {
                None
            } else if let Some(handler) = cfg.tcpip_forward_handler.clone() {
                let ctx = ForwardContext::new(forward.req_tx.clone())
                    .with_requested_address(bind_address.clone());
                handler
                    .bind(user, &effective_bind, bind_port as u16, ctx)
                    .ok()
            } else {
                None
            };
            if !want_reply {
                if let Some(port) = bound {
                    forward.owned_bindings.push((effective_bind, port));
                }
                return Ok(());
            }
            match bound {
                Some(port) => {
                    forward.owned_bindings.push((effective_bind, port));
                    // When the client asked for port 0 the spec requires us
                    // to echo back the assigned port as a `uint32` tail.
                    let tail = if bind_port == 0 {
                        let mut w = Writer::new();
                        w.write_u32(port as u32);
                        w.into_vec()
                    } else {
                        Vec::new()
                    };
                    let p = conn.send_global_success(&tail);
                    srv_send(stream, driver, &p)?;
                }
                None => {
                    let p = conn.send_global_failure();
                    srv_send(stream, driver, &p)?;
                }
            }
        }
        GlobalRequest::CancelTcpipForward {
            bind_address,
            bind_port,
        } => {
            // Rewrite the same way `bind` did so unbind targets the address the
            // handler actually bound under the GatewayPorts policy.
            let effective_bind = crate::forwarding::reverse::apply_gateway_ports(
                effective.gateway_ports,
                &bind_address,
            );
            // Only a binding this connection itself established may be
            // cancelled: the default handlers keep a process-wide listener
            // map, so an unchecked unbind would let one user tear down (and
            // then re-bind, intercepting traffic for) another user's forward.
            let owned = bind_port <= u16::MAX as u32
                && forward
                    .owned_bindings
                    .iter()
                    .any(|(a, p)| a == &effective_bind && *p == bind_port as u16);
            let ok = if !owned {
                false
            } else if let Some(handler) = cfg.tcpip_forward_handler.clone() {
                let r = handler
                    .unbind(user, &effective_bind, bind_port as u16)
                    .is_ok();
                if r {
                    forward
                        .owned_bindings
                        .retain(|(a, p)| !(a == &effective_bind && *p == bind_port as u16));
                }
                r
            } else {
                false
            };
            if !want_reply {
                return Ok(());
            }
            let p = if ok {
                conn.send_global_success(&[])
            } else {
                conn.send_global_failure()
            };
            srv_send(stream, driver, &p)?;
        }
        GlobalRequest::StreamlocalForward { socket_path } => {
            // StreamLocal capability ceiling: the remote TCP forwarding gate
            // AND `AllowStreamLocalForwarding`. PermitListen is host:port-based
            // and does not apply to Unix-socket paths, so path filtering is
            // left to the handler's own policy.
            let bound = if !effective.remote_streamlocal_allowed()
                || !forward_bindings_below_cap(cfg, forward, streamlocal_forward)
            {
                false
            } else if let Some(handler) = cfg.streamlocal_forward_handler.clone() {
                let ctx = StreamlocalForwardContext::new(streamlocal_forward.req_tx.clone());
                handler.bind(user, &socket_path, ctx).is_ok()
            } else {
                false
            };
            if bound {
                streamlocal_forward.owned_bindings.push(socket_path.clone());
            }
            if !want_reply {
                return Ok(());
            }
            let p = if bound {
                conn.send_global_success(&[])
            } else {
                conn.send_global_failure()
            };
            srv_send(stream, driver, &p)?;
        }
        GlobalRequest::CancelStreamlocalForward { socket_path } => {
            // As for cancel-tcpip-forward: refuse to unbind a socket path this
            // connection did not bind itself.
            let owned = streamlocal_forward
                .owned_bindings
                .iter()
                .any(|p| p == &socket_path);
            let ok = if !owned {
                false
            } else if let Some(handler) = cfg.streamlocal_forward_handler.clone() {
                let r = handler.unbind(user, &socket_path).is_ok();
                if r {
                    streamlocal_forward
                        .owned_bindings
                        .retain(|p| p != &socket_path);
                }
                r
            } else {
                false
            };
            if !want_reply {
                return Ok(());
            }
            let p = if ok {
                conn.send_global_success(&[])
            } else {
                conn.send_global_failure()
            };
            srv_send(stream, driver, &p)?;
        }
        GlobalRequest::Other { name, raw } if name == "hostkeys-prove-00@openssh.com" => {
            let proof = prove_host_keys(cfg, driver, &raw);
            if want_reply {
                let p = match proof {
                    Some(sigs) => conn.send_global_success(&sigs),
                    None => conn.send_global_failure(),
                };
                srv_send(stream, driver, &p)?;
            }
        }
        // As OpenSSH's sshd: from now on a `session` open ends the
        // connection (see `dispatch_app_packet`).
        GlobalRequest::NoMoreSessions => {
            extras.no_more_sessions = true;
            if want_reply {
                let p = conn.send_global_success(&[]);
                srv_send(stream, driver, &p)?;
            }
        }
        GlobalRequest::Keepalive | GlobalRequest::Other { .. } => {
            if want_reply {
                let p = conn.send_global_failure();
                srv_send(stream, driver, &p)?;
            }
        }
    }
    Ok(())
}

/// The body of `hostkeys-00@openssh.com`: each plain host key's public
/// blob (certificates left out, each key once).
fn host_keys_announcement(cfg: &Config) -> Vec<u8> {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for k in &cfg.host_keys {
        if crate::cert::is_cert_name(k.algorithm()) {
            continue;
        }
        let blob = k.public_blob();
        if !seen.contains(&blob) {
            seen.push(blob);
        }
    }
    let mut out = Vec::new();
    for blob in seen {
        out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        out.extend_from_slice(&blob);
    }
    out
}

/// Answer `hostkeys-prove-00@openssh.com`: for each key the client lists,
/// a signature by that host key over `hostkeys-prove-00@openssh.com`, the
/// session id and the key — RSA with the negotiated RSA algorithm, else
/// SHA-512 (OpenSSH's choice). `None` if a listed key is not ours.
fn prove_host_keys(cfg: &Config, driver: &ServerDriver, raw: &[u8]) -> Option<Vec<u8>> {
    let negotiated = driver.negotiated().map(|n| n.host_key);
    let rsa_alg = match negotiated.as_deref() {
        Some(a @ ("rsa-sha2-256" | "rsa-sha2-512")) => a.to_string(),
        _ => "rsa-sha2-512".to_string(),
    };
    let mut out = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let n = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let blob = rest.get(4..4 + n)?;
        rest = &rest[4 + n..];
        let candidates: Vec<&(dyn HostKey + Send + Sync)> = cfg
            .host_keys
            .iter()
            .map(|k| k.as_ref())
            .filter(|k| !crate::cert::is_cert_name(k.algorithm()) && k.public_blob() == blob)
            .collect();
        let is_rsa = candidates
            .iter()
            .any(|k| matches!(k.algorithm(), "rsa-sha2-256" | "rsa-sha2-512" | "ssh-rsa"));
        let key = if is_rsa {
            candidates
                .iter()
                .copied()
                .find(|k| k.algorithm() == rsa_alg)
                .or_else(|| candidates.first().copied())?
        } else {
            candidates.first().copied()?
        };
        let mut signed = Vec::new();
        for part in [
            b"hostkeys-prove-00@openssh.com".as_slice(),
            driver.session_id(),
            blob,
        ] {
            signed.extend_from_slice(&(part.len() as u32).to_be_bytes());
            signed.extend_from_slice(part);
        }
        // An RSA key held under another hash signs through its variant.
        let sig = if is_rsa && key.algorithm() != rsa_alg {
            key.upgraded_for(&rsa_alg)
                .map(|k| k.sign(&signed))
                .unwrap_or_else(|| key.sign(&signed))
        } else {
            key.sign(&signed)
        }
        .ok()?;
        out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        out.extend_from_slice(&sig);
    }
    Some(out)
}

/// If a `pty-req` is pending on `channel` and the shell handler can run
/// commands on a terminal, spawn `command` there. `None` ⇒ no terminal was
/// requested or the handler does not support it (the caller runs the
/// command the plain way); `Some(Ok)` ⇒ the session is installed on the
/// channel's [`ShellRuntime`]; `Some(Err)` ⇒ spawning failed.
fn spawn_command_on_pty(
    cfg: &Config,
    user: &str,
    channel: u32,
    command: &str,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    envs: &BTreeMap<u32, SessionEnv>,
    empty_env: &SessionEnv,
) -> Option<Result<()>> {
    let handler = cfg.shell_handler.clone()?;
    let rt = shells.get_mut(&channel)?;
    let spec = rt.pending_pty.clone()?;
    let env_ref = envs.get(&channel).unwrap_or(empty_env);
    match handler.spawn_command(user, env_ref, spec, command) {
        Ok(sess) => {
            rt.pending_pty = None;
            rt.session = Some(sess);
            Some(Ok(()))
        }
        Err(Error::Unsupported(_)) => None,
        Err(e) => Some(Err(e)),
    }
}

/// Answer the request that [`spawn_command_on_pty`] handled.
fn reply_spawned(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    channel: u32,
    want_reply: bool,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    spawned: Result<()>,
) -> Result<()> {
    let ok = spawned.is_ok();
    if !ok {
        shells.remove(&channel);
    }
    if want_reply {
        let p = if ok {
            conn.send_request_success(channel)?
        } else {
            conn.send_request_failure(channel)?
        };
        srv_send(stream, driver, &p)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_channel_request(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    cfg: &Config,
    effective: &EffectivePolicy,
    tun_ifnames: &[String],
    session_channels: &BTreeSet<u32>,
    user: &str,
    channel: u32,
    request: ChannelRequest,
    want_reply: bool,
    shells: &mut BTreeMap<u32, ShellRuntime>,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    envs: &mut BTreeMap<u32, SessionEnv>,
    agent_forward: &mut AgentForwardConn,
    x11_forward: &mut X11ForwardConn,
) -> Result<()> {
    // Session-only requests (RFC 4254 §6) are honoured on `session` channels
    // alone. Without this gate a `direct-tcpip` / `tun` / forwarded channel
    // could carry `shell` or `exec`, which sidesteps `MaxSessions` (it counts
    // only session opens) and hands a shell to a forwarding-only account.
    // A session runs at most one program: a second `shell` / `exec` /
    // `subsystem` on a channel that already started one (or whose buffered
    // command already ran and closed it) is refused rather than replacing
    // the running runtime.
    if let Some(started_request) = session_only_request(&request) {
        let is_session = session_channels.contains(&channel);
        let already_started = started_request
            && (shells.get(&channel).is_some_and(|rt| rt.session.is_some())
                || subsystems.contains_key(&channel)
                || conn.channel(channel).is_none_or(|c| c.local_closed));
        if !is_session || already_started {
            if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
            return Ok(());
        }
    }
    // Lazily allocate a per-channel env bag for any session-style channel
    // whose Open we somehow missed. Cheap insert; subsequent lookups are
    // O(log n) on the BTreeMap.
    let empty_env = SessionEnv::new();
    {
        let env = envs.entry(channel).or_default();
        env.set_user_rc_allowed(effective.user_rc_allowed());
        let auth_info = effective
            .auth_info_file
            .as_ref()
            .map(|p| alloc::format!("SSH_USER_AUTH={p}"));
        // The tunnels forwarded on this connection (OpenSSH's SSH_TUNNEL).
        let tunnels = (!tun_ifnames.is_empty())
            .then(|| alloc::format!("SSH_TUNNEL={}", tun_ifnames.join(",")));
        env.set_admin_env(
            auth_info
                .as_deref()
                .into_iter()
                .chain(tunnels.as_deref())
                .chain(effective.set_env.iter().map(String::as_str)),
        );
        env.set_user_environment(effective.permit_user_environment.as_deref());
        // `environment=` key options, where PermitUserEnvironment allows.
        if let Some(caps) = &effective.cert_caps {
            for e in &caps.environment {
                if let Some((k, v)) = e.split_once('=')
                    && env.user_environment_permits(k)
                    && !HARD_BLOCKED_ENV_NAMES.contains(&k)
                {
                    env.insert(k, v);
                }
            }
        }
    }
    match request {
        ChannelRequest::Exec { command } => {
            conn.set_xtype(channel, "session:command");
            // ForceCommand (capability ceiling): when set, the client's
            // command is replaced by the forced one and exposed verbatim via
            // SSH_ORIGINAL_COMMAND. `internal-sftp` routes the session into
            // the in-process SFTP subsystem instead of running a command.
            let command = if let Some(forced) = effective.force_command.as_deref() {
                envs.entry(channel)
                    .or_default()
                    .insert("SSH_ORIGINAL_COMMAND".to_string(), command.clone());
                if let Some(args) = internal_sftp_args(forced) {
                    return route_internal_sftp(
                        stream, driver, conn, cfg, user, channel, want_reply, subsystems, envs,
                        args,
                    );
                }
                forced.to_string()
            } else {
                command
            };
            // `pty-req` came first (`ssh -t host command`): run the command on
            // that terminal, driven like a shell, when the handler can.
            if let Some(handled) =
                spawn_command_on_pty(cfg, user, channel, &command, shells, envs, &empty_env)
            {
                return reply_spawned(stream, driver, conn, channel, want_reply, shells, handled);
            }
            return run_exec_command(
                stream, driver, conn, cfg, user, channel, &command, want_reply, subsystems, envs,
            );
        }
        ChannelRequest::PtyReq {
            term,
            cols,
            rows,
            px_w,
            px_h,
            modes,
        } => {
            // RFC 4254 §6.2: pty-req may precede shell/exec. We just stash
            // the spec on the channel's ShellRuntime; the actual PTY is
            // allocated when "shell" arrives.
            //
            // Certificate default-deny: a user cert without the `permit-pty`
            // extension is refused a PTY (the gate folds into `pty_allowed`).
            // Plain-key / password auth is unaffected.
            if cfg.shell_handler.is_some() && effective.pty_allowed() {
                let rt = shells.entry(channel).or_insert_with(ShellRuntime::new);
                rt.has_pty = true;
                rt.pending_pty = Some(PtySpec {
                    term,
                    cols,
                    rows,
                    px_w,
                    px_h,
                    modes,
                });
                if want_reply {
                    let p = conn.send_request_success(channel)?;
                    srv_send(stream, driver, &p)?;
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        ChannelRequest::Shell => {
            conn.set_xtype(channel, "session:shell");
            // ForceCommand on an interactive shell: OpenSSH runs the forced
            // command instead of the login shell, with an empty
            // SSH_ORIGINAL_COMMAND. `internal-sftp` routes to SFTP; any other
            // forced command runs as an exec would.
            if let Some(forced) = effective.force_command.as_deref() {
                envs.entry(channel)
                    .or_default()
                    .insert("SSH_ORIGINAL_COMMAND".to_string(), String::new());
                if let Some(args) = internal_sftp_args(forced) {
                    return route_internal_sftp(
                        stream, driver, conn, cfg, user, channel, want_reply, subsystems, envs,
                        args,
                    );
                }
                // With a terminal requested, the forced command gets it.
                if let Some(handled) =
                    spawn_command_on_pty(cfg, user, channel, forced, shells, envs, &empty_env)
                {
                    return reply_spawned(
                        stream, driver, conn, channel, want_reply, shells, handled,
                    );
                }
                return run_exec_command(
                    stream, driver, conn, cfg, user, channel, forced, want_reply, subsystems, envs,
                );
            }
            // No terminal: the login shell over pipes, when the handler can.
            let no_pty = shells
                .get(&channel)
                .is_none_or(|rt| rt.pending_pty.is_none());
            if no_pty
                && let Some(handler) = cfg.exec_stream_handler.clone()
                && handler.claims_login_shell()
            {
                shells.remove(&channel);
                let env_snapshot = envs.get(&channel).cloned().unwrap_or_default();
                let user_owned = user.to_string();
                start_stream_handler(subsystems, channel, move |cs| {
                    let _ = handler.run_login_shell(&user_owned, &env_snapshot, cs);
                });
                if want_reply {
                    let p = conn.send_request_success(channel)?;
                    srv_send(stream, driver, &p)?;
                }
                return Ok(());
            }
            if let Some(handler) = cfg.shell_handler.clone() {
                let rt = shells.entry(channel).or_insert_with(ShellRuntime::new);
                let pty = rt.pending_pty.take();
                let env_ref = envs.get(&channel).unwrap_or(&empty_env);
                match handler.spawn(user, env_ref, pty) {
                    Ok(sess) => {
                        rt.session = Some(sess);
                        if want_reply {
                            let p = conn.send_request_success(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                    Err(_) => {
                        // Spawn failed — surface as request failure and
                        // drop the runtime (no PTY allocated).
                        shells.remove(&channel);
                        if want_reply {
                            let p = conn.send_request_failure(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        ChannelRequest::WindowChange {
            cols,
            rows,
            px_w,
            px_h,
        } => {
            // window-change is `want_reply = false` per RFC 4254 §6.7, so
            // we never reply — just propagate to the backend best-effort.
            if let Some(rt) = shells.get_mut(&channel)
                && let Some(sess) = rt.session.as_mut()
            {
                let _ = sess.resize(cols, rows, px_w, px_h);
            }
        }
        ChannelRequest::Env { name, value } => {
            // RFC 4254 §6.4: env is scoped to the session channel. We
            // filter against `cfg.accept_env` (a glob allow-list) and
            // refuse anything in [`HARD_BLOCKED_ENV_NAMES`] regardless
            // of the allow-list — dynamic-linker preload knobs, shell
            // init files, and identity names that must follow
            // /etc/passwd. RFC 4254 lets us reply `CHANNEL_SUCCESS` for
            // accepted requests and `CHANNEL_FAILURE` for rejected
            // ones; clients treat the failure as a benign hint.
            if env_name_accepted(&name, &cfg.accept_env) {
                let bag = envs.entry(channel).or_default();
                // Per-channel env caps (anti-DoS). Without these, a peer
                // could ship tens of thousands of accepted env requests
                // before claiming `shell` / `exec` / `subsystem` and
                // exhaust memory in the SessionEnv bag. Bytes is
                // sum(name.len() + value.len()) across all stored pairs;
                // count is the number of distinct names. A repeat insert
                // of an existing name only changes the value half of the
                // pair, so we subtract the old value's bytes (and leave
                // the count unchanged) when projecting the post-insert
                // total.
                let replacing = bag.get(&name).map(|v| v.len());
                let new_count = if replacing.is_some() {
                    bag.len()
                } else {
                    bag.len().saturating_add(1)
                };
                let current_bytes: usize = bag.iter().map(|(k, v)| k.len() + v.len()).sum();
                let new_bytes = if let Some(old_value_len) = replacing {
                    current_bytes
                        .saturating_sub(old_value_len)
                        .saturating_add(value.len())
                } else {
                    current_bytes
                        .saturating_add(name.len())
                        .saturating_add(value.len())
                };
                if new_count > MAX_ENV_PER_CHANNEL || new_bytes > MAX_ENV_BYTES_PER_CHANNEL {
                    if want_reply {
                        let p = conn.send_request_failure(channel)?;
                        srv_send(stream, driver, &p)?;
                    }
                } else {
                    bag.insert(name, value);
                    if want_reply {
                        let p = conn.send_request_success(channel)?;
                        srv_send(stream, driver, &p)?;
                    }
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        ChannelRequest::Subsystem { name } => {
            conn.set_xtype(channel, &alloc::format!("session:subsystem:{name}"));
            // ForceCommand applies to subsystems too (OpenSSH runs every
            // session — shell, exec *and* subsystem — through `do_exec`, where
            // the forced command replaces whatever was asked for). Without
            // this, a user confined to a forced command could sidestep it by
            // requesting `subsystem sftp` and get the in-process SFTP server.
            // The requested subsystem name is exposed as SSH_ORIGINAL_COMMAND;
            // `internal-sftp` routes to SFTP, anything else runs the forced
            // command exactly as an `exec` request would.
            if let Some(forced) = effective.force_command.as_deref() {
                envs.entry(channel)
                    .or_default()
                    .insert("SSH_ORIGINAL_COMMAND".to_string(), name.clone());
                if let Some(args) = internal_sftp_args(forced) {
                    return route_internal_sftp(
                        stream, driver, conn, cfg, user, channel, want_reply, subsystems, envs,
                        args,
                    );
                }
                let forced = forced.to_string();
                return run_exec_command(
                    stream, driver, conn, cfg, user, channel, &forced, want_reply, subsystems, envs,
                );
            }
            // This connection's `Subsystem` lines (a `Match` block's first),
            // else the configured commands.
            let command = effective
                .subsystems
                .iter()
                .flatten()
                .find(|(n, _)| *n == name)
                .map(|(_, c)| c.clone())
                .or_else(|| cfg.subsystem_commands.get(&name).cloned());
            if let Some(command) = command {
                // OpenSSH's in-process sftp-server (or its external one,
                // served the same way).
                if let Some(args) = sftp_server_args(&command)
                    && let Some(h) = cfg.subsystem_handler.as_ref()
                    && (internal_sftp_args(&command).is_some()
                        || h.serves_external_sftp_server(user))
                {
                    return route_internal_sftp(
                        stream, driver, conn, cfg, user, channel, want_reply, subsystems, envs,
                        args,
                    );
                }
                // `pty-req` came first: the subsystem gets the terminal.
                if let Some(handled) =
                    spawn_command_on_pty(cfg, user, channel, &command, shells, envs, &empty_env)
                {
                    return reply_spawned(
                        stream, driver, conn, channel, want_reply, shells, handled,
                    );
                }
                return run_exec_command(
                    stream, driver, conn, cfg, user, channel, &command, want_reply, subsystems,
                    envs,
                );
            }
            if let Some(handler) = cfg.subsystem_handler.clone().filter(|h| h.serves(&name)) {
                // Ingress: unbounded — the dispatcher must never block on
                // its own dispatch path. Egress: bounded — the handler
                // thread self-throttles when the remote window is full.
                let (ingress_tx, ingress_rx) =
                    mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
                let (egress_tx, egress_rx) =
                    mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
                let cs = ChannelStream::new(ingress_rx, egress_tx);
                let user_owned = user.to_string();
                let name_owned = name.clone();
                let env_snapshot = envs.get(&channel).cloned().unwrap_or_default();
                thread::spawn(move || {
                    // Errors from the handler are swallowed: the stream
                    // drops on return, which auto-emits EOF + Close so the
                    // peer sees a clean teardown.
                    let _ = handler.handle(&user_owned, &env_snapshot, &name_owned, cs);
                });
                subsystems.insert(
                    channel,
                    SubsystemRuntime {
                        ingress_tx,
                        pending_ingress: VecDeque::new(),
                        eof_queued: false,
                        egress_rx,
                        pending_data: Vec::new(),
                        pending_eof: false,
                        pending_close: false,
                        pending_stderr: Vec::new(),
                        pending_exit: None,
                        eof_sent: false,
                        close_sent: false,
                    },
                );
                if want_reply {
                    let p = conn.send_request_success(channel)?;
                    srv_send(stream, driver, &p)?;
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        ChannelRequest::AuthAgentReq => {
            // OpenSSH pseudo-extension: client asks the server to set up an
            // SSH_AUTH_SOCK proxy for *this* session channel. The handler
            // binds a Unix socket (path injected into the session's env);
            // the handle stays in `agent_forward.active` until the channel
            // closes, at which point its `Drop` impl tears the listener
            // down and unlinks the socket.
            if effective.agent_forwarding_allowed()
                && let Some(handler) = cfg.agent_forward_handler.clone()
            {
                let ctx = AgentForwardContext::new(agent_forward.req_tx.clone());
                match handler.setup(user, ctx) {
                    Ok(handle) => {
                        let path_str = handle.auth_sock_path.to_string_lossy().into_owned();
                        envs.entry(channel)
                            .or_default()
                            .insert("SSH_AUTH_SOCK".to_string(), path_str);
                        agent_forward.active.insert(channel, handle);
                        if want_reply {
                            let p = conn.send_request_success(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                    Err(_) => {
                        if want_reply {
                            let p = conn.send_request_failure(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        ChannelRequest::X11Req {
            single_connection,
            auth_protocol,
            auth_cookie,
            screen,
        } => {
            // RFC 4254 §6.3.1: client asks the server to set up a display
            // proxy for *this* session channel. The handler binds a TCP
            // listener on 127.0.0.1:6000+N for some free N; we inject
            // `DISPLAY=<host>:N.<screen>` into the session's env bag so
            // child shells / exec see it. The handle stays in
            // `x11_forward.active` until the channel closes; its `Drop`
            // impl stops the accept thread.
            // The protocol name and cookie end up on `xauth`'s stdin (and in
            // the rc files' environment), so refuse anything that could
            // smuggle extra xauth commands (CVE-2016-3115), whatever the
            // handler does with them.
            if effective.x11_forwarding_allowed()
                && x11_auth_valid(&auth_protocol, &auth_cookie)
                && let Some(handler) = cfg.x11_forward_handler.clone()
            {
                let ctx = X11ForwardContext::new(x11_forward.req_tx.clone());
                match handler.setup(
                    user,
                    single_connection,
                    &auth_protocol,
                    &auth_cookie,
                    screen,
                    ctx,
                ) {
                    Ok(handle) => {
                        let env = envs.entry(channel).or_default();
                        env.insert("DISPLAY".to_string(), handle.display_env.clone());
                        // For xauth / the rc files, as OpenSSH writes it:
                        // `unix:N.S` for a loopback display, `host/unix:N.S`
                        // for one on the wildcard address.
                        let n = handle.display_number;
                        let auth_display = match handle.display_env.split_once(':') {
                            Some((host, _)) if !host.is_empty() && host != "localhost" => {
                                alloc::format!("{host}/unix:{n}.{screen}")
                            }
                            _ => alloc::format!("unix:{n}.{screen}"),
                        };
                        env.set_x11_auth(
                            auth_protocol.as_str(),
                            auth_cookie.as_str(),
                            auth_display,
                        );
                        x11_forward.active.insert(channel, handle);
                        if want_reply {
                            let p = conn.send_request_success(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                    Err(_) => {
                        if want_reply {
                            let p = conn.send_request_failure(channel)?;
                            srv_send(stream, driver, &p)?;
                        }
                    }
                }
            } else if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
        // ChannelRequest::Signal { name } — forwarded as kill(child_pid,
        // SIG…) in a future revision. Today we silently accept it.
        _ => {
            if want_reply {
                let p = conn.send_request_failure(channel)?;
                srv_send(stream, driver, &p)?;
            }
        }
    }
    Ok(())
}

/// Validate an `x11-req`'s authentication protocol and cookie the way
/// OpenSSH's `xauth_valid_string` does: the protocol a non-empty run of
/// `[A-Za-z0-9.:/_-]` (OpenSSH's set), the cookie non-empty hex. Anything else (whitespace, a
/// newline smuggling a second `xauth` command) is refused.
fn x11_auth_valid(auth_protocol: &str, auth_cookie: &str) -> bool {
    !auth_protocol.is_empty()
        && auth_protocol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b'_' | b'-'))
        && !auth_cookie.is_empty()
        && auth_cookie.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Classify a channel request that only makes sense on a `session` channel.
/// `Some(true)` for the requests that start the session's program (`exec`,
/// `shell`, `subsystem`), `Some(false)` for the other session-only setup
/// requests, `None` for everything else (`eow@openssh.com`, `keepalive`,
/// `window-change`, `signal`, ...), which keeps its existing handling.
fn session_only_request(request: &ChannelRequest) -> Option<bool> {
    match request {
        ChannelRequest::Exec { .. } | ChannelRequest::Shell | ChannelRequest::Subsystem { .. } => {
            Some(true)
        }
        ChannelRequest::PtyReq { .. }
        | ChannelRequest::Env { .. }
        | ChannelRequest::AuthAgentReq
        | ChannelRequest::X11Req { .. } => Some(false),
        _ => None,
    }
}

/// Run `command` on a session channel: first offer it to the
/// [`ExecStreamHandler`] overlay (if any), otherwise run it through the
/// buffered [`CommandHandler`] and close the channel. Shared by the `exec`
/// request path and by `subsystem` requests rewritten by `ForceCommand`, so a
/// forced command behaves identically however the session was requested.
/// Run `body` on its own thread over a [`ChannelStream`] for `channel`,
/// registered like a subsystem so the dispatcher pumps it.
fn start_stream_handler(
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    channel: u32,
    body: impl FnOnce(ChannelStream) + Send + 'static,
) {
    let (ingress_tx, ingress_rx) = mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
    let (egress_tx, egress_rx) = mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
    let cs = ChannelStream::new(ingress_rx, egress_tx);
    thread::spawn(move || body(cs));
    subsystems.insert(
        channel,
        SubsystemRuntime {
            ingress_tx,
            pending_ingress: VecDeque::new(),
            eof_queued: false,
            egress_rx,
            pending_data: Vec::new(),
            pending_eof: false,
            pending_close: false,
            pending_stderr: Vec::new(),
            pending_exit: None,
            eof_sent: false,
            close_sent: false,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn run_exec_command(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    cfg: &Config,
    user: &str,
    channel: u32,
    command: &str,
    want_reply: bool,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    envs: &mut BTreeMap<u32, SessionEnv>,
) -> Result<()> {
    let empty_env = SessionEnv::new();
    // First-chance overlay: ask the ExecStreamHandler (if any)
    // whether it wants to claim this command. The decision must
    // happen synchronously — we can't take back a `request_success`
    // reply, and the SubsystemRuntime we register here would
    // deadlock the connection if no thread drained it. Once
    // `claims` returns true we set up the runtime + spawn the
    // handler thread the same way `ChannelRequest::Subsystem`
    // does.
    if let Some(handler) = cfg.exec_stream_handler.clone()
        && handler.claims(command)
    {
        let user_owned = user.to_string();
        let command_owned = command.to_string();
        let env_snapshot = envs.get(&channel).cloned().unwrap_or_default();
        start_stream_handler(subsystems, channel, move |cs| {
            // Errors swallowed: the stream auto-emits
            // EOF + Close on drop, so the peer sees teardown.
            let _ = handler.run(&user_owned, &env_snapshot, &command_owned, cs);
        });
        if want_reply {
            let p = conn.send_request_success(channel)?;
            srv_send(stream, driver, &p)?;
        }
        return Ok(());
    }
    // Not claimed — fall through to the buffered CommandHandler.
    let env_ref = envs.get(&channel).unwrap_or(&empty_env);
    let result = cfg.command_handler.handle(user, env_ref, command);
    if want_reply {
        let p = conn.send_request_success(channel)?;
        srv_send(stream, driver, &p)?;
    }
    // The output goes out through the connection loop like any stream
    // handler's, paced by the peer's window, so nothing else on the
    // connection (other channels, requests, keepalives) waits behind it.
    start_stream_handler(subsystems, channel, move |mut cs| {
        // Errors mean the channel is gone; dropping the stream sends EOF
        // and close either way.
        let _ = (|| -> std::io::Result<()> {
            cs.write_all(&result.stdout)?;
            for chunk in result.stderr.chunks(EXEC_STDERR_CHUNK) {
                cs.write_stderr(chunk)?;
            }
            cs.send_exit_status(result.exit_status)
        })();
    });
    Ok(())
}

/// Route a session into the in-process SFTP subsystem, used by
/// `ForceCommand internal-sftp`. Mirrors the `ChannelRequest::Subsystem`
/// dispatch with a fixed `"sftp"` name: spawns the subsystem handler on its
/// own thread bound to a freshly-registered [`SubsystemRuntime`]. If no
/// subsystem handler is attached the request fails.
#[allow(clippy::too_many_arguments)]
fn route_internal_sftp(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    conn: &mut ConnectionState,
    cfg: &Config,
    user: &str,
    channel: u32,
    want_reply: bool,
    subsystems: &mut BTreeMap<u32, SubsystemRuntime>,
    envs: &mut BTreeMap<u32, SessionEnv>,
    args: Vec<String>,
) -> Result<()> {
    if let Some(handler) = cfg.subsystem_handler.clone() {
        let (ingress_tx, ingress_rx) =
            mpsc::sync_channel::<Option<Vec<u8>>>(SUBSYSTEM_INGRESS_BACKLOG);
        let (egress_tx, egress_rx) = mpsc::sync_channel::<ChannelEgress>(SUBSYSTEM_EGRESS_BACKLOG);
        let cs = ChannelStream::new(ingress_rx, egress_tx);
        let user_owned = user.to_string();
        let env_snapshot = envs.get(&channel).cloned().unwrap_or_default();
        thread::spawn(move || {
            let _ = handler.handle_with_args(&user_owned, &env_snapshot, "sftp", &args, cs);
        });
        subsystems.insert(
            channel,
            SubsystemRuntime {
                ingress_tx,
                pending_ingress: VecDeque::new(),
                eof_queued: false,
                egress_rx,
                pending_data: Vec::new(),
                pending_eof: false,
                pending_close: false,
                pending_stderr: Vec::new(),
                pending_exit: None,
                eof_sent: false,
                close_sent: false,
            },
        );
        if want_reply {
            let p = conn.send_request_success(channel)?;
            srv_send(stream, driver, &p)?;
        }
    } else if want_reply {
        let p = conn.send_request_failure(channel)?;
        srv_send(stream, driver, &p)?;
    }
    Ok(())
}

pub(crate) fn pick_host_key<'a>(
    keys: &'a [Box<dyn HostKey + Send + Sync>],
    name: &str,
) -> Option<&'a (dyn HostKey + Send + Sync)> {
    for k in keys {
        if k.algorithm() == name {
            return Some(k.as_ref());
        }
    }
    // RSA: a single private key can sign with rsa-sha2-256 / rsa-sha2-512 /
    // ssh-rsa, but our HostKey trait pins one algorithm per instance. Treat
    // the rsa-* family (plain, and certificates) as a single equivalence
    // class; the caller signs with the variant for `name`
    // ([`HostKey::upgraded_for`]).
    let family = rsa_family(name)?;
    keys.iter()
        .find(|k| rsa_family(k.algorithm()) == Some(family))
        .map(|k| k.as_ref())
}

/// For an RSA signature algorithm name: whether it is a certificate one.
fn rsa_family(name: &str) -> Option<bool> {
    match name {
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => Some(false),
        "ssh-rsa-cert-v01@openssh.com"
        | "rsa-sha2-256-cert-v01@openssh.com"
        | "rsa-sha2-512-cert-v01@openssh.com" => Some(true),
        _ => None,
    }
}

/// Build the `SSH_MSG_EXT_INFO` we send to the client on the first KEX.
/// Carries `server-sig-algs` (RFC 8308 §3.1) so the client can pick
/// rsa-sha2-{256,512} instead of legacy `ssh-rsa` for publickey signatures.
pub(crate) fn server_ext_info(cfg: &Config) -> ExtInfo {
    // Algorithms we are willing to verify a client publickey signature with:
    // OpenSSH 10.6's list and order (its `sshkey_alg_list`), filtered by
    // `PubkeyAcceptedAlgorithms` as OpenSSH filters it. Legacy `ssh-rsa`
    // (SHA-1) is listed only with the opt-in (hostkey::set_allow_rsa_sha1;
    // sshd sets it for `PubkeyAcceptedAlgorithms +ssh-rsa`). The certificate
    // key-type names are advertised ahead of them, so a client holding a
    // user certificate offers it (its `HostKey::algorithm()` is the cert
    // name, which our client filters against this list). Accepting the
    // resulting signature still requires CA trust + principal authorization
    // at the authenticator — advertising the name does not weaken anything.
    const CERTS: &[&str] = &[
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-mldsa44-ed25519-cert",
        "ssh-mldsa87-p384-cert",
    ];
    const PLAIN: &[&str] = &[
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ssh-mldsa44-ed25519",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-mldsa87-p384",
    ];
    let accepted = |n: &str| {
        cfg.pubkey_accepted_algorithms
            .as_ref()
            .is_none_or(|l| l.iter().any(|a| a == n))
            && (!cfg.pubkey_post_quantum_only || crate::hostkey::is_post_quantum_algorithm(n))
    };
    let mut names: Vec<&str> = Vec::new();
    for n in CERTS.iter().chain(PLAIN) {
        if accepted(n) {
            names.push(n);
        }
    }
    if crate::hostkey::allow_rsa_sha1() && !cfg.pubkey_post_quantum_only {
        names.push("ssh-rsa");
    }
    let algs = names.join(",");
    // `publickey-hostbound-v00@openssh.com` is accepted (OpenSSH 8.9+).
    ExtInfo::new()
        .with_server_sig_algs(algs)
        .with_extension("publickey-hostbound@openssh.com", "0")
}

/// Current wall-clock time as Unix seconds, for certificate validity checks.
/// Injected at the std edge; falls back to 0 (fail-closed for not-yet-valid).
pub(crate) fn unix_now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Helper: owned list from an override, or the given default slice.
fn owned_or_default(over: &Option<Vec<String>>, default: &[&str]) -> Vec<String> {
    match over {
        Some(v) => v.clone(),
        None => default.iter().map(|s| s.to_string()).collect(),
    }
}

pub(crate) fn build_server_kexinit<R: RngCore>(rng: &mut R, cfg: &Config) -> KexInit {
    let host_keys = &cfg.host_keys;
    // The set of host-key algorithms we can actually produce signatures for,
    // in the default preference order (used both as the default advert and as
    // the intersection mask for a HostKeyAlgorithms override).
    let mut have: Vec<&'static str> = Vec::new();
    // Certificate host keys first (matching OpenSSH), so a client that supports
    // certs negotiates the cert algorithm ahead of the plain key it wraps.
    for n in crate::cert::CERT_KEY_NAMES {
        if host_keys.iter().any(|k| {
            k.algorithm() == *n
                || (rsa_family(n) == Some(true) && rsa_family(k.algorithm()) == Some(true))
        }) {
            have.push(*n);
        }
    }
    for n in defaults::HOST_KEY {
        if host_keys.iter().any(|k| k.algorithm() == *n) {
            have.push(*n);
            continue;
        }
        // rsa-sha2-{256,512} are usable as long as we have any RSA key.
        if (*n == "rsa-sha2-256" || *n == "rsa-sha2-512")
            && host_keys.iter().any(|k| {
                let a = k.algorithm();
                a == "ssh-rsa" || a == "rsa-sha2-256" || a == "rsa-sha2-512"
            })
        {
            have.push(*n);
        }
    }

    // Resolve the advertised host-key list. With a HostKeyAlgorithms
    // override, use the override as the preference *order* but keep only the
    // algorithms we can produce (intersection) — naming one we have no key
    // for is a silent no-op, and the override CAN intentionally exclude an
    // algorithm we hold a key for.
    // Algorithms that are never advertised by default, only when the
    // override names them: SHA-1 `ssh-rsa` (for an RSA key, with the
    // process-wide SHA-1 opt-in).
    let mut opt_in: Vec<&'static str> = Vec::new();
    if crate::hostkey::allow_rsa_sha1() {
        for (name, cert) in [("ssh-rsa-cert-v01@openssh.com", true), ("ssh-rsa", false)] {
            if host_keys
                .iter()
                .any(|k| rsa_family(k.algorithm()) == Some(cert))
            {
                opt_in.push(name);
            }
        }
    }
    let host_key: Vec<String> = match &cfg.host_key_algorithms {
        Some(pref) => pref
            .iter()
            .filter(|p| have.contains(&p.as_str()) || opt_in.contains(&p.as_str()))
            .cloned()
            .collect(),
        None => have.iter().map(|s| s.to_string()).collect(),
    };
    // Last-ditch net: if we ended up advertising nothing (no usable keys, or
    // an override that intersected to empty), fall back to ed25519 — BUT only
    // when the operator did not explicitly exclude it via an override. An
    // explicit HostKeyAlgorithms that omits ssh-ed25519 must be honoured.
    let ed25519_excluded = cfg
        .host_key_algorithms
        .as_ref()
        .is_some_and(|pref| !pref.iter().any(|p| p == "ssh-ed25519"));
    let host_key = if host_key.is_empty() && !ed25519_excluded {
        alloc::vec!["ssh-ed25519".to_string()]
    } else {
        host_key
    };

    // Real (non-marker) kex default order; markers are re-appended after the
    // (possibly overridden) list so a KexAlgorithms override can never strip
    // the Terrapin (CVE-2023-48795) mitigation.
    let default_kex: Vec<&str> = defaults::KEX
        .iter()
        .copied()
        .filter(|n| !is_strict_kex_marker(n))
        .collect();
    let mut kex = owned_or_default(&cfg.kex_algorithms, &default_kex);
    // The server's marker only, as OpenSSH sends (see the client's).
    kex.retain(|k| !is_strict_kex_marker(k));
    kex.push(crate::transport::kex::STRICT_KEX_SERVER_MARKER.to_string());

    let ciphers = owned_or_default(&cfg.ciphers, defaults::CIPHERS);
    let macs = owned_or_default(&cfg.macs, defaults::MACS);
    // Advertised compression, from the `Compression` policy:
    //   * `no`               → `none` only
    //   * `delayed` / unset  → `zlib@openssh.com` (post-auth), then `none`
    //   * `yes`              → also offer immediate `zlib`, then `none`
    // Unset defaults to `delayed`, matching OpenSSH sshd and the documented
    // `ServerOptions::compression` contract. `zlib@openssh.com` is always
    // listed ahead of `none`, but negotiation only selects it when the client
    // offers it too, so a default (non-`-C`) peer still ends up on `none`.
    // Requires the `compress` feature; without it we can only speak `none`,
    // so any zlib preference degrades cleanly to that.
    let comp: Vec<String> = {
        use crate::config::Compression;
        let want = cfg.compression.unwrap_or(Compression::Delayed);
        if cfg!(feature = "compress") && want != Compression::No {
            let mut names = vec!["zlib@openssh.com".to_string()];
            if want == Compression::Yes {
                names.push("zlib".to_string());
            }
            names.push("none".to_string());
            names
        } else {
            vec!["none".to_string()]
        }
    };

    let algs = KexAlgorithmsOwned {
        kex,
        server_host_key: host_key,
        ciphers_c2s: ciphers.clone(),
        ciphers_s2c: ciphers,
        macs_c2s: macs.clone(),
        macs_s2c: macs,
        comp_c2s: comp.clone(),
        comp_s2c: comp,
        lang_c2s: Vec::new(),
        lang_s2c: Vec::new(),
    };
    let mut cookie = [0u8; 16];
    rng.fill_bytes(&mut cookie);
    KexInit::from_algorithms_owned(algs, cookie)
}

/// Arm the socket read *and write* timeouts against an absolute pre-auth
/// `deadline` (OpenSSH's `LoginGraceTime` as a whole-phase budget rather than
/// a per-read inactivity window). The write side matters too: a peer that
/// finishes KEX, floods `PING`s and never reads would otherwise park the
/// `PONG` writes (and its `MaxStartups` slot) forever. When `deadline` is
/// `None` the budget is disabled and the socket timeouts are left untouched.
/// If the deadline has already elapsed, return the canonical pre-auth
/// timeout error so the caller fails closed instead of issuing I/O that
/// would block forever.
fn arm_preauth_deadline(stream: &TcpStream, deadline: Option<Instant>) -> Result<()> {
    if let Some(deadline) = deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "pre-auth inactivity timeout (LoginGraceTime)",
            )));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(Error::Io)?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(Error::Io)?;
    }
    Ok(())
}

// --- Frontend pump over the sans-IO ServerDriver ---
//
// The connection is driven by a `ServerDriver` that owns the codec, KEX
// runner, re-key, and all transport-message routing (version exchange,
// EXT_INFO, PING/PONG, KEX). The functions below are the only place this
// frontend touches the socket: they flush the driver's outbound queue, feed it
// inbound bytes, and surface the next application payload.

/// Flush every frame the driver has queued to the wire.
fn srv_pump_out(stream: &mut TcpStream, driver: &mut ServerDriver) -> Result<()> {
    srv_pump_out_until(stream, driver, None)
}

/// [`srv_pump_out`] under the pre-auth `deadline`: the write timeout is
/// re-armed to the time remaining before every write, so a peer that stops
/// reading (or drains a byte at a time) cannot hold the connection past
/// `LoginGraceTime`.
fn srv_pump_out_until(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    deadline: Option<Instant>,
) -> Result<()> {
    while let Some(frame) = driver.poll_transmit() {
        if deadline.is_none() {
            stream.write_all(&frame)?;
            continue;
        }
        let mut off = 0;
        while off < frame.len() {
            arm_preauth_deadline(stream, deadline)?;
            match stream.write(&frame[off..]) {
                Ok(0) => return Err(Error::Io(ErrorKind::WriteZero.into())),
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }
    Ok(())
}

/// Encode `payload` and send it (the driver-backed replacement for the old
/// `srv_send(stream, driver, payload)`).
fn srv_send(stream: &mut TcpStream, driver: &mut ServerDriver, payload: &[u8]) -> Result<()> {
    srv_send_until(stream, driver, payload, None)
}

/// [`srv_send`] under the pre-auth `deadline` (see [`srv_pump_out_until`]).
fn srv_send_until(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    payload: &[u8],
    deadline: Option<Instant>,
) -> Result<()> {
    driver.enqueue_payload(payload)?;
    srv_pump_out_until(stream, driver, deadline)
}

/// Whether `e` is the client ending the connection: EOF, its
/// `SSH_MSG_DISCONNECT`, or the socket being reset.
fn is_peer_close(e: &Error) -> bool {
    match e {
        Error::Protocol(m) => *m == "connection closed",
        Error::Disconnected { .. } => true,
        Error::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

/// Read one chunk off the transport (re-arming the pre-auth `deadline` first)
/// and feed it to the driver.
fn srv_read_into(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    deadline: Option<Instant>,
) -> Result<()> {
    arm_preauth_deadline(stream, deadline)?;
    let mut tmp = [0u8; 16 * 1024];
    let n = stream.read(&mut tmp)?;
    if n == 0 {
        return Err(Error::Protocol("connection closed"));
    }
    if let Err(e) = driver.handle_input(&tmp[..n], Instant::now()) {
        // Say why, when the driver has something to say (a refused
        // identification string), before the connection closes.
        let _ = srv_pump_out_until(stream, driver, deadline);
        return Err(e);
    }
    Ok(())
}

/// Pump the driver until it yields the next application payload. Re-key /
/// keepalive timers tick on each iteration; transport messages are handled
/// inside the driver and never surface. The driver-backed replacement for the
/// old `srv_read(stream, driver, deadline)`.
fn srv_read(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    deadline: Option<Instant>,
) -> Result<Vec<u8>> {
    loop {
        driver.handle_timeout(Instant::now())?;
        srv_pump_out_until(stream, driver, deadline)?;
        while let Some(ev) = driver.poll_event() {
            if let Event::AppData(payload) = ev {
                srv_pump_out_until(stream, driver, deadline)?;
                return Ok(payload);
            }
        }
        srv_read_into(stream, driver, deadline)?;
    }
}

/// Like [`srv_read`] but returns `Ok(None)` on a socket read timeout (the
/// 50 ms polling tick), so the connection loop can interleave wire reads with
/// per-channel draining. Replacement for `read_one_packet_maybe_timeout`.
fn srv_read_maybe_timeout(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    tick: Duration,
) -> Result<Option<Vec<u8>>> {
    driver.handle_timeout(Instant::now())?;
    srv_pump_out(stream, driver)?;
    while let Some(ev) = driver.poll_event() {
        if let Event::AppData(payload) = ev {
            srv_pump_out(stream, driver)?;
            return Ok(Some(payload));
        }
    }
    // Nothing buffered: wait for the socket with poll(2), whose timeout is
    // precise, where a socket read timeout is rounded up to the kernel
    // tick (4 ms or more), delaying output handler threads produce.
    #[cfg(unix)]
    {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        use std::os::fd::AsFd;
        let mut fds = [PollFd::new(stream.as_fd(), PollFlags::POLLIN)];
        let ms = u16::try_from(tick.as_millis()).unwrap_or(u16::MAX);
        if matches!(poll(&mut fds, PollTimeout::from(ms)), Ok(0)) {
            return Ok(None);
        }
    }
    #[cfg(not(unix))]
    let _ = tick;
    match srv_read(stream, driver, None) {
        Ok(p) => Ok(Some(p)),
        Err(Error::Io(e))
            if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Send an `SSH_MSG_DISCONNECT` via the driver.
fn srv_send_disconnect(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    reason: u32,
    description: &str,
) -> Result<()> {
    let mut w = Writer::new();
    w.write_u8(1);
    w.write_u32(reason);
    w.write_string(description.as_bytes());
    w.write_string(b"");
    srv_send(stream, driver, &w.into_vec())
}

/// Pump the driver until the handshake (version exchange + first KEX) completes.
fn srv_drive_handshake(
    stream: &mut TcpStream,
    driver: &mut ServerDriver,
    deadline: Option<Instant>,
) -> Result<()> {
    loop {
        srv_pump_out_until(stream, driver, deadline)?;
        while let Some(ev) = driver.poll_event() {
            if matches!(ev, Event::HandshakeComplete) {
                srv_pump_out_until(stream, driver, deadline)?;
                return Ok(());
            }
        }
        srv_read_into(stream, driver, deadline)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_modes_decode_until_end_or_undefined_opcode() {
        // VERASE=^H, IXON off, IUTF8 on, END, then garbage.
        let modes = [3, 0, 0, 0, 8, 38, 0, 0, 0, 0, 42, 0, 0, 0, 1, 0, 99];
        assert_eq!(decode_terminal_modes(&modes), [(3, 8), (38, 0), (42, 1)]);
        // An undefined opcode (>= 160) stops parsing, as does truncation.
        assert_eq!(decode_terminal_modes(&[1, 0, 0, 0, 3, 200, 7]), [(1, 3)]);
        assert_eq!(decode_terminal_modes(&[1, 0, 0]), []);
    }
    use crate::auth::{AuthAttempt, AuthDecision, Authenticator};
    #[cfg(feature = "client")]
    use crate::client::{Client, Config as ClientConfig, HostKeyPolicy};
    use crate::hostkey::Ed25519HostKey;
    use crate::transport::kex::KexAlgorithms;
    use crate::transport::{KexRunner, PacketCodec, Role};
    use purecrypto::rng::OsRng;
    #[cfg(feature = "client")]
    use std::sync::Mutex;
    use std::time::Duration;

    struct OneKeyAuth {
        allowed_user: String,
        allowed_blob: Vec<u8>,
    }

    impl Authenticator for OneKeyAuth {
        fn evaluate(&mut self, attempt: AuthAttempt) -> AuthDecision {
            match attempt {
                AuthAttempt::PublicKey {
                    user,
                    public_blob,
                    probe_only,
                    verified,
                    ..
                } => {
                    if user != self.allowed_user {
                        return AuthDecision::Reject;
                    }
                    if public_blob != self.allowed_blob {
                        return AuthDecision::Reject;
                    }
                    if probe_only {
                        return AuthDecision::Accept;
                    }
                    if !verified {
                        return AuthDecision::Reject;
                    }
                    AuthDecision::Accept
                }
                _ => AuthDecision::Reject,
            }
        }
    }

    #[test]
    fn resolve_auth_methods_subtracts_disabled() {
        let base: &[&'static str] = &["publickey", "password", "keyboard-interactive"];
        // No overrides ⇒ unchanged.
        let opts = crate::config::ServerOptions::default();
        assert_eq!(
            resolve_auth_methods(base, &opts),
            vec!["publickey", "password", "keyboard-interactive"]
        );
        // PasswordAuthentication no ⇒ password dropped.
        let opts = crate::config::ServerOptions {
            password_authentication: Some(false),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_methods(base, &opts),
            vec!["publickey", "keyboard-interactive"]
        );
        // KbdInteractiveAuthentication no ⇒ keyboard-interactive dropped.
        let opts = crate::config::ServerOptions {
            kbd_interactive_authentication: Some(false),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_methods(base, &opts),
            vec!["publickey", "password"]
        );
        // PubkeyAuthentication no ⇒ publickey dropped.
        let opts = crate::config::ServerOptions {
            pubkey_authentication: Some(false),
            ..Default::default()
        };
        assert_eq!(
            resolve_auth_methods(base, &opts),
            vec!["password", "keyboard-interactive"]
        );
    }

    struct StaticHandler {
        out: Vec<u8>,
    }

    impl CommandHandler for StaticHandler {
        fn handle(&self, _user: &str, _env: &SessionEnv, _command: &str) -> ExecResult {
            ExecResult {
                stdout: self.out.clone(),
                stderr: Vec::new(),
                exit_status: 0,
            }
        }
    }

    fn fresh_seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        s
    }

    /// Build a minimal server [`Config`] wrapping `host_keys` for tests that
    /// only exercise [`build_server_kexinit`]. The authenticator / handler
    /// are placeholders that are never invoked by the KEX path.
    fn kexinit_test_config(host_keys: Vec<Box<dyn HostKey + Send + Sync>>) -> Config {
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(|| -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: String::new(),
                allowed_blob: Vec::new(),
            })
        });
        Config::new(
            host_keys,
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler { out: Vec::new() }),
        )
    }

    /// Shared in-memory state behind one [`MemoryShellSession`]. The test
    /// thread pushes stdout / arms an exit decision; the server thread
    /// drains stdin and polls for exit. `Arc<Mutex<…>>` keeps both sides
    /// honest about visibility without any OS plumbing.
    #[cfg(feature = "client")]
    struct MemoryShellState {
        /// Bytes the server should ship as CHANNEL_DATA. Drained by
        /// `MemoryShellSession::read`.
        stdout: Vec<u8>,
        /// Bytes the server has received via CHANNEL_DATA. Appended by
        /// `MemoryShellSession::write`.
        stdin: Vec<u8>,
        /// True after the client sent EOF and the server forwarded it via
        /// `close_stdin`.
        closed_stdin: bool,
        /// Captured PTY spec; the test asserts `term`/`cols`/`rows` against it.
        pty: Option<PtySpec>,
        /// Captured `(cols, rows, px_w, px_h)` from each `resize` call.
        resizes: Vec<(u32, u32, u32, u32)>,
        /// If set, `try_exit` returns this status as soon as either
        /// `exit_now` is set or `close_stdin` has been called.
        exit_on_stdin_close: Option<ShellExitStatus>,
        /// Explicit exit override (takes priority over `exit_on_stdin_close`).
        exit_now: Option<ShellExitStatus>,
        /// Latched user name from `ShellHandler::spawn`.
        user: String,
        /// Command from `ShellHandler::spawn_command` (exec on a pty).
        command: Option<String>,
    }

    #[cfg(feature = "client")]
    #[derive(Clone)]
    struct MemoryShell {
        inner: Arc<Mutex<MemoryShellState>>,
    }

    #[cfg(feature = "client")]
    impl MemoryShell {
        fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(MemoryShellState {
                    stdout: Vec::new(),
                    stdin: Vec::new(),
                    closed_stdin: false,
                    pty: None,
                    resizes: Vec::new(),
                    exit_on_stdin_close: None,
                    exit_now: None,
                    user: String::new(),
                    command: None,
                })),
            }
        }

        fn push_stdout(&self, bytes: &[u8]) {
            self.inner.lock().unwrap().stdout.extend_from_slice(bytes);
        }

        fn arm_exit_on_stdin_close(&self, status: ShellExitStatus) {
            self.inner.lock().unwrap().exit_on_stdin_close = Some(status);
        }
    }

    #[cfg(feature = "client")]
    struct MemoryShellHandler {
        shell: MemoryShell,
    }

    #[cfg(feature = "client")]
    impl ShellHandler for MemoryShellHandler {
        fn spawn(
            &self,
            user: &str,
            _env: &SessionEnv,
            pty: Option<PtySpec>,
        ) -> Result<Box<dyn ShellSession>> {
            {
                let mut st = self.shell.inner.lock().unwrap();
                st.pty = pty;
                st.user = user.to_string();
            }
            Ok(Box::new(MemoryShellSession {
                inner: self.shell.inner.clone(),
            }))
        }

        fn spawn_command(
            &self,
            user: &str,
            _env: &SessionEnv,
            pty: PtySpec,
            command: &str,
        ) -> Result<Box<dyn ShellSession>> {
            {
                let mut st = self.shell.inner.lock().unwrap();
                st.pty = Some(pty);
                st.user = user.to_string();
                st.command = Some(command.to_string());
                st.stdout
                    .extend_from_slice(format!("ran:{command}").as_bytes());
                st.exit_now = Some(ShellExitStatus::Exited(5));
            }
            Ok(Box::new(MemoryShellSession {
                inner: self.shell.inner.clone(),
            }))
        }
    }

    #[cfg(feature = "client")]
    struct MemoryShellSession {
        inner: Arc<Mutex<MemoryShellState>>,
    }

    #[cfg(feature = "client")]
    impl ShellSession for MemoryShellSession {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            let mut st = self.inner.lock().unwrap();
            if st.stdout.is_empty() {
                return Ok(0);
            }
            let n = core::cmp::min(buf.len(), st.stdout.len());
            buf[..n].copy_from_slice(&st.stdout[..n]);
            st.stdout.drain(..n);
            Ok(n)
        }

        fn write(&mut self, data: &[u8]) -> Result<usize> {
            self.inner.lock().unwrap().stdin.extend_from_slice(data);
            Ok(data.len())
        }

        fn close_stdin(&mut self) -> Result<()> {
            self.inner.lock().unwrap().closed_stdin = true;
            Ok(())
        }

        fn resize(&mut self, cols: u32, rows: u32, px_w: u32, px_h: u32) -> Result<()> {
            self.inner
                .lock()
                .unwrap()
                .resizes
                .push((cols, rows, px_w, px_h));
            Ok(())
        }

        fn try_exit(&mut self) -> Option<ShellExitStatus> {
            let mut st = self.inner.lock().unwrap();
            if let Some(s) = st.exit_now.take() {
                return Some(s);
            }
            if st.closed_stdin
                && st.stdout.is_empty()
                && let Some(s) = st.exit_on_stdin_close.take()
            {
                return Some(s);
            }
            None
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_exec_with_pty_runs_on_the_terminal() {
        // `ssh -t host command`: pty-req then exec must reach
        // ShellHandler::spawn_command, not the buffered command handler.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let allowed_blob = Ed25519HostKey::from_seed(client_seed).public_blob();
        let user = "pty-exec-user".to_string();
        let u = user.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: u.clone(),
                allowed_blob: allowed_blob.clone(),
            })
        });
        let memshell = MemoryShell::new();
        let cfg = Config::new(
            vec![Box::new(Ed25519HostKey::from_seed(host_seed))],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"buffered-exec\n".to_vec(),
            }),
        )
        .with_shell(Arc::new(MemoryShellHandler {
            shell: memshell.clone(),
        }));
        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");
        let server_thread = thread::spawn(move || server.accept_one());

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("auth");
        client.set_request_pty(Some(("xterm".into(), 80, 24, 0, 0, Vec::new())));
        let out = client.exec("uptime").expect("exec");
        assert_eq!(out.stdout, b"ran:uptime");
        assert_eq!(out.exit_status, Some(5));
        let st = memshell.inner.lock().unwrap();
        assert_eq!(st.command.as_deref(), Some("uptime"));
        assert_eq!(st.pty.as_ref().map(|p| p.term.as_str()), Some("xterm"));
        drop(st);
        drop(client);
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_shell_with_pty_and_stdin() {
        // End-to-end exercise of the lib's interactive-shell wiring:
        // `pty-req` → `shell` → CHANNEL_DATA in/out → client EOF →
        // `exit-status` + EOF + CLOSE. The backend is the synchronous
        // in-memory `MemoryShell` (no nix, no syscalls, no threads from
        // the handler).
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "shell-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        // Seed stdout and arm an exit code that fires the moment the
        // client closes stdin (after the server forwards it via
        // `close_stdin`).
        let memshell = MemoryShell::new();
        memshell.push_stdout(b"hello from memshell\n");
        memshell.arm_exit_on_stdin_close(ShellExitStatus::Exited(0));

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        )
        .with_shell(Arc::new(MemoryShellHandler {
            shell: memshell.clone(),
        }));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        let out = client
            .shell_with_stdin("xterm-256color", 132, 43, b"echo back\n")
            .expect("shell_with_stdin");

        assert_eq!(out.stdout, b"hello from memshell\n");
        assert_eq!(out.exit_status, Some(0));
        assert_eq!(out.exit_signal, None);

        // Verify the backend saw the right `pty-req`, stdin, and the user
        // bound to the spawn call.
        let st = memshell.inner.lock().unwrap();
        let pty = st.pty.as_ref().expect("pty-req captured");
        assert_eq!(pty.term, "xterm-256color");
        assert_eq!(pty.cols, 132);
        assert_eq!(pty.rows, 43);
        assert_eq!(st.stdin, b"echo back\n");
        assert!(st.closed_stdin, "EOF should reach the backend");
        assert_eq!(st.user, user);
        drop(st);

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_exec_roundtrip() {
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        // Build server.
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "ssh-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();

        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"loopback-test\n".to_vec(),
            }),
        );

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        // Give the server a moment to be listening — bind already did this,
        // so we proceed straight to connect.
        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        let out = client.exec("ignored").expect("exec");
        assert_eq!(out.stdout, b"loopback-test\n");
        assert_eq!(out.exit_status, Some(0));

        drop(client);

        // Bound the server-thread wait so a regression can't hang the suite.
        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    /// End-to-end check that the server answers a `ping@openssh.com`
    /// `SSH2_MSG_PING` with a `SSH2_MSG_PONG` and that the client silently
    /// drops the PONG: the client sends a PING mid-stream and a following
    /// `exec` still completes cleanly (no mis-dispatch on either side).
    #[cfg(feature = "client")]
    #[test]
    fn loopback_ping_pong_roundtrip() {
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "ssh-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();

        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"after-ping\n".to_vec(),
            }),
        );

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        // Fire a transport PING. The server must answer with a PONG echoing
        // the data; the client's read loop must drop that PONG. We can't
        // observe the PONG directly here, but a subsequent exec proves the
        // PING/PONG exchange did not desynchronise either dispatcher.
        client
            .send_transport_ping(b"obscure-keystroke-chaff")
            .expect("send PING");

        let out = client.exec("ignored").expect("exec after ping");
        assert_eq!(out.stdout, b"after-ping\n");
        assert_eq!(out.exit_status, Some(0));

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_match_user_forbids_publickey() {
        // F5: a `Match User` block sets `PubkeyAuthentication no` for the
        // target user. The pre-auth (address-only) set still advertises
        // publickey, but once the username is known the re-resolve drops it,
        // so the publickey attempt is rejected and authentication fails —
        // even though the same key would succeed for any other user.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "blocked-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let policy = crate::config::SshServerConfig::parse(
            "Match User blocked-user\n  PubkeyAuthentication no\n",
        )
        .expect("parse policy");

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"never\n".to_vec(),
            }),
        )
        .with_policy(Arc::new(policy));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        let res = client.authenticate_publickey(&user, client_hk);
        assert!(
            res.is_err(),
            "publickey must be rejected for a Match User PubkeyAuthentication no block"
        );

        drop(client);
        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_forces_rekeys_with_tiny_policy() {
        // A 1-KiB byte threshold makes nearly every CHANNEL_DATA packet (and
        // certainly the cumulative response below) tip the codec over the
        // re-KEX line, exercising the full Phase::Completed → restart →
        // peer answers → KEXINIT exchange → ECDH → NEWKEYS → Completed
        // cycle in a single connection.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "ssh-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        // A response large enough that draining it crosses the 1-KiB byte
        // threshold several times — three full re-keys is plenty to assert
        // the codec survives.
        let payload: Vec<u8> = (0..16_384).map(|i| (i & 0xff) as u8).collect();

        let mut cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: payload.clone(),
            }),
        );
        cfg.rekey_policy = RekeyPolicy {
            max_bytes: 1024,
            max_duration: Duration::from_secs(60 * 60),
            max_seq: 1u32 << 31,
        };

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");
        let session_id_before = client.session_id().to_vec();

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        let out = client.exec("ignored").expect("exec");
        assert_eq!(out.stdout, payload);
        assert_eq!(out.exit_status, Some(0));

        // RFC 4253 §7.2: session id is the H of the FIRST KEX — must stay
        // pinned across every re-key the connection performed.
        assert_eq!(client.session_id(), session_id_before.as_slice());

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[test]
    fn server_kexinit_negotiation_uses_role_server() {
        // A direct sanity check that we can drive the server-side KEX
        // negotiation phase through KexRunner with a synthetic client KEXINIT.
        let mut rng = OsRng;
        let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
            vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
        let cfg = kexinit_test_config(host_keys);
        let advert = build_server_kexinit(&mut rng, &cfg);
        let mut runner = KexRunner::new(Role::Server, advert.clone());

        // Build a minimal compatible client KEXINIT (all the same names, one
        // entry each — that guarantees agreement).
        let mut cookie = [0u8; 16];
        rng.fill_bytes(&mut cookie);
        let client_init = {
            let algs = KexAlgorithms {
                kex: &["mlkem768x25519-sha256"],
                server_host_key: &["ssh-ed25519"],
                ciphers_c2s: &["chacha20-poly1305@openssh.com"],
                ciphers_s2c: &["chacha20-poly1305@openssh.com"],
                macs_c2s: &["hmac-sha2-256"],
                macs_s2c: &["hmac-sha2-256"],
                comp_c2s: &["none"],
                comp_s2c: &["none"],
                lang_c2s: &[],
                lang_s2c: &[],
            };
            KexInit::from_algorithms(&algs, cookie)
        };

        let _ = runner.start(&mut rng).expect("server start");
        let mut codec = PacketCodec::new();
        let adv = runner
            .on_packet(
                &mut rng,
                &mut codec,
                &client_init.encode(),
                None,
                None,
                b"SSH-2.0-test-client",
                b"SSH-2.0-test-server",
            )
            .expect("server processes client kexinit");
        assert!(!adv.completed);
        let neg = runner.negotiated().expect("negotiated");
        assert_eq!(neg.kex, "mlkem768x25519-sha256");
        assert_eq!(neg.host_key, "ssh-ed25519");
    }

    #[test]
    fn server_cipher_override_replaces_and_keeps_kex_markers() {
        let mut rng = OsRng;
        let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
            vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
        let cfg = kexinit_test_config(host_keys).with_algorithms(
            Some(vec!["aes256-ctr".to_string()]),
            None,
            None,
            None,
        );
        let advert = build_server_kexinit(&mut rng, &cfg);
        assert_eq!(advert.ciphers_c2s, vec!["aes256-ctr".to_string()]);
        // strict-kex markers preserved.
        let markers = advert
            .kex
            .iter()
            .filter(|k| is_strict_kex_marker(k))
            .count();
        assert_eq!(markers, 1);
    }

    #[test]
    fn server_hostkey_override_intersects_with_loaded_keys() {
        let mut rng = OsRng;
        // Only an ed25519 key is loaded.
        let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
            vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
        // Override prefers rsa first then ed25519; rsa is dropped (no key).
        let cfg = kexinit_test_config(host_keys).with_algorithms(
            None,
            None,
            None,
            Some(vec!["rsa-sha2-512".to_string(), "ssh-ed25519".to_string()]),
        );
        let advert = build_server_kexinit(&mut rng, &cfg);
        assert_eq!(advert.server_host_key, vec!["ssh-ed25519".to_string()]);
    }

    #[test]
    fn server_hostkey_override_excluding_ed25519_is_honoured() {
        let mut rng = OsRng;
        // Only ed25519 loaded, but the operator explicitly excludes it by
        // naming only rsa. The intersection is empty AND ed25519 is excluded,
        // so the fallback net must NOT re-add it.
        let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
            vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
        let cfg = kexinit_test_config(host_keys).with_algorithms(
            None,
            None,
            None,
            Some(vec!["rsa-sha2-512".to_string()]),
        );
        let advert = build_server_kexinit(&mut rng, &cfg);
        assert!(
            advert.server_host_key.is_empty(),
            "explicit ed25519 exclusion must not be overridden by the fallback net"
        );
    }

    #[test]
    fn server_no_override_falls_back_to_ed25519_when_no_keys() {
        let mut rng = OsRng;
        // No keys at all and no override -> the ed25519 net kicks in.
        let cfg = kexinit_test_config(Vec::new());
        let advert = build_server_kexinit(&mut rng, &cfg);
        assert_eq!(advert.server_host_key, vec!["ssh-ed25519".to_string()]);
    }

    /// A subsystem handler that reads bytes from the channel until EOF and
    /// writes them back uppercased. Used by [`loopback_subsystem_roundtrip`]
    /// to exercise the `dispatch_app_packet` subsystem path end-to-end
    /// (registration → ingress → egress → EOF → CLOSE) without depending on
    /// any actual SFTP semantics.
    ///
    /// The latched `user` lets the test assert the authenticated identity
    /// reaches the handler unchanged.
    #[cfg(feature = "client")]
    struct EchoUpperSubsystem {
        captured_name: Arc<Mutex<Option<String>>>,
        captured_user: Arc<Mutex<Option<String>>>,
    }

    #[cfg(feature = "client")]
    impl SubsystemHandler for EchoUpperSubsystem {
        fn handle(
            &self,
            user: &str,
            _env: &SessionEnv,
            name: &str,
            mut stream: ChannelStream,
        ) -> Result<()> {
            *self.captured_name.lock().unwrap() = Some(name.to_string());
            *self.captured_user.lock().unwrap() = Some(user.to_string());

            let mut acc = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                match std::io::Read::read(&mut stream, &mut tmp) {
                    Ok(0) => break, // EOF
                    Ok(n) => acc.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                }
            }
            for b in acc.iter_mut() {
                b.make_ascii_uppercase();
            }
            std::io::Write::write_all(&mut stream, &acc).ok();
            // Dropping `stream` emits EOF + CLOSE to the peer.
            Ok(())
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_subsystem_roundtrip() {
        // Exercise the new `subsystem` channel-request path:
        //   client opens session → asks for subsystem "echo" → pushes data
        //   → EOFs → drains response → CLOSE.
        // The handler runs on the dedicated subsystem thread spawned by
        // dispatch_app_packet; the dispatcher routes Data/Eof/Close events
        // through the mpsc plumbing in SubsystemRuntime.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "subsys-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let captured_name = Arc::new(Mutex::new(None));
        let captured_user = Arc::new(Mutex::new(None));
        let sub = EchoUpperSubsystem {
            captured_name: captured_name.clone(),
            captured_user: captured_user.clone(),
        };

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        )
        .with_subsystem(Arc::new(sub));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        let body = b"hello, subsystem world".to_vec();
        let resp = client
            .subsystem_once("echo", &body)
            .expect("subsystem_once");
        assert_eq!(resp, b"HELLO, SUBSYSTEM WORLD".to_vec());

        // The handler saw the right subsystem name and authenticated user.
        assert_eq!(
            captured_name.lock().unwrap().as_deref(),
            Some("echo"),
            "subsystem name reached the handler",
        );
        assert_eq!(
            captured_user.lock().unwrap().as_deref(),
            Some(user.as_str()),
            "authenticated user reached the handler",
        );

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_subsystem_unconfigured_refused() {
        // If Config has no subsystem_handler set, a `subsystem` request must
        // be rejected with SSH_MSG_CHANNEL_FAILURE. The client surfaces that
        // as a protocol error.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "subsys-reject-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        );
        // Deliberately do NOT call with_subsystem.

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        let err = client
            .subsystem_once("sftp", b"")
            .expect_err("expected rejection");
        match err {
            Error::Protocol(_) => {}
            other => panic!("expected Error::Protocol, got {:?}", other),
        }

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    /// SubsystemHandler wrapping an `SftpServerSession` so the loopback
    /// SFTP test can drive the in-process server over a real SSH channel.
    /// Only used by the Unix-only `loopback_sftp_client_roundtrip` test
    /// below — gated to silence dead-code warnings on Windows.
    #[cfg(all(unix, feature = "client"))]
    struct SftpSubsystem {
        cwd: std::path::PathBuf,
        root: std::path::PathBuf,
    }

    #[cfg(all(unix, feature = "client"))]
    impl SubsystemHandler for SftpSubsystem {
        fn handle(
            &self,
            _user: &str,
            _env: &SessionEnv,
            name: &str,
            stream: ChannelStream,
        ) -> Result<()> {
            if name != "sftp" {
                return Ok(());
            }
            // Keep the historical (leaky) realpath behaviour here so the
            // test below can compare against the host-side absolute root
            // path. The default flipped to `true` (hide jail in realpath)
            // as part of the SFTP info-leak security fix; opting out keeps
            // this transport-layer roundtrip test's intent intact.
            let opts = crate::sftp::SftpServerOptions::new(self.cwd.clone())
                .with_root(self.root.clone())
                .hide_jail_in_realpath(false);
            let mut sess = crate::sftp::SftpServerSession::new(opts);
            // SftpError → Result is best-effort; drop the stream on return so
            // the dispatcher emits EOF+CLOSE to the peer.
            let _ = sess.run(stream);
            Ok(())
        }
    }

    /// pid + nanosecond timestamp gives a unique directory across parallel
    /// `cargo test` workers without pulling in a tempfile dep — mirrors the
    /// pattern in `src/sftp/tests.rs`. Only used by the Unix-only test
    /// below; gated to silence dead-code warnings on Windows.
    #[cfg(all(unix, feature = "client"))]
    struct SftpTempDir(std::path::PathBuf);

    #[cfg(all(unix, feature = "client"))]
    impl SftpTempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "puressh-server-sftp-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    #[cfg(all(unix, feature = "client"))]
    impl Drop for SftpTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Gated to Unix: the test compares native filesystem paths to
    // SFTP-protocol paths byte-for-byte (e.g. `realpath(".")` vs
    // `root.as_os_str().as_encoded_bytes()`), and the server's
    // `lexically_clean` deliberately strips Windows path prefixes and roots
    // them at `/`. On Windows the roundtrip is therefore lossy by design —
    // SFTP semantics over a non-POSIX filesystem aren't a target use case
    // for this end-to-end test.
    #[cfg(all(unix, feature = "client"))]
    #[test]
    fn loopback_sftp_client_roundtrip() {
        // End-to-end: Client::sftp() opens a channel, requests subsystem
        // "sftp", performs INIT/VERSION, then drives a put + readdir + get
        // round-trip against an in-process SftpServerSession running on the
        // dispatcher's subsystem thread.
        let tmp = SftpTempDir::new("roundtrip");
        let root = tmp.path().to_path_buf();

        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "sftp-test-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let sub = SftpSubsystem {
            cwd: root.clone(),
            root: root.clone(),
        };

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        )
        .with_subsystem(Arc::new(sub));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("local_addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        {
            // Single-channel sftp inside the borrow-based test; the
            // multi-channel SharedClient::sftp has its own test.
            #[allow(deprecated)]
            let mut sftp = client.sftp().expect("sftp handshake");
            assert!(sftp.server_version() >= 3);

            // Realpath: ask the server to canonicalise "." → returns the cwd.
            let cwd = sftp.realpath(b".").expect("realpath .");
            assert_eq!(cwd.as_slice(), root.as_os_str().as_encoded_bytes());

            // Write a file via SFTP.
            let target = root.join("hello.txt");
            let body = b"hello from sftp\n".to_vec();
            let handle = sftp
                .open(
                    target.as_os_str().as_encoded_bytes(),
                    crate::sftp::FXF_WRITE | crate::sftp::FXF_CREAT | crate::sftp::FXF_TRUNC,
                    crate::sftp::Attrs::default(),
                )
                .expect("open for write");
            sftp.write(&handle, 0, &body).expect("write");
            sftp.close(&handle).expect("close write handle");

            // Now read it back via SFTP.
            let handle = sftp
                .open(
                    target.as_os_str().as_encoded_bytes(),
                    crate::sftp::FXF_READ,
                    crate::sftp::Attrs::default(),
                )
                .expect("open for read");
            let got = sftp.read(&handle, 0, 1024).expect("read");
            assert_eq!(got, body);
            sftp.close(&handle).expect("close read handle");

            // readdir sees the new entry.
            let dh = sftp
                .opendir(root.as_os_str().as_encoded_bytes())
                .expect("opendir");
            let mut all_names = Vec::<Vec<u8>>::new();
            while let Some(batch) = sftp.readdir(&dh).expect("readdir") {
                for e in batch {
                    all_names.push(e.filename);
                }
            }
            sftp.close(&dh).expect("close dir");
            assert!(
                all_names.iter().any(|n| n == b"hello.txt"),
                "readdir saw the new file: {:?}",
                all_names
                    .iter()
                    .map(|n| String::from_utf8_lossy(n).into_owned())
                    .collect::<Vec<_>>(),
            );

            // remove() and confirm.
            sftp.remove(target.as_os_str().as_encoded_bytes())
                .expect("remove");
            let err = sftp
                .stat(target.as_os_str().as_encoded_bytes())
                .expect_err("stat after remove");
            match err {
                crate::sftp::SftpError::Status {
                    code: crate::sftp::FxpStatus::NoSuchFile,
                    ..
                } => {}
                other => panic!("expected NoSuchFile, got {:?}", other),
            }

            // sftp's Drop closes the channel before client is dropped.
        }

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_direct_tcpip_round_trip() {
        // End-to-end exercise of the direct-tcpip server-side path:
        //   client opens direct-tcpip channel → server connects to a local
        //   TCP echo server via DefaultDirectTcpipHandler → bytes flow both
        //   ways → client drops the stream which closes the channel.
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        // 1) Local TCP echo server — the "destination" the SSH client wants
        //    the server to dial.
        let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // 2) SSH server with DefaultDirectTcpipHandler attached.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "direct-tcpip-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        )
        .with_direct_tcpip(Arc::new(
            // Test wants the bytes to round-trip; ::new() is default-deny
            // post-2026-05, so call ::permit_all() to restore the pre-fix
            // behaviour for the splice path.
            crate::forwarding::direct::DefaultDirectTcpipHandler::permit_all(),
        ));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        // 3) SSH client opens direct-tcpip and round-trips bytes through it.
        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        {
            // Single-channel test path; SharedClient is exercised elsewhere.
            #[allow(deprecated)]
            let mut s = client
                .open_direct_tcpip(
                    &echo_addr.ip().to_string(),
                    echo_addr.port(),
                    "127.0.0.1",
                    0,
                )
                .expect("open direct-tcpip");
            s.write_all(b"ping").expect("write");
            let mut got = [0u8; 4];
            s.read_exact(&mut got).expect("read echo");
            assert_eq!(&got, b"ping");
            // Dropping `s` closes the channel.
        }

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
        let _ = echo_thread.join();
    }

    #[test]
    // Whole test exercises the deprecated borrow-based open_direct_tcpip;
    // SharedClient is covered by its own integration tests.
    #[cfg(feature = "client")]
    #[allow(deprecated)]
    fn loopback_direct_tcpip_unconfigured_refused() {
        // Without a direct_tcpip_handler attached the channel-open must be
        // rejected with SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, surfaced to
        // the client as a protocol error.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "direct-tcpip-reject-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused\n".to_vec(),
            }),
        );
        // Deliberately do NOT call with_direct_tcpip.

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        // `ClientChannelStream` isn't `Debug`, so we can't use `expect_err`
        // — branch on the result manually.
        match client.open_direct_tcpip("127.0.0.1", 1, "127.0.0.1", 0) {
            Ok(_) => panic!("expected direct-tcpip open to be refused"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {:?}", other),
        }

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_tcpip_forward_round_trip() {
        // End-to-end exercise of the full ssh -R path:
        //   client issues tcpip-forward → server binds a real TCP listener →
        //   test thread dials the bound port → server opens forwarded-tcpip
        //   back to the client → client.serve()'s on_forwarded_tcpip handler
        //   echoes data → bytes flow both ways → handler exits → next dial
        //   round-trips again → client cancel-tcpip-forward & stop.
        use crate::client::{ClientHandlers, ForwardedTcpipOrigin};
        use std::io::{Read as _, Write as _};
        use std::net::TcpStream;
        use std::sync::atomic::Ordering;

        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "tcpip-forward-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused-exec\n".to_vec(),
            }),
        )
        .with_tcpip_forward(Arc::new(
            // Test wants the bind to succeed and the splice path to fire;
            // ::new() is default-deny post-2026-05, so call the explicit
            // "old default" constructor here.
            crate::forwarding::reverse::DefaultTcpipForwardHandler::permit_all_interfaces(),
        ));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        // Ask the server to bind a kernel-assigned port on loopback.
        let bound_port = client
            .request_tcpip_forward("127.0.0.1", 0)
            .expect("request_tcpip_forward");
        assert!(bound_port > 0);

        // Latch the (origin) the handler sees so the test can assert the
        // server is echoing the right address/port back.
        let origin_seen: Arc<Mutex<Option<ForwardedTcpipOrigin>>> = Arc::new(Mutex::new(None));
        let origin_clone = origin_seen.clone();

        // Forwarded-tcpip handler: read until EOF, write back uppercased.
        // Implemented inline so we can latch the origin too.
        let cb: Arc<crate::client::ForwardedTcpipCallback> =
            Arc::new(move |origin: ForwardedTcpipOrigin, mut s: ChannelStream| {
                *origin_clone.lock().unwrap() = Some(origin);
                let mut acc = Vec::new();
                let mut tmp = [0u8; 256];
                loop {
                    match Read::read(&mut s, &mut tmp) {
                        Ok(0) => break,
                        Ok(n) => acc.extend_from_slice(&tmp[..n]),
                        Err(_) => break,
                    }
                }
                for b in acc.iter_mut() {
                    b.make_ascii_uppercase();
                }
                let _ = Write::write_all(&mut s, &acc);
                // Dropping `s` sends EOF + CLOSE.
            });

        let handlers = ClientHandlers::new().with_forwarded_tcpip(cb);
        let stop = handlers.stop.clone();

        // Drive `serve` in its own thread; mainline test thread plays the
        // role of the external app dialing the forwarded port.
        let serve_thread = thread::spawn(move || -> std::result::Result<Client, Error> {
            // Take Client by move; this consumes our handle until serve returns.
            client.serve(handlers)?;
            Ok(client)
        });

        // Round-trip one connection through the forwarded port.
        let mut s = TcpStream::connect(("127.0.0.1", bound_port)).expect("dial forwarded port");
        s.write_all(b"hello").expect("write");
        // Half-close so the handler's read returns Ok(0) and it writes back.
        s.shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        let mut got = Vec::new();
        s.read_to_end(&mut got).expect("read echo");
        assert_eq!(got, b"HELLO");
        drop(s);

        // Wait briefly for handler thread to settle / runtime to clean up.
        thread::sleep(Duration::from_millis(100));

        // Now ask serve to stop. cancel_tcpip_forward needs the client
        // back; we just set stop and tear down by dropping the client
        // socket from within the serve loop instead.
        stop.store(true, Ordering::SeqCst);

        // Give serve a chance to observe `stop` and exit.
        let start = std::time::Instant::now();
        while !serve_thread.is_finished() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("serve loop did not stop in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let client_back = serve_thread
            .join()
            .expect("serve join")
            .expect("serve result");

        // Origin assertions: the handler ran at least once with our bind addr
        // and a non-zero originator port (the loopback connect()).
        let captured = origin_seen.lock().unwrap().clone().expect("origin latched");
        assert_eq!(captured.bound_address, "127.0.0.1");
        assert_eq!(captured.bound_port, bound_port);
        assert!(captured.orig_port > 0);

        drop(client_back);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn c2_tcpip_forward_bindings_capped_per_connection() {
        // A connection may hold at most `max_forward_bindings` live remote
        // forwards; the next request is answered REQUEST_FAILURE without
        // touching the handler, and cancelling one frees a slot.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let allowed_blob = Ed25519HostKey::from_seed(client_seed).public_blob();
        let user = "c2-forward-cap-user".to_string();
        let user_f = user.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: user_f.clone(),
                allowed_blob: allowed_blob.clone(),
            })
        });
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused\n".to_vec(),
            }),
        )
        .with_tcpip_forward(Arc::new(
            crate::forwarding::reverse::DefaultTcpipForwardHandler::permit_all_interfaces(),
        ))
        .with_max_forward_bindings(Some(2));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");
        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("authenticate");

        let p1 = client
            .request_tcpip_forward("127.0.0.1", 0)
            .expect("first bind");
        let p2 = client
            .request_tcpip_forward("127.0.0.1", 0)
            .expect("second bind");
        assert!(p1 > 0 && p2 > 0 && p1 != p2);
        match client.request_tcpip_forward("127.0.0.1", 0) {
            Ok(p) => panic!("third bind must be refused past the cap, got port {p}"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {other:?}"),
        }
        // Cancelling one frees a slot.
        client
            .cancel_tcpip_forward("127.0.0.1", p1)
            .expect("cancel");
        let p3 = client
            .request_tcpip_forward("127.0.0.1", 0)
            .expect("bind after cancel");
        assert!(p3 > 0);

        w7_finish(client, server_thread, server_done);
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_tcpip_forward_unconfigured_refused() {
        // Without a tcpip_forward_handler attached the global request
        // must be answered REQUEST_FAILURE; the client surfaces that
        // as Error::Protocol.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();

        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "tcpip-forward-reject-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused\n".to_vec(),
            }),
        );
        // Deliberately no .with_tcpip_forward.

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");

        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        match client.request_tcpip_forward("127.0.0.1", 0) {
            Ok(_) => panic!("expected tcpip-forward to be refused"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {:?}", other),
        }

        drop(client);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    #[cfg(feature = "client")]
    #[test]
    fn loopback_serve_context_direct_tcpip_round_trip() {
        // End-to-end exercise of the outbound side of the multi-channel
        // serve loop (the path that backs `ssh -L`):
        //   client.serve() runs in a thread → test thread asks ServeContext
        //   for a direct-tcpip → server's DefaultDirectTcpipHandler dials a
        //   local echo server → bytes round-trip → stream drop tears the
        //   channel down → stop flag set → serve returns.
        use crate::client::ClientHandlers;
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::Ordering;

        // 1) Echo destination.
        let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_listener.accept() {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // 2) SSH server with direct-tcpip enabled.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "serve-ctx-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler {
                out: b"unused\n".to_vec(),
            }),
        )
        .with_direct_tcpip(Arc::new(
            // Test wants the bytes to round-trip; ::new() is default-deny
            // post-2026-05, so call ::permit_all() to restore the pre-fix
            // behaviour for the splice path.
            crate::forwarding::direct::DefaultDirectTcpipHandler::permit_all(),
        ));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");

        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        // 3) SSH client connects + auths.
        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");
        let client_hk: Box<dyn HostKey + Send> = Box::new(Ed25519HostKey::from_seed(client_seed));
        client
            .authenticate_publickey(&user, client_hk)
            .expect("authenticate");

        // 4) Build handlers with a ServeContext + drive serve() in a thread.
        let (handlers, ctx) = ClientHandlers::new().with_serve_context();
        let stop = handlers.stop.clone();
        let serve_thread = thread::spawn(move || -> std::result::Result<Client, Error> {
            client.serve(handlers)?;
            Ok(client)
        });

        // 5) Open a direct-tcpip via the context and round-trip bytes.
        let mut s = ctx
            .open_direct_tcpip(
                &echo_addr.ip().to_string(),
                echo_addr.port(),
                "127.0.0.1",
                0,
            )
            .expect("open_direct_tcpip via ServeContext");
        s.write_all(b"ping").expect("write ping");
        let mut got = [0u8; 4];
        s.read_exact(&mut got).expect("read echo");
        assert_eq!(&got, b"ping");
        drop(s);

        // Wait for the channel teardown to settle.
        thread::sleep(Duration::from_millis(100));

        // 6) Ask serve to stop. The ServeContext drop releases the cmd_tx.
        drop(ctx);
        stop.store(true, Ordering::SeqCst);

        let start = std::time::Instant::now();
        while !serve_thread.is_finished() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("serve loop did not stop in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let client_back = serve_thread
            .join()
            .expect("serve join")
            .expect("serve result");
        drop(client_back);

        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
        let _ = echo_thread.join();
    }

    // ---- env allowlist filter ---------------------------------------------

    #[test]
    fn env_filter_blocks_ld_preload_even_when_glob_matches() {
        // Worst-case operator typo: `AcceptEnv *` lets through *everything*
        // that isn't on the hard-block list. LD_PRELOAD is on that list,
        // so it must be refused even with the broadest possible pattern.
        let allow = vec!["*".to_string()];
        assert!(
            !env_name_accepted("LD_PRELOAD", &allow),
            "LD_PRELOAD must NEVER be accepted, even with `AcceptEnv *`"
        );
        assert!(!env_name_accepted("LD_LIBRARY_PATH", &allow));
        assert!(!env_name_accepted("LD_AUDIT", &allow));
        assert!(!env_name_accepted("LD_BIND_NOT", &allow));
        assert!(!env_name_accepted("DYLD_INSERT_LIBRARIES", &allow));
        assert!(!env_name_accepted("DYLD_LIBRARY_PATH", &allow));
        assert!(!env_name_accepted("BASH_ENV", &allow));
        assert!(!env_name_accepted("ENV", &allow));
        assert!(!env_name_accepted("IFS", &allow));
        assert!(!env_name_accepted("PATH", &allow));
        assert!(!env_name_accepted("SHELL", &allow));
        assert!(!env_name_accepted("HOME", &allow));
        assert!(!env_name_accepted("USER", &allow));
        assert!(!env_name_accepted("LOGNAME", &allow));
        // Non-blocked names with `*` still succeed.
        assert!(env_name_accepted("LANG", &allow));
        assert!(env_name_accepted("LC_ALL", &allow));
        assert!(env_name_accepted("TERM", &allow));
    }

    #[test]
    fn env_filter_explicit_listing_of_blocked_name_still_blocks() {
        // Operator typo #2: explicitly listing LD_PRELOAD in AcceptEnv.
        // Still must not be honoured.
        let allow = vec!["LD_PRELOAD".to_string()];
        assert!(!env_name_accepted("LD_PRELOAD", &allow));
    }

    #[test]
    fn env_filter_empty_allowlist_drops_everything() {
        let allow: Vec<String> = Vec::new();
        assert!(!env_name_accepted("LANG", &allow));
        assert!(!env_name_accepted("TERM", &allow));
        assert!(!env_name_accepted("FOO", &allow));
        assert!(!env_name_accepted("LD_PRELOAD", &allow));
    }

    #[test]
    fn env_filter_glob_matching() {
        let allow = vec!["LC_*".to_string(), "LANG".to_string(), "X???".to_string()];
        // Direct matches.
        assert!(env_name_accepted("LANG", &allow));
        assert!(env_name_accepted("LC_ALL", &allow));
        assert!(env_name_accepted("LC_TIME", &allow));
        assert!(env_name_accepted("LC_CTYPE", &allow));
        assert!(env_name_accepted("XABC", &allow));
        // Non-matches.
        assert!(!env_name_accepted("LANGUAGE", &allow)); // no pattern
        assert!(!env_name_accepted("XABCD", &allow)); // ??? matches exactly 3
        assert!(!env_name_accepted("XAB", &allow));
        assert!(!env_name_accepted("MC_ALL", &allow));
        // Empty name (defensive).
        assert!(!env_name_accepted("", &allow));
    }

    /// SRV-10: a name containing `=` is not the blocked name it starts with,
    /// yet would reach the child's environment as that variable.
    #[test]
    fn env_filter_refuses_names_with_equals_or_nul() {
        for allow in [
            vec!["*".to_string()],
            vec!["*_PROXY".to_string()],
            vec!["LD_PRELOAD=/home/u/x.so:HTTP_PROXY".to_string()],
        ] {
            assert!(!env_name_accepted("LD_PRELOAD=/x", &allow));
            assert!(!env_name_accepted(
                "LD_PRELOAD=/home/u/x.so:HTTP_PROXY",
                &allow
            ));
            assert!(!env_name_accepted("PATH=/tmp:HTTP_PROXY", &allow));
            assert!(!env_name_accepted("=HTTP_PROXY", &allow));
            assert!(!env_name_accepted("FOO=", &allow));
            assert!(!env_name_accepted("FOO\0HTTP_PROXY", &allow));
            assert!(!env_name_accepted("", &allow));
        }
        // Well-formed names are unaffected.
        assert!(env_name_accepted("HTTP_PROXY", &["*_PROXY".to_string()]));
        assert!(env_name_accepted("LANG", &["*".to_string()]));
    }

    // ---- per-connection policy resolution (W5/W6) ------------------------

    fn policy_cfg(src: &str) -> Config {
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(fresh_seed()));
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(|| -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: "x".into(),
                allowed_blob: Vec::new(),
            })
        });
        let policy = crate::config::SshServerConfig::parse(src).expect("parse policy");
        Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler { out: Vec::new() }),
        )
        .with_policy(Arc::new(policy))
    }

    #[test]
    fn version_addendum_follows_the_version() {
        use crate::transport::version::LOCAL_VERSION;
        let mut cfg = policy_cfg("");
        assert_eq!(cfg.local_version(), LOCAL_VERSION);
        cfg.version_addendum = "hello world".into();
        assert_eq!(cfg.local_version(), format!("{LOCAL_VERSION} hello world"));
    }

    #[test]
    fn peer_names_feed_match_host_and_rdomain() {
        let cfg = policy_cfg(
            "Match Host *.example.com\n  MaxAuthTries 2\nMatch RDomain vrf-blue\n  \
             MaxSessions 1\n",
        );
        let _names = ConnNamesGuard::set(PeerNames::new(
            Some("client.example.com".into()),
            Some("vrf-blue".into()),
        ));
        // Before the user is known the host is the address (OpenSSH looks
        // the name up only then); the routing domain applies from the start.
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, cfg.max_auth_tries);
        let eff = resolve_effective_policy(&cfg, "alice", None, Some("203.0.113.5"), None, None);
        assert_eq!(eff.max_sessions, Some(1));
        let r = reresolve_user_policy(
            &cfg,
            &["publickey"],
            "alice",
            Some("203.0.113.5"),
            None,
            None,
        );
        assert_eq!(r.methods, ["publickey"]);
        drop(_names);
        let eff = resolve_effective_policy(&cfg, "alice", None, Some("203.0.113.5"), None, None);
        assert_eq!(eff.max_sessions, None);
    }

    /// SRV-11: only an unusable listener ends `Server::serve`; a connection
    /// that vanished from the backlog or a host short of descriptors must
    /// not.
    #[test]
    fn accept_errors_are_fatal_only_for_a_broken_listener() {
        use std::io::Error as IoError;
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::Interrupted,
        ] {
            assert_eq!(
                classify_accept_error(&IoError::from(kind)),
                AcceptFailure::Retry,
                "{kind:?}"
            );
        }
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::OutOfMemory,
        ] {
            assert_eq!(
                classify_accept_error(&IoError::from(kind)),
                AcceptFailure::Backoff,
                "{kind:?}"
            );
        }
        assert_eq!(
            classify_accept_error(&IoError::from(ErrorKind::InvalidInput)),
            AcceptFailure::Fatal
        );
        // An error we have no opinion on pauses the loop; it does not end it.
        assert_eq!(
            classify_accept_error(&IoError::other("unknown")),
            AcceptFailure::Backoff
        );
        #[cfg(unix)]
        {
            use nix::errno::Errno;
            for code in [Errno::ECONNABORTED, Errno::EINTR] {
                assert_eq!(
                    classify_accept_error(&IoError::from(code)),
                    AcceptFailure::Retry,
                    "errno {code}"
                );
            }
            for code in [Errno::EMFILE, Errno::ENFILE, Errno::ENOBUFS, Errno::ENOMEM] {
                assert_eq!(
                    classify_accept_error(&IoError::from(code)),
                    AcceptFailure::Backoff,
                    "errno {code}"
                );
            }
            for code in [Errno::EBADF, Errno::EINVAL, Errno::ENOTSOCK] {
                assert_eq!(
                    classify_accept_error(&IoError::from(code)),
                    AcceptFailure::Fatal,
                    "errno {code}"
                );
            }
        }
    }

    /// SRV-11, end to end: `serve` rides out failed accepts and takes the
    /// next connection. (Linux only: elsewhere an accepted socket inherits
    /// the listener's non-blocking mode, which the session does not expect.)
    #[cfg(target_os = "linux")]
    #[test]
    fn serve_survives_accept_errors() {
        // A listener that is non-blocking makes every idle `accept` fail
        // with `WouldBlock` — an accept error on demand, without touching
        // process-wide limits that other tests share.
        let mut server = Server::bind("127.0.0.1:0", policy_cfg("")).expect("bind");
        let addr = server.local_addr().expect("addr");
        server.listener.set_nonblocking(true).expect("nonblocking");
        thread::spawn(move || {
            let _ = server.serve();
        });
        // Let the loop see a few failed accepts first.
        thread::sleep(Duration::from_millis(350));
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let mut banner = [0u8; 4];
        s.read_exact(&mut banner)
            .expect("the server stopped accepting after an accept error");
        assert_eq!(&banner, b"SSH-");
    }

    /// SRV-12: an IPv4 peer of a dual-stack listener (`::ffff:a.b.c.d`) must
    /// match an IPv4 `Match Address` block instead of slipping past it.
    #[test]
    fn ipv4_mapped_peer_matches_ipv4_match_address() {
        let mapped: SocketAddr = "[::ffff:192.0.2.9]:4022".parse().expect("addr");
        assert_eq!(ip_string(&mapped).as_deref(), Some("192.0.2.9"));
        assert_eq!(
            canonical_addr(mapped),
            "192.0.2.9:4022".parse::<SocketAddr>().expect("addr")
        );
        // Real IPv6 and IPv4 addresses are left alone; the unspecified
        // placeholder (mapped or not) still yields no address.
        let v6: SocketAddr = "[2001:db8::1]:22".parse().expect("addr");
        assert_eq!(ip_string(&v6).as_deref(), Some("2001:db8::1"));
        assert_eq!(canonical_addr(v6), v6);
        let v4: SocketAddr = "198.51.100.1:22".parse().expect("addr");
        assert_eq!(ip_string(&v4).as_deref(), Some("198.51.100.1"));
        let unspec: SocketAddr = "[::ffff:0.0.0.0]:0".parse().expect("addr");
        assert_eq!(ip_string(&unspec), None);

        let cfg = policy_cfg("Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n");
        let peer_ip = ip_string(&mapped);
        let inside = resolve_preauth_policy(&cfg, peer_ip.as_deref(), None, None);
        assert!(
            inside.methods.is_empty(),
            "the restrictive Match block was skipped for an IPv4-mapped peer"
        );

        let cfg = policy_cfg("Match LocalAddress 192.0.2.9\n  PubkeyAuthentication no\n");
        let local_ip = ip_string(&mapped);
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), local_ip.as_deref(), None);
        assert!(pre.methods.is_empty());
    }

    #[test]
    fn pubkey_auth_no_locks_out_method_set() {
        // Global PubkeyAuthentication no ⇒ the resolved pre-auth method set is
        // empty (publickey, the only honorable method, is dropped).
        let cfg = policy_cfg("PubkeyAuthentication no\n");
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert!(
            pre.methods.is_empty(),
            "expected lockout, got {:?}",
            pre.methods
        );

        // Without the policy the method set is the static default.
        let cfg2 = policy_cfg("PubkeyAuthentication yes\n");
        let pre2 = resolve_preauth_policy(&cfg2, Some("203.0.113.5"), None, None);
        assert_eq!(pre2.methods, vec!["publickey"]);
    }

    #[test]
    fn match_address_gates_pubkey_via_block() {
        // publickey is dropped only for peers in 192.0.2.0/24.
        let cfg = policy_cfg("Match Address 192.0.2.0/24\n  PubkeyAuthentication no\n");
        let inside = resolve_preauth_policy(&cfg, Some("192.0.2.9"), None, None);
        assert!(inside.methods.is_empty());
        let outside = resolve_preauth_policy(&cfg, Some("198.51.100.1"), None, None);
        assert_eq!(outside.methods, vec!["publickey"]);
    }

    #[test]
    fn match_localport_in_effective_policy() {
        let cfg =
            policy_cfg("Match LocalPort 2222\n  X11Forwarding no\n  AllowAgentForwarding no\n");
        let eff = resolve_effective_policy(&cfg, "alice", None, None, None, Some(2222));
        assert_eq!(eff.x11_forwarding, Some(false));
        assert!(!eff.x11_forwarding_allowed());
        assert!(!eff.agent_forwarding_allowed());
        // Different port ⇒ block does not apply, defaults allow.
        let eff2 = resolve_effective_policy(&cfg, "alice", None, None, None, Some(22));
        assert_eq!(eff2.x11_forwarding, None);
        assert!(eff2.x11_forwarding_allowed());
        assert!(eff2.agent_forwarding_allowed());
    }

    #[test]
    fn match_group_in_effective_policy() {
        let cfg = policy_cfg("Match Group dev\n  X11Forwarding no\n");
        let groups = vec!["dev".to_string()];
        let eff = resolve_effective_policy(&cfg, "alice", Some(&groups), None, None, None);
        assert_eq!(eff.x11_forwarding, Some(false));
        // No groups ⇒ block never matches.
        let eff2 = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert_eq!(eff2.x11_forwarding, None);
    }

    #[test]
    fn max_auth_tries_flows_into_preauth() {
        let cfg = policy_cfg("MaxAuthTries 3\n");
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, Some(3));
    }

    // ---- S8: MaxAuthTries defaults to 6 (OpenSSH) instead of unlimited ----

    #[test]
    fn s8_max_auth_tries_defaults_to_six_without_policy() {
        let cfg = policy_cfg("Port 22\n");
        let no_policy = Config {
            policy: None,
            ..cfg
        };
        let pre = resolve_preauth_policy(&no_policy, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, Some(DEFAULT_MAX_AUTH_TRIES));
        assert_eq!(DEFAULT_MAX_AUTH_TRIES, 6);
    }

    #[test]
    fn s8_max_auth_tries_defaults_to_six_when_policy_is_silent() {
        let cfg = policy_cfg("Port 22\n");
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, Some(DEFAULT_MAX_AUTH_TRIES));
    }

    #[test]
    fn s8_policy_max_auth_tries_wins_over_config_fallback() {
        let cfg = policy_cfg("MaxAuthTries 3\n").with_max_auth_tries(Some(9));
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, Some(3));
    }

    #[test]
    fn s8_config_can_override_or_disable_the_fallback() {
        let cfg = policy_cfg("Port 22\n").with_max_auth_tries(Some(9));
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, Some(9));
        // Unlimited only when explicitly requested.
        let cfg = policy_cfg("Port 22\n").with_max_auth_tries(None);
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.max_auth_tries, None);
    }

    // ---- F5: mid-userauth Match User / Match Group method re-resolve --------

    #[test]
    fn reresolve_match_user_drops_publickey() {
        // Global allows publickey; a Match User block turns it off for alice.
        // The pre-auth (address-only) set still advertises publickey, but the
        // re-resolve once the username is known must drop it for alice and
        // leave it for bob.
        let cfg = policy_cfg("Match User alice\n  PubkeyAuthentication no\n");
        let pre = resolve_preauth_policy(&cfg, Some("203.0.113.5"), None, None);
        assert_eq!(pre.methods, vec!["publickey"]);

        let alice = reresolve_user_policy(&cfg, &pre.methods, "alice", None, None, None);
        assert!(
            alice.methods.is_empty(),
            "alice should lose publickey, got {:?}",
            alice.methods
        );
        let bob = reresolve_user_policy(&cfg, &pre.methods, "bob", None, None, None);
        assert_eq!(bob.methods, vec!["publickey"]);
    }

    #[test]
    fn reresolve_match_group_uses_group_resolver() {
        // Match Group dev drops publickey; the group context must come from the
        // configured GroupResolver (the same path the access checks use).
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(fresh_seed()));
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(|| -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: "x".into(),
                allowed_blob: Vec::new(),
            })
        });
        let policy =
            crate::config::SshServerConfig::parse("Match Group dev\n  PubkeyAuthentication no\n")
                .expect("parse");
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler { out: Vec::new() }),
        )
        .with_policy(Arc::new(policy))
        .with_group_resolver(Arc::new(|user: &str| {
            if user == "alice" {
                vec!["dev".to_string()]
            } else {
                vec!["users".to_string()]
            }
        }));

        let base = vec!["publickey"];
        // alice is in `dev` ⇒ publickey dropped.
        let alice = reresolve_user_policy(&cfg, &base, "alice", None, None, None);
        assert!(alice.methods.is_empty());
        // bob is not ⇒ publickey kept.
        let bob = reresolve_user_policy(&cfg, &base, "bob", None, None, None);
        assert_eq!(bob.methods, vec!["publickey"]);
    }

    // ---- F6: user-matched Banner --------------------------------------------

    #[test]
    fn reresolve_match_user_banner() {
        use std::io::Write;
        let dir = std::env::temp_dir();
        let path = dir.join(format!("puressh-banner-{}.txt", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).expect("create banner");
            f.write_all(b"hello alice\n").expect("write banner");
        }
        let src = format!(
            "Match User alice\n  Banner {}\n",
            path.to_str().expect("utf8 path")
        );
        let cfg = policy_cfg(&src);

        let base = vec!["publickey"];
        let alice = reresolve_user_policy(&cfg, &base, "alice", None, None, None);
        assert_eq!(alice.banner.as_deref(), Some("hello alice\n"));
        // bob does not match the block ⇒ no banner.
        let bob = reresolve_user_policy(&cfg, &base, "bob", None, None, None);
        assert!(bob.banner.is_none());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reresolve_unreadable_banner_is_skipped() {
        // A Match User Banner pointing at a missing file must not fail auth —
        // the banner is simply skipped (None).
        let cfg = policy_cfg("Match User alice\n  Banner /nonexistent/puressh/banner\n");
        let base = vec!["publickey"];
        let alice = reresolve_user_policy(&cfg, &base, "alice", None, None, None);
        assert!(alice.banner.is_none());
        assert_eq!(alice.methods, vec!["publickey"]);
    }

    #[test]
    fn reresolve_no_policy_passes_through() {
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(fresh_seed()));
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(|| -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: "x".into(),
                allowed_blob: Vec::new(),
            })
        });
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler { out: Vec::new() }),
        );
        let base = vec!["publickey"];
        let r = reresolve_user_policy(&cfg, &base, "anyone", None, None, None);
        assert_eq!(r.methods, vec!["publickey"]);
        assert!(r.banner.is_none());
    }

    #[test]
    fn no_policy_is_unrestricted() {
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(fresh_seed()));
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(|| -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: "x".into(),
                allowed_blob: Vec::new(),
            })
        });
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(StaticHandler { out: Vec::new() }),
        );
        let pre = resolve_preauth_policy(&cfg, Some("1.2.3.4"), None, None);
        assert_eq!(pre.methods, vec!["publickey"]);
        let eff = resolve_effective_policy(&cfg, "u", None, None, None, None);
        assert!(eff.agent_forwarding_allowed());
        assert!(eff.x11_forwarding_allowed());
    }

    #[test]
    fn env_glob_match_grammar_basics() {
        assert!(env_glob_match("*", "anything"));
        assert!(env_glob_match("*", ""));
        assert!(env_glob_match("a*b", "ab"));
        assert!(env_glob_match("a*b", "aXYZb"));
        assert!(!env_glob_match("a*b", "aXYZ"));
        assert!(env_glob_match("?", "a"));
        assert!(!env_glob_match("?", "ab"));
        assert!(!env_glob_match("?", ""));
        assert!(env_glob_match("**", "anything"));
        // Literal exact match.
        assert!(env_glob_match("FOO", "FOO"));
        assert!(!env_glob_match("FOO", "foo"));
    }

    // ---- W7 session/forwarding policy resolution + gate helpers ----------

    #[test]
    fn w7_fields_resolve_into_effective_policy() {
        let cfg = policy_cfg(
            "MaxSessions 2\n\
             AllowTcpForwarding local\n\
             PermitOpen 127.0.0.1:80\n\
             PermitListen 127.0.0.1:8080\n\
             GatewayPorts yes\n\
             ForceCommand /bin/true\n\
             ClientAliveInterval 15\n\
             ClientAliveCountMax 2\n\
             PrintMotd yes\n",
        );
        let eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert_eq!(eff.max_sessions, Some(2));
        assert!(eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());
        assert!(eff.permit_open_allows("127.0.0.1", 80));
        assert!(!eff.permit_open_allows("127.0.0.1", 81));
        assert!(eff.permit_listen_allows("127.0.0.1", 8080));
        assert!(!eff.permit_listen_allows("10.0.0.1", 8080));
        assert_eq!(
            eff.gateway_ports,
            Some(crate::config::ServerGatewayPorts::Yes)
        );
        assert_eq!(eff.force_command.as_deref(), Some("/bin/true"));
        assert_eq!(eff.client_alive_interval, Some(15));
        assert_eq!(eff.client_alive_count_max, Some(2));
        assert_eq!(eff.print_motd, Some(true));
    }

    #[test]
    fn w7_unset_policy_is_permissive() {
        let cfg = policy_cfg("Port 22\n");
        let eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert!(eff.local_forwarding_allowed());
        assert!(eff.remote_forwarding_allowed());
        assert!(eff.permit_open_allows("anything", 1));
        assert!(eff.permit_listen_allows("anything", 1));
        assert_eq!(eff.max_sessions, None);
        assert!(eff.force_command.is_none());
    }

    #[test]
    fn w7_permit_open_none_denies_all() {
        let cfg = policy_cfg("PermitOpen none\n");
        let eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert!(!eff.permit_open_allows("127.0.0.1", 22));
        assert!(!eff.permit_open_allows("anything", 1));
    }

    /// SRV-15: a `direct-tcpip` port that does not fit a TCP port is refused
    /// whatever the policy — in particular with `PermitOpen` unset and a
    /// key-level `permitopen=`, which the out-of-range fallback never asked.
    #[test]
    fn direct_tcpip_port_out_of_range_is_refused() {
        let cfg = policy_cfg("Port 22\n");
        let mut eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert!(eff.direct_tcpip_allows("127.0.0.1", 80));
        assert!(eff.direct_tcpip_allows("127.0.0.1", 65535));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", 65536));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", 65536 + 80));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", u32::MAX));

        let mut caps = crate::auth::AuthCertCaps::unrestricted();
        caps.permit_open = Some(vec![crate::config::HostPort {
            host: "127.0.0.1".into(),
            port: Some(80),
        }]);
        fold_cert_caps(&mut eff, caps);
        assert!(eff.permit_open.is_none(), "config PermitOpen stays unset");
        assert!(eff.direct_tcpip_allows("127.0.0.1", 80));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", 81));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", 65536));
        assert!(!eff.direct_tcpip_allows("127.0.0.1", 65536 + 80));
    }

    #[test]
    fn w7_match_overrides_forwarding_for_user() {
        let cfg = policy_cfg(
            "Match User alice\n  AllowTcpForwarding no\n  MaxSessions 1\n  ForceCommand internal-sftp\n",
        );
        // alice gets the restrictions.
        let eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        assert!(!eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());
        assert_eq!(eff.max_sessions, Some(1));
        assert_eq!(eff.force_command.as_deref(), Some("internal-sftp"));
        // bob is unrestricted.
        let eff2 = resolve_effective_policy(&cfg, "bob", None, None, None, None);
        assert!(eff2.local_forwarding_allowed());
        assert_eq!(eff2.max_sessions, None);
        assert!(eff2.force_command.is_none());
    }

    // ---- R1: user-certificate extension default-deny gating --------------

    /// `AuthCertCaps` with every capability permitted (the shape a default
    /// `ssh-keygen` user cert produces).
    fn caps_all() -> crate::auth::AuthCertCaps {
        crate::auth::AuthCertCaps {
            permit_pty: true,
            permit_port_forwarding: true,
            permit_agent_forwarding: true,
            permit_x11_forwarding: true,
            permit_user_rc: true,
            environment: Vec::new(),
            force_command: None,
            permit_open: None,
            permit_listen: None,
            force_tun_device: None,
            no_touch_required: false,
            verify_required: false,
        }
    }

    /// `AuthCertCaps` with no capabilities permitted (a hardened cert produced
    /// with `ssh-keygen -O clear`).
    fn caps_none() -> crate::auth::AuthCertCaps {
        crate::auth::AuthCertCaps {
            permit_pty: false,
            permit_port_forwarding: false,
            permit_agent_forwarding: false,
            permit_x11_forwarding: false,
            permit_user_rc: false,
            environment: Vec::new(),
            force_command: None,
            permit_open: None,
            permit_listen: None,
            force_tun_device: None,
            no_touch_required: false,
            verify_required: false,
        }
    }

    #[test]
    fn r1_plain_key_auth_allows_all_capabilities() {
        // No cert caps ⇒ plain-key / password auth: every capability allowed,
        // exactly as before certificates existed.
        let eff = EffectivePolicy::unrestricted();
        assert!(eff.pty_allowed());
        assert!(eff.agent_forwarding_allowed());
        assert!(eff.x11_forwarding_allowed());
        assert!(eff.local_forwarding_allowed());
        assert!(eff.remote_forwarding_allowed());
    }

    #[test]
    fn permit_tty_disable_forwarding_and_streamlocal_gates() {
        let mut eff = EffectivePolicy::unrestricted();
        assert!(eff.local_streamlocal_allowed() && eff.remote_streamlocal_allowed());
        eff.permit_tty = Some(false);
        assert!(!eff.pty_allowed());
        assert!(eff.agent_forwarding_allowed());

        let mut eff = EffectivePolicy::unrestricted();
        eff.disable_forwarding = Some(true);
        assert!(eff.pty_allowed());
        assert!(!eff.agent_forwarding_allowed());
        assert!(!eff.x11_forwarding_allowed());
        assert!(!eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());
        assert!(!eff.local_streamlocal_allowed());
        assert!(!eff.remote_streamlocal_allowed());

        let mut eff = EffectivePolicy::unrestricted();
        eff.allow_stream_local_forwarding = Some(crate::config::TcpForwarding::Local);
        assert!(eff.local_streamlocal_allowed());
        assert!(!eff.remote_streamlocal_allowed());
        assert!(eff.remote_forwarding_allowed(), "TCP forwarding unaffected");
        // StreamLocal never widens the TCP ceiling.
        eff.allow_tcp_forwarding = Some(crate::config::TcpForwarding::No);
        assert!(!eff.local_streamlocal_allowed());
    }

    #[test]
    fn r1_cert_with_all_extensions_allows_all_capabilities() {
        let mut eff = EffectivePolicy::unrestricted();
        eff.cert_caps = Some(caps_all());
        assert!(eff.pty_allowed());
        assert!(eff.agent_forwarding_allowed());
        assert!(eff.x11_forwarding_allowed());
        assert!(eff.local_forwarding_allowed());
        assert!(eff.remote_forwarding_allowed());
    }

    #[test]
    fn r1_cert_without_extensions_denies_each_capability() {
        let mut eff = EffectivePolicy::unrestricted();
        eff.cert_caps = Some(caps_none());
        // Default-deny: absent permit-* ⇒ capability refused.
        assert!(!eff.pty_allowed());
        assert!(!eff.agent_forwarding_allowed());
        assert!(!eff.x11_forwarding_allowed());
        assert!(!eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());
    }

    #[test]
    fn r1_cert_extensions_gate_independently() {
        // permit-pty present but everything else absent ⇒ only pty allowed.
        let mut eff = EffectivePolicy::unrestricted();
        eff.cert_caps = Some(crate::auth::AuthCertCaps {
            permit_pty: true,
            permit_port_forwarding: false,
            permit_agent_forwarding: false,
            permit_x11_forwarding: false,
            permit_user_rc: false,
            environment: Vec::new(),
            force_command: None,
            permit_open: None,
            permit_listen: None,
            force_tun_device: None,
            no_touch_required: false,
            verify_required: false,
        });
        assert!(eff.pty_allowed());
        assert!(!eff.agent_forwarding_allowed());
        assert!(!eff.x11_forwarding_allowed());
        assert!(!eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());
    }

    #[test]
    fn r1_cert_and_config_gates_compose_with_and() {
        // A cert that permits port forwarding still cannot forward when the
        // sshd_config gate forbids it (the two gates AND together).
        let cfg = policy_cfg("AllowTcpForwarding no\n");
        let mut eff = resolve_effective_policy(&cfg, "alice", None, None, None, None);
        eff.cert_caps = Some(caps_all());
        assert!(!eff.local_forwarding_allowed());
        assert!(!eff.remote_forwarding_allowed());

        // Conversely, config allows but the cert denies ⇒ still denied.
        let cfg2 = policy_cfg("Port 22\n");
        let mut eff2 = resolve_effective_policy(&cfg2, "alice", None, None, None, None);
        eff2.cert_caps = Some(caps_none());
        assert!(!eff2.local_forwarding_allowed());
        assert!(!eff2.pty_allowed());
    }

    #[test]
    fn r1_auth_cert_caps_reads_extensions_from_cert() {
        // A real ssh-keygen user cert carries the full permit-* set.
        let blob = {
            let path = format!(
                "{}/tests/fixtures/cert/u_ed25519-cert.pub",
                env!("CARGO_MANIFEST_DIR")
            );
            let text = std::fs::read_to_string(&path).expect("read fixture");
            let b64 = text.split_whitespace().nth(1).expect("base64");
            crate::key::base64::decode(b64.as_bytes()).expect("decode")
        };
        let cert = crate::cert::Certificate::parse(&blob).expect("parse cert");
        let ci = crate::auth::CertInfo::from_certificate(&cert).expect("certinfo");
        let caps = crate::auth::AuthCertCaps::from_cert_info(&ci);
        assert!(caps.permit_pty);
        assert!(caps.permit_port_forwarding);
        assert!(caps.permit_agent_forwarding);
        assert!(caps.permit_x11_forwarding);
        assert!(caps.force_command.is_none());

        // Synthesise a cert view with the extensions stripped (as `-O clear`
        // would) and confirm default-deny is read out.
        let mut stripped = ci.clone();
        stripped.extensions.clear();
        let caps2 = crate::auth::AuthCertCaps::from_cert_info(&stripped);
        assert!(!caps2.permit_pty);
        assert!(!caps2.permit_port_forwarding);
        assert!(!caps2.permit_agent_forwarding);
        assert!(!caps2.permit_x11_forwarding);
    }

    #[test]
    fn w7_gateway_ports_rewrite() {
        use crate::config::ServerGatewayPorts as GP;
        use crate::forwarding::reverse::apply_gateway_ports;
        // Default (None) and No force loopback.
        assert_eq!(apply_gateway_ports(None, "0.0.0.0"), "127.0.0.1");
        assert_eq!(apply_gateway_ports(Some(GP::No), ""), "127.0.0.1");
        assert_eq!(apply_gateway_ports(Some(GP::No), "::"), "::1");
        // Yes widens loopback to all interfaces.
        assert_eq!(apply_gateway_ports(Some(GP::Yes), ""), "0.0.0.0");
        assert_eq!(apply_gateway_ports(Some(GP::Yes), "127.0.0.1"), "0.0.0.0");
        // ClientSpecified honours verbatim.
        assert_eq!(
            apply_gateway_ports(Some(GP::ClientSpecified), "0.0.0.0"),
            "0.0.0.0"
        );
        assert_eq!(
            apply_gateway_ports(Some(GP::ClientSpecified), "192.0.2.1"),
            "192.0.2.1"
        );
    }

    /// A command handler that echoes the command it was asked to run, so a
    /// test can assert which command actually reached the handler (used to
    /// verify ForceCommand overrides the client's command).
    #[cfg(feature = "client")]
    struct EchoCommandHandler;
    #[cfg(feature = "client")]
    impl CommandHandler for EchoCommandHandler {
        fn handle(&self, _user: &str, env: &SessionEnv, command: &str) -> ExecResult {
            // Surface both the command run and SSH_ORIGINAL_COMMAND so the test
            // can confirm the original is preserved in the env.
            let orig = env.get("SSH_ORIGINAL_COMMAND").unwrap_or("").to_string();
            ExecResult {
                stdout: format!("CMD={command}\nORIG={orig}\n").into_bytes(),
                stderr: Vec::new(),
                exit_status: 0,
            }
        }
    }

    /// Boot an in-process SSH server with the given policy text and command
    /// handler, returning an authenticated client plus the join handle and
    /// done-flag for the single-connection server thread.
    #[cfg(feature = "client")]
    #[allow(clippy::type_complexity)]
    fn w7_server_and_client(
        policy_src: &str,
        with_direct: bool,
    ) -> (Client, thread::JoinHandle<Result<()>>, Arc<Mutex<bool>>) {
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let client_hk_for_auth = Ed25519HostKey::from_seed(client_seed);
        let allowed_blob = client_hk_for_auth.public_blob();

        let user = "w7-user".to_string();
        let allowed_user_for_factory = user.clone();
        let allowed_blob_clone = allowed_blob.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: allowed_user_for_factory.clone(),
                allowed_blob: allowed_blob_clone.clone(),
            })
        });

        let policy = crate::config::SshServerConfig::parse(policy_src).expect("parse policy");
        let mut cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(EchoCommandHandler),
        )
        .with_policy(Arc::new(policy));
        if with_direct {
            cfg = cfg.with_direct_tcpip(Arc::new(
                crate::forwarding::direct::DefaultDirectTcpipHandler::permit_all(),
            ));
        }

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind ssh");
        let ssh_addr = server.local_addr().expect("ssh addr");
        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let server_thread = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });

        let mut client = Client::connect(
            ssh_addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("client connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("authenticate");
        (client, server_thread, server_done)
    }

    #[cfg(feature = "client")]
    fn w7_finish(
        client: Client,
        server_thread: thread::JoinHandle<Result<()>>,
        server_done: Arc<Mutex<bool>>,
    ) {
        drop(client);
        let start = std::time::Instant::now();
        while !*server_done.lock().unwrap() {
            if start.elapsed() > Duration::from_secs(10) {
                panic!("server thread did not finish in time");
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = server_thread.join();
    }

    // ---- S9: ForceCommand precedence — config wins over cert force-command --

    #[test]
    fn s9_config_force_command_wins_over_cert_force_command() {
        // OpenSSH `do_exec`: `adm_forced_command` (sshd_config ForceCommand)
        // takes precedence over the key/cert `force_command`. A certificate
        // must never be able to replace what the operator forced.
        let mut eff = EffectivePolicy::unrestricted();
        eff.force_command = Some("/from/config".to_string());
        let mut caps = caps_all();
        caps.force_command = Some("/from/cert".to_string());
        fold_cert_caps(&mut eff, caps);
        assert_eq!(eff.force_command.as_deref(), Some("/from/config"));
        assert!(eff.cert_caps.is_some(), "cert gates still folded in");
    }

    #[test]
    fn s9_cert_force_command_applies_when_config_sets_none() {
        let mut eff = EffectivePolicy::unrestricted();
        let mut caps = caps_all();
        caps.force_command = Some("/from/cert".to_string());
        fold_cert_caps(&mut eff, caps);
        assert_eq!(eff.force_command.as_deref(), Some("/from/cert"));
    }

    // ---- S2: ForceCommand must also govern `subsystem` requests -----------

    #[cfg(feature = "client")]
    #[test]
    fn s2_force_command_applies_to_subsystem_request() {
        // A user confined by ForceCommand must not be able to sidestep it
        // with `subsystem sftp`: the forced command runs instead, and the
        // requested subsystem name is exposed as SSH_ORIGINAL_COMMAND.
        let (mut client, st, sd) = w7_server_and_client("ForceCommand /forced/cmd\n", false);
        let out = client.subsystem_once("sftp", b"").expect("subsystem");
        let stdout = String::from_utf8_lossy(&out);
        assert!(stdout.contains("CMD=/forced/cmd"), "stdout was {stdout:?}");
        assert!(stdout.contains("ORIG=sftp"), "stdout was {stdout:?}");
        w7_finish(client, st, sd);
    }

    #[cfg(feature = "client")]
    #[test]
    fn s2_force_command_internal_sftp_pins_subsystem_name() {
        // `ForceCommand internal-sftp` routes every subsystem request to the
        // in-process SFTP handler under the fixed name "sftp", whatever the
        // client actually asked for.
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let allowed_blob = Ed25519HostKey::from_seed(client_seed).public_blob();
        let user = "s2-user".to_string();
        let user_f = user.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: user_f.clone(),
                allowed_blob: allowed_blob.clone(),
            })
        });
        let policy =
            crate::config::SshServerConfig::parse("ForceCommand internal-sftp\n").expect("parse");
        let captured_name = Arc::new(Mutex::new(None));
        let captured_user = Arc::new(Mutex::new(None));
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(EchoCommandHandler),
        )
        .with_policy(Arc::new(policy))
        .with_subsystem(Arc::new(EchoUpperSubsystem {
            captured_name: captured_name.clone(),
            captured_user: captured_user.clone(),
        }));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("addr");
        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let st = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });
        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("auth");
        let out = client
            .subsystem_once("not-sftp", b"hello")
            .expect("subsystem");
        assert_eq!(out, b"HELLO");
        w7_finish(client, st, server_done);
        assert_eq!(captured_name.lock().unwrap().as_deref(), Some("sftp"));
        assert_eq!(captured_user.lock().unwrap().as_deref(), Some("s2-user"));
    }

    #[cfg(feature = "client")]
    #[test]
    fn w7_force_command_overrides_exec() {
        let (mut client, st, sd) = w7_server_and_client("ForceCommand /forced/cmd\n", false);
        let out = client.exec("client-asked-this").expect("exec");
        let stdout = String::from_utf8_lossy(&out.stdout);
        // The handler ran the forced command, not the client's.
        assert!(stdout.contains("CMD=/forced/cmd"), "stdout was {stdout:?}");
        // The client's command is preserved as SSH_ORIGINAL_COMMAND.
        assert!(
            stdout.contains("ORIG=client-asked-this"),
            "stdout was {stdout:?}"
        );
        w7_finish(client, st, sd);
    }

    #[cfg(feature = "client")]
    #[test]
    fn w7_force_command_match_conditional() {
        // ForceCommand only for w7-user (which is who authenticates).
        let (mut client, st, sd) =
            w7_server_and_client("Match User w7-user\n  ForceCommand /only/forced\n", false);
        let out = client.exec("orig").expect("exec");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("CMD=/only/forced"), "stdout was {stdout:?}");
        w7_finish(client, st, sd);
    }

    /// An exec-stream handler that claims `scp`-prefixed commands and records
    /// the command + `SSH_ORIGINAL_COMMAND` it was handed. Used to prove a
    /// `ForceCommand` / cert force-command routes through the exec-stream (SCP)
    /// overlay, not just the buffered command handler.
    #[cfg(feature = "client")]
    struct RecordingScpStream {
        seen: Arc<Mutex<Option<(String, String)>>>,
    }
    #[cfg(feature = "client")]
    impl ExecStreamHandler for RecordingScpStream {
        fn claims(&self, command: &str) -> bool {
            let t = command.trim_start();
            t.starts_with("scp ") || t == "scp"
        }
        fn run(
            &self,
            _user: &str,
            env: &SessionEnv,
            command: &str,
            mut stream: ChannelStream,
        ) -> Result<()> {
            let orig = env.get("SSH_ORIGINAL_COMMAND").unwrap_or("").to_string();
            *self.seen.lock().unwrap() = Some((command.to_string(), orig));
            // Write a byte so the client sees data, then drop to close.
            let _ = stream.write_all(b"\0");
            Ok(())
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn r2_force_command_routes_to_exec_stream_scp() {
        // The SCP path is the exec-stream overlay. A `ForceCommand` set to an
        // `scp` invocation must be claimed by the overlay (the same machinery a
        // cert force-command uses — both feed `EffectivePolicy.force_command`,
        // and the dispatcher rewrites the command before consulting the
        // overlay).
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let allowed_blob = Ed25519HostKey::from_seed(client_seed).public_blob();
        let user = "scp-user".to_string();
        let user_f = user.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: user_f.clone(),
                allowed_blob: allowed_blob.clone(),
            })
        });
        let policy =
            crate::config::SshServerConfig::parse("ForceCommand scp -t /tmp/dst\n").expect("parse");
        let seen = Arc::new(Mutex::new(None));
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(EchoCommandHandler),
        )
        .with_policy(Arc::new(policy))
        .with_exec_stream_handler(Arc::new(RecordingScpStream { seen: seen.clone() }));

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("addr");
        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let st = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });
        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("auth");
        // Client asks for an interactive-ish command; ForceCommand rewrites it
        // to the scp invocation which the overlay claims.
        let _ = client.exec("the-client-command");
        w7_finish(client, st, server_done);

        let got = seen.lock().unwrap().clone().expect("exec-stream claimed");
        assert_eq!(
            got.0, "scp -t /tmp/dst",
            "forced scp command reached overlay"
        );
        assert_eq!(
            got.1, "the-client-command",
            "original command exposed as SSH_ORIGINAL_COMMAND"
        );
    }

    #[cfg(feature = "client")]
    #[test]
    fn no_more_sessions_disconnects_on_next_session_open() {
        let (mut client, st, _sd) = w7_server_and_client("", false);
        // Sessions open normally until the client says otherwise.
        assert!(client.exec("first").is_ok());
        let p = client
            .conn
            .send_global_request(crate::channel::GlobalRequest::NoMoreSessions, false);
        client.write_payload(&p).expect("send no-more-sessions");
        // As OpenSSH's sshd: the next session open ends the connection.
        match client.exec("second") {
            Err(Error::Disconnected {
                reason,
                description,
            }) => {
                assert_eq!(reason, SSH_DISCONNECT_PROTOCOL_ERROR);
                assert_eq!(description, NO_MORE_SESSIONS_VIOLATION);
            }
            other => panic!("expected a disconnect, got {:?}", other.map(|_| ())),
        }
        match st.join().expect("server thread") {
            Err(Error::Protocol(m)) => assert_eq!(m, NO_MORE_SESSIONS_VIOLATION),
            other => panic!("server should fail the connection: {other:?}"),
        }
    }

    #[cfg(feature = "client")]
    #[test]
    fn no_more_sessions_reply_when_asked() {
        let (mut client, st, sd) = w7_server_and_client("", false);
        let p = client
            .conn
            .send_global_request(crate::channel::GlobalRequest::NoMoreSessions, true);
        client.write_payload(&p).expect("send no-more-sessions");
        client
            .await_global_reply("no-more-sessions@openssh.com")
            .expect("REQUEST_SUCCESS");
        w7_finish(client, st, sd);
    }

    #[cfg(feature = "client")]
    #[test]
    fn w7_max_sessions_zero_rejects_session_open() {
        let (mut client, st, sd) = w7_server_and_client("MaxSessions 0\n", false);
        // MaxSessions 0 ⇒ no session channel may open ⇒ exec's open is rejected.
        match client.exec("anything") {
            Ok(_) => panic!("expected session open to be refused by MaxSessions 0"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {other:?}"),
        }
        w7_finish(client, st, sd);
    }

    #[cfg(feature = "client")]
    #[test]
    #[allow(deprecated)] // exercises the borrow-based open_direct_tcpip
    fn w7_allow_tcp_forwarding_no_denies_direct() {
        let (mut client, st, sd) = w7_server_and_client("AllowTcpForwarding no\n", true);
        match client.open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 0) {
            Ok(_) => panic!("expected direct-tcpip to be denied by AllowTcpForwarding no"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {other:?}"),
        }
        w7_finish(client, st, sd);
    }

    #[cfg(feature = "client")]
    #[test]
    #[allow(deprecated)] // exercises the borrow-based open_direct_tcpip
    fn w7_permit_open_blocks_disallowed_dest() {
        // Only 127.0.0.1:80 is permitted; a request to :81 is rejected, :80 ok.
        let (mut client, st, sd) = w7_server_and_client("PermitOpen 127.0.0.1:80\n", true);
        match client.open_direct_tcpip("127.0.0.1", 81, "127.0.0.1", 0) {
            Ok(_) => panic!("expected :81 to be blocked by PermitOpen"),
            Err(Error::Protocol(_)) => {}
            Err(other) => panic!("expected Error::Protocol, got {other:?}"),
        }
        // The permitted destination opens (the handler then fails to connect to
        // a dead port, but the channel open itself must be accepted). We only
        // assert the open is not policy-rejected.
        let permitted = client.open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 0);
        assert!(
            permitted.is_ok(),
            "expected :80 open to be accepted by PermitOpen"
        );
        drop(permitted);
        w7_finish(client, st, sd);
    }

    #[test]
    fn w7_compression_no_strips_zlib_from_advert() {
        // `Compression no` advertises `none` only — no zlib names.
        let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
            vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
        let mut cfg = kexinit_test_config(host_keys);
        cfg.compression = Some(crate::config::Compression::No);
        let mut rng = OsRng;
        let advert = build_server_kexinit(&mut rng, &cfg);
        // `none` must remain advertised; no zlib name may appear.
        assert!(advert.comp_s2c.iter().any(|c| c == "none"));
        assert!(!advert.comp_s2c.iter().any(|c| c.contains("zlib")));
    }

    #[test]
    #[cfg(feature = "compress")]
    fn compression_policy_shapes_advert() {
        use crate::config::Compression;
        let build = |c: Option<Compression>| {
            let host_keys: Vec<Box<dyn HostKey + Send + Sync>> =
                vec![Box::new(Ed25519HostKey::from_seed(fresh_seed()))];
            let mut cfg = kexinit_test_config(host_keys);
            cfg.compression = c;
            build_server_kexinit(&mut OsRng, &cfg).comp_s2c
        };

        // Unset defaults to `delayed`: offer delayed zlib then `none`.
        assert_eq!(build(None), vec!["zlib@openssh.com", "none"]);
        assert_eq!(
            build(Some(Compression::Delayed)),
            vec!["zlib@openssh.com", "none"]
        );
        // `yes` additionally offers immediate `zlib`.
        assert_eq!(
            build(Some(Compression::Yes)),
            vec!["zlib@openssh.com", "zlib", "none"]
        );
        // `no` is `none`-only.
        assert_eq!(build(Some(Compression::No)), vec!["none"]);
    }

    #[test]
    fn x11_auth_valid_rejects_xauth_injection() {
        assert!(x11_auth_valid(
            "MIT-MAGIC-COOKIE-1",
            "0123456789abcdefABCDEF"
        ));
        assert!(x11_auth_valid("XDM-AUTHORIZATION-1", "00ff"));
        // Empty fields.
        assert!(!x11_auth_valid("", "00ff"));
        assert!(!x11_auth_valid("MIT-MAGIC-COOKIE-1", ""));
        // CVE-2016-3115: a newline smuggles a second xauth command.
        assert!(!x11_auth_valid(
            "MIT-MAGIC-COOKIE-1",
            "00ff\nsource /etc/shadow"
        ));
        assert!(!x11_auth_valid("MIT MAGIC", "00ff"));
        assert!(!x11_auth_valid("MIT\n-MAGIC", "00ff"));
        // Cookie must be hex.
        assert!(!x11_auth_valid("MIT-MAGIC-COOKIE-1", "00fg"));
    }

    #[test]
    fn session_only_requests_are_classified() {
        assert_eq!(
            session_only_request(&ChannelRequest::Exec {
                command: "id".into()
            }),
            Some(true)
        );
        assert_eq!(session_only_request(&ChannelRequest::Shell), Some(true));
        assert_eq!(
            session_only_request(&ChannelRequest::Subsystem {
                name: "sftp".into()
            }),
            Some(true)
        );
        assert_eq!(
            session_only_request(&ChannelRequest::Env {
                name: "A".into(),
                value: "b".into()
            }),
            Some(false)
        );
        assert_eq!(
            session_only_request(&ChannelRequest::AuthAgentReq),
            Some(false)
        );
        // Requests that are legitimate on any channel type keep their
        // existing handling.
        assert_eq!(
            session_only_request(&ChannelRequest::WindowChange {
                cols: 80,
                rows: 24,
                px_w: 0,
                px_h: 0
            }),
            None
        );
        assert_eq!(
            session_only_request(&ChannelRequest::Signal {
                name: "TERM".into()
            }),
            None
        );
    }

    fn ingress_test_runtime(backlog: usize) -> (SubsystemRuntime, Receiver<Option<Vec<u8>>>) {
        let (ingress_tx, ingress_rx) = mpsc::sync_channel::<Option<Vec<u8>>>(backlog);
        let (_egress_tx, egress_rx) = mpsc::sync_channel::<ChannelEgress>(1);
        let rt = SubsystemRuntime {
            ingress_tx,
            pending_ingress: VecDeque::new(),
            eof_queued: false,
            egress_rx,
            pending_data: Vec::new(),
            pending_eof: false,
            pending_close: false,
            pending_stderr: Vec::new(),
            pending_exit: None,
            eof_sent: false,
            close_sent: false,
        };
        (rt, ingress_rx)
    }

    #[test]
    fn ingress_is_credited_only_as_the_handler_takes_it() {
        let (mut rt, rx) = ingress_test_runtime(2);
        // Two chunks fit the handler's queue and are credited at once.
        assert_eq!(rt.push_ingress(Some(vec![0; 10])), 10);
        assert_eq!(rt.push_ingress(Some(vec![0; 20])), 20);
        // A handler that is not reading: further data is held, uncredited,
        // so the peer runs out of window instead of growing server memory.
        assert_eq!(rt.push_ingress(Some(vec![0; 30])), 0);
        assert_eq!(rt.push_ingress(None), 0);
        assert_eq!(rt.flush_ingress(), 0);
        assert_eq!(rt.pending_ingress.len(), 2);
        // The handler reads one chunk: the held chunk moves and is credited;
        // EOF stays queued behind it, in order.
        assert_eq!(rx.recv().unwrap().unwrap().len(), 10);
        assert_eq!(rt.flush_ingress(), 30);
        assert_eq!(rx.recv().unwrap().unwrap().len(), 20);
        assert_eq!(rt.flush_ingress(), 0);
        assert!(rt.pending_ingress.is_empty());
        assert_eq!(rx.recv().unwrap().unwrap().len(), 30);
        assert_eq!(rx.recv().unwrap(), None);
    }

    /// TRN-1 / SRV-14: zero-length `CHANNEL_DATA` and repeated `CHANNEL_EOF`
    /// cost the peer no window, so they must not take queue slots either.
    #[test]
    fn ingress_holds_no_empty_chunks_and_a_single_eof() {
        // A handler that never reads, with a one-chunk queue.
        let (mut rt, rx) = ingress_test_runtime(1);
        assert_eq!(rt.push_ingress(Some(vec![0; 4])), 4);
        for _ in 0..1000 {
            assert_eq!(rt.push_ingress(Some(Vec::new())), 0);
        }
        assert!(rt.pending_ingress.is_empty());
        assert_eq!(rt.push_ingress(Some(vec![0; 6])), 0);
        for _ in 0..1000 {
            assert_eq!(rt.push_ingress(None), 0);
        }
        // The held chunk and one EOF marker; nothing else.
        assert_eq!(rt.pending_ingress.len(), 2);
        // Data is still credited as the handler takes it, and the handler
        // sees the chunks, then EOF, exactly once.
        assert_eq!(rx.recv().unwrap().unwrap().len(), 4);
        assert_eq!(rt.flush_ingress(), 6);
        assert_eq!(rx.recv().unwrap().unwrap().len(), 6);
        assert_eq!(rt.flush_ingress(), 0);
        assert_eq!(rx.recv().unwrap(), None);
        assert_eq!(rt.push_ingress(None), 0);
        assert!(rt.pending_ingress.is_empty());
        assert!(rx.try_recv().is_err());

        // With room in the handler's queue an empty chunk is not handed over
        // either: it carries nothing for the handler to read.
        let (mut rt, rx) = ingress_test_runtime(4);
        assert_eq!(rt.push_ingress(Some(Vec::new())), 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn ingress_for_a_departed_handler_is_discarded_and_credited() {
        let (mut rt, rx) = ingress_test_runtime(1);
        assert_eq!(rt.push_ingress(Some(vec![0; 5])), 5);
        assert_eq!(rt.push_ingress(Some(vec![0; 7])), 0);
        drop(rx);
        assert_eq!(rt.flush_ingress(), 7);
        assert_eq!(rt.push_ingress(Some(vec![0; 9])), 9);
        assert!(rt.pending_ingress.is_empty());
    }

    #[cfg(feature = "client")]
    #[test]
    fn cancel_tcpip_forward_refuses_a_binding_this_connection_does_not_own() {
        let host_seed = fresh_seed();
        let client_seed = fresh_seed();
        let host_key: Box<dyn HostKey + Send + Sync> =
            Box::new(Ed25519HostKey::from_seed(host_seed));
        let allowed_blob = Ed25519HostKey::from_seed(client_seed).public_blob();
        let user = "cancel-user".to_string();
        let user_f = user.clone();
        let factory: Arc<dyn AuthenticatorFactory> = Arc::new(move || -> Box<dyn Authenticator> {
            Box::new(OneKeyAuth {
                allowed_user: user_f.clone(),
                allowed_blob: allowed_blob.clone(),
            })
        });
        let handler = Arc::new(
            crate::forwarding::reverse::DefaultTcpipForwardHandler::permit_all_interfaces(),
        );
        // Another connection's forward, in the handler's process-wide map.
        let (other_tx, _other_rx) = mpsc::channel();
        let victim_port = handler
            .bind("victim", "127.0.0.1", 0, ForwardContext::new(other_tx))
            .expect("victim bind");
        let cfg = Config::new(
            vec![host_key],
            factory,
            vec!["publickey"],
            Arc::new(EchoCommandHandler),
        )
        .with_tcpip_forward(handler.clone());

        let mut server = Server::bind("127.0.0.1:0", cfg).expect("bind");
        let addr = server.local_addr().expect("addr");
        let server_done = Arc::new(Mutex::new(false));
        let sd = server_done.clone();
        let st = thread::spawn(move || {
            let r = server.accept_one();
            *sd.lock().unwrap() = true;
            r
        });
        let mut client = Client::connect(
            addr,
            ClientConfig {
                host_key_policy: HostKeyPolicy::AcceptAny,
                timeout: Some(Duration::from_secs(10)),
                algorithms: Default::default(),
                pinned_host_key: None,
            },
        )
        .expect("connect");
        client
            .authenticate_publickey(&user, Box::new(Ed25519HostKey::from_seed(client_seed)))
            .expect("auth");

        assert!(
            client
                .cancel_tcpip_forward("127.0.0.1", victim_port)
                .is_err(),
            "another connection's forward must not be cancellable"
        );
        assert_eq!(handler.binding_count(), 1, "victim listener still bound");

        // The connection's own forward still cancels.
        let own = client
            .request_tcpip_forward("127.0.0.1", 0)
            .expect("own bind");
        assert_eq!(handler.binding_count(), 2);
        client
            .cancel_tcpip_forward("127.0.0.1", own)
            .expect("own cancel");
        assert_eq!(handler.binding_count(), 1);

        w7_finish(client, st, server_done);
        let _ = handler.unbind("victim", "127.0.0.1", victim_port);
    }

    #[test]
    fn preauth_deadline_bounds_writes_too() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server_side, _) = listener.accept().expect("accept");
        arm_preauth_deadline(
            &server_side,
            Some(Instant::now() + Duration::from_millis(200)),
        )
        .expect("arm");
        assert!(server_side.read_timeout().unwrap().is_some());
        assert!(
            server_side.write_timeout().unwrap().is_some(),
            "a peer that never reads must not hold a pre-auth write forever"
        );
        // A peer that never reads: writing fills the socket buffers and then
        // fails once the remaining budget runs out instead of blocking.
        let mut s = server_side;
        let chunk = vec![0u8; 64 * 1024];
        let start = Instant::now();
        let err = loop {
            match s.write(&chunk) {
                Ok(n) => assert!(n > 0 && start.elapsed() < Duration::from_secs(10)),
                Err(e) => break e,
            }
        };
        assert!(matches!(
            err.kind(),
            ErrorKind::TimedOut | ErrorKind::WouldBlock
        ));
        drop(client);
    }
}
