//! TCP, Unix socket, agent and X11 forwarding.
//!
//! Enable the `server` feature for the default handlers. TCP forwarding
//! works on all supported platforms. The other handlers require Unix.
//!
//! - **Local TCP** (`ssh -L`) opens a `direct-tcpip` channel. The server's
//!   `direct::DefaultDirectTcpipHandler` connects to the destination.
//! - **Remote TCP** (`ssh -R`) asks the server to bind a listener with
//!   `tcpip-forward`. The `reverse::DefaultTcpipForwardHandler` opens a
//!   `forwarded-tcpip` channel to the client for each connection.
//! - **Local Unix socket** uses `direct-streamlocal@openssh.com` to
//!   connect to a socket through `direct_streamlocal::DefaultDirectStreamlocalHandler`.
//! - **Remote Unix socket** uses `streamlocal-forward@openssh.com` to
//!   bind a socket through `streamlocal::DefaultStreamlocalForwardHandler`.
//!   Each connection opens a `forwarded-streamlocal@openssh.com` channel.
//! - **Agent forwarding** (`ssh -A`) asks `agent::DefaultAgentForwardHandler`
//!   to set up `SSH_AUTH_SOCK` with `auth-agent-req@openssh.com`. Each
//!   `auth-agent@openssh.com` channel connects to the client's agent.
//! - **X11 forwarding** (`ssh -X` or `ssh -Y`) uses `x11-req` to set up
//!   a display proxy through `x11::DefaultX11ForwardHandler`. Each `x11`
//!   channel connects to the client's local display.

#![cfg(feature = "std")]

// Agent and X11 forwarding depend on Unix-domain sockets and Unix-only
// permission bits; gate them out on Windows. The other two modules
// (direct-tcpip, reverse port-forward) are TCP-only and stay portable.
//
// `direct` and `reverse` are entirely server-side handlers (no client-
// callable helpers), so they're additionally gated on `feature = "server"`.
// `agent` and `x11` straddle the line: their `Default*Handler` types are
// server-only, but they also expose `splice_to_local_*_callback` helpers the
// client binary uses, so each file uses per-item `#[cfg(feature = "server")]`
// internally rather than a single module-level gate.
#[cfg(unix)]
pub mod agent;
#[cfg(feature = "server")]
pub mod direct;
// direct-streamlocal is a server-side handler over Unix-domain sockets.
#[cfg(all(feature = "server", unix))]
pub mod direct_streamlocal;
#[cfg(feature = "server")]
pub mod reverse;
// streamlocal reverse-forward straddles the line like `agent`/`x11`: the
// `Default*Handler` is server-only, but `splice_to_unix_socket_callback` is a
// client helper, so it uses per-item `#[cfg(feature = "...")]` internally.
#[cfg(unix)]
pub mod streamlocal;
// SOCKS dynamic-forward (`ssh -D`) is purely client-side and TCP-only, so it
// is gated on the `client` feature and stays portable across platforms.
#[cfg(feature = "client")]
pub mod socks;
pub mod tun;
#[cfg(unix)]
pub mod x11;

/// Called with each TCP socket a forwarding handler connects or accepts,
/// before it carries data — e.g. to turn on `SO_KEEPALIVE`, as sshd's
/// `TCPKeepAlive all` does.
pub type SocketHook = std::sync::Arc<dyn Fn(&std::net::TcpStream) + Send + Sync>;

/// A local socket a forwarded channel is spliced with.
#[allow(dead_code)] // which splices are built depends on the features
pub(crate) trait SpliceSocket: std::io::Write {
    /// `shutdown(2)` the socket.
    fn shutdown_socket(&self, how: std::net::Shutdown) -> std::io::Result<()>;
}

impl SpliceSocket for std::net::TcpStream {
    fn shutdown_socket(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        self.shutdown(how)
    }
}

#[cfg(unix)]
impl SpliceSocket for std::os::unix::net::UnixStream {
    fn shutdown_socket(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        self.shutdown(how)
    }
}

/// The channel → socket half of a splice: copy what the channel receives
/// (`Some` data; `None` is its EOF; the sender is dropped on its close) to
/// `out`. The channel's EOF half-closes the socket, as OpenSSH's, so the
/// local side can still answer (the other direction ends when it closes);
/// the channel's close, or a failed write, shuts the socket down both ways,
/// which also ends the other direction's read.
#[allow(dead_code)] // which splices are built depends on the features
pub(crate) fn channel_to_socket<S: SpliceSocket>(
    rx: &std::sync::mpsc::Receiver<Option<alloc::vec::Vec<u8>>>,
    out: &mut S,
) {
    let closed = loop {
        match rx.recv() {
            Ok(Some(chunk)) => {
                if out.write_all(&chunk).is_err() {
                    break true;
                }
            }
            Ok(None) => break false,
            Err(_) => break true,
        }
    };
    let _ = out.shutdown_socket(if closed {
        std::net::Shutdown::Both
    } else {
        std::net::Shutdown::Write
    });
}
