# puressh

[![CI](https://github.com/KarpelesLab/puressh/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/puressh/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/puressh.svg)](https://crates.io/crates/puressh)
[![Docs.rs](https://docs.rs/puressh/badge.svg)](https://docs.rs/puressh)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A pure-Rust [SSH](https://datatracker.ietf.org/doc/html/rfc4251) (Secure Shell)
protocol library and CLI suite, in the spirit of [libssh](https://www.libssh.org/),
built on [`purecrypto`](https://crates.io/crates/purecrypto) for every
cryptographic primitive. The library confines `unsafe` to its optional C ABI,
the FIDO and PKCS#11 provider interfaces and Windows named pipes. It forbids
`unsafe` when these interfaces are disabled.

> **Status: functional, pre-1.0.** Client, server, SFTP, SCP, port/agent/X11
> and Unix-socket (StreamLocal) forwarding, `known_hosts`, and `ssh_config`
> parsing are all implemented and tested against OpenSSH. Blocking, async,
> tokio, and mio frontends share one sans-I/O core. The crate is `0.x`: the
> public API may still change between minor releases until 1.0.

## Install

### Ubuntu (PPA)

[`ppa:karpeleslab/puressh`](https://launchpad.net/~karpeleslab/+archive/ubuntu/puressh)
carries packages built by Launchpad from source for 22.04 (jammy), 24.04
(noble), 26.04 (resolute) and 26.10 (stonking). Every release is uploaded to it
automatically.

```sh
sudo add-apt-repository ppa:karpeleslab/puressh
sudo apt install puressh-server   # and/or: puressh-client
```

`puressh-server` is a drop-in replacement for `openssh-server`;
`puressh-client` installs the client programs alongside OpenSSH's (diverting
them to `/usr/bin/<name>.openssh`). PPA versions sort above the packages from
the apt repository and GitHub releases below, so the PPA takes over from them.
See [`packaging/launchpad/README.md`](packaging/launchpad/README.md) for how
the packages are built and uploaded.

### Ubuntu (apt repository)

A signed apt repository is also published for 20.04, 22.04 and 24.04 (amd64
and arm64); it is the only option on 20.04, which has no Rust toolchain recent
enough for Launchpad to build puressh.

```sh
curl -fsSL https://karpeleslab.github.io/puressh/puressh-archive-keyring.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/puressh.gpg
echo "deb [signed-by=/usr/share/keyrings/puressh.gpg] https://karpeleslab.github.io/puressh $(lsb_release -cs) main" \
  | sudo tee /etc/apt/sources.list.d/puressh.list
sudo apt update
sudo apt install puressh-server   # or: puressh-client
```

Installing `puressh-server` removes `openssh-server` but keeps
`/etc/ssh/sshd_config` and the host keys; `sudo apt install openssh-server`
switches back. See [`packaging/apt/README.md`](packaging/apt/README.md) for how
the repository is built.

### Other platforms

Each [GitHub release](https://github.com/KarpelesLab/puressh/releases) includes
`ssh` and the C library for Linux, macOS and Windows. The `sshd` daemon
requires Unix and ships in the Linux and macOS archives.

### From source

```sh
cargo install puressh                           # client tools
cargo install puressh --features server,agent   # include sshd and ssh-agent on Unix
```

Or add the library to a project:

```sh
cargo add puressh                 # client library (default)
cargo add puressh --features server
```

## What's in the box

- **Library** — a sans-I/O protocol core (the `driver` state machines) plus
  high-level blocking `client` / `server` APIs built on top of it.
- **Async** — optional frontends driving the same `ClientDriver` / `ServerDriver`
  as the blocking APIs: runtime-agnostic over `futures_io` (`async`), with native
  entry points for **tokio** (`tokio`) and a readiness/non-blocking **mio**-style
  client (`mio`).
- **CLI suite** — drop-in `ssh`, `sftp`, `scp`, `sshd`, `ssh-keygen`, `ssh-agent`,
  `ssh-add` and `ssh-keyscan` binaries
  built on the library.
- **`hazmat`** — the raw protocol layers the drivers are assembled from (wire
  format, packet codec, KEX, ciphers, MACs, channels). Public for people
  building their own frontends or tooling, but with no stability promise and
  plenty of ways to weaken security if misused; ordinary users never need it.
- **C ABI** — optional `ffi` feature exposing a `pcssh_*` C interface
  (`staticlib` / `cdylib`), with bytes-path SFTP variants for non-UTF-8 paths.

## Goals

- **Pure Rust protocol and cryptography.** The protocol core uses
  `purecrypto` and needs no system crypto library.
- **`no_std` friendly.** The protocol core (packet codec, KEX, cipher/MAC
  adapters, key parsing) builds without `std`; only the convenience I/O and the
  client/server/CLI layers require it.
- **Post-quantum key exchange only, by default.** Client and server offer
  nothing but the PQ/T hybrids (`mlkem1024nistp384-sha384`,
  `mlkem768x25519-sha256`, `sntrup761x25519-sha512`,
  `mlkem768nistp256-sha256`), so a session is never recorded under a
  classical-only exchange. A peer without one (before OpenSSH 8.5, much
  network equipment) is refused unless the classical exchanges are
  configured back in: `KexAlgorithms +curve25519-sha256,ecdh-sha2-nistp256`.
  Legacy algorithms are present only where they remain useful for interop.
- **Auditable surface.** Small modules, narrow public types, every algorithm
  identifier tracked back to its RFC.

## Supported algorithms

| Category    | Algorithm                                |
|-------------|------------------------------------------|
| KEX (PQ, the defaults) | `mlkem1024nistp384-sha384` (ML-KEM-1024 + P-384 hybrid, RFC 10042; not in OpenSSH), `mlkem768x25519-sha256` (ML-KEM-768 + X25519 hybrid), `sntrup761x25519-sha512` (+ its `@openssh.com` name; Streamlined NTRU Prime + X25519), `mlkem768nistp256-sha256` (ML-KEM-768 + P-256 hybrid) |
| KEX (classical, configured only) | `curve25519-sha256`, `curve25519-sha256@libssh.org` |
| KEX (classical, configured only) | `ecdh-sha2-nistp{256,384,521}`           |
| KEX (classical, configured only) | `diffie-hellman-group{14,16,18}-sha{256,512}` |
| KEX (classical, configured only) | `diffie-hellman-group-exchange-sha256`   |
| Host key    | `ecdsa-sha2-nistp{256,384,521}` (P-384 preferred over Ed25519 and P-256, and `ssh-keygen`'s default type, as in OpenSSH since 2026-12) |
| Host key    | `ssh-ed25519`                            |
| Host key    | `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa` (with auto-upgrade via `server-sig-algs`) |
| Public key  | `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` (FIDO security keys) |
| Host key (PQ) | `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519 composite, OpenSSH 10.6's IANA name; a default, as there) |
| Host / user key (PQ) | `ssh-mldsa87-p384` and `ssh-mldsa87-p384-cert` (ML-DSA-87 + ECDSA P-384 composite, the CNSA 2.0 level; draft-ietf-sshm-composite-sigs, OpenSSH's encoding; first in our preference order, while OpenSSH does not offer it by default yet; `ssh-keygen -t mldsa87-p384`) |
| Cipher      | `chacha20-poly1305@openssh.com`          |
| Cipher      | `aes{128,256}-gcm@openssh.com`           |
| Cipher      | `aes{128,192,256}-ctr`                   |
| MAC         | `hmac-sha2-{256,512}` (+ `-etm@openssh.com` variants) |
| Compression | `none`, `zlib`, `zlib@openssh.com` (delayed) |
| Auth        | `none`, `password`, `publickey`, `keyboard-interactive` |
| Extensions  | RFC 8308 `ext-info` / `server-sig-algs`  |

## Cargo features

| Feature        | Default | Description                                            |
|----------------|---------|--------------------------------------------------------|
| `std`          | yes     | I/O helpers, OS RNG, `std::error::Error`               |
| `alloc`        | yes     | Heap-backed types (implied by `std`)                   |
| `client`       | yes     | High-level client API                                  |
| `server`       | no      | High-level server API (incl. the SFTP server); pulls in `nix` on Unix |
| `compress`     | yes     | `zlib` compression via `compcol`                       |
| `pam`          | no      | PAM session integration for `sshd` (Linux only, libpam loaded at run time); implies `server` |
| `multichannel` | yes     | Concurrent multi-channel client (`SharedClient`, `SftpSession`) |
| `knock`        | yes     | Stealth UDP knock rendezvous in front of SSH (puressh-only, see [`docs/knock.md`](docs/knock.md)) |
| `security-key` | yes     | FIDO security keys (`sk-ecdsa`, `sk-ed25519`): signing, enrolment and resident keys through a `SecurityKeyProvider` library or `internal` (libfido2, which on Windows also reaches keys through Windows Hello), loaded at run time. Verifying their signatures needs no feature |
| `pkcs11`       | yes     | PKCS#11 tokens (`PKCS11Provider`, `ssh -I`, `ssh-keygen -D`, `ssh-add -s`), the module loaded at run time |
| `agent`        | no      | Agent daemon side (`agent::AgentState`, the `ssh-agent` binary); pulls in `nix` on Unix. The agent client is always available |
| `async`        | no      | Runtime-agnostic async frontends (`AsyncClient`, `AsyncServerConnection`) over `futures_io` |
| `tokio`        | no      | Native tokio entry points (`connect_tokio` / `accept_tokio`) accepting `tokio::io` streams; builds on `async` |
| `mio`          | no      | Native readiness frontend (`MioClient`) for a `mio`-style `Poll` loop; no `mio` dependency in the library |
| `ffi`          | no      | C ABI surface (`pcssh_*`); implies `client` + `multichannel` |

The default client builds without `nix`. On Unix, `server` and `agent` add it.
On supported Linux, macOS and Windows targets, the tools use `oscall` for
operations such as reading terminal dimensions and configuring sockets.
Linux and macOS clients also use `oscall` for prompt echo, descriptor
redirection and session creation where supported. Unix builds with `std`
still use `libc` for the public `encode_termios_modes(&libc::termios)` API,
raw terminal mode and platform-specific calls. Hosted Linux keeps system
account lookups so configured NSS providers work. Neither `libc` nor
`oscall` is needed by the `no_std` protocol core.

For a static Linux client with the [FullRust](https://github.com/KarpelesLab/fullrust)
toolchain, select the target explicitly, for example with
`cargo +fullrust-1.99 build --target x86_64-unknown-linux-fullrust --bin ssh`.
The Rust dependency tree for this target excludes `libc`. When a FIDO or
PKCS#11 provider is requested, `dlsym` loads it through the system loader.
FullRust reads local accounts from `/etc/passwd` and disables terminal echo
for secret prompts. Interactive SSH sessions still leave the terminal in
cooked mode, so input can echo locally. The Unix-only
`sshd` and `ssh-agent` daemons are unavailable on this target.

A custom transport can implement `Transport::split_reader` so that
`SharedClient` can wait for input without holding its lock.

Disable defaults for `no_std`:

```toml
puressh = { version = "0.2", default-features = false, features = ["alloc"] }
```

## Quick start

Pass a populated `known_hosts` file to this example. `connect_to_host` passes
the hostname and port to the verifier. The address-only `Client::connect`
cannot supply that information and rejects this policy.

```rust,no_run
use puressh::client::{Client, Config};
use puressh::known_hosts::KnownHosts;
use std::sync::{Arc, Mutex};

fn run(known_hosts: &std::path::Path, password: &str) -> Result<(), puressh::Error> {
    let store = Arc::new(Mutex::new(KnownHosts::load(known_hosts)?));
    let cfg = Config::with_known_hosts(store);
    let mut c = Client::connect_to_host("example.com", 22, cfg)?;
    c.authenticate_password("alice", password)?;

    let out = c.exec("uname -a")?;
    println!("{}", String::from_utf8_lossy(&out.stdout));
    println!("exit: {:?}", out.exit_status);
    Ok(())
}
```

For concurrent channels (several SFTP / exec / shell / tunnel handles on one
connection), use the `multichannel` layer's `SharedClient` and its
`sftp()` / `exec_stream()` / `shell()` / `open_direct_tcpip()` helpers.

With the `async` feature, the same flow is available without blocking on any
particular runtime — `AsyncClient::connect` takes any
`futures_io::AsyncRead + AsyncWrite` stream (tokio via `tokio-util`'s `Compat`,
`smol`/`async-std`, etc.):

```rust,ignore
use puressh::client::Config;
use puressh::client_async::AsyncClient;

let cfg = Config::with_known_hosts(store);
let mut c = AsyncClient::connect(stream, "example.com", 22, cfg).await?;
c.authenticate_password("alice", password).await?;
let out = c.exec("uname -a").await?;
```

Two further features expose **native** entry points on the same sans-I/O core,
for callers who would rather not wire up the compat shim themselves:

- **`tokio`** — `AsyncClient::connect_tokio` / `AsyncServerConnection::accept_tokio`
  take tokio's own `AsyncRead`/`AsyncWrite` streams (e.g. `tokio::net::TcpStream`)
  directly. The library links only tokio's io traits, never a runtime.
- **`mio`** — `MioClient` is a readiness/non-blocking client for a `mio`-style
  `Poll` loop: `pump_readable()` / `pump_writable()` advance the connection on
  the matching readiness (WouldBlock = not ready) and `poll_event()` surfaces
  `MioEvent`s. Use `next_timeout()` to set the poll deadline and call
  `handle_timeout(Instant::now())` after processing events, even when the
  poll returns no events. This drives re-keying and any probes configured
  with `set_keepalive()`. The client accepts any `std::io::Read + Write`
  stream and has no dependency on `mio` itself.

Every frontend — blocking, `futures`, tokio, and mio — drives the same sans-I/O
`ClientDriver` / `ServerDriver`, so the handshake, auth, and channel logic is
written and tested once.

## CLI binaries

The default features build the client programs (`ssh`, `sftp`, `scp`,
`ssh-keygen`, `ssh-add`, `ssh-keyscan`); `sshd` needs `server` (with `pam`
for PAM sessions on Linux) and `ssh-agent` needs `agent`:

```
cargo build --release --features server,pam,agent
```

| Binary       | Purpose                                                    |
|--------------|------------------------------------------------------------|
| `ssh`        | Interactive shell / `exec`, port forwarding (`-L`/`-R`), agent & X11 forwarding |
| `sftp`       | Interactive SFTP client                                    |
| `scp`        | File copy over SSH                                         |
| `sshd`       | SSH server daemon (PTY, PAM sessions on Linux)             |
| `ssh-keygen` | Key generation and OpenSSH key-file management             |
| `ssh-agent`  | Key agent (OpenSSH-compatible protocol and command line)    |
| `ssh-add`    | Add / list / remove / lock agent keys                      |
| `ssh-keyscan`| Collect host keys in `known_hosts` format                  |

`scripts/ssh-copy-id` installs public keys in a remote `authorized_keys`.

All of them understand `ssh_config` (including `Match` blocks and `Include`),
`known_hosts`, and bracketed-IPv6 host syntax (`[2001:db8::1]:22`).

`ssh` and `sshd` also speak the puressh-only **knock** rendezvous
([`docs/knock.md`](docs/knock.md)). With `KnockListen` set, `sshd` keeps no TCP port visibly open: an authorized key sends one signed UDP
datagram, and the server opens a one-shot TCP listener for that client only.
The SSH session that follows is ordinary, including full user
authentication. `ssh` knocks only for hosts configured with `KnockMode auto`
(when the TCP connect is refused or slow) or `KnockMode always`: a knock
carries the user name and key fingerprint in the clear, so it is never sent
to a host that was not set up for it.

`ssh` and `sshd` also take the puressh-only `PubkeyPostQuantumOnly yes`:
public-key authentication then uses post-quantum keys only
(`ssh-mldsa87-p384`, `ssh-mldsa44-ed25519` and their certificates, the
latter signed by a post-quantum CA). `ssh` offers no other key; `sshd` refuses any
other before looking it up and leaves the rest out of `server-sig-algs`. Set
globally in `sshd_config`, a `Match` block cannot loosen it. Library servers
get the same through `server::Config::pubkey_post_quantum_only`.

### Copying files with `sftp` and `scp`

The `sftp` command `cp source destination` needs the server's `copy-data`
extension and permission to create a temporary file in the destination
directory. It closes the copy before renaming it into place. Replacing
an existing destination requires `posix-rename@openssh.com`. Other hard
links to the old destination keep their original contents.

On Unix, recursive SFTP transfers and glob matches preserve filename bytes
even when they are invalid UTF-8. This includes `scp` in its default SFTP
mode. Typed commands and batch files still expect UTF-8. Use a wildcard or
copy the parent directory to transfer such names. The legacy SCP protocol
selected with `scp -O` has separate filename restrictions.

### Where the client tools keep your files (`~/.ssh` or XDG)

By default everything is in `~/.ssh`, as with OpenSSH. On Unix, the client
tools (`ssh`, `sftp`, `scp`, `ssh-keygen`, `ssh-add`) can use the XDG base
directories instead. They all pick the layout the same way:

1. `~/.ssh/config` exists: `~/.ssh`, exactly as before.
2. Otherwise, `$XDG_CONFIG_HOME/ssh/config` exists: the XDG layout.
   `XDG_CONFIG_HOME` defaults to `~/.config`; an empty or relative value is
   ignored, as the XDG spec says.
3. Otherwise: `~/.ssh`.

`ssh -F file` still reads only that file, and the layout decides the other
paths. In the XDG layout:

| What | Where | Also read |
|------|-------|-----------|
| config (relative `Include`s start here) | `$XDG_CONFIG_HOME/ssh/config` | |
| default identities (`id_rsa`, `id_ecdsa`, …) | `$XDG_CONFIG_HOME/ssh/` | `~/.ssh/` |
| default `UserKnownHostsFile` | `$XDG_DATA_HOME/ssh/known_hosts` | `~/.ssh/known_hosts`, `~/.ssh/known_hosts2` |
| knock caches | `$XDG_CACHE_HOME/puressh/` | |

`XDG_DATA_HOME` defaults to `~/.local/share` and `XDG_CACHE_HOME` to
`~/.cache`. Keys and host keys you already have in `~/.ssh` keep working.
New files go to the XDG paths: keys from `ssh-keygen` without `-f`, and new
`known_hosts` entries (`$XDG_DATA_HOME/ssh` is created with mode 0700). `ssh -G`
prints the paths in use. Paths in your configuration are used as written:
`~` is always `$HOME`.

Without `-f`, `ssh-keygen -F host` searches every existing default user
host file and identifies the source when it searches multiple files.
`ssh-keygen -R host` removes ordinary matching entries from all of them,
keeping a separate `.old` backup of each changed file. Use `-f path` to
limit either operation to one file. Hashing with `-H` alone still edits
one file.

The XDG layout is only used when it is as private as `~/.ssh` has to be.
These must be owned by you (the base directories may also be owned by root)
and writable by no one else: `$XDG_CONFIG_HOME/ssh` and the config file in
it, `$XDG_DATA_HOME/ssh` and `$XDG_CACHE_HOME/puressh` where they exist, and
the base directories themselves. Symlinks are followed, and their targets
are checked. If a check fails, the tools print one warning naming the path
and use `~/.ssh` without reading the XDG files.

`sshd` is not affected: the server does not look at a user's environment, so
`AuthorizedKeysFile` keeps its default. To accept keys from an XDG-style
location, list a path relative to the home directory, for example
`AuthorizedKeysFile .ssh/authorized_keys .config/ssh/authorized_keys`.

## Module layout

```
src/
├── lib.rs           public re-exports
├── error.rs         Error / Result
├── hazmat/          low-level sans-I/O protocol layers (no stability promise)
│   ├── format/      SSH wire format (Reader, Writer, mpint, name-list)
│   ├── transport/   binary packet protocol, version exchange, KEX runner
│   ├── kex/         curve25519, ecdh-nistp*, group-DH, GEX, mlkem768x25519, mlkem768nistp256, mlkem1024nistp384, sntrup761x25519
│   ├── cipher/      aes-ctr, aes-gcm, chacha20-poly1305
│   ├── mac/         hmac-sha2-* (incl. -etm)
│   ├── channel/     RFC 4254 channels
│   └── compress/    zlib / zlib@openssh.com
├── hostkey/         ed25519, ecdsa-*, rsa-*, certificates
├── auth/            userauth (RFC 4252): Authenticator, ClientCredential, …
├── key/             private/public key files: OpenSSH, PKCS#1, SEC1, PKCS#8
├── known_hosts/     known_hosts store + verification
├── config/          ssh_config / sshd_config parsing (Match, Include)
├── forwarding/      direct-tcpip, reverse, agent, X11, StreamLocal
├── sftp/            SFTP client + server (with OpenSSH @openssh.com extensions)
├── scp/             SCP protocol
├── agent/           ssh-agent client protocol
├── driver/          sans-I/O ClientDriver / ServerDriver state machines
├── shared.rs        SharedClient (multichannel layer)
├── knock/           stealth UDP knock rendezvous (feature `knock`)
├── ffi/             C ABI surface (feature `ffi`)
├── client.rs        high-level blocking client API (feature `client`)
├── server.rs        high-level blocking server API (feature `server`)
├── client_async.rs  async client frontend (features `async`, `tokio`)
├── server_async.rs  async server frontend (features `async`, `tokio`)
├── client_mio.rs    readiness/non-blocking client frontend (feature `mio`)
└── bin/             ssh, sftp, scp, sshd, ssh-keygen
```

## MSRV

`puressh`'s MSRV is **Rust 1.95**, declared as `rust-version` in `Cargo.toml`
and enforced by a dedicated CI job. Older toolchains are not supported.

## Non-goals

Two userauth methods are not implemented: `hostbased` (and `ssh-keysign`) and
`gssapi-with-mic` (with GSSAPI key exchange). Their keywords are accepted where
ignoring them can only refuse a login, never allow one.

Security-key providers and PKCS#11 modules run inside the calling process,
where OpenSSH isolates them in `ssh-sk-helper` / `ssh-pkcs11-helper`.

## Security

This is pre-1.0 software that has not had an independent third-party audit.
It is built on `purecrypto` and has been the subject of internal security-review
passes (host-key trust handling, forwarding default-deny policies, SFTP jail
hardening, secret zeroization, DoS caps). Use the strict `known_hosts` policy
(`Config::with_known_hosts`) in anything that matters, and review before
deploying in a security-sensitive context.

## License

MIT, see [LICENSE](LICENSE).
