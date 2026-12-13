# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.11](https://github.com/KarpelesLab/puressh/compare/v0.2.10...v0.2.11) - 2026-12-13

### Fixed

- *(pkcs11)* wrap provider function tables through dlsym for FullRust
- *(scp)* preserve file and directory timestamps on open handles
- *(transfer)* preserve Unix filename bytes through recursive copies and globs
- *(ssh-keygen)* search and update every default user known_hosts file
- *(mio)* drive keepalives and re-keying on idle poll deadlines
- *(scp)* require the right final file size after in-place copies
- *(client)* drain channel events during writes and finish one-shot exec input
- *(sftp)* flush buffered exchanges and apply file attributes by handle
- *(sftp)* publish remote copies only after copy and close succeed
- *(release)* ship supported Windows binaries and correct Rust and C usage
- *(sftp)* preserve Unix path bytes across server operations

### Other

- *(client)* use oscall for terminal prompts, user IDs and descriptor redirection
- require the published oscall 0.1.9 and dlsym 0.2.1
- use oscall and the dlsym allocator for libc-free FullRust clients
- refresh Rust dependencies and adapt Windows libfido2 loading to dlsym 0.2
- describe copy behavior and verify the platform dependency boundaries in CI
- *(unix)* use owned pipes, typed errors and oscall process operations
- *(ssh)* use oscall for sockets and interface enumeration
- *(transfer)* share file open options and use oscall on supported Unix systems
- *(platform)* use oscall for terminal sizing and restrict libc to Unix std builds
- test reduced feature sets and check default docs and C examples
- fix shared client and optional server API references
- *(features)* keep alloc-only and server-only test suites runnable
- *(sftp)* cover filesystems requiring UTF-8 names
- *(readme)* explain installing from ppa:karpeleslab/puressh

## [0.2.10](https://github.com/KarpelesLab/puressh/compare/v0.2.9...v0.2.10) - 2026-12-06

### Added

- *(client)* ssh and ssh-keygen take their paths from the layout resolver
- *(paths)* one resolver for the client's ~/.ssh or XDG layout
- *(mux)* add native Windows ControlMaster support
- *(keys)* follow OpenSSH on ssh-mldsa87-p384 and P-384 defaults
- *(auth)* ssh-mldsa87-es384 keys and PubkeyPostQuantumOnly
- *(kex)* offer only post-quantum hybrid key exchanges by default
- *(kex)* add mlkem1024nistp384-sha384 hybrid key exchange (RFC 10042)
- *(sk)* say why the internal provider can't load, and what to install
- *(sk)* internal security-key provider on Windows

### Fixed

- *(ssh)* try the default FIDO identities in builds with security keys
- *(ssh-add)* add the same default identities as ssh, from the layout
- *(ssh)* set the Windows background master up like any master
- *(ssh)* wait before EOF on PTY sessions only on Windows
- *(ssh)* relay key passphrases and keep relayed prompts multi-line
- *(mux)* restore builds without multichannel and the Unix bind test
- *(mux)* poll the Unix control socket again so shutdown never needs its path
- *(mux)* re-arm the pipe listener after a failed connect, retry busy pipes
- *(shared)* wait out pump read timeouts for global request replies
- *(ssh-keyscan)* fall back to classical key exchange
- *(ssh-agent)* hold signals across the daemonizing fork

### Other

- the client's ~/.ssh or XDG layout, and the sshd note
- *(client)* ssh, ssh-keygen and ssh-add in the XDG layout
- *(readme)* drop the stale 0.0.x status and 0.1.4 dependency line
- *(deb)* match the PQ exchanges puressh offers by exact name
- *(deb)* expect focal's OpenSSH client to be refused by the PQ-only sshd
- copy libfido2 beside the test executable cargo reports
- *(krl)* return the key-id match directly (clippy needless_bool)
- test the internal security-key provider against a real libfido2

## [0.2.9](https://github.com/KarpelesLab/puressh/compare/v0.2.8...v0.2.9) - 2026-11-10

### Added

- *(stream)* a read deadline on ChannelStream

### Fixed

- *(sftp)* take a rooted client path as absolute on Windows too
- *(knock)* charge uncached sig1 checks to the sender's prefix ([#33](https://github.com/KarpelesLab/puressh/pull/33))
- *(knock)* knock only for hosts configured for it ([#32](https://github.com/KarpelesLab/puressh/pull/32))
- *(ssh)* UpdateHostKeys sanity checks, terminal restored on keepalive timeout ([#35](https://github.com/KarpelesLab/puressh/pull/35))
- *(transport)* defer bad-length failures for every E&M cipher, refuse control characters in the version line ([#38](https://github.com/KarpelesLab/puressh/pull/38))
- *(sftp)* resolve absolute client paths inside the jail the client is shown ([#34](https://github.com/KarpelesLab/puressh/pull/34))
- *(agent)* cap the number of held identities ([#29](https://github.com/KarpelesLab/puressh/pull/29))
- *(ssh)* time out -R SOCKS handshakes, carry ProxyJump as a stdio forward (FWD-8)
- *(config)* a file's SendEnv -PATTERN also removes ssh -o SendEnv entries (SSH-7)
- *(server)* send a buffered exec result through the connection loop
- *(deb)* send sshd@.service diagnostics to the journal
- *(cli)* read non-ASCII passwords and passphrases typed at the terminal as UTF-8
- *(ssh)* bounds-check server-supplied lengths in hostkeys messages without overflow (CLI-4)
- *(config)* SendEnv -PATTERN removes the patterns obtained before it (SSH-7)
- *(ssh)* do not show a jump host's SSHFP verdict in the next host's prompt (SSH-6)
- *(ssh)* bound the -D SOCKS handshake and pause after a failed accept (FWD-8)
- *(scp)* an unreadable or shrinking source no longer desyncs a legacy upload (XFER-15)
- *(sshd)* pause and rate-limit the log when accept() keeps failing (SSHD-16)
- *(server)* an exec waiting for window survives the polling read timeout
- *(server)* keep serving after a failed accept (SRV-11)
- *(deb)* a failed backup refresh no longer keeps sshd from starting (PKG-4)

### Other

- *(client)* run the stream flood test on Linux only
- keep integer overflow checks in release builds ([#40](https://github.com/KarpelesLab/puressh/pull/40))
- *(knock)* let a test's own KnockMode win over the harness default
- make the no-unsafe claim accurate and the minimal test build compile ([#39](https://github.com/KarpelesLab/puressh/pull/39))
- *(release)* build the release tag, not the dispatching branch (CI-3)

### Security

- *(ssh)* keep SOCKS and forwarding peer strings from reaching the terminal raw (SSH-4)
- *(config)* check owner and permissions of files included from the user config (SSH-3)
- *(ssh)* refuse line breaks in every option rewritten into a config line (SSH-5)
- *(config)* the first value obtained wins inside a block and among -o options (SSH-2)
- *(ssh)* validate DNS-canonicalised host names before %h expansion (SSH-1)
- *(sftp)* the server's working directory cannot make ls expand braces without end (XFER-14)
- *(scp,sftp)* server-controlled text reaches the terminal without control characters (XFER-13)
- *(scp)* the peer's mode only applies to what a transfer creates, unless -p (XFER-12)
- *(scp)* keep the -O download name filter for ~, variable and quoted paths (XFER-11)
- *(scp,sftp)* a server-supplied name stays one local path component (XFER-10)
- *(sftp-server)* a jailed session cannot name the host's users and groups (XFER-16)
- *(sshd)* refuse Match criteria that could never apply (SSHD-17)
- *(sshd)* keep diagnostics off the client's socket in -i mode (SSHD-15)
- *(sshd)* refuse conflicting forced commands before recording publickey (AUTH-1)
- *(sshd)* drop session variables whose name is not a name (SSHD-14)
- *(sshd)* tie a login record to the uid its connection runs as (SSHD-13)
- *(sshd)* match AllowUsers/DenyUsers against the account name (SSHD-12)
- *(sshd)* a negated group vetoes Match Group and AllowGroups (SSHD-11)
- *(sshd)* only run AuthorizedPrincipalsCommand for trusted CAs (SSHD-10)
- *(knock)* per-user verification and pending limits, global listener cap (KNK-2)
- *(x11)* validate forwarded-display cookies off the accept thread (FWD-7)
- *(client)* bound the read buffer while a stream write waits for window (CLI-3)
- *(client)* refuse direct forwards after a host key mismatch (CLI-5)
- *(client)* parse the KEX reply host key with the bounds-checked reader (CLI-4)
- *(client)* enforce pinned_host_key in the async and mio clients (CLI-1)
- *(kex)* wrap the ML-KEM secret in Zeroizing as returned (TRN-3)
- *(compress)* cap one inflated packet at MAX_PACKET_LEN (TRN-2)
- *(stream)* read ChannelStream in a loop, drop empty channel data (TRN-1)
- *(server)* async userauth checks cert validity and surfaces restrictions (SRV-13)
- *(server)* refuse direct-tcpip ports above 65535 (SRV-15)
- *(server)* queue no empty chunks and a single EOF for handlers (SRV-14, TRN-1)
- *(server)* match IPv4-mapped peers as IPv4 (SRV-12)
- *(server)* refuse env names containing '=' or NUL (SRV-10)
- *(auth)* a vetoed publickey factor ends authentication (AUTH-1)
- *(key)* 600,000 PBKDF2 iterations for encrypted PKCS#8 keys (KEY-14)
- *(key)* restrict clears options enabled before it (KEY-13)
- *(ssh-keygen)* a KRL that fails to parse fails -Y verify (KEY-12)
- *(known_hosts)* enforce @revoked on non-default ports (KEY-11)
- *(deb)* warn when ssh.socket overrides are left behind (PKG-3)
- *(deb)* keep the sshd_config backup current across reloads (PKG-2)
- *(ssh-copy-id)* quote ssh options safely for the local eval (PKG-5)
- *(ssh-copy-id)* never send a private key when the .pub is missing (PKG-1)

## [0.2.8](https://github.com/KarpelesLab/puressh/compare/v0.2.7...v0.2.8) - 2026-10-31

### Added

- *(packaging)* puressh-server on Ubuntu 26.04 and 26.10

### Fixed

- *(client)* a long-running exec, shell or subsystem no longer fails after a million packets
- long sessions no longer die after a fixed number of loop iterations
- *(server)* a client still sending after the command exits no longer drops the connection
- *(ci)* the 26.10 systemd container's image installs recommends, and keeps policy-rc.d until the install is done

### Other

- require purecrypto 0.10.4
- 2 MiB channel windows, credited OpenSSH's way
- *(shared)* stop sleeping after every packet in SharedClient readers
- *(release)* upload to Launchpad one series at a time, with retries, skipping what it has

## [0.2.7](https://github.com/KarpelesLab/puressh/compare/v0.2.6...v0.2.7) - 2026-10-25

### Added

- *(packaging)* Ubuntu source packages for the Launchpad PPA

### Fixed

- *(ci)* install build-essential for the package build, which noble's dpkg checks for
- *(ci)* take the package version from Cargo.toml, as cargo-1.91 pkgid needs a lockfile
- *(test)* allow the env-mutating tests' unsafe under the default features

### Other

- *(packaging)* the apt key is registered on Launchpad; no encryption subkey needed
- *(release)* sign Launchpad uploads with the apt repository's key

## [0.2.6](https://github.com/KarpelesLab/puressh/compare/v0.2.5...v0.2.6) - 2026-10-25

### Added

- *(sshd)* PubkeyAuthOptions max-pk-ok, as OpenSSH 10.6
- *(ssh)* ProxyUseFdpass
- *(ssh)* X11 cookies through xauth, and StreamLocalBind*
- *(ssh)* -Z, -O channels and the client's ChannelTimeout
- *(ssh)* WarnWeakCrypto, VersionAddendum and KbdInteractiveDevices
- *(scp)* -v notes the commands it runs, as OpenSSH's
- *(ssh-keygen)* OpenSSH 10.6 options: -c, -Z, -X, -o, -m hexdump, -v
- *(key)* every OpenSSH private-key cipher, and -E fingerprint hashes
- *(ssh-add)* -v debug output and OpenSSH's option errors
- *(ssh-agent)* OpenSSH 10.6 socket placement and options
- *(ssh)* -y (syslog), SyslogFacility and LogVerbose
- *(ssh)* BindInterface (-B) and IPQoS
- *(ssh)* host-key checks of OpenSSH's around known_hosts
- *(config)* parse the remaining client keywords as OpenSSH 10.6 does
- *(pkcs11)* PKCS#11 tokens for ssh, ssh-keygen, ssh-add and ssh-agent
- *(sk)* internal provider for USB authenticators through libfido2
- *(sshd)* UseDNS, Match RDomain, -u, IPQoS, TCPKeepAlive all, X11 and StreamLocal options, AgentSocketPath
- *(sshd)* VersionAddendum, ModuliFile, WarnWeakCrypto, RefuseConnection, FingerprintHash, LogVerbose
- *(sshd)* -G and -T print OpenSSH 10.6's configuration dump; its option set
- *(config)* parse the remaining OpenSSH 10.6 sshd_config keywords
- *(sftp)* accept a service name for -P, as OpenSSH's a2port
- *(sftp)* expand {a,b} braces in ls patterns, as OpenSSH's GLOB_BRACE
- *(sftp)* handle Ctrl-C as OpenSSH's sftp does
- *(sftp)* follow OpenSSH 10.6 sftp(1) command by command
- *(sftp)* add SftpClient::lsetstat for lsetstat@openssh.com
- *(sk)* sign with FIDO security keys through a SecurityKeyProvider
- support no-more-sessions@openssh.com on both sides
- *(kex)* add mlkem768nistp256-sha256 hybrid key exchange
- *(auth)* [**breaking**] FIDO security-key public keys, signatures and policy

### Fixed

- *(api)* keep 0.2's auto traits and discriminants; non_exhaustive AuthAttempt variants
- *(packaging)* don't kill stray sshd processes on install
- *(hostkey)* [**breaking**] ML-DSA under its IANA names, and a default, as OpenSSH 10.6
- *(config)* accept GSSAPIDelegateCredentials in sshd_config
- *(ci)* byte-exact test fixtures on Windows; no doc link to a private item
- *(ssh)* -Z builds without warnings on Windows
- *(config)* first value wins within a block for the new client keywords
- *(ssh-agent, ssh-add)* -E takes every hash OpenSSH's does
- *(scp)* match OpenSSH's option checks and errors
- *(sftp)* word single-file transfer errors as OpenSSH's sftp-client
- *(sftp)* draw the progress meter as OpenSSH's progressmeter.c
- *(server)* send the initial KEXINIT after the client's version line

### Other

- run the security-key provider and PKCS#11 token tests
- *(config)* EnableSSHKeysign is the one refused client value left
- *(sftp)* end-to-end check of the OpenSSH command behaviours

## [0.2.5](https://github.com/KarpelesLab/puressh/compare/v0.2.4...v0.2.5) - 2026-10-25

### Other

- *(agent)* check the unlock backoff without racing the clock
- license as MIT only
- add the MIT LICENSE file
- *(deps)* replace MPL-2.0 pam-client2 with a dlsym-loaded libpam binding

## [0.2.4](https://github.com/KarpelesLab/puressh/compare/v0.2.3...v0.2.4) - 2026-10-24

### Other

- *(driver)* compact the inbox once per handle_input, not per packet (HAZ-4)

### Security

- *(sshd)* don't bypass restricted login shells with in-process scp/sftp (SSHD-1)
- *(sshd)* read authorized_keys/principals via one checked fd (SSHD-6)
- *(sshd)* cap peer-supplied usernames and cert key IDs in auth logs (SSHD-8)
- *(sshd)* match AllowUsers/DenyUsers user@CIDR as a network (SSHD-5)
- *(sshd)* bare-IP PAM_RHOST; canonicalise sshd -i peers (SSHD-4, SSHD-7)
- *(config)* Match AllowUsers/AllowGroups replace the global list (SSHD-3)
- *(config)* reject negated Match criteria in sshd_config (SSHD-2)
- *(server)* harden library Server channel/forward/pre-auth handling (SRV-1..SRV-5)
- *(key)* wipe private key material the agent and exports leave behind (KEY-5)
- *(key)* parse the DEK-Info IV byte by byte (KEY-4)
- *(agent)* back off failed unlocks and salt the lock passphrase (KEY-3)
- *(agent)* mark a session bind refused while locked as attempted (KEY-2)
- *(agent-fwd)* bind forwarded agent connections to the session (KEY-1)
- *(scp)* check legacy -O download names against the request (XFER-2)
- *(sftp)* bound read_to read-ahead to depth chunks past the sink (XFER-4)
- *(sftp)* keep home-directory/expand-path inside the jail (XFER-5)
- *(sftp)* bound copy-data to a distinct regular source file (XFER-3)
- *(sftp)* refuse symlink targets containing '..' under a jail (XFER-1)
- *(ffi)* disarm the known_hosts TOFU prompt once connect returns (FFI-1)
- *(client)* refuse unrequested agent / X11 channels in Client::serve (CLI-3)
- *(client)* pin the host key across re-keys (CLI-5a)
- *(client)* derive the saved known_hosts key type from the parsed host key (CLI-1)
- *(known_hosts)* keep non-UTF-8 lines on save, honour undecodable @revoked (CLI-5b)
- *(knock)* bound leaked-sig1 and made-up-name floods (FWD-3, FWD-4)
- *(ffi)* stop pcssh_sftp_readdir looping on endless empty chunks (FFI-2)
- *(proc_transport)* bound the ProxyCommand stdout read-ahead (CLI-4)
- *(shared)* refuse port forwarding over an accepted host-key mismatch (MUX-2)
- *(mux)* bind the control socket owner-only and check peer uid (MUX-1)
- *(shared)* bound the ingress queue of server-opened channels (CLI-2)
- *(x11)* hold the forwarded display on ::1 as well as 127.0.0.1 (FWD-2)
- *(forwarding)* owner-only streamlocal sockets, no clobbering (FWD-5, FWD-6)
- *(forwarding)* tcpip-forward bindings are owned; never replace one (FWD-5)
- *(forwarding)* force every tcpip-forward bind onto loopback under GatewayPorts no (FWD-1)
- *(krl)* reject unknown sections and critical extensions (AUTH-3)
- *(auth)* keep earlier factors' restrictions; verify certs before PK_OK (AUTH-1, AUTH-2)
- *(transport)* no early failure on a bad CBC packet length (HAZ-3)
- *(channel)* only accept OPEN_FAILURE for our own pending open (HAZ-2)
- *(kexinit)* reject non-printable or over-long names in a peer's KEXINIT (HAZ-1)
- *(ssh-agent)* check peer uid with getpeereid on BSD and macOS (BIN-5)
- *(ssh-keyscan)* scrub control characters from the banner comment (BIN-4)
- *(bin)* scrub C1 controls in sanitize_terminal_str (BIN-3)
- *(ssh)* sanitise server names in negotiation and auth-failure errors (BIN-2)
- *(ssh)* no UpdateHostKeys over an untrusted host key (BIN-1)

## [0.2.3](https://github.com/KarpelesLab/puressh/compare/v0.2.2...v0.2.3) - 2026-10-24

### Fixed

- *(packaging)* keep open sessions alive across an in-place upgrade

## [0.2.2](https://github.com/KarpelesLab/puressh/compare/v0.2.1...v0.2.2) - 2026-10-24

### Fixed

- *(client)* offer known_hosts host-key types first (order_hostkeyalgs)
- *(packaging)* drop xauth and ncurses-term from puressh-server recommends
- *(ci)* sign apt repo via gpg-agent, support protected keys
- *(ci)* make the apt-repo job route packages and sign correctly

### Other

- *(readme)* add an Install section

## [0.2.1](https://github.com/KarpelesLab/puressh/compare/v0.2.0...v0.2.1) - 2026-10-24

### Added

- *(packaging)* publish a signed apt repository on GitHub Pages

### Fixed

- *(proc_transport)* exec the ProxyCommand so drop kills the helper

## [0.2.0](https://github.com/KarpelesLab/puressh/compare/v0.1.11...v0.2.0) - 2026-10-18

### Added

- [**breaking**] `server`, `pam` and `agent` are no longer default features
- [**breaking**] nix only with the `server` and new `agent` features
- *(shared)* read outside the connection lock through a split-off transport reader

### Other

- *(deps)* drop zeroize, use purecrypto::zeroize
- client-side library code no longer calls nix

## [0.1.11](https://github.com/KarpelesLab/puressh/compare/v0.1.10...v0.1.11) - 2026-10-17

### Other

- raise MSRV to Rust 1.95
- *(deps)* bump compcol to 0.7

## [0.1.10](https://github.com/KarpelesLab/puressh/compare/v0.1.9...v0.1.10) - 2026-10-17

### Other

- *(deps)* bump purecrypto to 0.10

## [0.1.9](https://github.com/KarpelesLab/puressh/compare/v0.1.8...v0.1.9) - 2026-10-13

### Added

- tunnel device forwarding (ssh -w, Tunnel/TunnelDevice, PermitTunnel, tunnel="n", SSH_TUNNEL); UsePAM no
- *(agent)* destination constraints, session-bind, confirm; ssh-add -h/-H/-c/-k/-C/-N/-T/-Q and -d -
- *(agent)* certificates in the agent: ssh uses agent-held certs, ssh-agent holds them, ssh-add adds/removes/lists -cert.pub
- agent session binding and publickey-hostbound-v00; config tokenizing as OpenSSH's argv_split
- *(ssh)* ~C command line (EnableEscapeCommandline), OpenSSH's escape help
- *(ssh)* ~B (BREAK) and ~R (rekey) escapes; escapes work on any session with a terminal
- *(sshd)* ChannelTimeout, PerSourcePenalties; UnusedConnectionTimeout counts channels only
- ML-DSA-44+Ed25519 keys, sshd HostKeyAgent; RSA host keys sign with the negotiated hash
- *(sshd, kex)* sntrup761x25519-sha512, inetd mode, command subsystems; OpenSSH banner timing
- *(ssh)* ssh -O forward/cancel/conninfo/proxy, ~I, -R through a master; OpenSSH wording for a corrupted connection
- *(sshd)* announce host keys and prove them (OpenSSH UpdateHostKeys)
- *(sshd)* SetEnv and PermitUserEnvironment, as OpenSSH
- SHA-1 key exchanges and ssh-rsa userauth as opt-ins; OpenSSH's failure messages
- OpenSSH's MACs (umac-64/128, hmac-sha1, -96, md5) and CBC ciphers
- *(sshd)* utmp, wtmp and lastlog for pty logins; PrintLastLog; quiet logins
- *(sshd)* OpenSSH's logging — syslog, LogLevel, SyslogFacility, and its auth.log lines
- *(ssh-keygen)* passphrase-protected PEM and PKCS8 keys, as OpenSSH writes them
- *(sshd)* AuthorizedKeysCommand, AuthorizedPrincipalsCommand; OpenSSH's principal rules
- *(sshd)* every authorized_keys option, as OpenSSH
- *(deb)* puressh-client package, diverting OpenSSH's client programs
- *(ssh-keygen)* key formats, fingerprint forms, KRLs and SSHFP; load -a 100 keys
- *(scp, sftp)* OpenSSH drop-ins that run over ssh
- *(ssh)* read any OpenSSH ssh_config; HostKeyAlias, RevokedHostKeys, GlobalKnownHostsFile
- *(sshd)* -T and -C print the effective configuration
- *(ssh-keygen)* certificate signing (-s) and listing (-L)
- *(ssh-keygen)* -Y sign/verify/find-principals/match-principals/check-novalidate
- ssh-agent, ssh-add, ssh-keyscan and ssh-copy-id
- *(ssh)* forwarding alongside sessions (-A/-X/-L/-R/-D with a shell or command)
- *(ssh)* OpenSSH command line and streaming sessions
- *(sshd)* stream exec requests; enable TCP/Unix-socket forwarding
- *(lib)* session_stream, stderr/exit-status egress, lenient known_hosts save
- *(server)* run exec requests on a pty when one was requested
- *(deb)* puressh-server package replacing openssh-server; ssh-keygen -A
- *(sshd)* OpenSSH defaults and command line, multi-listener, SIGHUP reload
- *(sshd)* parse stock Ubuntu sshd_config and the rest of OpenSSH's keywords
- *(knock)* load knock keys lazily; KnockUsers becomes optional
- *(knock)* ssh/sshd integration, e2e suite, docs
- *(knock)* stealth UDP knock rendezvous (library)

### Fixed

- *(ssh-keyscan)* exit 1 when no key was found, as OpenSSH
- *(sftp,scp)* OpenSSH's quoting, globbing and transfer semantics; SFTP server extensions
- *(ssh-keygen,scp,sftp)* OpenSSH compatibility found running the regress suite with all our tools
- *(sshd)* Match host/version/rdomain/invalid-user, Subsystem in Match, ExposeAuthInfo, PAMServiceName
- *(ssh)* UpdateHostKeys, Match/Include syntax, KnownHostsCommand, ProxyJump and mux details
- *(ssh)* host certificates, RSA known_hosts and certificates, algorithm patterns, ControlPersist forwards
- *(ssh, sshd)* forwarding as OpenSSH's — Unix sockets, -R SOCKS, half-close; LocalCommand, Match exec, banners
- *(ssh)* ssh:// destinations; -E keeps the remote stderr on the terminal; -o User quoting
- *(ssh)* configuration handled as OpenSSH's own regression suite expects (sshcfgparse)
- *(ssh)* exit status of a command that prints nothing (was 255 against OpenSSH)
- *(ssh, scp)* ssh -O check/exit/stop and scp errors worded as OpenSSH's
- *(ssh)* a refused terminal or request is handled and reported as OpenSSH's
- *(agent)* use $SSH_AUTH_SOCK as OpenSSH does (symlinks, sudo, quiet when stale)
- *(ssh-keygen)* -F / -R / -l on known_hosts as OpenSSH's, which Ansible parses
- *(ssh)* host keys judged and reported as OpenSSH does
- *(ssh)* UserKnownHostsFile is a list, known_hosts2 is read; local user on Windows
- *(ssh)* user@host beats the config's User; CanonicalizeHostname, Match final/canonical, Match user
- *(sshd)* TCPKeepAlive (default yes) sets SO_KEEPALIVE, as OpenSSH
- *(sshd)* X11 forwarding works (xauth), shells without a terminal, ~/.ssh/rc, SIGPIPE
- *(sshd)* detach into the background unless -D or -d, as OpenSSH; default PidFile
- *(config)* a Match or Host block in an included file ends with it, as in OpenSSH
- *(sshd)* a client's EOF is not typed into a pty session as ^D, as with OpenSSH
- *(sshd)* start in / when the home directory is missing (chroot jails), as OpenSSH
- *(sshd, ssh)* pty sessions get the client's terminal modes and TERM; root parent records logins
- *(sshd)* sessions get SSH_CLIENT, SSH_CONNECTION and SSH_TTY
- *(sshd)* with AuthenticationMethods, a failure lists only methods that can continue
- *(config)* OpenSSH algorithm names puressh lacks load and are dropped; ssh -K accepted
- *(ssh)* brackets around any host, as OpenSSH; Ansible interop in CI
- *(mux)* a master exits on -O exit / ControlPersist even when its socket is gone
- *(ssh_config)* PreferredAuthentications takes any method name, as OpenSSH
- *(ssh)* ssh_config tokens, -o for every option, and connection sharing that works for sftp/scp/-A
- *(config)* errors and warnings from an Include'd file name that file
- *(server)* a client gone while we write ends the connection cleanly
- *(sshd)* non-dumpable only as root; PAM sessions of a user-run sshd work again
- *(transport)* EXT_INFO directions are independent (RFC 8308 §2.1)
- *(client)* accept the server's EXT_INFO sent before USERAUTH_SUCCESS
- *(ssh)* report a server's SSH_MSG_DISCONNECT like OpenSSH
- *(sshd)* keep the connection until the client closes it; UnusedConnectionTimeout
- *(ssh)* ServerAliveCountMax, with keepalive requests every server answers
- *(ssh)* passphrase-protected identities, legacy encrypted keys, $USER-less hosts
- *(ssh-agent, sshd)* no ptrace attach or core dumps, as with OpenSSH
- *(sshd)* exit status for sftp/scp sessions, setstat times and owners
- *(deb)* Type=notify unit and stop the old daemon before reloading units
- *(ssh)* use the default identities only when no -i/IdentityFile is given
- certificate and known_hosts drop-in gaps found against OpenSSH
- *(deb)* stop an OpenSSH listener left running after its package is removed
- *(deb)* drop 24.04's ssh.service.requires/ssh.socket link
- *(deb)* fall back to systemctl enable when SSH was enabled before
- *(ffi)* portable c_char -> u8 pointer cast
- *(knock)* keep ssh/sshd building without the knock feature
- *(knock)* treat WSAECONNRESET as port-unreachable on Windows

### Other

- *(agent)* unique socket names on macOS (microsecond clock collided)
- *(deb)* the interactive login's exit status is .bash_logout's; only a timeout fails it
- *(deb)* time out hung ssh calls in the lifecycle and show the daemons' fds and stacks
- *(deb)* the installed sshd logs logins to the journal as OpenSSH does
- *(config)* match included-file messages by name (Windows paths use \)
- *(e2e_server_compression)* debug logs from both ends when the exec fails
- *(e2e_keygen)* skip Ed25519 PKCS8 loading on OpenSSH that cannot do it
- no per-round-trip latency in ssh and sshd
- *(deb)* dump systemd, journal and process state when the lifecycle test fails
- native arm64 builds with PAM; build Linux releases on 22.04
- draft spec for stealth UDP knock rendezvous

## [0.1.8](https://github.com/KarpelesLab/puressh/compare/v0.1.7...v0.1.8) - 2026-09-17

### Other

- *(deps)* bump purecrypto to 0.9

## [0.1.7](https://github.com/KarpelesLab/puressh/compare/v0.1.6...v0.1.7) - 2026-09-13

### Fixed

- *(forwarding)* reset accepted sockets to blocking mode after accept
- *(sshd)* use pipe + FD_CLOEXEC instead of pipe2 for macOS builds
- *(client)* reject out-of-range forwarded ports, sanitise remote scp stderr, doc fixes (L10, B8)
- *(client)* answer unsolicited opens and global requests in every dispatcher (L7, L9, L8)
- *(agent)* bounds-check blob parsing through Reader (A11)
- *(transport)* let packet sequence numbers wrap per RFC 4253 §6.4 (T3)

### Other

- make internal helpers crate-private
- hide auth wire messages and state machines behind hazmat
- move sans-IO protocol layers under puressh::hazmat
- mark user-built structs #[non_exhaustive], add constructors
- mark library-produced structs #[non_exhaustive]
- mark open-set enums #[non_exhaustive]
- raise purecrypto floor to 0.8.3, move nix to 0.31
- *(sshd)* poll for auth-pipe hang-up with a deadline
- *(server)* drop needless borrows in run_exec_command

### Security

- *(client)* bound inbound buffering in serve and channel streams (L6)
- *(proc_transport)* validate %h/%r before splicing into ProxyCommand (L5/B1)
- *(client)* disable password auth and forwarding after an accepted host-key mismatch (L4)
- *(known_hosts)* fail closed on @revoked keys, narrow rotation, ignore CA lines for plain keys (L2, L3, A10)
- *(sshd)* real per-source and MaxStartups accounting in the accept loop (S3, S4)
- *(sshd)* resolve the drop-to identity before ChrootDirectory (S5)
- *(sshd,config)* per-user AuthorizedKeysFile with %u/%h expansion; Match-block access keywords (S1, S7, S6)
- *(sshd)* sanitise peer-controlled strings in logs; refuse invalid usernames (S13)
- *(sshd)* default X11Forwarding to no and add --x11-forward (S10)
- *(auth,sshd)* apply plain-key KRL revocations to the key embedded in a certificate (A3)
- *(key,hostkey)* keep RSA primes for blinding; derive public keys on parse (A8, A12)
- *(key)* redact PrivateKey Debug and zeroize key-file temporaries (A6, A7)
- *(auth)* make SecretString equality constant-time (A9)
- *(auth)* pin the username on every rejected first request (A2)
- *(auth)* bind cert userauth algorithm to cert type and signature (A4)
- *(cert,auth)* fail closed on malformed critical-option payloads (A5)
- *(hostkey,cert)* cap RSA public exponent at 64 bits (A1)
- *(bin)* read host-key and password prompts from /dev/tty, fail closed without one (B2, B3, B4, B5, B7, B11, B12)
- *(ssh-keygen)* confirm new passphrases and keep -N/-P in Zeroizing buffers (B10, B11)
- *(agent)* apply the SSH_AUTH_SOCK trust check to -A agent forwarding (B9)
- *(mux)* reject overlong ControlPath and validate the control socket before connecting (B6)
- *(ffi)* deprecate pcssh_client_connect with an attribute and document the ABI contracts (F6, F7)
- *(ffi)* clamp SFTP read/write to the packet limit and fix readdir two-pass contract (F3, F4, F5)
- *(ffi)* bound connect by timeout_ms and stop retrying after non-I/O failures (F1, F2, F5, F7)
- *(kex)* redact the shared secret from KexOutput's Debug output (T5)
- *(driver)* reject non-KEX packets during the initial key exchange (T1/L1)
- *(transport)* require the peer's KEXINIT to be the first packet under strict-kex (T2)
- *(x11)* bound the cookie handshake with a total deadline (C3)
- *(sftp)* stop readlink disclosing paths outside the jail (C1)
- *(server_async)* enforce LoginGraceTime deadline and MaxAuthTries (S11)
- *(server)* default MaxAuthTries to 6; cap remote-forward bindings per connection (S8, C2)
- *(server)* apply ForceCommand to subsystem requests; config wins over cert (S2, S9)

## [0.1.6](https://github.com/KarpelesLab/puressh/compare/v0.1.5...v0.1.6) - 2026-09-05

### Fixed

- *(tests)* make interop tempdir names actually unique

### Other

- *(x11)* give the single-connection release check a workable deadline

## [0.1.5](https://github.com/KarpelesLab/puressh/compare/v0.1.4...v0.1.5) - 2026-09-05

### Fixed

- *(auth,scp)* user-cert auth and SCP download to a new local file
- *(transport)* never send connection-layer messages during a re-key

### Other

- bump README version pin to 0.1.4
- purecrypto 0.7 -> 0.8.1; MSRV 1.88 -> 1.89

## [0.1.4](https://github.com/KarpelesLab/puressh/compare/v0.1.3...v0.1.4) - 2026-09-01

### Fixed

- fix lint: use as_chunks in hex_decode; bump README version pin

### Other

- purecrypto 0.6 -> 0.7, compcol 0.4 -> 0.6.10

## [0.1.3](https://github.com/KarpelesLab/puressh/compare/v0.1.2...v0.1.3) - 2026-07-09

### Fixed

- fix lint: rustfmt, doc intra-link, clippy bool-assert in rekey tests
- *(compress)* re-initialize compression context on every re-key

### Other

- *(x11)* arm read timeout before write to avoid macOS EINVAL race

## [0.1.2](https://github.com/KarpelesLab/puressh/compare/v0.1.1...v0.1.2) - 2026-07-07

### Added

- *(server)* implement SSH-layer zlib compression
- *(client)* add TofuAction::PromptDetailed for custom host-key prompts

### Fixed

- *(compress)* drain zlib codec past CHUNK boundary; add interop test
- *(config)* resolve Include directives in CLI config loading

### Other

- install libpam + create /run/sshd for the interop job
- rustfmt CLI config loader; mark TofuAction non_exhaustive

## [0.1.1](https://github.com/KarpelesLab/puressh/compare/v0.1.0...v0.1.1) - 2026-06-29

### Fixed

- *(transport)* prevent multi-channel deadlock under bidirectional load
- *(mio)* don't write before the non-blocking connect completes

### Other

- bump README version pin to 0.1.0

## [0.1.0](https://github.com/KarpelesLab/puressh/compare/v0.0.7...v0.1.0) - 2026-06-23

### Added

- *(mio)* native readiness/non-blocking client frontend
- *(tokio)* native connect_tokio / accept_tokio frontends

### Other

- drop Implementation status section
- fix broken intra-doc links in tokio/mio frontends; document features
- rustfmt src/key/pkcs.rs (fix CI Format check)
- refresh README for async frontends, sans-IO drivers, StreamLocal
- note PKCS#1/SEC1/PKCS#8 private-key support
- parse PEM/PKCS#8/SEC1 private keys, not just the OpenSSH container
- stop claiming hostbased auth support
- bump purecrypto 0.6.16 -> 0.6.17
- bump purecrypto 0.6.14 -> 0.6.16

## [0.0.7](https://github.com/KarpelesLab/puressh/compare/v0.0.6...v0.0.7) - 2026-06-22

### Added

- *(async)* runtime-agnostic async server connection (phase 5)
- *(driver)* sans-IO ServerDriver + crate docs (phases 5–6)
- *(async)* runtime-agnostic async client frontend (phase 3)
- *(driver)* add sans-IO ClientDriver (refactor phase 1)
- add StreamLocal (Unix-socket) tunnel support

### Other

- use Waker::noop() in async block_on (fix CI clippy on Rust 1.96)
- fix broken intra-doc links in async frontends (fix CI docs job)
- cargo fmt across the sans-IO refactor (fix CI)
- *(server)* run blocking Server on ServerDriver (phase 5 complete)
- *(client)* reimplement blocking Client over the sans-IO driver (phase 2)
- add MSRV (Rust 1.88) guard job

## [0.0.6](https://github.com/KarpelesLab/puressh/compare/v0.0.5...v0.0.6) - 2026-06-19

### Fixed

- *(windows)* silence dead-code for unix-only request_tty field
- *(windows)* collapse cfg(windows) nested if into let-chain

### Other

- bump purecrypto 0.6.1 -> 0.6.14 to honor the 1.88 MSRV
- fix macOS-only flake in close-on-open-fail test
- use safe nix::geteuid in lib code (no_std build fix)
- fail-closed ECDH curve, writer length assert, include depth bound
- enforce MIT-MAGIC-COOKIE-1 validation by default
- place /tmp fallback socket in a private per-user subdir
- reject out-of-range direct-tcpip ports instead of truncating
- sanitize pre-auth kbd-interactive strings; enforce RSA keygen floor
- chown/chmod PTY slave to user; StrictModes ownership + ancestor checks
- recover poisoned mutex in with_client instead of panicking (Finding E)
- pre-auth DoS hardening — absolute LoginGraceTime + bounded non-panicking accept loop
- enforce 2048-bit RSA floor on cert-embedded keys at parse time
- make serial 0 revocable via serial-list and serial-range
- compare host-cert principals case-insensitively
- validate kbd-interactive response count and pin username (B1, B2)
- SFTP jail: reject symlinked final component in remove/rmdir/rename/posix-rename; sanitize control bytes in longname
- ObscureKeystrokeTiming keystroke-timing obfuscation sender
- add ObscureKeystrokeTiming client option
- add ping@openssh.com PING/PONG handling on both sides
- retire FOLLOWUPS.md — all items closed
- mark kbd-interactive PAM + KRL done; fmt + macOS dead_code
- multi-step keyboard-interactive PAM conversation bridge
- wire RevokedKeys into server cert + pubkey trust gates
- OpenSSH binary key-revocation-list parser
- record closed cert-auth residuals (R1-R4) + deferred PAM/KRL items in FOLLOWUPS
- no_std fix — use String::from in cert force-command decoder (R1)
- expand %u/%h tokens in AuthorizedPrincipalsFile per connection (R4)
- enforce positional order for multi-factor AuthenticationMethods chains (R3)
- enforce user-cert extensions (default-deny) + force-command on shell/SCP (R1+R2)
- e2e interop tests against real OpenSSH sshd (#[ignore], unix)
- fix rustdoc intra-doc link in sshd loader comment
- Phase 5 — critical options (force-command, source-address)
- Phase 4 — user certificates (client offers, server authorizes)
- Phase 3 — host certificates (server presents, client verifies)
- Phase 2 — CASignatureAlgorithms config keyword
- Phase 1 — OpenSSH certificate parse/verify core
- run PAM unconditionally for password timing uniformity + doc manual e2e
- one persistent auth driver, re-promptable password, kbd-interactive
- PAM password / keyboard-interactive auth + multi-factor chains
- *(server)* accept password/kbd-interactive/PermitEmptyPasswords + MFA chains
- mark server follow-ups done; note cert/password auth in progress
- real ChrootDirectory for shell/exec + PrintMotd for shells (F7, F6)
- support AllowUsers/DenyUsers user@host form (F8)
- re-resolve auth method set + banner once username is known (F5, F6)
- HostKeyAlgorithms +ssh-rsa opt-in (F4)
- ssh -O check|exit|stop control commands (F3)
- real ControlPersist daemonization via fork()+setsid() (F2)
- port/dynamic forwarding over ProxyCommand and ControlMaster mux (F1)
- track deferred config follow-ups (FOLLOWUPS.md)
- *(mux)* in-process ControlMaster e2e over loopback Server
- master/client roles, ControlPersist lifetime, ssh.rs wiring
- add framed control-socket codec + ControlPath expansion
- *(client)* add ControlMaster/ControlPath/ControlPersist keywords
- satisfy clippy on AddressFamily/PidFile wiring
- W7 unit + in-process integration tests
- wire W7 startup keywords (RekeyLimit, AddressFamily, PidFile, LogLevel, Compression, Subsystem)
- gate W7 session/forwarding policy at dispatch points
- parse W7 session/forwarding/policy + startup keywords
- per-connection sshd_config policy gate (Match + auth keywords)
- *(server)* refactor SshServerConfig into global + Match blocks
- fix rustdoc private/unresolved intra-doc links (W2+W4)
- document -D/-C/-t/-T and -o passthrough in usage
- reject Compression yes at parse time without `compress`
- wire modern client keywords + DynamicForward (-D) end to end
- honor compression, env, keepalive, pty, add-identity
- SOCKS4/4a/5 CONNECT handshake for DynamicForward
- parse modern client ssh_config keywords (strict)
- wire ProxyJump (-J) and ProxyCommand into the client binary
- ProxyCommand/ProxyJump keywords + ProcTransport
- add Transport abstraction over the byte stream (refactor)
- no_std format import + clippy manual-contains cleanup
- cargo fmt
- cover algorithm overrides, negotiation, and auth filtering
- server + auth + binaries: thread algorithm overrides end-to-end
- kexinit owned advert + client/server config algorithm keywords
- strict algorithm-list resolver + catalogues
- migrate to Rust edition 2024 (rust-version 1.88)
- portable post-fork env scrub + rustfmt the tree
- resolve PermitRootLogin root check at login time, not startup
- add PermitRootLogin policy (config + CLI)
- cache readdir chunks so no directory entries are dropped
- saturate exec exit status so it cannot alias the -1 sentinel
- reject unsolicited forwarded-tcpip opens in serve
- refuse server-renamed/extra files in single-file fetches
- sanitize server-supplied names before TTY output
- clear environment in PTY login shell child (FIX 5)
- gate every session type via PAM at root, before drop (FIX 1, FIX 2)
- bound deferred rekey packet queue (FIX 4)
- cap shell stdout backlog to stop authenticated memory DoS (FIX 3)
- zeroize cleartext password material on drop
- make pattern_match private to remove the negation footgun
- parse line-by-line so one bad UTF-8 byte can't empty the store
- encode hybrid K as SSH string (not mpint) for H and KDF
- remove Clone from stateful AEAD/CTR cipher states (nonce-reuse hardening)
- zeroize derived session keys and redact DirKeys
- zeroize HMAC session integrity keys on drop
- reset rekey byte counters & use epoch-relative seq baseline (rekey storm)
- reject pad_len > packet_length in cleartext decode (CRITICAL pre-auth DoS)
- bump no_std example to 0.0.5
- rewrite stale scaffolding doc to match the implemented crate

## [0.0.5](https://github.com/KarpelesLab/puressh/compare/v0.0.4...v0.0.5) - 2026-06-09

### Other

- macOS portable Match-exec test + Windows-clean FxpStatus gate
- add bytes-path variants for stat/lstat/setstat/symlink/readlink/realpath + update header
- add bytes-path variants for mkdir/rmdir/remove/rename
- add bytes_from_raw helper + open_file_bytes/opendir_bytes
- drop deprecated cstr_to_str
- migrate to with_cstr
- migrate to with_cstr
- migrate to with_cstr
- migrate to with_cstr
- add with_cstr scope-bounded helper
- implement ssh_config Include directive
- implement ssh_config Match blocks
- parse bracketed-IPv6 host arg
- accept bracketed-IPv6 lines
- add bracketed-IPv6 host:port helper
- cover the OpenSSH @openssh.com extension handlers
- implement OpenSSH @openssh.com extensions
- auto-upgrade ssh-rsa signer to rsa-sha2-{256,512} via server-sig-algs
- thread KexOutput mem::take through the MlKem768X25519 arms
- ZeroizeOnDrop on KexOutput; rewrite runner destructures via mem::take
- enable zeroize derive feature
- enable purecrypto mlkem feature
- implement mlkem768x25519-sha256 hybrid PQ KEX
- register mlkem768x25519-sha256 in algorithm tables
- replace two "checked above" unwraps with structurally panic-free forms
- prefer server-sig-algs when available
- route SSH_MSG_EXT_INFO at the legal slots
- send/accept SSH_MSG_EXT_INFO at the legal moments
- advertise + negotiate ext-info-{c,s} markers
- add ext-info wire format + tests
- ssh CLI: signal-safe termios restore for raw-mode guard
- Zeroize K_1, K_2, and Poly1305 OTK locals
- Zeroize raw DH/ECDH shared-secret scratch
- clamp pcssh_sftp_read copy to caller cap
- pcssh_sftp_free must wipe session even when mutex is poisoned
- zero `*out` up-front in new/from_bytes constructors

## [0.0.4](https://github.com/KarpelesLab/puressh/compare/v0.0.3...v0.0.4) - 2026-06-03

### Other

- bump purecrypto 0.2 → 0.6.1
- re-export DEFAULT_MAX_CHANNELS_PER_CONNECTION for intra-doc links
- close apply_attrs chmod TOCTOU with fchmodat AT_SYMLINK_NOFOLLOW
- reject relative .. symlink targets when jailed
- reject symlinked dirs in op_opendir/op_fstat when jailed
- cap max_handles per session (EMFILE DoS)
- default hide_jail_in_realpath to true (info-leak)
- cap incoming file size + use fchmod/fchmodat (no-follow)
- reject C0 control bytes in filenames (terminal injection)
- switch to linear-time iterative matcher (ReDoS)
- warn that -X currently equals -Y (no SECURITY-extension cookie)
- tighten pre-auth banner cap (lines + total bytes)
- split TOFU prompt; show loud mismatch banner with both fingerprints
- don't rotate stored host key under StrictHostKeyChecking=no
- close TOCTOU race on socket setup
- default-deny + add permit_localhost_only
- default-deny (was default-permit, multi-tenant bypass)
- cap per-channel env requests (count + total bytes)
- cap channels-per-connection (RFC 4254 §5.1 resource-shortage)
- unique tmp for passphrase rotation
- create ~/.ssh as 0o700
- reject malformed [host]:port instead of silent port-22 fallback
- unique tmp + O_EXCL on save (race + symlink-bait hardening)
- hard-error on sequence-number overflow (RFC 4253 §6.4)
- hard-error on invocation counter exhaustion (CVE-class nonce reuse)
- *(release-plz)* use RELEASE_PLZ_TOKEN PAT, drop manual binaries dispatch
- interactive shell with PTY, SIGWINCH, exit-status
- add OpenSSH ssh_config / sshd_config parser, wire into bins
- try ~/.ssh/id_* defaults and accept -v/-vv/-vvv

## [0.0.3](https://github.com/KarpelesLab/puressh/compare/v0.0.2...v0.0.3) - 2026-05-30

### Other

- gate mask_mode to cfg(unix) and fix 4 broken rustdoc intra-doc links
- Merge client + FFI + agent + zeroize security fixes
- Merge server + sshd security fixes
- Merge auth/hostkey/key/known_hosts security fixes
- Merge transport/KEX/compression security fixes
- gate loopback SFTP roundtrip test to cfg(unix)
- round-2 fixes — macOS SUN_LEN, Windows clippy, aarch64 cross binary

### Security

- *(agent)* replace libc unsafe with nix + MetadataExt in SSH_AUTH_SOCK validation
- *(sftp)* gate jail-prefix hiding in op_realpath behind opt-in
- rustfmt cleanup across channel/scp/sftp test+impl
- *(forwarding)* X11 single_connection, tcpip-forward allow filter, X11 cookie note
- *(scp)* O_NOFOLLOW recv, canonicalised base, reject '.' name
- *(sftp)* jail-aware symlink rejection, set_len cap, mode masking
- *(channel)* reject traffic on unconfirmed channels

## [0.0.2](https://github.com/KarpelesLab/puressh/compare/v0.0.1...v0.0.2) - 2026-05-30

### Other

- header sections for sftp + C examples driver
- pcssh_agent (unix only)
- pcssh_known_hosts + connect_known_hosts policy
- SharedClient extended to exec_stream/shell/open_direct_tcpip
- pcssh_sftp_* multi-handle SFTP surface
- split into module dir; PcSshClient backed by SharedClient
- SharedClient + OwnedChannelStream for concurrent channel sessions
- migrate zlib to compcol 0.4.2 (drops miniz_oxide)
- X11 forwarding: server display + client proxy + ssh -X/-Y
- agent forwarding: server socket + client proxy + ssh -A
- :serve: ServeContext + outbound direct-tcpip; wire ssh -L
- lib protocol + Client::scp_send/recv + sshd ExecStreamHandler + scp binary + shared bin/common.rs
- tcpip-forward end-to-end: server splice, Client::serve, ssh -R/-N
- server bind/unbind + Client::request_/cancel_tcpip_forward
- client-side open_direct_tcpip + loopback test
- server-side handler + ChannelStream::into_raw
- ssh-agent client + ssh binary auto-uses it
- known_hosts library + ssh TOFU + ssh-keygen -R/-F/-H
- Client SFTP wrapper + sftp binary
- connection-level priv drop, in-process SFTP subsystem
- Library SFTP v3: client + server protocol
- drop to target user (setgid+initgroups+setuid) before exec
- integrate PAM session management (default-on opt-out feature)
- interactive shells with fork-per-connection
- ignore .claude/ and untrack scheduled_tasks.lock
- skip fingerprint_matches_openssh_cli when probe binary isn't OpenSSH
- fix Windows clippy, rustdoc link, and no_std build
- add CI, crates.io, docs.rs, and MIT badges
- compression, GEX dispatch, re-key scheduler
- Full SSH stack: server, ssh-keygen, C ABI — three parallel agents
- Add ssh-keygen binary scaffold
- End-to-end interop with real OpenSSH: client, ssh binary, e2e test
