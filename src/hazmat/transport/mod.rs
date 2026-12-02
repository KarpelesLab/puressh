//! SSH transport layer — RFC 4253.
//!
//! Implements:
//!
//! - Version exchange (`SSH-2.0-…\r\n`)
//! - Binary Packet Protocol (packet length / padding / payload / MAC)
//! - Key exchange (`SSH_MSG_KEXINIT` + chosen KEX) and key re-exchange
//! - Negotiated symmetric crypto state for inbound and outbound streams

#[cfg(feature = "alloc")]
pub mod ext_info;
pub mod kex;
pub mod kexinit;
pub mod packet;
#[cfg(feature = "alloc")]
pub mod ping;
#[cfg(feature = "alloc")]
pub mod rekey;
pub mod runner;
pub mod version;

#[cfg(feature = "alloc")]
pub use ext_info::{
    EXT_INFO_CLIENT_MARKER, EXT_INFO_SERVER_MARKER, ExtInfo, SSH_MSG_EXT_INFO, is_ext_info_marker,
};
pub use kex::{GexSizes, KexAlgorithms, Negotiated, is_post_quantum_kex};
pub use kexinit::{KexAlgorithmsOwned, KexInit, NegotiatedOwned, SSH_MSG_KEXINIT, SSH_MSG_NEWKEYS};
pub use packet::{BLOCK_SIZE_DEFAULT, MAX_PACKET_LEN, Packet, PacketCodec, TrafficStats};
#[cfg(feature = "alloc")]
pub use ping::{SSH_MSG_PING, SSH_MSG_PONG, encode_ping, encode_pong, pong_for_ping};
#[cfg(feature = "alloc")]
pub use rekey::{RekeyPolicy, is_kex_msg, may_send_during_kex};
pub use runner::{DirKeys, GexGroupSelector, InstalledKeys, KexAdvance, KexRunner, Role};
pub use version::VersionExchange;
