//! `mlkem1024nistp384-sha384` — hybrid post-quantum key exchange combining
//! ML-KEM-1024 (FIPS 203) with ECDH on NIST P-384, hashed under SHA-384
//! (RFC 10042 §2.3.2).
//!
//! The CNSA 2.0 strength member of the RFC 10042 family: ML-KEM at its
//! highest parameter set, paired with the curve CNSA 1.0 required. OpenSSH
//! 10.6 does not implement it, so it only meets peers that follow the RFC
//! (and other puressh); everywhere else negotiation falls through to the
//! next hybrid in the list. The flow is that of [`super::mlkem768nistp256`]
//! with both halves widened:
//!
//! ```text
//!   client -> server: SSH_MSG_KEX_HYBRID_INIT (30)
//!     string  C_INIT = ek_pq (1568 B) || Q_C (97 B)   [= 1665 B]
//!
//!   server -> client: SSH_MSG_KEX_HYBRID_REPLY (31)
//!     string  K_S                 (host-key blob)
//!     string  S_REPLY = ct_pq (1568 B) || Q_S (97 B)  [= 1665 B]
//!     string  signature           (signature over the exchange hash H)
//! ```
//!
//! We send uncompressed SEC1 points (`0x04 || X || Y`); RFC 10042 permits
//! point compression, so a compressed 49-byte peer point is accepted too.
//! The shared secret is `K = SHA384(K_PQ || K_CL)` where `K_PQ` is the
//! 32-byte ML-KEM-1024 shared secret and `K_CL` the 48-byte big-endian
//! affine X-coordinate of the P-384 agreement. `K` is encoded as an SSH
//! `string` (not an `mpint`) in both `H` and the RFC 4253 §7.2 KDF.
//!
//! A bad ML-KEM ciphertext never errors (implicit rejection) and only shows
//! up as a host-key signature failure; a P-384 point off the curve is
//! refused as a format error before any secret is derived.

use alloc::vec::Vec;

use purecrypto::ec::boxed::{BoxedEcdhPrivateKey, BoxedEcdsaPublicKey};
use purecrypto::ec::curves::CurveId;
use purecrypto::hash::{Digest, Sha384};
use purecrypto::mlkem::{
    MlKem1024Ciphertext, MlKem1024DecapsKey, MlKem1024EncapsKey, SHARED_SECRET_BYTES,
};
use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto::zeroize::Zeroizing;

use super::Kex;
use super::common::{
    KexContext, KexInitOut, KexOutput, SSH_MSG_KEX_ECDH_INIT, SSH_MSG_KEX_ECDH_REPLY,
};
use super::hash::ExchangeHash;
use crate::error::{Error, Result};
use crate::format::Reader;
use crate::hostkey::HostKeyVerify;

/// Marker type implementing the `mlkem1024nistp384-sha384` KEX.
pub struct MlKem1024Nistp384Sha384;

impl Kex for MlKem1024Nistp384Sha384 {
    const NAME: &'static str = "mlkem1024nistp384-sha384";
    const HASH_LEN: usize = 48;
}

/// Byte length of the ML-KEM-1024 encapsulation key on the wire.
const EK_PQ_LEN: usize = MlKem1024DecapsKey::ENCAPS_KEY_BYTES; // 1568
/// Byte length of an ML-KEM-1024 ciphertext on the wire.
const CT_PQ_LEN: usize = MlKem1024DecapsKey::CIPHERTEXT_BYTES; // 1568
/// Byte length of a P-384 field element.
const P384_FIELD: usize = 48;
/// Byte length of an uncompressed P-384 point (`0x04 || X || Y`).
const P384_POINT_LEN: usize = 1 + 2 * P384_FIELD;
/// Byte length of a compressed P-384 point (`0x02/0x03 || X`).
const P384_COMPRESSED_LEN: usize = 1 + P384_FIELD;
/// Byte length of the `C_INIT = ek_pq || Q_C` we send (1568 + 97).
const C_INIT_LEN: usize = EK_PQ_LEN + P384_POINT_LEN;
/// Byte length of the `S_REPLY = ct_pq || Q_S` we send (1568 + 97).
const S_REPLY_LEN: usize = CT_PQ_LEN + P384_POINT_LEN;
/// SHA-384 output length (`K` and `H`).
const DIGEST_LEN: usize = 48;

impl MlKem1024Nistp384Sha384 {
    /// Algorithm name (`mlkem1024nistp384-sha384`).
    pub const NAME: &'static str = <Self as Kex>::NAME;
    /// Exchange-hash output length (SHA-384 = 48 bytes).
    pub const HASH_LEN: usize = <Self as Kex>::HASH_LEN;
    /// `C_INIT` length on the wire, as we send it (uncompressed point).
    pub const C_INIT_LEN: usize = C_INIT_LEN;
    /// `S_REPLY` length on the wire, as we send it (uncompressed point).
    pub const S_REPLY_LEN: usize = S_REPLY_LEN;
}

/// Client-side state retained between `client_init` and `client_finish`.
pub struct ClientState {
    /// P-384 ephemeral secret matching the point embedded in `c_init`.
    ec_secret: BoxedEcdhPrivateKey,
    /// ML-KEM-1024 decapsulation key matching the EK embedded in `c_init`.
    pq_secret: MlKem1024DecapsKey,
    /// The exact 1665-byte `C_INIT` blob sent on the wire.
    c_init: Vec<u8>,
}

/// Server-side output of [`MlKem1024Nistp384Sha384::server_reply`]: the wire
/// payload to send and the already-computed `(K, H)` pair.
pub struct ServerReplyOut {
    /// `SSH_MSG_KEX_HYBRID_REPLY` payload (message-type byte included).
    pub payload: Vec<u8>,
    /// The shared secret + exchange hash, ready for the KDF.
    pub kex: KexOutput,
}

/// Whether `len` is the length of a hybrid blob made of `pq_len` bytes of
/// ML-KEM material and a P-384 point, compressed or not.
fn hybrid_len_ok(len: usize, pq_len: usize) -> bool {
    len == pq_len + P384_POINT_LEN || len == pq_len + P384_COMPRESSED_LEN
}

/// `SHA384(K_PQ || K_CL)`, wrapped in `Zeroizing`.
fn combine_secrets(k_pq: &[u8; SHARED_SECRET_BYTES], k_cl: &[u8]) -> Zeroizing<[u8; DIGEST_LEN]> {
    let mut h = Sha384::new();
    h.update(k_pq);
    h.update(k_cl);
    let digest = h.finalize();
    let mut out = Zeroizing::new([0u8; DIGEST_LEN]);
    out.copy_from_slice(digest.as_ref());
    out
}

/// Encode the 48-byte hybrid shared secret `K` as an SSH `string`.
fn k_string_bytes(k: &[u8; DIGEST_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + DIGEST_LEN);
    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
    out.extend_from_slice(k);
    out
}

/// The raw P-384 agreement of `secret` with the SEC1 point `peer` (validated
/// on the curve), as a 48-byte X-coordinate.
fn p384_agree(secret: &BoxedEcdhPrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let peer = BoxedEcdsaPublicKey::from_sec1(CurveId::P384, peer)
        .map_err(|_| Error::Format("invalid hybrid ECDH point"))?;
    let k = Zeroizing::new(
        secret
            .diffie_hellman(&peer)
            .map_err(|_| Error::Crypto("hybrid KEX agreement failed"))?,
    );
    if k.len() != P384_FIELD {
        return Err(Error::Crypto("hybrid KEX agreement failed"));
    }
    Ok(k)
}

/// The exchange hash over the transcript, `K` `string`-encoded.
fn exchange_hash(
    ctx: &KexContext<'_>,
    k_s: &[u8],
    c_init: &[u8],
    s_reply: &[u8],
    k: &[u8; DIGEST_LEN],
) -> Vec<u8> {
    let mut eh = ExchangeHash::<Sha384>::new();
    eh.write_string(ctx.v_c);
    eh.write_string(ctx.v_s);
    eh.write_string(ctx.i_c);
    eh.write_string(ctx.i_s);
    eh.write_string(k_s);
    eh.write_string(c_init);
    eh.write_string(s_reply);
    eh.write_string(k);
    eh.finalize()
}

/// Build the client state and `SSH_MSG_KEX_HYBRID_INIT` from given keys.
fn client_init_with(
    pq_secret: MlKem1024DecapsKey,
    pq_public: &MlKem1024EncapsKey,
    ec_secret: BoxedEcdhPrivateKey,
) -> (ClientState, KexInitOut) {
    let mut c_init = Vec::with_capacity(C_INIT_LEN);
    c_init.extend_from_slice(&pq_public.to_bytes());
    c_init.extend_from_slice(&ec_secret.public_key().to_sec1());
    debug_assert_eq!(c_init.len(), C_INIT_LEN);

    let mut payload = Vec::with_capacity(1 + 4 + C_INIT_LEN);
    payload.push(SSH_MSG_KEX_ECDH_INIT);
    payload.extend_from_slice(&(C_INIT_LEN as u32).to_be_bytes());
    payload.extend_from_slice(&c_init);

    (
        ClientState {
            ec_secret,
            pq_secret,
            c_init,
        },
        KexInitOut { payload },
    )
}

/// The server half, with its P-384 ephemeral and the ML-KEM encapsulation
/// supplied (randomly in [`MlKem1024Nistp384Sha384::server_reply`], fixed in
/// the known-answer test).
fn server_reply_with<S, E>(
    ec_secret: BoxedEcdhPrivateKey,
    encapsulate: E,
    init_payload: &[u8],
    host_key: &S,
    ctx: &KexContext<'_>,
) -> Result<ServerReplyOut>
where
    S: crate::hostkey::HostKey + ?Sized,
    E: FnOnce(&MlKem1024EncapsKey) -> (MlKem1024Ciphertext, [u8; SHARED_SECRET_BYTES]),
{
    let mut r = Reader::new(init_payload);
    let msg = r.read_u8()?;
    if msg != SSH_MSG_KEX_ECDH_INIT {
        return Err(Error::Protocol("expected SSH_MSG_KEX_HYBRID_INIT"));
    }
    let c_init = r.read_string()?;
    if !hybrid_len_ok(c_init.len(), EK_PQ_LEN) {
        return Err(Error::Format("hybrid C_INIT wrong length"));
    }
    let (ek_bytes, q_c) = c_init.split_at(EK_PQ_LEN);
    let mut ek_arr = [0u8; EK_PQ_LEN];
    ek_arr.copy_from_slice(ek_bytes);
    // FIPS 203 §7.2 EK validation (RFC 10042 §2.1 MUST).
    let ek = MlKem1024EncapsKey::from_bytes_validated(ek_arr)
        .map_err(|_| Error::Crypto("hybrid KEX agreement failed"))?;

    // The P-384 half first: a bad client point fails before encapsulating.
    let k_cl = p384_agree(&ec_secret, q_c)?;
    let (ct, k_pq) = encapsulate(&ek);
    let k_pq = Zeroizing::new(k_pq);
    let k_combined = combine_secrets(&k_pq, &k_cl);

    let mut s_reply = Vec::with_capacity(S_REPLY_LEN);
    s_reply.extend_from_slice(&ct.to_bytes());
    s_reply.extend_from_slice(&ec_secret.public_key().to_sec1());
    debug_assert_eq!(s_reply.len(), S_REPLY_LEN);

    let k_s = host_key.public_blob();
    let h = exchange_hash(ctx, &k_s, c_init, &s_reply, &k_combined);
    let sig = host_key.sign(&h)?;

    let mut payload = Vec::with_capacity(1 + 4 + k_s.len() + 4 + s_reply.len() + 4 + sig.len());
    payload.push(SSH_MSG_KEX_ECDH_REPLY);
    payload.extend_from_slice(&(k_s.len() as u32).to_be_bytes());
    payload.extend_from_slice(&k_s);
    payload.extend_from_slice(&(s_reply.len() as u32).to_be_bytes());
    payload.extend_from_slice(&s_reply);
    payload.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    payload.extend_from_slice(&sig);

    let k = k_string_bytes(&k_combined);
    Ok(ServerReplyOut {
        payload,
        kex: KexOutput { k, h },
    })
}

impl MlKem1024Nistp384Sha384 {
    /// Generate the client's ephemerals (P-384 + ML-KEM-1024) and produce
    /// the `SSH_MSG_KEX_HYBRID_INIT` payload.
    pub fn client_init<R: RngCore + CryptoRng>(rng: &mut R) -> (ClientState, KexInitOut) {
        let ec_secret = BoxedEcdhPrivateKey::generate(CurveId::P384, rng);
        let (pq_secret, pq_public) = MlKem1024DecapsKey::generate(rng);
        client_init_with(pq_secret, &pq_public, ec_secret)
    }

    /// Parse a client `SSH_MSG_KEX_HYBRID_INIT`, encapsulate to its ML-KEM
    /// key and agree with its P-384 point using fresh server ephemerals,
    /// sign the exchange hash with the host key, and assemble the
    /// `SSH_MSG_KEX_HYBRID_REPLY` payload.
    pub fn server_reply<R, S>(
        rng: &mut R,
        init_payload: &[u8],
        host_key: &S,
        ctx: &KexContext<'_>,
    ) -> Result<ServerReplyOut>
    where
        R: RngCore + CryptoRng,
        S: crate::hostkey::HostKey + ?Sized,
    {
        let ec_secret = BoxedEcdhPrivateKey::generate(CurveId::P384, rng);
        server_reply_with(
            ec_secret,
            |ek| ek.encapsulate(rng),
            init_payload,
            host_key,
            ctx,
        )
    }

    /// Parse the server's `SSH_MSG_KEX_HYBRID_REPLY`, decapsulate the ML-KEM
    /// ciphertext, agree with the server's P-384 point, verify the host-key
    /// signature on `H`, and return `(K, H)`.
    pub fn client_finish(
        state: ClientState,
        reply_payload: &[u8],
        verifier: &dyn HostKeyVerify,
        ctx: &KexContext<'_>,
    ) -> Result<KexOutput> {
        let mut r = Reader::new(reply_payload);
        let msg = r.read_u8()?;
        if msg != SSH_MSG_KEX_ECDH_REPLY {
            return Err(Error::Protocol("expected SSH_MSG_KEX_HYBRID_REPLY"));
        }
        let k_s = r.read_string()?;
        let s_reply = r.read_string()?;
        if !hybrid_len_ok(s_reply.len(), CT_PQ_LEN) {
            return Err(Error::Format("hybrid S_REPLY wrong length"));
        }
        let sig = r.read_string()?;

        let (ct_bytes, q_s) = s_reply.split_at(CT_PQ_LEN);
        let k_cl = p384_agree(&state.ec_secret, q_s)?;
        let mut ct_arr = [0u8; CT_PQ_LEN];
        ct_arr.copy_from_slice(ct_bytes);
        // Implicit rejection: a bad ciphertext yields a pseudo-random K_PQ
        // and so a signature failure below.
        let k_pq = Zeroizing::new(
            state
                .pq_secret
                .decapsulate(&MlKem1024Ciphertext::from_bytes(ct_arr)),
        );
        let k_combined = combine_secrets(&k_pq, &k_cl);

        let h = exchange_hash(ctx, k_s, &state.c_init, s_reply, &k_combined);
        verifier.verify(&h, sig)?;

        let k = k_string_bytes(&k_combined);
        Ok(KexOutput { k, h })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostkey::{Ed25519HostKey, HostKey};
    use purecrypto::hash::Sha256;
    use purecrypto::rng::HmacDrbg;

    const V_C: &[u8] = b"SSH-2.0-OpenSSH_10.6";
    const V_S: &[u8] = b"SSH-2.0-puressh_test";
    const I_C: &[u8] = &[0x14, 0x11, 0x22, 0x33];
    const I_S: &[u8] = &[0x14, 0x44, 0x55, 0x66];

    fn ctx() -> KexContext<'static> {
        KexContext {
            v_c: V_C,
            v_s: V_S,
            i_c: I_C,
            i_s: I_S,
        }
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(Sha256::digest(data).as_ref());
        out
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn algorithm_constants() {
        assert_eq!(MlKem1024Nistp384Sha384::NAME, "mlkem1024nistp384-sha384");
        assert_eq!(MlKem1024Nistp384Sha384::HASH_LEN, 48);
        assert_eq!(MlKem1024Nistp384Sha384::C_INIT_LEN, 1665);
        assert_eq!(MlKem1024Nistp384Sha384::S_REPLY_LEN, 1665);
    }

    #[test]
    fn round_trip_shared_secret_matches() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-p384-roundtrip", b"nonce", &[]);
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let server_hk = Ed25519HostKey::from_seed(seed);
        let verifier = Ed25519HostKey::from_public(server_hk.public_bytes());

        let (state, init) = MlKem1024Nistp384Sha384::client_init(&mut rng);
        assert_eq!(init.payload.len(), 1 + 4 + C_INIT_LEN);
        assert_eq!(init.payload[5 + EK_PQ_LEN], 0x04, "uncompressed Q_C");
        let reply =
            MlKem1024Nistp384Sha384::server_reply(&mut rng, &init.payload, &server_hk, &ctx())
                .expect("server_reply");
        let client =
            MlKem1024Nistp384Sha384::client_finish(state, &reply.payload, &verifier, &ctx())
                .expect("client_finish");
        assert_eq!(client.k, reply.kex.k);
        assert_eq!(client.h, reply.kex.h);
        assert_eq!(client.h.len(), 48);
        // `string`-framed K: 4-byte length 48, then the digest.
        assert_eq!(client.k.len(), 4 + 48);
        assert_eq!(&client.k[..4], &48u32.to_be_bytes());
    }

    /// Fixed inputs, with `K` and `H` checked against values computed
    /// independently (Python `cryptography` 50 on OpenSSL 3.5.7: ML-KEM-1024
    /// key generation from the `d || z` seed and decapsulation of the
    /// ciphertext below, P-384 ECDH of the client scalar with `Q_S`, then
    /// `SHA384(K_PQ || K_CL)` and the SHA-384 exchange hash).
    #[test]
    fn known_answer() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];
        let client_scalar = [0x44u8; 48];
        let server_scalar = [0x55u8; 48];
        let host_key = Ed25519HostKey::from_seed([0x66u8; 32]);
        let verifier = Ed25519HostKey::from_public(host_key.public_bytes());

        let (pq_secret, pq_public) = MlKem1024DecapsKey::from_seeds(&d, &z);
        let ec_client = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &client_scalar).unwrap();
        let (state, init) = client_init_with(pq_secret, &pq_public, ec_client);
        let ec_server = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &server_scalar).unwrap();
        let reply = server_reply_with(
            ec_server,
            |ek| ek.encapsulate_deterministic(&m),
            &init.payload,
            &host_key,
            &ctx(),
        )
        .expect("server_reply");
        let client =
            MlKem1024Nistp384Sha384::client_finish(state, &reply.payload, &verifier, &ctx())
                .expect("client_finish");

        assert_eq!(
            sha256(&init.payload[5..]).to_vec(),
            hex("373f50ceb453c75e53d22099f6c3fb18b738251d2541271b51c6c9437b1dcdbc"),
            "C_INIT"
        );
        let mut r = Reader::new(&reply.payload[1..]);
        let _k_s = r.read_string().unwrap();
        let s_reply = r.read_string().unwrap();
        assert_eq!(
            s_reply[CT_PQ_LEN..].to_vec(),
            hex(concat!(
                "04ef4e3cf6f1fe2a29b3e8dfd923b65d41951e365281ef009a3205003216099f6ee44ea4203b4537374c215b5aa308531",
                "6d72dc820ab3ff89ccd26e93e207f4feb09abdc580bb9e74f0c892694f6b928d55ef7e6e9270c4a55dad08ddf68b26f4d"
            )),
            "Q_S"
        );
        assert_eq!(
            sha256(s_reply).to_vec(),
            hex("783ae73ca5bf5758489fce2486f8a5fa16ae4b4c06bc0f7bcec4749068c40742"),
            "S_REPLY"
        );
        assert_eq!(
            client.k[4..].to_vec(),
            hex(concat!(
                "d9006edf2db27a00cf643035f141c3e2428e2b25314ac545",
                "61dbf930fbe6829b89c038bcb6bafc4fb41e8dd048f12371"
            )),
            "K"
        );
        assert_eq!(
            client.h,
            hex(concat!(
                "1f72a7b186d0b5f9569c26c7ea9e275c625bf17e8182be43",
                "634824710ca99e8f6fb0bcdbe211bcbf70f3c73a0bbbf17e"
            )),
            "H"
        );
        assert_eq!(reply.kex.k, client.k);
        assert_eq!(reply.kex.h, client.h);
    }

    /// RFC 10042 allows point compression: a client sending a compressed
    /// P-384 point gets the same `K` as with the uncompressed one.
    #[test]
    fn compressed_client_point_accepted() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-p384-compressed", b"nonce", &[]);
        let host_key = Ed25519HostKey::from_seed([9u8; 32]);
        let verifier = Ed25519HostKey::from_public(host_key.public_bytes());
        let (pq_secret, pq_public) = MlKem1024DecapsKey::generate(&mut rng);
        let ec = BoxedEcdhPrivateKey::generate(CurveId::P384, &mut rng);
        let point = ec.public_key().to_sec1();
        let (mut state, _) = client_init_with(pq_secret, &pq_public, ec);
        // Rewrite C_INIT with the compressed point, as such a client would.
        let mut c_init = pq_public.to_bytes().to_vec();
        c_init.push(0x02 | (point[point.len() - 1] & 1));
        c_init.extend_from_slice(&point[1..1 + P384_FIELD]);
        let mut payload = alloc::vec![SSH_MSG_KEX_ECDH_INIT];
        payload.extend_from_slice(&(c_init.len() as u32).to_be_bytes());
        payload.extend_from_slice(&c_init);
        state.c_init = c_init;

        let reply = MlKem1024Nistp384Sha384::server_reply(&mut rng, &payload, &host_key, &ctx())
            .expect("server_reply");
        let client =
            MlKem1024Nistp384Sha384::client_finish(state, &reply.payload, &verifier, &ctx())
                .expect("client_finish");
        assert_eq!(client.k, reply.kex.k);
        assert_eq!(client.h, reply.kex.h);
    }

    #[test]
    fn wrong_lengths_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-p384-bad", b"nonce", &[]);
        let host_key = Ed25519HostKey::from_seed([7u8; 32]);
        let verifier = Ed25519HostKey::from_public(host_key.public_bytes());

        let mut bad = alloc::vec![SSH_MSG_KEX_ECDH_INIT];
        bad.extend_from_slice(&100u32.to_be_bytes());
        bad.extend_from_slice(&[0u8; 100]);
        assert!(matches!(
            MlKem1024Nistp384Sha384::server_reply(&mut rng, &bad, &host_key, &ctx()).map(|_| ()),
            Err(Error::Format("hybrid C_INIT wrong length"))
        ));

        let (state, _init) = MlKem1024Nistp384Sha384::client_init(&mut rng);
        let k_s = host_key.public_blob();
        let mut reply = alloc::vec![SSH_MSG_KEX_ECDH_REPLY];
        for field in [&k_s[..], &[0u8; 200][..], &[0u8; 64][..]] {
            reply.extend_from_slice(&(field.len() as u32).to_be_bytes());
            reply.extend_from_slice(field);
        }
        assert!(matches!(
            MlKem1024Nistp384Sha384::client_finish(state, &reply, &verifier, &ctx()).map(|_| ()),
            Err(Error::Format("hybrid S_REPLY wrong length"))
        ));
    }

    #[test]
    fn point_off_curve_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-p384-off", b"nonce", &[]);
        let host_key = Ed25519HostKey::from_seed([8u8; 32]);
        let (_state, mut init) = MlKem1024Nistp384Sha384::client_init(&mut rng);
        // Flip a bit of Q_C's Y coordinate: no longer on P-384.
        let last = init.payload.len() - 1;
        init.payload[last] ^= 1;
        assert!(matches!(
            MlKem1024Nistp384Sha384::server_reply(&mut rng, &init.payload, &host_key, &ctx())
                .map(|_| ()),
            Err(Error::Format("invalid hybrid ECDH point"))
        ));
        // A compressed tag on an uncompressed-length point is refused.
        let (_state, mut init) = MlKem1024Nistp384Sha384::client_init(&mut rng);
        init.payload[5 + EK_PQ_LEN] = 0x02;
        assert!(
            MlKem1024Nistp384Sha384::server_reply(&mut rng, &init.payload, &host_key, &ctx())
                .is_err()
        );
    }
}
