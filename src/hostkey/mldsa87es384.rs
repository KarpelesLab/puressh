//! `ssh-mldsa87-es384` — composite post-quantum signature: ML-DSA-87
//! (FIPS 204) and ECDSA on NIST P-384 over the same message, both of which
//! must verify (draft-sun-ssh-composite-sigs-03, following the IETF LAMPS
//! composite signatures' `COMPSIG-MLDSA87-ECDSA-P384-SHA512`).
//!
//! The CNSA 2.0 level member of the family `ssh-mldsa44-ed25519` belongs to:
//! ML-DSA at its highest parameter set, kept company by a classical
//! signature on a curve above 256 bits, so a key stays sound if either
//! the lattice or the elliptic-curve assumption falls. No other SSH
//! implementation ships it yet.
//!
//! ```text
//! public key:  string "ssh-mldsa87-es384"
//!              string ML-DSA-87 public key (2592 B) || P-384 SEC1 point
//! signature:   string "ssh-mldsa87-es384"
//!              string ML-DSA-87 signature (4627 B) || mpint r || mpint s
//! private key: ML-DSA-87 seed (32 B) || P-384 scalar (48 B)
//! ```
//!
//! Both components sign `M' = "CompositeAlgorithmSignatures2025" || label ||
//! u8(0) || SHA512(message)`; ML-DSA additionally takes the label as its
//! context string, ECDSA hashes `M'` with SHA-384. The draft leaves the ECDSA
//! signature's encoding open (its §6 points at RFC 5656 §3.1.2, its §3.2 at
//! a fixed-length one): this follows §6, the `ecdsa_signature_blob` of
//! `ecdsa-sha2-nistp384` without its outer framing. We write the public
//! point uncompressed and also read a compressed one, as the draft allows.

use alloc::vec::Vec;

use purecrypto::bignum::BoxedUint;
use purecrypto::ec::{BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId};
use purecrypto::hash::Sha384;
use purecrypto::mldsa::{MlDsa87PrivateKey, MlDsa87PublicKey};
use purecrypto::rng::{CryptoRng, RngCore};
use purecrypto::zeroize::Zeroizing;

use super::mldsa::composite_m_prime;
use super::{HostKey, HostKeyAlgorithm, HostKeyVerify};
use crate::error::{Error, Result};
use crate::format::{Reader, Writer, read_mpint, write_mpint};

/// Marker for the `ssh-mldsa87-es384` algorithm.
pub struct SshMlDsa87Es384;

impl HostKeyAlgorithm for SshMlDsa87Es384 {
    const NAME: &'static str = "ssh-mldsa87-es384";
}

/// ML-DSA-87 public key length.
const MLDSA_PK: usize = 2592;
/// ML-DSA-87 signature length.
const MLDSA_SIG: usize = 4627;
/// P-384 field / scalar length.
const P384_LEN: usize = 48;
/// Uncompressed P-384 point length (`0x04 || X || Y`).
const P384_POINT: usize = 1 + 2 * P384_LEN;
/// Composite public key length as we write it (ML-DSA-87 || uncompressed
/// P-384 point).
pub const PUBLIC_KEY_BYTES: usize = MLDSA_PK + P384_POINT;
/// Composite private key length (ML-DSA seed || P-384 scalar).
pub const PRIVATE_KEY_BYTES: usize = 32 + P384_LEN;

const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// Split a private key into its ML-DSA-87 signing key and P-384 key.
fn split_private(
    private: &[u8; PRIVATE_KEY_BYTES],
) -> Result<(MlDsa87PrivateKey, BoxedEcdsaPrivateKey)> {
    let mut mldsa_seed = Zeroizing::new([0u8; 32]);
    mldsa_seed.copy_from_slice(&private[..32]);
    let (mldsa_sk, _) = MlDsa87PrivateKey::from_seed(&mldsa_seed);
    let ec = BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &private[32..])
        .map_err(|_| Error::Crypto("mldsa87-es384: invalid P-384 scalar"))?;
    Ok((mldsa_sk, ec))
}

/// The composite public key for a private key, or an error if its P-384
/// scalar is out of range.
pub fn public_from_private(private: &[u8; PRIVATE_KEY_BYTES]) -> Result<Vec<u8>> {
    let mut mldsa_seed = Zeroizing::new([0u8; 32]);
    mldsa_seed.copy_from_slice(&private[..32]);
    let (_, mldsa_pk) = MlDsa87PrivateKey::from_seed(&mldsa_seed);
    let ec = BoxedEcdsaPrivateKey::from_bytes(CurveId::P384, &private[32..])
        .map_err(|_| Error::Crypto("mldsa87-es384: invalid P-384 scalar"))?;
    let mut pk = Vec::with_capacity(PUBLIC_KEY_BYTES);
    pk.extend_from_slice(mldsa_pk.to_bytes());
    pk.extend_from_slice(&ec.public_key().to_sec1());
    Ok(pk)
}

/// A fresh private key: a random ML-DSA-87 seed and P-384 scalar.
pub fn generate_private<R: RngCore + CryptoRng>(rng: &mut R) -> Zeroizing<[u8; PRIVATE_KEY_BYTES]> {
    let mut private = Zeroizing::new([0u8; PRIVATE_KEY_BYTES]);
    rng.fill_bytes(&mut private[..32]);
    let ec = BoxedEcdsaPrivateKey::generate(CurveId::P384, rng);
    private[32..].copy_from_slice(&ec.to_bytes());
    private
}

/// An unsigned mpint (RFC 4251 §5) as a `BoxedUint`, refusing a negative one.
fn mpint_to_uint(bytes: &[u8]) -> Result<BoxedUint> {
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(Error::Format("mldsa87-es384: negative mpint in signature"));
    }
    Ok(BoxedUint::from_be_bytes(bytes))
}

/// An `ssh-mldsa87-es384` key: a verifier, and a signer when built from
/// the private key.
pub struct MlDsa87Es384HostKey {
    private: Option<Zeroizing<[u8; PRIVATE_KEY_BYTES]>>,
    /// The composite public key as found (or built): ML-DSA-87 || point.
    public: Vec<u8>,
}

impl MlDsa87Es384HostKey {
    /// A signing key from its private part (ML-DSA seed || P-384 scalar).
    pub fn from_private(private: [u8; PRIVATE_KEY_BYTES]) -> Result<Self> {
        let public = public_from_private(&private)?;
        Ok(MlDsa87Es384HostKey {
            private: Some(Zeroizing::new(private)),
            public,
        })
    }

    /// A verify-only key from the raw composite public key. The P-384
    /// point may be compressed or not; it must lie on the curve.
    pub fn from_public(raw: &[u8]) -> Result<Self> {
        if raw.len() != MLDSA_PK + P384_POINT && raw.len() != MLDSA_PK + 1 + P384_LEN {
            return Err(Error::Format("mldsa87-es384: public key length"));
        }
        MlDsa87PublicKey::from_bytes(&raw[..MLDSA_PK])
            .map_err(|_| Error::Format("mldsa87-es384: invalid ML-DSA-87 key"))?;
        BoxedEcdsaPublicKey::from_sec1(CurveId::P384, &raw[MLDSA_PK..])
            .map_err(|_| Error::Format("mldsa87-es384: invalid P-384 point"))?;
        Ok(MlDsa87Es384HostKey {
            private: None,
            public: raw.to_vec(),
        })
    }

    /// The raw composite public key.
    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    /// The raw composite signature over `msg`.
    fn sign_raw(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let private = self
            .private
            .as_ref()
            .ok_or(Error::Crypto("mldsa87-es384: no private key"))?;
        let (mldsa_sk, ec) = split_private(private)?;
        let m = composite_m_prime(LABEL, msg);
        #[cfg(feature = "std")]
        let mldsa_sig = mldsa_sk.sign(&mut purecrypto::rng::OsRng, &m, LABEL);
        #[cfg(not(feature = "std"))]
        let mldsa_sig = mldsa_sk.sign_deterministic(&m, LABEL);
        let mldsa_sig = mldsa_sig.map_err(|_| Error::Crypto("mldsa87-es384: sign"))?;
        let ec_sig = ec
            .sign::<Sha384>(&m)
            .map_err(|_| Error::Crypto("mldsa87-es384: sign"))?;
        let mut w = Writer::with_capacity(MLDSA_SIG + 2 * (4 + 1 + P384_LEN));
        w.write_raw(&mldsa_sig);
        write_mpint(&mut w, &ec_sig.r_bytes(CurveId::P384));
        write_mpint(&mut w, &ec_sig.s_bytes(CurveId::P384));
        Ok(w.into_vec())
    }

    /// Whether `sig` (raw composite) is valid over `msg`: both halves must be.
    fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() <= MLDSA_SIG {
            return false;
        }
        let (mldsa_sig, ec_sig) = sig.split_at(MLDSA_SIG);
        let mut r = Reader::new(ec_sig);
        let (Ok(r_raw), Ok(s_raw)) = (read_mpint(&mut r), read_mpint(&mut r)) else {
            return false;
        };
        if !r.is_empty() {
            return false;
        }
        let (Ok(r_uint), Ok(s_uint)) = (mpint_to_uint(r_raw), mpint_to_uint(s_raw)) else {
            return false;
        };
        let Ok(mldsa_pk) = MlDsa87PublicKey::from_bytes(&self.public[..MLDSA_PK]) else {
            return false;
        };
        let Ok(ec_pk) = BoxedEcdsaPublicKey::from_sec1(CurveId::P384, &self.public[MLDSA_PK..])
        else {
            return false;
        };
        let m = composite_m_prime(LABEL, msg);
        let mldsa_ok = mldsa_pk.verify(mldsa_sig, &m, LABEL);
        let ec_ok = ec_pk
            .verify::<Sha384>(&m, &BoxedEcdsaSignature::from_components(r_uint, s_uint))
            .is_ok();
        mldsa_ok & ec_ok
    }
}

impl HostKey for MlDsa87Es384HostKey {
    fn algorithm(&self) -> &'static str {
        SshMlDsa87Es384::NAME
    }

    fn public_blob(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4 + 17 + 4 + self.public.len());
        w.write_string(SshMlDsa87Es384::NAME.as_bytes());
        w.write_string(&self.public);
        w.into_vec()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let sig = self.sign_raw(msg)?;
        let mut w = Writer::with_capacity(4 + 17 + 4 + sig.len());
        w.write_string(SshMlDsa87Es384::NAME.as_bytes());
        w.write_string(&sig);
        Ok(w.into_vec())
    }
}

impl HostKeyVerify for MlDsa87Es384HostKey {
    fn algorithm(&self) -> &'static str {
        SshMlDsa87Es384::NAME
    }

    fn verify(&self, msg: &[u8], sig_blob: &[u8]) -> Result<()> {
        let mut r = Reader::new(sig_blob);
        if r.read_string()? != SshMlDsa87Es384::NAME.as_bytes() {
            return Err(Error::Format("mldsa87-es384: signature algorithm mismatch"));
        }
        let sig = r.read_string()?;
        if !r.is_empty() {
            return Err(Error::Format("mldsa87-es384: signature trailing data"));
        }
        if self.verify_raw(msg, sig) {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    fn from_public_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader::new(blob);
        if r.read_string()? != SshMlDsa87Es384::NAME.as_bytes() {
            return Err(Error::Format("mldsa87-es384: public key type mismatch"));
        }
        let raw = r.read_string()?;
        if !r.is_empty() {
            return Err(Error::Format("mldsa87-es384: public key trailing data"));
        }
        Self::from_public(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use purecrypto::hash::Sha256;
    use purecrypto::rng::HmacDrbg;

    fn key() -> MlDsa87Es384HostKey {
        let mut rng = HmacDrbg::<Sha256>::new(b"mldsa87-es384", b"nonce", &[]);
        MlDsa87Es384HostKey::from_private(*generate_private(&mut rng)).unwrap()
    }

    #[test]
    fn sign_verify_roundtrip() {
        let k = key();
        assert_eq!(k.public_bytes().len(), PUBLIC_KEY_BYTES);
        let sig = k.sign(b"hello").unwrap();
        let v = MlDsa87Es384HostKey::from_public_blob(&k.public_blob()).unwrap();
        v.verify(b"hello", &sig).unwrap();
        assert!(v.verify(b"hellO", &sig).is_err());
    }

    #[test]
    fn either_half_alone_is_not_enough() {
        let k = key();
        let sig = k.sign(b"hello").unwrap();
        // The ECDSA half: flip the last byte of `s`.
        let mut bad = sig.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(k.verify(b"hello", &bad).is_err());
        // The ML-DSA half.
        let mut bad = sig.clone();
        bad[4 + 17 + 4 + 40] ^= 1;
        assert!(k.verify(b"hello", &bad).is_err());
        // An ECDSA signature lifted from a plain P-384 key over the same
        // M' does not stand in for the composite: truncated is refused.
        let mut short = Reader::new(&sig);
        short.read_string().unwrap();
        let raw = short.read_string().unwrap();
        assert!(!k.verify_raw(b"hello", &raw[..MLDSA_SIG]));
    }

    /// Each component checked on its own, against the composite message:
    /// ML-DSA-87 with the label as context, ECDSA-P384 with SHA-384.
    #[test]
    fn components_sign_composite_message() {
        let k = key();
        let sig = k.sign(b"msg").unwrap();
        let mut r = Reader::new(&sig);
        r.read_string().unwrap();
        let raw = r.read_string().unwrap();
        let m = composite_m_prime(LABEL, b"msg");
        assert!(
            m.starts_with(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\0")
        );
        let pk = MlDsa87PublicKey::from_bytes(&k.public_bytes()[..MLDSA_PK]).unwrap();
        assert!(pk.verify(&raw[..MLDSA_SIG], &m, LABEL));
        assert!(!pk.verify(&raw[..MLDSA_SIG], &m, b""));
        let mut er = Reader::new(&raw[MLDSA_SIG..]);
        let rr = mpint_to_uint(read_mpint(&mut er).unwrap()).unwrap();
        let ss = mpint_to_uint(read_mpint(&mut er).unwrap()).unwrap();
        let ec =
            BoxedEcdsaPublicKey::from_sec1(CurveId::P384, &k.public_bytes()[MLDSA_PK..]).unwrap();
        ec.verify::<Sha384>(&m, &BoxedEcdsaSignature::from_components(rr, ss))
            .unwrap();
    }

    #[test]
    fn compressed_point_accepted() {
        let k = key();
        let pk = k.public_bytes();
        let point = &pk[MLDSA_PK..];
        let mut compressed = pk[..MLDSA_PK].to_vec();
        compressed.push(0x02 | (point[point.len() - 1] & 1));
        compressed.extend_from_slice(&point[1..1 + P384_LEN]);
        let v = MlDsa87Es384HostKey::from_public(&compressed).unwrap();
        v.verify(b"x", &k.sign(b"x").unwrap()).unwrap();
    }

    #[test]
    fn bad_public_keys_rejected() {
        let k = key();
        let pk = k.public_bytes();
        assert!(MlDsa87Es384HostKey::from_public(&pk[..pk.len() - 1]).is_err());
        let mut off = pk.to_vec();
        let n = off.len();
        off[n - 1] ^= 1;
        assert!(MlDsa87Es384HostKey::from_public(&off).is_err());
    }
}
