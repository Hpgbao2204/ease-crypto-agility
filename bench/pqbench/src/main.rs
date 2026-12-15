//! Signing and verification time of classical and post-quantum signature schemes (RQ4).
//! Output: CSV rows `scheme,op,n,median_us,p25_us,p75_us,pk_bytes,sig_bytes` on stdout.
//! Protocol: one message of 32 bytes (a transaction hash), warm-up runs discarded, median and IQR over `n` runs.
use std::time::Instant;

/// Operating system randomness behind the rand_core 0.6 traits that fn-dsa re-exports.
struct OsRandom;

impl fn_dsa::CryptoRng for OsRandom {}

impl fn_dsa::RngCore for OsRandom {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        getrandom::fill(dest).expect("operating system randomness");
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

const MSG: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    (q(0.5), q(0.25), q(0.75))
}

fn time<F: FnMut()>(n: usize, mut f: F) -> (f64, f64, f64) {
    for _ in 0..(n / 10).max(10) {
        f();
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f();
        v.push(t.elapsed().as_secs_f64() * 1e6);
    }
    stats(v)
}

fn row(scheme: &str, op: &str, n: usize, s: (f64, f64, f64), pk: usize, sig: usize) {
    println!("{scheme},{op},{n},{:.3},{:.3},{:.3},{pk},{sig}", s.0, s.1, s.2);
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|x| x.parse().ok()).unwrap_or(10_000);
    let slow = (n / 20).max(100); // SLH-DSA signing is slow
    println!("scheme,op,n,median_us,p25_us,p75_us,pk_bytes,sig_bytes");

    {   // ECDSA secp256k1
        use k256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey};
        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let vk = *sk.verifying_key();
        let sig: Signature = sk.sign(MSG);
        row("ecdsa-secp256k1", "sign", n, time(n, || { let _: Signature = sk.sign(MSG); }), 33, 64);
        row("ecdsa-secp256k1", "verify", n, time(n, || { vk.verify(MSG, &sig).unwrap(); }), 33, 64);
    }
    {   // Schnorr BIP-340
        use k256::schnorr::{signature::Signer, signature::Verifier, Signature, SigningKey};
        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let vk = *sk.verifying_key();
        let sig: Signature = sk.sign(MSG);
        row("schnorr-bip340", "sign", n, time(n, || { let _: Signature = sk.sign(MSG); }), 32, 64);
        row("schnorr-bip340", "verify", n, time(n, || { vk.verify(MSG, &sig).unwrap(); }), 32, 64);
    }
    {   // Ed25519
        use ed25519_dalek::{Signer, SigningKey, Verifier};
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let sig = sk.sign(MSG);
        row("ed25519", "sign", n, time(n, || { let _ = sk.sign(MSG); }), 32, 64);
        row("ed25519", "verify", n, time(n, || { vk.verify(MSG, &sig).unwrap(); }), 32, 64);
    }
    #[cfg(feature = "bls")]
    {   // BLS12-381 min-pk (Ethereum consensus)
        use blst::min_pk::*;
        const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let sk = SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
        let pk = sk.sk_to_pk();
        let sig = sk.sign(MSG, DST, &[]);
        row("bls12-381", "sign", n / 10, time(n / 10, || { let _ = sk.sign(MSG, DST, &[]); }), 48, 96);
        row("bls12-381", "verify", n / 10, time(n / 10, || {
            assert_eq!(sig.verify(true, MSG, DST, &[], &pk, true), blst::BLST_ERROR::BLST_SUCCESS); }), 48, 96);
    }
    {   // ML-DSA (FIPS 204), deterministic variant through the `Signer` trait
        use ml_dsa::{signature::{Keypair, Signer, Verifier}, MlDsa44, MlDsa65, Signature, SigningKey};
        macro_rules! mldsa {
            ($p:ty, $name:expr, $pk:expr, $sig:expr) => {{
                let sk = SigningKey::<$p>::from_seed(&[7u8; 32].into());
                let vk = sk.verifying_key();
                let sig: Signature<$p> = sk.sign(MSG);
                row($name, "sign", n, time(n, || { let _: Signature<$p> = sk.sign(MSG); }), $pk, $sig);
                row($name, "verify", n, time(n, || { vk.verify(MSG, &sig).unwrap(); }), $pk, $sig);
            }};
        }
        mldsa!(MlDsa44, "ml-dsa-44", 1312, 2420);
        mldsa!(MlDsa65, "ml-dsa-65", 1952, 3309);
    }
    {   // SLH-DSA (FIPS 205)
        use slh_dsa::{signature::Keypair, Sha2_128f, Sha2_128s, SigningKey};
        macro_rules! slh {
            ($p:ty, $name:expr, $sig:expr) => {{
                let sk = SigningKey::<$p>::slh_keygen_internal(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
                let vk = sk.verifying_key();
                let sig = sk.try_sign_with_context(MSG, &[], None).unwrap();
                row($name, "sign", slow, time(slow, || { let _ = sk.try_sign_with_context(MSG, &[], None).unwrap(); }), 32, $sig);
                row($name, "verify", n / 4, time(n / 4, || { vk.try_verify_with_context(MSG, &[], &sig).unwrap(); }), 32, $sig);
            }};
        }
        slh!(Sha2_128s, "slh-dsa-128s", 7856);
        slh!(Sha2_128f, "slh-dsa-128f", 17088);
    }
    {   // FN-DSA-512 (Falcon)
        use fn_dsa::{
            sign_key_size, signature_size, vrfy_key_size, KeyPairGenerator, KeyPairGeneratorStandard, SigningKey,
            SigningKeyStandard, VerifyingKey, VerifyingKeyStandard, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
        };
        let mut rng = OsRandom;
        let mut kg = KeyPairGeneratorStandard::default();
        let mut skb = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut vkb = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        kg.keygen(FN_DSA_LOGN_512, &mut rng, &mut skb, &mut vkb);
        let mut sk = SigningKeyStandard::decode(&skb).unwrap();
        let vk = VerifyingKeyStandard::decode(&vkb).unwrap();
        let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_512)];
        sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, MSG, &mut sig);
        let (pk, sl) = (vkb.len(), sig.len());
        let mut s2 = sig.clone();
        row("fn-dsa-512", "sign", n, time(n, || { sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, MSG, &mut s2); }), pk, sl);
        row("fn-dsa-512", "verify", n, time(n, || { assert!(vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, MSG)); }), pk, sl);
    }
}
