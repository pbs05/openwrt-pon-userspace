// SPDX-License-Identifier: GPL-2.0-only

//! OMCI authentication and message integrity calculations (ITU-T G.987.3 / G.988 §9.13.11).

use std::fs::File;
use std::io::{self, Read};

use aes::Aes128;
use cmac::{Cmac, Mac};

/* Legacy lab fallback PSK retained only as last-resort Step 2 verification candidate. */
pub const LEGACY_FIXED_PSK: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00,
];

/* The MSK name derivation appends this fixed peer identity (ITU-T G.988 §9.13.11). */
const MSK_NAME_IDENTITY: [u8; 16] = [
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnhancedCrypto {
    AesCmac128 = 1,
    HmacSha256 = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChallengeRowMode {
    Itu16,
    Zte17,
}

pub fn psk_from_serial(serial: &[u8; 8]) -> [u8; 16] {
    let mut psk = [0u8; 16];
    psk[..8].copy_from_slice(serial);
    psk[8..].copy_from_slice(serial);
    psk
}

pub fn parse_olt_crypto_caps(attr1: &[u8]) -> u8 {
    /*
     * ITU-T G.988 §9.13.11: 16-byte big-endian capability bitmap in attr1[15]:
     *   bit 1 (0x01) = AES-CMAC-128
     *   bit 2 (0x02) = HMAC-SHA-256
     *   bit 3 (0x04) = HMAC-SHA-512
     */
    if let Some(&last) = attr1.get(15) {
        if last != 0 {
            return last;
        }
    }
    if let Some(&first) = attr1.first() {
        if (first & 0x07) != 0 {
            return first & 0x07;
        }
        let mut cap = 0u8;
        if (first & 0x80) != 0 {
            cap |= 0x01;
        }
        if (first & 0x40) != 0 {
            cap |= 0x02;
        }
        if (first & 0x20) != 0 {
            cap |= 0x04;
        }
        return cap;
    }
    0
}

pub fn select_crypto_and_mode(
    attr1: &[u8],
    olt_vendor_id: &str,
) -> (ChallengeRowMode, EnhancedCrypto) {
    let cap = parse_olt_crypto_caps(attr1);
    if olt_vendor_id.eq_ignore_ascii_case("ZTEG") && (cap == 0 || (cap & 0x01) != 0) {
        return (ChallengeRowMode::Zte17, EnhancedCrypto::AesCmac128);
    }
    /*
     * ITU-T G.988 §9.13.11 selects the strongest mutually supported algorithm.
     * Huawei MA5800 OLTs start ME 332 Step 1 before setting OLT-G (Class 131),
     * so prefer HMAC-SHA-256 whenever bit 2 is advertised even with empty vendor ID.
     */
    if (cap & 0x02) != 0 {
        return (ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256);
    }
    (ChallengeRowMode::Itu16, EnhancedCrypto::AesCmac128)
}

fn aes_cmac(psk: &[u8; 16], message: &[u8]) -> [u8; 16] {
    let mut cmac = <Cmac<Aes128> as Mac>::new_from_slice(psk)
        .expect("AES-CMAC-128 accepts a 16-byte key");
    cmac.update(message);
    cmac.finalize().into_bytes().into()
}

/* Pure-Rust FIPS 180-4 SHA-256 so HMAC-SHA-256 requires no extra crate dependency. */
fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (message.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((message.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(message);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    for byte in k_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    for (index, byte) in k_block.into_iter().enumerate() {
        outer[index] = byte ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

pub fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    File::open("/dev/urandom")?.read_exact(bytes)
}

pub fn onu_random_challenge(olt_challenge: &[u8; 16], random: &[u8; 16]) -> [u8; 16] {
    let mut challenge = [0u8; 16];
    for index in 0..challenge.len() {
        /* Challenge bytes use modulo-256 addition and avoid zero bytes. */
        let sum = olt_challenge[index].wrapping_add(random[index]);
        challenge[index] = if sum == 0 { 1 } else { sum };
    }
    challenge
}

pub fn authentication_result(
    psk: &[u8; 16],
    crypto: EnhancedCrypto,
    olt_challenges: &[&[u8]],
    onu_challenges: &[[u8; 16]],
    identity: &[u8; 8],
    olt_first: bool,
) -> Option<Vec<u8>> {
    if olt_challenges.is_empty() || olt_challenges.len() != onu_challenges.len() {
        return None;
    }

    /*
     * Class 332 produces a 128-bit (AES-CMAC-128) or 256-bit (HMAC-SHA-256)
     * authentication result. Direction selects challenge concatenation order:
     * OLT|ONU for the ONU result and ONU|OLT for OLT verification.
     */
    let olt_bytes: usize = olt_challenges.iter().map(|row| row.len()).sum();
    let mut message = Vec::with_capacity(1 + olt_bytes + onu_challenges.len() * 16 + identity.len());
    message.push(crypto as u8);
    if olt_first {
        append_slices(&mut message, olt_challenges);
        append_challenges(&mut message, onu_challenges);
    } else {
        append_challenges(&mut message, onu_challenges);
        append_slices(&mut message, olt_challenges);
    }
    message.extend_from_slice(identity);

    match crypto {
        EnhancedCrypto::AesCmac128 => Some(aes_cmac(psk, &message).to_vec()),
        EnhancedCrypto::HmacSha256 => Some(hmac_sha256(psk, &message).to_vec()),
    }
}

pub fn master_session_key(
    psk: &[u8; 16],
    crypto: EnhancedCrypto,
    olt_challenges: &[&[u8]],
    onu_challenges: &[[u8; 16]],
) -> Option<[u8; 16]> {
    /* ITU-T G.987.3 §15.3.2 / G.988 §9.13.11: MSK = PRF(PSK, OLT_chal || ONU_chal)[0..16] */
    session_value(psk, crypto, olt_challenges, onu_challenges, true, &[])
}

pub fn master_session_key_name(
    psk: &[u8; 16],
    crypto: EnhancedCrypto,
    olt_challenges: &[&[u8]],
    onu_challenges: &[[u8; 16]],
) -> Option<[u8; 16]> {
    /*
     * ITU-T G.988 §9.13.11:
     * MasterSessionKeyName = PRF(PSK, ONU_chal || OLT_chal || 0x31415926...)[0..16]
     */
    session_value(
        psk,
        crypto,
        olt_challenges,
        onu_challenges,
        false,
        &MSK_NAME_IDENTITY,
    )
}

fn session_value(
    psk: &[u8; 16],
    crypto: EnhancedCrypto,
    olt_challenges: &[&[u8]],
    onu_challenges: &[[u8; 16]],
    olt_first: bool,
    identity: &[u8],
) -> Option<[u8; 16]> {
    if olt_challenges.is_empty() || olt_challenges.len() != onu_challenges.len() {
        return None;
    }
    let olt_bytes: usize = olt_challenges.iter().map(|row| row.len()).sum();
    let mut message = Vec::with_capacity(olt_bytes + onu_challenges.len() * 16 + identity.len());
    if olt_first {
        append_slices(&mut message, olt_challenges);
        append_challenges(&mut message, onu_challenges);
    } else {
        append_challenges(&mut message, onu_challenges);
        append_slices(&mut message, olt_challenges);
    }
    message.extend_from_slice(identity);

    match crypto {
        EnhancedCrypto::AesCmac128 => Some(aes_cmac(psk, &message)),
        EnhancedCrypto::HmacSha256 => {
            let digest = hmac_sha256(psk, &message);
            let mut out = [0u8; 16];
            out.copy_from_slice(&digest[..16]);
            Some(out)
        }
    }
}

fn append_slices(output: &mut Vec<u8>, slices: &[&[u8]]) {
    for slice in slices {
        output.extend_from_slice(slice);
    }
}

fn append_challenges(output: &mut Vec<u8>, challenges: &[[u8; 16]]) {
    for challenge in challenges {
        output.extend_from_slice(challenge);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmac_matches_nist_vector() {
        /* NIST SP 800-38B example 1 verifies the RustCrypto API and byte order. */
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut cmac = <Cmac<Aes128> as Mac>::new_from_slice(&key).unwrap();
        cmac.update(&[]);
        assert_eq!(
            cmac.finalize().into_bytes().as_slice(),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ]
        );
    }

    #[test]
    fn sha256_and_hmac_match_rfc_vectors() {
        /* FIPS 180-4 SHA-256("abc") */
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
        /* RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?" */
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43,
            ]
        );
    }

    #[test]
    fn challenge_addition_wraps_per_byte() {
        assert_eq!(onu_random_challenge(&[0xff; 16], &[2; 16]), [1; 16]);
        /* Zero sum is mapped to 1 so challenge bytes are never zero. */
        assert_eq!(onu_random_challenge(&[0xff; 16], &[1; 16]), [1; 16]);
    }

    #[test]
    fn psk_duplicates_eight_byte_serial_number() {
        let serial = [0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(
            psk_from_serial(&serial),
            [
                0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44, 0x54, 0x45, 0x53, 0x54, 0x11, 0x22,
                0x33, 0x44,
            ]
        );
    }

    #[test]
    fn msk_name_concatenates_onu_before_olt_per_g988() {
        let serial = [0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44];
        let psk = psk_from_serial(&serial);
        let olt = [0x11u8; 16];
        let onu = [0x22u8; 16];

        let mut expected_input = Vec::new();
        expected_input.extend_from_slice(&onu);
        expected_input.extend_from_slice(&olt);
        expected_input.extend_from_slice(&MSK_NAME_IDENTITY);
        let expected = aes_cmac(&psk, &expected_input);

        let actual = master_session_key_name(
            &psk,
            EnhancedCrypto::AesCmac128,
            &[olt.as_slice()],
            &[onu],
        )
        .unwrap();
        assert_eq!(actual, expected);

        let mut wrong_order = Vec::new();
        wrong_order.extend_from_slice(&olt);
        wrong_order.extend_from_slice(&onu);
        wrong_order.extend_from_slice(&MSK_NAME_IDENTITY);
        assert_ne!(actual, aes_cmac(&psk, &wrong_order));
    }

    #[test]
    fn crypto_selection_respects_olt_capabilities_and_vendor() {
        let mut attr1_cmac = [0u8; 16];
        attr1_cmac[15] = 0x01;
        let mut attr1_hmac = [0u8; 16];
        attr1_hmac[15] = 0x02;
        let mut attr1_both = [0u8; 16];
        attr1_both[15] = 0x03;

        assert_eq!(
            select_crypto_and_mode(&attr1_cmac, "HWTC"),
            (ChallengeRowMode::Itu16, EnhancedCrypto::AesCmac128)
        );
        assert_eq!(
            select_crypto_and_mode(&attr1_cmac, ""),
            (ChallengeRowMode::Itu16, EnhancedCrypto::AesCmac128)
        );
        assert_eq!(
            select_crypto_and_mode(&attr1_both, "HWTC"),
            (ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256)
        );
        /* Huawei MA5800 starts ME 332 Step 1 before OLT-G is set (empty vendor ID). */
        assert_eq!(
            select_crypto_and_mode(&attr1_both, ""),
            (ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256)
        );
        assert_eq!(
            select_crypto_and_mode(&attr1_cmac, "ZTEG"),
            (ChallengeRowMode::Zte17, EnhancedCrypto::AesCmac128)
        );
        assert_eq!(
            select_crypto_and_mode(&attr1_both, "ZTEG"),
            (ChallengeRowMode::Zte17, EnhancedCrypto::AesCmac128)
        );
        assert_eq!(
            select_crypto_and_mode(&attr1_hmac, "ZTEG"),
            (ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256)
        );
    }

    #[test]
    fn golden_vectors_match_openssl_cmac_and_python_hmac_sha256() {
        let serial = [0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44]; // TEST11223344
        let psk = psk_from_serial(&serial);
        let olt = [0x3au8; 16];
        let onu = [0x22u8; 16];

        assert_eq!(
            authentication_result(&psk, EnhancedCrypto::AesCmac128, &[&olt], &[onu], &[0; 8], true)
                .unwrap(),
            [
                0x56, 0x71, 0x57, 0xe3, 0x21, 0x1a, 0x37, 0xaf, 0xf8, 0x12, 0xcd, 0x95, 0xc5, 0xe0,
                0x16, 0x0f,
            ]
        );
        assert_eq!(
            authentication_result(&psk, EnhancedCrypto::AesCmac128, &[&olt], &[onu], &serial, false)
                .unwrap(),
            [
                0xa0, 0x75, 0xb7, 0xdc, 0x26, 0x5a, 0x9e, 0x3b, 0x00, 0x45, 0xee, 0x59, 0xdd, 0x80,
                0x7c, 0x4a,
            ]
        );
        assert_eq!(
            master_session_key(&psk, EnhancedCrypto::AesCmac128, &[&olt], &[onu]).unwrap(),
            [
                0xdc, 0x74, 0xd5, 0xb2, 0xe3, 0xde, 0xf3, 0xa5, 0x6a, 0xa3, 0xfd, 0x9b, 0x90, 0xbc,
                0x61, 0x0b,
            ]
        );
        assert_eq!(
            master_session_key_name(&psk, EnhancedCrypto::AesCmac128, &[&olt], &[onu]).unwrap(),
            [
                0x3f, 0xaa, 0x52, 0x0f, 0x82, 0xdf, 0x73, 0xc8, 0x5c, 0x9c, 0xdf, 0x5e, 0x8d, 0x73,
                0x5e, 0x1e,
            ]
        );

        assert_eq!(
            authentication_result(&psk, EnhancedCrypto::HmacSha256, &[&olt], &[onu], &[0; 8], true)
                .unwrap(),
            [
                0x2e, 0xcf, 0x41, 0xd9, 0x0f, 0x4c, 0x0b, 0x3b, 0xf9, 0xf1, 0x50, 0x8e, 0xcf, 0xfa,
                0xa7, 0xee, 0xe8, 0xb1, 0x41, 0x5b, 0x83, 0x77, 0xf2, 0x3d, 0x47, 0x30, 0xe5, 0x46,
                0xd1, 0xff, 0x76, 0x2d,
            ]
        );
        assert_eq!(
            authentication_result(&psk, EnhancedCrypto::HmacSha256, &[&olt], &[onu], &serial, false)
                .unwrap(),
            [
                0xdd, 0x87, 0xaa, 0xcf, 0x55, 0x68, 0x31, 0x39, 0x85, 0x01, 0x65, 0xce, 0x1d, 0x68,
                0x68, 0x47, 0xc9, 0x35, 0xb9, 0x65, 0x4e, 0x9d, 0xeb, 0x5e, 0x90, 0xb4, 0xcc, 0x30,
                0x5c, 0x40, 0x00, 0x59,
            ]
        );
        assert_eq!(
            master_session_key(&psk, EnhancedCrypto::HmacSha256, &[&olt], &[onu]).unwrap(),
            [
                0xeb, 0xd0, 0x9b, 0xfb, 0x6c, 0x38, 0xca, 0x87, 0x47, 0x7c, 0xf1, 0x05, 0x35, 0x9c,
                0x8b, 0x3c,
            ]
        );
        assert_eq!(
            master_session_key_name(&psk, EnhancedCrypto::HmacSha256, &[&olt], &[onu]).unwrap(),
            [
                0xae, 0x79, 0xfb, 0x6b, 0x16, 0x45, 0x78, 0x48, 0x81, 0xa8, 0x07, 0xf7, 0x06, 0x31,
                0x52, 0x1b,
            ]
        );
    }
}
