//! Matter onboarding, from the commissioner's side: a passcode, the SPAKE2+ verifier that the
//! device checks it with, the QR code payload (`MT:…`) and the manual pairing code.

use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::Sha256;

/// Bytes of a verifier: `w0` (32), then `L` (65, uncompressed).
pub const VERIFIER_LEN: usize = 97;

/// Discovery capabilities: BLE (bit 1).
const DISCOVERY_BLE: u128 = 0x02;

/// Whether the Core spec allows `passcode`: 1 to 99,999,998, and none of the trivial ones.
pub fn valid_passcode(passcode: u32) -> bool {
    const TRIVIAL: [u32; 10] = [
        11111111, 22222222, 33333333, 44444444, 55555555, 66666666, 77777777, 88888888, 12345678,
        87654321,
    ];

    (1..=99_999_998).contains(&passcode) && !TRIVIAL.contains(&passcode)
}

/// The SPAKE2+ verifier of `passcode` (Core spec, section 3.10): `w0s || w1s` is PBKDF2-SHA256
/// of the passcode (4 bytes, little-endian), `w0 = w0s mod n`, `L = (w1s mod n)·G`.
pub fn verifier(passcode: u32, salt: &[u8], iterations: u32) -> [u8; VERIFIER_LEN] {
    let mut ws = [0; 80];
    pbkdf2::pbkdf2_hmac::<Sha256>(&passcode.to_le_bytes(), salt, iterations, &mut ws);
    let (w0s, w1s) = ws.split_at(40);

    let w0 = reduce(w0s);
    let l = (ProjectivePoint::GENERATOR * reduce(w1s))
        .to_affine()
        .to_encoded_point(false);

    let mut verifier = [0; VERIFIER_LEN];
    verifier[..32].copy_from_slice(&w0.to_bytes());
    verifier[32..].copy_from_slice(l.as_bytes());
    verifier
}

/// `x`, 40 bytes big-endian, modulo the order of P-256.
fn reduce(x: &[u8]) -> Scalar {
    // x = hi · 2^256 + lo
    let (hi, lo) = x.split_at(8);
    let hi = Scalar::from(u64::from_be_bytes(hi.try_into().unwrap()));
    let lo = <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(lo));
    let two_64 = Scalar::from(u64::MAX) + Scalar::ONE;
    let two_256 = two_64 * two_64 * two_64 * two_64;

    hi * two_256 + lo
}

/// The QR code payload (Core spec, section 5.1.3): standard commissioning flow, over BLE.
pub fn qr_payload(vid: u16, pid: u16, discriminator: u16, passcode: u32) -> String {
    const ALPHABET: &[u8; 38] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";

    // Version (3 bits, 0), VID (16), PID (16), flow (2, standard), discovery (8),
    // discriminator (12), passcode (27), padding (4): 88 bits, least significant first
    let bits = u128::from(vid) << 3
        | u128::from(pid) << 19
        | DISCOVERY_BLE << 37
        | u128::from(discriminator & 0xfff) << 45
        | u128::from(passcode & 0x7ff_ffff) << 57;
    let bytes = &bits.to_le_bytes()[..11];

    let mut payload = String::from("MT:");
    for chunk in bytes.chunks(3) {
        let mut value = chunk
            .iter()
            .rev()
            .fold(0u32, |value, &byte| value << 8 | u32::from(byte));
        let chars = match chunk.len() {
            3 => 5,
            2 => 4,
            _ => 2,
        };
        for _ in 0..chars {
            payload.push(char::from(ALPHABET[(value % 38) as usize]));
            value /= 38;
        }
    }
    payload
}

/// The 11-digit manual pairing code (Core spec, section 5.1.4), as `XXXX-XXX-XXXX`.
pub fn manual_code(discriminator: u16, passcode: u32) -> String {
    let short = u32::from(discriminator >> 8) & 0xf;
    let digits = format!(
        "{}{:05}{:04}",
        short >> 2,
        (short & 0x3) << 14 | (passcode & 0x3fff),
        passcode >> 14
    );
    let code = format!("{digits}{}", verhoeff(&digits));

    format!("{}-{}-{}", &code[..4], &code[4..7], &code[7..])
}

/// The Verhoeff check digit of `digits`.
fn verhoeff(digits: &str) -> u8 {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

    let check = digits.bytes().rev().enumerate().fold(0, |c, (i, digit)| {
        D[usize::from(c)][usize::from(P[(i + 1) % 8][usize::from(digit - b'0')])]
    });
    INV[usize::from(check)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_matches_connectedhomeip() {
        // connectedhomeip's test verifier, for passcode 20202021, salt "SPAKE2P Key Salt" and
        // 1000 iterations (as in rs-matter's tests)
        const CHIP: [u8; VERIFIER_LEN] = [
            0xb9, 0x61, 0x70, 0xaa, 0xe8, 0x03, 0x34, 0x68, 0x84, 0x72, 0x4f, 0xe9, 0xa3, 0xb2,
            0x87, 0xc3, 0x03, 0x30, 0xc2, 0xa6, 0x60, 0x37, 0x5d, 0x17, 0xbb, 0x20, 0x5a, 0x8c,
            0xf1, 0xae, 0xcb, 0x35, 0x04, 0x57, 0xf8, 0xab, 0x79, 0xee, 0x25, 0x3a, 0xb6, 0xa8,
            0xe4, 0x6b, 0xb0, 0x9e, 0x54, 0x3a, 0xe4, 0x22, 0x73, 0x6d, 0xe5, 0x01, 0xe3, 0xdb,
            0x37, 0xd4, 0x41, 0xfe, 0x34, 0x49, 0x20, 0xd0, 0x95, 0x48, 0xe4, 0xc1, 0x82, 0x40,
            0x63, 0x0c, 0x4f, 0xf4, 0x91, 0x3c, 0x53, 0x51, 0x38, 0x39, 0xb7, 0xc0, 0x7f, 0xcc,
            0x06, 0x27, 0xa1, 0xb8, 0x57, 0x3a, 0x14, 0x9f, 0xcd, 0x1f, 0xa4, 0x66, 0xcf,
        ];

        assert_eq!(verifier(20202021, b"SPAKE2P Key Salt", 1000), CHIP);
    }

    #[test]
    fn qr_payload_matches_rs_matter() {
        assert_eq!(
            qr_payload(9050, 65279, 2976, 34567890),
            "MT:YNJV7VSC00CMVH7SR00"
        );
    }

    #[test]
    fn manual_codes_match_rs_matter() {
        assert_eq!(manual_code(2976, 34567890), "2631-862-1095");
        assert_eq!(manual_code(250, 123456), "0087-680-0071");
        // The test credentials
        assert_eq!(manual_code(3840, 20202021), "3497-011-2332");
    }

    #[test]
    fn trivial_passcodes_are_refused() {
        assert!(valid_passcode(20202021));
        for passcode in [0, 11111111, 12345678, 87654321, 99999999, 100_000_000] {
            assert!(!valid_passcode(passcode));
        }
    }
}
