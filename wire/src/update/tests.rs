extern crate std;

use std::boxed::Box;
use std::vec::Vec;

use super::*;

#[test]
fn header_round_trip() {
    for encoding in [Encoding::Image, Encoding::Delta { base: [7; ID_LEN] }] {
        let header = Header {
            len: 0x0012_3456,
            signature: core::array::from_fn(|i| i as u8),
            encoding,
            payload_len: 0x0001_0203,
        };
        let bytes = header.encode();
        assert_eq!(&bytes[..8], b"UPKU\x56\x34\x12\x00");
        assert_eq!(&bytes[HEADER_LEN - 4..], &[3, 2, 1, 0]);
        assert_eq!(Header::decode(&bytes), Some(header));
    }

    let mut bytes = Header {
        len: 1,
        signature: [0; SIGNATURE_LEN],
        encoding: Encoding::Image,
        payload_len: 1,
    }
    .encode();
    bytes[72] = 2;
    assert_eq!(
        Header::decode(&bytes),
        None,
        "an encoding of a later version"
    );
    bytes[72] = 0;
    bytes[..4].copy_from_slice(b"UPKD");
    assert_eq!(Header::decode(&bytes), None);
}

#[test]
fn header_v2() {
    let bytes = HeaderV2 {
        len: 0x0012_3456,
        signature: [9; SIGNATURE_LEN],
    }
    .encode();
    assert_eq!(&bytes[..8], b"UPKU\x56\x34\x12\x00");
    assert!(bytes[8..].iter().all(|&b| b == 9));
}

#[test]
fn running() {
    let running = Running {
        len: 1_051_960,
        id: [0xab; ID_LEN],
    };
    assert_eq!(
        Running::decode(&Running::encode(Some(&running))),
        Some(running)
    );
    assert_eq!(Running::decode(&Running::encode(None)), None);
}

/// A pseudo-random generator, for inputs that look like code: deterministic, without a crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// An old image, and a new one with what a small change does to firmware: an insertion that
/// shifts what follows, the addresses that point past it moved, a changed constant.
fn images() -> (Vec<u8>, Vec<u8>) {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut old = Vec::new();
    while old.len() < 96 * 1024 {
        // Instructions from a small vocabulary, and addresses into the image
        match rng.next() % 4 {
            0 => {
                old.extend_from_slice(&(0x1001_0000 + (rng.next() % 0x18000) as u32).to_le_bytes())
            }
            _ => old.extend_from_slice(&[
                (rng.next() % 16) as u8,
                0x46,
                (rng.next() % 8) as u8,
                0xbd,
            ]),
        }
    }
    let mut new = old.clone();
    new.splice(40_000..40_000, [0x5a; 52]);
    for word in new.as_chunks_mut::<4>().0 {
        let value = u32::from_le_bytes(*word);
        if (0x1001_0000 + 40_000..0x1003_0000).contains(&value) {
            word.copy_from_slice(&(value + 52).to_le_bytes());
        }
    }
    new[70_001] ^= 0x10;
    new.truncate(new.len() - 3);
    (old, new)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut compress =
        flate2::Compress::new_with_window_bits(flate2::Compression::best(), false, WINDOW_BITS);
    let mut out = Vec::with_capacity(data.len() + 1024);
    let status = compress
        .compress_vec(data, &mut out, flate2::FlushCompress::Finish)
        .unwrap();
    assert_eq!(status, flate2::Status::StreamEnd);
    out
}

/// What the device does with a payload: inflate it, then patch the base with it, if it is a
/// delta; the payload arrives in pieces of `piece` bytes.
fn apply(
    payload: &[u8],
    base: Option<&[u8]>,
    len: usize,
    piece: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut inflater = Box::new(Inflater::new());
    let mut patcher = base.map(|base| Patcher::new(base.len(), len));
    let mut image = Vec::new();
    let mut pieces = payload.chunks(piece).peekable();
    while let Some(mut input) = pieces.next() {
        let more = pieces.peek().is_some();
        loop {
            let before = input.len();
            let mut out = inflater.inflate(&mut input, more).map_err(|_| "inflate")?;
            let progressed = !out.is_empty() || input.len() != before;
            match &mut patcher {
                None => image.extend_from_slice(out),
                Some(patcher) => loop {
                    match patcher.step(&mut out).map_err(|_| "patch")? {
                        Step::More => break,
                        Step::Copy(bytes) => image.extend_from_slice(bytes),
                        Step::Mix { base: at, diff } => image.extend(
                            diff.iter()
                                .zip(&base.unwrap()[at..])
                                .map(|(d, b)| d.wrapping_add(*b)),
                        ),
                    }
                },
            }
            // Done, data past the end of the stream fails the next call
            if !progressed {
                break;
            }
        }
    }
    if !inflater.done() {
        return Err("truncated");
    }
    if let Some(patcher) = &patcher {
        patcher.finish().map_err(|_| "finish")?;
    }
    if image.len() != len {
        return Err("length");
    }
    Ok(image)
}

#[test]
fn delta_round_trip() {
    let (old, new) = images();
    let mut delta = Vec::new();
    bsdiff::diff(&old, &new, &mut delta).unwrap();
    let payload = deflate(&delta);
    assert!(
        payload.len() < new.len() / 20,
        "a delta of {} bytes",
        payload.len()
    );
    for piece in [1, 7, 474, 4096, payload.len()] {
        assert!(
            apply(&payload, Some(&old), new.len(), piece) == Ok(new.clone()),
            "{piece}"
        );
    }
}

#[test]
fn image_round_trip() {
    let (_, new) = images();
    let payload = deflate(&new);
    for piece in [1, 474, payload.len()] {
        assert!(
            apply(&payload, None, new.len(), piece) == Ok(new.clone()),
            "{piece}"
        );
    }
}

#[test]
fn bad_payloads() {
    let (old, new) = images();
    let mut delta = Vec::new();
    bsdiff::diff(&old, &new, &mut delta).unwrap();

    // Cut short: the deflate stream, a delta that stops within a command or short of the image
    let payload = deflate(&new);
    assert_eq!(
        apply(&payload[..payload.len() - 10], None, new.len(), 474),
        Err("inflate")
    );
    let cut = deflate(&delta[..delta.len() - 5]);
    assert_eq!(apply(&cut, Some(&old), new.len(), 474), Err("finish"));
    assert_eq!(
        apply(&deflate(&delta), Some(&old), new.len() + 1, 474),
        Err("finish")
    );
    // Past its end
    let mut long = payload.clone();
    long.extend_from_slice(&[1, 2, 3]);
    assert_eq!(apply(&long, None, new.len(), 474), Err("inflate"));
    // A smaller image than the delta makes; a base shorter than it reads
    assert_eq!(
        apply(&deflate(&delta), Some(&old), new.len() - 1, 474),
        Err("patch")
    );
    assert_eq!(
        apply(&deflate(&delta), Some(&old[..1000]), new.len(), 474),
        Err("patch")
    );
    // Not deflate
    assert_eq!(apply(&[0xff; 64], None, 64, 64), Err("inflate"));
}

#[test]
fn patch_errors() {
    let control = |mix: u64, copy: u64, seek: u64| {
        let mut bytes = Vec::new();
        for field in [mix, copy, seek] {
            bytes.extend_from_slice(&field.to_le_bytes());
        }
        bytes
    };

    // Mixes 20 bytes from a base of 10
    let mut patcher = Patcher::new(10, 100);
    assert_eq!(
        patcher.step(&mut &control(20, 0, 0)[..]),
        Err(PatchError::Base)
    );
    // Seeks before the start of the base, once its copy is made
    let mut patcher = Patcher::new(10, 100);
    assert_eq!(
        patcher.step(&mut &control(0, 1, 1 << 63 | 5)[..]),
        Ok(Step::More)
    );
    assert_eq!(patcher.step(&mut &[7u8][..]), Ok(Step::Copy(&[7])));
    assert_eq!(patcher.step(&mut &[][..]), Err(PatchError::Base));
    // Makes more than the image
    let mut patcher = Patcher::new(10, 4);
    assert_eq!(
        patcher.step(&mut &control(0, 5, 0)[..]),
        Err(PatchError::TooLong)
    );
    // Ends within a control
    let mut patcher = Patcher::new(10, 4);
    assert_eq!(patcher.step(&mut &control(0, 4, 0)[..10]), Ok(Step::More));
    assert_eq!(patcher.finish(), Err(PatchError::Truncated));
}
