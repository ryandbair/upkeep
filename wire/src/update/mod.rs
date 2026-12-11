//! The update service: a firmware image, signed (Ed25519, over its SHA-512) with the key whose
//! public half the firmware has built in, sent compressed, whole or as a delta against the image
//! the device runs.
//!
//! On TCP [`PORT`]:
//!
//! 1. the device sends its [`Descriptor`](crate::device::Descriptor), then the capacity of its
//!    update slot (u32: the bytes of the largest image it takes; from version 2 on), then what
//!    it runs ([`Running`], from version 3 on);
//! 2. the client sends a [`Header`] and its payload: the image, raw deflate ([`Encoding::Image`]),
//!    or a delta against the running image, raw deflate of a bsdiff stream
//!    ([`Encoding::Delta`], applied by a [`Patcher`]); deflate with a window of [`WINDOW`]
//!    bytes, which an [`Inflater`] decodes;
//! 3. the device answers one line, `OK`, or `ERR` and why, and restarts into the new firmware
//!    after `OK`.
//!
//! Versions 1 and 2 take the image as it is, after a [`HeaderV2`].
//!
//! # Image IDs
//!
//! What identifies an image, which the device reports of the one it runs and a delta names as
//! its base: [`ID_LEN`] bytes, the image's own SHA-256 when its format carries one (an ESP app
//! image with its hash appended), else the first [`ID_LEN`] bytes of its SHA-512.

mod inflate;
mod patch;

pub use inflate::{InflateError, Inflater};
pub use patch::{PatchError, Patcher, Step};

/// The TCP port of the update service.
pub const PORT: u16 = 19022;

/// The bytes of the slot capacity that follows the descriptor.
pub const CAPACITY_LEN: usize = 4;

/// What a [`Header`] starts with.
pub const MAGIC: [u8; 4] = *b"UPKU";

/// The bytes of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// The bytes of an image ID (see [Image IDs](self#image-ids)).
pub const ID_LEN: usize = 32;

/// The base 2 logarithm of the deflate window: what the client compresses with, and the most the
/// device's [`Inflater`] looks back.
pub const WINDOW_BITS: u8 = 12;

/// The bytes of the deflate window.
pub const WINDOW: usize = 1 << WINDOW_BITS;

/// The image an ID stands for.
pub type Id = [u8; ID_LEN];

/// What the device runs, as it tells the client after the slot capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Running {
    /// The bytes of the image.
    pub len: u32,
    /// Its ID.
    pub id: Id,
}

impl Running {
    /// The bytes of the encoding: the length (u32), then the ID. A length of 0 says the device
    /// does not know what it runs.
    pub const LEN: usize = 4 + ID_LEN;

    pub fn encode(running: Option<&Self>) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        if let Some(Self { len, id }) = running {
            bytes[..4].copy_from_slice(&len.to_le_bytes());
            bytes[4..].copy_from_slice(id);
        }
        bytes
    }

    pub fn decode(bytes: &[u8; Self::LEN]) -> Option<Self> {
        let (len, id) = bytes.split_first_chunk::<4>()?;
        let len = u32::from_le_bytes(*len);
        (len != 0).then(|| Self {
            len,
            id: id.try_into().expect("the rest is an ID"),
        })
    }
}

/// What the payload of an update is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// The image, raw deflate.
    Image,
    /// A bsdiff stream (see [`Patcher`]) from the image of ID `base`, which the device must be
    /// running, raw deflate.
    Delta { base: Id },
}

/// The bytes of a [`Header`]: [`MAGIC`], the image length (u32), the signature, the encoding
/// (u8: 0 the image, 1 a delta), the ID of the base of a delta (zeros otherwise), the payload
/// length (u32).
pub const HEADER_LEN: usize = 4 + 4 + SIGNATURE_LEN + 1 + ID_LEN + 4;

/// What comes before the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The bytes of the image.
    pub len: u32,
    /// The signature of the SHA-512 of the image.
    pub signature: [u8; SIGNATURE_LEN],
    pub encoding: Encoding,
    /// The bytes of the payload that follows.
    pub payload_len: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        let (kind, base) = match self.encoding {
            Encoding::Image => (0, [0; ID_LEN]),
            Encoding::Delta { base } => (1, base),
        };
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..8].copy_from_slice(&self.len.to_le_bytes());
        bytes[8..72].copy_from_slice(&self.signature);
        bytes[72] = kind;
        bytes[73..105].copy_from_slice(&base);
        bytes[105..].copy_from_slice(&self.payload_len.to_le_bytes());
        bytes
    }

    /// The header in `bytes`, or `None` if they are not one.
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Option<Self> {
        if bytes[..4] != MAGIC {
            return None;
        }
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let encoding = match bytes[72] {
            0 => Encoding::Image,
            1 => Encoding::Delta {
                base: bytes[73..105].try_into().unwrap(),
            },
            _ => return None,
        };
        Some(Self {
            len: u32_at(4),
            signature: bytes[8..72].try_into().unwrap(),
            encoding,
            payload_len: u32_at(105),
        })
    }
}

/// The bytes of a [`HeaderV2`]: [`MAGIC`], the image length (u32), the signature.
pub const HEADER_V2_LEN: usize = 4 + 4 + SIGNATURE_LEN;

/// What comes before the image in versions 1 and 2, which take it as it is: for clients that
/// update devices still on those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderV2 {
    /// The bytes of the image.
    pub len: u32,
    /// The signature of the SHA-512 of the image.
    pub signature: [u8; SIGNATURE_LEN],
}

impl HeaderV2 {
    pub fn encode(&self) -> [u8; HEADER_V2_LEN] {
        let mut bytes = [0; HEADER_V2_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..8].copy_from_slice(&self.len.to_le_bytes());
        bytes[8..].copy_from_slice(&self.signature);
        bytes
    }
}

#[cfg(test)]
mod tests;
