//! The update service: a firmware image, signed (Ed25519, over its SHA-512) with the key whose
//! public half the firmware has built in.
//!
//! On TCP [`PORT`]: the device sends its [`Descriptor`](crate::device::Descriptor), then the
//! capacity of its update slot (u32: the bytes of the largest image it takes; from version 2 on);
//! the client sends a [`Header`] and the image; the device answers one line, `OK`, or `ERR` and
//! why, and restarts into the new firmware after `OK`.

/// The TCP port of the update service.
pub const PORT: u16 = 19022;

/// The bytes of the slot capacity that follows the descriptor.
pub const CAPACITY_LEN: usize = 4;

/// What a [`Header`] starts with.
pub const MAGIC: [u8; 4] = *b"UPKU";

/// The bytes of a [`Header`]: [`MAGIC`], the image length (u32), the signature.
pub const HEADER_LEN: usize = 4 + 4 + SIGNATURE_LEN;

/// The bytes of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// What comes before the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The bytes of the image.
    pub len: u32,
    /// The signature of the SHA-512 of the image.
    pub signature: [u8; SIGNATURE_LEN],
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..8].copy_from_slice(&self.len.to_le_bytes());
        bytes[8..].copy_from_slice(&self.signature);
        bytes
    }

    /// The header in `bytes`, or `None` if they are not one.
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Option<Self> {
        let [m0, m1, m2, m3, l0, l1, l2, l3, signature @ ..] = *bytes;
        ([m0, m1, m2, m3] == MAGIC).then(|| Self {
            len: u32::from_le_bytes([l0, l1, l2, l3]),
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let header = Header {
            len: 0x0012_3456,
            signature: core::array::from_fn(|i| i as u8),
        };
        let bytes = header.encode();
        assert_eq!(&bytes[..8], b"UPKU\x56\x34\x12\x00");
        assert_eq!(Header::decode(&bytes), Some(header));

        let mut bytes = bytes;
        bytes[..4].copy_from_slice(b"UPKD");
        assert_eq!(Header::decode(&bytes), None);
    }
}
