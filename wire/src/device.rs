//! What a firmware says of itself: its [`Descriptor`].
//!
//! The firmware defines it once (`upkeep::device!`), as the symbol [`SYMBOL`]: the host tool
//! reads it from the ELF, to know how to provision the device and how to make an update image of
//! the build. The device sends it first thing on every connection to the update and the capture
//! services, so the client knows the protocol [`VERSION`](crate::VERSION) the device speaks, and
//! what it is, before it sends anything.
//!
//! The encoding, [`LEN`] bytes:
//!
//! | offset | bytes | |
//! |---|---|---|
//! | 0 | 4 | [`MAGIC`] |
//! | 4 | 2 | protocol version |
//! | 6 | 2 | [`Board`] |
//! | 8 | 2 | Matter vendor ID |
//! | 10 | 2 | Matter product ID |
//! | 12 | 32 | [`Product`] key, padded with zeros |
//!
//! Version 1 ends before the product key. Every version starts with the same [`PREFIX_LEN`]
//! bytes, so a client reads those, and then the rest that the version has ([`len`]).

use core::fmt;

/// What a descriptor starts with.
pub const MAGIC: [u8; 4] = *b"UPKD";

/// The bytes every version of the descriptor starts with: up to the Matter product ID.
pub const PREFIX_LEN: usize = 12;

/// The longest [`Product`] key.
pub const PRODUCT_LEN: usize = 32;

/// The bytes of a descriptor of this version.
pub const LEN: usize = PREFIX_LEN + PRODUCT_LEN;

/// The name of the descriptor in the firmware's ELF: [`LEN`] bytes.
pub const SYMBOL: &str = "UPKEEP_DEVICE";

/// The bytes of a descriptor of protocol `version`, if this crate knows the version.
pub const fn len(version: u16) -> Option<usize> {
    match version {
        1 => Some(PREFIX_LEN),
        2 | 3 => Some(LEN),
        _ => None,
    }
}

/// What upkeep needs to know of a board: its chip, and how it boots and takes updates. The host
/// tool knows what each is (its board registry); new ones come with new versions of upkeep.
///
/// Boards that differ in nothing upkeep sees (two RP2350 boards with the same flash layout) are
/// one board here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Board(pub u16);

impl Board {
    /// The RP2350, with the embassy-boot bootloader, and the partitions of its `layout.x`.
    pub const RP2350: Self = Self(1);
    /// The ESP32-C6, with the ESP-IDF bootloader, and the partitions of its partition table.
    pub const ESP32C6: Self = Self(2);
}

/// What product a firmware is, whatever its board: what an update must not change.
///
/// Its key is a name of 1 to [`PRODUCT_LEN`] ASCII letters, digits, `-`, `_` and `.`
/// (`acme-dehumidifier`), the same in every build of the product. The Matter vendor and product
/// IDs cannot tell products apart: devices that are not certified all have the test ones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Product {
    key: [u8; PRODUCT_LEN],
}

impl Product {
    /// The product of key `key`.
    ///
    /// # Panics
    ///
    /// If `key` is not one: empty, too long, or with other characters. In a constant (as
    /// `upkeep::device!` makes it), that is a build error.
    pub const fn new(key: &str) -> Self {
        let bytes = key.as_bytes();
        assert!(
            !bytes.is_empty() && bytes.len() <= PRODUCT_LEN,
            "a product key has 1 to 32 characters"
        );
        let mut product = [0; PRODUCT_LEN];
        let mut i = 0;
        while i < bytes.len() {
            assert!(
                key_char(bytes[i]),
                "a product key has ASCII letters, digits, `-`, `_` and `.` only"
            );
            product[i] = bytes[i];
            i += 1;
        }
        Self { key: product }
    }

    /// The key.
    pub fn as_str(&self) -> &str {
        let len = self.key.iter().position(|&b| b == 0).unwrap_or(PRODUCT_LEN);
        // ASCII, as `new` and `decode` check
        core::str::from_utf8(&self.key[..len]).unwrap_or_default()
    }

    /// The product of the encoded key `bytes`, if they are one.
    fn decode(bytes: [u8; PRODUCT_LEN]) -> Option<Self> {
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(PRODUCT_LEN);
        let (key, padding) = bytes.split_at(len);
        (len > 0 && key.iter().all(|&b| key_char(b)) && padding.iter().all(|&b| b == 0))
            .then_some(Self { key: bytes })
    }
}

impl fmt::Debug for Product {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Product {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `b` may be in a product key.
const fn key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// What a firmware says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// The protocol version of its update and capture services.
    pub version: u16,
    pub board: Board,
    /// What product it is; `None` for version 1, which predates product keys.
    pub product: Option<Product>,
    /// The Matter vendor ID it introduces itself with.
    pub vid: u16,
    /// The Matter product ID it introduces itself with.
    pub pid: u16,
}

impl Descriptor {
    /// The descriptor of a firmware of this version of the protocol.
    pub const fn new(board: Board, product: Product, vid: u16, pid: u16) -> Self {
        Self {
            version: crate::VERSION,
            board,
            product: Some(product),
            vid,
            pid,
        }
    }

    /// The bytes of the descriptor, in the encoding of this version.
    pub const fn encode(&self) -> [u8; LEN] {
        let mut bytes = [0; LEN];
        let fields = [self.version, self.board.0, self.vid, self.pid];
        let mut i = 0;
        while i < 4 {
            bytes[i] = MAGIC[i];
            let [lo, hi] = fields[i].to_le_bytes();
            bytes[4 + 2 * i] = lo;
            bytes[5 + 2 * i] = hi;
            i += 1;
        }
        if let Some(product) = &self.product {
            let mut i = 0;
            while i < PRODUCT_LEN {
                bytes[PREFIX_LEN + i] = product.key[i];
                i += 1;
            }
        }
        bytes
    }

    /// The protocol version of the descriptor that starts with `prefix`, or `None` if it is not
    /// one (of any version).
    pub fn version(prefix: &[u8; PREFIX_LEN]) -> Option<u16> {
        let [m0, m1, m2, m3, v0, v1, ..] = *prefix;
        ([m0, m1, m2, m3] == MAGIC).then(|| u16::from_le_bytes([v0, v1]))
    }

    /// The descriptor in `bytes`, of a version this crate knows, or `None` if they are not one:
    /// the wrong length for the version (see [`len`]), or a damaged product key.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (prefix, product) = bytes.split_first_chunk::<PREFIX_LEN>()?;
        let version = Self::version(prefix)?;
        if bytes.len() != len(version)? {
            return None;
        }
        let product = match version {
            1 => None,
            _ => Some(Product::decode(product.try_into().ok()?)?),
        };
        let [.., b0, b1, vid0, vid1, pid0, pid1] = *prefix;
        Some(Self {
            version,
            board: Board(u16::from_le_bytes([b0, b1])),
            product,
            vid: u16::from_le_bytes([vid0, vid1]),
            pid: u16::from_le_bytes([pid0, pid1]),
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    const PRODUCT: Product = Product::new("acme-dehumidifier");

    #[test]
    fn round_trip() {
        let descriptor = Descriptor::new(Board::ESP32C6, PRODUCT, 0xfff1, 0x8001);
        let bytes = descriptor.encode();
        assert_eq!(&bytes[..4], b"UPKD");
        assert_eq!(&bytes[4..12], &[3, 0, 2, 0, 0xf1, 0xff, 0x01, 0x80]);
        assert_eq!(&bytes[12..29], b"acme-dehumidifier");
        assert!(bytes[29..].iter().all(|&b| b == 0));
        assert_eq!(Descriptor::version(bytes.first_chunk().unwrap()), Some(3));
        assert_eq!(Descriptor::decode(&bytes), Some(descriptor));
        assert_eq!(descriptor.product.unwrap().as_str(), "acme-dehumidifier");
    }

    /// What firmwares from before product keys send: the client still tells what they are.
    #[test]
    fn version_1() {
        let bytes = [b'U', b'P', b'K', b'D', 1, 0, 1, 0, 0xf1, 0xff, 0x01, 0x80];
        assert_eq!(Descriptor::version(&bytes), Some(1));
        assert_eq!(
            Descriptor::decode(&bytes),
            Some(Descriptor {
                version: 1,
                board: Board::RP2350,
                product: None,
                vid: 0xfff1,
                pid: 0x8001,
            })
        );
    }

    #[test]
    fn not_a_descriptor() {
        let mut bytes = Descriptor::new(Board::RP2350, PRODUCT, 0xfff1, 0x8001).encode();
        // The wrong length for its version
        assert_eq!(Descriptor::decode(&bytes[..PREFIX_LEN]), None);
        // A damaged key
        bytes[PREFIX_LEN + 3] = b' ';
        assert_eq!(Descriptor::decode(&bytes), None);
        bytes[PREFIX_LEN] = 0;
        assert_eq!(Descriptor::decode(&bytes), None);
        // Another magic
        bytes[..4].copy_from_slice(b"UPKU");
        assert_eq!(Descriptor::version(bytes.first_chunk().unwrap()), None);
    }

    #[test]
    fn product_keys() {
        let longest = Product::new("abcdefghijklmnopqrstuvwxyz.0123_");
        assert_eq!(longest.as_str().len(), PRODUCT_LEN);
        assert_eq!(Product::decode(longest.key), Some(longest));
        for bad in ["", "two words", "élan", "abcdefghijklmnopqrstuvwxyz.0123_-"] {
            assert!(
                std::panic::catch_unwind(|| Product::new(bad)).is_err(),
                "{bad:?}"
            );
        }
    }
}
