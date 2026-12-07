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

/// What a descriptor starts with.
pub const MAGIC: [u8; 4] = *b"UPKD";

/// The bytes of a descriptor.
pub const LEN: usize = 12;

/// The name of the descriptor in the firmware's ELF: [`LEN`] bytes.
pub const SYMBOL: &str = "UPKEEP_DEVICE";

/// What upkeep needs to know of a board: its chip, and how it boots and takes updates. The host
/// tool knows what each is (its board registry); new ones come with new versions of upkeep.
///
/// Boards that differ in nothing upkeep sees (the Pico 2 W and another RP2350 board with the
/// same layout scheme) are one board here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Board(pub u16);

impl Board {
    /// The RP2350, with the embassy-boot bootloader, and the partitions of its `layout.x`.
    pub const RP2350: Self = Self(1);
    /// The ESP32-C6, with the ESP-IDF bootloader, and the partitions of its partition table.
    pub const ESP32C6: Self = Self(2);
}

/// What a firmware says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// The protocol version of its update and capture services.
    pub version: u16,
    pub board: Board,
    /// The Matter vendor ID it introduces itself with.
    pub vid: u16,
    /// The Matter product ID it introduces itself with: with the vendor ID, what product the
    /// firmware is, which updates must not change.
    pub pid: u16,
}

impl Descriptor {
    /// The descriptor of a firmware of this version of the protocol.
    pub const fn new(board: Board, vid: u16, pid: u16) -> Self {
        Self {
            version: crate::VERSION,
            board,
            vid,
            pid,
        }
    }

    pub const fn encode(&self) -> [u8; LEN] {
        let [v0, v1] = self.version.to_le_bytes();
        let [b0, b1] = self.board.0.to_le_bytes();
        let [vid0, vid1] = self.vid.to_le_bytes();
        let [pid0, pid1] = self.pid.to_le_bytes();
        let [m0, m1, m2, m3] = MAGIC;
        [m0, m1, m2, m3, v0, v1, b0, b1, vid0, vid1, pid0, pid1]
    }

    /// The descriptor in `bytes`, or `None` if they are not one (of any version).
    pub fn decode(bytes: &[u8; LEN]) -> Option<Self> {
        let [m0, m1, m2, m3, v0, v1, b0, b1, vid0, vid1, pid0, pid1] = *bytes;
        ([m0, m1, m2, m3] == MAGIC).then(|| Self {
            version: u16::from_le_bytes([v0, v1]),
            board: Board(u16::from_le_bytes([b0, b1])),
            vid: u16::from_le_bytes([vid0, vid1]),
            pid: u16::from_le_bytes([pid0, pid1]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let descriptor = Descriptor::new(Board::ESP32C6, 0xfff1, 0x8001);
        let bytes = descriptor.encode();
        assert_eq!(&bytes[..4], b"UPKD");
        assert_eq!(&bytes[4..], &[1, 0, 2, 0, 0xf1, 0xff, 0x01, 0x80]);
        assert_eq!(Descriptor::decode(&bytes), Some(descriptor));
    }

    #[test]
    fn not_a_descriptor() {
        // What an update used to start with, before there were descriptors
        let mut bytes = Descriptor::new(Board::RP2350, 0xfff1, 0x8001).encode();
        bytes[..4].copy_from_slice(b"FJU1");
        assert_eq!(Descriptor::decode(&bytes), None);
    }
}
