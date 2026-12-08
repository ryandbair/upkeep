//! CAN buses: every frame, as the controller tells it (it does the bit-level framing), and the
//! controller's errors, whose codes ([`CanError`]) are the same on every board.

use super::{MAX_PAYLOAD, kind};

/// The most data bytes of a CAN frame (CAN FD).
pub const MAX_CAN_DATA: usize = 64;

/// The identifier of a CAN frame, with its flags: on the wire, a u32 with the identifier in bits
/// 0 to 28, [`CanId::EXTENDED`] and [`CanId::REMOTE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanId(pub u32);

impl CanId {
    /// The flag of a 29-bit identifier.
    pub const EXTENDED: u32 = 1 << 31;
    /// The flag of a remote frame.
    pub const REMOTE: u32 = 1 << 30;

    /// An 11-bit identifier.
    pub const fn standard(id: u16) -> Self {
        Self(id as u32 & 0x7ff)
    }

    /// A 29-bit identifier.
    pub const fn extended(id: u32) -> Self {
        Self(id & 0x1fff_ffff | Self::EXTENDED)
    }

    /// The same identifier, of a remote frame.
    pub const fn remote(self) -> Self {
        Self(self.0 | Self::REMOTE)
    }

    /// The identifier, without the flags.
    pub const fn id(self) -> u32 {
        self.0 & 0x1fff_ffff
    }

    pub const fn is_extended(self) -> bool {
        self.0 & Self::EXTENDED != 0
    }

    pub const fn is_remote(self) -> bool {
        self.0 & Self::REMOTE != 0
    }
}

/// An error a CAN controller reported ([`CanEvent::Error`]). The codes are the same on every
/// board, so that captures compare across boards; a board records those its controller can
/// tell. They follow `embedded-can`'s `ErrorKind`, and the controller's states.
///
/// | code | [`name`](Self::name) | |
/// |---|---|---|
/// | 1 | `bus-off` | [`BUS_OFF`](Self::BUS_OFF) |
/// | 2 | `no-ack` | [`NO_ACK`](Self::NO_ACK) |
/// | 3 | `invalid-frame` | [`INVALID_FRAME`](Self::INVALID_FRAME) |
/// | 4 | `overrun` | [`OVERRUN`](Self::OVERRUN) |
/// | 5 | `bit` | [`BIT`](Self::BIT) |
/// | 6 | `stuff` | [`STUFF`](Self::STUFF) |
/// | 7 | `crc` | [`CRC`](Self::CRC) |
/// | 8 | `form` | [`FORM`](Self::FORM) |
/// | 9 | `error-passive` | [`ERROR_PASSIVE`](Self::ERROR_PASSIVE) |
/// | 10 | `tx-timeout` | [`TX_TIMEOUT`](Self::TX_TIMEOUT) |
/// | 11 | `other` | [`OTHER`](Self::OTHER) |
///
/// Codes from [`BOARD`](Self::BOARD) up are a board's own, for what none of these say; its
/// firmware documents them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanError(pub u32);

impl CanError {
    /// The controller went bus-off (too many errors): it takes no part in the bus until it has
    /// recovered.
    pub const BUS_OFF: Self = Self(1);
    /// A frame the controller sent was not acknowledged: no other node at this bit rate, or a
    /// wiring fault.
    pub const NO_ACK: Self = Self(2);
    /// A frame the controller would not send or take: an invalid identifier, length or DLC.
    pub const INVALID_FRAME: Self = Self(3);
    /// Received frames were lost: the controller's receive buffer was full.
    pub const OVERRUN: Self = Self(4);
    /// A bit error: the level the controller sent is not the level it read back.
    pub const BIT: Self = Self(5);
    /// A stuff error: more than 5 equal bits in a row.
    pub const STUFF: Self = Self(6);
    /// A frame with the wrong CRC.
    pub const CRC: Self = Self(7);
    /// A frame with a fixed-form field of the wrong level.
    pub const FORM: Self = Self(8);
    /// The controller's error counters passed 127: it no longer flags errors actively.
    pub const ERROR_PASSIVE: Self = Self(9);
    /// A frame to send did not go out in time (the bus is busy or broken), and was dropped.
    pub const TX_TIMEOUT: Self = Self(10);
    /// An error that the controller does not say more of.
    pub const OTHER: Self = Self(11);
    /// The first of the codes a board defines itself.
    pub const BOARD: Self = Self(0x100);

    /// The name of a code of the table above, as `upkeep capture` shows it; `None` for others.
    pub fn name(self) -> Option<&'static str> {
        const NAMES: [&str; 11] = [
            "bus-off",
            "no-ack",
            "invalid-frame",
            "overrun",
            "bit",
            "stuff",
            "crc",
            "form",
            "error-passive",
            "tx-timeout",
            "other",
        ];
        let index = usize::try_from(self.0).ok()?.checked_sub(1)?;
        NAMES.get(index).copied()
    }
}

/// What happened on a CAN bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanEvent<'a> {
    /// A frame was received: its identifier, and its data (none for a remote frame, whose DLC is
    /// not recorded). Data beyond [`MAX_CAN_DATA`] bytes is not recorded.
    Rx(CanId, &'a [u8]),
    /// A frame was queued for sending.
    Tx(CanId, &'a [u8]),
    /// The controller reported an error.
    Error(CanError),
}

impl<'a> CanEvent<'a> {
    /// The kind of the event, on the wire.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Rx(..) => kind::CAN_RX,
            Self::Tx(..) => kind::CAN_TX,
            Self::Error(_) => kind::CAN_ERROR,
        }
    }

    /// Write the payload of the event to `out`; returns how many bytes.
    pub fn encode_payload(&self, out: &mut [u8; MAX_PAYLOAD]) -> usize {
        match *self {
            Self::Error(CanError(code)) => {
                out[..4].copy_from_slice(&code.to_le_bytes());
                4
            }
            Self::Rx(id, data) | Self::Tx(id, data) => {
                let data = &data[..data.len().min(MAX_CAN_DATA)];
                out[..4].copy_from_slice(&id.0.to_le_bytes());
                out[4..4 + data.len()].copy_from_slice(data);
                4 + data.len()
            }
        }
    }

    /// The event of `kind` with `payload`; `None` for kinds of other buses, and payloads that
    /// do not fit their kind.
    pub fn decode(kind: u8, payload: &'a [u8]) -> Option<Self> {
        match (kind, payload) {
            (kind::CAN_ERROR, &[c0, c1, c2, c3]) => {
                Some(Self::Error(CanError(u32::from_le_bytes([c0, c1, c2, c3]))))
            }
            (kind::CAN_RX | kind::CAN_TX, &[i0, i1, i2, i3, ref data @ ..])
                if data.len() <= MAX_CAN_DATA =>
            {
                let id = CanId(u32::from_le_bytes([i0, i1, i2, i3]));
                Some(if kind == kind::CAN_RX {
                    Self::Rx(id, data)
                } else {
                    Self::Tx(id, data)
                })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_names() {
        assert_eq!(CanError::BUS_OFF.name(), Some("bus-off"));
        assert_eq!(CanError::OTHER.name(), Some("other"));
        assert_eq!(CanError(0).name(), None);
        assert_eq!(CanError(12).name(), None);
        assert_eq!(CanError::BOARD.name(), None);
    }

    #[test]
    fn ids() {
        let id = CanId::extended(0x18ff_50e5).remote();
        assert_eq!(
            (id.id(), id.is_extended(), id.is_remote()),
            (0x18ff_50e5, true, true)
        );
        let id = CanId::standard(0xfff);
        assert_eq!(
            (id.id(), id.is_extended(), id.is_remote()),
            (0x7ff, false, false)
        );
    }
}
