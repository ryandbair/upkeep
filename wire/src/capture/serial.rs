//! Serial buses (asynchronous serial: UARTs, and protocols over them such as LIN): every
//! character, as the receiver tells it, idle gaps and breaks included.

use super::{MAX_PAYLOAD, kind};

/// What happened on a serial bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SerialEvent {
    /// The line went idle (the receiver's idle-gap detection).
    Gap,
    /// A character was received.
    Rx(u8),
    /// A character was received with a framing error (a low stop bit): the raw bits (data,
    /// parity, stop, from bit 0), or 0 where the receiver does not tell them. A character of
    /// all zero bits is a [`Break`](Self::Break), not a framing error.
    Framing(u16),
    /// A character was received with a parity error: the raw bits, or 0 where the receiver does
    /// not tell them.
    Parity(u16),
    /// A character was queued for sending (it goes out within a few character times). It also
    /// comes back as received, if the line echoes it.
    Tx(u8),
    /// The line was held low for a whole character at least, stop bit included: a break. LIN
    /// frames start with one; a shorted or undriven line shows as one too.
    Break,
}

impl SerialEvent {
    /// The kind of the event, on the wire.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Gap => kind::SERIAL_GAP,
            Self::Rx(_) => kind::SERIAL_RX,
            Self::Framing(_) => kind::SERIAL_FRAMING,
            Self::Parity(_) => kind::SERIAL_PARITY,
            Self::Tx(_) => kind::SERIAL_TX,
            Self::Break => kind::SERIAL_BREAK,
        }
    }

    /// Write the payload of the event to `out`; returns how many bytes.
    pub fn encode_payload(&self, out: &mut [u8; MAX_PAYLOAD]) -> usize {
        match *self {
            Self::Gap | Self::Break => 0,
            Self::Rx(byte) | Self::Tx(byte) => {
                out[0] = byte;
                1
            }
            Self::Framing(raw) | Self::Parity(raw) => {
                out[..2].copy_from_slice(&raw.to_le_bytes());
                2
            }
        }
    }

    /// The event of `kind` with `payload`; `None` for kinds of other buses, and payloads that
    /// do not fit their kind.
    pub fn decode(kind: u8, payload: &[u8]) -> Option<Self> {
        match (kind, payload) {
            (kind::SERIAL_GAP, []) => Some(Self::Gap),
            (kind::SERIAL_BREAK, []) => Some(Self::Break),
            (kind::SERIAL_RX, &[byte]) => Some(Self::Rx(byte)),
            (kind::SERIAL_TX, &[byte]) => Some(Self::Tx(byte)),
            (kind::SERIAL_FRAMING, &[r0, r1]) => Some(Self::Framing(u16::from_le_bytes([r0, r1]))),
            (kind::SERIAL_PARITY, &[r0, r1]) => Some(Self::Parity(u16::from_le_bytes([r0, r1]))),
            _ => None,
        }
    }
}
