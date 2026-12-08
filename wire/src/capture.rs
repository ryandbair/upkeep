//! The bus capture service: a spy on the buses that the firmware drives, below any framing, so
//! frames of unknown types or lengths, or garbled ones, show as they were. Serial buses record
//! characters, idle gaps and character errors; CAN buses record frames and errors, whose codes
//! ([`CanError`]) are the same on every board.
//!
//! On TCP [`PORT`]: the device sends its [`Descriptor`](crate::device::Descriptor); the client
//! sends its [`Subscription`], and again whenever it changes it; the device sends records, as its
//! buses go. One client at a time: a new one takes over, and the device closes the connection of
//! the old one cleanly (it resets it on errors).
//!
//! A record is a [`Header`] of [`HEADER_LEN`] bytes, then its payload, whose length the header
//! says, so clients skip the kinds of [`Event`] that they do not know:
//!
//! | offset | bytes | |
//! |---|---|---|
//! | 0 | 8 | time: µs since boot |
//! | 8 | 1 | channel: 1 to 32 (0 for [`Event::Lost`]) |
//! | 9 | 1 | kind: see [`kind`] |
//! | 10 | 2 | payload length |
//! | 12 | | payload |

/// The TCP port of the capture service.
pub const PORT: u16 = 19023;

/// The bytes of a [`Header`].
pub const HEADER_LEN: usize = 12;

/// The most data bytes of a CAN frame (CAN FD).
pub const MAX_CAN_DATA: usize = 64;

/// The longest payload of the events of this version.
pub const MAX_PAYLOAD: usize = 4 + MAX_CAN_DATA;

/// The longest record of this version.
pub const MAX_RECORD_LEN: usize = HEADER_LEN + MAX_PAYLOAD;

/// The bytes of a [`Subscription`].
pub const SUBSCRIPTION_LEN: usize = 8;

/// What a client watches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Subscription {
    /// The channels to record: bit n - 1 for channel n.
    pub channels: u32,
    /// The channels the firmware should not transmit on while the client watches, to see the
    /// other devices alone.
    pub passive: u32,
}

impl Subscription {
    pub fn encode(&self) -> [u8; SUBSCRIPTION_LEN] {
        let [c0, c1, c2, c3] = self.channels.to_le_bytes();
        let [p0, p1, p2, p3] = self.passive.to_le_bytes();
        [c0, c1, c2, c3, p0, p1, p2, p3]
    }

    /// The subscription in `bytes`; passive channels that are not watched are not passive.
    pub fn decode(bytes: &[u8; SUBSCRIPTION_LEN]) -> Self {
        let [c0, c1, c2, c3, p0, p1, p2, p3] = *bytes;
        let channels = u32::from_le_bytes([c0, c1, c2, c3]);
        Self {
            channels,
            passive: u32::from_le_bytes([p0, p1, p2, p3]) & channels,
        }
    }

    /// The bit of `channel` (1 to 32) in the masks; none for other channels.
    pub fn bit(channel: u8) -> u32 {
        1u32.checked_shl(u32::from(channel).wrapping_sub(1))
            .unwrap_or(0)
    }
}

/// The kinds of [`Event`], as they are on the wire.
pub mod kind {
    pub const GAP: u8 = 0;
    pub const RX: u8 = 1;
    pub const FRAMING: u8 = 2;
    pub const PARITY: u8 = 3;
    pub const TX: u8 = 4;
    pub const LOST: u8 = 5;
    pub const CAN_RX: u8 = 6;
    pub const CAN_TX: u8 = 7;
    pub const CAN_ERROR: u8 = 8;
}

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

/// An error a CAN controller reported ([`Event::CanError`]). The codes are the same on every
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

/// What happened on a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A serial line went idle (the receiver's idle-gap detection).
    Gap,
    /// A character was received.
    Rx(u8),
    /// A character was received with a framing error (a low stop bit): the raw bits, if the
    /// receiver has them.
    Framing(u16),
    /// A character was received with a parity error: the raw bits, if the receiver has them.
    Parity(u16),
    /// A character was queued for sending (it goes out within a few character times). It also
    /// comes back as received, if the line echoes it.
    Tx(u8),
    /// Records the device dropped while the client was too slow: how many. On channel 0, where
    /// the dropped records were.
    Lost(u32),
    /// A CAN frame was received: its identifier, and its data (none for a remote frame, whose
    /// DLC is not recorded). Data beyond [`MAX_CAN_DATA`] bytes is not recorded.
    CanRx(CanId, &'a [u8]),
    /// A CAN frame was queued for sending.
    CanTx(CanId, &'a [u8]),
    /// The CAN controller reported an error.
    CanError(CanError),
    /// An event of a kind this version does not know, or a payload that does not fit its kind.
    Unknown { kind: u8, payload: &'a [u8] },
}

impl<'a> Event<'a> {
    /// The kind of the event, on the wire.
    pub fn kind(&self) -> u8 {
        match self {
            Self::Gap => kind::GAP,
            Self::Rx(_) => kind::RX,
            Self::Framing(_) => kind::FRAMING,
            Self::Parity(_) => kind::PARITY,
            Self::Tx(_) => kind::TX,
            Self::Lost(_) => kind::LOST,
            Self::CanRx(..) => kind::CAN_RX,
            Self::CanTx(..) => kind::CAN_TX,
            Self::CanError(_) => kind::CAN_ERROR,
            Self::Unknown { kind, .. } => *kind,
        }
    }

    /// Write the payload of the event to `out`; returns how many bytes.
    pub fn encode_payload(&self, out: &mut [u8; MAX_PAYLOAD]) -> usize {
        let mut put = |bytes: &[u8]| {
            let len = bytes.len().min(MAX_PAYLOAD);
            out[..len].copy_from_slice(&bytes[..len]);
            len
        };
        match *self {
            Self::Gap => 0,
            Self::Rx(byte) | Self::Tx(byte) => put(&[byte]),
            Self::Framing(raw) | Self::Parity(raw) => put(&raw.to_le_bytes()),
            Self::Lost(count) | Self::CanError(CanError(count)) => put(&count.to_le_bytes()),
            Self::CanRx(id, data) | Self::CanTx(id, data) => {
                let data = &data[..data.len().min(MAX_CAN_DATA)];
                out[..4].copy_from_slice(&id.0.to_le_bytes());
                out[4..4 + data.len()].copy_from_slice(data);
                4 + data.len()
            }
            Self::Unknown { payload, .. } => put(payload),
        }
    }

    /// The event of `kind` with `payload`.
    pub fn decode(kind: u8, payload: &'a [u8]) -> Self {
        let event = match (kind, payload) {
            (kind::GAP, []) => Some(Self::Gap),
            (kind::RX, &[byte]) => Some(Self::Rx(byte)),
            (kind::TX, &[byte]) => Some(Self::Tx(byte)),
            (kind::FRAMING, &[r0, r1]) => Some(Self::Framing(u16::from_le_bytes([r0, r1]))),
            (kind::PARITY, &[r0, r1]) => Some(Self::Parity(u16::from_le_bytes([r0, r1]))),
            (kind::LOST, &[c0, c1, c2, c3]) => {
                Some(Self::Lost(u32::from_le_bytes([c0, c1, c2, c3])))
            }
            (kind::CAN_ERROR, &[c0, c1, c2, c3]) => {
                Some(Self::CanError(CanError(u32::from_le_bytes([
                    c0, c1, c2, c3,
                ]))))
            }
            (kind::CAN_RX | kind::CAN_TX, &[i0, i1, i2, i3, ref data @ ..])
                if data.len() <= MAX_CAN_DATA =>
            {
                let id = CanId(u32::from_le_bytes([i0, i1, i2, i3]));
                Some(if kind == kind::CAN_RX {
                    Self::CanRx(id, data)
                } else {
                    Self::CanTx(id, data)
                })
            }
            _ => None,
        };
        event.unwrap_or(Self::Unknown { kind, payload })
    }
}

/// The header of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// µs since boot.
    pub time_us: u64,
    pub channel: u8,
    pub kind: u8,
    /// The bytes of the payload that follows.
    pub len: u16,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[..8].copy_from_slice(&self.time_us.to_le_bytes());
        bytes[8] = self.channel;
        bytes[9] = self.kind;
        bytes[10..].copy_from_slice(&self.len.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        let [t @ .., channel, kind, l0, l1] = *bytes;
        Self {
            time_us: u64::from_le_bytes(t),
            channel,
            kind,
            len: u16::from_le_bytes([l0, l1]),
        }
    }
}

/// Write the record of `event` on `channel` at `time_us` to `out`; returns how many bytes.
pub fn encode(time_us: u64, channel: u8, event: &Event, out: &mut [u8; MAX_RECORD_LEN]) -> usize {
    let (header, payload) = out.split_first_chunk_mut::<HEADER_LEN>().unwrap();
    let len = event.encode_payload(payload.first_chunk_mut().unwrap());
    *header = Header {
        time_us,
        channel,
        kind: event.kind(),
        len: len as u16,
    }
    .encode();
    HEADER_LEN + len
}

/// The records a device has not sent yet, oldest first, in a ring of `N` bytes. Records that do
/// not fit are dropped and counted, and an [`Event::Lost`] record takes their place once there
/// is room again.
pub struct Queue<const N: usize> {
    buf: [u8; N],
    /// The oldest byte.
    start: usize,
    len: usize,
    lost: u32,
}

impl<const N: usize> Default for Queue<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Queue<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            start: 0,
            len: 0,
            lost: 0,
        }
    }

    /// The bytes waiting.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Queue the record of `event` on `channel` at `time_us`, or count it as lost if it does not
    /// fit (with the record of the earlier losses, which goes first).
    pub fn push(&mut self, time_us: u64, channel: u8, event: &Event) {
        let mut record = [0; MAX_RECORD_LEN];
        let len = encode(time_us, channel, event, &mut record);

        if self.lost > 0 {
            let mut lost = [0; MAX_RECORD_LEN];
            let lost_len = encode(time_us, 0, &Event::Lost(self.lost), &mut lost);
            if N - self.len < lost_len + len {
                self.lost = self.lost.saturating_add(1);
                return;
            }
            self.put(&lost[..lost_len]);
            self.lost = 0;
        }

        if N - self.len < len {
            self.lost = 1;
            return;
        }
        self.put(&record[..len]);
    }

    fn put(&mut self, bytes: &[u8]) {
        let at = (self.start + self.len) % N;
        let first = bytes.len().min(N - at);
        self.buf[at..at + first].copy_from_slice(&bytes[..first]);
        self.buf[..bytes.len() - first].copy_from_slice(&bytes[first..]);
        self.len += bytes.len();
    }

    /// Move the oldest bytes to `out`, up to the end of the ring (the rest comes with the next
    /// call); returns how many. They may end inside a record: it is a stream.
    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let len = self.len.min(N - self.start).min(out.len());
        out[..len].copy_from_slice(&self.buf[self.start..self.start + len]);
        self.start = (self.start + len) % N;
        self.len -= len;
        len
    }

    /// Drop everything, the count of lost records too.
    pub fn clear(&mut self) {
        self.start = 0;
        self.len = 0;
        self.lost = 0;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// Decode a stream of records into (time, channel, event) with owned payloads.
    fn decode_all(mut bytes: &[u8]) -> Vec<(u64, u8, u8, Vec<u8>)> {
        let mut records = Vec::new();
        while !bytes.is_empty() {
            let (header, rest) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
            let header = Header::decode(header);
            let (payload, rest) = rest.split_at(header.len as usize);
            records.push((
                header.time_us,
                header.channel,
                header.kind,
                payload.to_vec(),
            ));
            bytes = rest;
        }
        records
    }

    fn round_trip(event: Event) {
        let mut record = [0; MAX_RECORD_LEN];
        let len = encode(0x0102_0304_0506_0708, 7, &event, &mut record);
        let (header, payload) = record[..len].split_first_chunk::<HEADER_LEN>().unwrap();
        let header = Header::decode(header);
        assert_eq!(header.time_us, 0x0102_0304_0506_0708);
        assert_eq!(header.channel, 7);
        assert_eq!(header.len as usize, payload.len());
        assert_eq!(Event::decode(header.kind, payload), event);
    }

    #[test]
    fn events_round_trip() {
        round_trip(Event::Gap);
        round_trip(Event::Rx(0xde));
        round_trip(Event::Tx(0x7e));
        round_trip(Event::Framing(0x3a5));
        round_trip(Event::Parity(0x1ff));
        round_trip(Event::Lost(70_000));
        round_trip(Event::CanError(CanError::BUS_OFF));
        round_trip(Event::CanError(CanError(0x8000_0001)));
        round_trip(Event::CanRx(CanId::standard(0x123), &[1, 2, 3]));
        round_trip(Event::CanTx(CanId::extended(0x18ff_50e5), &[0; 8]));
        round_trip(Event::CanRx(CanId::standard(0x7ff).remote(), &[]));
        round_trip(Event::CanRx(
            CanId::extended(0x1fff_ffff),
            &[0xaa; MAX_CAN_DATA],
        ));
    }

    #[test]
    fn serial_records_keep_their_layout() {
        let mut record = [0; MAX_RECORD_LEN];
        let len = encode(1_000_000, 2, &Event::Parity(0x3a5), &mut record);
        assert_eq!(
            &record[..len],
            &[
                0x40,
                0x42,
                0x0f,
                0,
                0,
                0,
                0,
                0,
                2,
                kind::PARITY,
                2,
                0,
                0xa5,
                0x03
            ]
        );
    }

    #[test]
    fn can_error_names() {
        assert_eq!(CanError::BUS_OFF.name(), Some("bus-off"));
        assert_eq!(CanError::OTHER.name(), Some("other"));
        assert_eq!(CanError(0).name(), None);
        assert_eq!(CanError(12).name(), None);
        assert_eq!(CanError::BOARD.name(), None);
    }

    #[test]
    fn can_ids() {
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

    #[test]
    fn unknown_kinds_and_bad_payloads_pass_through() {
        assert_eq!(
            Event::decode(200, &[1, 2, 3]),
            Event::Unknown {
                kind: 200,
                payload: &[1, 2, 3]
            }
        );
        assert_eq!(
            Event::decode(kind::RX, &[1, 2]),
            Event::Unknown {
                kind: kind::RX,
                payload: &[1, 2]
            }
        );
        assert_eq!(
            Event::decode(kind::CAN_RX, &[1, 2]),
            Event::Unknown {
                kind: kind::CAN_RX,
                payload: &[1, 2]
            }
        );
    }

    #[test]
    fn can_data_beyond_can_fd_is_cut() {
        let data = [5; MAX_CAN_DATA + 10];
        let mut record = [0; MAX_RECORD_LEN];
        let len = encode(0, 1, &Event::CanTx(CanId::standard(1), &data), &mut record);
        assert_eq!(len, MAX_RECORD_LEN);
    }

    #[test]
    fn subscription_passive_needs_watching() {
        let subscription = Subscription {
            channels: 0b0011,
            passive: 0b0110,
        };
        assert_eq!(
            Subscription::decode(&subscription.encode()),
            Subscription {
                channels: 0b0011,
                passive: 0b0010
            }
        );
        assert_eq!(Subscription::bit(1), 1);
        assert_eq!(Subscription::bit(32), 1 << 31);
        assert_eq!(Subscription::bit(0), 0);
        assert_eq!(Subscription::bit(33), 0);
    }

    /// Records of different lengths wrap around the end of the ring, and come out whole and in
    /// order, through a small buffer.
    #[test]
    fn queue_wraps_around() {
        let mut queue = Queue::<100>::new();
        let mut out = Vec::new();
        let mut chunk = [0; 7];
        for i in 0..50u8 {
            if i % 3 == 0 {
                queue.push(
                    u64::from(i),
                    1,
                    &Event::CanRx(CanId::standard(u16::from(i)), &[i; 5]),
                );
            } else {
                queue.push(u64::from(i), 2, &Event::Rx(i));
            }
            // Drain a little at a time, so the ring keeps wrapping
            for _ in 0..3 {
                let n = queue.pop(&mut chunk);
                out.extend_from_slice(&chunk[..n]);
            }
        }
        while !queue.is_empty() {
            let n = queue.pop(&mut chunk);
            out.extend_from_slice(&chunk[..n]);
        }

        let records = decode_all(&out);
        assert_eq!(records.len(), 50);
        for (i, (time, channel, kind, payload)) in records.into_iter().enumerate() {
            let i = i as u8;
            assert_eq!(time, u64::from(i));
            if i % 3 == 0 {
                assert_eq!((channel, kind), (1, kind::CAN_RX));
                assert_eq!(&payload[4..], &[i; 5]);
            } else {
                assert_eq!((channel, kind, payload), (2, kind::RX, std::vec![i]));
            }
        }
    }

    /// What does not fit is counted, and the count goes where the records were missing, before
    /// the next record.
    #[test]
    fn queue_counts_what_it_drops() {
        // Room for 4 records of 13 bytes
        let mut queue = Queue::<52>::new();
        for i in 0..7u8 {
            queue.push(u64::from(i), 1, &Event::Rx(i));
        }
        assert_eq!(queue.len(), 52);

        let mut out = [0; 64];
        let mut drained = Vec::new();
        let n = queue.pop(&mut out[..26]);
        drained.extend_from_slice(&out[..n]);
        // Room for this record (13 bytes), but not with the lost record (16) first: lost too
        queue.push(7, 1, &Event::Rx(7));
        let n = queue.pop(&mut out[..13]);
        drained.extend_from_slice(&out[..n]);
        queue.push(8, 1, &Event::Rx(8));
        while !queue.is_empty() {
            let n = queue.pop(&mut out);
            drained.extend_from_slice(&out[..n]);
        }

        let records = decode_all(&drained);
        let events: Vec<_> = records
            .iter()
            .map(|(time, channel, kind, payload)| {
                (
                    *time,
                    *channel,
                    Event::decode(*kind, payload).kind(),
                    payload.clone(),
                )
            })
            .collect();
        assert_eq!(
            events,
            [
                (0, 1, kind::RX, std::vec![0]),
                (1, 1, kind::RX, std::vec![1]),
                (2, 1, kind::RX, std::vec![2]),
                (3, 1, kind::RX, std::vec![3]),
                (8, 0, kind::LOST, 4u32.to_le_bytes().to_vec()),
                (8, 1, kind::RX, std::vec![8]),
            ]
        );
    }

    #[test]
    fn clear_forgets_the_losses() {
        let mut queue = Queue::<13>::new();
        queue.push(0, 1, &Event::Rx(0));
        queue.push(1, 1, &Event::Rx(1));
        queue.clear();
        queue.push(2, 1, &Event::Rx(2));
        let mut out = [0; 32];
        let n = queue.pop(&mut out);
        assert_eq!(decode_all(&out[..n]), [(2, 1, kind::RX, std::vec![2])]);
    }
}
