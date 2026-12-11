//! A delta: the stream of the `bsdiff` crate (`bsdiff::diff`), applied as it arrives.
//!
//! The stream is a run of commands, each a control of three u64 (little-endian): `mix`,
//! `copy`, `seek` (sign and magnitude); then `mix` bytes that add, byte by byte (wrapping), to
//! the base from the base position on, which advances by `mix`; then `copy` bytes of the new
//! image as they are; then the base position moves by `seek`. The new image is what the commands
//! give, in order.

/// The bytes of a control.
const CONTROL_LEN: usize = 24;

/// Applies a delta, piece by piece, without buffering: each [`step`](Self::step) says what the
/// next bytes of the new image are.
pub struct Patcher {
    state: State,
    control: [u8; CONTROL_LEN],
    /// The bytes of `control` that arrived.
    filled: usize,
    /// The copy and the seek of the command in progress.
    copy: usize,
    seek: i64,
    /// Where the next mix reads the base.
    base_pos: usize,
    base_len: usize,
    /// The bytes of the new image so far, and in all.
    written: usize,
    len: usize,
}

#[derive(Clone, Copy)]
enum State {
    Control,
    Mix(usize),
    Copy(usize),
}

/// The next bytes of the new image.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<'a> {
    /// The input is used up: give more.
    More,
    /// These, as they are.
    Copy(&'a [u8]),
    /// These, each added to the byte of the base at its position from `base` on.
    Mix { base: usize, diff: &'a [u8] },
}

/// The delta does not make an image of the length it should, from a base of the length it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchError {
    /// It reads past the end of the base, or before its start.
    Base,
    /// It makes more than the image.
    TooLong,
    /// It ends early: within a command, or short of the image.
    Truncated,
}

impl Patcher {
    /// A delta from a base of `base_len` bytes to an image of `len` bytes.
    pub const fn new(base_len: usize, len: usize) -> Self {
        Self {
            state: State::Control,
            control: [0; CONTROL_LEN],
            filled: 0,
            copy: 0,
            seek: 0,
            base_pos: 0,
            base_len,
            written: 0,
            len,
        }
    }

    /// Take the next bytes of the delta from `input` (advancing it), and say what they make.
    /// Call it until it returns [`Step::More`].
    pub fn step<'a>(&mut self, input: &mut &'a [u8]) -> Result<Step<'a>, PatchError> {
        loop {
            match self.state {
                State::Control => {
                    if input.is_empty() {
                        return Ok(Step::More);
                    }
                    let n = (CONTROL_LEN - self.filled).min(input.len());
                    let (bytes, rest) = input.split_at(n);
                    self.control[self.filled..self.filled + n].copy_from_slice(bytes);
                    self.filled += n;
                    *input = rest;
                    if self.filled == CONTROL_LEN {
                        self.filled = 0;
                        self.start_command()?;
                    }
                }
                State::Mix(0) => self.state = State::Copy(self.copy),
                State::Copy(0) => {
                    self.base_pos = i64::try_from(self.base_pos)
                        .ok()
                        .and_then(|pos| pos.checked_add(self.seek))
                        .and_then(|pos| usize::try_from(pos).ok())
                        .ok_or(PatchError::Base)?;
                    self.state = State::Control;
                }
                State::Mix(left) => {
                    if input.is_empty() {
                        return Ok(Step::More);
                    }
                    let (diff, rest) = input.split_at(left.min(input.len()));
                    *input = rest;
                    let base = self.base_pos;
                    self.base_pos += diff.len();
                    self.written += diff.len();
                    self.state = State::Mix(left - diff.len());
                    return Ok(Step::Mix { base, diff });
                }
                State::Copy(left) => {
                    if input.is_empty() {
                        return Ok(Step::More);
                    }
                    let (bytes, rest) = input.split_at(left.min(input.len()));
                    *input = rest;
                    self.written += bytes.len();
                    self.state = State::Copy(left - bytes.len());
                    return Ok(Step::Copy(bytes));
                }
            }
        }
    }

    /// The control arrived: check the command it starts.
    fn start_command(&mut self) -> Result<(), PatchError> {
        let field =
            |i: usize| u64::from_le_bytes(self.control[i * 8..i * 8 + 8].try_into().unwrap());
        let (mix, copy, seek) = (field(0), field(1), field(2));
        let mix = usize::try_from(mix).map_err(|_| PatchError::TooLong)?;
        let copy = usize::try_from(copy).map_err(|_| PatchError::TooLong)?;
        let end = mix
            .checked_add(copy)
            .and_then(|n| n.checked_add(self.written));
        if end.is_none_or(|end| end > self.len) {
            return Err(PatchError::TooLong);
        }
        if self
            .base_pos
            .checked_add(mix)
            .is_none_or(|end| end > self.base_len)
        {
            return Err(PatchError::Base);
        }
        let magnitude = (seek & !(1 << 63)) as i64;
        self.seek = if seek >> 63 == 0 {
            magnitude
        } else {
            -magnitude
        };
        self.copy = copy;
        self.state = State::Mix(mix);
        Ok(())
    }

    /// The delta ended: check that it made the whole image.
    pub fn finish(&self) -> Result<(), PatchError> {
        let between_commands = match self.state {
            State::Control => self.filled == 0,
            // The last command's seek, which nothing follows
            State::Copy(0) => true,
            State::Mix(_) | State::Copy(_) => false,
        };
        if between_commands && self.written == self.len {
            Ok(())
        } else {
            Err(PatchError::Truncated)
        }
    }
}
