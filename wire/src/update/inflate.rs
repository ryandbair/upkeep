//! Raw deflate, decoded as it arrives into a window of [`WINDOW`] bytes: what the payload of an
//! update is.

use core::mem::MaybeUninit;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

use super::WINDOW;

/// A raw deflate stream compressed with a window of at most [`WINDOW`] bytes, decoded piece by
/// piece. About 14.5 KiB: keep it in a static.
pub struct Inflater {
    state: DecompressorOxide,
    /// The output, wrapping: what matches refer back to.
    window: [u8; WINDOW],
    /// Where the next output goes in the window.
    pos: usize,
    done: bool,
}

/// The stream is not deflate, is cut short, or goes on past its end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InflateError;

impl Inflater {
    /// A decoder at the start of a stream.
    pub const fn new() -> Self {
        Self {
            // SAFETY: every field of the decompressor is an integer, an array of integers, or its
            // state, whose start is 0: all zeros is what `DecompressorOxide::new` makes ("with
            // all fields set to 0"). Made in place, as `new` would put its 10 KiB on the stack.
            state: unsafe { MaybeUninit::zeroed().assume_init() },
            window: [0; WINDOW],
            pos: 0,
            done: false,
        }
    }

    /// Start a new stream.
    pub fn reset(&mut self) {
        self.state.init();
        self.pos = 0;
        self.done = false;
    }

    /// Decode some of `input`, which it advances past what it took, and return what that gave
    /// (until the next call). `more`: more of the stream follows `input`.
    ///
    /// Call it again while it takes input or gives output; an empty output with nothing taken
    /// means it needs more input, or the stream ended ([`done`](Self::done)).
    pub fn inflate(&mut self, input: &mut &[u8], more: bool) -> Result<&[u8], InflateError> {
        if self.done {
            return if input.is_empty() {
                Ok(&[])
            } else {
                Err(InflateError)
            };
        }
        let flags = if more {
            inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
        } else {
            0
        };
        let (status, read, written) =
            decompress(&mut self.state, input, &mut self.window, self.pos, flags);
        *input = &input[read..];
        let start = self.pos;
        self.pos = (self.pos + written) & (WINDOW - 1);
        match status {
            TINFLStatus::Done => self.done = true,
            TINFLStatus::NeedsMoreInput | TINFLStatus::HasMoreOutput => {}
            _ => return Err(InflateError),
        }
        Ok(&self.window[start..start + written])
    }

    /// Whether the stream ended.
    pub fn done(&self) -> bool {
        self.done
    }
}

impl Default for Inflater {
    fn default() -> Self {
        Self::new()
    }
}
