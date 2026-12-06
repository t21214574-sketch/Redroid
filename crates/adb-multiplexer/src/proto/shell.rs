//! `shell_v2` stream framing.
//!
//! Once a peer opens `shell,v2,...`, the stream payload is no longer a byte
//! pipe: both directions carry `[u8 id][u32 len][payload]` frames. That is what
//! makes separate stdout/stderr, a real exit status and PTY resizes possible
//! without shelling out to `echo $?`.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::ProtocolError;

/// Length of a v2 frame header: one opcode byte plus a `u32` length.
pub const V2_HEADER_LEN: usize = 5;

/// v2 frame opcodes, as used by `adbd`'s `ShellProtocol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShellV2Op {
    /// Host -> device: stdin bytes.
    Stdin = 0,
    /// Device -> host: stdout bytes.
    Stdout = 1,
    /// Device -> host: stderr bytes.
    Stderr = 2,
    /// Device -> host: exit status (`u8` in the payload).
    Exit = 3,
    /// Host -> device: close stdin.
    CloseStdin = 4,
    /// Host -> device: window size, four `u16` values.
    WindowSize = 5,
}

/// One decoded v2 frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellV2Frame {
    /// Opcode.
    pub op: ShellV2Op,
    /// Frame payload.
    pub payload: Bytes,
}

/// Incremental `shell_v2` codec.
pub trait ShellV2Codec: Send {
    /// Parse one frame from the front of `buf`; `Ok(None)` needs more bytes.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::PayloadTooLarge`] and [`ProtocolError::Truncated`].
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<ShellV2Frame>, ProtocolError>;

    /// Serialise one frame.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::PayloadTooLarge`].
    fn encode(&mut self, frame: &ShellV2Frame, buf: &mut BytesMut) -> Result<(), ProtocolError>;
}

impl ShellV2Op {
    /// Decode a raw opcode.
    pub fn from_wire(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Stdin),
            1 => Some(Self::Stdout),
            2 => Some(Self::Stderr),
            3 => Some(Self::Exit),
            4 => Some(Self::CloseStdin),
            5 => Some(Self::WindowSize),
            _ => None,
        }
    }

    /// Raw wire opcode.
    pub fn as_wire(self) -> u8 {
        self as u8
    }
}

/// Bounded `shell_v2` framer.
///
/// `max_payload` comes from the transport configuration. A frame that declares
/// more is rejected **before** the bytes arrive, so a peer cannot make the host
/// grow a buffer by announcing a huge length.
pub struct ShellV2Framer {
    max_payload: usize,
}

impl ShellV2Framer {
    /// Create a framer with an explicit payload ceiling.
    pub fn new(max_payload: usize) -> Self {
        Self { max_payload }
    }

    /// Configured payload ceiling.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }
}

impl ShellV2Codec for ShellV2Framer {
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<ShellV2Frame>, ProtocolError> {
        if buf.len() < V2_HEADER_LEN {
            return Ok(None);
        }

        let op_raw = buf[0];
        let len = {
            let mut header = &buf[1..V2_HEADER_LEN];
            header.get_u32_le() as usize
        };

        // Reject an impossible declaration before waiting for the payload: this
        // is the difference between a bounded and an unbounded buffer.
        if len > self.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                len,
                limit: self.max_payload,
            });
        }

        let total = V2_HEADER_LEN + len;
        if buf.len() < total {
            return Ok(None);
        }

        let op = ShellV2Op::from_wire(op_raw).ok_or(ProtocolError::UnknownShellOpcode(op_raw))?;

        let mut frame = buf.split_to(total);
        let payload = frame.split_off(V2_HEADER_LEN).freeze();

        Ok(Some(ShellV2Frame { op, payload }))
    }

    fn encode(&mut self, frame: &ShellV2Frame, buf: &mut BytesMut) -> Result<(), ProtocolError> {
        let len = frame.payload.len();
        if len > self.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                len,
                limit: self.max_payload,
            });
        }
        let len_u32 = u32::try_from(len).map_err(|_| ProtocolError::PayloadTooLarge {
            len,
            limit: self.max_payload,
        })?;

        buf.reserve(V2_HEADER_LEN + len);
        buf.put_u8(frame.op.as_wire());
        buf.put_u32_le(len_u32);
        buf.put_slice(&frame.payload);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    // Tests are allowed to panic: a failing assertion is the point. The strict
    // production lints (`unwrap_used`, `expect_used`, `panic`) are enforced on
    // non-test code only.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    fn framer() -> ShellV2Framer {
        ShellV2Framer::new(64 * 1024)
    }

    fn frame(op: ShellV2Op, payload: &[u8]) -> ShellV2Frame {
        ShellV2Frame {
            op,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    fn encoded(value: &ShellV2Frame) -> BytesMut {
        let mut codec = framer();
        let mut buf = BytesMut::new();
        codec.encode(value, &mut buf).unwrap();
        buf
    }

    #[test]
    fn round_trips_every_opcode() {
        let opcodes = [
            ShellV2Op::Stdin,
            ShellV2Op::Stdout,
            ShellV2Op::Stderr,
            ShellV2Op::Exit,
            ShellV2Op::CloseStdin,
            ShellV2Op::WindowSize,
        ];

        for op in opcodes {
            let original = frame(op, b"payload");
            let mut codec = framer();
            let mut buf = BytesMut::new();

            codec.encode(&original, &mut buf).unwrap();
            let decoded = codec.decode(&mut buf).unwrap().unwrap();

            assert_eq!(
                decoded, original,
                "opcode {op:?} did not survive a round trip"
            );
            assert!(buf.is_empty(), "decoder must consume the whole frame");
        }
    }

    #[test]
    fn round_trips_empty_payload() {
        let original = frame(ShellV2Op::CloseStdin, b"");
        let mut codec = framer();
        let mut buf = encoded(&original);

        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert!(buf.is_empty());
    }

    #[test]
    fn waits_for_the_full_header() {
        let mut codec = framer();
        let mut buf = encoded(&frame(ShellV2Op::Stdout, b"hello"));
        let mut partial = buf.split_to(V2_HEADER_LEN - 1);

        assert!(codec.decode(&mut partial).unwrap().is_none());
        assert!(!partial.is_empty(), "incomplete frame must stay buffered");
    }

    #[test]
    fn waits_for_the_full_payload_then_completes() {
        let mut codec = framer();
        let original = frame(ShellV2Op::Stdout, b"hello");
        let mut buf = encoded(&original);
        let tail = buf.split_off(buf.len() - 1);

        assert!(codec.decode(&mut buf).unwrap().is_none());

        buf.extend_from_slice(&tail);
        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_unknown_opcode() {
        let mut codec = framer();
        let mut buf = BytesMut::from(&[0x09u8, 0x00, 0x00, 0x00, 0x00][..]);

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(err, ProtocolError::UnknownShellOpcode(9)));
    }

    #[test]
    fn rejects_oversize_declared_length_before_buffering() {
        let mut codec = ShellV2Framer::new(16);
        // Opcode + declared length of 1 MiB, but only the header is on the wire.
        let mut buf = BytesMut::new();
        buf.put_u8(ShellV2Op::Stdout.as_wire());
        buf.put_u32_le(1024 * 1024);

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::PayloadTooLarge {
                len: 1048576,
                limit: 16
            }
        ));
        assert_eq!(buf.len(), V2_HEADER_LEN, "nothing may be consumed on error");
    }

    #[test]
    fn encode_rejects_oversize_payload() {
        let mut codec = ShellV2Framer::new(4);
        let mut buf = BytesMut::new();

        let err = codec
            .encode(&frame(ShellV2Op::Stdout, b"too long"), &mut buf)
            .unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::PayloadTooLarge { len: 8, limit: 4 }
        ));
        assert!(
            buf.is_empty(),
            "failed encode must not leave a partial frame"
        );
    }

    #[test]
    fn decodes_two_frames_from_one_buffer() {
        let mut codec = framer();
        let mut buf = BytesMut::new();
        let first = frame(ShellV2Op::Stdout, b"one");
        let second = frame(ShellV2Op::Stderr, b"two");
        codec.encode(&first, &mut buf).unwrap();
        codec.encode(&second, &mut buf).unwrap();

        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), first);
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), second);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn window_size_frame_carries_eight_bytes() {
        // 4 x u16 little-endian: rows, cols, x_pixels, y_pixels.
        let mut payload = BytesMut::new();
        for value in [1080u16, 1920, 0, 0] {
            payload.put_u16_le(value);
        }
        let original = ShellV2Frame {
            op: ShellV2Op::WindowSize,
            payload: payload.freeze(),
        };

        let mut codec = framer();
        let mut buf = encoded(&original);
        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert_eq!(decoded.payload.len(), 8);
    }

    #[test]
    fn opcode_wire_mapping_is_bijective() {
        let opcodes = [
            ShellV2Op::Stdin,
            ShellV2Op::Stdout,
            ShellV2Op::Stderr,
            ShellV2Op::Exit,
            ShellV2Op::CloseStdin,
            ShellV2Op::WindowSize,
        ];

        for op in opcodes {
            assert_eq!(ShellV2Op::from_wire(op.as_wire()), Some(op));
        }
        for raw in 6u8..=255 {
            assert_eq!(
                ShellV2Op::from_wire(raw),
                None,
                "opcode {raw} must be unknown"
            );
        }
    }
}
