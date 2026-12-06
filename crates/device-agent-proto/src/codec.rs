//! Length-prefixed frame codec.
//!
//! `pub fn decode` is incremental: it returns `Ok(None)` until a whole frame is
//! buffered, and never consumes a partial one, so the same codec serves a socket
//! driver and a unit test that feeds hand-written bytes.

use bytes::{BufMut, BytesMut};
use thiserror::Error;

use crate::wire::{Frame, MAX_FRAME_BYTES};

/// Codec failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// A frame (or its declared length) exceeds the configured limit.
    #[error("frame of {len} bytes exceeds the limit {limit}")]
    TooLarge {
        /// Declared or actual size.
        len: usize,
        /// Configured limit.
        limit: usize,
    },
    /// Serialisation failed; a bug on our side, never the peer's input.
    #[error("cannot encode frame: {0}")]
    Encode(String),
    /// The peer sent bytes that are not a valid frame.
    #[error("cannot decode frame: {0}")]
    Decode(String),
    /// Protocol revisions differ.
    #[error("protocol version mismatch: peer speaks {peer}, this build speaks {ours}")]
    VersionMismatch {
        /// Revision the peer announced.
        peer: u16,
        /// Revision this build announces.
        ours: u16,
    },
    /// Both sides speak the same revision but not the required capability.
    #[error("capability {0:?} was not negotiated")]
    Unsupported(crate::wire::Capability),
}

/// Stateless-ish frame codec; holds only the size limit, so one instance can
/// serve a whole connection.
#[derive(Debug, Clone)]
pub struct FrameCodec {
    max_frame: usize,
}

impl Default for FrameCodec {
    fn default() -> Self {
        Self::new(MAX_FRAME_BYTES)
    }
}

impl FrameCodec {
    /// Create a codec with an explicit frame ceiling.
    pub fn new(max_frame: usize) -> Self {
        Self { max_frame }
    }

    /// Configured ceiling.
    pub fn max_frame(&self) -> usize {
        self.max_frame
    }

    /// Append one frame to `out`.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] when the encoded body exceeds the limit,
    /// [`ProtoError::Encode`] when postcard fails.
    pub fn encode(&self, frame: &Frame, out: &mut BytesMut) -> Result<(), ProtoError> {
        let body =
            postcard::to_stdvec(frame).map_err(|error| ProtoError::Encode(error.to_string()))?;
        if body.len() > self.max_frame {
            return Err(ProtoError::TooLarge {
                len: body.len(),
                limit: self.max_frame,
            });
        }
        let len = u32::try_from(body.len()).map_err(|_| ProtoError::TooLarge {
            len: body.len(),
            limit: self.max_frame,
        })?;

        out.reserve(4 + body.len());
        out.put_u32_le(len);
        out.put_slice(&body);
        Ok(())
    }

    /// Parse one frame from the front of `buf`.
    ///
    /// Returns `Ok(None)` when more bytes are needed; a declared length above
    /// the limit is refused **before** waiting for the body, so a peer cannot
    /// make the host grow a buffer by announcing a huge frame.
    ///
    /// # Errors
    ///
    /// [`ProtoError::TooLarge`] or [`ProtoError::Decode`].
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Frame>, ProtoError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let declared = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if declared > self.max_frame {
            return Err(ProtoError::TooLarge {
                len: declared,
                limit: self.max_frame,
            });
        }
        let total = 4 + declared;
        if buf.len() < total {
            return Ok(None);
        }

        let mut frame_bytes = buf.split_to(total);
        let body = frame_bytes.split_off(4);
        let frame =
            postcard::from_bytes(&body).map_err(|error| ProtoError::Decode(error.to_string()))?;

        Ok(Some(frame))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use crate::wire::{
        Capability, Channel, ExecSpec, ExitWire, Hello, Method, RebootModeWire, Reply, RequestId,
        StatWire, StreamId, Tty, WireError, PROTOCOL_VERSION,
    };

    use super::*;

    fn codec() -> FrameCodec {
        FrameCodec::default()
    }

    fn round_trip(frame: &Frame) -> Frame {
        let mut buffer = BytesMut::new();
        codec().encode(frame, &mut buffer).expect("encode");
        codec()
            .decode(&mut buffer)
            .expect("decode")
            .expect("complete")
    }

    #[test]
    fn round_trips_every_frame_shape() {
        let hello = Hello {
            protocol_version: PROTOCOL_VERSION,
            build: "agent-0.1.0".to_owned(),
            capabilities: vec![Capability::Exec, Capability::Pty, Capability::Fs],
        };

        let frames = [
            Frame::Hello(hello.clone()),
            Frame::HelloAck(hello),
            Frame::Request {
                id: RequestId(1),
                method: Method::Exec(ExecSpec {
                    command: "pm list packages".to_owned(),
                    tty: Some(Tty {
                        term: "xterm-256color".to_owned(),
                        rows: 24,
                        cols: 80,
                    }),
                    env: vec![("A".to_owned(), "1".to_owned())],
                    cwd: Some("/sdcard".to_owned()),
                    timeout_ms: Some(5_000),
                }),
            },
            Frame::Request {
                id: RequestId(2),
                method: Method::Stat {
                    path: "/sdcard/a".to_owned(),
                },
            },
            Frame::Response {
                id: RequestId(2),
                outcome: Ok(Reply::Stat {
                    stat: Some(StatWire {
                        mode: 0o100644,
                        size: 12,
                        mtime: 1_700_000_000,
                    }),
                }),
            },
            Frame::Response {
                id: RequestId(3),
                outcome: Err(WireError::NotFound("no such file".to_owned())),
            },
            Frame::Opened {
                id: RequestId(4),
                stream: StreamId(7),
                window: 4096,
            },
            Frame::Data {
                stream: StreamId(7),
                channel: Channel::Stdout,
                bytes: b"hello".to_vec(),
            },
            Frame::End {
                stream: StreamId(7),
                channel: Channel::Stderr,
            },
            Frame::Exit {
                stream: StreamId(7),
                status: ExitWire {
                    code: 0,
                    signal: None,
                },
            },
            Frame::Credit {
                stream: StreamId(7),
                bytes: 4096,
            },
            Frame::Cancel { id: RequestId(5) },
            Frame::Ping,
            Frame::Pong,
        ];

        for frame in frames {
            assert_eq!(round_trip(&frame), frame);
        }
    }

    #[test]
    fn decodes_every_method_variant() {
        for method in [
            Method::List {
                path: "/sdcard".to_owned(),
            },
            Method::OpenRead {
                path: "/sdcard/a".to_owned(),
            },
            Method::OpenWrite {
                path: "/sdcard/a".to_owned(),
                mode: 0o644,
                mtime: Some(5),
            },
            Method::OpenService {
                name: "abb".to_owned(),
                params: "com.example/.Service".to_owned(),
            },
            Method::Reboot {
                mode: RebootModeWire::Recovery,
            },
            Method::Shutdown,
            Method::Health,
        ] {
            let frame = Frame::Request {
                id: RequestId(9),
                method,
            };
            assert_eq!(round_trip(&frame), frame);
        }
    }

    #[test]
    fn waits_for_the_whole_frame() {
        let frame = Frame::Data {
            stream: StreamId(1),
            channel: Channel::Stdin,
            bytes: b"payload".to_vec(),
        };
        let mut encoded = BytesMut::new();
        codec().encode(&frame, &mut encoded).expect("encode");
        let total = encoded.len();

        // Header incomplete: nothing may be consumed.
        let mut short = encoded.clone().split_to(3);
        assert!(codec().decode(&mut short).expect("short header").is_none());
        assert_eq!(short.len(), 3);

        // Header complete, body one byte short.
        let mut almost = encoded.clone();
        let tail = almost.split_off(total - 1);
        assert!(codec().decode(&mut almost).expect("short body").is_none());
        assert_eq!(almost.len(), total - 1, "nothing may be consumed");

        almost.extend_from_slice(&tail);
        assert_eq!(
            codec()
                .decode(&mut almost)
                .expect("complete")
                .expect("frame"),
            frame
        );
    }

    #[test]
    fn refuses_an_oversize_declaration_before_buffering() {
        let mut codec = FrameCodec::new(64);
        let mut buffer = BytesMut::new();
        buffer.put_u32_le(1024);

        let error = codec.decode(&mut buffer).expect_err("oversize");

        assert!(matches!(
            error,
            ProtoError::TooLarge {
                len: 1024,
                limit: 64
            }
        ));
        assert_eq!(buffer.len(), 4, "the declaration stays in place");
    }

    #[test]
    fn refuses_to_encode_oversize_frames() {
        let codec = FrameCodec::new(8);
        let frame = Frame::Data {
            stream: StreamId(1),
            channel: Channel::File,
            bytes: vec![0u8; 128],
        };
        let mut buffer = BytesMut::new();

        let error = codec.encode(&frame, &mut buffer).expect_err("oversize");

        assert!(matches!(error, ProtoError::TooLarge { .. }));
    }

    #[test]
    fn negotiates_the_capability_intersection() {
        let ours = Hello {
            protocol_version: PROTOCOL_VERSION,
            build: "mux".to_owned(),
            capabilities: vec![Capability::Exec, Capability::Pty, Capability::Sync],
        };
        let peer = Hello {
            protocol_version: PROTOCOL_VERSION,
            build: "agent".to_owned(),
            capabilities: vec![Capability::Pty, Capability::Sync, Capability::Ui],
        };

        let agreed = crate::wire::negotiate(&ours, &peer).expect("compatible");

        assert_eq!(agreed.capabilities, vec![Capability::Pty, Capability::Sync]);
        assert!(agreed.supports(Capability::Pty));
        assert!(!agreed.supports(Capability::Exec));
    }

    #[test]
    fn refuses_a_different_protocol_revision() {
        let ours = Hello {
            protocol_version: PROTOCOL_VERSION,
            build: "mux".to_owned(),
            capabilities: vec![Capability::Exec],
        };
        let peer = Hello {
            protocol_version: PROTOCOL_VERSION + 1,
            build: "agent".to_owned(),
            capabilities: vec![Capability::Exec],
        };

        let error = crate::wire::negotiate(&ours, &peer).expect_err("version mismatch");

        assert!(matches!(error, ProtoError::VersionMismatch { .. }));
    }
}
