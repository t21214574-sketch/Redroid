//! `sync:` file transfer protocol, v1 and v2.
//!
//! # Ground truth
//!
//! Layouts are taken from AOSP `file_sync_protocol.h` and
//! `daemon/file_sync_service.cpp`, not from memory. The protocol is unusual in
//! that it mixes two framings:
//!
//! * **requests** are `{u32 id, u32 argument}` + payload, where `argument` is a
//!   path length, a data length, the mtime, or zero;
//! * **replies** are fixed-size `packed` structs written verbatim, so a `stat`
//!   reply is 16 or 72 bytes with no length prefix at all.
//!
//! ```text
//! id      v1 reply                 v2 reply
//! STAT    {id,mode,size,mtime}     {id,error,dev,ino,mode,nlink,uid,gid,
//!                                    size:u64,atime,mtime,ctime}
//! LIST    {id,mode,size,mtime,n}   same as STAT + n
//!                       + name (n bytes, no NUL)
//! ```
//!
//! Two details that are easy to get wrong and are asserted by the tests:
//!
//! 1. a `LIST` is terminated by a **full-size dent struct** whose `id` is
//!    `DONE` (20 bytes in v1, 72 in v2) — not by an 8-byte status;
//! 2. `SEND` v1 carries `"<path>,<mode>"` in one string, while `SEND` v2 sends
//!    the path and then a 12-byte `{id,mode,flags}` setup with no extra header.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::ProtocolError;

/// Largest payload the protocol allows in one `DATA` message (`SYNC_DATA_MAX`).
pub const SYNC_DATA_MAX: usize = 64 * 1024;

/// Longest path the protocol allows in one request.
pub const SYNC_PATH_MAX: usize = 1024;

/// `sync` message ids (`MKID(a,b,c,d)` from the AOSP header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SyncId {
    /// `"STAT"` — lstat, v1.
    LstatV1 = 0x5441_5453,
    /// `"STA2"` — stat, v2.
    StatV2 = 0x3241_5453,
    /// `"LST2"` — lstat, v2.
    LstatV2 = 0x3254_534c,
    /// `"LIST"` — list, v1.
    ListV1 = 0x5453_494c,
    /// `"LIS2"` — list, v2.
    ListV2 = 0x3253_494c,
    /// `"DENT"` — one v1 directory entry.
    DentV1 = 0x544e_4544,
    /// `"DNT2"` — one v2 directory entry.
    DentV2 = 0x3254_4e44,
    /// `"SEND"` — push, v1.
    SendV1 = 0x444e_4553,
    /// `"SND2"` — push, v2.
    SendV2 = 0x3244_4e53,
    /// `"RECV"` — pull, v1.
    RecvV1 = 0x5643_4552,
    /// `"RCV2"` — pull, v2.
    RecvV2 = 0x3256_4352,
    /// `"DATA"` — payload chunk.
    Data = 0x4154_4144,
    /// `"DONE"` — end of stream or of a transfer.
    Done = 0x454e_4f44,
    /// `"OKAY"` — push committed.
    Okay = 0x5941_4b4f,
    /// `"FAIL"` — error message follows.
    Fail = 0x4c49_4146,
    /// `"QUIT"` — end of session.
    Quit = 0x5449_5551,
}

impl SyncId {
    /// Decode a raw id.
    pub fn from_wire(raw: u32) -> Option<Self> {
        match raw {
            0x5441_5453 => Some(Self::LstatV1),
            0x3241_5453 => Some(Self::StatV2),
            0x3254_534c => Some(Self::LstatV2),
            0x5453_494c => Some(Self::ListV1),
            0x3253_494c => Some(Self::ListV2),
            0x544e_4544 => Some(Self::DentV1),
            0x3254_4e44 => Some(Self::DentV2),
            0x444e_4553 => Some(Self::SendV1),
            0x3244_4e53 => Some(Self::SendV2),
            0x5643_4552 => Some(Self::RecvV1),
            0x3256_4352 => Some(Self::RecvV2),
            0x4154_4144 => Some(Self::Data),
            0x454e_4f44 => Some(Self::Done),
            0x5941_4b4f => Some(Self::Okay),
            0x4c49_4146 => Some(Self::Fail),
            0x5449_5551 => Some(Self::Quit),
            _ => None,
        }
    }
}

/// One file's metadata, normalised across v1 and v2.
///
/// v2 carries the whole `struct stat`; v1 only mode/size/mtime, so the extra
/// fields stay zero when the request was v1 and are ignored by the host then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileStatWire {
    /// Permission bits.
    pub mode: u32,
    /// Size in bytes; `u32` on the wire in v1, `u64` in v2.
    pub size: u64,
    /// Modification time, seconds since the unix epoch.
    pub mtime: i64,
    /// `errno` for v2 replies; `0` means success.
    pub error: u32,
    /// Device number (v2).
    pub dev: u64,
    /// Inode number (v2).
    pub ino: u64,
    /// Hard link count (v2).
    pub nlink: u32,
    /// Owner uid (v2).
    pub uid: u32,
    /// Owner gid (v2).
    pub gid: u32,
    /// Access time (v2).
    pub atime: i64,
    /// Change time (v2).
    pub ctime: i64,
}

impl FileStatWire {
    /// Build a v1-shaped stat: only mode/size/mtime are on the wire.
    pub fn v1(mode: u32, size: u64, mtime: i64) -> Self {
        Self {
            mode,
            size,
            mtime,
            nlink: 1,
            atime: mtime,
            ctime: mtime,
            ..Self::default()
        }
    }
}

/// One decoded request from the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRequest {
    /// `STAT` / `STA2`: follow symlinks.
    Stat {
        /// Path from the wire; validated by the session.
        path: String,
        /// Whether the peer speaks v2 (it decides the reply shape).
        v2: bool,
    },
    /// `LSTAT` (`STAT` in v1) / `LST2`: do not follow symlinks.
    Lstat {
        /// Path from the wire.
        path: String,
        /// Whether the peer speaks v2.
        v2: bool,
    },
    /// `LIST` / `LIS2`.
    List {
        /// Directory path from the wire.
        path: String,
        /// Whether the peer speaks v2.
        v2: bool,
    },
    /// `SEND` / `SND2`.
    Send {
        /// Destination path from the wire.
        path: String,
        /// Permission bits.
        mode: u32,
        /// Compression flags (v2); non-zero is refused by the session.
        flags: u32,
        /// Whether the peer speaks v2.
        v2: bool,
    },
    /// `RECV` / `RCV2`.
    Recv {
        /// File path from the wire.
        path: String,
        /// Compression flags (v2); non-zero is refused by the session.
        flags: u32,
        /// Whether the peer speaks v2.
        v2: bool,
    },
    /// `DATA` chunk of a `SEND`.
    Data(Bytes),
    /// `DONE` of a `SEND`; the argument is the mtime.
    Done {
        /// mtime to apply on close.
        mtime: u32,
    },
    /// `QUIT`.
    Quit,
}

/// One reply to write back to the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncReply {
    /// `STAT` result. `None` is reported as `FAIL`, because v1 has no error
    /// field of its own.
    Stat {
        /// Metadata, or `None` when the path does not exist.
        stat: Option<FileStatWire>,
        /// Reply shape.
        v2: bool,
    },
    /// One `LIST` entry.
    Dent {
        /// Entry name, no slashes.
        name: String,
        /// Entry metadata.
        stat: FileStatWire,
        /// Reply shape.
        v2: bool,
    },
    /// End of a `LIST`.
    ListDone {
        /// Reply shape.
        v2: bool,
    },
    /// `DATA` chunk of a `RECV`.
    Data(Bytes),
    /// End of a `RECV`.
    RecvDone,
    /// `OKAY` after a committed `SEND`.
    Okay,
    /// `FAIL` with a message.
    Fail(String),
}

/// Incremental `sync` codec.
///
/// Holds the mtime of a `DONE` as the wire encodes it in the length field, so
/// `decode_request` needs no extra state; it is stateless apart from the limit.
#[derive(Debug, Clone)]
pub struct SyncFramer {
    max_payload: usize,
}

impl SyncFramer {
    /// Create a framer with an explicit payload ceiling.
    pub fn new(max_payload: usize) -> Self {
        Self { max_payload }
    }

    /// Payload ceiling for `DATA` and `FAIL`.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    fn header(buf: &BytesMut) -> Option<(u32, u32)> {
        if buf.len() < 8 {
            return None;
        }
        let id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let arg = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some((id, arg))
    }
}

impl SyncCodec for SyncFramer {
    fn decode_request(&mut self, buf: &mut BytesMut) -> Result<Option<SyncRequest>, ProtocolError> {
        let Some((raw_id, argument)) = Self::header(buf) else {
            return Ok(None);
        };
        let id = SyncId::from_wire(raw_id).ok_or(ProtocolError::UnknownCommand(raw_id))?;

        // `DONE` and `DATA` carry their value in the argument field; the rest use
        // it as a payload length.
        match id {
            SyncId::Done => {
                if buf.len() < 8 {
                    return Ok(None);
                }
                drop(buf.split_to(8));
                return Ok(Some(SyncRequest::Done { mtime: argument }));
            }
            SyncId::Quit => {
                if argument != 0 {
                    return Err(ProtocolError::UnexpectedFrame {
                        got: "QUIT with a payload",
                        state: "sync",
                    });
                }
                if buf.len() < 8 {
                    return Ok(None);
                }
                drop(buf.split_to(8));
                return Ok(Some(SyncRequest::Quit));
            }
            _ => {}
        }

        let argument = argument as usize;
        if argument > self.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                len: argument,
                limit: self.max_payload,
            });
        }

        // v2 sends a fixed setup struct glued to the path in the same write.
        let setup_len = match id {
            SyncId::SendV2 => 12,
            SyncId::RecvV2 => 8,
            _ => 0,
        };
        let total = 8 + argument + setup_len;
        if buf.len() < total {
            return Ok(None);
        }

        let mut frame = buf.split_to(total);
        let mut rest = frame.split_off(8);
        let payload = rest.split_to(argument);
        let setup = rest;

        if id == SyncId::Data {
            return Ok(Some(SyncRequest::Data(payload.freeze())));
        }

        let path = String::from_utf8(payload.to_vec()).map_err(|_| {
            ProtocolError::ServiceParse(crate::proto::service::ServiceParseError::NotUtf8)
        })?;

        let request = match id {
            SyncId::LstatV1 => SyncRequest::Lstat { path, v2: false },
            SyncId::LstatV2 => SyncRequest::Lstat { path, v2: true },
            SyncId::StatV2 => SyncRequest::Stat { path, v2: true },
            SyncId::ListV1 => SyncRequest::List { path, v2: false },
            SyncId::ListV2 => SyncRequest::List { path, v2: true },
            SyncId::RecvV1 => SyncRequest::Recv {
                path,
                flags: 0,
                v2: false,
            },
            SyncId::RecvV2 => SyncRequest::Recv {
                path,
                flags: read_u32(&setup, 4),
                v2: true,
            },
            SyncId::SendV1 => {
                // "path,mode": the mode is appended as a decimal string.
                let (path, mode) = split_path_and_mode(&path);
                SyncRequest::Send {
                    path,
                    mode,
                    flags: 0,
                    v2: false,
                }
            }
            SyncId::SendV2 => SyncRequest::Send {
                path,
                mode: read_u32(&setup, 4),
                flags: read_u32(&setup, 8),
                v2: true,
            },
            other => {
                return Err(ProtocolError::UnexpectedFrame {
                    got: sync_id_name(other),
                    state: "sync request",
                })
            }
        };

        Ok(Some(request))
    }

    fn encode_reply(&mut self, reply: &SyncReply, out: &mut BytesMut) -> Result<(), ProtocolError> {
        match reply {
            SyncReply::Stat { stat, v2 } => {
                match (stat, v2) {
                    (Some(stat), true) => write_stat_v2(out, SyncId::LstatV2, stat),
                    (Some(stat), false) => write_stat_v1(out, stat),
                    (None, _) => write_fail(out, "No such file or directory"),
                }
                Ok(())
            }
            SyncReply::Dent { name, stat, v2 } => {
                let name = name.as_bytes();
                if name.len() > 255 {
                    return Err(ProtocolError::PayloadTooLarge {
                        len: name.len(),
                        limit: 255,
                    });
                }
                if *v2 {
                    write_stat_v2(out, SyncId::DentV2, stat);
                    out.put_u32_le(name.len() as u32);
                } else {
                    write_stat_v1_with(out, SyncId::DentV1, stat);
                    out.put_u32_le(name.len() as u32);
                }
                out.put_slice(name);
                Ok(())
            }
            SyncReply::ListDone { v2 } => {
                // A full-size dent whose id is DONE, exactly like adbd.
                let zeros = FileStatWire::default();
                if *v2 {
                    write_stat_v2(out, SyncId::Done, &zeros);
                } else {
                    write_stat_v1_with(out, SyncId::Done, &zeros);
                    out.put_u32_le(0);
                }
                Ok(())
            }
            SyncReply::Data(chunk) => {
                if chunk.len() > SYNC_DATA_MAX {
                    return Err(ProtocolError::PayloadTooLarge {
                        len: chunk.len(),
                        limit: SYNC_DATA_MAX,
                    });
                }
                out.put_u32_le(SyncId::Data as u32);
                out.put_u32_le(chunk.len() as u32);
                out.put_slice(chunk);
                Ok(())
            }
            SyncReply::RecvDone | SyncReply::Okay => {
                let id = if matches!(reply, SyncReply::Okay) {
                    SyncId::Okay
                } else {
                    SyncId::Done
                };
                out.put_u32_le(id as u32);
                out.put_u32_le(0);
                Ok(())
            }
            SyncReply::Fail(message) => {
                write_fail(out, message);
                Ok(())
            }
        }
    }
}

fn write_stat_v1(out: &mut BytesMut, stat: &FileStatWire) {
    write_stat_v1_with(out, SyncId::LstatV1, stat);
}

fn write_stat_v1_with(out: &mut BytesMut, id: SyncId, stat: &FileStatWire) {
    out.put_u32_le(id as u32);
    out.put_u32_le(stat.mode);
    out.put_u32_le(stat.size as u32);
    out.put_u32_le(stat.mtime as u32);
}

fn write_stat_v2(out: &mut BytesMut, id: SyncId, stat: &FileStatWire) {
    out.put_u32_le(id as u32);
    out.put_u32_le(stat.error);
    out.put_u64_le(stat.dev);
    out.put_u64_le(stat.ino);
    out.put_u32_le(stat.mode);
    out.put_u32_le(stat.nlink);
    out.put_u32_le(stat.uid);
    out.put_u32_le(stat.gid);
    out.put_u64_le(stat.size);
    out.put_i64_le(stat.atime);
    out.put_i64_le(stat.mtime);
    out.put_i64_le(stat.ctime);
}

fn write_fail(out: &mut BytesMut, message: &str) {
    out.put_u32_le(SyncId::Fail as u32);
    out.put_u32_le(message.len() as u32);
    out.put_slice(message.as_bytes());
}

fn read_u32(buffer: &BytesMut, at: usize) -> u32 {
    buffer
        .get(at..at + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .map_or(0, u32::from_le_bytes)
}

/// `SEND` v1 packs the mode into the path string as a decimal number.
fn split_path_and_mode(raw: &str) -> (String, u32) {
    match raw.rsplit_once(',') {
        Some((path, mode)) => (path.to_owned(), mode.parse::<u32>().unwrap_or(0)),
        None => (raw.to_owned(), 0),
    }
}

fn sync_id_name(id: SyncId) -> &'static str {
    match id {
        SyncId::LstatV1 => "STAT",
        SyncId::StatV2 => "STA2",
        SyncId::LstatV2 => "LST2",
        SyncId::ListV1 => "LIST",
        SyncId::ListV2 => "LIS2",
        SyncId::DentV1 => "DENT",
        SyncId::DentV2 => "DNT2",
        SyncId::SendV1 => "SEND",
        SyncId::SendV2 => "SND2",
        SyncId::RecvV1 => "RECV",
        SyncId::RecvV2 => "RCV2",
        SyncId::Data => "DATA",
        SyncId::Done => "DONE",
        SyncId::Okay => "OKAY",
        SyncId::Fail => "FAIL",
        SyncId::Quit => "QUIT",
    }
}

/// Incremental `sync` codec, as declared in the contract.
pub trait SyncCodec: Send {
    /// Parse one request; `Ok(None)` needs more bytes.
    fn decode_request(&mut self, buf: &mut BytesMut) -> Result<Option<SyncRequest>, ProtocolError>;

    /// Append one reply.
    fn encode_reply(&mut self, reply: &SyncReply, out: &mut BytesMut) -> Result<(), ProtocolError>;
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    fn framer() -> SyncFramer {
        SyncFramer::new(1024 * 1024)
    }

    fn request(id: SyncId, argument: u32, payload: &[u8]) -> BytesMut {
        let mut buffer = BytesMut::new();
        buffer.put_u32_le(id as u32);
        buffer.put_u32_le(argument);
        buffer.put_slice(payload);
        buffer
    }

    fn decode(buffer: &mut BytesMut) -> SyncRequest {
        framer()
            .decode_request(buffer)
            .expect("decode")
            .expect("complete request")
    }

    fn word(bytes: &[u8]) -> u32 {
        u32::from_le_bytes(bytes.try_into().expect("four bytes"))
    }

    #[test]
    fn parses_v1_lstat_and_list_requests() {
        let mut buffer = request(SyncId::LstatV1, 13, b"/sdcard/a.txt");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Lstat {
                path: "/sdcard/a.txt".to_owned(),
                v2: false
            }
        );

        let mut buffer = request(SyncId::ListV1, 7, b"/sdcard");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::List {
                path: "/sdcard".to_owned(),
                v2: false
            }
        );
    }

    #[test]
    fn parses_v2_stat_and_list_requests() {
        let mut buffer = request(SyncId::StatV2, 7, b"/sdcard");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Stat {
                path: "/sdcard".to_owned(),
                v2: true
            }
        );

        let mut buffer = request(SyncId::ListV2, 7, b"/sdcard");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::List {
                path: "/sdcard".to_owned(),
                v2: true
            }
        );
    }

    #[test]
    fn parses_v1_send_with_the_mode_inside_the_path_string() {
        // adb writes StringPrintf("%s,%d", path, mode).
        let payload = b"/sdcard/photo.jpg,33188";
        let mut buffer = request(SyncId::SendV1, payload.len() as u32, payload);

        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Send {
                path: "/sdcard/photo.jpg".to_owned(),
                mode: 33_188,
                flags: 0,
                v2: false
            }
        );
    }

    #[test]
    fn parses_v2_send_with_the_glued_setup_struct() {
        let path = b"/sdcard/photo.jpg";
        let mut payload = path.to_vec();
        payload.extend_from_slice(&(SyncId::SendV2 as u32).to_le_bytes());
        payload.extend_from_slice(&33188u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let mut buffer = request(SyncId::SendV2, path.len() as u32, &payload);

        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Send {
                path: "/sdcard/photo.jpg".to_owned(),
                mode: 33_188,
                flags: 0,
                v2: true
            }
        );
    }

    #[test]
    fn parses_v2_recv_flags() {
        let path = b"/sdcard/photo.jpg";
        let mut payload = path.to_vec();
        payload.extend_from_slice(&(SyncId::RecvV2 as u32).to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        let mut buffer = request(SyncId::RecvV2, path.len() as u32, &payload);

        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Recv {
                path: "/sdcard/photo.jpg".to_owned(),
                flags: 0,
                v2: true
            }
        );
    }

    #[test]
    fn parses_data_done_and_quit() {
        let mut buffer = request(SyncId::Data, 5, b"hello");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Data(Bytes::from_static(b"hello"))
        );

        // DONE carries the mtime in the length field and no payload.
        let mut buffer = request(SyncId::Done, 1_700_000_000, b"");
        assert_eq!(
            decode(&mut buffer),
            SyncRequest::Done {
                mtime: 1_700_000_000
            }
        );

        let mut buffer = request(SyncId::Quit, 0, b"");
        assert_eq!(decode(&mut buffer), SyncRequest::Quit);
    }

    #[test]
    fn waits_for_the_whole_request_before_decoding() {
        let mut buffer = request(SyncId::LstatV1, 11, b"/sdcard/a");
        assert!(framer()
            .decode_request(&mut buffer)
            .expect("partial")
            .is_none());

        // SEND v2 needs the 12-byte setup after the path.
        let path = b"/sdcard/x";
        let mut payload = path.to_vec();
        payload.extend_from_slice(&(SyncId::SendV2 as u32).to_le_bytes());
        let mut buffer = request(SyncId::SendV2, path.len() as u32, &payload);
        assert!(framer()
            .decode_request(&mut buffer)
            .expect("partial")
            .is_none());
    }

    #[test]
    fn rejects_unknown_ids_and_oversize_lengths() {
        let mut buffer = request(SyncId::LstatV1, 0x00ff_ffff, b"");
        let mut codec = SyncFramer::new(1024);
        assert!(matches!(
            codec.decode_request(&mut buffer),
            Err(ProtocolError::PayloadTooLarge { .. })
        ));

        let mut buffer = BytesMut::new();
        buffer.put_u32_le(0xdead_beef);
        buffer.put_u32_le(0);
        assert!(matches!(
            framer().decode_request(&mut buffer),
            Err(ProtocolError::UnknownCommand(0xdead_beef))
        ));
    }

    #[test]
    fn encodes_a_v1_stat_as_a_sixteen_byte_struct() {
        let stat = FileStatWire::v1(0o100644, 12, 1_700_000_000);
        let mut out = BytesMut::new();

        framer()
            .encode_reply(
                &SyncReply::Stat {
                    stat: Some(stat),
                    v2: false,
                },
                &mut out,
            )
            .expect("encode");

        assert_eq!(out.len(), 16, "v1 stat is a fixed struct, no length prefix");
        assert_eq!(word(&out[0..4]), SyncId::LstatV1 as u32);
        assert_eq!(word(&out[4..8]), 0o100644);
        assert_eq!(word(&out[8..12]), 12);
        assert_eq!(word(&out[12..16]), 1_700_000_000);
    }

    #[test]
    fn encodes_a_v2_stat_as_a_seventy_two_byte_struct() {
        let stat = FileStatWire {
            size: 5 * 1024 * 1024 * 1024, // > u32: must survive the v2 u64 field
            ino: 42,
            ..FileStatWire::v1(0o100644, 0, 7)
        };
        let mut out = BytesMut::new();

        framer()
            .encode_reply(
                &SyncReply::Stat {
                    stat: Some(stat),
                    v2: true,
                },
                &mut out,
            )
            .expect("encode");

        assert_eq!(out.len(), 72);
        assert_eq!(word(&out[0..4]), SyncId::LstatV2 as u32);
        assert_eq!(word(&out[4..8]), 0, "error field");
        assert_eq!(word(&out[16..20]), 42, "ino");
        assert_eq!(
            u64::from_le_bytes(out[40..48].try_into().expect("eight bytes")),
            5 * 1024 * 1024 * 1024
        );
    }

    #[test]
    fn a_list_is_terminated_by_a_full_size_dent() {
        let stat = FileStatWire::v1(0o100644, 3, 9);
        let mut v1 = BytesMut::new();
        framer()
            .encode_reply(
                &SyncReply::Dent {
                    name: "a.txt".to_owned(),
                    stat,
                    v2: false,
                },
                &mut v1,
            )
            .expect("dent");
        framer()
            .encode_reply(&SyncReply::ListDone { v2: false }, &mut v1)
            .expect("done");

        assert_eq!(word(&v1[0..4]), SyncId::DentV1 as u32);
        assert_eq!(word(&v1[16..20]), 5, "namelen");
        assert_eq!(&v1[20..25], b"a.txt");
        assert_eq!(word(&v1[25..29]), SyncId::Done as u32);
        assert_eq!(v1.len(), 20 + 5 + 20, "v1 DONE is a full 20-byte dent");

        let mut v2 = BytesMut::new();
        framer()
            .encode_reply(
                &SyncReply::Dent {
                    name: "a.txt".to_owned(),
                    stat,
                    v2: true,
                },
                &mut v2,
            )
            .expect("dent");
        framer()
            .encode_reply(&SyncReply::ListDone { v2: true }, &mut v2)
            .expect("done");

        assert_eq!(word(&v2[0..4]), SyncId::DentV2 as u32);
        assert_eq!(word(&v2[72..76]), 5, "namelen after the 72-byte struct");
        assert_eq!(&v2[76..81], b"a.txt");
        assert_eq!(
            v2.len(),
            72 + 4 + 5 + 72,
            "v2 dent is struct + namelen + name, DONE is a full 72-byte dent"
        );
    }

    #[test]
    fn encodes_fail_okay_and_data() {
        let mut out = BytesMut::new();
        framer()
            .encode_reply(&SyncReply::Fail("boom".to_owned()), &mut out)
            .expect("fail");
        assert_eq!(word(&out[0..4]), SyncId::Fail as u32);
        assert_eq!(word(&out[4..8]), 4);
        assert_eq!(&out[8..], b"boom");

        let mut out = BytesMut::new();
        framer()
            .encode_reply(&SyncReply::Okay, &mut out)
            .expect("okay");
        assert_eq!(out.len(), 8);
        assert_eq!(word(&out[0..4]), SyncId::Okay as u32);

        let mut out = BytesMut::new();
        framer()
            .encode_reply(&SyncReply::Data(Bytes::from_static(b"abc")), &mut out)
            .expect("data");
        assert_eq!(word(&out[0..4]), SyncId::Data as u32);
        assert_eq!(word(&out[4..8]), 3);
        assert_eq!(&out[8..], b"abc");
    }

    #[test]
    fn refuses_data_chunks_above_the_protocol_maximum() {
        let mut out = BytesMut::new();
        let oversized = Bytes::from(vec![0u8; SYNC_DATA_MAX + 1]);

        let error = framer()
            .encode_reply(&SyncReply::Data(oversized), &mut out)
            .expect_err("oversized chunk");

        assert!(matches!(error, ProtocolError::PayloadTooLarge { .. }));
    }
}
