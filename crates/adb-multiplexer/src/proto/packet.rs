//! `A_*` framing: the 24-byte message header and the CNXN banner.
//!
//! # Wire format
//!
//! Every message is six little-endian `u32` words followed by a payload:
//!
//! ```text
//! offset size field
//!      0    4 command    ASCII fourcc read as LE u32, e.g. "CNXN"
//!      4    4 arg0       meaning depends on command
//!      8    4 arg1       meaning depends on command
//!     12    4 data_len   payload length in bytes
//!     16    4 data_check sum of payload bytes (wrapping u32); 0 when the
//!                        negotiated version has A_VERSION_SKIP_CHECKSUM
//!     20    4 magic      command ^ 0xffff_ffff
//! ```
//!
//! Stream id ownership: the peer allocates **its** local id and we allocate
//! **ours**. In `OPEN`/`OKAY`, `arg0` is the *remote* id and `arg1` is the
//! *local* id; in `WRTE`/`CLSE` the same rule holds. [`HostStreamId`] and
//! [`DeviceStreamId`] exist so the two id spaces can never be mixed up by
//! accident — this is the single most common bug in adb-compatible code.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::ProtocolError;
use crate::registry::DeviceProfileSummary;

/// Length of the fixed header, in bytes.
pub const HEADER_LEN: usize = 24;

/// Oldest protocol version this multiplexer serves (`A_VERSION_MIN`).
pub const ADB_VERSION_MIN: u32 = 0x0100_0000;

/// Version that turns off payload checksums (`A_VERSION_SKIP_CHECKSUM`).
pub const ADB_VERSION_SKIP_CHECKSUM: u32 = 0x0100_0001;

/// Largest payload `adbd` historically accepts, used as the default limit.
///
/// This is a protocol constant, not a tunable threshold: it is the value every
/// USB transport assumes. TCP peers may negotiate larger frames, which is why
/// the effective limit lives in [`FrameConfig::max_payload`].
pub const DEFAULT_MAX_PAYLOAD: usize = 4096;

// Wire values are written once and reused by both the enum and the decoder, so
// the two can never drift apart.
const CMD_SYNC: u32 = 0x434e_5953; // "SYNC"
const CMD_CNXN: u32 = 0x4e58_4e43; // "CNXN"
const CMD_OPEN: u32 = 0x4e45_504f; // "OPEN"
const CMD_OKAY: u32 = 0x5941_4b4f; // "OKAY"
const CMD_CLSE: u32 = 0x4553_4c43; // "CLSE"
const CMD_WRTE: u32 = 0x4554_5257; // "WRTE"
const CMD_AUTH: u32 = 0x4854_5541; // "AUTH"
const CMD_STLS: u32 = 0x534c_5453; // "STLS"

/// `A_*` command words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Command {
    /// `"SYNC"` — reserved by the protocol, accepted and ignored.
    Sync = CMD_SYNC,
    /// `"CNXN"` — connection handshake and banner exchange.
    Cnxn = CMD_CNXN,
    /// `"OPEN"` — open a service stream.
    Open = CMD_OPEN,
    /// `"OKAY"` — stream accepted / write acknowledged.
    Okay = CMD_OKAY,
    /// `"CLSE"` — close a stream.
    Clse = CMD_CLSE,
    /// `"WRTE"` — stream payload.
    Wrte = CMD_WRTE,
    /// `"AUTH"` — authentication round-trip.
    Auth = CMD_AUTH,
    /// `"STLS"` — TLS upgrade request.
    Stls = CMD_STLS,
}

impl Command {
    /// Decode a raw command word.
    pub fn from_wire(raw: u32) -> Option<Self> {
        match raw {
            CMD_SYNC => Some(Self::Sync),
            CMD_CNXN => Some(Self::Cnxn),
            CMD_OPEN => Some(Self::Open),
            CMD_OKAY => Some(Self::Okay),
            CMD_CLSE => Some(Self::Clse),
            CMD_WRTE => Some(Self::Wrte),
            CMD_AUTH => Some(Self::Auth),
            CMD_STLS => Some(Self::Stls),
            _ => None,
        }
    }

    /// Raw wire word.
    pub fn as_wire(self) -> u32 {
        self as u32
    }
}

/// A stream id allocated by the peer (the ADB client / adb server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostStreamId(pub u32);

/// A stream id allocated by this multiplexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceStreamId(pub u32);

/// One decoded ADB message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Command word.
    pub command: Command,
    /// First argument (remote stream id for stream commands).
    pub arg0: u32,
    /// Second argument (local stream id for stream commands).
    pub arg1: u32,
    /// Payload bytes.
    pub payload: Bytes,
}

/// Framing limits and negotiation state.
///
/// There is no `Default` on purpose: the command-line tool must pass limits
/// explicitly, so no threshold can be introduced by omission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameConfig {
    /// Largest accepted payload.
    pub max_payload: usize,
    /// Version advertised in `CNXN`; controls checksum verification.
    pub protocol_version: u32,
}

/// Incremental frame codec over a byte buffer.
pub trait FrameCodec: Send {
    /// Parse one message from the front of `buf`, consuming it.
    ///
    /// Returns `Ok(None)` when more bytes are needed; never blocks and never
    /// reads from a socket.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadMagic`], [`ProtocolError::UnknownCommand`],
    /// [`ProtocolError::PayloadTooLarge`], [`ProtocolError::ChecksumMismatch`].
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Message>, ProtocolError>;

    /// Serialise one message onto `buf`.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::PayloadTooLarge`] when the payload exceeds the limit.
    fn encode(&mut self, message: &Message, buf: &mut BytesMut) -> Result<(), ProtocolError>;

    /// Negotiated version, as advertised in `CNXN`.
    fn version(&self) -> u32;
}

/// Allocates the device-local id space for one transport.
pub trait StreamIdAllocator: Send {
    /// Take the next free id, or `None` when the space is exhausted.
    fn allocate(&mut self) -> Option<DeviceStreamId>;

    /// Return an id to the pool.
    fn release(&mut self, id: DeviceStreamId);

    /// Number of ids currently in use.
    fn in_use(&self) -> usize;
}

/// Build the device side `CNXN` banner.
///
/// Layout, verified against `adbd`'s `send_connect`:
///
/// ```text
/// device::ro.product.name=<product>;ro.product.model=<model>;ro.product.device=<device>;features=<csv>
/// ```
///
/// `features` must contain `shell_v2` for the v2 shell service to be advertised
/// and `cmd` for `adb shell cmd …` helpers; both come from the profile plus
/// [`crate::config::HandshakeConfig::extra_features`].
///
/// # Errors
///
/// [`ProtocolError::PayloadTooLarge`] when the banner exceeds the frame limit —
/// a profile with too many features is an operator error, not a runtime one.
pub fn device_banner(
    profile: &DeviceProfileSummary,
    extra_features: &[String],
    max_payload: usize,
) -> Result<Bytes, ProtocolError> {
    let mut features: Vec<&str> = profile.features.iter().map(String::as_str).collect();
    for extra in extra_features {
        if !features.contains(&extra.as_str()) {
            features.push(extra.as_str());
        }
    }

    // `adbd` sends this string NUL-terminated (SendProtocolString adds the
    // terminator and counts it in the length); peers use `strlen`, so the byte
    // must be there and must be counted against the frame limit.
    let banner = format!(
        "device::ro.product.name={};ro.product.model={};ro.product.device={};features={}\0",
        profile.product,
        profile.model,
        profile.device,
        features.join(",")
    );

    if banner.len() > max_payload {
        return Err(ProtocolError::PayloadTooLarge {
            len: banner.len(),
            limit: max_payload,
        });
    }

    Ok(Bytes::from(banner))
}

/// Concrete [`FrameCodec`] for the ADB binary transport.
///
/// The codec owns no buffer: callers keep their own [`BytesMut`] and call
/// [`FrameCodec::decode`] in a loop, which makes it usable both from a socket
/// driver and from a unit test that feeds hand-written frames.
///
/// Checksum policy follows the negotiated version: the sum is written and
/// verified only while the version is below [`ADB_VERSION_SKIP_CHECKSUM`]. Older
/// peers therefore keep working, and newer ones are not charged the extra byte
/// scan per frame.
pub struct AdbFrameCodec {
    config: FrameConfig,
}

impl AdbFrameCodec {
    /// Create a codec with explicit limits.
    ///
    /// There is no `Default`: every limit must come from configuration.
    pub fn new(config: FrameConfig) -> Self {
        Self { config }
    }

    /// Limits and negotiated version this codec was created with.
    pub fn config(&self) -> &FrameConfig {
        &self.config
    }

    /// Whether payload checksums are part of this connection's framing.
    fn checksums_enabled(&self) -> bool {
        self.config.protocol_version < ADB_VERSION_SKIP_CHECKSUM
    }
}

/// Wrapping sum of payload bytes, the ADB `data_check` definition.
fn payload_checksum(payload: &[u8]) -> u32 {
    payload
        .iter()
        .fold(0u32, |acc, byte| acc.wrapping_add(u32::from(*byte)))
}

impl FrameCodec for AdbFrameCodec {
    fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Message>, ProtocolError> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }

        let mut header = &buf[..HEADER_LEN];
        let command_raw = header.get_u32_le();
        let arg0 = header.get_u32_le();
        let arg1 = header.get_u32_le();
        let data_len = header.get_u32_le() as usize;
        let data_check = header.get_u32_le();
        let magic = header.get_u32_le();

        if magic != command_raw ^ 0xffff_ffff {
            return Err(ProtocolError::BadMagic {
                command: command_raw,
                magic,
            });
        }

        let command =
            Command::from_wire(command_raw).ok_or(ProtocolError::UnknownCommand(command_raw))?;

        // Checked against the declaration, not against what has arrived: an
        // oversized frame must be refused without waiting for (or buffering)
        // its payload.
        if data_len > self.config.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                len: data_len,
                limit: self.config.max_payload,
            });
        }

        let total = HEADER_LEN + data_len;
        if buf.len() < total {
            return Ok(None);
        }

        if self.checksums_enabled() {
            let computed = payload_checksum(&buf[HEADER_LEN..total]);
            if computed != data_check {
                return Err(ProtocolError::ChecksumMismatch {
                    declared: data_check,
                    computed,
                });
            }
        }

        let mut frame = buf.split_to(total);
        let payload = frame.split_off(HEADER_LEN).freeze();

        Ok(Some(Message {
            command,
            arg0,
            arg1,
            payload,
        }))
    }

    fn encode(&mut self, message: &Message, buf: &mut BytesMut) -> Result<(), ProtocolError> {
        let len = message.payload.len();
        if len > self.config.max_payload {
            return Err(ProtocolError::PayloadTooLarge {
                len,
                limit: self.config.max_payload,
            });
        }
        let len_u32 = u32::try_from(len).map_err(|_| ProtocolError::PayloadTooLarge {
            len,
            limit: self.config.max_payload,
        })?;

        let command = message.command.as_wire();
        let data_check = if self.checksums_enabled() {
            payload_checksum(&message.payload)
        } else {
            0
        };

        buf.reserve(HEADER_LEN + len);
        buf.put_u32_le(command);
        buf.put_u32_le(message.arg0);
        buf.put_u32_le(message.arg1);
        buf.put_u32_le(len_u32);
        buf.put_u32_le(data_check);
        buf.put_u32_le(command ^ 0xffff_ffff);
        buf.put_slice(&message.payload);

        Ok(())
    }

    fn version(&self) -> u32 {
        self.config.protocol_version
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

    fn legacy_codec() -> AdbFrameCodec {
        AdbFrameCodec::new(FrameConfig {
            max_payload: DEFAULT_MAX_PAYLOAD,
            protocol_version: ADB_VERSION_MIN,
        })
    }

    fn modern_codec() -> AdbFrameCodec {
        AdbFrameCodec::new(FrameConfig {
            max_payload: DEFAULT_MAX_PAYLOAD,
            protocol_version: ADB_VERSION_SKIP_CHECKSUM,
        })
    }

    fn message(command: Command, payload: &[u8]) -> Message {
        Message {
            command,
            arg0: 7,
            arg1: 9,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    /// Hand-assembled frame, so tests can produce frames a well-behaved encoder
    /// would never emit.
    fn raw_frame(
        command: u32,
        arg0: u32,
        arg1: u32,
        payload: &[u8],
        data_check: u32,
        magic: u32,
    ) -> BytesMut {
        let mut buf = BytesMut::new();
        buf.put_u32_le(command);
        buf.put_u32_le(arg0);
        buf.put_u32_le(arg1);
        buf.put_u32_le(payload.len() as u32);
        buf.put_u32_le(data_check);
        buf.put_u32_le(magic);
        buf.put_slice(payload);
        buf
    }

    #[test]
    fn round_trip_preserves_fields() {
        let mut codec = legacy_codec();
        let original = message(Command::Wrte, b"stream payload");
        let mut buf = BytesMut::new();

        codec.encode(&original, &mut buf).unwrap();
        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert!(buf.is_empty());
    }

    #[test]
    fn round_trip_preserves_empty_payload() {
        let mut codec = legacy_codec();
        let original = message(Command::Clse, b"");
        let mut buf = BytesMut::new();

        codec.encode(&original, &mut buf).unwrap();
        assert_eq!(buf.len(), HEADER_LEN);

        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn decode_waits_for_the_full_header() {
        let mut codec = legacy_codec();
        let mut buf = BytesMut::new();
        codec
            .encode(&message(Command::Cnxn, b"device::"), &mut buf)
            .unwrap();

        let mut partial = buf.split_to(HEADER_LEN - 1);

        assert!(codec.decode(&mut partial).unwrap().is_none());
        assert_eq!(partial.len(), HEADER_LEN - 1);
    }

    #[test]
    fn decode_waits_for_the_full_payload_then_completes() {
        let mut codec = legacy_codec();
        let original = message(Command::Open, b"shell,v2:");
        let mut buf = BytesMut::new();
        codec.encode(&original, &mut buf).unwrap();

        let tail = buf.split_off(buf.len() - 3);
        assert!(codec.decode(&mut buf).unwrap().is_none());

        buf.extend_from_slice(&tail);
        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded, original);
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_bad_magic() {
        let mut codec = legacy_codec();
        let mut buf = raw_frame(CMD_CNXN, 0, 0, b"", 0, 0xdead_beef);

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::BadMagic {
                command: CMD_CNXN,
                magic: 0xdead_beef
            }
        ));
    }

    #[test]
    fn rejects_unknown_command() {
        let unknown = 0x7fff_ffffu32;
        let mut codec = legacy_codec();
        let mut buf = raw_frame(unknown, 0, 0, b"", 0, unknown ^ 0xffff_ffff);

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(err, ProtocolError::UnknownCommand(value) if value == unknown));
    }

    #[test]
    fn rejects_oversize_declared_length_before_buffering() {
        let mut codec = legacy_codec();
        // Declares 1 MiB but carries no payload at all.
        let mut buf = raw_frame(CMD_WRTE, 0, 0, b"", 0, CMD_WRTE ^ 0xffff_ffff);
        let declared = (DEFAULT_MAX_PAYLOAD + 1) as u32;
        buf[12..16].copy_from_slice(&declared.to_le_bytes());

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::PayloadTooLarge {
                len,
                limit: DEFAULT_MAX_PAYLOAD
            } if len == DEFAULT_MAX_PAYLOAD + 1
        ));
    }

    #[test]
    fn rejects_bad_checksum_on_legacy_version() {
        let payload = b"abc";
        let expected = payload_checksum(payload);
        let mut codec = legacy_codec();
        let mut buf = raw_frame(
            CMD_WRTE,
            0,
            0,
            payload,
            expected.wrapping_add(1),
            CMD_WRTE ^ 0xffff_ffff,
        );

        let err = codec.decode(&mut buf).unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::ChecksumMismatch { declared, computed }
                if declared == expected.wrapping_add(1) && computed == expected
        ));
    }

    #[test]
    fn ignores_checksum_when_version_is_new_enough() {
        let payload = b"abc";
        let mut codec = modern_codec();
        // Deliberately wrong checksum: a modern peer does not compute it.
        let mut buf = raw_frame(CMD_WRTE, 3, 4, payload, 0xffff_ffff, CMD_WRTE ^ 0xffff_ffff);

        let decoded = codec.decode(&mut buf).unwrap().unwrap();

        assert_eq!(decoded.payload.as_ref(), payload);
        assert_eq!(decoded.arg0, 3);
        assert_eq!(decoded.arg1, 4);
    }

    #[test]
    fn encodes_zero_checksum_when_version_is_new_enough() {
        let mut codec = modern_codec();
        let mut buf = BytesMut::new();

        codec
            .encode(&message(Command::Wrte, b"abc"), &mut buf)
            .unwrap();

        assert_eq!(
            u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            0,
            "modern framing must not pay for the checksum"
        );
    }

    #[test]
    fn legacy_encoding_writes_the_real_checksum() {
        let mut codec = legacy_codec();
        let mut buf = BytesMut::new();

        codec
            .encode(&message(Command::Wrte, b"abc"), &mut buf)
            .unwrap();

        let written = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        assert_eq!(written, payload_checksum(b"abc"));
    }

    #[test]
    fn decodes_two_messages_from_one_buffer() {
        let mut codec = legacy_codec();
        let first = message(Command::Okay, b"first");
        let second = message(Command::Clse, b"second");
        let mut buf = BytesMut::new();
        codec.encode(&first, &mut buf).unwrap();
        codec.encode(&second, &mut buf).unwrap();

        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), first);
        assert_eq!(codec.decode(&mut buf).unwrap().unwrap(), second);
        assert!(codec.decode(&mut buf).unwrap().is_none());
        assert!(buf.is_empty());
    }

    #[test]
    fn encode_rejects_oversize_payload() {
        let mut codec = AdbFrameCodec::new(FrameConfig {
            max_payload: 4,
            protocol_version: ADB_VERSION_MIN,
        });
        let mut buf = BytesMut::new();

        let err = codec
            .encode(&message(Command::Wrte, b"too long"), &mut buf)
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
    fn magic_is_the_inverse_of_the_command() {
        let mut codec = legacy_codec();

        for command in [
            Command::Cnxn,
            Command::Open,
            Command::Okay,
            Command::Wrte,
            Command::Clse,
            Command::Auth,
            Command::Stls,
            Command::Sync,
        ] {
            let mut buf = BytesMut::new();
            codec.encode(&message(command, b""), &mut buf).unwrap();
            let wire_magic = u32::from_le_bytes(buf[20..24].try_into().unwrap());
            assert_eq!(
                wire_magic,
                command.as_wire() ^ 0xffff_ffff,
                "magic mismatch for {command:?}"
            );
        }
    }

    #[test]
    fn command_wire_mapping_is_bijective() {
        let commands = [
            Command::Sync,
            Command::Cnxn,
            Command::Open,
            Command::Okay,
            Command::Clse,
            Command::Wrte,
            Command::Auth,
            Command::Stls,
        ];

        for command in commands {
            assert_eq!(Command::from_wire(command.as_wire()), Some(command));
        }
        assert_eq!(Command::from_wire(0), None);
        assert_eq!(Command::from_wire(0xffff_ffff), None);
    }

    #[test]
    fn checksum_is_a_wrapping_sum() {
        // 0xff * 17 overflows u8 but must not panic or truncate.
        let payload = [0xffu8; 17];
        assert_eq!(payload_checksum(&payload), 0xff * 17);
    }

    fn test_profile() -> DeviceProfileSummary {
        DeviceProfileSummary {
            manufacturer: "Google".to_owned(),
            brand: "google".to_owned(),
            model: "Pixel 7".to_owned(),
            device: "panther".to_owned(),
            product: "panther".to_owned(),
            hardware: "panther".to_owned(),
            board: "panther".to_owned(),
            abi: "arm64-v8a".to_owned(),
            sdk: 34,
            release: "14".to_owned(),
            build_id: "UQ1A.240205.002".to_owned(),
            build_fingerprint:
                "google/panther/panther:14/UQ1A.240205.002/11224170:user/release-keys".to_owned(),
            features: vec!["shell_v2".to_owned(), "stat_v2".to_owned()],
        }
    }

    #[test]
    fn builds_the_canonical_banner() {
        let banner =
            device_banner(&test_profile(), &["cmd".to_owned()], DEFAULT_MAX_PAYLOAD).unwrap();

        assert_eq!(
            std::str::from_utf8(&banner).unwrap(),
            "device::ro.product.name=panther;ro.product.model=Pixel 7;\
             ro.product.device=panther;features=shell_v2,stat_v2,cmd\0"
        );
        assert_eq!(
            banner.last(),
            Some(&0),
            "adbd sends the banner NUL-terminated"
        );
    }

    #[test]
    fn deduplicates_extra_features() {
        let banner = device_banner(
            &test_profile(),
            &["shell_v2".to_owned()],
            DEFAULT_MAX_PAYLOAD,
        )
        .unwrap();
        let text = std::str::from_utf8(&banner).unwrap();

        assert_eq!(text.matches("shell_v2").count(), 1);
    }

    #[test]
    fn banner_survives_an_empty_feature_list() {
        let mut profile = test_profile();
        profile.features.clear();

        let banner = device_banner(&profile, &[], DEFAULT_MAX_PAYLOAD).unwrap();
        let text = std::str::from_utf8(&banner).unwrap();

        assert!(text.ends_with("features=\0"), "got {text:?}");
    }

    #[test]
    fn rejects_oversized_banner() {
        let profile = test_profile();
        let limit = 16;
        let expected_len = device_banner(&profile, &[], DEFAULT_MAX_PAYLOAD)
            .unwrap()
            .len();

        let err = device_banner(&profile, &[], limit).unwrap_err();

        assert!(matches!(
            err,
            ProtocolError::PayloadTooLarge { len, limit: 16 } if len == expected_len
        ));
    }
}
