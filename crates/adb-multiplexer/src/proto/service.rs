//! Service strings carried by `A_OPEN`.
//!
//! # Grammar
//!
//! ```text
//! service  := name ( "," modifier )* ( ":" rest )?
//! name     := 1*( ALPHA / DIGIT / "_" / "-" / "." )
//! modifier := 1*( VCHAR except "," and ":" )
//! rest     := *OCTET              ; opaque, may contain ':' and ','
//! ```
//!
//! `-` and `.` are part of the name because `adbd` serves `track-jdwp` and
//! vendors ship dotted service names; rejecting them would silently downgrade a
//! real service to a parse error.
//!
//! Only the **first** `:` separates the name from `rest`; `shell:echo a:b` sends
//! the command `echo a:b`. Modifiers are unknown-to-known additive flags, so an
//! unrecognised modifier is an error rather than being silently dropped: a
//! typo like `shell,v2,ptyy:` must fail loudly, not degrade to a raw shell.
//!
//! Unknown *names* are not errors: they become [`ServiceRequest::Opaque`] and are
//! forwarded through [`crate::agent::DeviceAgent::open_service`], or refused by
//! policy. Parsing and authorisation stay separate concerns.

use thiserror::Error;

/// Short discriminant used for metrics and admission decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    /// `shell:` / `shell,v2,...:`
    Shell,
    /// `exec:`
    Exec,
    /// `sync:`
    Sync,
    /// `reboot:`
    Reboot,
    /// `root:`
    Root,
    /// `unroot:`
    Unroot,
    /// `remount:`
    Remount,
    /// `tcpip:`
    TcpIp,
    /// `usb:`
    Usb,
    /// `abb:`
    Abb,
    /// `abb_exec:`
    AbbExec,
    /// `log:`
    Log,
    /// Anything else, forwarded as an opaque pipe.
    Opaque,
}

/// Result of parsing one service string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedService {
    /// Structured request.
    pub request: ServiceRequest,
    /// Its kind, computed once at parse time.
    pub kind: ServiceKind,
}

/// Structured form of a parsed service string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    /// Interactive or one-shot shell.
    Shell(ShellRequest),
    /// Raw command with a separate exit status and no PTY.
    Exec {
        /// Command line.
        command: String,
    },
    /// File transfer protocol, driven by [`crate::proto::sync`].
    Sync,
    /// Reboot request.
    Reboot(RebootRequest),
    /// Switch the guest `adbd` to root.
    Root,
    /// Switch back to shell user.
    Unroot,
    /// Remount the system partition read-write.
    Remount,
    /// Switch the guest `adbd` to TCP mode on `port`.
    TcpIp {
        /// Requested port.
        port: u16,
    },
    /// Switch the guest `adbd` back to USB.
    Usb,
    /// Android Binder Bridge service.
    Abb {
        /// Binder service name.
        service: String,
    },
    /// ABB without the shell wrapper.
    AbbExec {
        /// Binder service name.
        service: String,
    },
    /// Legacy log streaming.
    Log {
        /// Optional filter argument.
        filter: Option<String>,
    },
    /// Not interpreted by the multiplexer.
    Opaque {
        /// Service name.
        name: String,
        /// Everything after the first `:`.
        params: String,
    },
}

/// Shell dialects the multiplexer can bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellProtocol {
    /// Raw duplex bytes, no stderr split, no exit status.
    Legacy,
    /// `shell_v2`: `[u8 id][u32 len]` frames with `EXIT` and `WINCH`.
    V2,
}

/// Parsed `shell` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRequest {
    /// Command line; `None` means "interactive shell".
    pub command: Option<String>,
    /// Dialect requested by the peer.
    pub protocol: ShellProtocol,
    /// Allocate a PTY.
    pub pty: bool,
    /// `$TERM` override from the `TERM=` modifier.
    pub term: Option<String>,
    /// Further `KEY=VALUE` modifiers, preserved in wire order.
    pub env: Vec<(String, String)>,
}

/// Parsed `reboot` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebootRequest {
    /// Plain `reboot:`.
    System,
    /// `reboot:recovery`.
    Recovery,
    /// `reboot:bootloader`.
    Bootloader,
    /// `reboot:sideload`.
    Sideload,
    /// `reboot:sideload-auto-reboot`.
    SideloadAutoReboot,
    /// Pass-through of an unrecognised argument.
    Other(String),
}

/// Why a service string was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServiceParseError {
    /// Zero-length service name.
    #[error("empty service string")]
    Empty,
    /// Service strings are UTF-8; the name part must be ASCII.
    #[error("service string is not valid UTF-8")]
    NotUtf8,
    /// Service strings are bounded by the frame payload limit.
    #[error("service string is {len} bytes, limit is {limit}")]
    TooLong {
        /// Actual length.
        len: usize,
        /// Configured limit.
        limit: usize,
    },
    /// Name contains a character outside the allowed set.
    #[error("service name {name:?} is not a valid identifier")]
    InvalidName {
        /// Offending name.
        name: String,
    },
    /// A modifier was not recognised for this service.
    #[error("unknown modifier {modifier:?} for service {service:?}")]
    UnknownModifier {
        /// Which service the modifier was attached to.
        service: &'static str,
        /// Offending modifier.
        modifier: String,
    },
    /// A modifier had the right name but a malformed value.
    #[error("bad argument for service {service:?}: {detail}")]
    BadArgument {
        /// Which service was being parsed.
        service: &'static str,
        /// What was wrong.
        detail: String,
    },
}

/// Parse the raw `A_OPEN` payload.
///
/// # Errors
///
/// See [`ServiceParseError`]. Policy refusals (`root:`, `tcpip:` under a
/// restricted profile) are **not** parse errors; they are decided later and map
/// to [`crate::error::ProtocolError::UnsupportedService`].
pub fn parse_service(raw: &[u8], max_len: usize) -> Result<ParsedService, ServiceParseError> {
    if raw.len() > max_len {
        return Err(ServiceParseError::TooLong {
            len: raw.len(),
            limit: max_len,
        });
    }

    let text = std::str::from_utf8(raw).map_err(|_| ServiceParseError::NotUtf8)?;
    if text.is_empty() {
        return Err(ServiceParseError::Empty);
    }

    let (head, rest) = match text.split_once(':') {
        Some((head, rest)) => (head, Some(rest)),
        None => (text, None),
    };

    let mut segments = head.split(',');
    let name = segments.next().unwrap_or_default();
    if name.is_empty() {
        return Err(ServiceParseError::Empty);
    }
    if !is_identifier(name) {
        return Err(ServiceParseError::InvalidName {
            name: name.to_owned(),
        });
    }
    let modifiers: Vec<&str> = segments.collect();

    let (request, kind) = match name {
        "shell" => (
            ServiceRequest::Shell(parse_shell(&modifiers, rest)?),
            ServiceKind::Shell,
        ),
        "exec" => {
            reject_modifiers("exec", &modifiers)?;
            (
                ServiceRequest::Exec {
                    command: rest.unwrap_or_default().to_owned(),
                },
                ServiceKind::Exec,
            )
        }
        "sync" => {
            reject_unit("sync", &modifiers, rest)?;
            (ServiceRequest::Sync, ServiceKind::Sync)
        }
        "reboot" => {
            reject_modifiers("reboot", &modifiers)?;
            (
                ServiceRequest::Reboot(parse_reboot(rest)),
                ServiceKind::Reboot,
            )
        }
        "root" => {
            reject_unit("root", &modifiers, rest)?;
            (ServiceRequest::Root, ServiceKind::Root)
        }
        "unroot" => {
            reject_unit("unroot", &modifiers, rest)?;
            (ServiceRequest::Unroot, ServiceKind::Unroot)
        }
        "remount" => {
            reject_unit("remount", &modifiers, rest)?;
            (ServiceRequest::Remount, ServiceKind::Remount)
        }
        "usb" => {
            reject_unit("usb", &modifiers, rest)?;
            (ServiceRequest::Usb, ServiceKind::Usb)
        }
        "tcpip" => {
            reject_modifiers("tcpip", &modifiers)?;
            let port = rest.unwrap_or_default().trim();
            match port.parse::<u16>() {
                Ok(port) if port > 0 => (ServiceRequest::TcpIp { port }, ServiceKind::TcpIp),
                _ => {
                    return Err(ServiceParseError::BadArgument {
                        service: "tcpip",
                        detail: format!("expected a port number in 1..=65535, got {port:?}"),
                    })
                }
            }
        }
        "abb" => {
            reject_modifiers("abb", &modifiers)?;
            (
                ServiceRequest::Abb {
                    service: require_argument("abb", rest)?,
                },
                ServiceKind::Abb,
            )
        }
        "abb_exec" => {
            reject_modifiers("abb_exec", &modifiers)?;
            (
                ServiceRequest::AbbExec {
                    service: require_argument("abb_exec", rest)?,
                },
                ServiceKind::AbbExec,
            )
        }
        "log" => {
            reject_modifiers("log", &modifiers)?;
            (
                ServiceRequest::Log {
                    filter: rest.filter(|value| !value.is_empty()).map(str::to_owned),
                },
                ServiceKind::Log,
            )
        }
        other => (
            ServiceRequest::Opaque {
                name: other.to_owned(),
                params: rest.unwrap_or_default().to_owned(),
            },
            ServiceKind::Opaque,
        ),
    };

    Ok(ParsedService { request, kind })
}

/// `[A-Za-z0-9_.-]` per the service-name grammar.
fn is_identifier(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Reject `name,modifier:` for services that take no modifiers.
fn reject_modifiers(service: &'static str, modifiers: &[&str]) -> Result<(), ServiceParseError> {
    let Some(modifier) = modifiers.first() else {
        return Ok(());
    };
    if modifier.is_empty() {
        return Err(ServiceParseError::BadArgument {
            service,
            detail: "empty modifier".to_owned(),
        });
    }
    Err(ServiceParseError::UnknownModifier {
        service,
        modifier: (*modifier).to_owned(),
    })
}

/// Reject `name:argument` for services that take no argument.
fn expect_no_argument(service: &'static str, rest: Option<&str>) -> Result<(), ServiceParseError> {
    match rest {
        Some(argument) if !argument.is_empty() => Err(ServiceParseError::BadArgument {
            service,
            detail: format!("service takes no argument, got {argument:?}"),
        }),
        _ => Ok(()),
    }
}

/// Reject both modifiers and an argument.
fn reject_unit(
    service: &'static str,
    modifiers: &[&str],
    rest: Option<&str>,
) -> Result<(), ServiceParseError> {
    reject_modifiers(service, modifiers)?;
    expect_no_argument(service, rest)
}

/// Require a non-empty argument.
fn require_argument(
    service: &'static str,
    rest: Option<&str>,
) -> Result<String, ServiceParseError> {
    match rest {
        Some(argument) if !argument.is_empty() => Ok(argument.to_owned()),
        _ => Err(ServiceParseError::BadArgument {
            service,
            detail: "argument is required".to_owned(),
        }),
    }
}

/// Parse the `shell[,modifier…][:command]` family.
fn parse_shell(modifiers: &[&str], rest: Option<&str>) -> Result<ShellRequest, ServiceParseError> {
    let mut protocol = ShellProtocol::Legacy;
    let mut pty = false;
    let mut raw = false;
    let mut term = None;
    let mut env = Vec::new();

    for modifier in modifiers {
        match *modifier {
            "" => {
                return Err(ServiceParseError::BadArgument {
                    service: "shell",
                    detail: "empty modifier".to_owned(),
                })
            }
            "v2" => {
                if protocol == ShellProtocol::V2 {
                    return Err(ServiceParseError::BadArgument {
                        service: "shell",
                        detail: "duplicate modifier \"v2\"".to_owned(),
                    });
                }
                protocol = ShellProtocol::V2;
            }
            "pty" => {
                if pty {
                    return Err(ServiceParseError::BadArgument {
                        service: "shell",
                        detail: "duplicate modifier \"pty\"".to_owned(),
                    });
                }
                pty = true;
            }
            "raw" => {
                if raw {
                    return Err(ServiceParseError::BadArgument {
                        service: "shell",
                        detail: "duplicate modifier \"raw\"".to_owned(),
                    });
                }
                raw = true;
            }
            assignment => match assignment.split_once('=') {
                Some((key, value)) if !key.is_empty() => {
                    if key == "TERM" {
                        term = Some(value.to_owned());
                    } else {
                        env.push((key.to_owned(), value.to_owned()));
                    }
                }
                _ => {
                    return Err(ServiceParseError::UnknownModifier {
                        service: "shell",
                        modifier: assignment.to_owned(),
                    })
                }
            },
        }
    }

    if pty && raw {
        return Err(ServiceParseError::BadArgument {
            service: "shell",
            detail: "\"pty\" and \"raw\" are mutually exclusive".to_owned(),
        });
    }

    Ok(ShellRequest {
        command: rest
            .filter(|command| !command.is_empty())
            .map(str::to_owned),
        protocol,
        pty,
        term,
        env,
    })
}

/// Parse the `reboot:<target>` argument.
fn parse_reboot(rest: Option<&str>) -> RebootRequest {
    match rest.map(str::trim).unwrap_or_default() {
        "" | "system" => RebootRequest::System,
        "recovery" => RebootRequest::Recovery,
        "bootloader" => RebootRequest::Bootloader,
        "sideload" => RebootRequest::Sideload,
        "sideload-auto-reboot" => RebootRequest::SideloadAutoReboot,
        other => RebootRequest::Other(other.to_owned()),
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

    use super::*;

    const LIMIT: usize = 4096;

    fn parse(input: &str) -> ParsedService {
        parse_service(input.as_bytes(), LIMIT).expect("service should parse")
    }

    fn parse_err(input: &str) -> ServiceParseError {
        parse_service(input.as_bytes(), LIMIT).expect_err("service should be rejected")
    }

    fn shell(input: &str) -> ShellRequest {
        match parse(input).request {
            ServiceRequest::Shell(request) => request,
            other => panic!("expected shell for {input:?}, got {other:?}"),
        }
    }

    #[test]
    fn classifies_every_service_kind() {
        let cases: &[(&str, ServiceKind)] = &[
            ("shell:", ServiceKind::Shell),
            ("shell", ServiceKind::Shell),
            ("shell,v2:ls", ServiceKind::Shell),
            ("exec:pm list packages", ServiceKind::Exec),
            ("sync:", ServiceKind::Sync),
            ("reboot:", ServiceKind::Reboot),
            ("root:", ServiceKind::Root),
            ("unroot:", ServiceKind::Unroot),
            ("remount:", ServiceKind::Remount),
            ("tcpip:5555", ServiceKind::TcpIp),
            ("usb:", ServiceKind::Usb),
            ("abb:com.example/.Service", ServiceKind::Abb),
            ("abb_exec:com.example/.Service", ServiceKind::AbbExec),
            ("log:", ServiceKind::Log),
            ("track-jdwp:", ServiceKind::Opaque),
            ("jdwp:1234", ServiceKind::Opaque),
            ("framebuffer:", ServiceKind::Opaque),
        ];

        for (input, expected) in cases {
            assert_eq!(parse(input).kind, *expected, "kind mismatch for {input:?}");
        }
    }

    #[test]
    fn parses_shell_dialects() {
        let legacy = shell("shell:ls -la");
        assert_eq!(legacy.protocol, ShellProtocol::Legacy);
        assert_eq!(legacy.command.as_deref(), Some("ls -la"));
        assert!(!legacy.pty);

        let v2_pty = shell("shell,v2,pty,TERM=xterm-256color:top");
        assert_eq!(v2_pty.protocol, ShellProtocol::V2);
        assert!(v2_pty.pty);
        assert_eq!(v2_pty.term.as_deref(), Some("xterm-256color"));
        assert_eq!(v2_pty.command.as_deref(), Some("top"));

        let raw = shell("shell,v2,raw:pm list packages");
        assert_eq!(raw.protocol, ShellProtocol::V2);
        assert!(!raw.pty, "raw means explicitly no pty");

        let interactive = shell("shell,v2:");
        assert_eq!(
            interactive.command, None,
            "empty command is an interactive shell"
        );
    }

    #[test]
    fn parses_shell_environment_modifiers() {
        let request = shell("shell,v2,A=1,B=two words:");

        assert_eq!(
            request.env,
            vec![
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "two words".to_owned()),
            ]
        );
        assert_eq!(request.term, None);
    }

    #[test]
    fn keeps_colons_and_commas_inside_the_command() {
        assert_eq!(
            shell("shell:echo a:b,c").command.as_deref(),
            Some("echo a:b,c")
        );
    }

    #[test]
    fn parses_reboot_targets() {
        let cases = [
            ("reboot:", RebootRequest::System),
            ("reboot:system", RebootRequest::System),
            ("reboot:recovery", RebootRequest::Recovery),
            ("reboot:bootloader", RebootRequest::Bootloader),
            ("reboot:sideload", RebootRequest::Sideload),
            (
                "reboot:sideload-auto-reboot",
                RebootRequest::SideloadAutoReboot,
            ),
            ("reboot:weird", RebootRequest::Other("weird".to_owned())),
        ];

        for (input, expected) in cases {
            match parse(input).request {
                ServiceRequest::Reboot(target) => assert_eq!(target, expected, "{input}"),
                other => panic!("expected reboot for {input}, got {other:?}"),
            }
        }
    }

    #[test]
    fn parses_tcpip_port() {
        match parse("tcpip:5555").request {
            ServiceRequest::TcpIp { port } => assert_eq!(port, 5555),
            other => panic!("expected tcpip, got {other:?}"),
        }
    }

    #[test]
    fn opaque_services_keep_their_parameters() {
        match parse("jdwp:1234").request {
            ServiceRequest::Opaque { name, params } => {
                assert_eq!(name, "jdwp");
                assert_eq!(params, "1234");
            }
            other => panic!("expected opaque, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_and_malformed_names() {
        assert_eq!(parse_err(""), ServiceParseError::Empty);
        assert_eq!(parse_err(":"), ServiceParseError::Empty);
        assert_eq!(parse_err(",v2:"), ServiceParseError::Empty);
        assert!(matches!(
            parse_err("sh ell:"),
            ServiceParseError::InvalidName { .. }
        ));
        assert!(matches!(
            parse_err("shell,v3:"),
            ServiceParseError::UnknownModifier {
                service: "shell",
                ..
            }
        ));
    }

    #[test]
    fn rejects_contradictory_shell_modifiers() {
        assert!(matches!(
            parse_err("shell,v2,v2:"),
            ServiceParseError::BadArgument {
                service: "shell",
                ..
            }
        ));
        assert!(matches!(
            parse_err("shell,pty,raw:"),
            ServiceParseError::BadArgument {
                service: "shell",
                ..
            }
        ));
        assert!(matches!(
            parse_err("shell,,v2:"),
            ServiceParseError::BadArgument {
                service: "shell",
                ..
            }
        ));
        assert!(matches!(
            parse_err("shell,=x:"),
            ServiceParseError::UnknownModifier { .. }
        ));
    }

    #[test]
    fn rejects_arguments_on_services_that_take_none() {
        assert!(matches!(
            parse_err("sync:extra"),
            ServiceParseError::BadArgument {
                service: "sync",
                ..
            }
        ));
        assert!(matches!(
            parse_err("root:arg"),
            ServiceParseError::BadArgument {
                service: "root",
                ..
            }
        ));
        assert!(matches!(
            parse_err("exec,v2:ls"),
            ServiceParseError::UnknownModifier {
                service: "exec",
                ..
            }
        ));
    }

    #[test]
    fn rejects_bad_tcpip_and_abb_arguments() {
        for input in ["tcpip:", "tcpip:0", "tcpip:99999", "tcpip:abc"] {
            assert!(
                matches!(parse_err(input), ServiceParseError::BadArgument { .. }),
                "{input} must be rejected"
            );
        }
        for input in ["abb:", "abb_exec:"] {
            assert!(
                matches!(parse_err(input), ServiceParseError::BadArgument { .. }),
                "{input} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_non_utf8_and_oversize_payloads() {
        assert_eq!(
            parse_service(b"shell:\xff", LIMIT).unwrap_err(),
            ServiceParseError::NotUtf8
        );
        assert_eq!(
            parse_service(b"shell:", 3).unwrap_err(),
            ServiceParseError::TooLong { len: 6, limit: 3 }
        );
    }
}
