# `adb-multiplexer` — layer 2 (Device Runtime)

One daemon per host presents N Redroid namespace containers as N ADB devices,
routes every stream by serial to the container-local agent, and enforces
isolation, quotas and observability at that boundary.

**Status: implemented.** `shell` (legacy + v2), `exec`, `sync` (v1 and v2, `stat`
/ `list` / `recv` / `send`), `reboot`, `abb`/`abb_exec`, `log` and opaque
services work end-to-end over a real socket. Guest-control services (`root:`,
`unroot:`, `remount:`, `tcpip:`, `usb:`) are refused on purpose — the agent RPC
does not expose them.

```
cargo check  --all-targets   ok
cargo fmt    --check         ok
cargo clippy --all-targets   ok   (zero warnings)
cargo test   --all-targets   104 passed; 0 failed
```

| module | role | tests |
|---|---|---|
| `proto::packet` | 24-byte header, `Command`, `AdbFrameCodec`, CNXN banner | 20 |
| `proto::service` | service-string grammar, 13 kinds, shell modifiers | 12 |
| `proto::shell` | `shell_v2` `[u8 op][u32 len]` framing | 10 |
| `proto::sync` | `sync` v1/v2 codec (fixed-size replies, glued v2 setups) | 13 |
| `config` | YAML + `ADBMUX__*` env, `Duration` adapter, 9 invariants | 17 |
| `registry` | id/serial validation, `StaticRegistry`, `catalog_from_config` | 7 |
| `session::reducer` | handshake, admission, shell/exec/opaque/sync stream machine | 23 |
| `session::admission` | `QuotaAdmission` (global + per-instance, bounded wait) | — |
| `transport` | `SocketBinder`, TCP/unix listeners, port assignment | — |
| `facade` | `bind` → `run`, per-connection driver, health, shutdown | 2 (e2e) |

## Verified end-to-end

`tests/daemon.rs` runs the production daemon on a real loopback socket against a
fake agent and speaks raw ADB: `CNXN` → `AUTH` → device banner → `OPEN
shell,v2:echo hello` → `OKAY` → framed `Stdout("hello")` → `EXIT(0)` → `CLSE`.
It asserts the stream-id direction (`OKAY.arg1` is the host id, `WRTE.arg0` is
ours), which is the mistake every adb-compatible implementation makes once.

## Design notes that matter for review

* **Stream id direction** — on the wire `arg0` is the sender's id, `arg1` the
  peer's. `HostStreamId`/`DeviceStreamId` are distinct types and the rule is
  asserted by tests instead of being a comment.
* **The reducer does no I/O.** Time, agent answers and quota answers arrive as
  events; the driver in `facade.rs` performs the effects. All protocol rules are
  synchronous unit tests.
* **Admission is two-phase** (`Effect::Admit` → `InboundEvent::Admitted`), because
  the reducer cannot await. A write before `OKAY` is a protocol violation, which
  makes the pending state safe.
* **Bounded buffers everywhere**: an oversized frame is refused from its declared
  length, before the payload is buffered — on both the ADB framing and the
  `shell_v2` framing.

## Deviations from the approved contract

Each was forced by the compiler or by a semantic gap; all are additive to the
behaviour, none change the layering.

| change | why |
|---|---|
| `SessionContext` drops `Agent agent`, gains `auth: Arc<AuthConfig>` | the reducer never calls the agent, so holding the handle only made it untestable |
| `SessionMachine::on_start` added | arming the handshake timer is state-machine behaviour; the constructor must stay infallible |
| `Effect::Admit` + `InboundEvent::{Admitted, AdmissionRefused}` | `AdmissionControl::admit` is async, the reducer is not |
| `HostKeyVerifier::{verify_public_key, verify_signature}` | an `adb` host that owns a key answers with a signature and never reveals the key; fingerprint-only auth would be bypassable |
| `AgentEndpoint`, `TransportSpec` use `#[serde(tag = "type")]` | serde_yaml renders externally tagged enums as `!unix` YAML tags, unreadable for operators |
| `AuthConfig::allow_insecure` | `accept-all` needs an explicit opt-in; there is no "dev profile" to detect |
| `MuxError::{Telemetry, Io}` | no `From<io::Error>` existed, so driver I/O had no representable error |
| `Listener::{serial, spec}`, `BoundAddr::display` | the facade publishes the port→serial mapping and logs addresses |
| `AdbMultiplexer::bind` is async, `shutdown` is sync | `bind_all` is async; sending a watch value needs no await |
| `StdinOp::Data` restored | the agent's exec stdin is the only path for shell stdin |
| `Effect::Eof` added | `sync` `SEND` needs "close the write half, keep reading" so the agent can commit and report |
| `ServiceParseError::NotAscii` → `NotUtf8` | commands are UTF-8; only the service *name* has to be ASCII |
| `MultiplexerHandle::shutdown` is idempotent | a supervisor should not track lifecycle state; "stop a daemon that is not running" is satisfied, not an error |
| unix `bind` clears a stale socket, refuses a live one and a non-socket file | a crash must not make the instance unstartable; stealing a live peer's socket or deleting a user file is worse than failing loudly |
| `MuxError::UnsupportedOs` | a Windows build must refuse Linux-only transports honestly instead of reporting a confusing `Bind` i/o error |

## `sync:` — what is supported

Layouts are taken from AOSP `file_sync_protocol.h` and
`daemon/file_sync_service.cpp`, not from memory, because the protocol mixes two
framings (length-prefixed requests, fixed-size packed reply structs) and gets
subtly non-obvious in two places:

* a `LIST` ends with a **full-size dent struct** whose id is `DONE` (20 bytes in
  v1, 72 in v2), not with an 8-byte status;
* `SEND` v1 packs `"<path>,<mode>"` into one string, while `SEND` v2 glues a
  12-byte `{id,mode,flags}` setup to the path in the same write.

Supported: `stat`/`lstat`, `list`, `recv` (pull), `send` (push), `quit`, in both
v1 and v2. Compressed transfers (`flags != 0`) are refused with `FAIL` — the
device advertises no compression features, so a conforming host never asks.
Reply shape is chosen per request from the request id, so one daemon serves old
and new `platform-tools` at the same time.

Coverage: the codec has golden-byte tests for both dialects, the reducer has stream
tests for stat/list/recv/send/refusals, and `tests/sync_e2e.rs` drives the whole
path over a socket against a fake agent backed by a real directory — stat, list,
pull (recv), push (send, including the file landing on disk), plus a missing file,
a path outside the policy and a directory that vanishes between requests.

## Linux verification (WSL2)

The unix listener is `#[cfg(unix)]`: a Windows build never compiles it, so the crate
is also built and tested on Linux with the same toolchain:

```
wsl --exec bash -lc "bash /mnt/c/Users/Boris/OneDrive/Documents/deepseek-harness/default-workspace/redroid-farm/scripts/wsl-gate.sh"
```

The gate copies the sources to the ext4 filesystem (building on `/mnt/c` is several
times slower), then runs `cargo fmt --check`, `cargo clippy --workspace --all-targets`
and `cargo test --workspace --all-targets`, and writes `logs/wsl-gate-<timestamp>.log`
inside the repository so the result survives a closed console.

Last run (WSL2, kernel 6.18, rustc 1.100.1): `fmt` 0, `clippy` 0 (the only warnings
are `todo` in the deferred `device-agent*` crates), 117 tests passed — including four
unix-socket tests: handshake + shell over a unix socket, stale-socket replacement,
refusal to steal a live socket, refusal to delete a regular file.

`scripts/wsl-stress.sh` runs one test target N times in a row; it exists because a
single green run does not prove a socket test is stable. The sync e2e has been run
20 times consecutively without a failure.

## Build on this host (workaround, not part of the product)

The Windows TLS stack here is broken: every schannel client — `curl.exe`,
libcurl inside cargo, .NET — fails with `SEC_E_NO_CREDENTIALS` before the
handshake (`C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys` is empty). Node's
bundled OpenSSL works, so cargo is pointed at a local plain-HTTP registry mirror:

```
pwsh -ExecutionPolicy Bypass -File scripts/dev-env.ps1
cargo test --all-targets
```

Toolchain lives in `%TEMP%\dsh-rust` (`CARGO_HOME`, `RUSTUP_HOME`,
`CARGO_TARGET_DIR`) so nothing lands in OneDrive; `.gitignore` guards `/target`.

## Out of scope for this crate

UI semantics and `uinput` injection (layer 2 sibling `device-agent` / layer 3),
video multiplexing, profile database ownership, lease bookkeeping, the host-side
`adb server` protocol (P1 frontend), and any namespace/cgroup operation.
