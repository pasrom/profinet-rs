//! PROFINET IO-controller command-line interface, a 1:1 port of
//! `profinet-py/profinet/cli.py`. Mirrors its subcommands (discover,
//! get-param/set-param, read/write, read-inm0..3, read-inm0-filter, set-ip,
//! signal, reset, cyclic) using this crate's existing pieces over the raw-L2
//! (libpcap) transport so it works headless on macOS.
//!
//! Every subcommand takes the global `-i/--interface`. The DCP commands
//! address the device by MAC; the RPC/cyclic commands by station name and
//! resolve the device MAC/IP internally via DCP discovery.
//!
//! Usage:
//!   profinet -i en8 discover
//!   profinet -i en8 get-param aa:bb:cc:dd:ee:ff name
//!   profinet -i en8 read my-device --slot 0 --subslot 1 --index 0xAFF0
//!   profinet -i en8 cyclic my-device --gsdml dev.xml --cycle-ms 32

use std::collections::VecDeque;
use std::process::exit;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde::Serialize;

use profinet_rs::alarm_listener::{AlarmEndpoint, AlarmListener};
use profinet_rs::alarms::AlarmNotification;
use profinet_rs::capture_check;
use profinet_rs::connect::{
    apply_dap_ident, apply_zero_io_exclusion, IocrSetup, CONTROLLER_ALARM_REF,
};
use profinet_rs::cyclic::{ar_abort_message, CyclicController, CyclicState};
use profinet_rs::dcp;
use profinet_rs::gsdml::{load_gsdml, DeviceSlot, IoSlot};
use profinet_rs::im;
use profinet_rs::indices::{RECORD_INPUT_DATA, RECORD_OUTPUT_DATA};
use profinet_rs::pcap::{self, RawSocket};
use profinet_rs::rt::{build_iocr_configs, is_rt_class_1_frame_id, IOXS_DATA_STATE_GOOD};
use profinet_rs::transport::{ModuleDiff, RpcConn, READ_LENGTH};
use profinet_rs::util::{ip2s, mac2s, s2ip, s2mac};

const RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Set by the Ctrl+C handler; the long-running loops poll it and break to
/// their clean shutdown path (STOP frames + AR release) instead of dying
/// mid-AR.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
/// Whether a repeat Ctrl+C may hard-exit the process. Starts false and is
/// set true only once a hard exit is provably harmless: immediately when no
/// output is ever driven, and otherwise ONLY after the safe shutdown has
/// driven the safe image, verified it via 0x8029, stopped the cyclic frames
/// and released the AR. `process::exit` runs no destructors — no
/// [`safe_shutdown`], no `Drop` — and a device may keep applying the last
/// output image it received, so an ungated hard exit could leave a commanded
/// bit set with nothing driving it back.
static SAFE_TO_HARD_EXIT: AtomicBool = AtomicBool::new(false);
/// Signals closer to the first one than this are taken for duplicates of it.
const REPEAT_SIGNAL_AFTER: Duration = Duration::from_secs(1);
const APP_READY_TIMEOUT: Duration = Duration::from_secs(15);
/// profinet-py hardcodes the CMInitiatorStationName "tp". Match it rather
/// than inventing one: that is the value this port has been proven
/// interoperable with, and no device is known to require anything else.
const CM_STATION_NAME: &[u8] = b"tp";

#[derive(Parser, Debug)]
#[command(
    name = "profinet",
    about = "PROFINET IO-Controller CLI",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("GIT_HASH"), ")"),
    after_help = "https://github.com/f0rw4rd/profinet-py"
)]
struct Cli {
    /// Network interface to use. Required by every command that touches the
    /// network, which is all of them except `proto` and `capture-check`.
    ///
    /// `global`, so it is accepted before or after the subcommand. A consumer
    /// that writes `capture-check --interface en0` is not making a mistake
    /// worth an error, and a clap usage error is easy to misread as "this
    /// helper is too old".
    #[arg(short, long, value_name = "IFACE", global = true)]
    interface: Option<String>,

    /// Source IPv4 address to send from, overriding the automatic choice.
    ///
    /// The address is normally the one whose network contains the device.
    /// Pin it here when that is not the right one — two addresses in the same
    /// network, say, where only one is the address the device knows.
    #[arg(long, value_name = "IP", global = true, value_parser = parse_ipv4)]
    source_ip: Option<[u8; 4]>,

    /// Discovery timeout in seconds.
    #[arg(short, long, default_value_t = 10)]
    timeout: u64,

    /// Answer as one NDJSON line instead of text: `discover`, `set-param`,
    /// `set-ip`, `signal` and `reset`, each line carrying `proto`. Exit is 0
    /// whenever the line was written, whatever the device said; a non-zero
    /// exit means no answer was produced (stderr says why). Also accepted by
    /// `proto` and `capture-check`, which answer in their own JSON anyway.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

impl Command {
    /// Whether this command can answer under `--json`: the DCP commands, and
    /// `proto` and `capture-check`, which answer in JSON anyway.
    fn speaks_json(&self) -> bool {
        matches!(
            self,
            Command::Proto
                | Command::CaptureCheck
                | Command::Discover
                | Command::SetParam { .. }
                | Command::SetIp { .. }
                | Command::Signal { .. }
                | Command::Reset { .. }
        )
    }
}

/// Parameter selector for get-param/set-param (argparse `choices`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Param {
    Name,
    Ip,
}

/// Parameters a Set may carry. The IP suite is deliberately absent: it is 12
/// binary bytes (address, mask, gateway), so sending it as the ASCII string a
/// generic Set builds fails the device's length check and is never applied —
/// while the command reports success. `set-ip` builds the binary form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SettableParam {
    Name,
}

/// Reset mode for the reset command: one per ResetToFactory mode of
/// IEC 61158-6-10 (the mode number is in the doc comment), and the older
/// Control/FactoryReset as `legacy-factory`. There is no
/// default: every mode erases something, and which data goes is the caller's
/// decision, not one a missing flag should make.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ResetMode {
    /// Mode 1: reset application data.
    Application,
    /// Mode 2: reset communication parameters (station name, IP).
    Communication,
    /// Mode 3: reset engineering parameters.
    Engineering,
    /// Mode 4: reset all stored data.
    #[value(name = "all-data")]
    AllData,
    /// Mode 8: reset to factory values.
    Factory,
    /// Mode 9: reset and restore data.
    Restore,
    /// Not a mode: Control/FactoryReset (suboption 5), the reset that
    /// preceded ResetToFactory, for a device that refuses the mode it would
    /// need. The service names no data, so what it erases is the device's
    /// choice; expect at least the station name and the IP.
    LegacyFactory,
}

impl ResetMode {
    /// The request this mode is sent as: ResetToFactory with the mode's
    /// qualifier, or for `legacy-factory` the older FactoryReset.
    fn request(self, src_mac: &[u8; 6], dst_mac: &[u8; 6], xid: u32) -> Vec<u8> {
        match self.qualifier() {
            Some(qualifier) => dcp::reset_request(src_mac, dst_mac, xid, qualifier),
            None => dcp::factory_reset_request(src_mac, dst_mac, xid),
        }
    }

    /// The `action` its result line carries: the legacy reset is a different
    /// service, and the line says so.
    fn action(self) -> DcpAction {
        match self {
            ResetMode::LegacyFactory => DcpAction::FactoryReset,
            _ => DcpAction::Reset,
        }
    }

    /// The ResetToFactory BlockQualifier this mode is sent as; `None` for
    /// `legacy-factory`, which is not a ResetToFactory mode.
    fn qualifier(self) -> Option<u16> {
        Some(match self {
            ResetMode::Application => dcp::RESET_QUALIFIER_APPLICATION_DATA,
            ResetMode::Communication => dcp::RESET_QUALIFIER_COMMUNICATION_PARAM,
            ResetMode::Engineering => dcp::RESET_QUALIFIER_ENGINEERING_PARAM,
            ResetMode::AllData => dcp::RESET_QUALIFIER_ALL_STORED_DATA,
            ResetMode::Factory => dcp::RESET_QUALIFIER_TO_FACTORY,
            ResetMode::Restore => dcp::RESET_QUALIFIER_AND_RESTORE,
            ResetMode::LegacyFactory => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            ResetMode::Application => "application",
            ResetMode::Communication => "communication",
            ResetMode::Engineering => "engineering",
            ResetMode::AllData => "all-data",
            ResetMode::Factory => "factory",
            ResetMode::Restore => "restore",
            ResetMode::LegacyFactory => "legacy-factory",
        }
    }
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print the NDJSON protocol version and build identity of this binary.
    ///
    /// Answers from the binary alone: no network, no interface, no device. A
    /// consumer that has just installed a helper has no other way to check it
    /// — the `serve` hello line carries the same protocol number, but it is
    /// only emitted once an AR to a device is up.
    Proto,

    /// Report whether this binary can open a capture handle on this machine.
    ///
    /// Answered by trying, not by inferring: whether it works depends on this
    /// executable's own file capabilities, the set it inherited, and on Windows
    /// whether its `wpcap.dll` resolved — none of which a consumer can see. The
    /// verdict names the failure, because a driver to install, a permission to
    /// grant and a program to close are three different fixes.
    ///
    /// `--interface` is optional: privilege is not per interface, so without one
    /// the first non-loopback interface is used and reported back.
    CaptureCheck,
    /// Discover PROFINET devices.
    Discover,

    /// Read device parameter.
    GetParam {
        /// Device MAC address (e.g. aa:bb:cc:dd:ee:ff).
        #[arg(value_name = "MAC")]
        target: String,
        /// Parameter to read.
        #[arg(value_enum)]
        param: Param,
    },

    /// Write device parameter. Use `set-ip` for the IP address.
    SetParam {
        /// Device MAC address (e.g. aa:bb:cc:dd:ee:ff).
        #[arg(value_name = "MAC")]
        target: String,
        /// Parameter to write.
        #[arg(value_enum)]
        param: SettableParam,
        /// New value.
        value: String,
        /// Ask the device to keep the value across a power cycle.
        #[arg(long)]
        permanent: bool,
    },

    /// Read data record.
    Read {
        /// Station name (e.g. my-device).
        #[arg(value_name = "NAME")]
        target: String,
        /// API (default: 0).
        #[arg(long, default_value_t = 0)]
        api: u32,
        /// Slot number.
        #[arg(long)]
        slot: u16,
        /// Subslot number.
        #[arg(long)]
        subslot: u16,
        /// Record index (decimal or hex with 0x prefix).
        #[arg(long)]
        index: String,
        /// Requested record length in bytes (some devices mandate the exact
        /// record size).
        #[arg(long, default_value_t = READ_LENGTH)]
        length: u32,
        /// Use the AR-less Read Implicit service instead of connecting a
        /// Device Access AR (for stacks that reject the AR).
        #[arg(long)]
        implicit: bool,
    },

    /// Write data record.
    Write {
        /// Station name (e.g. my-device).
        #[arg(value_name = "NAME")]
        target: String,
        /// API (default: 0).
        #[arg(long, default_value_t = 0)]
        api: u32,
        /// Slot number.
        #[arg(long)]
        slot: u16,
        /// Subslot number.
        #[arg(long)]
        subslot: u16,
        /// Record index (decimal or hex with 0x prefix, e.g. 0xAFF1).
        #[arg(long)]
        index: String,
        /// Data to write as a hex string (e.g. deadbeef).
        #[arg(value_name = "HEX")]
        data: String,
    },

    /// Read device topology.
    ReadInm0Filter {
        /// Station name (e.g. my-device).
        #[arg(value_name = "NAME")]
        target: String,
    },

    /// Read IM0 identification data.
    ReadInm0(ImArgs),
    /// Read IM1 tag data.
    ReadInm1(ImArgs),
    /// Read IM2 date data.
    ReadInm2(ImArgs),
    /// Read IM3 descriptor data.
    ReadInm3(ImArgs),

    /// Set device IP configuration via DCP.
    SetIp {
        /// Device MAC address (e.g. aa:bb:cc:dd:ee:ff).
        #[arg(value_name = "MAC")]
        target: String,
        /// IP address.
        ip: String,
        /// Subnet mask.
        netmask: String,
        /// Gateway address.
        gateway: String,
        /// Save IP permanently.
        #[arg(long)]
        permanent: bool,
    },

    /// Flash device LEDs.
    Signal {
        /// Device MAC address (e.g. aa:bb:cc:dd:ee:ff).
        #[arg(value_name = "MAC")]
        target: String,
    },

    /// Reset device data via DCP ResetToFactory, or Control/FactoryReset with
    /// `--mode legacy-factory`.
    Reset {
        /// Device MAC address (e.g. aa:bb:cc:dd:ee:ff).
        #[arg(value_name = "MAC")]
        target: String,
        /// Which data to reset. Required: there is no safe default.
        #[arg(long, value_enum)]
        mode: ResetMode,
    },

    /// Monitor cyclic IO using GSDML.
    ///
    /// Ctrl+C, SIGTERM and SIGHUP end it in an orderly way, also under
    /// `nohup`. It fails when the cyclic exchange stays down.
    Cyclic {
        /// Station name (e.g. my-device).
        #[arg(value_name = "NAME")]
        target: String,
        /// Path to GSDML XML file.
        #[arg(long)]
        gsdml: String,
        /// Cycle time in ms (default: 32).
        #[arg(long, default_value_t = 32)]
        cycle_ms: u16,
        /// Seconds to run (0 = until Ctrl+C).
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Submodule override as slot:subslot:submodule_id (repeatable).
        #[arg(long, value_name = "SLOT:SUBSLOT:ID")]
        submodule: Vec<String>,
        /// Leave submodules without input or output data out of the AR
        /// (device workaround; see `serve --help`).
        #[arg(long)]
        exclude_zero_io_submodules: bool,
        /// Declare slot 0 in the Connect under this DAP module ident
        /// (decimal or 0x hex) instead of the one the device reports; see
        /// `serve --help`.
        #[arg(long, value_name = "IDENT", value_parser = parse_u32_maybe_hex)]
        dap_ident: Option<u32>,
    },

    /// Serve acyclic record reads and writes over stdin/stdout as NDJSON, so
    /// a consuming application can drive the device without this tool knowing
    /// what any index means.
    ///
    /// Opens a Device-Access AR (acyclic only, no IOCRs), then answers one
    /// response per request. Which indices exist, how long they are and what
    /// the bytes mean is the caller's business; this side does the AR, the
    /// request pacing, the BUSY retry, and reports what the device said
    /// verbatim.
    ///
    /// `--read-only` refuses write commands at the process boundary, which is
    /// what a caller that must not be able to command anything should spawn.
    ///
    /// `--cyclic` additionally claims the full IO AR, streams the input image
    /// as `cyclic` lines at cycle rate, and (bounded by `--allow-mask`) drives
    /// the output image from `set_level` / `pulse` commands. See those flags
    /// for what taking that AR costs.
    Serve {
        /// Station name or IPv4 address.
        #[arg(value_name = "NAME")]
        target: String,
        /// Refuse every write command, whatever arrives on stdin.
        #[arg(long)]
        read_only: bool,
        /// Minimum gap between acyclic requests, in ms. Some devices throttle
        /// acyclic access and answer BUSY if asked again too soon.
        #[arg(long, default_value_t = 0)]
        gap_ms: u64,
        /// Send a keepalive read this often when the caller is idle, so the
        /// AR does not lapse. 0 disables it.
        #[arg(long, default_value_t = 2000)]
        keepalive_ms: u64,
        /// Also receive the cyclic process image, emitted as `cyclic` NDJSON
        /// lines at cycle rate.
        ///
        /// This makes us the IO-controller: it needs a full IO AR, which the
        /// device grants to only one controller at a time. Against a plant
        /// that is actually being controlled, taking that AR displaces the
        /// real controller and the outputs become ours. Bench and
        /// commissioning only. Requires --gsdml.
        #[arg(long)]
        cyclic: bool,
        /// GSDML file describing the device. Required by --cyclic, which needs
        /// the submodule layout to size the IOCRs.
        ///
        /// It must match the running firmware: a GSDML declaring a longer
        /// input image than the device sends makes every cyclic read silently
        /// return zeros. --cyclic verifies this before it starts.
        #[arg(long)]
        gsdml: Option<String>,
        /// Cyclic cycle time in ms (power of two, default 16).
        #[arg(long, default_value_t = 16)]
        cycle_ms: u16,
        /// How many cycles of silence end the cyclic link, in both directions.
        ///
        /// It sets our own receive watchdog and the time the device holds our
        /// last output before deciding we are gone. The default of 6 is the
        /// smallest value that is comfortably above the wire: on a link that
        /// is behaving, frames arrive one cycle apart and nothing comes close
        /// to it.
        ///
        /// Raise it where the controller is a process on a general-purpose
        /// operating system rather than dedicated hardware. There the whole
        /// process is occasionally taken off the processor for a while, and
        /// the link looks dead although both sides are fine. A fault is not
        /// recoverable: the output image freezes and the session has to be
        /// built again, so a margin costs a slower reaction to a link that
        /// really did die, and nothing else.
        #[arg(long, default_value_t = 6, value_parser = parse_watchdog_factor)]
        watchdog_factor: u16,
        /// Leave submodules without input or output data out of the AR.
        ///
        /// The default declares the matched topology whole, which is what the
        /// spec describes. Some devices refuse the Connect when a submodule
        /// carrying no process data is in it; this is the workaround for
        /// those, and it changes what the device is told about its own
        /// configuration, so it is never applied on its own. Needs --cyclic.
        #[arg(long)]
        exclude_zero_io_submodules: bool,
        /// Bits that may ever be driven on the output image, as a byte mask
        /// (decimal or 0x hex).
        ///
        /// Defaults to 0: nothing may be driven, so a session started without
        /// thinking about it refuses everything rather than commanding
        /// something. A command touching any bit outside this mask is refused
        /// whole, not masked down. The application decides which bits are safe
        /// to arm for the task at hand and passes them here.
        #[arg(long, default_value_t = 0, value_parser = parse_u8_maybe_hex)]
        allow_mask: u8,
        /// Confirm the device is on a bench with no other IO-controller
        /// attached. Required together with a non-zero --allow-mask or
        /// --prm-write: driving outputs or writing parameterisation records
        /// means displacing whatever controller held the AR.
        #[arg(long)]
        i_am_on_the_bench: bool,
        /// Go on when the device does not provide the records 0x8028 (input
        /// image) or 0x8029 (output image): it answers them with an empty
        /// record or the PNIO status "invalid index" or "feature not
        /// supported". Any other refusal still stops.
        ///
        /// The GSDML input length is then taken unverified, and a commanding
        /// session takes the AR over without having seen the output state.
        /// Each is reported as a warning line. Bench only; a transport failure
        /// or an unparseable record still stops. Needs --cyclic.
        ///
        /// Without 0x8029 the safe output image cannot be read back either, so
        /// the session ends with an unverified safe shutdown (an alarm line and
        /// exit 1) however it stops.
        #[arg(long)]
        tolerate_missing_io_records: bool,
        /// Level bits driven from the very first output frame of the AR, as a
        /// byte mask (decimal or 0x hex). Must lie inside --allow-mask.
        ///
        /// Default 0, the safe image. A device that only reacts to changes
        /// sees these bits in its first image, as after a controller restart
        /// with a bit still set; the bits are held like set_level, so the
        /// dead-man applies. Needs --cyclic.
        #[arg(long, default_value_t = 0, value_parser = parse_u8_maybe_hex)]
        initial_level: u8,
        /// Request the DCP Set lock in the IO AR (ARProperties bit 27,
        /// RejectDCPsetRequests, IEC 61158-6-10): while the AR exists the
        /// device refuses every DCP Set except Signal. Only a device that
        /// declares the feature accepts such an AR. Needs --cyclic.
        #[arg(long)]
        reject_dcp_set: bool,
        /// Request the DCP Set lock (ARProperties bit 27,
        /// RejectDCPsetRequests) in the Device-Access AR that serve opens
        /// first, rather than in the IO AR.
        ///
        /// A tester can check with it whether the device accepts or refuses
        /// the bit in an AR of that type. A refusal ends serve before the
        /// hello line with exit 1 and the device's PNIO status in the error
        /// on stderr. Works with or without --cyclic. Under --cyclic the lock
        /// lasts only while serve reads the device's slots over that AR: it
        /// ends when the AR is released for the IO AR, which carries
        /// --reject-dcp-set alone.
        #[arg(long)]
        device_access_reject_dcp_set: bool,
        /// Declare slot 0 in the Connect under this DAP module ident
        /// (decimal or 0x hex) instead of the one the device reports.
        ///
        /// For a device that offers several DAPs and takes whichever the
        /// Connect names. Only slot 0's ModuleIdentNumber changes; its
        /// submodules are declared as the device reports them. A device that
        /// does not take the ident refuses the Connect, or accepts it and
        /// reports another module or a substitute for slot 0 in its
        /// ModuleDiffBlock; either ends the session with an error that says
        /// which. Refused together with --exclude-zero-io-submodules when that
        /// leaves no slot 0. Needs --cyclic.
        #[arg(long, value_name = "IDENT", value_parser = parse_u32_maybe_hex)]
        dap_ident: Option<u32>,
        /// Write a record in the parameterisation phase of the IO AR, after
        /// Connect and before PrmEnd, as SLOT:SUBSLOT:INDEX:HEX (numbers
        /// decimal or 0x hex, data as hex octets), e.g. 1:1:0x0064:0102 writes
        /// the octets 01 02 to the manufacturer-specific record 0x0064 of slot
        /// 1 subslot 1. Repeatable, written in order; a refused write ends the
        /// session. Needs --cyclic and --i-am-on-the-bench; refused with
        /// --read-only.
        #[arg(long, value_parser = parse_prm_write)]
        prm_write: Vec<PrmWrite>,
        /// Seconds to hold the AR in cyclic mode (0 = until stdin EOF, a quit
        /// command, or Ctrl+C).
        #[arg(long, default_value_t = 0)]
        seconds: u64,
    },
}

/// One `--prm-write` record: written after Connect, before PrmEnd.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PrmWrite {
    slot: u16,
    subslot: u16,
    index: u16,
    data: Vec<u8>,
}

/// Parse SLOT:SUBSLOT:INDEX:HEX (numbers decimal or 0x hex, data hex octets).
fn parse_prm_write(s: &str) -> Result<PrmWrite, String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 4 {
        return Err(format!("expected SLOT:SUBSLOT:INDEX:HEX, got {s:?}"));
    }
    // `from_str_radix` and `parse` take a leading `+`, and slicing the data by
    // byte index panics inside a multi-byte character, so every field is
    // checked for plain ASCII digits first.
    let num = |p: &str, what: &str| -> Result<u16, String> {
        let bad = || format!("bad {what} {p:?}");
        if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if h.is_empty() || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad());
            }
            u16::from_str_radix(h, 16).map_err(|_| bad())
        } else {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            p.parse::<u16>().map_err(|_| bad())
        }
    };
    let hex = parts[3];
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "record data must be an even number of hex digits, got {hex:?}"
        ));
    }
    let data = parse_hex(hex)?;
    Ok(PrmWrite {
        slot: num(parts[0], "slot")?,
        subslot: num(parts[1], "subslot")?,
        index: num(parts[2], "index")?,
        data,
    })
}

/// Shared args for the read-inm0..3 commands (argparse defaults: slot 0,
/// subslot 1).
#[derive(clap::Args, Debug)]
struct ImArgs {
    /// Station name (e.g. my-device).
    #[arg(value_name = "NAME")]
    target: String,
    /// API (default: 0).
    #[arg(long, default_value_t = 0)]
    api: u32,
    /// Slot number (default: 0).
    #[arg(long, default_value_t = 0)]
    slot: u16,
    /// Subslot number (default: 1).
    #[arg(long, default_value_t = 1)]
    subslot: u16,
}

/// Parse a record index accepting both decimal and `0x`-prefixed hex, like
/// cli.py `int(args.index, 16) if startswith("0x") else int(args.index)`.
fn parse_index(s: &str) -> Result<u16, String> {
    let value = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16)
    } else {
        s.parse::<u16>()
    };
    value.map_err(|_| format!("invalid index {s:?}"))
}

/// Decode a hex string, ignoring spaces (cli.py
/// `bytes.fromhex(data.replace(" ", ""))`).
fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    // The pairs below are cut by byte offset, which only falls between
    // characters while every character is one byte long.
    if !cleaned.is_ascii() {
        return Err(format!("invalid hex {s:?}"));
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string {s:?}"));
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(|_| format!("invalid hex {s:?}"))
        })
        .collect()
}

/// Parse a dotted-quad into 4 bytes (cli.py `ip_to_bytes`).
fn parse_ipv4(s: &str) -> Result<[u8; 4], String> {
    ip2s(s)
}

// ---------------------------------------------------------------------------
// DCP (raw-L2) commands
// ---------------------------------------------------------------------------

/// What became of a DCP SET-type request (set, signal, reset) once it was on
/// the wire. A refusal and a timeout are told apart because they are fixed in
/// different places: one is the device's decision, the other a device that
/// did not answer. A failure on this side is not an answer at all, and is an
/// `Err` of [`dcp_set_roundtrip`] instead.
#[derive(Debug, PartialEq, Eq)]
enum SetAnswer {
    Done,
    /// The device answered and said no: a block error code, or a response
    /// rejecting the service as a whole (`code` is `None` then).
    Refused {
        code: Option<u8>,
        text: String,
    },
    /// Nothing answered within the window.
    Timeout,
}

/// A SET response's block error as an answer.
fn set_code_answer(code: u8) -> SetAnswer {
    if code == dcp::DCP_BLOCK_ERROR_OK {
        SetAnswer::Done
    } else {
        SetAnswer::Refused {
            code: Some(code),
            text: dcp::block_error_name(code),
        }
    }
}

/// Send a DCP request and wait for its SET response. Mirrors dcp.py
/// `_recv_set_response`: skip frames not addressed to us and non-response
/// frames (our own echoed request), enforce the timeout. `Err` when this side
/// could not send or receive.
fn dcp_set_roundtrip(
    iface: &str,
    my_mac: &[u8; 6],
    request: &[u8],
    timeout: Duration,
) -> Result<SetAnswer, String> {
    // Match the response to THIS request's xid so a stray RTA/RT frame or a
    // foreign device cannot be mistaken for a SET success.
    let expected_xid =
        dcp::parse_dcp_xid(request).ok_or_else(|| "malformed DCP request".to_string())?;
    let mut sock = RawSocket::open(iface, Some(dcp::PROFINET_ETHERTYPE))?;
    sock.send(request)?;

    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(SetAnswer::Timeout);
        }
        let Some(frame) = sock.recv(deadline - now)? else {
            return Ok(SetAnswer::Timeout);
        };
        if frame.len() < 14 || frame[0..6] != my_mac[..] {
            continue;
        }
        match dcp::parse_set_response(&frame, expected_xid) {
            Ok(Some(code)) => return Ok(set_code_answer(code)),
            // Not our response (echoed request, foreign/stale frame): keep waiting.
            Ok(None) => continue,
            // Addressed to us with our xid, but rejecting the service.
            Err(text) => return Ok(SetAnswer::Refused { code: None, text }),
        }
    }
}

/// Report the device's answer to a SET-type command and return the exit code.
///
/// With `--json`: one `result` line and exit 0 whatever the device said — the
/// answer is the output, as for `capture-check`, and a non-zero exit is kept
/// for "no answer was produced". Without: text, with exit 1 on failure.
fn report_set(
    json: bool,
    action: DcpAction,
    mac: &[u8; 6],
    answer: SetAnswer,
    done: &str,
    failed: &str,
) -> Result<i32, String> {
    if json {
        println!("{}", result_line(action, mac, &answer));
        return Ok(0);
    }
    match answer {
        SetAnswer::Done => {
            println!("{done}");
            Ok(0)
        }
        SetAnswer::Refused { text, .. } => Err(format!("{failed}: {text}")),
        SetAnswer::Timeout => {
            println!("{failed} (timeout)");
            Ok(1)
        }
    }
}

fn cmd_get_param(iface: &str, my_mac: &[u8; 6], target: &str, param: Param) -> Result<i32, String> {
    let dst = s2mac(target)?;
    let (option, suboption) = match param {
        Param::Name => (dcp::DCP_OPTION_DEVICE, dcp::DCP_SUBOPTION_DEVICE_NAME),
        Param::Ip => (dcp::DCP_OPTION_IP, dcp::DCP_SUBOPTION_IP_PARAMETER),
    };
    let xid = gen_xid()?;
    let request = dcp::get_request(my_mac, &dst, xid, option, suboption);

    let mut sock = RawSocket::open(iface, Some(dcp::PROFINET_ETHERTYPE))?;
    sock.send(&request)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let now = Instant::now();
        if now >= deadline {
            println!("Could not read parameter '{}'", param_name(param));
            return Ok(1);
        }
        let Some(frame) = sock.recv(deadline - now)? else {
            println!("Could not read parameter '{}'", param_name(param));
            return Ok(1);
        };
        if frame.len() < 14 || frame[0..6] != my_mac[..] {
            continue;
        }
        match dcp::parse_get_response(&frame, option, suboption, xid) {
            Ok(Some(value)) => {
                match param {
                    Param::Name => {
                        println!("{}", String::from_utf8_lossy(&value));
                    }
                    Param::Ip => {
                        let ip = &value[..value.len().min(4)];
                        println!("{}", s2ip(ip).unwrap_or_else(|_| "?".to_string()));
                    }
                }
                return Ok(0);
            }
            Ok(None) | Err(_) => continue,
        }
    }
}

/// How long a SET-type request waits for its response.
const DCP_SET_TIMEOUT: Duration = Duration::from_secs(5);

/// What every SET-type DCP command needs besides its request: where to send
/// it from, and whether to answer in text or JSON.
struct DcpSet<'a> {
    iface: &'a str,
    my_mac: [u8; 6],
    json: bool,
}

impl DcpSet<'_> {
    /// Text-mode progress line; under `--json` the result line is the only
    /// output.
    fn banner(&self, text: std::fmt::Arguments) {
        if !self.json {
            println!("{text}");
        }
    }

    /// Send `request` to `dst`, wait for its SET response and report it.
    fn send(
        &self,
        action: DcpAction,
        dst: &[u8; 6],
        request: &[u8],
        done: &str,
        failed: &str,
    ) -> Result<i32, String> {
        let answer = dcp_set_roundtrip(self.iface, &self.my_mac, request, DCP_SET_TIMEOUT)
            .map_err(|e| format!("{failed}: {e}"))?;
        report_set(self.json, action, dst, answer, done, failed)
    }
}

/// The SET context for `iface`, with the controller MAC looked up once.
fn dcp_set(iface: &str, json: bool) -> Result<DcpSet<'_>, String> {
    Ok(DcpSet {
        iface,
        my_mac: pcap::get_mac(iface)?,
        json,
    })
}

fn cmd_set_param(
    set: &DcpSet,
    target: &str,
    param: SettableParam,
    value: &str,
    permanent: bool,
) -> Result<i32, String> {
    let dst = s2mac(target)?;
    if value.len() > dcp::DCP_MAX_NAME_LENGTH {
        return Err(format!(
            "Station name exceeds maximum length: {} > {}",
            value.len(),
            dcp::DCP_MAX_NAME_LENGTH
        ));
    }
    let SettableParam::Name = param;
    let request = dcp::set_name_request_qualified(&set.my_mac, &dst, gen_xid()?, value, permanent);
    let name = settable_param_name(param);
    set.send(
        DcpAction::SetName,
        &dst,
        &request,
        &format!("Set {name} = {value}"),
        &format!("Failed to set {name}"),
    )
}

fn cmd_set_ip(
    set: &DcpSet,
    target: &str,
    ip: &str,
    netmask: &str,
    gateway: &str,
    permanent: bool,
) -> Result<i32, String> {
    let dst = s2mac(target)?;
    let request = dcp::set_ip_request_qualified(
        &set.my_mac,
        &dst,
        gen_xid()?,
        &parse_ipv4(ip)?,
        &parse_ipv4(netmask)?,
        &parse_ipv4(gateway)?,
        permanent,
    );
    set.banner(format_args!("Setting IP {ip} on {target}..."));
    set.send(
        DcpAction::SetIp,
        &dst,
        &request,
        &format!("Set IP={ip} netmask={netmask} gateway={gateway}"),
        "Failed to set IP",
    )
}

fn cmd_signal(set: &DcpSet, target: &str) -> Result<i32, String> {
    let dst = s2mac(target)?;
    let request = dcp::signal_request(&set.my_mac, &dst, gen_xid()?);
    set.banner(format_args!("Signalling device {target}..."));
    set.send(
        DcpAction::Signal,
        &dst,
        &request,
        "Device LED flash triggered",
        "Failed to signal device",
    )
}

fn cmd_reset(set: &DcpSet, target: &str, mode: ResetMode) -> Result<i32, String> {
    let dst = s2mac(target)?;
    let request = mode.request(&set.my_mac, &dst, gen_xid()?);
    set.banner(format_args!(
        "Resetting device {target} (mode: {})...",
        mode.as_str()
    ));
    set.send(
        mode.action(),
        &dst,
        &request,
        "Reset command acknowledged",
        "Failed to reset device",
    )
}

fn cmd_discover(iface: &str, timeout: Duration, json: bool) -> Result<i32, String> {
    if !json {
        println!("Discovering PROFINET devices on {iface}...");
    }
    let devices = pcap::discover(iface, timeout)?;
    if json {
        println!("{}", devices_line(iface, &devices));
        return Ok(0);
    }
    if devices.is_empty() {
        println!("No devices found");
        return Ok(0);
    }
    println!("\nFound {} device(s):\n", devices.len());
    for d in &devices {
        print_device(d);
        println!();
    }
    Ok(0)
}

/// Print a discovered device, mirroring dcp.py DCPDeviceDescription.__str__.
fn print_device(d: &dcp::DcpDevice) {
    println!("PROFINET Device: {}", d.name);
    println!("  MAC:     {}", mac2s(&d.mac));
    if !d.device_type.is_empty() {
        println!("  Type:    {}", d.device_type);
    }
    println!("  IP:      {}", s2ip(&d.ip).unwrap_or_default());
    println!("  Netmask: {}", s2ip(&d.netmask).unwrap_or_default());
    println!("  Gateway: {}", s2ip(&d.gateway).unwrap_or_default());
    if let Some(info) = d.ip_block_info.filter(|&info| info != 0) {
        println!("  IP Info: {}", dcp::ip_block_info_name(info));
    }
    println!(
        "  Vendor:  {} (0x{:04X})",
        profinet_rs::vendors::get_vendor_name(d.vendor_id),
        d.vendor_id
    );
    println!("  Device:  0x{:04X}", d.device_id);
    let roles = decode_device_role(d.role);
    if !roles.is_empty() {
        println!("  Role:    {}", roles.join(", "));
    }
}

/// Decode the device-role bitmask to names (dcp.py decode_device_role;
/// returns empty when the role byte is 0, matching cli.py's `if
/// self.device_roles`).
fn decode_device_role(role: u8) -> Vec<&'static str> {
    let mut roles = Vec::new();
    if role & 0x01 != 0 {
        roles.push("IO-Device");
    }
    if role & 0x02 != 0 {
        roles.push("IO-Controller");
    }
    if role & 0x04 != 0 {
        roles.push("IO-Multidevice");
    }
    if role & 0x08 != 0 {
        roles.push("PN-Supervisor");
    }
    roles
}

// ---------------------------------------------------------------------------
// RPC (raw-L2) commands
// ---------------------------------------------------------------------------

/// True when a discovered device is the requested station: by station name, or
/// by IPv4 when `target` parses as one ("demo" or "192.168.0.2").
fn device_matches(d: &dcp::DcpDevice, target: &str) -> bool {
    d.name == target || matches!(target.parse::<std::net::Ipv4Addr>(), Ok(a) if a.octets() == d.ip)
}

/// Find a discovered device by station name or IPv4.
fn match_device(devices: Vec<dcp::DcpDevice>, target: &str) -> Option<dcp::DcpDevice> {
    devices.into_iter().find(|d| device_matches(d, target))
}

/// Resolve ONE station, returning as soon as it answers rather than sitting
/// out the whole DCP response window. The device replies within milliseconds,
/// so the default 10 s window used to add ~10 s of dead time to every connect
/// — far more than the AR setup itself (~2 s). Only [`pcap::discover`], which
/// enumerates every device, still needs the full window.
fn resolve_device(iface: &str, target: &str, timeout: Duration) -> Result<dcp::DcpDevice, String> {
    let devices = pcap::discover_until(iface, timeout, |found| {
        found.iter().any(|d| device_matches(d, target))
    })?;
    match_device(devices, target).ok_or_else(|| format!("Device {target:?} not found"))
}

/// The source address pinned with `--source-ip`, or 0 when the choice is left
/// to the network match.
///
/// Process-global because it is settled once from the command line before any
/// command runs, and the alternative is another argument on three functions
/// that already carry ten. 0.0.0.0 is not a usable source address, so it
/// doubles as "unset" without a second flag.
static SOURCE_IP: AtomicU32 = AtomicU32::new(0);

fn pinned_source_ip() -> Option<[u8; 4]> {
    match SOURCE_IP.load(Ordering::SeqCst) {
        0 => None,
        raw => Some(raw.to_be_bytes()),
    }
}

/// The source address for talking to `dst`, and what to report about it.
fn chosen_source(iface: &str, dst: [u8; 4]) -> Result<([u8; 4], Option<String>), String> {
    if let Some(ip) = pinned_source_ip() {
        // The caller overrode the choice on purpose; second-guessing it here
        // would be noise on every command.
        return Ok((ip, None));
    }
    let chosen = pcap::get_ipv4_toward(iface, dst)?;
    Ok((chosen.ip, source_address_note(chosen, dst)))
}

/// What to say when the chosen source address shares no network with the
/// device, and `None` when it does.
///
/// Not an error: the transport addresses the device by MAC and only carries
/// the IP in the UDP header, so a device on a factory default in nobody's
/// network answers anyway, and moving it off that address is one of the jobs
/// here. But it is also exactly what picking the wrong address out of several
/// looks like, and that failure is otherwise a silent timeout that costs a
/// packet capture to explain.
fn source_address_note(chosen: pcap::SourceAddress, dst: [u8; 4]) -> Option<String> {
    if chosen.reaches_target {
        return None;
    }
    Some(format!(
        "source address {} shares no network with {}: the device answers only \
         if it accepts a source outside its own network",
        s2ip(&chosen.ip).unwrap_or_default(),
        s2ip(&dst).unwrap_or_default()
    ))
}

/// Whether this process speaks the NDJSON protocol on stdout.
///
/// It decides where a diagnostic note goes. A stray line on stdout would
/// corrupt the protocol, and stderr is invisible to a consumer that reads
/// only the stream — so neither channel is right for both, and the choice has
/// to be made from what the process is doing. Settled once from the command
/// line before any command runs.
static SERVE_MODE: AtomicBool = AtomicBool::new(false);

/// Whether the note about the source address has already gone out.
///
/// A session opens more than one transport — the acyclic one and, under
/// `--cyclic`, the IO one — and each picks a source address. The interface and
/// the device do not change in between, so the second has nothing to add.
static SOURCE_NOTE_SAID: AtomicBool = AtomicBool::new(false);

fn report_source_note(note: &str) {
    if SOURCE_NOTE_SAID.swap(true, Ordering::SeqCst) {
        return;
    }
    if SERVE_MODE.load(Ordering::SeqCst) {
        emit(&warning_line("source_address", note));
    } else {
        eprintln!("warning: {note}");
    }
}

/// The source address for talking to `dst`, with the note reported on
/// whichever channel this process can be heard on.
fn source_address(iface: &str, dst: [u8; 4]) -> Result<[u8; 4], String> {
    let (ip, note) = chosen_source(iface, dst)?;
    if let Some(note) = note {
        report_source_note(&note);
    }
    Ok(ip)
}

/// Transport to the device without establishing an AR: enough for the AR-less
/// Read Implicit service, which addresses the device by IP only.
fn rpc_transport(iface: &str, target: &str, timeout: Duration) -> Result<RpcConn, String> {
    let cm_mac = pcap::get_mac(iface)?;
    let dev = resolve_device(iface, target, timeout)?;
    let cm_ip = source_address(iface, dev.ip)?;
    RpcConn::new_raw(
        iface,
        cm_mac,
        cm_ip,
        dev.mac,
        dev.ip,
        dev.device_id,
        dev.vendor_id,
        RPC_TIMEOUT,
    )
}

/// Resolve a station by name via DCP and open a Device-Access AR for acyclic
/// read/write, the equivalent of cli.py's `get_station_info` + `RPCCon.connect`.
fn rpc_connect(iface: &str, target: &str, timeout: Duration) -> Result<RpcConn, String> {
    rpc_connect_with_dcp_lock(iface, target, timeout, false)
}

/// [`rpc_connect`], with the DCP Set lock (RejectDCPsetRequests) requested
/// in the Device-Access AR when `reject_dcp_set` is set.
fn rpc_connect_with_dcp_lock(
    iface: &str,
    target: &str,
    timeout: Duration,
    reject_dcp_set: bool,
) -> Result<RpcConn, String> {
    let cm_mac = pcap::get_mac(iface)?;
    let mut conn = rpc_transport(iface, target, timeout)?;
    conn.set_device_access_reject_dcp_set(reject_dcp_set);
    conn.connect_device_access(&cm_mac, CM_STATION_NAME)
        .map_err(|e| format!("Failed to connect to {target}: {e}"))?;
    Ok(conn)
}

#[allow(clippy::too_many_arguments)]
fn cmd_read(
    iface: &str,
    target: &str,
    api: u32,
    slot: u16,
    subslot: u16,
    index: &str,
    length: u32,
    implicit: bool,
    timeout: Duration,
) -> Result<i32, String> {
    let idx = parse_index(index)?;
    if implicit {
        println!("Reading {target} without an AR (Read Implicit)...");
        let mut conn = rpc_transport(iface, target, timeout)?;
        let data = conn.read_raw_implicit_api(api, idx, slot, subslot, length)?;
        println!("Read {} bytes:", data.len());
        println!("{}", hex_encode(&data));
        return Ok(0);
    }
    println!("Connecting to {target}...");
    let mut conn = rpc_connect(iface, target, timeout)?;
    let data = conn.read_raw_api(api, idx, slot, subslot, length)?;
    conn.release();
    println!("Read {} bytes:", data.len());
    println!("{}", hex_encode(&data));
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn cmd_write(
    iface: &str,
    target: &str,
    api: u32,
    slot: u16,
    subslot: u16,
    index: &str,
    data_hex: &str,
    timeout: Duration,
) -> Result<i32, String> {
    println!("Connecting to {target}...");
    let idx = parse_index(index)?;
    let data = parse_hex(data_hex)?;
    let mut conn = rpc_connect(iface, target, timeout)?;
    conn.write_api(api, idx, slot, subslot, &data)?;
    conn.release();
    println!(
        "Wrote {} bytes to slot={slot} subslot={subslot} index=0x{idx:04X}",
        data.len()
    );
    Ok(0)
}

fn cmd_read_inm0_filter(iface: &str, target: &str, timeout: Duration) -> Result<i32, String> {
    println!("Connecting to {target}...");
    let mut conn = rpc_connect(iface, target, timeout)?;
    let data = conn.read_inm0_filter()?;
    conn.release();

    println!("\nDevice Topology:");
    for (api, modules) in &data {
        println!("\nAPI {api}:");
        for (slot_number, (module_id, subslots)) in modules {
            println!("  Slot {slot_number}: Module 0x{module_id:04X}");
            for (subslot_number, submodule_id) in subslots {
                println!("    Subslot {subslot_number}: Submodule 0x{submodule_id:04X}");
            }
        }
    }
    Ok(0)
}

/// One of the read-inm0..3 commands, dispatched by index.
fn cmd_read_inm(iface: &str, args: &ImArgs, idx: u16, timeout: Duration) -> Result<i32, String> {
    println!("Connecting to {}...", args.target);
    let mut conn = rpc_connect(iface, &args.target, timeout)?;
    let record = conn.read_raw_api(args.api, idx, args.slot, args.subslot, READ_LENGTH);
    let out = match idx {
        im::IM0 => record.and_then(|d| im::parse_im0(&d)).map(print_im0),
        im::IM1 => record.and_then(|d| im::parse_im1(&d)).map(print_im1),
        im::IM2 => record.and_then(|d| im::parse_im2(&d)).map(print_im2),
        _ => record.and_then(|d| im::parse_im3(&d)).map(print_im3),
    };
    conn.release();
    match out {
        Ok(()) => Ok(0),
        Err(e) => {
            // Mirror cli.py's "No IMx data available" on an empty read.
            println!("No IM{} data available", idx - im::IM0);
            if std::env::var_os("PROFINET_DEBUG").is_some() {
                eprintln!("(read failed: {e})");
            }
            Ok(0)
        }
    }
}

fn print_im0(im0: im::InM0) {
    println!("IM0 (identification):");
    println!(
        "  Vendor ID:         0x{:04X} ({})",
        im0.vendor_id(),
        profinet_rs::vendors::get_vendor_name(im0.vendor_id())
    );
    println!("  Order ID:          {}", im0.order_id_str());
    println!("  Serial number:     {}", im0.serial_number_str());
    println!("  Hardware revision: {}", im0.im_hardware_revision);
    println!("  Software revision: {}", im0.software_revision());
    println!("  Revision counter:  {}", im0.im_revision_counter);
    println!("  Profile ID:        0x{:04X}", im0.im_profile_id);
    println!("  IM supported:      0x{:04X}", im0.im_supported);
}

fn print_im1(im1: im::InM1) {
    println!("IM1 (tag):");
    println!("  Tag function:      {}", im1.tag_function_str());
    println!("  Tag location:      {}", im1.tag_location_str());
}

fn print_im2(im2: im::InM2) {
    println!("IM2 (date):");
    println!("  Installation date: {}", im2.date_str());
}

fn print_im3(im3: im::InM3) {
    println!("IM3 (descriptor):");
    println!("  Descriptor:        {}", im3.descriptor_str());
}

// ---------------------------------------------------------------------------
// Cyclic command (connect + cyclic + monitor), port of cli.py cmd_cyclic
// ---------------------------------------------------------------------------

/// Why alarms go unacknowledged on an AR whose Connect response carried no
/// AlarmCRBlockRes.
const NO_ALARM_CR: &str = "no AlarmCRBlockRes in the connect response: alarms are not acknowledged";

/// Start acknowledging the device's alarms on the IO AR, calling `on_alarm`
/// from the listener thread for each one, and `on_abort` with the PNIOStatus
/// when the device ends the AR.
///
/// A device repeats an alarm until it is transport-acknowledged and then
/// confirmed with an AlarmAck, and aborts the AR when that never happens.
/// Callers start this before PrmEnd, since a device may raise alarms as soon
/// as the AR is in data.
fn start_alarm_listener(
    iface: &str,
    cm_mac: [u8; 6],
    device_mac: [u8; 6],
    device_ref: u16,
    on_alarm: impl Fn(&AlarmNotification) + Send + 'static,
    on_abort: impl Fn(u32) + Send + 'static,
) -> Result<AlarmListener, String> {
    let mut listener = AlarmListener::new(
        AlarmEndpoint {
            interface: iface.to_string(),
            controller_ref: CONTROLLER_ALARM_REF,
            device_ref,
            device_mac,
            ..AlarmEndpoint::default()
        },
        Some(cm_mac),
    );
    listener.add_callback(on_alarm);
    listener.add_abort_callback(on_abort);
    listener
        .start()
        .map_err(|e| format!("alarm listener: {e}"))?;
    Ok(listener)
}

#[allow(clippy::too_many_arguments)]
fn cmd_cyclic(
    iface: &str,
    target: &str,
    gsdml_path: &str,
    cycle_ms: u16,
    duration: u64,
    submodules: &[String],
    exclude_zero_io_submodules: bool,
    dap_ident: Option<u32>,
    timeout: Duration,
) -> Result<i32, String> {
    validate_cycle_ms(cycle_ms)?;
    let cm_mac = pcap::get_mac(iface)?;

    // So that Ctrl+C or a kill ends in STOP frames and a Release. Only zeros
    // are ever sent here, so a second signal may exit the process.
    SAFE_TO_HARD_EXIT.store(true, Ordering::SeqCst);
    install_shutdown_handler()?;

    // Step 1: resolve device via DCP.
    let dev = resolve_device(iface, target, timeout)?;
    let cm_ip = source_address(iface, dev.ip)?;
    println!(
        "Connecting to {target} ({})...",
        s2ip(&dev.ip).unwrap_or_default()
    );

    // Step 2: acyclic connect to discover slots.
    let mut conn = RpcConn::new_raw(
        iface,
        cm_mac,
        cm_ip,
        dev.mac,
        dev.ip,
        dev.device_id,
        dev.vendor_id,
        RPC_TIMEOUT,
    )?;
    conn.connect_device_access(&cm_mac, CM_STATION_NAME)
        .map_err(|e| format!("Failed to connect to {target}: {e}"))?;

    print!("Discovering slots... ");
    let device_slots = conn.discover_slots()?;
    println!("{} entries", device_slots.len());

    // Step 3: load GSDML and match against the device slots.
    // (--submodule overrides are validated but the current
    // build_io_slots_from_device matches by discovered idents; overrides are
    // accepted for CLI parity.)
    for spec in submodules {
        if spec.split(':').count() != 3 {
            conn.release();
            return Err(format!(
                "invalid --submodule format '{spec}', expected slot:subslot:submodule_id"
            ));
        }
    }
    let gsdml_device = load_gsdml(gsdml_path)?;
    let io_slots = gsdml_device.build_io_slots_from_device(&device_slots, None)?;
    let io_slots = apply_zero_io_exclusion(io_slots, exclude_zero_io_submodules);
    let io_slots = match apply_dap_ident(io_slots, dap_ident) {
        Ok(slots) => slots,
        Err(e) => {
            conn.release();
            return Err(e);
        }
    };

    println!("Matching against GSDML...");
    if let Some(ident) = dap_ident {
        println!("  slot 0 declared as DAP module ident 0x{ident:08X}");
    }
    let (mut total_in, mut total_out) = (0usize, 0usize);
    for s in &io_slots {
        if s.input_length > 0 || s.output_length > 0 {
            let mut parts = Vec::new();
            if s.input_length > 0 {
                parts.push(format!("{}B in", s.input_length));
            }
            if s.output_length > 0 {
                parts.push(format!("{}B out", s.output_length));
            }
            println!("  slot={} sub={}: {}", s.slot, s.subslot, parts.join(", "));
        }
        total_in += s.input_length;
        total_out += s.output_length;
    }
    println!("Total: {total_in}B input, {total_out}B output");

    // Step 4: disconnect acyclic, reconnect with IOCR. Give the device time
    // to process the Release before rebinding (cli.py sleeps 0.5s).
    conn.release();
    thread::sleep(Duration::from_millis(500));
    refuse_if_interrupted()?;

    let send_clock_factor: u16 = 32;
    let reduction_ratio = cycle_ms;
    let setup = IocrSetup {
        io_slots: io_slots.clone(),
        send_clock_factor,
        reduction_ratio,
        watchdog_factor: 6,
        data_hold_factor: 6,
    };

    let mut conn = RpcConn::new_raw(
        iface,
        cm_mac,
        cm_ip,
        dev.mac,
        dev.ip,
        dev.device_id,
        dev.vendor_id,
        RPC_TIMEOUT,
    )?;
    let result = conn.connect(&cm_mac, CM_STATION_NAME, &setup)?;
    if let Some(why) = refused_dap_ident(&conn.module_diffs, dap_ident) {
        conn.release();
        return Err(why);
    }
    if !result.has_cyclic {
        conn.release();
        return Err("cyclic IO not established by device".to_string());
    }
    if !is_rt_class_1_frame_id(result.output_frame_id) {
        conn.release();
        return Err(format!(
            "device assigned no usable output frame ID (0x{:04X}); \
             transmitting on it would be silently discarded",
            result.output_frame_id
        ));
    }

    println!("\nCyclic IO ({cycle_ms}ms cycle)...");
    println!(
        "  Input frame: 0x{:04X}, Output frame: 0x{:04X}",
        result.input_frame_id, result.output_frame_id
    );

    // Step 5: build IOCRConfigs and start RT output *before* PrmEnd. Some
    // devices only start their input provider once they see valid controller
    // frames, and with PrmEnd first they never produce input at all.
    let (input_iocr, output_iocr) = build_iocr_configs(
        &io_slots,
        result.input_frame_id,
        result.output_frame_id,
        send_clock_factor,
        reduction_ratio,
        6,
    );
    let mut cyclic = CyclicController::new(iface, cm_mac, dev.mac, input_iocr, output_iocr, 3)?;
    // A device disowns its input data without dropping the AR, so the
    // transition is the only notification there is.
    cyclic.on_input_status(|slot, subslot, iops| {
        if iops & IOXS_DATA_STATE_GOOD == 0 {
            println!("  slot {slot}/{subslot}: device reports IOPS BAD (0x{iops:02X})");
        } else {
            println!("  slot {slot}/{subslot}: IOPS GOOD (0x{iops:02X})");
        }
    });
    // A persistent error repeats every cycle; say it once.
    let last_error = Mutex::new(String::new());
    cyclic.on_error(move |msg| {
        let mut last = last_error.lock().unwrap_or_else(PoisonError::into_inner);
        if *last != msg {
            println!("  error: {msg}");
            *last = msg.to_string();
        }
    });
    cyclic.on_state_change(|from, to| {
        if [from, to].contains(&CyclicState::Fault) {
            println!("  cyclic exchange: {from} -> {to}");
        }
    });
    if let Err(e) = refuse_if_interrupted() {
        conn.release();
        return Err(e);
    }
    cyclic.start()?;

    let _alarms = match result.device_alarm_ref {
        Some(device_ref) => {
            let on_abort = cyclic.ar_abort_handler();
            let on_alarm = |alarm: &AlarmNotification| {
                println!(
                    "  alarm: {} slot {}/{} seq {}",
                    alarm.alarm_type_name(),
                    alarm.slot_number,
                    alarm.subslot_number,
                    alarm.alarm_sequence_number
                );
            };
            match start_alarm_listener(iface, cm_mac, dev.mac, device_ref, on_alarm, on_abort) {
                Ok(listener) => Some(listener),
                Err(e) => {
                    cyclic.stop();
                    conn.release();
                    return Err(e);
                }
            }
        }
        None => {
            println!("  {NO_ALARM_CR}");
            None
        }
    };

    // Step 6: parameter phase and ApplicationReady, with output already
    // flowing.
    // On failure the AR is released and the frames stopped, rather than
    // leaving the device to wait out its data-hold timer.
    if let Err(e) = conn.prm_end().and_then(|_| {
        conn.application_ready_unless(APP_READY_TIMEOUT, || {
            cyclic
                .abort_status()
                .map(ar_abort_message)
                .or_else(|| refuse_if_interrupted().err())
        })
    }) {
        cyclic.stop();
        conn.release();
        return Err(e);
    }
    println!("  PrmEnd OK");
    println!("  ApplicationReady OK");

    let input_slots: Vec<(u16, u16)> = io_slots
        .iter()
        .filter(|s| s.input_length > 0)
        .map(|s| (s.slot, s.subslot))
        .collect();

    println!("\nRunning (Ctrl+C to stop)");
    let start = Instant::now();
    let mut dead_polls = 0;
    let ended = loop {
        sleep_unless_interrupted(Duration::from_secs(1));
        let elapsed = start.elapsed().as_secs_f64();
        dead_polls = match cyclic_abort_reason(cyclic.state(), false) {
            Some(_) => dead_polls + 1,
            None => 0,
        };
        if let Some(ended) = monitor_end(
            cyclic.abort_status(),
            dead_polls,
            SHUTDOWN.load(Ordering::SeqCst),
            duration > 0 && elapsed >= duration as f64,
        ) {
            break ended;
        }
        let parts: Vec<String> = input_slots
            .iter()
            .map(
                |&(slot, subslot)| match cyclic.get_input_data(slot, subslot) {
                    Some(data) if !data.is_empty() => {
                        format!("{slot}:{subslot}={}", hex_encode(&data))
                    }
                    // Withheld data and no data at all are different states:
                    // the device disowning its payload must not read as a
                    // silent link.
                    _ => match cyclic.get_input_status(slot, subslot) {
                        Some(iops) => format!("{slot}:{subslot}=BAD(0x{iops:02X})"),
                        None => format!("{slot}:{subslot}=--"),
                    },
                },
            )
            .collect();
        let stats = cyclic.stats();
        println!(
            "[{elapsed:5.1}s] {} | TX={} RX={}",
            parts.join(" "),
            stats.frames_sent,
            stats.frames_received
        );
    };

    if SHUTDOWN.load(Ordering::SeqCst) {
        println!("\nEnded by a signal.");
    }
    cyclic.stop();
    let stats = cyclic.stats();
    println!(
        "\nStopped. TX={} RX={} missed={}",
        stats.frames_sent, stats.frames_received, stats.frames_missed
    );
    conn.release();
    ended.map(|()| 0)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn settable_param_name(param: SettableParam) -> &'static str {
    match param {
        SettableParam::Name => "name",
    }
}

fn param_name(param: Param) -> &'static str {
    match param {
        Param::Name => "name",
        Param::Ip => "ip",
    }
}

fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn gen_xid() -> Result<u32, String> {
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf).map_err(|e| format!("getrandom failed: {e}"))?;
    Ok(u32::from_be_bytes(buf))
}

/// The spec's "resource busy" PNIO status. Devices that throttle acyclic
/// access answer it when asked again too soon. Surfaced verbatim by the
/// transport as `PNIO error status 0x...`.
const PNIO_BUSY_STATUS: &str = "DE80C200";
/// Gap before an internally-issued acyclic read. Devices commonly guard
/// acyclic access with a one-shot timer in the tens of milliseconds and
/// answer BUSY inside it; 30 ms clears the guards observed while testing,
/// which beats being refused and retrying. Callers pace their own requests
/// with `--gap-ms`.
const ACYCLIC_READ_GAP: Duration = Duration::from_millis(30);
const PACED_READ_RETRIES: usize = 4;

/// One paced acyclic read: wait out [`ACYCLIC_READ_GAP`], then read; on a BUSY
/// guard-hit back off and retry. Other errors and the response are returned
/// as-is, so a caller keeps its own exact-length check.
///
/// Used for the reads this tool issues on its own behalf (the GSDML pre-flight,
/// the output readback). Reads a caller asks for go through `serve`, which
/// paces them with the caller's own `--gap-ms`.
fn paced_read(
    conn: &mut RpcConn,
    api: u32,
    idx: u16,
    slot: u16,
    subslot: u16,
    length: u32,
) -> Result<Vec<u8>, String> {
    let mut last = String::new();
    for attempt in 0..PACED_READ_RETRIES {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(ACYCLIC_READ_GAP);
        match conn.read_raw_api(api, idx, slot, subslot, length) {
            Ok(d) => return Ok(d),
            Err(e) if e.contains(PNIO_BUSY_STATUS) => last = e, // guard hit: retry
            Err(e) => return Err(e), // wrong length / bad index: no point retrying
        }
    }
    Err(format!(
        "index {idx}: {last} (after {PACED_READ_RETRIES} attempts)"
    ))
}

/// Second-SIGINT policy: hard-exit is allowed only when a hard exit is
/// provably harmless ([`SAFE_TO_HARD_EXIT`]). Until then a repeat Ctrl+C
/// only re-asserts [`SHUTDOWN`] — mashing Ctrl+C must not truncate a
/// running safe shutdown and abandon a possibly-unsafe output.
fn should_hard_exit(already_shutting_down: bool, safe_to_hard_exit: bool) -> bool {
    already_shutting_down && safe_to_hard_exit
}

/// Cyclic states that mean we are no longer driving the device, so the
/// commanded safe shutdown must run: `Fault` (RX watchdog escalated — comms
/// lost) and `Stopped` (threads gone). Extracted as a pure policy for the
/// same reason as [`should_hard_exit`]: the run loop is not unit-testable.
///
/// `Starting`/`Running` are healthy; `Stopping`/`Idle` cannot occur while the
/// run loop owns the controller.
fn cyclic_abort_reason(state: CyclicState, ever_faulted: bool) -> Option<&'static str> {
    if ever_faulted {
        return Some("cyclic_fault");
    }
    match state {
        CyclicState::Fault => Some("cyclic_fault"),
        CyclicState::Stopped => Some("cyclic_stopped"),
        _ => None,
    }
}

/// Error out of a startup (`serve` or `cyclic`) once a termination signal
/// arrived. Their loops are not running yet, so without this the signal would
/// only be seen after the takeover it was meant to prevent.
fn refuse_if_interrupted() -> Result<(), String> {
    if SHUTDOWN.load(Ordering::SeqCst) {
        return Err("interrupted by a signal during startup".to_string());
    }
    Ok(())
}

/// Sleep for `period`, in slices short enough for a termination signal to end
/// it early.
fn sleep_unless_interrupted(period: Duration) {
    let until = Instant::now() + period;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// Whether the `cyclic` monitor ends now, and how: `Ok` for a requested end,
/// `Err` when the exchange is gone. `dead_polls` counts the polls in a row
/// that found it in FAULT or STOPPED. One is not enough to give up: the link
/// may recover, and this command drives nothing that a fault endangers.
fn monitor_end(
    abort_status: Option<u32>,
    dead_polls: u32,
    interrupted: bool,
    time_is_up: bool,
) -> Option<Result<(), String>> {
    if let Some(status) = abort_status {
        return Some(Err(ar_abort_message(status)));
    }
    if interrupted {
        return Some(Ok(()));
    }
    if dead_polls >= 2 || (time_is_up && dead_polls > 0) {
        return Some(Err("the cyclic exchange is down".to_string()));
    }
    time_is_up.then_some(Ok(()))
}

/// Install the termination handler that raises [`SHUTDOWN`]. With the ctrlc
/// "termination" feature this covers SIGINT (Ctrl+C) **and** SIGTERM/SIGHUP,
/// so a plain `kill`, a supervisor or `timeout` also runs the commanded safe
/// shutdown instead of killing the process outright and stranding a
/// held output bit.
///
/// A signal counts as a second one only after [`REPEAT_SIGNAL_AFTER`]: a
/// supervisor may deliver one request to the process and to its group, and the
/// duplicate must not cut the shutdown short that the first one started.
///
/// A second signal force-exits for the case where the loop is stuck before
/// its next poll — but only once [`SAFE_TO_HARD_EXIT`] says the output
/// cannot be left driven (see [`should_hard_exit`]).
fn install_shutdown_handler() -> Result<(), String> {
    ctrlc::set_handler(|| {
        static FIRST: OnceLock<Instant> = OnceLock::new();
        let first = *FIRST.get_or_init(Instant::now);
        SHUTDOWN.store(true, Ordering::SeqCst);
        let again = first.elapsed() >= REPEAT_SIGNAL_AFTER;
        if should_hard_exit(again, SAFE_TO_HARD_EXIT.load(Ordering::SeqCst)) {
            exit(130);
        }
    })
    .map_err(|e| format!("failed to install Ctrl+C handler: {e}"))
}

/// RT_CLASS_1 reduction ratios are powers of two up to 512; reject anything
/// else before touching the device.
/// A watchdog factor the device has a chance of accepting.
///
/// Zero would mean the link can never be declared dead; the upper bound is not
/// a rule of the protocol but of arithmetic: the watchdog is this many cycles,
/// so at a slow cycle a large factor is minutes, which no consumer means.
/// Devices impose their own limit and refuse the connect, which is reported.
fn parse_watchdog_factor(text: &str) -> Result<u16, String> {
    let value: u16 = text
        .parse()
        .map_err(|_| format!("watchdog factor must be a number, got {text:?}"))?;
    if !(1..=1024).contains(&value) {
        return Err(format!("watchdog factor must be in 1..=1024, got {value}"));
    }
    Ok(value)
}

fn validate_cycle_ms(cycle_ms: u16) -> Result<(), String> {
    if !(1..=512).contains(&cycle_ms) || !cycle_ms.is_power_of_two() {
        return Err(format!(
            "cycle_ms must be a power of two in 1..=512 (RT_CLASS_1 reduction ratio), got {cycle_ms}"
        ));
    }
    Ok(())
}

/// Length of the input image the device actually provides, parsed from a
/// RecordInputDataObjectElement (index 0x8028).
///
/// Layout after the 6-byte BlockHeader: LengthIOCS, IOCS[], LengthIOPS,
/// IOPS[], LengthIOData (u16 big-endian), IOData[]. Returns `None` if the
/// record is truncated or a declared length runs past its end.
///
/// This exists to catch a GSDML that does not match the running firmware.
/// The cyclic receive path drops any IO object whose declared window does not
/// fit the received frame, so a GSDML that over-declares the input image
/// yields zeros forever, with a healthy AR and `missed=0` the whole time.
/// Comparing this against the GSDML turns that into a startup error.
fn parse_input_data_length(record: &[u8]) -> Option<usize> {
    let mut pos = 6usize;
    // LengthIOCS then LengthIOPS: a one-byte count, then that many status bytes.
    for _ in 0..2 {
        let count = *record.get(pos)? as usize;
        pos = pos.checked_add(1)?.checked_add(count)?;
    }
    let len = u16::from_be_bytes([*record.get(pos)?, *record.get(pos.checked_add(1)?)?]) as usize;
    // The declared payload has to actually be present.
    if record.len() < pos.checked_add(2)?.checked_add(len)? {
        return None;
    }
    Some(len)
}

/// Extract the output data from a
/// RecordOutputDataObjectElement (index 0x8029) read: BlockHeader (type
/// 0x0016, 6 B), SubstituteActiveFlag (2 B), LengthIOCS (1 B), LengthIOPS
/// (1 B), LengthDataItem (2 B), then DataItem = IOCS, data, IOPS.
/// LengthDataItem counts the data alone. `None` if there is no data or the
/// record ends before it does.
///
/// This reports the data the device is applying, whether it comes from a
/// controller or from substitute values — see [`output_substitute_active`] for
/// that distinction, which matters only to the safe-shutdown verify.
fn parse_output_data(record: &[u8]) -> Option<&[u8]> {
    if record.len() < 12 || record[0] != 0x00 || record[1] != 0x16 {
        return None;
    }
    let start = 12 + record[8] as usize;
    let len = be_u16(record, 10) as usize;
    if len == 0 {
        return None;
    }
    record.get(start..start + len)
}

/// Every output byte of a 0x8029 record is at the safe value. A record whose
/// data cannot be read in full is not.
fn output_record_is_safe(record: &[u8]) -> bool {
    parse_output_data(record).is_some_and(|data| data.iter().all(|&b| b == SAFE_OUTPUT_BYTE))
}

/// SubstituteActiveFlag of a 0x8029 output record: the device is applying
/// substitute values instead of controller-provided output data.
///
/// Asymmetric by design:
/// * **Ownership gate** (before takeover, nobody holds the AR): substitutes
///   are the *expected* state and mean no controller is commanding anything.
///   The gate therefore judges the data alone — rejecting substitutes there
///   would refuse every normal takeover.
/// * **Safe-shutdown verify** (we hold the AR and drive 0x00): substitutes
///   active means our data is NOT in effect, so a 0x00 read back proves
///   nothing. Accepting it would report `verified_safe`, unlock the hard exit
///   and exit 0 with the output state unproven.
fn output_substitute_active(record: &[u8]) -> bool {
    record.len() >= 8 && be_u16(record, 6) != 0
}

/// PNIORW ErrorCode1 values (IEC 61158-6-10, ErrorDecode 0x80) that say a
/// record does not exist on the device: 0xA9 "application: feature not
/// supported" and 0xB0 "access: invalid index".
const PNIORW_RECORD_ABSENT: [u8; 2] = [0xA9, 0xB0];

/// What a record the device does not implement means under
/// `--tolerate-missing-io-records`: an empty record, or a read answered with
/// one of the [`PNIORW_RECORD_ABSENT`] codes. Everything else stays an error
/// whatever the flag says: a transport failure, a malformed answer, BUSY,
/// access denied, a state conflict and an invalid slot or subslot (a wrong
/// submodule address is a mistake to report, not a record to skip).
fn io_record_not_provided(read: &Result<Vec<u8>, String>) -> bool {
    match read {
        Ok(d) => d.is_empty(),
        Err(e) => pnio_status_of(e)
            .and_then(|hex| u32::from_str_radix(&hex, 16).ok())
            .is_some_and(|status| {
                let [code, decode, code1, _] = status.to_be_bytes();
                code == 0xDE && decode == 0x80 && PNIORW_RECORD_ABSENT.contains(&code1)
            }),
    }
}

/// How a record the device does not provide was answered, for the warning
/// line: the read error, or that the record came back empty.
fn not_provided_reason(read: &Result<Vec<u8>, String>) -> String {
    match read {
        Ok(_) => "empty record".to_string(),
        Err(e) => e.clone(),
    }
}

/// The input length the GSDML pre-flight compares against `declared`.
/// `Ok((actual, true))` means the device did not provide the 0x8028 record and
/// the tolerance took the GSDML's length instead, so nothing was verified.
fn preflight_input_length(
    read: Result<Vec<u8>, String>,
    declared: usize,
    tolerate_missing: bool,
) -> Result<(usize, bool), String> {
    if tolerate_missing && io_record_not_provided(&read) {
        return Ok((declared, true));
    }
    let record = read
        .map_err(|e| format!("could not read the input image (0x8028) to verify the GSDML: {e}"))?;
    parse_input_data_length(&record)
        .map(|actual| (actual, false))
        .ok_or_else(|| "could not parse the input image record (0x8028)".to_string())
}

/// The takeover gate's verdict on a 0x8029 probe: `(take_over, tolerated)`.
/// Without the tolerance only a readable safe image lets the takeover go on.
/// With it, a device that does not provide the record at all is taken over
/// too, and `tolerated` says the output state was not seen.
fn ownership_probe_verdict(
    probe: &Result<Vec<u8>, String>,
    tolerate_missing: bool,
) -> (bool, bool) {
    if let Ok(d) = probe {
        if output_record_is_safe(d) {
            return (true, false);
        }
    }
    if tolerate_missing && io_record_not_provided(probe) {
        return (true, true);
    }
    (false, false)
}

/// Probe every submodule with outputs and return the first whose state forbids
/// the takeover. The first of `outputs` is the one the session drives
/// ([`output_submodule`]); only that one gets a `current_output` line, since
/// the line carries no address.
fn probe_outputs(
    outputs: impl Iterator<Item = OutputAddress>,
    tolerate_missing: bool,
    mut read_back: impl FnMut(OutputAddress) -> Result<Vec<u8>, String>,
) -> Option<OutputAddress> {
    for (i, at) in outputs.enumerate() {
        let driven = i == 0;
        let probe = read_back(at);
        let place = if driven {
            String::new()
        } else {
            format!("slot {} subslot {}: ", at.slot, at.subslot)
        };
        match &probe {
            Ok(d) if driven => emit(&current_output_line(d.len(), &hex_encode(d))),
            Ok(_) => {}
            Err(e) => emit_read_error("current_output", &format!("{place}{e}")),
        }
        let (output_is_safe, tolerated) = ownership_probe_verdict(&probe, tolerate_missing);
        if tolerated {
            emit(&warning_line(
                "output_record_not_provided",
                &format!(
                    "{place}the device does not provide record 0x8029 ({}); taking over with the \
                     output state unseen",
                    not_provided_reason(&probe)
                ),
            ));
        }
        if !output_is_safe {
            return Some(at);
        }
    }
    None
}

/// The submodule that carries the output image: the first one with output
/// data. Without one, a session that commands is refused, since a level would
/// be reported and held by the dead-man while no frame carries it; one that
/// only watches falls back to `fallback`.
fn output_submodule(
    io_slots: &[IoSlot],
    fallback: &IoSlot,
    commanding: bool,
) -> Result<OutputAddress, String> {
    match io_slots.iter().find(|s| s.output_length > 0) {
        Some(s) => Ok(s.into()),
        None if commanding => {
            Err("refusing to drive outputs: no submodule has output data".to_string())
        }
        None => Ok(fallback.into()),
    }
}

/// `--initial-level` is driven from the first output frame, before any
/// command arrives, so it is held to the same bound as every command.
fn check_initial_level(initial_level: u8, allow_mask: u8) -> Result<(), String> {
    if initial_level & !allow_mask != 0 {
        return Err(format!(
            "--initial-level 0x{initial_level:02x} has bits outside --allow-mask (0x{allow_mask:02x})"
        ));
    }
    Ok(())
}

fn be_u16(d: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([d[off], d[off + 1]])
}

/// Write one NDJSON line and flush, so a parent process reading the pipe sees
/// it immediately.
///
/// Inside `serve` the line goes through [`OUTPUT`] and this never blocks;
/// every other command writes directly.
fn emit(line: &str) {
    match OUTPUT.get() {
        Some(queue) => queue.push(line.to_string()),
        None => {
            let _ = write_line(&mut std::io::stdout().lock(), line);
        }
    }
}

/// [`emit`] for the lines that arrive at cycle rate and supersede each other.
/// They are the ones given up when the caller does not keep up, and `line` is
/// then not even built.
fn emit_stream(line: impl FnOnce() -> String) {
    match OUTPUT.get() {
        Some(queue) => queue.push_stream(line),
        None => emit(&line()),
    }
}

fn write_line(out: &mut impl std::io::Write, line: &str) -> std::io::Result<()> {
    writeln!(out, "{line}")?;
    out.flush()
}

/// The lines `serve` still has to write, drained by a thread of its own.
///
/// A caller that stops reading fills the pipe, and a write to it then blocks
/// for as long as the caller likes. On the command loop that would suspend the
/// dead-man and the signal check while the transmit thread goes on sending the
/// last commanded output, so nothing on the control path may write to stdout.
static OUTPUT: OnceLock<OutputQueue> = OnceLock::new();

/// Lines waiting beyond which cycle-rate lines are dropped.
const OUTPUT_STREAM_LIMIT: usize = 4096;
/// Lines waiting beyond which the caller counts as gone, which ends the
/// session: from here on answers would be lost, not only samples.
const OUTPUT_STALL_LIMIT: usize = 8192;
/// How long one line may take to write before the caller counts as gone. The
/// line count alone would take many minutes to say so in a quiet session.
const OUTPUT_STALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Room above [`OUTPUT_STALL_LIMIT`] for the lines of the shutdown itself.
const OUTPUT_HARD_LIMIT: usize = OUTPUT_STALL_LIMIT + 256;
/// How long the exit waits for the last lines to reach the caller.
const OUTPUT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct OutputQueue {
    state: Mutex<OutputState>,
    /// A line arrived while the writer had nothing to do.
    ready: Condvar,
    /// The writer has nothing left to do.
    drained: Condvar,
}

#[derive(Default)]
struct OutputState {
    lines: VecDeque<String>,
    /// Since when a line taken off the queue is being written.
    writing: Option<Instant>,
    /// Cycle-rate lines dropped since the last one that was queued.
    dropped: u64,
    stalled: bool,
}

impl OutputQueue {
    fn lock(&self) -> MutexGuard<'_, OutputState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue a cycle-rate line, or count it as dropped without building it.
    fn push_stream(&self, line: impl FnOnce() -> String) {
        {
            let mut state = self.lock();
            if state.lines.len() >= OUTPUT_STREAM_LIMIT {
                state.dropped += 1;
                return;
            }
        }
        self.push(line());
    }

    fn push(&self, line: String) {
        let mut state = self.lock();
        if state.lines.len() >= OUTPUT_STALL_LIMIT {
            state.stalled = true;
            if state.lines.len() >= OUTPUT_HARD_LIMIT {
                return;
            }
        }
        let writer_waits = state.writing.is_none() && state.lines.is_empty();
        // Said where the gap is, so the caller can place it in the stream.
        let dropped = std::mem::take(&mut state.dropped);
        if dropped > 0 {
            state.lines.push_back(warning_line(
                "output_dropped",
                &format!("{dropped} cyclic lines dropped: stdout is not read fast enough"),
            ));
        }
        state.lines.push_back(line);
        drop(state);
        if writer_waits {
            self.ready.notify_one();
        }
    }

    /// Whether the caller is gone: it closed the pipe, has not taken a line for
    /// [`OUTPUT_STALL_TIMEOUT`], or let more than the cycle-rate lines pile up.
    fn stalled(&self) -> bool {
        let state = self.lock();
        state.stalled
            || state
                .writing
                .is_some_and(|since| since.elapsed() >= OUTPUT_STALL_TIMEOUT)
    }

    /// Write queued lines to `out`, for as long as the process lives.
    fn drain(&self, mut out: impl std::io::Write) {
        loop {
            let line = {
                let mut state = self.lock();
                state.writing = None;
                if state.lines.is_empty() {
                    self.drained.notify_all();
                }
                loop {
                    if let Some(line) = state.lines.pop_front() {
                        state.writing = Some(Instant::now());
                        break line;
                    }
                    state = self
                        .ready
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            if write_line(&mut out, &line).is_err() {
                self.lock().stalled = true;
            }
        }
    }

    /// Wait until every queued line is written, `timeout` at most.
    fn flush(&self, timeout: Duration) -> bool {
        let (_state, waited) = self
            .drained
            .wait_timeout_while(self.lock(), timeout, |s| {
                s.writing.is_some() || !s.lines.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        !waited.timed_out()
    }
}

/// Gives the queued lines their chance to go out when `serve` ends. The
/// process exits right after, which would cut them off.
struct FlushOutput;

impl Drop for FlushOutput {
    fn drop(&mut self) {
        if let Some(queue) = OUTPUT.get() {
            queue.flush(OUTPUT_FLUSH_TIMEOUT);
        }
    }
}

/// Route [`emit`] through [`OUTPUT`] from here on.
fn start_output_queue() -> Result<FlushOutput, String> {
    let queue = OUTPUT.get_or_init(OutputQueue::default);
    thread::Builder::new()
        .name("Output".to_string())
        .spawn(move || queue.drain(std::io::stdout()))
        .map_err(|e| format!("failed to spawn the output thread: {e}"))?;
    Ok(FlushOutput)
}

// ---------------------------------------------------------------------------
// The emitted line vocabulary.
//
// Every line `serve` writes to stdout is built by exactly one function here,
// and nowhere else. Two reasons for the rule. First, a line built inline in a
// 400-line loop cannot be tested, so the wire format was only ever checked by
// reading it. Second, the vocabulary is the protocol: with the builders in one
// place, the list below *is* the specification a consumer needs, instead of 30
// format strings and 4 bare literals scattered over 34 emit sites.
//
// A builder is a pure function of its arguments and returns the line without
// the newline. `emit` adds that and flushes.
//
// Each one serialises a struct rather than writing a format string. The point
// is not brevity — the structs are longer — but that the shape stops being a
// string. Field names, the tag and the nesting are checked by the compiler,
// escaping happens structurally instead of through a helper every site has to
// remember to call, and the struct list is a protocol specification that cannot
// drift from what the code emits. Field order is declaration order, which is
// how the wire format survived the change to serde: every line is byte for byte
// what the format strings produced, with one exception that
// `control_characters_use_the_short_escapes` pins.
// ---------------------------------------------------------------------------

/// The wire tag of an emitted line. Naming it here is what makes a tag a value
/// the compiler knows rather than a literal repeated at every emit site.
#[derive(Debug, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Tag {
    Ack,
    Alarm,
    ArLost,
    Bye,
    ControlActive,
    CurrentOutput,
    Cyclic,
    CyclicState,
    CyclicStarted,
    Data,
    Deadman,
    DeviceAlarm,
    Devices,
    Error,
    Hello,
    InputStatus,
    Ok,
    Output,
    Pong,
    ReadError,
    Refused,
    Result,
    SafeShutdown,
    Status,
    Stopped,
    TransportError,
    Warning,
}

/// Serialise one line.
///
/// The `expect` cannot fire: `serde_json` only fails on a map with non-string
/// keys, a float that is NaN or infinite, or a `Serialize` implementation that
/// returns an error itself. Every type below is a flat struct of integers,
/// booleans and string slices, so none of the three is reachable. Saying that
/// out loud is better than an `unwrap_or_default` that would silently emit an
/// empty line if the reasoning were ever wrong.
fn json_line<T: Serialize>(line: &T) -> String {
    serde_json::to_string(line).expect("a flat struct of integers, bools and strs cannot fail")
}

/// `{"type":"error","read":..,"msg":..}` — a named read failed and the session
/// continues.
#[derive(Serialize)]
struct ErrorRead<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    read: &'a str,
    msg: &'a str,
}

fn error_read_line(read: &str, err: &str) -> String {
    json_line(&ErrorRead {
        tag: Tag::Error,
        read,
        msg: err,
    })
}

/// `{"type":"error","msg":..}` — something failed that is not tied to a
/// specific read.
#[derive(Serialize)]
struct ErrorMsg<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    msg: &'a str,
}

fn error_msg_line(msg: &str) -> String {
    json_line(&ErrorMsg {
        tag: Tag::Error,
        msg,
    })
}

/// `{"type":"error","msg":"bad command: ..","line":..}` — the input line did
/// not parse. The offending line is echoed so the caller can see what arrived.
#[derive(Serialize)]
struct BadCommand<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    msg: String,
    line: &'a str,
}

fn bad_command_line(msg: &str, line: &str) -> String {
    json_line(&BadCommand {
        tag: Tag::Error,
        msg: format!("bad command: {msg}"),
        line,
    })
}

/// `{"type":"warning","code":..,"msg":..}` — the session is doing something
/// the caller should know about but that is not an error.
#[derive(Serialize)]
struct Warning<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    code: &'a str,
    msg: &'a str,
}

fn warning_line(code: &str, msg: &str) -> String {
    json_line(&Warning {
        tag: Tag::Warning,
        code,
        msg,
    })
}

/// `{"proto":N,"type":"hello",..}` — always the first line. `proto` comes
/// first so a consumer can reject an incompatible server from the first bytes
/// it sees.
#[derive(Serialize)]
struct Hello<'a> {
    proto: u32,
    #[serde(rename = "type")]
    tag: Tag,
    /// Crate version of this binary. Two builds can speak the same protocol
    /// and still decode, retry or pace differently, so a consumer that records
    /// measurements needs to know which one produced them — after the fact,
    /// not just while it is running.
    version: &'static str,
    station: &'a str,
    read_only: bool,
    gap_ms: u64,
    cyclic: bool,
    allow_mask: u8,
}

/// `{"proto":..,"version":..,"git":..}` — what this binary is, without
/// touching the network. Deliberately not a `type`-tagged event line: it is
/// the answer to a question asked of the binary, not something that happened
/// during a session.
#[derive(Serialize)]
struct Proto {
    proto: u32,
    version: &'static str,
    git: &'static str,
}

/// `{"capture":"…","iface":"…","detail":"…"}` — the answer to `capture-check`.
///
/// Flat and one line, like every other thing this binary prints, so the same
/// reader handles it. `iface` is what was actually tried, which is not
/// necessarily what was asked for.
#[derive(Serialize)]
struct Capture<'a> {
    capture: &'a str,
    iface: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

fn capture_line(verdict: &capture_check::Readiness, iface: Option<&str>) -> String {
    let detail = match verdict {
        capture_check::Readiness::Unknown(msg) => Some(msg.as_str()),
        _ => None,
    };
    json_line(&Capture {
        capture: verdict.as_str(),
        iface,
        detail,
    })
}

/// The DCP command a `result` line answers.
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DcpAction {
    SetName,
    SetIp,
    Signal,
    Reset,
    /// The legacy Control/FactoryReset, kept apart from `reset` so a result
    /// line says which service went out.
    FactoryReset,
}

/// `{"proto":N,"type":"result","action":..,"mac":..,"ok":..}` — the answer to
/// `set-param`, `set-ip`, `signal` and `reset` under `--json`.
///
/// A failure adds `error`: `refused` (the device said no; `dcp_error` carries
/// its block error code when it gave one, `detail` the reason) or `timeout`
/// (nothing answered). A failure on this side produces no line: stderr and
/// exit 1, like every other error of this binary. `proto` is on the line
/// because this is a one-shot answer with no `hello` before it to check the
/// version against.
#[derive(Serialize)]
struct DcpResult<'a> {
    proto: u32,
    #[serde(rename = "type")]
    tag: Tag,
    action: DcpAction,
    mac: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dcp_error: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

fn result_line(action: DcpAction, mac: &[u8; 6], answer: &SetAnswer) -> String {
    let (error, dcp_error, detail) = match answer {
        SetAnswer::Done => (None, None, None),
        SetAnswer::Refused { code, text } => (Some("refused"), *code, Some(text.as_str())),
        SetAnswer::Timeout => (Some("timeout"), None, None),
    };
    json_line(&DcpResult {
        proto: SERVE_PROTO,
        tag: Tag::Result,
        action,
        mac: mac2s(mac),
        ok: *answer == SetAnswer::Done,
        error,
        dcp_error,
        detail,
    })
}

/// One device in a `devices` line: the Identify response as received, numbers
/// left as numbers — `role` is the bitmask and `ip_block_info` the status word
/// (`null` when the response had no IP block), not names, because a consumer
/// decides by bit and a name table would be a second vocabulary to keep in
/// step. `vendor_name` comes from the public vendor table, which
/// names an id it does not know as "Unknown (0x....)".
#[derive(Serialize)]
struct DeviceJson<'a> {
    mac: String,
    name: &'a str,
    device_type: &'a str,
    ip: String,
    netmask: String,
    gateway: String,
    ip_block_info: Option<u16>,
    vendor_id: u16,
    vendor_name: String,
    device_id: u16,
    role: u8,
}

/// `{"proto":N,"type":"devices","iface":..,"devices":[..]}` — the answer to
/// `discover` under `--json`. An empty list is an answer, not an error.
#[derive(Serialize)]
struct Devices<'a> {
    proto: u32,
    #[serde(rename = "type")]
    tag: Tag,
    iface: &'a str,
    devices: Vec<DeviceJson<'a>>,
}

fn devices_line(iface: &str, devices: &[dcp::DcpDevice]) -> String {
    let devices = devices
        .iter()
        .map(|d| DeviceJson {
            mac: mac2s(&d.mac),
            name: &d.name,
            device_type: &d.device_type,
            ip: s2ip(&d.ip).unwrap_or_default(),
            netmask: s2ip(&d.netmask).unwrap_or_default(),
            gateway: s2ip(&d.gateway).unwrap_or_default(),
            ip_block_info: d.ip_block_info,
            vendor_id: d.vendor_id,
            vendor_name: profinet_rs::vendors::get_vendor_name(d.vendor_id),
            device_id: d.device_id,
            role: d.role,
        })
        .collect();
    json_line(&Devices {
        proto: SERVE_PROTO,
        tag: Tag::Devices,
        iface,
        devices,
    })
}

fn proto_line() -> String {
    json_line(&Proto {
        proto: SERVE_PROTO,
        version: env!("CARGO_PKG_VERSION"),
        git: env!("GIT_HASH"),
    })
}

fn hello_line(station: &str, read_only: bool, gap_ms: u64, cyclic: bool, allow_mask: u8) -> String {
    json_line(&Hello {
        proto: SERVE_PROTO,
        tag: Tag::Hello,
        version: env!("CARGO_PKG_VERSION"),
        station,
        read_only,
        gap_ms,
        cyclic,
        allow_mask,
    })
}

/// `{"id":N,"type":"bye"}` — answer to `quit`.
#[derive(Serialize)]
struct Bye {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
}

fn bye_line(id: u64) -> String {
    json_line(&Bye { id, tag: Tag::Bye })
}

/// `{"id":N,"type":"pong",..}` — answer to `ping`.
#[derive(Serialize)]
struct Pong {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
}

fn pong_line(id: u64, host_us: u128) -> String {
    json_line(&Pong {
        id,
        tag: Tag::Pong,
        host_us,
    })
}

/// `{"id":N,"type":"data",..}` — answer to `read`.
#[derive(Serialize)]
struct Data<'a> {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    len: usize,
    hex: &'a str,
}

fn data_line(id: u64, host_us: u128, len: usize, hex: &str) -> String {
    json_line(&Data {
        id,
        tag: Tag::Data,
        host_us,
        len,
        hex,
    })
}

/// `{"id":N,"type":"ok",..}` — answer to `write`.
#[derive(Serialize)]
struct WriteOk {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
}

fn ok_line(id: u64, host_us: u128) -> String {
    json_line(&WriteOk {
        id,
        tag: Tag::Ok,
        host_us,
    })
}

/// `{"id":N,"type":"read_error",..}` — the device answered no. `pnio` carries
/// its status word, which is what tells a caller *why*.
#[derive(Serialize)]
struct ReadError<'a> {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    pnio: &'a str,
    msg: &'a str,
}

fn read_error_line(id: u64, host_us: u128, pnio: &str, msg: &str) -> String {
    json_line(&ReadError {
        id,
        tag: Tag::ReadError,
        host_us,
        pnio,
        msg,
    })
}

/// `{"id":N,"type":"transport_error",..}` — the request never got an answer.
/// Distinct from `read_error` on purpose: this one poisons the session.
#[derive(Serialize)]
struct TransportError<'a> {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    msg: &'a str,
}

fn transport_error_line(id: u64, host_us: u128, msg: &str) -> String {
    json_line(&TransportError {
        id,
        tag: Tag::TransportError,
        host_us,
        msg,
    })
}

/// `{"id":N,"type":"refused","reason":"server is read-only"}` — a write
/// arrived at a `--read-only` server.
#[derive(Serialize)]
struct RefusedWithId {
    id: u64,
    #[serde(rename = "type")]
    tag: Tag,
    reason: &'static str,
}

fn refused_read_only_line(id: u64) -> String {
    json_line(&RefusedWithId {
        id,
        tag: Tag::Refused,
        reason: "server is read-only",
    })
}

/// `{"type":"refused","reason":..}` — the session will not start. Carries no
/// id because nothing was requested: these are refusals of the setup itself.
#[derive(Serialize)]
struct RefusedSetup<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    reason: &'a str,
}

fn refused_setup_line(reason: &str) -> String {
    json_line(&RefusedSetup {
        tag: Tag::Refused,
        reason,
    })
}

/// `{"type":"refused","reason":"control commands need --cyclic","line":..}` —
/// a control command arrived at an acyclic-only session.
#[derive(Serialize)]
struct RefusedNeedsCyclic<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    reason: &'static str,
    line: &'a str,
}

fn refused_needs_cyclic_line(line: &str) -> String {
    json_line(&RefusedNeedsCyclic {
        tag: Tag::Refused,
        reason: "control commands need --cyclic",
        line,
    })
}

/// `{"type":"refused","cmd":..,"mask":..,"reason":..}` — a control command was
/// understood and not carried out.
#[derive(Serialize)]
struct RefusedCmd<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    cmd: &'a str,
    mask: u8,
    reason: &'a str,
}

fn refused_cmd_line(cmd: &str, mask: u8, reason: &str) -> String {
    json_line(&RefusedCmd {
        tag: Tag::Refused,
        cmd,
        mask,
        reason,
    })
}

/// `{"type":"ack","cmd":"set_level",..}` — a level bit was set or cleared.
/// `level` is the resulting state, not the request.
#[derive(Serialize)]
struct AckSetLevel {
    #[serde(rename = "type")]
    tag: Tag,
    cmd: &'static str,
    mask: u8,
    on: bool,
    level: u8,
}

fn ack_set_level_line(mask: u8, on: bool, level: u8) -> String {
    json_line(&AckSetLevel {
        tag: Tag::Ack,
        cmd: "set_level",
        mask,
        on,
        level,
    })
}

/// `{"type":"ack","cmd":"pulse",..}` — a pulse was armed for `pulse_ticks`
/// output cycles.
#[derive(Serialize)]
struct AckPulse {
    #[serde(rename = "type")]
    tag: Tag,
    cmd: &'static str,
    mask: u8,
    pulse_ticks: u32,
}

fn ack_pulse_line(mask: u8) -> String {
    json_line(&AckPulse {
        tag: Tag::Ack,
        cmd: "pulse",
        mask,
        pulse_ticks: PULSE_TICKS,
    })
}

/// `{"type":"ack","cmd":"keepalive"}` — the dead-man timer was reset.
#[derive(Serialize)]
struct AckPlain {
    #[serde(rename = "type")]
    tag: Tag,
    cmd: &'static str,
}

fn ack_keepalive_line() -> String {
    json_line(&AckPlain {
        tag: Tag::Ack,
        cmd: "keepalive",
    })
}

/// `{"type":"current_output",..}` — the output image as found before takeover.
#[derive(Serialize)]
struct CurrentOutput<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    len: usize,
    hex: &'a str,
}

fn current_output_line(len: usize, hex: &str) -> String {
    json_line(&CurrentOutput {
        tag: Tag::CurrentOutput,
        len,
        hex,
    })
}

/// `{"type":"cyclic",..}` — one received input frame.
#[derive(Serialize)]
struct Cyclic<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    slot: u16,
    subslot: u16,
    host_us: u128,
    len: usize,
    hex: &'a str,
}

fn cyclic_line(slot: u16, subslot: u16, host_us: u128, len: usize, hex: &str) -> String {
    json_line(&Cyclic {
        tag: Tag::Cyclic,
        slot,
        subslot,
        host_us,
        len,
        hex,
    })
}

/// `{"type":"cyclic_started",..}` — the IOCRs are up. `input_len` is the
/// length the GSDML promised and the firmware confirmed.
#[derive(Serialize)]
struct CyclicStarted {
    #[serde(rename = "type")]
    tag: Tag,
    cycle_ms: u16,
    input_frame_id: u16,
    output_frame_id: u16,
    input_len: usize,
    out_slot: u16,
    out_subslot: u16,
}

fn cyclic_started_line(
    cycle_ms: u16,
    input_frame_id: u16,
    output_frame_id: u16,
    input_len: usize,
    out_slot: u16,
    out_subslot: u16,
) -> String {
    json_line(&CyclicStarted {
        tag: Tag::CyclicStarted,
        cycle_ms,
        input_frame_id,
        output_frame_id,
        input_len,
        out_slot,
        out_subslot,
    })
}

/// `{"type":"cyclic_state",..}` — the cyclic link changed state, stamped with
/// the moment it happened.
///
/// The transition into `fault` is the one a consumer cannot afford to miss:
/// from then on the output image is frozen and every command is refused, so
/// without this line the first sign is a refusal seconds later, with nothing
/// to say when the link actually went. The counters around it come from the
/// `status` line that brackets this one.
#[derive(Serialize)]
struct CyclicStateChange<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    from: &'a str,
    to: &'a str,
}

fn cyclic_state_line(host_us: u128, from: &str, to: &str) -> String {
    json_line(&CyclicStateChange {
        tag: Tag::CyclicState,
        host_us,
        from,
        to,
    })
}

/// `{"type":"input_status",..}` — the device changed its mind about whether a
/// submodule's input data is its own.
///
/// A device can keep the link healthy at the frame level and still disown one
/// submodule's data through its provider status, when a module is pulled, a
/// sensor faults, or its application stops. The cyclic lines for that
/// submodule simply stop, which on its own is indistinguishable from data that
/// has not changed. This is the notification that distinguishes them.
#[derive(Serialize)]
struct InputStatus {
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    slot: u16,
    subslot: u16,
    /// The provider status byte as the device sent it.
    iops: u8,
    /// Whether the device now owns this submodule's data.
    good: bool,
}

fn input_status_line(host_us: u128, slot: u16, subslot: u16, iops: u8) -> String {
    json_line(&InputStatus {
        tag: Tag::InputStatus,
        host_us,
        slot,
        subslot,
        iops,
        good: iops & IOXS_DATA_STATE_GOOD != 0,
    })
}

/// `{"type":"device_alarm",..}` — the device raised an alarm on the IO AR;
/// the listener acknowledges it. Distinct from `alarm`, which is this
/// process's own report of an unverified safe shutdown.
#[derive(Serialize)]
struct DeviceAlarm<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    alarm_type: u16,
    name: &'a str,
    high_priority: bool,
    api: u32,
    slot: u16,
    subslot: u16,
    seq: u16,
}

#[allow(clippy::too_many_arguments)]
fn device_alarm_line(
    host_us: u128,
    alarm_type: u16,
    name: &str,
    high_priority: bool,
    api: u32,
    slot: u16,
    subslot: u16,
    seq: u16,
) -> String {
    json_line(&DeviceAlarm {
        tag: Tag::DeviceAlarm,
        host_us,
        alarm_type,
        name,
        high_priority,
        api,
        slot,
        subslot,
        seq,
    })
}

/// `{"type":"control_active",..}` — commanding is possible and this is what it
/// may drive. Goes out even with an all-zero mask: that is how a consumer
/// learns nothing has been armed.
#[derive(Serialize)]
struct ControlActive {
    #[serde(rename = "type")]
    tag: Tag,
    output_byte: u8,
    allow_mask: u8,
}

fn control_active_line(output_byte: u8, allow_mask: u8) -> String {
    json_line(&ControlActive {
        tag: Tag::ControlActive,
        output_byte,
        allow_mask,
    })
}

/// `{"type":"output",..}` — the output image was written, with the device's
/// own readback of it.
#[derive(Serialize)]
struct Output<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    control_byte: u8,
    safe: bool,
    readback_hex: &'a str,
}

fn output_line(control_byte: u8, safe: bool, readback_hex: &str) -> String {
    json_line(&Output {
        tag: Tag::Output,
        control_byte,
        safe,
        readback_hex,
    })
}

/// `{"type":"deadman",..}` — a level bit was held with no traffic, so the
/// session is stopping.
#[derive(Serialize)]
struct Deadman {
    #[serde(rename = "type")]
    tag: Tag,
    msg: &'static str,
}

fn deadman_line() -> String {
    json_line(&Deadman {
        tag: Tag::Deadman,
        msg: "no command/keepalive while a level bit is held",
    })
}

/// `{"type":"status",..}` — once a second while cyclic frames run.
#[derive(Serialize)]
struct Status {
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    tx: u64,
    rx: u64,
    missed: u64,
    /// Frames that arrived but carried a status the receiver would not accept.
    invalid: u64,
    /// Longest gap between two accepted input frames so far, in microseconds.
    /// `missed` says how many watchdog periods went by unserved, this says how
    /// bad the worst single gap was, which is what tells a slow link from a
    /// link that stopped.
    max_rx_gap_us: u64,
    out_byte: u8,
}

fn status_line(
    host_us: u128,
    tx: u64,
    rx: u64,
    missed: u64,
    invalid: u64,
    max_rx_gap_us: u64,
    out_byte: u8,
) -> String {
    json_line(&Status {
        tag: Tag::Status,
        host_us,
        tx,
        rx,
        missed,
        invalid,
        max_rx_gap_us,
        out_byte,
    })
}

/// `{"type":"ar_lost",..}` — the AR died under us.
#[derive(Serialize)]
struct ArLost<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    host_us: u128,
    msg: &'a str,
}

fn ar_lost_line(host_us: u128, msg: &str) -> String {
    json_line(&ArLost {
        tag: Tag::ArLost,
        host_us,
        msg,
    })
}

/// `{"type":"safe_shutdown",..}` — the commanded shutdown ran, with the
/// device's readback of the safe image and whether it matched.
#[derive(Serialize)]
struct SafeShutdown<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    reason: &'a str,
    verified_safe: bool,
    readback_hex: &'a str,
}

fn safe_shutdown_line(reason: &str, verified_safe: bool, readback_hex: &str) -> String {
    json_line(&SafeShutdown {
        tag: Tag::SafeShutdown,
        reason,
        verified_safe,
        readback_hex,
    })
}

/// The distinct machine-readable alarm for a shutdown that could NOT verify
/// the safe image. A supervising parent must treat this as "a commanded bit
/// possibly still set"; it is paired with the non-zero exit code from
/// [`safe_shutdown_verdict`].
#[derive(Serialize)]
struct Alarm<'a> {
    #[serde(rename = "type")]
    tag: Tag,
    reason: &'static str,
    shutdown_reason: &'a str,
    readback_hex: &'a str,
}

fn alarm_line(reason: &str, readback_hex: &str) -> String {
    json_line(&Alarm {
        tag: Tag::Alarm,
        reason: "safe output NOT verified",
        shutdown_reason: reason,
        readback_hex,
    })
}

/// `{"type":"stopped","exit":N}` — an acyclic-only session ended.
#[derive(Serialize)]
struct StoppedExit {
    #[serde(rename = "type")]
    tag: Tag,
    exit: i32,
}

fn stopped_exit_line(exit: i32) -> String {
    json_line(&StoppedExit {
        tag: Tag::Stopped,
        exit,
    })
}

/// `{"type":"stopped","tx":..}` — a cyclic session ended, with frame counts.
#[derive(Serialize)]
struct StoppedStats {
    #[serde(rename = "type")]
    tag: Tag,
    tx: u64,
    rx: u64,
    missed: u64,
}

fn stopped_stats_line(tx: u64, rx: u64, missed: u64) -> String {
    json_line(&StoppedStats {
        tag: Tag::Stopped,
        tx,
        rx,
        missed,
    })
}

/// Emit an `{"type":"error",...}` line for a failed read and keep going.
fn emit_read_error(read: &str, err: &str) {
    emit(&error_read_line(read, err));
}

/// Swap the monitor's read-only Device-Access AR for a full IO AR and start
/// the cyclic controller, so the process image arrives at cycle rate instead
/// of once per acyclic poll.
///
/// `conn` is consumed: the device grants the IO AR only once the
/// Device-Access AR is released. Returns the rebound connection, which the
/// caller keeps using for the acyclic tiers, plus the running controller.
///
/// Outputs are never written here. The controller starts with the all-zero
/// output image, the conventional fail-safe, and driving anything else is the
/// command layer's job, behind its own gates.
#[allow(clippy::too_many_arguments)]
fn start_cyclic_tier(
    iface: &str,
    target: &str,
    mut conn: RpcConn,
    // `input_submodule`: the submodule whose input image is verified against
    // the GSDML. `None` picks the first submodule the device reports with
    // inputs, which is what a caller carrying no device knowledge can do.
    input_submodule: Option<(u16, u16)>,
    gsdml_path: &str,
    cycle_ms: u16,
    watchdog_factor: u16,
    exclude_zero_io_submodules: bool,
    dap_ident: Option<u32>,
    require_safe_output: bool,
    tolerate_missing_io_records: bool,
    initial_level: u8,
    reject_dcp_set: bool,
    prm_writes: &[PrmWrite],
    timeout: Duration,
) -> Result<CyclicTier, String> {
    validate_cycle_ms(cycle_ms)?;
    let cm_mac = pcap::get_mac(iface)?;

    let device_slots = conn.discover_slots()?;
    let gsdml_device = load_gsdml(gsdml_path)?;
    let io_slots = gsdml_device.build_io_slots_from_device(&device_slots, None)?;
    let io_slots = apply_zero_io_exclusion(io_slots, exclude_zero_io_submodules);
    let io_slots = apply_dap_ident(io_slots, dap_ident)?;

    // Pre-flight: the GSDML must agree with the running firmware about the
    // input image, or every cyclic frame decodes to zeros without any error.
    let input = match input_submodule {
        Some((slot, subslot)) => io_slots
            .iter()
            .find(|s| (s.slot, s.subslot) == (slot, subslot))
            .ok_or_else(|| {
                format!(
                    "GSDML {gsdml_path} describes no submodule at slot {slot} subslot {subslot}"
                )
            })?,
        None => io_slots
            .iter()
            .find(|s| s.input_length > 0)
            .ok_or_else(|| format!("GSDML {gsdml_path} describes no submodule with inputs"))?,
    };
    let (in_slot, in_subslot, declared) = (input.slot, input.subslot, input.input_length);
    let read = paced_read(
        &mut conn,
        input.api,
        RECORD_INPUT_DATA,
        in_slot,
        in_subslot,
        128,
    );
    let read_reason = not_provided_reason(&read);
    let (actual, preflight_skipped) =
        preflight_input_length(read, declared, tolerate_missing_io_records)?;
    if preflight_skipped {
        emit(&warning_line(
            "input_record_not_provided",
            &format!(
                "the device does not provide record 0x8028 ({read_reason}); the GSDML input \
                 length ({declared} bytes) is taken unverified"
            ),
        ));
    }
    if declared != actual {
        conn.release();
        return Err(format!(
            "GSDML mismatch: {gsdml_path} declares a {declared}-byte input image \
             for slot {in_slot} subslot {in_subslot}, but the device provides {actual} bytes. \
             Cyclic reads would silently return zeros. Use the GSDML matching this firmware."
        ));
    }

    // The submodule that carries the output image, taken from the device+GSDML
    // rather than assumed: the caller drives this one, and nothing else.
    let output = match output_submodule(&io_slots, input, require_safe_output) {
        Ok(at) => at,
        Err(e) => {
            conn.release();
            emit(&refused_setup_line("no output submodule"));
            return Err(format!("GSDML {gsdml_path}: {e}"));
        }
    };

    // GATE (only when this process intends to command): refuse the takeover
    // unless the device's current output image is already the safe image. A
    // failed read or unparseable record also refuses — never proceed blind.
    //
    // Requiring the whole image, not just the level bits, is deliberate: a
    // non-zero byte means someone else is mid-command, and taking the AR from
    // under them would cut that command short at an arbitrary point. That
    // holds for every submodule with outputs, since the new AR drives them
    // all, the ones this session does not command with zeros.
    if require_safe_output {
        let outputs = io_slots
            .iter()
            .filter(|s| s.output_length > 0)
            .map(OutputAddress::from);
        // Paced: these reads follow each other, and a BUSY answer to one would
        // be taken for an unknown output state.
        let unsafe_at = probe_outputs(outputs, tolerate_missing_io_records, |at| {
            paced_read(
                &mut conn,
                at.api,
                RECORD_OUTPUT_DATA,
                at.slot,
                at.subslot,
                at.record_length(),
            )
        });
        if let Some(at) = unsafe_at {
            conn.release();
            emit(&refused_setup_line(
                "output is not at the safe image or state unknown; refusing takeover",
            ));
            return Err(format!(
                "ownership probe failed: output of slot {} subslot {} is not at the safe image \
                 or state unknown; refusing to take over the cyclic AR",
                at.slot, at.subslot
            ));
        }
    }

    // Rebind as an IO controller. The device needs a moment to process the
    // Release before it accepts the new AR.
    conn.release();
    thread::sleep(Duration::from_millis(500));
    refuse_if_interrupted()?;

    let dev = resolve_device(iface, target, timeout)?;
    let cm_ip = source_address(iface, dev.ip)?;

    let send_clock_factor: u16 = 32;
    let setup = IocrSetup {
        io_slots: io_slots.clone(),
        send_clock_factor,
        reduction_ratio: cycle_ms,
        watchdog_factor,
        data_hold_factor: watchdog_factor,
    };
    let mut conn = RpcConn::new_raw(
        iface,
        cm_mac,
        cm_ip,
        dev.mac,
        dev.ip,
        dev.device_id,
        dev.vendor_id,
        RPC_TIMEOUT,
    )?;
    conn.set_reject_dcp_set(reject_dcp_set);
    // Resolving the station took a while; this is the last point at which the
    // device has not been taken over yet.
    refuse_if_interrupted()?;
    let result = conn.connect(&cm_mac, CM_STATION_NAME, &setup)?;
    if let Some(why) = refused_dap_ident(&conn.module_diffs, dap_ident) {
        conn.release();
        return Err(why);
    }
    if !result.has_cyclic {
        conn.release();
        return Err("cyclic IO not established by device".to_string());
    }
    if !is_rt_class_1_frame_id(result.output_frame_id) {
        conn.release();
        return Err(format!(
            "device assigned no usable output frame ID (0x{:04X}); \
             transmitting on it would be silently discarded",
            result.output_frame_id
        ));
    }
    // Parameterisation-phase records: after Connect, before PrmEnd. The AR is
    // released on any failure (release is idempotent).
    let records: Vec<(u16, u16, u16, &[u8])> = prm_writes
        .iter()
        .map(|w| (w.index, w.slot, w.subslot, w.data.as_slice()))
        .collect();
    // Paced and retried on BUSY like every other acyclic request here: the
    // writes follow Connect and each other closely.
    let mut last = Instant::now();
    let written = conn.write_prm_records_with(&records, |c, idx, slot, subslot, data| {
        serve_rpc(&mut last, ACYCLIC_READ_GAP, || {
            c.write_api(
                api_of(&device_slots, slot, subslot),
                idx,
                slot,
                subslot,
                data,
            )
        })
    });
    if let Err((at, e)) = written {
        conn.release();
        let outcome = if is_transport_failure(&e) {
            "failed"
        } else {
            "refused"
        };
        return Err(match at.and_then(|i| prm_writes.get(i)) {
            Some(w) => format!(
                "--prm-write {}:0x{:04x}:0x{:04x} {outcome}: {e}",
                w.slot, w.subslot, w.index
            ),
            None => format!("--prm-write {outcome}: {e}"),
        });
    }
    let (input_iocr, output_iocr) = build_iocr_configs(
        &io_slots,
        result.input_frame_id,
        result.output_frame_id,
        send_clock_factor,
        cycle_ms,
        watchdog_factor,
    );
    let mut cyclic = CyclicController::new(iface, cm_mac, dev.mac, input_iocr, output_iocr, 3)?;
    // Safety: register the safe image with the controller so EVERY stop
    // path — a commanded safe shutdown, but also a panic-unwind Drop — forces
    // 0x00 into the frame buffer before STOP frames go out.
    cyclic.set_safe_output(output.slot, output.subslot, &[SAFE_OUTPUT_BYTE]);
    // The first frame carries `initial_level`: start() swaps the buffered
    // image into the send buffer. The safe image above still governs every
    // stop path.
    if initial_level != SAFE_OUTPUT_BYTE {
        if let Err(e) = cyclic.set_output_data(output.slot, output.subslot, &[initial_level]) {
            conn.release();
            return Err(format!("could not buffer --initial-level: {e}"));
        }
    }
    cyclic.on_input(|slot, subslot, data| {
        emit_stream(|| cyclic_line(slot, subslot, host_unix_us(), data.len(), &hex_encode(data)));
    });
    // The cyclic layer reports its own failures through these two callbacks,
    // and nothing was listening: a watchdog escalation named its cause and
    // then went nowhere. What reached the caller was the aftermath, every
    // command refused "in fault state", which says what is blocked but not
    // what happened or when. Both now go out like any other event.
    cyclic.on_input_status(|slot, subslot, iops| {
        emit(&input_status_line(host_unix_us(), slot, subslot, iops));
    });
    cyclic.on_error(|msg| emit(&error_msg_line(msg)));
    cyclic.on_state_change(|from, to| {
        emit(&cyclic_state_line(
            host_unix_us(),
            from.as_str(),
            to.as_str(),
        ));
    });
    // Nothing is driven yet: `conn` releases the AR on this return.
    refuse_if_interrupted()?;
    cyclic.start()?;
    // Outside `finish`, so that a failure in there leaves the alarms
    // acknowledged while the shutdown below still needs the AR.
    let mut alarms = None;
    let mut finish = || -> Result<(), String> {
        if let Some(device_ref) = result.device_alarm_ref {
            let on_abort = cyclic.ar_abort_handler();
            let on_alarm = |alarm: &AlarmNotification| {
                emit(&device_alarm_line(
                    host_unix_us(),
                    alarm.alarm_type,
                    &alarm.alarm_type_name(),
                    alarm.is_high_priority(),
                    alarm.api,
                    alarm.slot_number,
                    alarm.subslot_number,
                    alarm.alarm_sequence_number,
                ));
            };
            alarms = Some(start_alarm_listener(
                iface, cm_mac, dev.mac, device_ref, on_alarm, on_abort,
            )?);
        } else {
            emit(&warning_line("alarms_not_acknowledged", NO_ALARM_CR));
        }
        // PrmEnd only after RT output is flowing: some devices start their
        // input provider only once they see valid controller frames.
        refuse_if_interrupted()?;
        conn.prm_end()?;
        conn.application_ready_unless(APP_READY_TIMEOUT, || {
            refuse_if_interrupted()
                .err()
                .or_else(|| cyclic.abort_status().map(ar_abort_message))
        })?;
        refuse_if_interrupted()
    };
    if let Err(e) = finish() {
        // Frames are on the wire, `--initial-level` included, so this owes the
        // device the same verified shutdown as every later exit.
        if !require_safe_output {
            cyclic.stop();
            conn.release();
            return Err(e);
        }
        let reason = if SHUTDOWN.load(Ordering::SeqCst) {
            "signal"
        } else {
            "startup_failed"
        };
        let verified = safe_shutdown(&mut conn, &mut cyclic, output, cycle_ms, reason);
        return Err(match safe_shutdown_verdict(verified) {
            Ok(_) => e,
            Err(unverified) => format!("{e}; {unverified}"),
        });
    }
    emit(&cyclic_started_line(
        cycle_ms,
        result.input_frame_id,
        result.output_frame_id,
        actual,
        output.slot,
        output.subslot,
    ));
    Ok(CyclicTier {
        conn,
        cyclic,
        alarms,
        output,
    })
}

/// A running cyclic tier: the rebound acyclic connection on the IO AR, the
/// controller driving the frames, the listener acknowledging the device's
/// alarms (none when the device set up no alarm CR), and the submodule that
/// carries the output image.
///
/// The fields drop in this order: the controller ends the exchange while the
/// AR still exists, then the connection releases it.
struct CyclicTier {
    cyclic: CyclicController,
    alarms: Option<AlarmListener>,
    conn: RpcConn,
    output: OutputAddress,
}

/// The submodule whose output image a session drives and reads back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct OutputAddress {
    api: u32,
    slot: u16,
    subslot: u16,
    /// Output data bytes the GSDML declares.
    length: usize,
}

impl OutputAddress {
    /// The output image as the device applies it.
    fn read_back(self, conn: &mut RpcConn) -> Result<Vec<u8>, String> {
        conn.read_raw_api(
            self.api,
            RECORD_OUTPUT_DATA,
            self.slot,
            self.subslot,
            self.record_length(),
        )
    }

    /// Room for the whole 0x8029 record: the data and the substitute value of
    /// the same size, each with status bytes, plus headers. Never less than
    /// what small images were always read with.
    fn record_length(self) -> u32 {
        (2 * self.length as u32 + 32).max(128)
    }
}

impl From<&IoSlot> for OutputAddress {
    fn from(s: &IoSlot) -> Self {
        OutputAddress {
            api: s.api,
            slot: s.slot,
            subslot: s.subslot,
            length: s.output_length,
        }
    }
}

/// API of a submodule the device reported, 0 for one it did not: a request to
/// that one is the device's to refuse.
fn api_of(device_slots: &[DeviceSlot], slot: u16, subslot: u16) -> u32 {
    device_slots
        .iter()
        .find(|s| (s.slot, s.subslot) == (slot, subslot))
        .map_or(0, |s| s.api)
}

/// Host wall-clock in microseconds since the Unix epoch, for pairing an
/// emitted line with when it left this process.
fn host_unix_us() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// serve: generic acyclic read/write over stdin/stdout
// ---------------------------------------------------------------------------

/// Wire protocol version of this binary's NDJSON output: the `serve`
/// contract and the `--json` answers of the DCP commands. A consumer that
/// understands a different one must refuse rather than misread: the two
/// programs ship separately and can drift apart.
const SERVE_PROTO: u32 = 11;

/// One parsed request from the caller.
#[derive(Debug, PartialEq, Eq)]
enum ServeCmd {
    Read {
        id: u64,
        index: u16,
        slot: u16,
        subslot: u16,
        len: u32,
    },
    Write {
        id: u64,
        index: u16,
        slot: u16,
        subslot: u16,
        data: Vec<u8>,
    },
    /// Explicit liveness ping. The idle keepalive covers the AR on its own;
    /// this exists so a caller can confirm the server is answering at all.
    Ping {
        id: u64,
    },
    Quit {
        id: u64,
    },
}

impl ServeCmd {
    fn id(&self) -> u64 {
        match self {
            ServeCmd::Read { id, .. }
            | ServeCmd::Write { id, .. }
            | ServeCmd::Ping { id }
            | ServeCmd::Quit { id } => *id,
        }
    }
}

/// One stdin line, in either of the two vocabularies `serve` accepts.
///
/// They are kept apart rather than merged into one enum because they answer
/// differently: an RPC command is a request that owes exactly one response
/// carrying its `id`, while a control command drives the output image and is
/// acknowledged without one. Folding them together would force an id onto
/// commands that have never had one.
#[derive(Debug, PartialEq, Eq)]
enum ServeLine {
    /// Acyclic request/response, matched by caller-chosen `id`.
    Rpc(ServeCmd),
    /// Output-image command, only meaningful with `--cyclic`.
    Control(ControlCmd),
}

fn parse_serve_line(line: &str) -> Result<ServeLine, String> {
    let request = parse_request(line)?;
    match json_field_str(&request, "cmd") {
        // `quit` exists in both vocabularies. The id decides which: with one,
        // the caller expects the `bye` response that carries it back.
        Some("quit") if json_field_u64(&request, "id").is_none() => {
            Ok(ServeLine::Control(ControlCmd::Quit))
        }
        Some("set_level" | "pulse" | "keepalive") => {
            parse_control_cmd(&request).map(ServeLine::Control)
        }
        _ => parse_serve_cmd(&request).map(ServeLine::Rpc),
    }
}

/// Read an acyclic command out of a parsed request.
///
/// `id` is required rather than optional: responses share stdout with
/// unsolicited lines, a retried request can answer late, and count discovery
/// asks about the same index repeatedly at different lengths. Matching on
/// anything but a caller-chosen id is ambiguous the first time those overlap.
fn parse_serve_cmd(request: &Request) -> Result<ServeCmd, String> {
    let id = json_field_u64(request, "id").ok_or_else(|| "missing \"id\" field".to_string())?;
    let cmd = json_field_str(request, "cmd").ok_or_else(|| "missing \"cmd\" field".to_string())?;
    let field_u16 = |k: &str| -> Result<u16, String> {
        json_field_u64(request, k)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or_else(|| format!("{cmd} needs \"{k}\" (0..=65535)"))
    };
    match cmd {
        "read" => Ok(ServeCmd::Read {
            id,
            index: field_u16("index")?,
            slot: field_u16("slot")?,
            subslot: field_u16("subslot")?,
            len: json_field_u64(request, "len")
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| "read needs \"len\"".to_string())?,
        }),
        "write" => {
            let hex =
                json_field_str(request, "hex").ok_or_else(|| "write needs \"hex\"".to_string())?;
            Ok(ServeCmd::Write {
                id,
                index: field_u16("index")?,
                slot: field_u16("slot")?,
                subslot: field_u16("subslot")?,
                data: parse_hex(hex)?,
            })
        }
        "ping" => Ok(ServeCmd::Ping { id }),
        "quit" => Ok(ServeCmd::Quit { id }),
        other => Err(format!("unknown cmd {other:?}")),
    }
}

/// Classify a transport error string as "the AR is gone" rather than "the
/// device answered no".
///
/// The caller needs the two apart: a device that rejects an index is a normal
/// negative answer to probe against, while a dead AR means every later request
/// is meaningless. Without the distinction a consumer cannot tell a bad index
/// from a lost connection.
fn is_transport_failure(msg: &str) -> bool {
    !msg.contains("PNIO error status")
}

/// The PNIO status hex out of a transport error string, if it carries one.
/// Returned verbatim: discovery pivots on the exact code, so any tidying here
/// would break the caller silently.
fn pnio_status_of(msg: &str) -> Option<String> {
    let at = msg.find("PNIO error status 0x")? + "PNIO error status 0x".len();
    let hex: String = msg[at..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    (hex.len() == 8).then_some(hex)
}

fn serve_emit_error(id: u64, msg: &str) {
    match pnio_status_of(msg) {
        Some(pnio) => emit(&read_error_line(id, host_unix_us(), &pnio, msg)),
        None => emit(&transport_error_line(id, host_unix_us(), msg)),
    }
}

/// Attempts per acyclic request before a BUSY is reported to the caller.
/// BUSY is the device's throttle guard tripping, a transport condition this
/// layer owns; every other PNIO status is the device's answer and goes back
/// verbatim on the first try.
const SERVE_BUSY_RETRIES: u32 = 5;

/// The cyclic tier of `serve`: claim the IO AR, stream the input image, and
/// drive the output image from control commands.
struct ServeCyclic<'a> {
    gsdml_path: &'a str,
    cycle_ms: u16,
    watchdog_factor: u16,
    exclude_zero_io_submodules: bool,
    dap_ident: Option<u32>,
    allow_mask: u8,
    seconds: u64,
    tolerate_missing_io_records: bool,
    initial_level: u8,
    reject_dcp_set: bool,
    prm_writes: Vec<PrmWrite>,
}

/// Issue one acyclic request under the caller's pacing, retrying only BUSY.
fn serve_rpc<T>(
    last: &mut Instant,
    gap: Duration,
    mut op: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    let mut busy = String::new();
    for attempt in 0..SERVE_BUSY_RETRIES {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(50));
        }
        serve_pace(last, gap);
        match op() {
            Ok(v) => return Ok(v),
            Err(e) if e.contains(PNIO_BUSY_STATUS) => busy = e,
            Err(e) => return Err(e),
        }
    }
    Err(busy)
}

/// Serve acyclic reads and writes until stdin ends or a quit arrives.
///
/// With `cyclic`, the same loop additionally owns the device's IO AR: it emits
/// the input image at cycle rate and drives the output image from `set_level`
/// / `pulse` commands bounded by `allow_mask`, with the dead-man and the
/// commanded safe shutdown that layer has always carried.
#[allow(clippy::too_many_arguments)]
fn cmd_serve(
    iface: &str,
    target: &str,
    read_only: bool,
    gap_ms: u64,
    keepalive_ms: u64,
    device_access_reject_dcp_set: bool,
    cyclic: Option<ServeCyclic<'_>>,
    timeout: Duration,
) -> Result<i32, String> {
    // Writes are refused whole in read-only mode, control commands included:
    // a caller that must not be able to command anything must not reach the
    // output image either.
    let allow_mask = match &cyclic {
        Some(c) if !read_only => c.allow_mask,
        _ => 0,
    };
    let commanding = allow_mask != 0;
    // Held to the effective mask, so --read-only refuses it as well.
    let initial_level = cyclic
        .as_ref()
        .map_or(SAFE_OUTPUT_BYTE, |c| c.initial_level);
    check_initial_level(initial_level, allow_mask)?;
    // Bound first so it is dropped last, after the lines of the teardown.
    let _flush_output = start_output_queue()?;
    install_shutdown_handler()?;
    // A hard exit is safe unless we are driving the output image: with no
    // level bit ever set, the image stays all zeros, which is the safe image.
    SAFE_TO_HARD_EXIT.store(!commanding, Ordering::SeqCst);

    let conn = rpc_connect_with_dcp_lock(iface, target, timeout, device_access_reject_dcp_set)?;
    emit(&hello_line(
        target,
        read_only,
        gap_ms,
        cyclic.is_some(),
        allow_mask,
    ));

    // Optional cyclic tier. The controller is bound for the life of the loop:
    // dropping it stops the frames. `conn` is rebound onto the IO AR in that
    // case, so acyclic requests keep working over the same AR.
    //
    // The listener is held for the life of the session: dropping it stops
    // acknowledging alarms, and the device then aborts the AR on its next one.
    //
    // The order of the bindings matters on a panic. They are dropped last to
    // first, so the controller sends its safe image and STOP frames while the
    // AR still exists, and only then `conn` releases it.
    let (mut conn, _alarm_listener, mut cyclic_ctl, output) = match &cyclic {
        Some(c) => {
            emit(&warning_line(
                "io_controller_mode",
                "--cyclic claims the device's single IO AR: this process is now its \
                 IO-controller and provides the outputs. Any controller that held that \
                 AR has been displaced. Bench and commissioning only.",
            ));
            let tier = start_cyclic_tier(
                iface,
                target,
                conn,
                None,
                c.gsdml_path,
                c.cycle_ms,
                c.watchdog_factor,
                c.exclude_zero_io_submodules,
                c.dap_ident,
                commanding,
                c.tolerate_missing_io_records,
                initial_level,
                c.reject_dcp_set,
                &c.prm_writes,
                timeout,
            )?;
            (tier.conn, tier.alarms, Some(tier.cyclic), tier.output)
        }
        None => (conn, None, None, OutputAddress::default()),
    };

    let (cmd_tx, cmd_rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        while let Some(line) = read_bounded_line(&mut reader, MAX_STDIN_LINE) {
            match line {
                Ok(l) => {
                    if cmd_tx.send(l).is_err() {
                        return;
                    }
                }
                Err(msg) => emit(&error_msg_line(msg)),
            }
        }
    });

    let gap = Duration::from_millis(gap_ms);
    let mut last_request = Instant::now().checked_sub(gap).unwrap_or_else(Instant::now);
    let mut last_traffic = Instant::now();

    // Cyclic-mode state. Inert while `tier` is None.
    let cycle_ms = cyclic.as_ref().map_or(0, |c| c.cycle_ms);
    let seconds = cyclic.as_ref().map_or(0, |c| c.seconds);
    let tick = match cycle_ms {
        0 => Duration::from_millis(100),
        ms => Duration::from_millis(ms as u64),
    };
    let mut state = ControlState {
        level: initial_level,
        ..ControlState::default()
    };
    let mut driven_byte = initial_level;
    let mut last_activity = Instant::now();
    let mut last_status = Instant::now();
    let mut last_tick = Instant::now();
    let start = Instant::now();

    if cyclic_ctl.is_some() {
        // Tell the caller the command layer is live and what it may drive.
        // With an all-zero allow mask this still goes out: it is how a
        // consumer learns that commanding is possible in principle but that
        // nothing has been armed.
        emit(&control_active_line(initial_level, allow_mask));
    }

    let stop = 'run: loop {
        if SHUTDOWN.load(Ordering::SeqCst) {
            break 'run ServeStop::Reason("signal");
        }
        if OUTPUT.get().is_some_and(OutputQueue::stalled) {
            break 'run ServeStop::Reason("stdout_stalled");
        }
        if seconds > 0 && start.elapsed().as_secs() >= seconds {
            break 'run ServeStop::Reason("timer");
        }
        // The cyclic frames are the ONLY channel commanding the output. If the
        // RX watchdog escalated to Fault, or the threads stopped, we are no
        // longer driving the device: bail out to the commanded safe shutdown
        // instead of "commanding" into a dead AR. The dead-man cannot catch
        // this, it only sees caller silence.
        if let Some(c) = cyclic_ctl.as_ref() {
            if let Some(reason) = cyclic_abort_reason(c.state(), c.ever_faulted()) {
                break 'run ServeStop::Reason(reason);
            }
        }

        match cmd_rx.recv_timeout(tick) {
            Ok(line) => {
                last_activity = Instant::now();
                match parse_serve_line(&line) {
                    Err(msg) => emit(&bad_command_line(&msg, &line)),
                    // `quit` is the one control command that still means
                    // something without a cyclic tier: it is how a caller
                    // driving an acyclic-only session says it is done.
                    Ok(ServeLine::Control(ControlCmd::Quit)) => {
                        break 'run ServeStop::Reason("quit")
                    }
                    Ok(ServeLine::Control(cmd)) => {
                        if cyclic_ctl.is_none() {
                            emit(&refused_needs_cyclic_line(&line));
                        } else if apply_control_cmd(cmd, &mut state, allow_mask) {
                            break 'run ServeStop::Reason("quit");
                        }
                    }
                    Ok(ServeLine::Rpc(cmd)) => {
                        let id = cmd.id();
                        match cmd {
                            ServeCmd::Quit { id } => {
                                emit(&bye_line(id));
                                break 'run ServeStop::Reason("quit");
                            }
                            ServeCmd::Ping { id } => emit(&pong_line(id, host_unix_us())),
                            ServeCmd::Write { .. } if read_only => {
                                emit(&refused_read_only_line(id))
                            }
                            ServeCmd::Read {
                                index,
                                slot,
                                subslot,
                                len,
                                ..
                            } => {
                                // The device's own answer, byte for byte and
                                // length included: exact-length probing
                                // depends on seeing what actually came back.
                                let r = serve_rpc(&mut last_request, gap, || {
                                    conn.read_raw(index, slot, subslot, len)
                                });
                                match r {
                                    Ok(d) => emit(&data_line(
                                        id,
                                        host_unix_us(),
                                        d.len(),
                                        &hex_encode(&d),
                                    )),
                                    Err(e) => {
                                        serve_emit_error(id, &e);
                                        if is_transport_failure(&e) {
                                            break 'run ServeStop::ArLost(e);
                                        }
                                    }
                                }
                                last_traffic = Instant::now();
                            }
                            ServeCmd::Write {
                                index,
                                slot,
                                subslot,
                                data,
                                ..
                            } => {
                                let r = serve_rpc(&mut last_request, gap, || {
                                    conn.write(index, slot, subslot, &data)
                                });
                                match r {
                                    Ok(()) => emit(&ok_line(id, host_unix_us())),
                                    Err(e) => {
                                        serve_emit_error(id, &e);
                                        if is_transport_failure(&e) {
                                            break 'run ServeStop::ArLost(e);
                                        }
                                    }
                                }
                                last_traffic = Instant::now();
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Idle keepalive, acyclic mode only: the AR lapses if nothing
                // uses it, and a caller is allowed to go quiet (a dialog is
                // open, an import is running) without losing its connection.
                // Under --cyclic the frames themselves keep the AR up.
                if cyclic_ctl.is_none()
                    && keepalive_ms > 0
                    && last_traffic.elapsed() >= Duration::from_millis(keepalive_ms)
                {
                    let r = serve_rpc(&mut last_request, gap, || conn.read_raw(0x8028, 1, 1, 128));
                    if let Err(e) = r {
                        if is_transport_failure(&e) {
                            break 'run ServeStop::ArLost(e);
                        }
                    }
                    last_traffic = Instant::now();
                }
            }
            // stdin closed: the caller is gone, so is our reason to hold the AR.
            Err(mpsc::RecvTimeoutError::Disconnected) => break 'run ServeStop::Reason("stdin_eof"),
        }

        if let Some(ctl) = cyclic_ctl.as_mut() {
            // Drive the commanded byte immediately, so a command takes effect
            // on the next frame rather than on the next tick.
            let effective = state.effective();
            if effective != driven_byte {
                if let Err(e) = ctl.set_output_data(output.slot, output.subslot, &[effective]) {
                    emit(&error_msg_line(&format!("set_output_data failed: {e}")));
                    break 'run ServeStop::Reason("io_error");
                }
                driven_byte = effective;
                // Let at least one output frame carry the new byte before
                // confirming it via the acyclic readback.
                thread::sleep(Duration::from_millis(2 * cycle_ms as u64 + 25));
                let readback = output
                    .read_back(&mut conn)
                    .map(|d| hex_encode(&d))
                    .unwrap_or_default();
                emit(&output_line(
                    effective,
                    effective == SAFE_OUTPUT_BYTE,
                    &readback,
                ));
            }

            // Advance the pulse shapers by however many output cycles have
            // actually elapsed. Counting elapsed periods rather than loop
            // passes is what lets an acyclic read block here without
            // stretching a pulse.
            let elapsed = last_tick.elapsed();
            if elapsed >= tick {
                let periods = (elapsed.as_micros() / tick.as_micros().max(1)) as u32;
                last_tick = Instant::now();
                state.tick(periods);
            }

            // Dead-man: a level bit held plus a silent caller means we are
            // commanding on behalf of something that may be gone.
            if state.level != 0 && last_activity.elapsed() >= CONTROL_DEADMAN {
                emit(&deadman_line());
                break 'run ServeStop::Reason("deadman");
            }

            if last_status.elapsed() >= Duration::from_secs(1) {
                last_status = Instant::now();
                let stats = ctl.stats();
                emit(&status_line(
                    host_unix_us(),
                    stats.frames_sent,
                    stats.frames_received,
                    stats.frames_missed,
                    stats.frames_invalid,
                    stats.max_rx_interval_us,
                    state.effective(),
                ));
            }
        }
    };

    if let ServeStop::ArLost(msg) = &stop {
        emit(&ar_lost_line(host_unix_us(), msg));
    }

    match cyclic_ctl.as_mut() {
        // Commanding or not, the AR we hold is the IO AR: every exit path goes
        // through the commanded safe shutdown, so no bit is left held.
        Some(ctl) => {
            let verified = safe_shutdown(&mut conn, ctl, output, cycle_ms, stop.reason());
            safe_shutdown_verdict(verified).map(|_| stop.exit_code())
        }
        None => {
            conn.release();
            emit(&stopped_exit_line(stop.exit_code()));
            Ok(stop.exit_code())
        }
    }
}

/// Why the serve loop stopped. `ArLost` is kept apart from the ordinary
/// reasons because it is the one that must reach the caller as a distinct
/// line: every request after it is meaningless, which a plain non-zero exit
/// does not say.
enum ServeStop {
    Reason(&'static str),
    ArLost(String),
}

impl ServeStop {
    fn reason(&self) -> &'static str {
        match self {
            ServeStop::Reason(r) => r,
            ServeStop::ArLost(_) => "ar_lost",
        }
    }

    fn exit_code(&self) -> i32 {
        match self {
            ServeStop::ArLost(_) => 1,
            ServeStop::Reason(_) => 0,
        }
    }
}

/// Wait out the inter-request gap, then mark the request as issued.
fn serve_pace(last: &mut Instant, gap: Duration) {
    let waited = last.elapsed();
    if waited < gap {
        thread::sleep(gap - waited);
    }
    *last = Instant::now();
}

// ---------------------------------------------------------------------------
// control command layer: NDJSON stdin commands -> output control byte
// ---------------------------------------------------------------------------

/// The output image this layer treats as safe. All-zero is the conventional
/// fail-safe for a PROFINET output image and is what every exit path drives.
/// It is deliberately not configurable yet: making "safe" a parameter without
/// a way to verify the claim would weaken the one invariant this layer sells.
const SAFE_OUTPUT_BYTE: u8 = 0x00;
/// Edge-bit pulse shape: the bit is held set for PULSE_TICKS output cycles,
/// then must stay clear for PULSE_COOLDOWN_TICKS cycles before the same bit
/// may pulse again, so a consumer that reacts to a rising edge sees a clean
/// one every time.
const PULSE_TICKS: u32 = 3;
const PULSE_COOLDOWN_TICKS: u32 = 3;
/// Dead-man: with a level bit held, any silence on stdin
/// longer than this triggers the commanded safe shutdown.
const CONTROL_DEADMAN: Duration = Duration::from_secs(5);
/// Bound on one stdin command line. The fixed command vocabulary fits in
/// tens of bytes; an unbounded `lines()` would buffer a no-newline blob
/// until the allocator aborts the process — a hard exit that would skip
/// the safe shutdown.
const MAX_STDIN_LINE: u64 = 4096;

/// Read the next newline-terminated line with a hard memory bound. Returns
/// `None` at EOF (or a read/UTF-8 error, matching the previous `lines()`
/// behavior) and `Err` for an over-long line — which is dropped and the
/// stream resynced to the next newline, so one garbage blob can neither
/// abort the process nor smuggle its tail into a later command.
fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    max: u64,
) -> Option<Result<String, &'static str>> {
    use std::io::{BufRead, Read};
    let mut buf = Vec::new();
    match (&mut *reader).take(max).read_until(b'\n', &mut buf) {
        Ok(0) => None,
        Ok(n) => {
            if buf.last() == Some(&b'\n') {
                buf.pop();
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
            } else if n as u64 == max {
                // Hit the cap mid-line: discard (in bounded chunks) until
                // the next newline or EOF, then report the overflow.
                loop {
                    let mut skip = Vec::new();
                    match (&mut *reader).take(max).read_until(b'\n', &mut skip) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if skip.last() == Some(&b'\n') => break,
                        Ok(_) => {}
                    }
                }
                return Some(Err("stdin line too long"));
            }
            // else: final unterminated line at EOF.
            match String::from_utf8(buf) {
                Ok(s) => Some(Ok(s)),
                Err(_) => None,
            }
        }
        Err(_) => None,
    }
}

/// One parsed stdin command.
#[derive(Debug, PartialEq, Eq)]
/// A command from the application. Deliberately free of device semantics:
/// this layer transports and fail-safes an output image, it does not know
/// what any bit means. Naming the bits is the application's job,
/// the same split a PLC draws between its PROFINET controller and its program.
enum ControlCmd {
    /// Hold `mask` set (or clear it) until changed again.
    SetLevel {
        mask: u8,
        on: bool,
    },
    /// Drive a shaped rising edge on `mask`: held for [`PULSE_TICKS`] output
    /// cycles, cleared, then a cooldown before the same mask may pulse again.
    Pulse {
        mask: u8,
    },
    Keepalive,
    Quit,
}

/// One stdin line, parsed.
type Request = serde_json::Map<String, serde_json::Value>;

/// Parse one NDJSON stdin line. The whole line has to be one JSON object: a
/// line cut off in the middle of a number would otherwise be carried out with
/// the digits that arrived.
fn parse_request(line: &str) -> Result<Request, String> {
    serde_json::from_str(line).map_err(|e| format!("not a JSON object: {e}"))
}

fn json_field_str<'a>(request: &'a Request, key: &str) -> Option<&'a str> {
    request.get(key)?.as_str()
}

fn json_field_bool(request: &Request, key: &str) -> Option<bool> {
    request.get(key)?.as_bool()
}

/// An unsigned integer field: a number, or a string holding a decimal or
/// `0x`-prefixed hex one. Masks read far better as hex, which JSON numbers
/// cannot express, and a control protocol should not force the caller to
/// convert.
fn json_field_u64(request: &Request, key: &str) -> Option<u64> {
    let value = request.get(key)?;
    let Some(text) = value.as_str() else {
        return value.as_u64();
    };
    parse_u64_maybe_hex(text).ok()
}

fn json_field_u8(request: &Request, key: &str) -> Option<u8> {
    json_field_u64(request, key)?.try_into().ok()
}

/// Why the device did not take the `--dap-ident` it was asked for, or `None`.
///
/// The device can accept the AR and still say, in the ModuleDiffBlock, that
/// slot 0 holds another module or a substitute. Its submodules may all be
/// listed as fine, so the submodule check of the Connect does not catch this,
/// and the session would run on a DAP other than the one asked for. Only
/// checked when an ident was asked for: the default Connect is unchanged.
fn refused_dap_ident(diffs: &[ModuleDiff], dap_ident: Option<u32>) -> Option<String> {
    let ident = dap_ident?;
    let slot0 = diffs.iter().find(|d| d.slot == 0 && !d.is_proper())?;
    Some(format!(
        "the device did not take DAP module ident 0x{ident:08X} for slot 0: its \
         ModuleDiffBlock reports module ident 0x{:08X}, {}",
        slot0.module_ident,
        slot0.reason()
    ))
}

/// clap value parser for a byte written decimal or as `0x` hex.
fn parse_u8_maybe_hex(raw: &str) -> Result<u8, String> {
    let v =
        parse_u32_maybe_hex(raw).map_err(|e| e.replacen("invalid number", "invalid byte", 1))?;
    u8::try_from(v).map_err(|e| format!("invalid byte {:?}: {e}", raw.trim()))
}

/// clap value parser for a 32-bit number written decimal or as `0x` hex.
fn parse_u32_maybe_hex(raw: &str) -> Result<u32, String> {
    let v = parse_u64_maybe_hex(raw.trim())?;
    u32::try_from(v).map_err(|e| format!("invalid number {:?}: {e}", raw.trim()))
}

fn parse_u64_maybe_hex(raw: &str) -> Result<u64, String> {
    // from_str_radix and parse take a leading '+'; a number here has none.
    if raw.contains('+') {
        return Err(format!("invalid number {raw:?}: no sign allowed"));
    }
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => raw.parse(),
    }
    .map_err(|e| format!("invalid number {raw:?}: {e}"))
}

fn parse_control_cmd(request: &Request) -> Result<ControlCmd, String> {
    let cmd = json_field_str(request, "cmd").ok_or_else(|| "missing \"cmd\" field".to_string())?;
    match cmd {
        "set_level" => {
            let mask = json_field_u8(request, "mask")
                .ok_or_else(|| "set_level needs \"mask\":<byte>".to_string())?;
            let on = json_field_bool(request, "on")
                .ok_or_else(|| "set_level needs \"on\":true|false".to_string())?;
            Ok(ControlCmd::SetLevel { mask, on })
        }
        "pulse" => {
            let mask = json_field_u8(request, "mask")
                .ok_or_else(|| "pulse needs \"mask\":<byte>".to_string())?;
            Ok(ControlCmd::Pulse { mask })
        }
        "keepalive" => Ok(ControlCmd::Keepalive),
        "quit" => Ok(ControlCmd::Quit),
        other => Err(format!("unknown cmd {other:?}")),
    }
}

/// Pulse shaper for one edge bit: at most one pulse in flight, a mandatory
/// all-clear gap before the next, and the bit can never be left set (tick()
/// always counts an active pulse down to zero).
#[derive(Default)]
struct EdgePulse {
    remaining: u32,
    cooldown: u32,
}

impl EdgePulse {
    /// Queue a pulse; refused while one is active or cooling down.
    fn trigger(&mut self) -> Result<(), &'static str> {
        if self.remaining > 0 {
            return Err("pulse already active");
        }
        if self.cooldown > 0 {
            return Err("pulse cooling down");
        }
        self.remaining = PULSE_TICKS;
        Ok(())
    }

    fn active(&self) -> bool {
        self.remaining > 0
    }

    /// Advance by `periods` output cycles.
    ///
    /// Counted in elapsed cycle periods rather than loop iterations because
    /// the wire, not the loop, is what holds the bit: the cyclic controller
    /// keeps sending the last written byte every cycle regardless of what the
    /// command loop is doing. A loop that blocks for tens of milliseconds on
    /// an acyclic read has still driven the bit for that long, so the shaper
    /// has to count that time or the pulse would be stretched to whenever the
    /// loop next came around.
    fn tick(&mut self, periods: u32) {
        for _ in 0..periods {
            if self.remaining > 0 {
                self.remaining -= 1;
                if self.remaining == 0 {
                    self.cooldown = PULSE_COOLDOWN_TICKS;
                }
            } else if self.cooldown > 0 {
                self.cooldown -= 1;
            } else {
                break;
            }
        }
    }
}

/// The driven output byte model: held LEVEL bits plus shaped edge pulses.
/// Initialized to the all-zero image — the safe commissioning default; a
/// field variant would instead seed the level from the pre-takeover 0x8029
/// state.
#[derive(Default)]
struct ControlState {
    /// Level bits currently commanded; they persist until changed.
    level: u8,
    /// One shaper per mask that has ever been pulsed. Distinct masks pulse
    /// independently, so one edge command does not block another.
    pulses: Vec<(u8, EdgePulse)>,
}

impl ControlState {
    /// The byte to drive this cycle: the level bits OR every active pulse.
    fn effective(&self) -> u8 {
        self.pulses
            .iter()
            .filter(|(_, p)| p.active())
            .fold(self.level, |acc, (mask, _)| acc | mask)
    }

    /// Queue a shaped pulse on `mask`, reusing that mask's shaper so its
    /// cooldown is honoured across repeats.
    fn trigger_pulse(&mut self, mask: u8) -> Result<(), &'static str> {
        match self.pulses.iter_mut().find(|(m, _)| *m == mask) {
            Some((_, pulse)) => pulse.trigger(),
            None => {
                let mut pulse = EdgePulse::default();
                pulse.trigger()?;
                self.pulses.push((mask, pulse));
                Ok(())
            }
        }
    }

    /// Advance every pulse shaper by `periods` output cycles.
    fn tick(&mut self, periods: u32) {
        for (_, pulse) in &mut self.pulses {
            pulse.tick(periods);
        }
    }
}

/// Apply one parsed command to the control state, emitting an ack or a
/// refusal. Returns true for `quit`.
///
/// `allow_mask` is the only authority over what may ever be driven: a command
/// touching any bit outside it is refused whole, never masked down to the
/// permitted subset. Silently driving a smaller value than asked would be a
/// worse failure than refusing, because the caller would believe it succeeded.
fn apply_control_cmd(cmd: ControlCmd, state: &mut ControlState, allow_mask: u8) -> bool {
    let requested = match &cmd {
        ControlCmd::SetLevel { mask, .. } | ControlCmd::Pulse { mask } => Some(*mask),
        ControlCmd::Keepalive | ControlCmd::Quit => None,
    };
    if let Some(mask) = requested {
        if mask & !allow_mask != 0 {
            let name = match &cmd {
                ControlCmd::Pulse { .. } => "pulse",
                _ => "set_level",
            };
            emit(&refused_cmd_line(
                name,
                mask,
                &format!("mask has bits outside --allow-mask (0x{allow_mask:02x})"),
            ));
            return false;
        }
    }
    match cmd {
        ControlCmd::SetLevel { mask, on } => {
            if on {
                state.level |= mask;
            } else {
                state.level &= !mask;
            }
            emit(&ack_set_level_line(mask, on, state.level));
        }
        ControlCmd::Pulse { mask } => match state.trigger_pulse(mask) {
            Ok(()) => emit(&ack_pulse_line(mask)),
            Err(r) => emit(&refused_cmd_line("pulse", mask, r)),
        },
        ControlCmd::Keepalive => emit(&ack_keepalive_line()),
        ControlCmd::Quit => return true,
    }
    false
}

/// Map the safe-shutdown outcome to the process result. A verified-safe
/// shutdown unlocks the second-Ctrl+C hard exit ([`SAFE_TO_HARD_EXIT`]) —
/// only past that point may a stuck teardown be force-killed — and exits 0.
/// An unverified shutdown keeps the hard exit forbidden and reports failure
/// (non-zero exit) so a supervising parent detects the unverified output.
fn safe_shutdown_verdict(verified: bool) -> Result<i32, String> {
    if verified {
        SAFE_TO_HARD_EXIT.store(true, Ordering::SeqCst);
        Ok(0)
    } else {
        Err(
            "safe shutdown could not verify the safe output (see the \"alarm\" NDJSON \
             line); the device may still hold the last commanded output"
                .to_string(),
        )
    }
}

/// Commanded safe shutdown — the only way a commanding session stops the AR.
/// Drive the safe image 0x00 (no levels, no edges), hold it on the wire for
/// well over 3 output cycles so the device definitely receives it, verify via
/// a 0x8029 read that the output image really is the safe one, THEN stop the
/// cyclic frames (which end on the safe image, see [`CyclicController::stop`]) and
/// release the AR. While that is not yet verified the AR is kept up for
/// several rounds, re-commanding 0x00 each round — stopping early would
/// remove the only channel actively driving it. Returns whether it was
/// verified;
/// [`safe_shutdown_verdict`] turns that into the exit code and the
/// hard-exit unlock.
fn safe_shutdown(
    conn: &mut RpcConn,
    cyclic: &mut CyclicController,
    output: OutputAddress,
    cycle_ms: u16,
    reason: &str,
) -> bool {
    let (verified, readback) = drive_and_verify_safe_output(
        || cyclic.drive_safe_output(),
        || output.read_back(conn),
        cycle_ms,
        thread::sleep,
    );
    emit(&safe_shutdown_line(reason, verified, &readback));
    if !verified {
        emit(&alarm_line(reason, &readback));
    }
    cyclic.stop();
    let stats = cyclic.stats();
    emit(&stopped_stats_line(
        stats.frames_sent,
        stats.frames_received,
        stats.frames_missed,
    ));
    conn.release();
    verified
}

/// The part of [`safe_shutdown`] that proves something: command the safe image
/// through `drive`, hold it, and read the output back until the device shows
/// it applies our data. Returns whether it did, and the last readback as hex.
///
/// Every round commands before it reads. The readback can take its full
/// timeout on a dead RPC path, and the frames have to carry the safe image
/// during that time, not after it.
fn drive_and_verify_safe_output(
    mut drive: impl FnMut() -> Result<(), String>,
    mut read_back: impl FnMut() -> Result<Vec<u8>, String>,
    cycle_ms: u16,
    sleep: impl Fn(Duration),
) -> (bool, String) {
    let mut readback = String::new();
    for _round in 0..3 {
        if let Err(e) = drive() {
            emit(&error_msg_line(&format!(
                "safe shutdown could not drive the safe output: {e}"
            )));
        }
        // >= 3 output cycles of the safe image on the wire, with a floor
        // for tiny cycles.
        sleep(Duration::from_millis((cycle_ms as u64 * 5).max(100)));
        for attempt in 0..3 {
            if attempt > 0 {
                sleep(Duration::from_millis(100));
            }
            match read_back() {
                Ok(d) => {
                    readback = hex_encode(&d);
                    // Only OUR commanded data counts as proof: if the device
                    // fell back to substitutes our image is not in effect, so
                    // a 0x00 read back proves nothing.
                    if !output_substitute_active(&d) && output_record_is_safe(&d) {
                        return (true, readback);
                    }
                }
                Err(e) => {
                    emit_read_error("safe_shutdown_readback", &e);
                    // No answer took a full timeout; asking the same again
                    // only delays the exit. A refusal may still change.
                    if is_transport_failure(&e) {
                        break;
                    }
                }
            }
        }
    }
    (false, readback)
}

/// The `serve` options that only mean something for the AR `--cyclic` opens.
struct CyclicOnlyFlags {
    allow_mask: u8,
    tolerate_missing_io_records: bool,
    initial_level: u8,
    reject_dcp_set: bool,
    prm_writes: usize,
    exclude_zero_io_submodules: bool,
    dap_ident: Option<u32>,
}

/// Why `serve` without `--cyclic` refuses the given options, or `None`.
///
/// Refuse rather than ignore: a caller that passed --allow-mask believes it
/// armed those bits, and silently serving acyclic only would leave that belief
/// standing. The other options are refused for the same reason: each only
/// means something for the AR that --cyclic opens.
fn refused_without_cyclic(f: &CyclicOnlyFlags) -> Option<String> {
    let why = if f.allow_mask != 0 {
        "--allow-mask only applies to the output image, which needs --cyclic"
    } else if f.tolerate_missing_io_records || f.initial_level != 0 {
        "--tolerate-missing-io-records and --initial-level only apply to the cyclic AR, \
         which needs --cyclic"
    } else if f.reject_dcp_set || f.prm_writes > 0 {
        "--reject-dcp-set and --prm-write only apply to the IO AR, which needs --cyclic"
    } else if f.exclude_zero_io_submodules {
        "--exclude-zero-io-submodules only applies to the cyclic AR, which needs --cyclic"
    } else if f.dap_ident.is_some() {
        "--dap-ident only applies to the IO AR's expected submodules, which needs --cyclic"
    } else {
        return None;
    };
    Some(why.to_string())
}

/// Why `serve --cyclic` refuses its `--prm-write` records, or `None`.
///
/// The records are written to the device before any command arrives, so
/// `--read-only` cannot cover them the way it covers the write commands, and
/// changing a device's parameterisation needs the same confirmation as
/// driving its outputs.
fn refused_prm_write(
    prm_writes: usize,
    read_only: bool,
    on_the_bench: bool,
) -> Option<&'static str> {
    if prm_writes == 0 {
        None
    } else if read_only {
        Some("--prm-write writes records, which --read-only refuses")
    } else if !on_the_bench {
        Some("missing --i-am-on-the-bench")
    } else {
        None
    }
}

fn run(cli: &Cli) -> Result<i32, String> {
    // Before every early return below, so an argument is judged the same way
    // whichever command it is passed with: a value this rejects must not be
    // accepted just because `proto` never looks at it. A caller probing its
    // arguments would otherwise be told yes and refused on the next command.
    if let Some(ip) = cli.source_ip {
        if ip == [0, 0, 0, 0] {
            return Err("--source-ip 0.0.0.0 is not a usable source address".to_string());
        }
        SOURCE_IP.store(u32::from_be_bytes(ip), Ordering::SeqCst);
    }
    SERVE_MODE.store(
        matches!(cli.command, Command::Serve { .. }),
        Ordering::SeqCst,
    );

    if cli.json && !cli.command.speaks_json() {
        return Err(
            "--json is not answered by this command; see --help for the ones that do".to_string(),
        );
    }

    // Answered from the binary alone, so it comes before the interface is
    // resolved and before any socket is opened.
    if matches!(cli.command, Command::Proto) {
        println!("{}", proto_line());
        return Ok(0);
    }

    // Also before the interface guard: the point of this command is to answer
    // on a machine that cannot capture yet, and an interface is optional.
    if matches!(cli.command, Command::CaptureCheck) {
        let (verdict, tried) = capture_check::check(cli.interface.as_deref());
        println!("{}", capture_line(&verdict, tried.as_deref()));
        // Exit 0 either way: the answer is the output, and a non-zero exit here
        // would be indistinguishable from "this binary could not run".
        return Ok(0);
    }

    // Every command below talks to the network, so the interface is resolved
    // once here rather than per arm. A command that does not need one is
    // dispatched before this point.
    let iface = cli
        .interface
        .as_deref()
        .ok_or("--interface <IFACE> is required for this command")?;
    let timeout = Duration::from_secs(cli.timeout);
    // The DCP commands need the controller MAC; look it up once up front.
    match &cli.command {
        // Dispatched above, before the interface guard; these arms exist only
        // to keep the match exhaustive.
        Command::Proto | Command::CaptureCheck => Ok(0),
        Command::Discover => cmd_discover(iface, timeout, cli.json),
        Command::GetParam { target, param } => {
            let my_mac = pcap::get_mac(iface)?;
            cmd_get_param(iface, &my_mac, target, *param)
        }
        Command::SetParam {
            target,
            param,
            value,
            permanent,
        } => cmd_set_param(
            &dcp_set(iface, cli.json)?,
            target,
            *param,
            value,
            *permanent,
        ),
        Command::Read {
            target,
            api,
            slot,
            subslot,
            index,
            length,
            implicit,
        } => cmd_read(
            iface, target, *api, *slot, *subslot, index, *length, *implicit, timeout,
        ),
        Command::Write {
            target,
            api,
            slot,
            subslot,
            index,
            data,
        } => cmd_write(iface, target, *api, *slot, *subslot, index, data, timeout),
        Command::ReadInm0Filter { target } => cmd_read_inm0_filter(iface, target, timeout),
        Command::ReadInm0(args) => cmd_read_inm(iface, args, im::IM0, timeout),
        Command::ReadInm1(args) => cmd_read_inm(iface, args, im::IM1, timeout),
        Command::ReadInm2(args) => cmd_read_inm(iface, args, im::IM2, timeout),
        Command::ReadInm3(args) => cmd_read_inm(iface, args, im::IM3, timeout),
        Command::SetIp {
            target,
            ip,
            netmask,
            gateway,
            permanent,
        } => cmd_set_ip(
            &dcp_set(iface, cli.json)?,
            target,
            ip,
            netmask,
            gateway,
            *permanent,
        ),
        Command::Signal { target } => cmd_signal(&dcp_set(iface, cli.json)?, target),
        Command::Reset { target, mode } => cmd_reset(&dcp_set(iface, cli.json)?, target, *mode),
        Command::Cyclic {
            target,
            gsdml,
            cycle_ms,
            duration,
            submodule,
            exclude_zero_io_submodules,
            dap_ident,
        } => cmd_cyclic(
            iface,
            target,
            gsdml,
            *cycle_ms,
            *duration,
            submodule,
            *exclude_zero_io_submodules,
            *dap_ident,
            timeout,
        ),
        Command::Serve {
            target,
            read_only,
            gap_ms,
            keepalive_ms,
            cyclic,
            gsdml,
            cycle_ms,
            watchdog_factor,
            exclude_zero_io_submodules,
            allow_mask,
            i_am_on_the_bench,
            seconds,
            tolerate_missing_io_records,
            initial_level,
            reject_dcp_set,
            device_access_reject_dcp_set,
            dap_ident,
            prm_write,
        } => {
            let cyclic_opts = match cyclic {
                false => {
                    if let Some(why) = refused_without_cyclic(&CyclicOnlyFlags {
                        allow_mask: *allow_mask,
                        tolerate_missing_io_records: *tolerate_missing_io_records,
                        initial_level: *initial_level,
                        reject_dcp_set: *reject_dcp_set,
                        prm_writes: prm_write.len(),
                        exclude_zero_io_submodules: *exclude_zero_io_submodules,
                        dap_ident: *dap_ident,
                    }) {
                        return Err(why);
                    }
                    None
                }
                true => {
                    let gsdml = gsdml.as_deref().ok_or(
                        "--cyclic needs --gsdml: the submodule layout sizes the IOCRs, and \
                         the input length is checked against the firmware before starting",
                    )?;
                    // Driving outputs displaces whatever controller held the
                    // AR, so arming any bit needs the explicit confirmation.
                    if *allow_mask != 0 && !*i_am_on_the_bench {
                        emit(&refused_setup_line("missing --i-am-on-the-bench"));
                        return Err(
                            "refusing to drive outputs: pass --i-am-on-the-bench to confirm \
                             the device is on a bench with no other IO-controller attached"
                                .to_string(),
                        );
                    }
                    if let Some(why) =
                        refused_prm_write(prm_write.len(), *read_only, *i_am_on_the_bench)
                    {
                        emit(&refused_setup_line(why));
                        return Err(why.to_string());
                    }
                    Some(ServeCyclic {
                        gsdml_path: gsdml,
                        cycle_ms: *cycle_ms,
                        watchdog_factor: *watchdog_factor,
                        exclude_zero_io_submodules: *exclude_zero_io_submodules,
                        dap_ident: *dap_ident,
                        allow_mask: *allow_mask,
                        seconds: *seconds,
                        tolerate_missing_io_records: *tolerate_missing_io_records,
                        initial_level: *initial_level,
                        reject_dcp_set: *reject_dcp_set,
                        prm_writes: prm_write.clone(),
                    })
                }
            };
            cmd_serve(
                iface,
                target,
                *read_only,
                *gap_ms,
                *keepalive_ms,
                *device_access_reject_dcp_set,
                cyclic_opts,
                timeout,
            )
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => exit(code),
        Err(e) => {
            eprintln!("Error: {e}");
            exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises the tests that read or write the process-global command-line
    /// state. Cargo runs the tests of one binary on several threads, so a test
    /// that stores into `SOURCE_IP` or `SERVE_MODE` would otherwise decide what
    /// an unrelated test sees. Any test touching that state takes this first.
    static PROCESS_STATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    use clap::Parser;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("valid args")
    }

    #[test]
    fn prm_write_parses_numbers_and_hex_data() {
        assert_eq!(
            parse_prm_write("1:0x0001:0x0064:01020304").unwrap(),
            PrmWrite {
                slot: 1,
                subslot: 1,
                index: 0x0064,
                data: vec![0x01, 0x02, 0x03, 0x04],
            }
        );
        assert_eq!(parse_prm_write("1:1:47:ab").unwrap().index, 47);
        for bad in [
            "1:1:0x0064",
            "1:1:0x0064:",
            "1:1:0x0064:abc",
            "1:1:0x0064:zz",
            "x:1:2:00",
            "0:0x18000:1:00",
            "0:1:2:3:4",
            // Non-ASCII data with an even byte count must be refused, not
            // sliced through the middle of a character.
            "0:1:2:aéb",
            "0:1:2:éé",
            // A leading `+` is not a digit, in the data or in a number.
            "0:1:2:+f",
            "+0:1:2:ab",
            "0:+1:2:ab",
            "0:0x+10:2:ab",
            "0:0x:2:ab",
            "0::2:ab",
        ] {
            assert!(parse_prm_write(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn serve_refuses_cyclic_only_options_without_cyclic() {
        let none = CyclicOnlyFlags {
            allow_mask: 0,
            tolerate_missing_io_records: false,
            initial_level: 0,
            reject_dcp_set: false,
            prm_writes: 0,
            exclude_zero_io_submodules: false,
            dap_ident: None,
        };
        assert_eq!(refused_without_cyclic(&none), None);
        let cases: [(CyclicOnlyFlags, &str); 7] = [
            (
                CyclicOnlyFlags {
                    allow_mask: 0x02,
                    ..none
                },
                "--allow-mask",
            ),
            (
                CyclicOnlyFlags {
                    tolerate_missing_io_records: true,
                    ..none
                },
                "--tolerate-missing-io-records",
            ),
            (
                CyclicOnlyFlags {
                    initial_level: 0x01,
                    ..none
                },
                "--initial-level",
            ),
            (
                CyclicOnlyFlags {
                    reject_dcp_set: true,
                    ..none
                },
                "--reject-dcp-set",
            ),
            (
                CyclicOnlyFlags {
                    prm_writes: 1,
                    ..none
                },
                "--prm-write",
            ),
            (
                CyclicOnlyFlags {
                    exclude_zero_io_submodules: true,
                    ..none
                },
                "--exclude-zero-io-submodules",
            ),
            (
                CyclicOnlyFlags {
                    dap_ident: Some(0x0D02),
                    ..none
                },
                "--dap-ident",
            ),
        ];
        for (flags, name) in cases {
            let why = refused_without_cyclic(&flags)
                .unwrap_or_else(|| panic!("{name} without --cyclic must be refused"));
            assert!(why.contains(name), "{name}: {why}");
            assert!(why.contains("needs --cyclic"), "{name}: {why}");
        }
    }

    #[test]
    fn prm_write_needs_the_bench_and_no_read_only() {
        assert_eq!(refused_prm_write(0, true, false), None);
        assert_eq!(refused_prm_write(0, false, false), None);
        assert_eq!(refused_prm_write(1, false, true), None);
        assert!(refused_prm_write(1, true, true).is_some_and(|why| why.contains("--read-only")));
        assert_eq!(
            refused_prm_write(2, false, false),
            Some("missing --i-am-on-the-bench")
        );
    }

    #[test]
    fn serve_takes_reject_dcp_set_and_repeated_prm_write() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en8",
            "serve",
            "dev",
            "--cyclic",
            "--gsdml",
            "g.xml",
            "--reject-dcp-set",
            "--prm-write",
            "1:1:0x0064:0102",
            "--prm-write",
            "1:1:0x0065:0304",
        ]);
        match cli.command {
            Command::Serve {
                reject_dcp_set,
                prm_write,
                ..
            } => {
                assert!(reject_dcp_set);
                assert_eq!(prm_write.len(), 2);
                assert_eq!(prm_write[1].index, 0x0065);
                assert_eq!(prm_write[1].data, vec![0x03, 0x04]);
            }
            _ => panic!("serve expected"),
        }
        let plain = parse(&["profinet", "-i", "en8", "serve", "dev"]);
        match plain.command {
            Command::Serve {
                reject_dcp_set,
                prm_write,
                ..
            } => {
                assert!(!reject_dcp_set, "off by default");
                assert!(prm_write.is_empty());
            }
            _ => panic!("serve expected"),
        }
    }

    #[test]
    fn dap_ident_and_device_access_dcp_lock_are_off_by_default() {
        match parse(&["profinet", "-i", "en8", "serve", "dev"]).command {
            Command::Serve {
                dap_ident,
                device_access_reject_dcp_set,
                reject_dcp_set,
                ..
            } => {
                assert_eq!(dap_ident, None);
                assert!(!device_access_reject_dcp_set);
                assert!(!reject_dcp_set);
            }
            _ => panic!("serve expected"),
        }
        match parse(&["profinet", "-i", "en8", "cyclic", "dev", "--gsdml", "g.xml"]).command {
            Command::Cyclic { dap_ident, .. } => assert_eq!(dap_ident, None),
            _ => panic!("cyclic expected"),
        }
    }

    #[test]
    fn dap_ident_takes_hex_or_decimal() {
        for (raw, want) in [("0x0D02", 0x0D02), ("3330", 3330), ("0XFFFFFFFF", u32::MAX)] {
            match parse(&[
                "profinet",
                "-i",
                "en8",
                "cyclic",
                "dev",
                "--gsdml",
                "g.xml",
                "--dap-ident",
                raw,
            ])
            .command
            {
                Command::Cyclic { dap_ident, .. } => assert_eq!(dap_ident, Some(want), "{raw}"),
                _ => panic!("cyclic expected"),
            }
        }
        for bad in [
            "",
            "0x",
            "-1",
            "+5",
            "0x+D02",
            "0x1_0000_0000",
            "0x100000000",
            "dap",
        ] {
            assert!(parse_u32_maybe_hex(bad).is_err(), "{bad} must be refused");
        }
        assert!(parse_u8_maybe_hex("0xZZ")
            .is_err_and(|e| e.starts_with("invalid byte") && e.contains("invalid digit")));
        assert!(parse_u8_maybe_hex("0x100").is_err_and(|e| e.starts_with("invalid byte")));
        assert_eq!(parse_u8_maybe_hex("0xFF"), Ok(0xFF));
    }

    #[test]
    fn a_dap_ident_the_device_did_not_take_is_refused() {
        let wrong = ModuleDiff {
            slot: 0,
            module_ident: 0x0D01,
            state: profinet_rs::transport::MODULE_STATE_WRONG_MODULE,
        };
        let proper = ModuleDiff {
            state: profinet_rs::transport::MODULE_STATE_PROPER_MODULE,
            ..wrong
        };
        let elsewhere = ModuleDiff { slot: 2, ..wrong };
        let why = refused_dap_ident(&[wrong], Some(0x0D02)).expect("refused");
        assert!(
            why.contains("0x00000D02") && why.contains("0x00000D01"),
            "{why}"
        );
        assert!(why.contains("wrong module"), "{why}");
        // Taken: no entry, a proper module, or a difference in another slot.
        assert_eq!(refused_dap_ident(&[], Some(0x0D02)), None);
        assert_eq!(refused_dap_ident(&[proper], Some(0x0D02)), None);
        assert_eq!(refused_dap_ident(&[elsewhere], Some(0x0D02)), None);
        // Without --dap-ident the default Connect is not judged here.
        assert_eq!(refused_dap_ident(&[wrong], None), None);
    }

    #[test]
    fn serve_takes_the_device_access_dcp_lock_without_cyclic() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en8",
            "serve",
            "dev",
            "--device-access-reject-dcp-set",
        ]);
        match cli.command {
            Command::Serve {
                device_access_reject_dcp_set,
                reject_dcp_set,
                cyclic,
                ..
            } => {
                assert!(device_access_reject_dcp_set);
                assert!(!reject_dcp_set, "the IO AR's lock is a separate option");
                assert!(!cyclic);
            }
            _ => panic!("serve expected"),
        }
    }

    #[test]
    fn match_device_accepts_name_or_ip() {
        let dev = dcp::DcpDevice {
            name: "demo".to_string(),
            ip: [192, 168, 0, 2],
            ..Default::default()
        };
        assert!(match_device(vec![dev.clone()], "demo").is_some());
        assert!(match_device(vec![dev.clone()], "192.168.0.2").is_some());
        // Wrong name, wrong IP, and non-IP junk all miss.
        assert!(match_device(vec![dev.clone()], "other-device").is_none());
        assert!(match_device(vec![dev.clone()], "192.168.0.9").is_none());
        assert!(match_device(vec![dev], "not-an-ip-or-name").is_none());
    }

    #[test]
    fn proto_needs_no_interface() {
        let cli = parse(&["profinet", "proto"]);
        assert!(cli.interface.is_none());
        assert_eq!(run(&cli).expect("proto must not need an interface"), 0);
    }

    #[test]
    fn interface_is_required_by_the_commands_that_use_it() {
        // It parses now — the requirement moved from clap into run(), so a
        // command that needs no interface can exist at all.
        let cli = parse(&["profinet", "discover"]);
        assert!(cli.interface.is_none());
        let err = run(&cli).expect_err("discover without an interface must fail");
        assert!(err.contains("--interface"), "unhelpful error: {err}");
    }

    #[test]
    fn discover_defaults() {
        let cli = parse(&["profinet", "-i", "en0", "discover"]);
        assert_eq!(cli.interface.as_deref(), Some("en0"));
        assert_eq!(cli.timeout, 10);
        assert!(matches!(cli.command, Command::Discover));
    }

    #[test]
    fn global_timeout_flag() {
        let cli = parse(&["profinet", "-i", "en0", "-t", "3", "discover"]);
        assert_eq!(cli.timeout, 3);
    }

    #[test]
    fn get_param_enum() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "get-param",
            "aa:bb:cc:dd:ee:ff",
            "name",
        ]);
        match cli.command {
            Command::GetParam { target, param } => {
                assert_eq!(target, "aa:bb:cc:dd:ee:ff");
                assert_eq!(param, Param::Name);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn get_param_rejects_unknown_param() {
        assert!(
            Cli::try_parse_from(["profinet", "-i", "en0", "get-param", "aa:bb", "serial"]).is_err()
        );
    }

    #[test]
    fn read_requires_slot_subslot_index() {
        assert!(Cli::try_parse_from(["profinet", "-i", "en0", "read", "dev"]).is_err());
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "read",
            "dev",
            "--slot",
            "0",
            "--subslot",
            "1",
            "--index",
            "0xAFF0",
        ]);
        match cli.command {
            Command::Read {
                target,
                slot,
                subslot,
                index,
                length,
                ..
            } => {
                assert_eq!(target, "dev");
                assert_eq!(slot, 0);
                assert_eq!(subslot, 1);
                assert_eq!(index, "0xAFF0");
                assert_eq!(length, READ_LENGTH);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn read_length_override() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "read",
            "dev",
            "--slot",
            "2",
            "--subslot",
            "1",
            "--index",
            "6000",
            "--length",
            "12",
        ]);
        match cli.command {
            Command::Read { length, .. } => assert_eq!(length, 12),
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn write_positional_hex() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "write",
            "dev",
            "--slot",
            "0",
            "--subslot",
            "1",
            "--index",
            "0xAFF1",
            "deadbeef",
        ]);
        match cli.command {
            Command::Write { data, index, .. } => {
                assert_eq!(data, "deadbeef");
                assert_eq!(index, "0xAFF1");
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn read_inm_defaults() {
        let cli = parse(&["profinet", "-i", "en0", "read-inm0", "dev"]);
        match cli.command {
            Command::ReadInm0(args) => {
                assert_eq!(args.slot, 0);
                assert_eq!(args.subslot, 1);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn set_ip_positionals_and_flag() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "set-ip",
            "aa:bb:cc:dd:ee:ff",
            "192.168.0.5",
            "255.255.255.0",
            "192.168.0.1",
            "--permanent",
        ]);
        match cli.command {
            Command::SetIp {
                ip,
                netmask,
                gateway,
                permanent,
                ..
            } => {
                assert_eq!(ip, "192.168.0.5");
                assert_eq!(netmask, "255.255.255.0");
                assert_eq!(gateway, "192.168.0.1");
                assert!(permanent);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn reset_mode_is_required_and_parsed() {
        assert!(
            Cli::try_parse_from(["profinet", "-i", "en0", "reset", "aa:bb"]).is_err(),
            "a reset without --mode must not pick one"
        );
        assert!(
            Cli::try_parse_from(["profinet", "-i", "en0", "reset", "aa:bb", "--mode", "device"])
                .is_err(),
            "`device` named no spec mode and is gone"
        );
        let cli = parse(&[
            "profinet", "-i", "en0", "reset", "aa:bb", "--mode", "all-data",
        ]);
        match cli.command {
            Command::Reset { mode, .. } => assert_eq!(mode, ResetMode::AllData),
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn cyclic_repeatable_submodule() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "cyclic",
            "dev",
            "--gsdml",
            "d.xml",
            "--submodule",
            "1:1:0x1",
            "--submodule",
            "2:1:0x2",
        ]);
        match cli.command {
            Command::Cyclic {
                gsdml,
                cycle_ms,
                submodule,
                ..
            } => {
                assert_eq!(gsdml, "d.xml");
                assert_eq!(cycle_ms, 32);
                assert_eq!(submodule, vec!["1:1:0x1", "2:1:0x2"]);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn parse_index_hex_and_decimal() {
        assert_eq!(parse_index("0xAFF0").unwrap(), 0xAFF0);
        assert_eq!(parse_index("0Xaff1").unwrap(), 0xAFF1);
        assert_eq!(parse_index("6000").unwrap(), 6000);
        assert!(parse_index("nope").is_err());
    }

    #[test]
    fn parse_hex_ignores_spaces() {
        assert_eq!(
            parse_hex("de ad be ef").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert_eq!(parse_hex("").unwrap(), Vec::<u8>::new());
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
    }

    #[test]
    fn a_pinned_source_address_silences_the_note() {
        // The note exists to explain a silent timeout. A caller who pinned the
        // address has already made that call, so repeating it on every command
        // would be noise.
        let _guard = PROCESS_STATE.lock().unwrap_or_else(|e| e.into_inner());
        SOURCE_IP.store(u32::from_be_bytes([10, 0, 0, 5]), Ordering::SeqCst);
        let chosen = chosen_source("no-such-iface", [192, 168, 0, 2]);
        // Restore before asserting: a failed assertion unwinds, and leaving
        // the pin set would change what every later test in this binary sees.
        SOURCE_IP.store(0, Ordering::SeqCst);

        let (ip, note) = chosen.expect("pinned");
        assert_eq!(ip, [10, 0, 0, 5]);
        assert!(note.is_none());
        // It also short-circuits the interface lookup, which is what makes it
        // usable when libpcap reports no address at all — the interface name
        // above does not exist.
    }

    #[test]
    fn the_note_names_both_addresses() {
        let _guard = PROCESS_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let note = source_address_note(
            pcap::SourceAddress {
                ip: [10, 0, 0, 5],
                reaches_target: false,
            },
            [192, 168, 0, 2],
        )
        .expect("a note");
        assert!(note.contains("10.0.0.5"), "{note}");
        assert!(note.contains("192.168.0.2"), "{note}");

        assert!(source_address_note(
            pcap::SourceAddress {
                ip: [192, 168, 0, 7],
                reaches_target: true,
            },
            [192, 168, 0, 2]
        )
        .is_none());
    }

    #[test]
    fn parse_ipv4_dotted_quad() {
        assert_eq!(parse_ipv4("192.168.0.2").unwrap(), [192, 168, 0, 2]);
        assert!(parse_ipv4("999.1.1.1").is_err());
    }

    #[test]
    fn set_response_codes_map_to_answers() {
        assert_eq!(set_code_answer(dcp::DCP_BLOCK_ERROR_OK), SetAnswer::Done);
        assert_eq!(
            set_code_answer(dcp::DCP_BLOCK_ERROR_SET_NOT_POSSIBLE),
            SetAnswer::Refused {
                code: Some(dcp::DCP_BLOCK_ERROR_SET_NOT_POSSIBLE),
                text: dcp::block_error_name(dcp::DCP_BLOCK_ERROR_SET_NOT_POSSIBLE),
            }
        );
    }

    #[test]
    fn json_answers_exit_zero_whatever_the_device_said() {
        let mac = [0u8; 6];
        for answer in [
            SetAnswer::Done,
            SetAnswer::Timeout,
            SetAnswer::Refused {
                code: Some(5),
                text: "x".into(),
            },
        ] {
            assert_eq!(
                report_set(true, DcpAction::Signal, &mac, answer, "done", "failed"),
                Ok(0)
            );
        }
    }

    #[test]
    fn text_answers_keep_failing_with_a_nonzero_exit() {
        let mac = [0u8; 6];
        let report = |answer| report_set(false, DcpAction::Signal, &mac, answer, "done", "failed");
        assert_eq!(report(SetAnswer::Done), Ok(0));
        assert_eq!(report(SetAnswer::Timeout), Ok(1));
        assert_eq!(
            report(SetAnswer::Refused {
                code: Some(5),
                text: "no".into()
            }),
            Err("failed: no".to_string())
        );
    }

    #[test]
    fn json_is_refused_where_it_changes_nothing() {
        // `run` stores into the process-global command-line state.
        let _guard = PROCESS_STATE.lock().unwrap_or_else(|e| e.into_inner());
        for args in [
            &["profinet", "--json", "proto"][..],
            &["profinet", "--json", "capture-check"],
            &["profinet", "--json", "-i", "en0", "discover"],
            &["profinet", "-i", "en0", "signal", "aa:bb", "--json"],
            &[
                "profinet",
                "-i",
                "en0",
                "reset",
                "aa:bb",
                "--mode",
                "communication",
                "--json",
            ],
            &[
                "profinet",
                "-i",
                "en0",
                "set-ip",
                "aa:bb",
                "1.2.3.4",
                "255.0.0.0",
                "0.0.0.0",
                "--json",
            ],
            &[
                "profinet",
                "-i",
                "en0",
                "set-param",
                "aa:bb",
                "name",
                "x",
                "--json",
            ],
        ] {
            let cli = parse(args);
            assert!(cli.json && cli.command.speaks_json(), "{args:?}");
        }
        for args in [
            &[
                "profinet",
                "-i",
                "en0",
                "--json",
                "get-param",
                "aa:bb",
                "name",
            ][..],
            &["profinet", "-i", "en0", "--json", "read-inm0", "dev"],
        ] {
            let cli = parse(args);
            assert!(!cli.command.speaks_json(), "{args:?}");
            let err = run(&cli).expect_err("--json on a command without a JSON answer");
            assert!(err.contains("--json"), "{err}");
        }
    }

    #[test]
    fn reset_mode_sends_the_spec_mode_number() {
        // The qualifier is the IEC 61158-6-10 mode number shifted left by one.
        // Literal values on purpose: comparing against the RESET_QUALIFIER_*
        // constants would pass with the constants wrong.
        for (mode, number) in [
            (ResetMode::Application, 1u16),
            (ResetMode::Communication, 2),
            (ResetMode::Engineering, 3),
            (ResetMode::AllData, 4),
            (ResetMode::Factory, 8),
            (ResetMode::Restore, 9),
        ] {
            assert_eq!(mode.qualifier(), Some(number << 1), "{}", mode.as_str());
        }
        assert_eq!(ResetMode::LegacyFactory.qualifier(), None);
        assert_eq!(ResetMode::AllData.as_str(), "all-data");
    }

    #[test]
    fn legacy_factory_reset_is_suboption_5_and_the_modes_are_suboption_6() {
        // Which builder is chosen; the bytes each one writes are pinned in
        // tests/dcp.rs.
        let (src, dst) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        assert_eq!(
            ResetMode::LegacyFactory.request(&src, &dst, 1),
            dcp::factory_reset_request(&src, &dst, 1)
        );
        assert_eq!(
            ResetMode::Communication.request(&src, &dst, 1),
            dcp::reset_request(&src, &dst, 1, dcp::RESET_QUALIFIER_COMMUNICATION_PARAM)
        );
    }

    #[test]
    fn the_legacy_reset_reports_its_own_action() {
        assert_eq!(ResetMode::LegacyFactory.action(), DcpAction::FactoryReset);
        assert_eq!(ResetMode::Communication.action(), DcpAction::Reset);
    }

    #[test]
    fn legacy_factory_is_a_reset_mode_value() {
        let cli = parse(&[
            "profinet",
            "-i",
            "en0",
            "reset",
            "aa:bb",
            "--mode",
            "legacy-factory",
        ]);
        match cli.command {
            Command::Reset { mode, .. } => assert_eq!(mode, ResetMode::LegacyFactory),
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn device_role_decoding() {
        assert_eq!(decode_device_role(0x01), vec!["IO-Device"]);
        assert_eq!(decode_device_role(0x03), vec!["IO-Device", "IO-Controller"]);
        assert!(decode_device_role(0).is_empty());
    }

    #[test]
    fn hex_encode_lowercase() {
        assert_eq!(hex_encode(&[0x00, 0xAB, 0xff]), "00abff");
    }

    /// A 0x8028 RecordInputDataObjectElement, framed as the specification
    /// says: BlockHeader (type 0x0015), then LengthIOCS + IOCS, LengthIOPS +
    /// IOPS (0x80 = GOOD), LengthIOData, and the process image.
    ///
    /// Synthesised rather than captured. The framing is what the parser walks
    /// and it is identical on every device; the payload of a real capture is
    /// one device's live telemetry, which has no business being a fixture in
    /// a general-purpose tool.
    const INPUT_RECORD: &str = "001500180100010001800010000102030405060708090a0b0c0d0e0f";

    #[test]
    fn parse_input_data_length_walks_the_status_arrays() {
        let record = parse_hex(INPUT_RECORD).unwrap();
        assert_eq!(parse_input_data_length(&record), Some(16));
    }

    #[test]
    fn parse_input_data_length_skips_variable_status_arrays() {
        // Same record with 3-byte IOCS and 2-byte IOPS arrays: the declared
        // length still has to be found by walking, not by a fixed offset.
        let mut record = parse_hex("001500360100").unwrap();
        record.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]); // LengthIOCS + IOCS
        record.extend_from_slice(&[0x02, 0x80, 0x80]); // LengthIOPS + IOPS
        record.extend_from_slice(&[0x00, 0x04]); // LengthIOData
        record.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(parse_input_data_length(&record), Some(4));
    }

    #[test]
    fn parse_input_data_length_rejects_truncated_payload() {
        // Declares 16 bytes of IOData but carries only 15: refusing beats
        // reporting a length the frame cannot satisfy.
        let mut record = parse_hex(INPUT_RECORD).unwrap();
        record.pop();
        assert_eq!(parse_input_data_length(&record), None);
    }

    #[test]
    fn parse_input_data_length_rejects_short_record() {
        assert_eq!(parse_input_data_length(&[]), None);
        assert_eq!(parse_input_data_length(&[0u8; 6]), None);
        // Header plus a LengthIOCS that runs off the end.
        assert_eq!(
            parse_input_data_length(&[0x00, 0x15, 0x00, 0x30, 0x01, 0x00, 0xff]),
            None
        );
    }

    /// A read of 0x8028 (32808) answered with a PNIO status the tolerance
    /// accepts: ErrorCode 0xDE (IODReadRes), ErrorDecode 0x80 (PNIORW),
    /// ErrorCode1 0xA9 "application: feature not supported" (IEC 61158-6-10).
    const NOT_PROVIDED: &str = "index 32808: PNIO error status 0xDE80A900";

    #[test]
    fn preflight_tolerates_only_a_record_the_device_does_not_provide() {
        let record = parse_hex(INPUT_RECORD).unwrap();
        // Strict: a device error stops, as before.
        assert!(preflight_input_length(Err(NOT_PROVIDED.into()), 16, false).is_err());
        assert!(preflight_input_length(Ok(vec![]), 16, false).is_err());
        // Tolerant: the GSDML length, flagged as unverified.
        assert_eq!(
            preflight_input_length(Err(NOT_PROVIDED.into()), 16, true),
            Ok((16, true))
        );
        assert_eq!(preflight_input_length(Ok(vec![]), 16, true), Ok((16, true)));
        // A readable record is still compared, tolerance or not.
        assert_eq!(
            preflight_input_length(Ok(record.clone()), 99, true),
            Ok((16, false))
        );
        assert_eq!(
            preflight_input_length(Ok(record), 99, false),
            Ok((16, false))
        );
        // Neither a transport failure, a BUSY nor a malformed record is excused.
        assert!(preflight_input_length(Err("timeout".into()), 16, true).is_err());
        let busy =
            format!("index 32808: PNIO error status 0x{PNIO_BUSY_STATUS} (after 3 attempts)");
        assert!(preflight_input_length(Err(busy), 16, true).is_err());
        assert!(preflight_input_length(Ok(vec![0u8; 7]), 16, true).is_err());
    }

    #[test]
    fn only_an_absent_record_counts_as_not_provided() {
        let err = |status: &str| -> Result<Vec<u8>, String> {
            Err(format!(
                "index 32808: PNIO error status 0x{status} (decoded text)"
            ))
        };
        assert!(io_record_not_provided(&Ok(vec![])));
        assert!(io_record_not_provided(&err("DE80B000")), "invalid index");
        assert!(
            io_record_not_provided(&err("DE80A900")),
            "feature not supported"
        );
        for refusal in [
            "DE80B200", // invalid slot/subslot: a wrong submodule address
            "DE80B300", // type conflict
            "DE80B500", // state conflict
            "DE80B600", // access denied
            PNIO_BUSY_STATUS,
            "DE81B000", // not ErrorDecode PNIORW
            "DF80B000", // not an IODReadRes ErrorCode
        ] {
            assert!(
                !io_record_not_provided(&err(refusal)),
                "{refusal} must stop"
            );
        }
        assert!(!io_record_not_provided(&Err("timeout".into())));
        assert!(!io_record_not_provided(&Ok(vec![0u8; 7])));
    }

    #[test]
    fn a_not_provided_record_names_how_it_was_answered() {
        assert_eq!(not_provided_reason(&Ok(vec![])), "empty record");
        assert_eq!(not_provided_reason(&Err("why".into())), "why");
    }

    #[test]
    fn ownership_probe_tolerates_only_a_record_the_device_does_not_provide() {
        let safe = parse_hex(OUTPUT_RECORD).unwrap();
        let mut held = safe.clone();
        let at = 12 + held[8] as usize;
        held[at] = 0x02;
        for tolerate in [false, true] {
            assert_eq!(
                ownership_probe_verdict(&Ok(safe.clone()), tolerate),
                (true, false)
            );
            // A bit held by someone else refuses, whatever the flag says.
            assert_eq!(
                ownership_probe_verdict(&Ok(held.clone()), tolerate),
                (false, false)
            );
            assert_eq!(
                ownership_probe_verdict(&Err("timeout".into()), tolerate),
                (false, false)
            );
            assert_eq!(
                ownership_probe_verdict(&Ok(vec![0u8; 7]), tolerate),
                (false, false)
            );
        }
        assert_eq!(
            ownership_probe_verdict(&Err(NOT_PROVIDED.into()), false),
            (false, false)
        );
        assert_eq!(ownership_probe_verdict(&Ok(vec![]), false), (false, false));
        assert_eq!(
            ownership_probe_verdict(&Err(NOT_PROVIDED.into()), true),
            (true, true)
        );
        assert_eq!(ownership_probe_verdict(&Ok(vec![]), true), (true, true));
    }

    /// A 0x8029 record of a controller-driven output with these data bytes.
    fn output_record(data: &[u8]) -> Vec<u8> {
        let mut record = vec![0x00, 0x16, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01];
        record.extend_from_slice(&(data.len() as u16).to_be_bytes());
        record.push(0x80);
        record.extend_from_slice(data);
        record.push(0x80);
        record
    }

    #[test]
    fn a_set_bit_behind_the_first_byte_is_not_safe() {
        assert!(output_record_is_safe(&output_record(&[0, 0, 0])));
        assert!(!output_record_is_safe(&output_record(&[0, 0xff])));
        assert!(!output_record_is_safe(&output_record(&[0, 0, 1])));
        // Data cut off by a short read proves nothing about the rest.
        assert!(!output_record_is_safe(&output_record(&[0; 8])[..16]));

        let held = Ok(output_record(&[0, 0xff]));
        assert_eq!(ownership_probe_verdict(&held, false), (false, false));
        let (verified, _) = drive_and_verify_safe_output(|| Ok(()), || held.clone(), 4, |_| {});
        assert!(!verified);
    }

    #[test]
    fn the_takeover_probe_covers_every_output_submodule() {
        let at = |slot| OutputAddress {
            api: 0,
            slot,
            subslot: 1,
            length: 2,
        };
        let probe = |held: u16, tolerate| {
            let mut seen = Vec::new();
            let refused = probe_outputs([at(1), at(2), at(3)].into_iter(), tolerate, |a| {
                seen.push(a.slot);
                match a.slot {
                    s if s == held => Ok(output_record(&[0, 1])),
                    3 => Err(NOT_PROVIDED.into()),
                    _ => Ok(output_record(&[0, 0])),
                }
            });
            (refused.map(|a| a.slot), seen)
        };
        assert_eq!(probe(0, true), (None, vec![1, 2, 3]));
        assert_eq!(probe(0, false), (Some(3), vec![1, 2, 3]));
        assert_eq!(probe(1, true), (Some(1), vec![1]));
        assert_eq!(probe(2, true), (Some(2), vec![1, 2]));
    }

    #[test]
    fn the_output_record_read_has_room_for_the_whole_image() {
        let length = |length| {
            OutputAddress {
                length,
                ..Default::default()
            }
            .record_length()
        };
        assert_eq!(length(1), 128);
        // The data item, and the substitute value repeating it.
        assert!(length(200) as usize >= output_record(&[0; 200]).len() + 2 + 200 + 2);
    }

    #[test]
    fn the_monitor_ends_on_a_signal_and_on_a_dead_exchange() {
        assert_eq!(monitor_end(None, 0, false, false), None);
        assert_eq!(monitor_end(None, 0, true, false), Some(Ok(())));
        assert_eq!(monitor_end(None, 0, false, true), Some(Ok(())));
        // One dead poll may be a dropout, unless it is the last one.
        assert_eq!(monitor_end(None, 1, false, false), None);
        assert!(matches!(monitor_end(None, 1, false, true), Some(Err(_))));
        assert!(matches!(monitor_end(None, 2, false, false), Some(Err(_))));
        // The device's reason wins over the state it caused.
        assert_eq!(
            monitor_end(Some(1), 1, true, false),
            Some(Err(ar_abort_message(1)))
        );
    }

    #[test]
    fn a_signal_cuts_the_monitor_sleep_short() {
        let _guard = PROCESS_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let started = Instant::now();
        sleep_unless_interrupted(Duration::from_millis(60));
        assert!(started.elapsed() >= Duration::from_millis(60));

        SHUTDOWN.store(true, Ordering::SeqCst);
        let started = Instant::now();
        sleep_unless_interrupted(Duration::from_secs(30));
        let took = started.elapsed();
        SHUTDOWN.store(false, Ordering::SeqCst);
        assert!(took < Duration::from_secs(10), "slept {took:?}");
    }

    #[test]
    fn commanding_needs_a_submodule_with_outputs() {
        let slot = |slot, input_length, output_length| IoSlot {
            api: 0,
            slot,
            subslot: 1,
            module_ident: 0,
            submodule_ident: 0,
            input_length,
            output_length,
        };
        let inputs_only = [slot(0, 0, 0), slot(1, 4, 0)];
        assert!(output_submodule(&inputs_only, &inputs_only[1], true).is_err());
        assert_eq!(
            output_submodule(&inputs_only, &inputs_only[1], false),
            Ok((&inputs_only[1]).into())
        );
        let with_output = [slot(1, 4, 0), slot(2, 0, 1)];
        for commanding in [false, true] {
            assert_eq!(
                output_submodule(&with_output, &with_output[0], commanding),
                Ok((&with_output[1]).into())
            );
        }
    }

    #[test]
    fn initial_level_stays_inside_the_allow_mask() {
        assert!(check_initial_level(0x00, 0x00).is_ok());
        assert!(check_initial_level(0x02, 0x02).is_ok());
        assert!(check_initial_level(0x02, 0x06).is_ok());
        assert!(check_initial_level(0x02, 0x00).is_err());
        assert!(check_initial_level(0x03, 0x02).is_err());
    }

    /// A 0x8029 RecordOutputDataObjectElement carrying the all-zero control
    /// byte: BlockHeader (type 0x0016), SubstituteActiveFlag, LengthIOCS,
    /// LengthIOPS, LengthDataItem, then IOCS + data + IOPS.
    ///
    /// Same reasoning as [`INPUT_RECORD`]: the framing is the specification's,
    /// the trailing bytes are filler rather than one device's readback.
    const OUTPUT_RECORD: &str = "0016001601000000010100018000800000010203040506070809";

    #[test]
    fn parse_output_data_reads_the_data_item() {
        let record = parse_hex(OUTPUT_RECORD).unwrap();
        assert_eq!(parse_output_data(&record), Some(&[0x00][..]));
    }

    #[test]
    fn parse_output_data_walks_a_multi_byte_iocs() {
        // The DataItem begins after however many IOCS bytes the record
        // declares, so the control byte is at 12 + LengthIOCS, not at a fixed
        // offset. Every other fixture here declares one IOCS byte, where the
        // two happen to coincide: without this record a parser that ignored
        // LengthIOCS would pass the whole suite.
        //
        // 3-byte IOCS (0x808080), then the data byte 0xa5, then IOPS.
        let record = parse_hex("0016000d0100000003010001808080a580").unwrap();
        assert_eq!(parse_output_data(&record), Some(&[0xa5][..]));
    }

    #[test]
    fn parse_output_data_non_safe_image() {
        // The same record with the control byte (after the leading IOCS) set
        // to something other than the safe image.
        let mut record = parse_hex(OUTPUT_RECORD).unwrap();
        record[13] = 0x01;
        assert_eq!(parse_output_data(&record), Some(&[0x01][..]));
    }

    #[test]
    fn substitute_flag_is_separate_from_the_control_byte() {
        // The shape a device sends with NO controller attached: it applies
        // substitute values (flag set) and the data byte is 0x00. That is the
        // normal pre-takeover state, so the ownership gate must still judge
        // the byte — an earlier blanket rejection here refused every takeover.
        let no_controller =
            parse_hex("0016001601000001010100018000000000010203040506070809").unwrap();
        assert!(
            output_substitute_active(&no_controller),
            "no controller attached => device applies substitutes"
        );
        assert_eq!(parse_output_data(&no_controller), Some(&[0x00][..]));

        // With a controller holding the AR the flag is clear, so this byte
        // IS our commanded data — the only thing
        // the safe-shutdown verify may accept as proof of the safe image.
        let ours = parse_hex(OUTPUT_RECORD).unwrap();
        assert!(!output_substitute_active(&ours));
        assert_eq!(parse_output_data(&ours), Some(&[0x00][..]));

        assert!(!output_substitute_active(&[]));
    }

    #[test]
    fn parse_output_data_rejects_bad_records() {
        assert_eq!(parse_output_data(&[]), None);
        assert_eq!(parse_output_data(&[0u8; 11]), None);
        // Wrong block type.
        let mut record = parse_hex(OUTPUT_RECORD).unwrap();
        record[1] = 0x15;
        assert_eq!(parse_output_data(&record), None);
        // Empty DataItem.
        let mut record = parse_hex(OUTPUT_RECORD).unwrap();
        record[10] = 0;
        record[11] = 0;
        assert_eq!(parse_output_data(&record), None);
        // Truncated before the control byte.
        let record = parse_hex(OUTPUT_RECORD).unwrap();
        assert_eq!(parse_output_data(&record[..13]), None);
    }

    #[test]
    fn cycle_ms_power_of_two_validation() {
        for ok in [1u16, 2, 8, 16, 32, 128, 512] {
            assert!(validate_cycle_ms(ok).is_ok(), "{ok} should be accepted");
        }
        for bad in [0u16, 3, 12, 24, 100, 513, 1024] {
            assert!(validate_cycle_ms(bad).is_err(), "{bad} should be rejected");
        }
    }

    fn serve_cmd(line: &str) -> Result<ServeCmd, String> {
        parse_serve_cmd(&parse_request(line)?)
    }

    fn control_cmd(line: &str) -> Result<ControlCmd, String> {
        parse_control_cmd(&parse_request(line)?)
    }

    #[test]
    fn a_line_that_is_not_one_whole_object_is_refused() {
        let line = r#"{"id":1,"cmd":"write","hex":"01","slot":1,"subslot":1,"index":4660}"#;
        assert!(parse_serve_line(line).is_ok());
        // Cut anywhere, including inside the index.
        for end in 0..line.len() {
            assert!(parse_serve_line(&line[..end]).is_err(), "{}", &line[..end]);
        }
        assert!(parse_serve_line(&format!("{line}{line}")).is_err());
        assert!(parse_serve_line(r#"["cmd","quit"]"#).is_err());
        // A key is looked up in the object, not in the text of a value.
        assert!(control_cmd(r#"{"cmd":"pulse","note":{"mask":1}}"#).is_err());
    }

    #[test]
    fn numbers_out_of_range_are_refused() {
        for mask in [
            "256",
            "-1",
            "1.5",
            r#""0x100""#,
            r#""""#,
            r#""1 ""#,
            r#""+1""#,
            r#""0x+1""#,
        ] {
            let line = format!(r#"{{"cmd":"pulse","mask":{mask}}}"#);
            assert!(control_cmd(&line).is_err(), "{line}");
        }
    }

    #[test]
    fn parse_control_cmd_vocabulary() {
        assert_eq!(
            control_cmd("{\"cmd\":\"set_level\",\"mask\":1,\"on\":true}").unwrap(),
            ControlCmd::SetLevel { mask: 1, on: true }
        );
        assert_eq!(
            control_cmd("{\"cmd\":\"set_level\",\"mask\":1,\"on\":false}").unwrap(),
            ControlCmd::SetLevel { mask: 1, on: false }
        );
        // Masks may be written as hex, which is how anyone thinks about bits.
        assert_eq!(
            control_cmd("{\"cmd\":\"pulse\",\"mask\":\"0x04\"}").unwrap(),
            ControlCmd::Pulse { mask: 4 }
        );
        // Field order is not significant.
        assert_eq!(
            control_cmd("{ \"on\" : true , \"mask\":2, \"cmd\" : \"set_level\" }").unwrap(),
            ControlCmd::SetLevel { mask: 2, on: true }
        );
        assert_eq!(
            control_cmd("{\"cmd\":\"pulse\",\"mask\":2}").unwrap(),
            ControlCmd::Pulse { mask: 2 }
        );
        assert_eq!(
            control_cmd("{\"cmd\":\"keepalive\"}").unwrap(),
            ControlCmd::Keepalive
        );
        assert_eq!(control_cmd("{\"cmd\":\"quit\"}").unwrap(), ControlCmd::Quit);
    }

    #[test]
    fn parse_control_cmd_rejects_bad_lines() {
        assert!(control_cmd("{\"cmd\":\"set_level\",\"mask\":1}").is_err());
        assert!(control_cmd("{\"cmd\":\"set_level\",\"on\":true}").is_err());
        assert!(control_cmd("{\"cmd\":\"set_level\",\"mask\":1,\"on\":1}").is_err());
        assert!(control_cmd("{\"cmd\":\"pulse\"}").is_err());
        assert!(control_cmd("{\"cmd\":\"open_sesame\"}").is_err());
        assert!(control_cmd("not json").is_err());
        assert!(control_cmd("").is_err());
    }

    #[test]
    fn edge_pulse_shape_and_cooldown() {
        let mut p = EdgePulse::default();
        assert!(!p.active());
        p.trigger().unwrap();
        // Exactly PULSE_TICKS active cycles...
        for _ in 0..PULSE_TICKS {
            assert!(p.active());
            assert!(p.trigger().is_err(), "no second pulse while active");
            p.tick(1);
        }
        // ...then the mandatory all-clear gap: the bit is never left set.
        for _ in 0..PULSE_COOLDOWN_TICKS {
            assert!(!p.active());
            assert!(p.trigger().is_err(), "no re-trigger during cooldown");
            p.tick(1);
        }
        // After the cooldown a fresh pulse is allowed again.
        p.trigger().unwrap();
        assert!(p.active());
    }

    #[test]
    fn control_state_effective_byte() {
        // Bit meanings are the application's; here they are just masks.
        const LEVEL: u8 = 0x01;
        const EDGE_A: u8 = 0x02;
        const EDGE_B: u8 = 0x04;

        let mut s = ControlState::default();
        assert_eq!(s.effective(), 0x00, "safe commissioning default is 0x00");
        s.level = LEVEL;
        assert_eq!(s.effective(), LEVEL);
        s.trigger_pulse(EDGE_A).unwrap();
        assert_eq!(s.effective(), LEVEL | EDGE_A);
        // Distinct masks pulse independently.
        s.trigger_pulse(EDGE_B).unwrap();
        assert_eq!(s.effective(), LEVEL | EDGE_A | EDGE_B);
        // Pulses decay on their own; the level bits stay.
        for _ in 0..PULSE_TICKS {
            s.tick(1);
        }
        assert_eq!(s.effective(), LEVEL);
        s.level = 0;
        assert_eq!(s.effective(), 0x00);
    }

    #[test]
    fn apply_control_cmd_refuses_masks_outside_allow_mask() {
        // Nothing is drivable by default, so an unconfigured session commands
        // nothing rather than something.
        let mut s = ControlState::default();
        assert!(!apply_control_cmd(
            ControlCmd::SetLevel {
                mask: 0x01,
                on: true
            },
            &mut s,
            0x00
        ));
        assert_eq!(
            s.effective(),
            0x00,
            "refused level must not reach the image"
        );

        // A mask straddling the allow mask is refused WHOLE, never masked down
        // to the permitted subset: a partial command the caller believes
        // succeeded is worse than a refusal.
        let mut s = ControlState::default();
        assert!(!apply_control_cmd(
            ControlCmd::SetLevel {
                mask: 0x06,
                on: true
            },
            &mut s,
            0x02
        ));
        assert_eq!(s.effective(), 0x00, "no partial application");

        // Clearing is gated too: the mask, not the direction, is the authority.
        let mut s = ControlState {
            level: 0x01,
            ..Default::default()
        };
        assert!(!apply_control_cmd(
            ControlCmd::SetLevel {
                mask: 0x01,
                on: false
            },
            &mut s,
            0x00
        ));
        assert_eq!(s.effective(), 0x01);

        // Within the allow mask the command applies.
        let mut s = ControlState::default();
        assert!(!apply_control_cmd(
            ControlCmd::SetLevel {
                mask: 0x01,
                on: true
            },
            &mut s,
            0x01
        ));
        assert_eq!(s.effective(), 0x01);
        // quit reports true and changes nothing.
        assert!(apply_control_cmd(ControlCmd::Quit, &mut s, 0x01));
        assert_eq!(s.effective(), 0x01);
    }

    #[test]
    fn apply_control_cmd_single_pulse_per_mask() {
        let mut s = ControlState::default();
        assert!(!apply_control_cmd(
            ControlCmd::Pulse { mask: 0x02 },
            &mut s,
            0xFF
        ));
        assert_eq!(s.effective(), 0x02);
        // A second pulse on the same mask while one is in flight is dropped;
        // the refusal is emitted and the shaper is not restarted.
        assert!(!apply_control_cmd(
            ControlCmd::Pulse { mask: 0x02 },
            &mut s,
            0xFF
        ));
        let remaining = s
            .pulses
            .iter()
            .find(|(m, _)| *m == 0x02)
            .map(|(_, p)| p.remaining)
            .unwrap();
        assert_eq!(remaining, PULSE_TICKS);
        // A different mask is independent.
        assert!(!apply_control_cmd(
            ControlCmd::Pulse { mask: 0x04 },
            &mut s,
            0xFF
        ));
        assert_eq!(s.effective(), 0x06);
    }

    #[test]
    fn second_sigint_hard_exit_gated_on_proven_safe_image() {
        // The only combination that may hard-exit (destructor-free) is a
        // repeat SIGINT AFTER the safe shutdown proved the safe image.
        assert!(!should_hard_exit(false, false));
        assert!(
            !should_hard_exit(true, false),
            "a repeat Ctrl+C must NOT hard-exit before open is proven"
        );
        assert!(!should_hard_exit(false, true));
        assert!(should_hard_exit(true, true));
    }

    #[test]
    fn lost_cyclic_link_aborts_to_safe_shutdown() {
        // Losing the cyclic link means we are no longer driving the output
        // at all, so the run loop must bail out to the commanded safe
        // shutdown instead of driving a dead AR. The dead-man cannot catch
        // this (keepalives into a dead link keep it satisfied).
        assert_eq!(
            cyclic_abort_reason(CyclicState::Fault, false),
            Some("cyclic_fault"),
            "a watchdog-escalated FAULT must abort to safe shutdown"
        );
        assert_eq!(
            cyclic_abort_reason(CyclicState::Stopped, false),
            Some("cyclic_stopped")
        );
        // Healthy / transient states keep the loop running.
        for ok in [
            CyclicState::Starting,
            CyclicState::Running,
            CyclicState::Idle,
            CyclicState::Stopping,
        ] {
            assert_eq!(
                cyclic_abort_reason(ok, false),
                None,
                "{ok:?} must not abort"
            );
        }
    }

    #[test]
    fn a_fault_that_already_recovered_still_aborts() {
        // The cyclic layer leaves FAULT again on the next frame it accepts,
        // and the run loop samples the state at intervals that an acyclic
        // read can stretch to seconds. Without the latch the same outage
        // would end the session or not depending on that timing, and the
        // documented meaning of the fault line — the link is gone, rebuild
        // the session — would not hold.
        for recovered in [
            CyclicState::Running,
            CyclicState::Starting,
            CyclicState::Idle,
        ] {
            assert_eq!(
                cyclic_abort_reason(recovered, true),
                Some("cyclic_fault"),
                "{recovered:?} after a fault must still abort"
            );
        }
    }

    #[test]
    fn safe_shutdown_verdict_gates_hard_exit_and_exit_code() {
        SAFE_TO_HARD_EXIT.store(false, Ordering::SeqCst);
        // Unverified: non-zero result for the supervising parent, and the
        // hard-exit escape hatch stays locked.
        assert!(safe_shutdown_verdict(false).is_err());
        assert!(
            !SAFE_TO_HARD_EXIT.load(Ordering::SeqCst),
            "an unverified shutdown must keep the hard exit forbidden"
        );
        // Verified: exit 0 and the hard exit unlocks.
        assert_eq!(safe_shutdown_verdict(true), Ok(0));
        assert!(SAFE_TO_HARD_EXIT.load(Ordering::SeqCst));
        SAFE_TO_HARD_EXIT.store(false, Ordering::SeqCst);
    }

    #[test]
    fn alarm_line_is_distinct_and_machine_readable() {
        let line = alarm_line("signal", "0016");
        assert!(line.starts_with("{\"type\":\"alarm\",\"reason\":\"safe output NOT verified\""));
        assert!(line.contains("\"shutdown_reason\":\"signal\""));
        assert!(line.contains("\"readback_hex\":\"0016\""));
    }

    #[test]
    fn read_bounded_line_normal_lines_and_eof() {
        let mut r = std::io::Cursor::new(b"{\"cmd\":\"keepalive\"}\r\nquit".to_vec());
        assert_eq!(
            read_bounded_line(&mut r, 64),
            Some(Ok("{\"cmd\":\"keepalive\"}".to_string()))
        );
        // Final unterminated line at EOF is still delivered.
        assert_eq!(read_bounded_line(&mut r, 64), Some(Ok("quit".to_string())));
        assert_eq!(read_bounded_line(&mut r, 64), None);
    }

    #[test]
    fn read_bounded_line_rejects_overlong_and_resyncs() {
        // A 10 KB no-newline blob followed by a valid command: the blob is
        // dropped without unbounded buffering, the command still parses.
        let mut input = vec![b'x'; 10_000];
        input.push(b'\n');
        input.extend_from_slice(b"{\"cmd\":\"quit\"}\n");
        let mut r = std::io::Cursor::new(input);
        assert_eq!(
            read_bounded_line(&mut r, 64),
            Some(Err("stdin line too long"))
        );
        assert_eq!(
            read_bounded_line(&mut r, 64),
            Some(Ok("{\"cmd\":\"quit\"}".to_string()))
        );
        assert_eq!(read_bounded_line(&mut r, 64), None);
        // Over-long final line with no newline at all: rejected, then EOF.
        let mut r = std::io::Cursor::new(vec![b'y'; 10_000]);
        assert_eq!(
            read_bounded_line(&mut r, 64),
            Some(Err("stdin line too long"))
        );
        assert_eq!(read_bounded_line(&mut r, 64), None);
        // A line exactly at the cap (newline included) is NOT an overflow.
        let mut exact = vec![b'z'; 63];
        exact.push(b'\n');
        let mut r = std::io::Cursor::new(exact);
        assert_eq!(read_bounded_line(&mut r, 64), Some(Ok("z".repeat(63))));
        assert_eq!(read_bounded_line(&mut r, 64), None);
    }

    #[test]
    fn serve_parses_the_request_vocabulary() {
        assert_eq!(
            serve_cmd(r#"{"id":1,"cmd":"read","index":1234,"slot":2,"subslot":1,"len":24}"#)
                .unwrap(),
            ServeCmd::Read {
                id: 1,
                index: 1234,
                slot: 2,
                subslot: 1,
                len: 24
            }
        );
        // Indices read far better as hex, so both forms are accepted.
        assert_eq!(
            serve_cmd(r#"{"id":2,"cmd":"read","index":"0x8028","slot":1,"subslot":1,"len":128}"#)
                .unwrap(),
            ServeCmd::Read {
                id: 2,
                index: 0x8028,
                slot: 1,
                subslot: 1,
                len: 128
            }
        );
        assert_eq!(
            serve_cmd(r#"{"id":3,"cmd":"write","index":5000,"slot":2,"subslot":1,"hex":"01ff"}"#)
                .unwrap(),
            ServeCmd::Write {
                id: 3,
                index: 5000,
                slot: 2,
                subslot: 1,
                data: vec![0x01, 0xff]
            }
        );
        assert_eq!(
            serve_cmd(r#"{"id":4,"cmd":"ping"}"#).unwrap(),
            ServeCmd::Ping { id: 4 }
        );
        assert_eq!(
            serve_cmd(r#"{"id":5,"cmd":"quit"}"#).unwrap(),
            ServeCmd::Quit { id: 5 }
        );
    }

    #[test]
    fn serve_requires_an_id_on_every_request() {
        // Responses share stdout with unsolicited lines and a retried request
        // can answer late, so a request without an id could not be matched to
        // its answer. Refusing beats guessing.
        assert!(serve_cmd(r#"{"cmd":"read","index":1,"slot":1,"subslot":1,"len":4}"#).is_err());
        assert!(serve_cmd(r#"{"cmd":"ping"}"#).is_err());
    }

    /// The wire format, pinned byte for byte.
    ///
    /// One assertion per line shape, 30 of them, and it is the whole
    /// vocabulary: `no_json_is_assembled_outside_the_line_builders` proves
    /// nothing else emits, and `the_pinned_shapes_cover_every_builder` proves
    /// nothing here is missing. Written against the format-string
    /// implementation and deliberately never edited afterwards, so any later
    /// rewrite of the builders has to reproduce these bytes exactly rather
    /// than being blessed by a golden adjusted to fit it.
    ///
    /// Values are distinct per field on purpose: swapping two same-typed
    /// A factor of zero reads like "no watchdog", which is not what it would
    /// do: it would be sent to the device as a data hold time of zero cycles.
    /// Refusing it is the only honest answer, and the upper bound keeps a typo
    /// from turning the watchdog into minutes.
    #[test]
    fn a_watchdog_factor_outside_the_useful_range_is_refused() {
        assert_eq!(parse_watchdog_factor("6"), Ok(6));
        assert_eq!(parse_watchdog_factor("1024"), Ok(1024));
        assert!(parse_watchdog_factor("0").is_err());
        assert!(parse_watchdog_factor("1025").is_err());
        assert!(parse_watchdog_factor("six").is_err());
    }

    /// arguments inside a builder changes the output here.
    #[test]
    fn emitted_lines_are_pinned() {
        // Not an event line and not id-first: an answer about the binary
        // itself. Two of its three fields are stamped at build time, so the
        // pin substitutes them from the same source the builder reads — the
        // key order and the shape are still pinned byte for byte, which is
        // what a consumer parses.
        assert_eq!(
            proto_line(),
            format!(
                r#"{{"proto":{},"version":"{}","git":"{}"}}"#,
                SERVE_PROTO,
                env!("CARGO_PKG_VERSION"),
                env!("GIT_HASH")
            )
        );

        // Also an answer about the machine rather than an event. `detail` is
        // omitted unless the verdict carries one, so both shapes are pinned.
        assert_eq!(
            capture_line(&capture_check::Readiness::Ready, Some("en8")),
            r#"{"capture":"ready","iface":"en8"}"#
        );
        assert_eq!(
            capture_line(&capture_check::Readiness::NoPermission, None),
            r#"{"capture":"no_permission","iface":null}"#
        );
        assert_eq!(
            capture_line(
                &capture_check::Readiness::Unknown("odd".into()),
                Some("en8")
            ),
            r#"{"capture":"unknown","iface":"en8","detail":"odd"}"#
        );

        // One-shot DCP answers under --json. They carry `proto` because no
        // hello precedes them; every outcome shape is pinned.
        const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            result_line(DcpAction::SetName, &MAC, &SetAnswer::Done),
            r#"{"proto":11,"type":"result","action":"set_name","mac":"02:00:00:00:00:01","ok":true}"#
        );
        assert_eq!(
            result_line(
                DcpAction::SetIp,
                &MAC,
                &SetAnswer::Refused {
                    code: Some(5),
                    text: "Set not possible".into()
                }
            ),
            r#"{"proto":11,"type":"result","action":"set_ip","mac":"02:00:00:00:00:01","ok":false,"error":"refused","dcp_error":5,"detail":"Set not possible"}"#
        );
        assert_eq!(
            result_line(
                DcpAction::Reset,
                &MAC,
                &SetAnswer::Refused {
                    code: None,
                    text: "unsupported".into()
                }
            ),
            r#"{"proto":11,"type":"result","action":"reset","mac":"02:00:00:00:00:01","ok":false,"error":"refused","detail":"unsupported"}"#
        );
        assert_eq!(
            result_line(DcpAction::FactoryReset, &MAC, &SetAnswer::Done),
            r#"{"proto":11,"type":"result","action":"factory_reset","mac":"02:00:00:00:00:01","ok":true}"#
        );
        assert_eq!(
            result_line(DcpAction::Signal, &MAC, &SetAnswer::Timeout),
            r#"{"proto":11,"type":"result","action":"signal","mac":"02:00:00:00:00:01","ok":false,"error":"timeout"}"#
        );
        assert_eq!(
            devices_line("en8", &[]),
            r#"{"proto":11,"type":"devices","iface":"en8","devices":[]}"#
        );
        let device = dcp::DcpDevice {
            mac: MAC,
            name: "dev".into(),
            device_type: "io".into(),
            ip: [192, 168, 0, 2],
            netmask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            vendor_id: 0x002A,
            device_id: 0x0101,
            role: 0x01,
            ip_block_info: Some(0x0081),
        };
        assert_eq!(
            devices_line("en8", std::slice::from_ref(&device)),
            format!(
                r#"{{"proto":11,"type":"devices","iface":"en8","devices":[{{"mac":"02:00:00:00:00:01","name":"dev","device_type":"io","ip":"192.168.0.2","netmask":"255.255.255.0","gateway":"0.0.0.0","ip_block_info":129,"vendor_id":42,"vendor_name":"{}","device_id":257,"role":1}}]}}"#,
                profinet_rs::vendors::get_vendor_name(0x002A)
            )
        );
        // No IP block in the response: null, not the "not set" status 0.
        let line = devices_line(
            "en8",
            &[dcp::DcpDevice {
                ip_block_info: None,
                ..device
            }],
        );
        assert!(line.contains(r#""ip_block_info":null,"#), "{line}");

        // Answers to a request, all id-first.
        assert_eq!(bye_line(7), r#"{"id":7,"type":"bye"}"#);
        assert_eq!(
            pong_line(7, 1234),
            r#"{"id":7,"type":"pong","host_us":1234}"#
        );
        assert_eq!(
            data_line(7, 1234, 3, "a1b2c3"),
            r#"{"id":7,"type":"data","host_us":1234,"len":3,"hex":"a1b2c3"}"#
        );
        assert_eq!(ok_line(7, 1234), r#"{"id":7,"type":"ok","host_us":1234}"#);
        assert_eq!(
            read_error_line(7, 1234, "DE80B900", "wrong length"),
            r#"{"id":7,"type":"read_error","host_us":1234,"pnio":"DE80B900","msg":"wrong length"}"#
        );
        assert_eq!(
            transport_error_line(7, 1234, "no answer"),
            r#"{"id":7,"type":"transport_error","host_us":1234,"msg":"no answer"}"#
        );
        assert_eq!(
            refused_read_only_line(7),
            r#"{"id":7,"type":"refused","reason":"server is read-only"}"#
        );

        // Session framing.
        assert_eq!(
            hello_line("demo", true, 30, false, 6),
            format!(
                r#"{{"proto":11,"type":"hello","version":"{}","station":"demo","read_only":true,"gap_ms":30,"cyclic":false,"allow_mask":6}}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
        assert_eq!(stopped_exit_line(0), r#"{"type":"stopped","exit":0}"#);
        assert_eq!(
            stopped_stats_line(11, 12, 13),
            r#"{"type":"stopped","tx":11,"rx":12,"missed":13}"#
        );

        // Diagnostics.
        assert_eq!(
            error_read_line("uptime", "timeout"),
            r#"{"type":"error","read":"uptime","msg":"timeout"}"#
        );
        assert_eq!(error_msg_line("nope"), r#"{"type":"error","msg":"nope"}"#);
        assert_eq!(
            bad_command_line("no id", "{}"),
            r#"{"type":"error","msg":"bad command: no id","line":"{}"}"#
        );
        assert_eq!(
            warning_line("io_controller_mode", "displaced"),
            r#"{"type":"warning","code":"io_controller_mode","msg":"displaced"}"#
        );
        assert_eq!(
            ar_lost_line(1234, "cable"),
            r#"{"type":"ar_lost","host_us":1234,"msg":"cable"}"#
        );

        // Refusals that carry no id.
        assert_eq!(
            refused_setup_line("missing --i-am-on-the-bench"),
            r#"{"type":"refused","reason":"missing --i-am-on-the-bench"}"#
        );
        assert_eq!(
            refused_needs_cyclic_line("{\"cmd\":\"pulse\"}"),
            r#"{"type":"refused","reason":"control commands need --cyclic","line":"{\"cmd\":\"pulse\"}"}"#
        );
        assert_eq!(
            refused_cmd_line("pulse", 6, "a pulse is already running"),
            r#"{"type":"refused","cmd":"pulse","mask":6,"reason":"a pulse is already running"}"#
        );

        // The command layer.
        assert_eq!(
            ack_set_level_line(4, true, 6),
            r#"{"type":"ack","cmd":"set_level","mask":4,"on":true,"level":6}"#
        );
        assert_eq!(
            ack_pulse_line(2),
            r#"{"type":"ack","cmd":"pulse","mask":2,"pulse_ticks":3}"#
        );
        assert_eq!(ack_keepalive_line(), r#"{"type":"ack","cmd":"keepalive"}"#);
        assert_eq!(
            control_active_line(0, 6),
            r#"{"type":"control_active","output_byte":0,"allow_mask":6}"#
        );
        assert_eq!(
            output_line(4, false, "0004"),
            r#"{"type":"output","control_byte":4,"safe":false,"readback_hex":"0004"}"#
        );
        assert_eq!(
            deadman_line(),
            r#"{"type":"deadman","msg":"no command/keepalive while a level bit is held"}"#
        );

        // The cyclic tier.
        assert_eq!(
            current_output_line(2, "0000"),
            r#"{"type":"current_output","len":2,"hex":"0000"}"#
        );
        assert_eq!(
            cyclic_line(1, 2, 1234, 3, "aabbcc"),
            r#"{"type":"cyclic","slot":1,"subslot":2,"host_us":1234,"len":3,"hex":"aabbcc"}"#
        );
        assert_eq!(
            cyclic_started_line(16, 0x8001, 0x8002, 40, 1, 2),
            r#"{"type":"cyclic_started","cycle_ms":16,"input_frame_id":32769,"output_frame_id":32770,"input_len":40,"out_slot":1,"out_subslot":2}"#
        );
        assert_eq!(
            cyclic_state_line(1, "running", "fault"),
            r#"{"type":"cyclic_state","host_us":1,"from":"running","to":"fault"}"#
        );
        assert_eq!(
            status_line(1, 11, 12, 13, 14, 15, 4),
            r#"{"type":"status","host_us":1,"tx":11,"rx":12,"missed":13,"invalid":14,"max_rx_gap_us":15,"out_byte":4}"#
        );
        // Both directions of the provider status, since `good` is derived
        // rather than passed in.
        assert_eq!(
            input_status_line(1, 1, 2, 0x80),
            r#"{"type":"input_status","host_us":1,"slot":1,"subslot":2,"iops":128,"good":true}"#
        );
        assert_eq!(
            input_status_line(1, 1, 2, 0x00),
            r#"{"type":"input_status","host_us":1,"slot":1,"subslot":2,"iops":0,"good":false}"#
        );
        assert_eq!(
            device_alarm_line(1, 0x0001, "Diagnosis", true, 0, 1, 2, 3),
            r#"{"type":"device_alarm","host_us":1,"alarm_type":1,"name":"Diagnosis","high_priority":true,"api":0,"slot":1,"subslot":2,"seq":3}"#
        );

        // Shutdown.
        assert_eq!(
            safe_shutdown_line("quit", true, "0000"),
            r#"{"type":"safe_shutdown","reason":"quit","verified_safe":true,"readback_hex":"0000"}"#
        );
        assert_eq!(
            alarm_line("signal", "0004"),
            r#"{"type":"alarm","reason":"safe output NOT verified","shutdown_reason":"signal","readback_hex":"0004"}"#
        );
    }

    /// Where the pinned region ends. Named so the test that depends on it
    /// fails loudly if this comment is reworded.
    const END_OF_PIN_TEST: &str = "\n    /// Where the pinned region ends.";

    /// Does `haystack` call `name` as a whole identifier? A bare substring
    /// search matches a longer builder name ending in the same word.
    fn calls_by_name(haystack: &str, name: &str) -> bool {
        let needle = format!("{name}(");
        haystack.match_indices(&needle).any(|(i, _)| {
            i == 0
                || !haystack[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    }

    /// Collect the line builders straight from the source: a function whose
    /// name ends in `_line` and that returns a `String`. The naming rule is
    /// what makes the two tests below decidable without a hand-kept list that
    /// could go stale.
    fn line_builders(production: &str) -> Vec<&str> {
        production
            .split("\nfn ")
            .skip(1)
            .filter_map(|f| {
                let (signature, _) = f.split_once('{')?;
                let name = signature.split('(').next()?;
                // The signature may span several lines, so split at the brace
                // rather than at the newline.
                (name.ends_with("_line") && signature.contains("-> String")).then_some(name)
            })
            .collect()
    }

    fn production_source() -> &'static str {
        let src = include_str!("profinet.rs");
        &src[..src.find("\n#[cfg(test)]").expect("test module")]
    }

    /// The rule the vocabulary rests on: JSON is assembled in the line
    /// builders and nowhere else.
    ///
    /// Without this, the pinned shapes above prove only that the builders are
    /// right — an emit site that keeps building its own line, or a new one
    /// added later, would pass every assertion while emitting something no
    /// test has ever seen. Checking the source is the only way to check a
    /// negative like this.
    ///
    /// Three ways to build a line are looked for: an escaped literal
    /// (`\"type\"`), a raw one (`r#"{"type":…`), and reaching for the
    /// serialiser directly (`json!`, `serde_json::to_string`). Comments are
    /// stripped first, because the builders' own documentation quotes the wire
    /// format. What is left uncovered is a literal split across pieces so no
    /// single one spells a key — text matching cannot see that, and it is not
    /// something anybody does by accident.
    #[test]
    fn no_json_is_assembled_outside_the_line_builders() {
        let production = production_source();
        let builders = line_builders(production);
        assert!(
            builders.len() > 20,
            "the builder scan found almost nothing, so this test would pass vacuously: {builders:?}"
        );

        let mut current = "";
        let mut offenders = Vec::new();
        for (n, line) in production.lines().enumerate() {
            if let Some(rest) = line.strip_prefix("fn ") {
                // Split on `<` too, so a generic function is recognised by its
                // bare name.
                current = rest.split(['(', '<']).next().unwrap_or("");
            }
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let assembles_json = code.contains("\\\"type\\\"")
                || code.contains("\\\"proto\\\"")
                || code.contains("{\"type\"")
                || code.contains("json!(");
            // `serde_json::to_string` belongs to `json_line` alone; anywhere
            // else it is a line being serialised outside the vocabulary.
            let serialises = code.contains("serde_json::to_string") && current != "json_line";
            if (assembles_json || serialises) && !builders.contains(&current) {
                offenders.push(format!("{}: {} (in {current})", n + 1, code));
            }
        }
        assert!(
            offenders.is_empty(),
            "JSON assembled outside a line builder:\n{}",
            offenders.join("\n")
        );
    }

    /// Every builder is pinned. Guards the other direction: a builder added
    /// without a pinned shape would otherwise never be checked against the
    /// wire format at all.
    #[test]
    fn the_pinned_shapes_cover_every_builder() {
        let src = include_str!("profinet.rs");
        let pinned = {
            let start = src.find("fn emitted_lines_are_pinned").expect("pin test");
            let rest = &src[start..];
            // `expect`, not `unwrap_or(rest.len())`: rewording the marker must
            // fail loudly. Falling back to the end of the file would silently
            // stretch the region over the hostile-content test, which calls
            // nearly every builder, and this check would pass forever.
            let end = rest
                .find(END_OF_PIN_TEST)
                .expect("the pin test's end marker moved, so the region is wrong");
            &rest[..end]
        };
        let missing: Vec<&str> = line_builders(production_source())
            .into_iter()
            // A plain `contains("{name}(")` would let a new builder named
            // `cmd_line` ride on the pinned `refused_cmd_line(`, so require
            // that the match does not continue an identifier to the left.
            .filter(|name| !calls_by_name(pinned, name))
            .collect();
        assert!(
            missing.is_empty(),
            "builders with no pinned shape: {missing:?}"
        );
    }

    /// The one thing the port to `serde` did change, pinned so it is a
    /// documented fact rather than a surprise.
    ///
    /// The hand-written escaper wrote every control character below 0x20
    /// except `\n` as `\u00xx`. `serde_json` uses the short forms for four of
    /// them. Both are valid JSON for the same string, so no parser can tell —
    /// only a consumer comparing raw bytes or matching a regex against a line
    /// could, which is why it is stated here instead of buried in a commit
    /// message. Everything else escapes identically: quote, backslash, `\n`,
    /// the remaining control characters, and anything non-ASCII.
    #[test]
    fn control_characters_use_the_short_escapes() {
        let raw = "a\u{8}b\u{9}c\u{c}d\u{d}e";
        assert_eq!(
            error_msg_line(raw),
            r#"{"type":"error","msg":"a\bb\tc\fd\re"}"#
        );

        // The four that changed form still decode to exactly what went in.
        let line = error_msg_line(raw);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["msg"].as_str(), Some(raw));

        // The ones that did not change: quote, backslash, newline, and a
        // control character that has no short form.
        assert_eq!(
            error_msg_line("q\"b\\x\u{a}c\u{1}"),
            r#"{"type":"error","msg":"q\"b\\x\nc\u0001"}"#
        );
    }

    /// Every string that goes into an emitted line has to survive being
    /// hostile.
    ///
    /// This used to be the check on a hand-written escaper that each emit site
    /// had to remember to call. It is kept now that `serde` escapes
    /// structurally, because the property is what matters and not the
    /// mechanism: a future field holding device text must still produce a line
    /// the consumer can parse. A `#[serde(skip_serializing)]`, a raw-string
    /// shortcut or a hand-built `String` field would break it again.
    #[test]
    fn every_emitted_string_survives_hostile_content() {
        let nasty = "he said \"stop\"\n\tand \\ left\u{1}";
        // Every builder that carries text this process did not author: device
        // messages, PNIO status words, the station name off the command line,
        // an echoed input line. Calling the builders rather than restating
        // their format strings is deliberate — a hand-copied literal here
        // would drift away from the real one without any test noticing.
        for (label, line) in [
            ("error_read", error_read_line(nasty, nasty)),
            ("error_msg", error_msg_line(nasty)),
            ("bad_command", bad_command_line(nasty, nasty)),
            ("warning", warning_line(nasty, nasty)),
            ("hello", hello_line(nasty, true, 30, false, 6)),
            ("read_error", read_error_line(1, 2, nasty, nasty)),
            ("transport_error", transport_error_line(1, 2, nasty)),
            ("refused_setup", refused_setup_line(nasty)),
            ("refused_needs_cyclic", refused_needs_cyclic_line(nasty)),
            ("refused_cmd", refused_cmd_line(nasty, 6, nasty)),
            ("ar_lost", ar_lost_line(2, nasty)),
            ("data", data_line(1, 2, 3, nasty)),
            ("cyclic", cyclic_line(1, 2, 3, 4, nasty)),
            ("current_output", current_output_line(2, nasty)),
            ("output", output_line(4, false, nasty)),
            ("safe_shutdown", safe_shutdown_line(nasty, true, nasty)),
            ("alarm", alarm_line(nasty, nasty)),
            (
                "device_alarm",
                device_alarm_line(1, 1, nasty, false, 0, 1, 2, 3),
            ),
            (
                "result",
                result_line(
                    DcpAction::SetName,
                    &[0; 6],
                    &SetAnswer::Refused {
                        code: None,
                        text: nasty.into(),
                    },
                ),
            ),
            (
                "devices",
                devices_line(
                    nasty,
                    &[dcp::DcpDevice {
                        name: nasty.into(),
                        device_type: nasty.into(),
                        ..Default::default()
                    }],
                ),
            ),
        ] {
            // The consumer parses these with serde_json, so valid JSON is the
            // contract, not merely "looks about right".
            let v: serde_json::Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("{label} is not valid JSON: {e}\n{line}"));
            assert!(v.get("type").is_some(), "{label} lost its type field");
        }

        // And the escaping round-trips: what goes in comes back out.
        let v: serde_json::Value = serde_json::from_str(&alarm_line(nasty, "00ff")).unwrap();
        assert_eq!(v["shutdown_reason"].as_str(), Some(nasty));
        assert_eq!(v["readback_hex"].as_str(), Some("00ff"));
    }

    #[test]
    fn serve_routes_the_two_vocabularies_apart() {
        // Control commands never carried an id and must not start needing one.
        assert_eq!(
            parse_serve_line(r#"{"cmd":"set_level","mask":1,"on":true}"#).unwrap(),
            ServeLine::Control(ControlCmd::SetLevel { mask: 1, on: true })
        );
        assert_eq!(
            parse_serve_line(r#"{"cmd":"pulse","mask":"0x02"}"#).unwrap(),
            ServeLine::Control(ControlCmd::Pulse { mask: 2 })
        );
        assert_eq!(
            parse_serve_line(r#"{"cmd":"keepalive"}"#).unwrap(),
            ServeLine::Control(ControlCmd::Keepalive)
        );
        // RPC requests keep their mandatory id.
        assert_eq!(
            parse_serve_line(r#"{"id":7,"cmd":"ping"}"#).unwrap(),
            ServeLine::Rpc(ServeCmd::Ping { id: 7 })
        );
        assert!(
            parse_serve_line(r#"{"cmd":"read","index":1,"slot":1,"subslot":1,"len":4}"#).is_err()
        );
    }

    #[test]
    fn serve_quit_belongs_to_whichever_vocabulary_sent_it() {
        // `quit` exists in both. Only the id-carrying form owes a `bye` that
        // carries it back, so routing has to split on the id, not the verb.
        assert_eq!(
            parse_serve_line(r#"{"id":9,"cmd":"quit"}"#).unwrap(),
            ServeLine::Rpc(ServeCmd::Quit { id: 9 })
        );
        assert_eq!(
            parse_serve_line(r#"{"cmd":"quit"}"#).unwrap(),
            ServeLine::Control(ControlCmd::Quit)
        );
    }

    #[test]
    fn edge_pulse_counts_elapsed_periods_not_loop_passes() {
        // A blocking acyclic read stalls the command loop, but the controller
        // keeps sending the last written byte every cycle: the bit is on the
        // wire for that whole time. Advancing by the elapsed period count is
        // what keeps a pulse the length it was asked to be.
        let mut p = EdgePulse::default();
        p.trigger().unwrap();
        p.tick(PULSE_TICKS);
        assert!(
            !p.active(),
            "the pulse ends after its ticks, however few loop passes"
        );
        assert!(p.trigger().is_err(), "cooldown still owed");
        p.tick(PULSE_COOLDOWN_TICKS);
        p.trigger().unwrap();

        // A single huge jump must not consume the next pulse's cooldown or
        // wrap the counters.
        let mut q = EdgePulse::default();
        q.trigger().unwrap();
        q.tick(u32::MAX);
        assert!(!q.active());
        q.trigger().expect("cooldown elapsed within the same jump");
        assert!(q.active());
    }

    #[test]
    fn serve_rejects_incomplete_and_malformed_requests() {
        assert!(serve_cmd(r#"{"id":1,"cmd":"read","index":1,"slot":1,"subslot":1}"#).is_err());
        assert!(serve_cmd(r#"{"id":1,"cmd":"write","index":1,"slot":1,"subslot":1}"#).is_err());
        // An index outside u16 is not a valid record index.
        assert!(
            serve_cmd(r#"{"id":1,"cmd":"read","index":70000,"slot":1,"subslot":1,"len":4}"#)
                .is_err()
        );
        assert!(serve_cmd(r#"{"id":1,"cmd":"open_sesame"}"#).is_err());
        assert!(serve_cmd("not json").is_err());
    }

    #[test]
    fn a_device_saying_no_is_not_a_lost_connection() {
        // The caller probes lengths and indices on purpose, so a PNIO status
        // is a normal negative answer; anything else means the AR is gone and
        // every later request is meaningless.
        let refused = "read failed: PNIO error status 0xDE80B900 (...)";
        assert!(!is_transport_failure(refused));
        assert_eq!(pnio_status_of(refused).as_deref(), Some("DE80B900"));

        for dead in [
            "No response from device",
            "send failed: Broken pipe",
            "recv timed out",
        ] {
            assert!(is_transport_failure(dead), "{dead} should read as fatal");
            assert_eq!(pnio_status_of(dead), None);
        }
    }

    #[test]
    fn pnio_status_is_passed_through_verbatim() {
        // Count discovery pivots on the exact code, so no normalising.
        for code in ["DE80B900", "DE80B000", "DE80C200"] {
            let msg = format!("read failed: PNIO error status 0x{code} (whatever)");
            assert_eq!(pnio_status_of(&msg).as_deref(), Some(code));
        }
        // A truncated code is not a code.
        assert_eq!(pnio_status_of("PNIO error status 0xDE80"), None);
    }

    #[test]
    fn serve_pacing_waits_only_when_it_must() {
        let gap = Duration::from_millis(40);
        // First request after a long idle goes straight out.
        let mut last = Instant::now() - Duration::from_millis(500);
        let t0 = Instant::now();
        serve_pace(&mut last, gap);
        assert!(t0.elapsed() < Duration::from_millis(20));
        // The next one waits out the remainder of the gap.
        let t1 = Instant::now();
        serve_pace(&mut last, gap);
        assert!(t1.elapsed() >= Duration::from_millis(30), "did not pace");
    }

    #[test]
    fn hex_with_multi_byte_characters_is_an_error() {
        for bad in ["a\u{20ac}", "\u{e4}", "0x\u{1f600}"] {
            assert!(parse_hex(bad).is_err(), "{bad:?}");
        }
    }

    /// A writer whose first write blocks until the test drops the sender.
    struct StuckPipe(mpsc::Receiver<()>);

    impl std::io::Write for StuckPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let _ = self.0.recv();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_caller_that_stops_reading_blocks_no_line_and_is_noticed() {
        let queue: &'static OutputQueue = Box::leak(Box::default());
        let (release, stuck) = mpsc::channel();
        thread::spawn(move || queue.drain(StuckPipe(stuck)));
        // From here on the writer is stuck, so the counts below are exact.
        queue.push("first".to_string());
        while queue.lock().writing.is_none() {
            thread::yield_now();
        }

        // Cycle-rate lines alone never count as a stall, they are dropped.
        for _ in 0..OUTPUT_STALL_LIMIT * 2 {
            queue.push_stream(|| "sample".to_string());
        }
        assert!(!queue.stalled());
        assert_eq!(queue.lock().lines.len(), OUTPUT_STREAM_LIMIT);
        assert!(!queue.flush(Duration::from_millis(20)));

        for _ in 0..OUTPUT_HARD_LIMIT * 2 {
            queue.push("answer".to_string());
        }
        assert!(queue.stalled());
        assert_eq!(queue.lock().lines.len(), OUTPUT_HARD_LIMIT);

        // The drop is announced once, ahead of the line that follows it.
        let warnings = |q: &OutputQueue| {
            let state = q.lock();
            state
                .lines
                .iter()
                .filter(|l| l.contains("output_dropped"))
                .count()
        };
        assert_eq!(warnings(queue), 1);
        drop(release);
        assert!(queue.flush(Duration::from_secs(10)));
    }

    #[test]
    fn a_line_stuck_in_the_pipe_counts_as_a_stall_after_a_while() {
        let queue = OutputQueue::default();
        queue.lock().writing = Some(Instant::now());
        assert!(!queue.stalled());
        queue.lock().writing = Instant::now().checked_sub(OUTPUT_STALL_TIMEOUT);
        assert!(queue.stalled());
    }

    #[test]
    fn a_closed_pipe_is_noticed_with_the_first_line() {
        struct ClosedPipe;
        impl std::io::Write for ClosedPipe {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let queue: &'static OutputQueue = Box::leak(Box::default());
        thread::spawn(move || queue.drain(ClosedPipe));
        queue.push("answer".to_string());
        assert!(queue.flush(Duration::from_secs(10)));
        assert!(queue.stalled());
    }

    #[test]
    fn safe_shutdown_commands_the_safe_image_before_every_readback() {
        // A refusal is worth asking again within a round, silence is not.
        for (answer, round) in [
            ("PNIO error status 0xDE80C200", "drrr"),
            ("No response from device", "dr"),
        ] {
            let calls = std::cell::RefCell::new(String::new());
            let (verified, _) = drive_and_verify_safe_output(
                || {
                    calls.borrow_mut().push('d');
                    Ok(())
                },
                || {
                    calls.borrow_mut().push('r');
                    Err(answer.to_string())
                },
                4,
                |_| {},
            );
            assert!(!verified);
            assert_eq!(calls.into_inner(), round.repeat(3));
        }
    }

    #[test]
    fn the_api_of_a_submodule_is_the_one_the_device_reported() {
        let slot = DeviceSlot {
            slot: 1,
            subslot: 2,
            module_ident: 1,
            submodule_ident: 1,
            api: 0x3A00,
        };
        assert_eq!(api_of(std::slice::from_ref(&slot), 1, 2), 0x3A00);
        assert_eq!(api_of(&[slot], 1, 1), 0);
    }
}
