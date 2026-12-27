//! Byte-exact Connect request PDU building, ported from
//! `profinet-py/profinet/rpc.py` (`RPCCon.connect` and its block builders
//! `_build_iocr_block`, `_build_alarm_cr_block`,
//! `_build_expected_submodule_block`), `protocol.py` (PNARBlockRequest,
//! PNIOCRBlockReqHeader, PNAlarmCRBlockReq) and `blocks.py`
//! (ExpectedSubmoduleBlockReq).
//!
//! This module only builds request bytes; the UDP transport and connect
//! response parsing live in a later module. Blocks are concatenated directly
//! without inter-block padding, exactly as `connect()` assembles the NRD
//! payload (the parser advances by 4 + block_length).

use crate::gsdml::IoSlot;
use crate::rpc;

/// AR types (PNARBlockRequest.ar_type in `connect()`).
pub const AR_TYPE_IOCAR_SINGLE: u16 = 0x0001; // IO Controller AR, cyclic IO
pub const AR_TYPE_IOSAR: u16 = 0x0006; // IO Supervisor AR / DeviceAccess

/// ARProperties as `connect()` selects them: State=Active(1) +
/// PrmServer=CM_Initiator(bit 4), plus DeviceAccess(bit 8) without IOCRs.
pub const AR_PROPERTIES_IOCAR: u32 = 0x0000_0011;
pub const AR_PROPERTIES_DEVICE_ACCESS: u32 = 0x0000_0111;
/// ARProperties bit 27, RejectDCPsetRequests (IEC 61158-6-10): while the AR
/// exists the device refuses every DCP Set except ControlOption Signal.
/// Only a device that declares support for it accepts an AR with the bit.
pub const AR_PROPERTY_REJECT_DCP_SET: u32 = 0x0800_0000;

/// CMInitiatorObjectUUID: `RPCCon.local_object_uuid`, the fixed local object
/// UUID OBJECT_UUID_PREFIX ++ 00 01 76 54 32 10.
pub const CM_INITIATOR_OBJECT_UUID: [u8; 16] = [
    0xDE, 0xA0, 0x00, 0x00, 0x6C, 0x97, 0x11, 0xD1, 0x82, 0x71, 0x00, 0x01, 0x76, 0x54, 0x32, 0x10,
];

/// AlarmCRBlockReq defaults (PNAlarmCRBlockReq statics).
pub const DEFAULT_RTA_TIMEOUT_FACTOR: u16 = 1;
pub const DEFAULT_RTA_RETRIES: u16 = 3;
pub const DEFAULT_MAX_ALARM_DATA_LENGTH: u16 = 200;
pub const DEFAULT_TAG_HEADER_HIGH: u16 = 0xC000;
pub const DEFAULT_TAG_HEADER_LOW: u16 = 0xA000;

/// Configuration for IOCR setup (IOCRSetup): slot list plus timing factors
/// consumed by [`iocr_block_req`] and [`expected_submodule_blocks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocrSetup {
    /// IO slots to include in cyclic exchange.
    pub io_slots: Vec<IoSlot>,
    /// Base clock multiplier (32 = 1ms base clock).
    pub send_clock_factor: u16,
    /// Cycle time = send_clock_factor * reduction_ratio * 31.25us.
    pub reduction_ratio: u16,
    /// Watchdog timeout = watchdog_factor * cycle_time.
    pub watchdog_factor: u16,
    /// Data hold time = data_hold_factor * cycle_time.
    pub data_hold_factor: u16,
}

/// The slot list an AR is built from, under the caller's policy for submodules
/// that carry neither input nor output data. `exclude` false keeps the list as
/// it is, which is the default everywhere.
///
/// Keeping the topology whole is the default because a submodule without
/// process data still belongs to the configuration: it is
/// declared in the ExpectedSubmodule block as NO_IO, and it takes part in the
/// cyclic exchange as an input of length 0: its IOPS byte in the Input CR and
/// its IOCS byte in the Output CR. That is what the spec describes and what
/// a device that follows it expects to be told.
///
/// Some devices refuse the Connect when such a submodule is in the AR. For
/// those, and only for those, this removes them from every block built from
/// the list: the ExpectedSubmodule block no longer declares them, and neither
/// IOCR reserves a status byte for them. Applying it changes what the device is
/// told about its own configuration, so it stays a deliberate choice by the
/// caller rather than something inferred from a failed Connect.
///
/// Call this once, on the list that then feeds both the Connect blocks and the
/// runtime IOCR layout: the two must describe the same frame, and filtering
/// only one of them silently shifts every frame offset behind the dropped
/// submodule, so the process image would decode against the wrong bytes.
pub fn apply_zero_io_exclusion(slots: Vec<IoSlot>, exclude: bool) -> Vec<IoSlot> {
    if !exclude {
        return slots;
    }
    slots
        .into_iter()
        .filter(|s| s.input_length > 0 || s.output_length > 0)
        .collect()
}

/// The slot list with slot 0, the device access point, declared under the
/// ModuleIdentNumber `dap_ident` instead of the one it was built with. `None`
/// keeps the list as it is, which is the default everywhere.
///
/// A device can offer more than one DAP and take whichever the Connect names
/// for slot 0. The slot list built from a device's RealIdentificationData
/// names the DAP it is running with; this lets the caller name another one in
/// the ExpectedSubmodule block. Only the module ident changes: the submodules
/// of slot 0, their idents and their data lengths stay as built; a device
/// whose other DAP has different submodules can report them in the
/// ModuleDiffBlock of its Connect response.
///
/// Like [`apply_zero_io_exclusion`], call this once on the list that feeds
/// the Connect blocks, after that exclusion. A list without slot 0, which
/// the exclusion makes of a DAP whose submodules carry no IO data, is an
/// error: the ident would go nowhere and the Connect declare no DAP at all.
pub fn apply_dap_ident(slots: Vec<IoSlot>, dap_ident: Option<u32>) -> Result<Vec<IoSlot>, String> {
    let Some(ident) = dap_ident else {
        return Ok(slots);
    };
    if !slots.iter().any(|s| s.slot == 0) {
        return Err(format!(
            "DAP module ident 0x{ident:08X} has no slot 0 to go to: the slot list \
             declares no submodule there"
        ));
    }
    Ok(slots
        .into_iter()
        .map(|s| match s.slot {
            0 => IoSlot {
                module_ident: ident,
                ..s
            },
            _ => s,
        })
        .collect())
}

/// PNBlockHeader: block_type ++ block_length ++ version 1.0.
fn block_header(out: &mut Vec<u8>, block_type: u16, block_length: u16) {
    out.extend_from_slice(&block_type.to_be_bytes());
    out.extend_from_slice(&block_length.to_be_bytes());
    out.push(0x01); // version high
    out.push(0x00); // version low
}

// The argument list mirrors the wire fields one-to-one, so the count is
// inherent to the record layout rather than an API-design smell.
#[allow(clippy::too_many_arguments)]
/// ARBlockReq (0x0101) exactly as `connect()` builds it inline via
/// PNARBlockRequest, with the station name parameterized (the reference
/// hardcodes "tp"; block_length generalizes its `fmt_size - 2` to
/// 54 + name length, identical for a 2-byte name). Timeout factor (100) and
/// UDP RT port (0x8892) are the fixed values connect() always sends;
/// CMInitiatorObjectUUID is the fixed local object UUID.
pub fn ar_block_req(
    ar_type: u16,
    ar_uuid: &[u8; 16],
    session_key: u16,
    cm_mac: &[u8; 6],
    ar_properties: u32,
    cm_station_name: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(58 + cm_station_name.len());
    block_header(&mut out, 0x0101, (54 + cm_station_name.len()) as u16);
    out.extend_from_slice(&ar_type.to_be_bytes());
    out.extend_from_slice(ar_uuid);
    out.extend_from_slice(&session_key.to_be_bytes());
    out.extend_from_slice(cm_mac); // CMInitiatorMacAdd
    out.extend_from_slice(&CM_INITIATOR_OBJECT_UUID);
    out.extend_from_slice(&ar_properties.to_be_bytes());
    out.extend_from_slice(&100u16.to_be_bytes()); // CMInitiatorActivityTimeoutFactor
    out.extend_from_slice(&0x8892u16.to_be_bytes()); // InitiatorUDPRTPort
    out.extend_from_slice(&(cm_station_name.len() as u16).to_be_bytes());
    out.extend_from_slice(cm_station_name);
    out
}

const IOCR_API_OBJECT_LEN: usize = 6;

/// IOCRAPIObject: slot ++ subslot ++ frame_offset ([`IOCR_API_OBJECT_LEN`]).
fn iocr_api_object(out: &mut Vec<u8>, slot: u16, subslot: u16, frame_offset: u16) {
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(&subslot.to_be_bytes());
    out.extend_from_slice(&frame_offset.to_be_bytes());
}

/// Whether a submodule has an IODataObject in the Input CR: every submodule
/// with input data, and every submodule without any IO data (NO_IO), which
/// IEC 61158-6-10 treats as an input submodule of data length 0 for the
/// placement of its IOPS and IOCS.
pub(crate) fn in_input_cr(slot: &IoSlot) -> bool {
    slot.input_length > 0 || slot.output_length == 0
}

/// Whether a submodule has an IODataObject in the Output CR: every submodule
/// with output data.
pub(crate) fn in_output_cr(slot: &IoSlot) -> bool {
    slot.output_length > 0
}

/// IOCRBlockReq (0x0102): fixed 46-byte header plus one sub-block per API
/// listing an IODataObject per submodule that provides data in this IOCR's
/// direction, then an IOCS entry per submodule that provides data in the
/// other direction. A submodule without IO data counts as an input submodule
/// of length 0: IODataObject (just its IOPS) in the Input CR, IOCS in the
/// Output CR. Frame offsets accumulate data length + 1 IOPS byte per data
/// object and 1 byte per IOCS. `iocr_type` is 1=Input (the controller proposes
/// frame_id 0xC000+ref, in the RTC1 range) or 2=Output (the controller sends
/// 0xFFFF and the device assigns the frame ID, returning it in the
/// IOCRBlockRes of the Connect response).
pub fn iocr_block_req(iocr_type: u16, iocr_reference: u16, setup: &IocrSetup) -> Vec<u8> {
    type Side = fn(&IoSlot) -> bool;
    let (provides, consumes): (Side, Side) = if iocr_type == 1 {
        (in_input_cr, in_output_cr)
    } else {
        (in_output_cr, in_input_cr)
    };

    // Per API in first-seen order: its IODataObjects and its IOCS entries.
    // The frame offsets run on across the APIs, all data objects first.
    let mut apis: Vec<(u32, Vec<u8>, Vec<u8>)> = distinct(setup.io_slots.iter().map(|s| s.api))
        .into_iter()
        .map(|api| (api, Vec::new(), Vec::new()))
        .collect();
    if apis.is_empty() {
        apis.push((0, Vec::new(), Vec::new()));
    }
    let mut frame_offset: usize = 0;
    for (is_iocs, listed) in [(false, provides), (true, consumes)] {
        for slot in setup.io_slots.iter().filter(|s| listed(s)) {
            let (_, objects, iocs) = apis
                .iter_mut()
                .find(|(api, ..)| *api == slot.api)
                .expect("every slot's API was collected above");
            let list = if is_iocs { iocs } else { objects };
            iocr_api_object(list, slot.slot, slot.subslot, frame_offset as u16);
            frame_offset += match (is_iocs, iocr_type) {
                (true, _) => 1,                      // one status byte
                (false, 1) => slot.input_length + 1, // data + IOPS
                (false, _) => slot.output_length + 1,
            };
        }
    }

    // Pad to minimum 40 bytes.
    let data_length = frame_offset.max(40) as u16;

    // IOCRAPI: API(4) ++ nbr_io_data(2) ++ io_data[] ++ nbr_iocs(2) ++ iocs[].
    let api_block_len: usize = apis
        .iter()
        .map(|(_, objects, iocs)| 4 + 2 + objects.len() + 2 + iocs.len())
        .sum();
    let frame_id = if iocr_type == 1 {
        // Input CR: the controller proposes a frame ID in the RTC1 range.
        0xC000 + iocr_reference
    } else {
        // Output CR: 0xFFFF asks the device to assign it, which it returns in
        // the IOCRBlockRes. Proposing one here is not the controller's call.
        0xFFFF
    };

    let mut out = Vec::with_capacity(46 + api_block_len);
    block_header(&mut out, 0x0102, (46 + api_block_len - 4) as u16);
    out.extend_from_slice(&iocr_type.to_be_bytes());
    out.extend_from_slice(&iocr_reference.to_be_bytes());
    out.extend_from_slice(&0x8892u16.to_be_bytes()); // LT (PROFINET EtherType)
    out.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // IOCRProperties: RT_CLASS_1
    out.extend_from_slice(&data_length.to_be_bytes());
    out.extend_from_slice(&frame_id.to_be_bytes());
    out.extend_from_slice(&setup.send_clock_factor.to_be_bytes());
    out.extend_from_slice(&setup.reduction_ratio.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // phase (1-based)
    out.extend_from_slice(&0u16.to_be_bytes()); // sequence
    out.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes()); // frame_send_offset
    out.extend_from_slice(&setup.watchdog_factor.to_be_bytes());
    out.extend_from_slice(&setup.data_hold_factor.to_be_bytes());
    out.extend_from_slice(&0xC000u16.to_be_bytes()); // IOCRTagHeader
    out.extend_from_slice(&[0u8; 6]); // IOCRMulticastMAC
    out.extend_from_slice(&(apis.len() as u16).to_be_bytes()); // NumberOfAPIs
    for (api, objects, iocs) in &apis {
        out.extend_from_slice(&api.to_be_bytes());
        for list in [objects, iocs] {
            let count = (list.len() / IOCR_API_OBJECT_LEN) as u16;
            out.extend_from_slice(&count.to_be_bytes());
            out.extend_from_slice(list);
        }
    }
    out
}

/// The controller's LocalAlarmReference in the AlarmCRBlockReq of a Connect
/// built by [`build_connect_request`]; alarms from the device carry it as
/// their destination endpoint.
pub const CONTROLLER_ALARM_REF: u16 = 1;

/// AlarmCRBlockReq (0x0103) as `_build_alarm_cr_block`: 26 fixed bytes.
/// `transport` 0=Layer2 (LT 0x8892) / 1=UDP (LT 0x0800), `priority` 0=low /
/// 1=high; AlarmCRProperties packs them as (transport << 1) | priority.
pub fn alarm_cr_block(local_alarm_reference: u16, transport: u16, priority: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    block_header(&mut out, 0x0103, 22);
    out.extend_from_slice(&0x0001u16.to_be_bytes()); // AlarmCRType: standard
    let lt: u16 = if transport == 0 { 0x8892 } else { 0x0800 };
    out.extend_from_slice(&lt.to_be_bytes());
    out.extend_from_slice(&(((transport as u32) << 1) | priority as u32).to_be_bytes());
    out.extend_from_slice(&DEFAULT_RTA_TIMEOUT_FACTOR.to_be_bytes());
    out.extend_from_slice(&DEFAULT_RTA_RETRIES.to_be_bytes());
    out.extend_from_slice(&local_alarm_reference.to_be_bytes());
    out.extend_from_slice(&DEFAULT_MAX_ALARM_DATA_LENGTH.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TAG_HEADER_HIGH.to_be_bytes());
    out.extend_from_slice(&DEFAULT_TAG_HEADER_LOW.to_be_bytes());
    out
}

/// ExpectedSubmoduleBlockReq (0x0104), one block per slot. The submodules are
/// grouped per slot and API in first-seen order, the entry's module ident
/// taken from the first submodule; SubmoduleProperties is the type derived
/// from the IO lengths (0=NO_IO, 1=INPUT, 2=OUTPUT, 3=INPUT_OUTPUT) and the
/// data-description count is implied by it (NO_IO gets one Input description
/// with length 0, INPUT_OUTPUT gets Input then Output).
///
/// An ExpectedSubmoduleBlockReq describes a single slot: its API entries all
/// carry the same SlotNumber. The Python original puts every slot into one
/// block as separate API entries; devices that check the
/// SlotNumber within the block reject that connect. Here each slot gets its
/// own block, with one API entry per API that has a submodule in it.
pub fn expected_submodule_blocks(setup: &IocrSetup) -> Vec<u8> {
    let mut out = Vec::new();
    for slot in distinct(setup.io_slots.iter().map(|s| s.slot)) {
        let in_slot = || setup.io_slots.iter().filter(move |s| s.slot == slot);
        let apis = distinct(in_slot().map(|s| s.api));
        // Body: NumberOfAPIs, then per API: api ++ slot ++ module_ident ++
        // module_properties(0) ++ num_submodules ++ submodules.
        let mut body = (apis.len() as u16).to_be_bytes().to_vec();
        for api in apis {
            let submodules: Vec<&IoSlot> = in_slot().filter(|s| s.api == api).collect();
            body.extend_from_slice(&api.to_be_bytes());
            body.extend_from_slice(&slot.to_be_bytes());
            body.extend_from_slice(&submodules[0].module_ident.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // ModuleProperties
            body.extend_from_slice(&(submodules.len() as u16).to_be_bytes());
            for submodule in submodules {
                expected_submodule(&mut body, submodule);
            }
        }
        block_header(&mut out, 0x0104, (body.len() + 2) as u16);
        out.extend_from_slice(&body);
    }
    out
}

/// The distinct values of `items`, in first-seen order.
fn distinct<T: PartialEq>(items: impl Iterator<Item = T>) -> Vec<T> {
    let mut seen = Vec::new();
    for item in items {
        if !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

/// ExpectedSubmodule: subslot ++ submodule_ident ++ properties, then the data
/// descriptions (type, data_length, length_iocs, length_iops).
fn expected_submodule(out: &mut Vec<u8>, slot: &IoSlot) {
    let submodule_type: u16 = match (slot.input_length > 0, slot.output_length > 0) {
        (true, true) => 3,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 0,
    };
    out.extend_from_slice(&slot.subslot.to_be_bytes());
    out.extend_from_slice(&slot.submodule_ident.to_be_bytes());
    out.extend_from_slice(&submodule_type.to_be_bytes());
    let mut dds: Vec<(u16, u16)> = Vec::new(); // (data_description, length)
    if submodule_type != 2 {
        dds.push((1, slot.input_length as u16)); // Input (0 for NO_IO)
    }
    if submodule_type >= 2 {
        dds.push((2, slot.output_length as u16)); // Output
    }
    for (dd, len) in dds {
        out.extend_from_slice(&dd.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.push(1); // length_iocs
        out.push(1); // length_iops
    }
}

/// [`expected_submodule_blocks`] under its former name. The bytes are the
/// new ones, one block per slot, not the single block the name suggests.
#[deprecated(note = "renamed to `expected_submodule_blocks`: one block per slot")]
pub fn expected_submodule_block(setup: &IocrSetup) -> Vec<u8> {
    expected_submodule_blocks(setup)
}

// The argument list mirrors the wire fields one-to-one, so the count is
// inherent to the record layout rather than an API-design smell.
#[allow(clippy::too_many_arguments)]
/// Full Connect Record RPC request for a fresh connection, exactly as
/// `connect()` with an IOCR setup assembles it: ARBlockReq (IOCARSingle) ->
/// input IOCRBlockReq -> output IOCRBlockReq -> AlarmCRBlockReq ->
/// one ExpectedSubmoduleBlockReq per slot, wrapped in NRD and the RPC request header
/// (op=CONNECT). The IOCR references (input 1, output 2) and local alarm
/// reference (1) are the values a fresh RPCCon's counters assign.
pub fn build_connect_request(
    object_uuid: &[u8; 16],
    iface_uuid: &[u8; 16],
    activity_uuid: &[u8; 16],
    ar_uuid: &[u8; 16],
    session_key: u16,
    cm_mac: &[u8; 6],
    cm_station_name: &[u8],
    setup: &IocrSetup,
    seq: u32,
) -> Vec<u8> {
    build_connect_request_with_properties(
        object_uuid,
        iface_uuid,
        activity_uuid,
        ar_uuid,
        session_key,
        cm_mac,
        cm_station_name,
        setup,
        seq,
        AR_PROPERTIES_IOCAR,
    )
}

/// [`build_connect_request`] with the ARProperties given, e.g.
/// `AR_PROPERTIES_IOCAR | AR_PROPERTY_REJECT_DCP_SET`.
#[allow(clippy::too_many_arguments)]
pub fn build_connect_request_with_properties(
    object_uuid: &[u8; 16],
    iface_uuid: &[u8; 16],
    activity_uuid: &[u8; 16],
    ar_uuid: &[u8; 16],
    session_key: u16,
    cm_mac: &[u8; 6],
    cm_station_name: &[u8],
    setup: &IocrSetup,
    seq: u32,
    ar_properties: u32,
) -> Vec<u8> {
    let mut body = ar_block_req(
        AR_TYPE_IOCAR_SINGLE,
        ar_uuid,
        session_key,
        cm_mac,
        ar_properties,
        cm_station_name,
    );
    body.extend_from_slice(&iocr_block_req(1, 1, setup)); // input IOCR
    body.extend_from_slice(&iocr_block_req(2, 2, setup)); // output IOCR
    body.extend_from_slice(&alarm_cr_block(CONTROLLER_ALARM_REF, 0, 0));
    body.extend_from_slice(&expected_submodule_blocks(setup));
    rpc::rpc_request(
        object_uuid,
        iface_uuid,
        activity_uuid,
        seq,
        rpc::CONNECT,
        &rpc::nrd(&body),
    )
}

// The argument list mirrors the wire fields one-to-one, like
// build_connect_request above.
#[allow(clippy::too_many_arguments)]
/// Connect Record RPC request for a Device-Access AR, exactly as `connect()`
/// without an IOCRSetup assembles it: a lone ARBlockReq with AR type IOSAR
/// (0x0006) and the DeviceAccess ARProperties (0x0111) — no IOCR, AlarmCR or
/// ExpectedSubmodule blocks. This is the acyclic read/write-only AR the
/// high-level [`crate::device::ProfinetDevice`] establishes.
pub fn build_device_access_connect_request(
    object_uuid: &[u8; 16],
    iface_uuid: &[u8; 16],
    activity_uuid: &[u8; 16],
    ar_uuid: &[u8; 16],
    session_key: u16,
    cm_mac: &[u8; 6],
    cm_station_name: &[u8],
    seq: u32,
) -> Vec<u8> {
    build_device_access_connect_request_with_properties(
        object_uuid,
        iface_uuid,
        activity_uuid,
        ar_uuid,
        session_key,
        cm_mac,
        cm_station_name,
        seq,
        AR_PROPERTIES_DEVICE_ACCESS,
    )
}

/// [`build_device_access_connect_request`] with the ARProperties given, e.g.
/// `AR_PROPERTIES_DEVICE_ACCESS | AR_PROPERTY_REJECT_DCP_SET`. Whether a
/// device accepts a property in an AR of this type is its own call; this
/// only puts the bits on the wire.
#[allow(clippy::too_many_arguments)]
pub fn build_device_access_connect_request_with_properties(
    object_uuid: &[u8; 16],
    iface_uuid: &[u8; 16],
    activity_uuid: &[u8; 16],
    ar_uuid: &[u8; 16],
    session_key: u16,
    cm_mac: &[u8; 6],
    cm_station_name: &[u8],
    seq: u32,
    ar_properties: u32,
) -> Vec<u8> {
    let body = ar_block_req(
        AR_TYPE_IOSAR,
        ar_uuid,
        session_key,
        cm_mac,
        ar_properties,
        cm_station_name,
    );
    rpc::rpc_request(
        object_uuid,
        iface_uuid,
        activity_uuid,
        seq,
        rpc::CONNECT,
        &rpc::nrd(&body),
    )
}
