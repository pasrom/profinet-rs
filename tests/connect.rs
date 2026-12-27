//! Golden byte-fidelity tests for the Connect request PDU module, asserting
//! byte-for-byte equality against vectors generated from the Python
//! reference (tools/gen_connect_golden.py -> tests/golden/connect.json).
//!
//! Fixed inputs matching the oracle: ar_uuid 00..0f, activity_uuid 10..1f,
//! session_key 1, cm_mac 02:00:00:00:00:01, station name "controller",
//! device 0x0007 / vendor 0x0abc, seq 0, IOCR refs 1/2, alarm ref 1, and the
//! device GSDML io_slots with send_clock_factor 32 / reduction_ratio 128 /
//! watchdog_factor 6 / data_hold_factor 6.

use profinet_rs::connect::{
    alarm_cr_block, apply_dap_ident, apply_zero_io_exclusion, ar_block_req, build_connect_request,
    build_device_access_connect_request, build_device_access_connect_request_with_properties,
    expected_submodule_blocks, iocr_block_req, IocrSetup, AR_PROPERTIES_DEVICE_ACCESS,
    AR_PROPERTIES_IOCAR, AR_PROPERTY_REJECT_DCP_SET, AR_TYPE_IOCAR_SINGLE, AR_TYPE_IOSAR,
};
use profinet_rs::gsdml::{load_gsdml, DeviceSlot, IoSlot};
use profinet_rs::rpc::{self, object_uuid, IFACE_UUID_DEVICE};
use profinet_rs::rt::build_iocr_configs;

fn golden() -> serde_json::Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/connect.json"
    ))
    .expect("read golden file");
    serde_json::from_str(&raw).expect("parse golden file")
}

fn golden_hex(name: &str) -> String {
    golden()[name]["hex"]
        .as_str()
        .unwrap_or_else(|| panic!("golden entry {name} missing hex"))
        .to_string()
}

fn ar_uuid() -> [u8; 16] {
    core::array::from_fn(|i| i as u8)
}

fn activity_uuid() -> [u8; 16] {
    core::array::from_fn(|i| 16 + i as u8)
}

const CM_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SESSION_KEY: u16 = 0x0001;

/// IOCRSetup exactly as the oracle builds it: device GSDML io_slots (via
/// build_io_slots -> discovered-slot view -> build_io_slots_from_device) with
/// the cli.py cmd_cyclic timing factors.
fn setup() -> IocrSetup {
    let device = load_gsdml(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/demo.gsdml.xml"
    ))
    .expect("load demo GSDML");
    let device_slots: Vec<DeviceSlot> = device
        .build_io_slots(None, None, None)
        .expect("build_io_slots")
        .iter()
        .map(|s| DeviceSlot {
            api: 0,
            slot: s.slot,
            subslot: s.subslot,
            module_ident: s.module_ident,
            submodule_ident: s.submodule_ident,
        })
        .collect();
    IocrSetup {
        io_slots: device
            .build_io_slots_from_device(&device_slots, None)
            .expect("build_io_slots_from_device"),
        send_clock_factor: 32,
        reduction_ratio: 128,
        watchdog_factor: 6,
        data_hold_factor: 6,
    }
}

#[test]
fn golden_io_slots_match_oracle() {
    // Guard: the slots feeding the block builders are the ones the oracle
    // used, so block mismatches can't hide a GSDML divergence.
    let g = golden();
    let slots = setup().io_slots;
    let golden_slots = g["io_slots"].as_array().expect("io_slots array");
    assert_eq!(slots.len(), golden_slots.len());
    for (s, gs) in slots.iter().zip(golden_slots) {
        assert_eq!(s.slot as u64, gs["slot"].as_u64().unwrap());
        assert_eq!(s.subslot as u64, gs["subslot"].as_u64().unwrap());
        assert_eq!(s.module_ident as u64, gs["module_ident"].as_u64().unwrap());
        assert_eq!(
            s.submodule_ident as u64,
            gs["submodule_ident"].as_u64().unwrap()
        );
        assert_eq!(s.input_length as u64, gs["input_length"].as_u64().unwrap());
        assert_eq!(
            s.output_length as u64,
            gs["output_length"].as_u64().unwrap()
        );
    }
}

#[test]
fn golden_ar_block_iocr_tp() {
    // The literal connect() IOCAR-path AR block (hardcoded name "tp").
    assert_eq!(
        hex::encode(ar_block_req(
            AR_TYPE_IOCAR_SINGLE,
            &ar_uuid(),
            SESSION_KEY,
            &CM_MAC,
            AR_PROPERTIES_IOCAR,
            b"tp",
        )),
        golden_hex("ar_block_iocr_tp")
    );
}

#[test]
fn golden_ar_block_device_access_tp() {
    // The literal connect() DeviceAccess-path AR block (no IOCRs).
    assert_eq!(
        hex::encode(ar_block_req(
            AR_TYPE_IOSAR,
            &ar_uuid(),
            SESSION_KEY,
            &CM_MAC,
            AR_PROPERTIES_DEVICE_ACCESS,
            b"tp",
        )),
        golden_hex("ar_block_device_access_tp")
    );
}

#[test]
fn golden_ar_block_iocr_controller() {
    assert_eq!(
        hex::encode(ar_block_req(
            AR_TYPE_IOCAR_SINGLE,
            &ar_uuid(),
            SESSION_KEY,
            &CM_MAC,
            AR_PROPERTIES_IOCAR,
            b"controller",
        )),
        golden_hex("ar_block_iocr_controller")
    );
}

/// IOCRBlockReq split into its fixed header fields (block type, version and
/// the fields from IOCRType up to the API count, without BlockLength and
/// DataLength), the IODataObjects and the IOCS entries, each as
/// (slot, subslot, frame offset).
type IocrView = (Vec<u8>, Vec<(u16, u16, u16)>, Vec<(u16, u16, u16)>);

fn iocr_view(block: &[u8]) -> IocrView {
    let mut fixed = block[0..2].to_vec();
    fixed.extend_from_slice(&block[4..16]);
    fixed.extend_from_slice(&block[18..50]);
    let list = |off: usize| -> (Vec<(u16, u16, u16)>, usize) {
        let n = be16(block, off) as usize;
        let items = (0..n)
            .map(|i| {
                let o = off + 2 + 6 * i;
                (be16(block, o), be16(block, o + 2), be16(block, o + 4))
            })
            .collect();
        (items, off + 2 + 6 * n)
    };
    let (objects, next) = list(50);
    let (iocs, end) = list(next);
    assert_eq!(end, block.len());
    (fixed, objects, iocs)
}

// The fixture has four submodules without IO data (slot 0: 1, 0x8000,
// 0x8001, 0x8002) and one with 47 input and 2 output bytes (1/1). A
// submodule without IO data counts as input of length 0: its IODataObject
// (just the IOPS byte) is in the Input CR and its IOCS in the Output CR. The
// input/output submodule has an IODataObject in both CRs and an IOCS in both.
// The header fields are unchanged from the Python reference.
#[test]
fn iocr_block_input_layout() {
    let (fixed, objects, iocs) = iocr_view(&iocr_block_req(1, 1, &setup()));
    let (ref_fixed, ..) = iocr_view(&hex::decode(golden_hex("iocr_block_input")).unwrap());
    assert_eq!(fixed, ref_fixed);
    assert_eq!(
        objects,
        [
            (0, 1, 0),
            (0, 0x8000, 1),
            (0, 0x8001, 2),
            (0, 0x8002, 3),
            (1, 1, 4)
        ]
    );
    assert_eq!(iocs, [(1, 1, 52)]);
}

#[test]
fn iocr_block_output_layout() {
    let (fixed, objects, iocs) = iocr_view(&iocr_block_req(2, 2, &setup()));
    let (ref_fixed, ..) = iocr_view(&hex::decode(golden_hex("iocr_block_output")).unwrap());
    assert_eq!(fixed, ref_fixed);
    assert_eq!(objects, [(1, 1, 0)]);
    assert_eq!(
        iocs,
        [
            (0, 1, 3),
            (0, 0x8000, 4),
            (0, 0x8001, 5),
            (0, 0x8002, 6),
            (1, 1, 7)
        ]
    );
}

#[test]
fn runtime_layout_matches_the_connect_blocks() {
    // The cyclic controller decodes and fills the frames with the offsets the
    // Connect request announced; both are built from the same slot list.
    let s = setup();
    let (input, output) = build_iocr_configs(&s.io_slots, 0xC001, 0x8001, 32, 128, 6);
    let (_, in_objects, _) = iocr_view(&iocr_block_req(1, 1, &s));
    let (_, out_objects, out_iocs) = iocr_view(&iocr_block_req(2, 2, &s));
    let rt_in: Vec<_> = input
        .objects
        .iter()
        .map(|o| (o.slot, o.subslot, o.frame_offset as u16))
        .collect();
    assert_eq!(rt_in, in_objects);
    let rt_out_data: Vec<_> = output
        .objects
        .iter()
        .filter(|o| o.iocs_offset.is_none())
        .map(|o| (o.slot, o.subslot, o.frame_offset as u16))
        .collect();
    assert_eq!(rt_out_data, out_objects);
    let rt_out_iocs: Vec<_> = output
        .objects
        .iter()
        .filter_map(|o| o.iocs_offset.map(|off| (o.slot, o.subslot, off as u16)))
        .collect();
    assert_eq!(rt_out_iocs, out_iocs);
    let data_length = |b: &[u8]| u16::from_be_bytes([b[16], b[17]]) as usize;
    assert_eq!(input.data_length, data_length(&iocr_block_req(1, 1, &s)));
    assert_eq!(output.data_length, data_length(&iocr_block_req(2, 2, &s)));
}

#[test]
fn golden_alarm_cr_block() {
    assert_eq!(
        hex::encode(alarm_cr_block(1, 0, 0)),
        golden_hex("alarm_cr_block")
    );
}

/// Re-encode an ExpectedSubmoduleBlockReq that lists several slots as API
/// entries of one block (the Python reference) as one block per slot, with
/// the API entry bytes unchanged.
fn split_per_slot(block: &[u8]) -> Vec<u8> {
    assert_eq!(be16(block, 0), 0x0104);
    let num_apis = be16(block, 6) as usize;
    let mut off = 8;
    let mut out = Vec::new();
    for _ in 0..num_apis {
        let start = off;
        let num_submodules = be16(block, off + 12) as usize;
        off += 14;
        for _ in 0..num_submodules {
            let data_descriptions = if be16(block, off + 6) == 3 { 2 } else { 1 };
            off += 8 + 6 * data_descriptions;
        }
        let entry = &block[start..off];
        out.extend_from_slice(&0x0104u16.to_be_bytes());
        out.extend_from_slice(&((entry.len() + 4) as u16).to_be_bytes());
        out.extend_from_slice(&block[4..6]); // block version
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(entry);
    }
    assert_eq!(off, block.len(), "reference block fully consumed");
    out
}

#[test]
fn golden_expected_submodule_blocks_one_per_slot() {
    // Same API entries as the reference, but each slot in its own block.
    let reference = hex::decode(golden_hex("expected_submodule_block")).unwrap();
    assert_eq!(
        hex::encode(expected_submodule_blocks(&setup())),
        hex::encode(split_per_slot(&reference))
    );
}

#[test]
fn expected_submodule_blocks_keep_one_slot_each() {
    let blocks = expected_submodule_blocks(&setup());
    let mut off = 0;
    let mut slots = Vec::new();
    while off < blocks.len() {
        assert_eq!(be16(&blocks, off), 0x0104);
        assert_eq!(be16(&blocks, off + 6), 1, "NumberOfAPIs");
        slots.push(be16(&blocks, off + 12));
        off += 4 + be16(&blocks, off + 2) as usize;
    }
    assert_eq!(off, blocks.len());
    let unique: std::collections::BTreeSet<u16> = slots.iter().copied().collect();
    assert_eq!(unique.len(), slots.len(), "every slot exactly once");
    assert!(slots.len() > 1, "fixture has several slots");
}

#[test]
fn golden_connect_request() {
    assert_eq!(
        hex::encode(build_connect_request(
            &object_uuid(0x00, 0x07, 0x0A, 0xBC),
            &IFACE_UUID_DEVICE,
            &activity_uuid(),
            &ar_uuid(),
            SESSION_KEY,
            &CM_MAC,
            b"controller",
            &setup(),
            0,
        )),
        hex::encode(reference_request_split_per_slot())
    );
}

/// The expected Connect request, assembled from the reference blocks (the
/// wrapper is checked against the reference request itself in
/// `reference_wrapper_reproduces_golden_request`).
fn reference_request_split_per_slot() -> Vec<u8> {
    let golden_block = |name: &str| hex::decode(golden_hex(name)).unwrap();
    let body = golden_block("connect_body");
    let parts = [
        golden_block("ar_block_iocr_controller"),
        golden_block("iocr_block_input"),
        golden_block("iocr_block_output"),
        golden_block("alarm_cr_block"),
        golden_block("expected_submodule_block"),
    ];
    assert_eq!(body, parts.concat(), "reference body is the five blocks");
    // AR and AlarmCR blocks as in the reference; the IOCR blocks with the
    // input placement of submodules without IO data (checked against the
    // reference header and an explicit layout in iocr_block_*_layout); the
    // expected submodules one block per slot.
    let s = setup();
    let mut expected = parts[0].clone();
    expected.extend_from_slice(&iocr_block_req(1, 1, &s));
    expected.extend_from_slice(&iocr_block_req(2, 2, &s));
    expected.extend_from_slice(&parts[3]);
    expected.extend_from_slice(&split_per_slot(&parts[4]));
    wrap(&expected)
}

fn wrap(body: &[u8]) -> Vec<u8> {
    rpc::rpc_request(
        &object_uuid(0x00, 0x07, 0x0A, 0xBC),
        &IFACE_UUID_DEVICE,
        &activity_uuid(),
        0,
        rpc::CONNECT,
        &rpc::nrd(body),
    )
}

#[test]
fn reference_wrapper_reproduces_golden_request() {
    let body = hex::decode(golden_hex("connect_body")).unwrap();
    assert_eq!(hex::encode(wrap(&body)), golden_hex("connect_request"));
}

#[test]
fn connect_body_block_order_and_lengths() {
    // Walk the NRD payload of the full request block by block (the wire
    // parser advances by 4 + block_length) and check connect()'s block order.
    let frame = build_connect_request(
        &object_uuid(0x00, 0x07, 0x0A, 0xBC),
        &IFACE_UUID_DEVICE,
        &activity_uuid(),
        &ar_uuid(),
        SESSION_KEY,
        &CM_MAC,
        b"controller",
        &setup(),
        0,
    );
    let body = &frame[80 + 20..]; // RPC header (80) + NRD header (20)
    let mut types = Vec::new();
    let mut off = 0;
    while off + 4 <= body.len() {
        let block_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let block_length = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        types.push(block_type);
        off += 4 + block_length;
    }
    // Every block_length must land exactly on the next block boundary.
    assert_eq!(off, body.len());
    assert_eq!(&types[..4], [0x0101, 0x0102, 0x0102, 0x0103]);
    assert!(types.len() > 5 && types[4..].iter().all(|&t| t == 0x0104));
}

#[test]
fn ar_block_length_tracks_station_name() {
    // block_length = 54 + name length (fmt_size - 2 generalized); total block
    // size is block_length + 4.
    for name in [&b"tp"[..], b"controller", b"x"] {
        let block = ar_block_req(
            AR_TYPE_IOCAR_SINGLE,
            &ar_uuid(),
            SESSION_KEY,
            &CM_MAC,
            AR_PROPERTIES_IOCAR,
            name,
        );
        let block_length = u16::from_be_bytes([block[2], block[3]]) as usize;
        assert_eq!(block_length, 54 + name.len());
        assert_eq!(block.len(), block_length + 4);
        // Station name length field sits right before the name bytes.
        let name_len = u16::from_be_bytes([block[56], block[57]]) as usize;
        assert_eq!(name_len, name.len());
        assert_eq!(&block[58..], name);
    }
}

#[test]
fn iocr_data_length_has_minimum_40() {
    // Input direction: 4 IOPS (no-IO submodules) + 47 data + 1 IOPS + 1 IOCS
    // = 53 > 40, so it is sent as is; output direction: 2 + 1 + 5 IOCS = 8 ->
    // padded up to the 40-byte minimum. Both sides of the rule are covered by
    // construction of the fixture.
    let s = setup();
    let input = iocr_block_req(1, 1, &s);
    let output = iocr_block_req(2, 2, &s);
    let data_length = |b: &[u8]| u16::from_be_bytes([b[16], b[17]]);
    assert_eq!(data_length(&input), 53);
    assert_eq!(data_length(&output), 40);
    // Frame IDs: the controller proposes 0xC000 + ref for the input CR, and
    // sends 0xFFFF for the output CR so the device assigns it and returns the
    // real one in the IOCRBlockRes. Proposing an output frame ID here is not
    // the controller's call, and a device may reject the Connect over it.
    assert_eq!(u16::from_be_bytes([input[18], input[19]]), 0xC001);
    assert_eq!(u16::from_be_bytes([output[18], output[19]]), 0xFFFF);
}

// ---------------------------------------------------------------------------
// Ports of profinet-py tests/test_protocol.py connect-block constant tests
// (TestPNAlarmCRBlockReq). The IOCRAPIObject layout test is not ported
// separately: the 6-byte slot/subslot/frame_offset packing is asserted
// byte-exactly by the golden IOCR tests above.
// ---------------------------------------------------------------------------

// TestPNAlarmCRBlockReq::test_block_type_constant + test_default_constants
#[test]
fn alarm_cr_block_constants() {
    use profinet_rs::connect::{
        DEFAULT_MAX_ALARM_DATA_LENGTH, DEFAULT_RTA_RETRIES, DEFAULT_RTA_TIMEOUT_FACTOR,
        DEFAULT_TAG_HEADER_HIGH, DEFAULT_TAG_HEADER_LOW,
    };
    // Block type 0x0103 sits in the built block's first two bytes.
    let block = alarm_cr_block(1, 0, 0);
    assert_eq!(u16::from_be_bytes([block[0], block[1]]), 0x0103);
    assert_eq!(DEFAULT_RTA_TIMEOUT_FACTOR, 1);
    assert_eq!(DEFAULT_RTA_RETRIES, 3);
    assert_eq!(DEFAULT_MAX_ALARM_DATA_LENGTH, 200);
    assert_eq!(DEFAULT_TAG_HEADER_HIGH, 0xC000);
    assert_eq!(DEFAULT_TAG_HEADER_LOW, 0xA000);
}

// ---------------------------------------------------------------------------
// Opt-in exclusion of submodules without process data. The default path is
// covered by the golden tests above; these assert what the opt-in removes.
// ---------------------------------------------------------------------------

fn be16(data: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([data[off], data[off + 1]])
}

/// Input IOCR: (data_length, number of IOData objects, number of IOCS entries).
/// Layout after the 6-byte block header: 40 fixed bytes, NumberOfAPIs(2),
/// API(4), NumberOfIODataObjects(2), objects (6 bytes each), NumberOfIOCS(2).
fn iocr_counts(block: &[u8]) -> (u16, u16, u16) {
    let num_objects = be16(block, 50);
    let nbr_iocs = be16(block, 52 + 6 * num_objects as usize);
    (be16(block, 16), num_objects, nbr_iocs)
}

#[test]
fn zero_io_exclusion_keeps_the_data_carrying_submodules_in_order() {
    let slots = setup().io_slots;
    // The demo device's four zero-I/O submodules are the DAP and its ports —
    // dropping them is a real change to what the device is told, which is why
    // this is opt-in and not a cleanup applied by default.
    assert_eq!(slots.len(), 5);
    assert_eq!(
        apply_zero_io_exclusion(slots.clone(), true),
        vec![slots[4].clone()]
    );
    // Not asking for it leaves the list exactly as it was.
    assert_eq!(apply_zero_io_exclusion(slots.clone(), false), slots);
}

#[test]
fn zero_io_exclusion_removes_their_status_bytes_from_the_iocr() {
    let full = setup();
    let trimmed = IocrSetup {
        io_slots: apply_zero_io_exclusion(full.io_slots.clone(), true),
        ..full.clone()
    };

    // Full topology: the four submodules without IO data as input objects of
    // length 0 (one IOPS byte each), the 47-byte input object plus its IOPS
    // byte, then the consumer-status byte for the output data of 1/1.
    assert_eq!(iocr_counts(&iocr_block_req(1, 1, &full)), (53, 5, 1));
    // Trimmed: the four IOPS bytes are gone, and the frame shrinks by four.
    assert_eq!(iocr_counts(&iocr_block_req(1, 1, &trimmed)), (49, 1, 1));
}

#[test]
fn zero_io_exclusion_stops_declaring_them_as_expected_submodules() {
    let full = setup();
    let trimmed = IocrSetup {
        io_slots: apply_zero_io_exclusion(full.io_slots.clone(), true),
        ..full.clone()
    };

    // One block per slot, so slot 0 disappears entirely with its submodules.
    let count = |b: &[u8]| {
        let (mut off, mut n) = (0, 0);
        while off < b.len() {
            off += 4 + be16(b, off + 2) as usize;
            n += 1;
        }
        n
    };
    assert_eq!(count(&expected_submodule_blocks(&full)), 2);
    assert_eq!(count(&expected_submodule_blocks(&trimmed)), 1);
}

#[test]
#[allow(deprecated)]
fn the_former_name_still_builds_the_same_blocks() {
    assert_eq!(
        profinet_rs::connect::expected_submodule_block(&setup()),
        expected_submodule_blocks(&setup())
    );
}

// ---------------------------------------------------------------------------
// Opt-in choice of the DAP module ident for slot 0. The default path is the
// golden one above; these assert what the option changes and what it leaves.
// ---------------------------------------------------------------------------

/// A module ident no GSDML in this repository uses, so a match proves the
/// option and not the fixture.
const OTHER_DAP_IDENT: u32 = 0x0000_0D02;

#[test]
fn dap_ident_none_leaves_the_slot_list_as_it_is() {
    let slots = setup().io_slots;
    assert_eq!(apply_dap_ident(slots.clone(), None), Ok(slots));
}

#[test]
fn dap_ident_changes_only_the_module_ident_of_slot_0() {
    let slots = setup().io_slots;
    assert!(slots.iter().all(|s| s.module_ident != OTHER_DAP_IDENT));
    let chosen = apply_dap_ident(slots.clone(), Some(OTHER_DAP_IDENT)).expect("slot 0 present");
    assert_eq!(chosen.len(), slots.len());
    assert!(slots.iter().any(|s| s.slot == 0) && slots.iter().any(|s| s.slot != 0));
    for (before, after) in slots.iter().zip(&chosen) {
        if before.slot == 0 {
            assert_eq!(after.module_ident, OTHER_DAP_IDENT);
            let restored = profinet_rs::gsdml::IoSlot {
                module_ident: before.module_ident,
                ..after.clone()
            };
            assert_eq!(&restored, before, "only the module ident changes");
        } else {
            assert_eq!(after, before, "slots other than 0 are untouched");
        }
    }
}

#[test]
fn dap_ident_without_slot_0_is_an_error() {
    // The exclusion drops slot 0 of the demo device whole: its DAP and port
    // submodules carry no IO data.
    let trimmed = apply_zero_io_exclusion(setup().io_slots, true);
    assert!(trimmed.iter().all(|s| s.slot != 0));
    let err = apply_dap_ident(trimmed.clone(), Some(OTHER_DAP_IDENT)).unwrap_err();
    assert!(err.contains("slot 0"), "{err}");
    // Without an ident the list passes through as before.
    assert_eq!(apply_dap_ident(trimmed.clone(), None), Ok(trimmed));
}

#[test]
fn dap_ident_reaches_the_expected_submodule_block_of_slot_0_only() {
    let full = setup();
    let chosen = IocrSetup {
        io_slots: apply_dap_ident(full.io_slots.clone(), Some(OTHER_DAP_IDENT))
            .expect("slot 0 present"),
        ..full.clone()
    };
    let before = expected_submodule_blocks(&full);
    let after = expected_submodule_blocks(&chosen);
    assert_eq!(before.len(), after.len());
    // Slot 0's block comes first: BlockHeader 6, NumberOfAPIs 2, API 4,
    // SlotNumber 2, then the ModuleIdentNumber.
    const MODULE_IDENT_AT: usize = 6 + 2 + 4 + 2;
    assert_eq!(be16(&after, 6 + 2 + 4), 0, "the first block is slot 0");
    assert_eq!(
        &after[MODULE_IDENT_AT..MODULE_IDENT_AT + 4],
        &OTHER_DAP_IDENT.to_be_bytes()
    );
    let diff: Vec<usize> = (0..before.len())
        .filter(|&i| before[i] != after[i])
        .collect();
    assert!(!diff.is_empty());
    assert!(
        diff.iter()
            .all(|&i| (MODULE_IDENT_AT..MODULE_IDENT_AT + 4).contains(&i)),
        "nothing outside slot 0's ModuleIdentNumber differs: {diff:?}"
    );
}

#[test]
fn device_access_connect_with_properties_defaults_to_the_plain_request() {
    let object = object_uuid(0x00, 0x07, 0x0a, 0xbc);
    let plain = build_device_access_connect_request(
        &object,
        &IFACE_UUID_DEVICE,
        &activity_uuid(),
        &ar_uuid(),
        SESSION_KEY,
        &CM_MAC,
        b"tp",
        0,
    );
    let same = build_device_access_connect_request_with_properties(
        &object,
        &IFACE_UUID_DEVICE,
        &activity_uuid(),
        &ar_uuid(),
        SESSION_KEY,
        &CM_MAC,
        b"tp",
        0,
        AR_PROPERTIES_DEVICE_ACCESS,
    );
    assert_eq!(plain, same);
    let locked = build_device_access_connect_request_with_properties(
        &object,
        &IFACE_UUID_DEVICE,
        &activity_uuid(),
        &ar_uuid(),
        SESSION_KEY,
        &CM_MAC,
        b"tp",
        0,
        AR_PROPERTIES_DEVICE_ACCESS | AR_PROPERTY_REJECT_DCP_SET,
    );
    // RPC header 80 + NRD header 20, then the ARBlockReq up to ARProperties.
    const AR_PROPERTIES_AT: usize = 100 + 6 + 2 + 16 + 2 + 6 + 16;
    assert_eq!(
        &locked[AR_PROPERTIES_AT..AR_PROPERTIES_AT + 4],
        &[0x08, 0x00, 0x01, 0x11]
    );
    let diff: Vec<usize> = (0..plain.len())
        .filter(|&i| plain[i] != locked[i])
        .collect();
    assert_eq!(diff, [AR_PROPERTIES_AT]);
}

/// Three submodules, the middle one in an API of its own.
fn two_api_setup() -> IocrSetup {
    let slot = |slot, api, input_length, output_length| IoSlot {
        slot,
        subslot: 1,
        module_ident: 0x10 + u32::from(slot),
        submodule_ident: 0x101,
        input_length,
        output_length,
        api,
    };
    IocrSetup {
        io_slots: vec![slot(0, 0, 0, 0), slot(1, 0x3A00, 2, 1), slot(2, 0, 4, 0)],
        send_clock_factor: 32,
        reduction_ratio: 32,
        watchdog_factor: 3,
        data_hold_factor: 3,
    }
}

#[test]
fn iocr_blocks_list_each_api_like_the_reference() {
    // Bytes from the reference's _build_iocr_block for the same slots.
    assert_eq!(
        hex::encode(iocr_block_req(1, 1, &two_api_setup())),
        "010200520100000100018892000000010028c0010020002000010000ffffffff00030003c0000000000000000002\
         000000000002000000010000000200010004000000003a0000010001000100010001000100010009"
    );
    assert_eq!(
        hex::encode(iocr_block_req(2, 2, &two_api_setup())),
        "010200520100000200028892000000010028ffff0020002000010000ffffffff00030003c0000000000000000002\
         000000000000000200000001000200020001000400003a0000010001000100000001000100010003"
    );
}

#[test]
fn expected_submodule_blocks_name_the_api_of_the_slot() {
    let blocks = expected_submodule_blocks(&two_api_setup());
    let apis: Vec<(u32, u16)> = std::iter::successors(Some(0usize), |&at| {
        let len = u16::from_be_bytes([blocks[at + 2], blocks[at + 3]]) as usize;
        Some(at + 4 + len).filter(|&next| next < blocks.len())
    })
    .map(|at| {
        let b = &blocks[at + 8..];
        (
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
        )
    })
    .collect();
    assert_eq!(apis, [(0, 0), (0x3A00, 1), (0, 2)]);
}
