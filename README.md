# profinet-rs

A PROFINET IO-controller in Rust: DCP discovery and configuration, DCE/RPC over
UDP (also over raw Layer 2), acyclic record read/write, cyclic RT_CLASS_1 IO,
I&M, diagnosis and alarms, and GSDML parsing.

It exists as bench and commissioning tooling — a controller you can script
against a real device from a laptop — not as a certified PROFINET master.

## Provenance

**This is a derivative work of [`f0rw4rd/profinet-py`](https://github.com/f0rw4rd/profinet-py),
received under its GPL-3.0 option and ported to Rust.** The wire-level behaviour, the packet layouts and
much of the structure follow that project directly; its test vectors are used as
a byte-level oracle (`tools/gen_*golden*.py` generate `tests/golden/*.json` with
profinet-py, and the Rust side asserts byte-for-byte equality).

Changes made in this port, relative to the Python original:

- Rewritten in Rust, with the wire handling split into pure functions so the
  error-prone byte work is unit-testable without hardware.
- A raw-Layer-2 UDP transport (`rawudp`), added because macOS Local Network
  Privacy blocks a fresh unsigned binary from receiving LAN UDP through the IP
  stack.
- Response matching hardened: RPC responses are matched to the request's
  activity UUID (DREP-normalised) and sequence number; DCP SET and Identify
  responses are matched to the request's xid. The Python original accepts the
  first response that arrives.
- Assorted robustness fixes around over-length decoding, buffer sizing and
  device-error classification.
- The Connect request sends one ExpectedSubmoduleBlockReq per slot, each with
  a single API entry for that slot. The Python original lists every slot as
  an API entry of one block, which devices that require a constant
  SlotNumber within the block refuse.
- A submodule without IO data takes part in the cyclic exchange as an input
  of length 0 (IODataObject with its IOPS in the Input CR, IOCS in the
  Output CR), and an input/output submodule gets an IOCS in both CRs. The
  Python original put the IOCS of a submodule without IO data into the Input
  CR and gave it no IODataObject, which devices that cross-check the IOCRs
  against the expected submodules refuse.

Because this is a derivative of a GPL-3.0 work, **the whole project is
GPL-3.0-only**. It cannot be relicensed or offered under a proprietary licence.

## Safety

This tool can take over a device's cyclic IO as the IO-controller and **drive
its outputs**. Whatever those outputs are wired to, it will drive them.

- Taking over the cyclic AR displaces any controller currently owning the
  device. Do not point it at a machine in service.
- The command layer drives nothing unless a bit is explicitly armed via
  `--allow-mask`, probes the current output state before taking over, holds a
  dead-man while any level bit is held, and runs a commanded safe shutdown
  (drive the all-zero image, verify it, then release) on **every** exit path
  including signals, a failed startup, a caller that stops reading stdout and a
  lost cyclic link. If it cannot verify the safe image
  it says so and exits non-zero.
- Those guardrails are engineering care, not a safety certification. Treat this
  as bench equipment and keep an independent means of removing power.

## Requirements

- Rust (stable; see `rust-toolchain.toml`)
- libpcap, and permission to open a raw capture device
  - macOS: install Wireshark's ChmodBPF helper, or otherwise grant your user
    access to `/dev/bpf*`, then start a new login session
  - Linux: `CAP_NET_RAW` (or root)

## Releases

Tagged versions publish a binary for linux-x86_64, macos-arm64 and
windows-x86_64. Each asset name carries the protocol it speaks — the `serve`
lines and the `--json` answers, versioned as one — e.g.
`profinet-linux-x86_64-v0.1.0-proto5`, so a consumer can pick a build it can
actually talk to before downloading it.

Every asset is published with signed build provenance. To check that a file
really came out of this repository's workflow rather than from whoever handed
it to you:

```sh
gh attestation verify profinet-linux-x86_64-v0.1.0-proto5 --repo pasrom/profinet-rs
```

`v0.1.0` predates the provenance being added, so verifying its assets reports
a 404 rather than a bad signature — that is the absence of an attestation, not
a failed one.

## Build

```sh
cargo build --release
```

This builds `profinet`, the CLI.

## Usage

```sh
# Discover devices on an interface
profinet -i en0 discover

# Identification & maintenance
profinet -i en0 read-inm0 <station>

# Read/write an acyclic record
profinet -i en0 read  <station> --index 4660 --slot 1 --subslot 1 --length 8
profinet -i en0 write <station> --index 4661 --slot 1 --subslot 1 --data 01

# Can this machine capture at all? (answers by trying; no interface needed)
profinet capture-check

# Assign a station address over DCP
profinet -i en0 set-ip <mac> 192.168.0.2 255.255.255.0 0.0.0.0

# Name it, flash its LEDs, reset its communication parameters (mode 2)
profinet -i en0 set-param <mac> name my-device --permanent
profinet -i en0 signal <mac>
profinet -i en0 reset <mac> --mode communication

# The older Control/FactoryReset, for a device that refuses the ResetToFactory mode it needs
profinet -i en0 reset <mac> --mode legacy-factory

# Cyclic RT_CLASS_1 exchange, driven from a GSDML
profinet -i en0 cyclic <station> --gsdml device.xml
```

A station can be given by name or by IPv4 address.

For a program driving the DCP commands, `--json` makes `discover`,
`set-param`, `set-ip`, `signal` and `reset` answer with one NDJSON line that
carries the protocol number. A set the device refuses or does not answer
still exits 0 and says so in the line (`refused`, `timeout`); a non-zero exit
means no answer was produced, such as a failure to open the interface, and
stderr says why.

`--help` on any subcommand lists its options.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

Most wire-level tests assert byte-for-byte equality against golden vectors
generated from profinet-py (`tools/gen_*golden*.py`). Tests that need real
hardware are marked `#[ignore]`.

Regenerating the vectors needs a profinet-py checkout as the oracle. It is
taken from `PROFINET_PY`, defaulting to `~/git/profinet-py`, and must be
0.6.3 or newer:

```bash
PROFINET_PY=/path/to/profinet-py python3 tools/gen_golden.py
```

Each golden file records the revision it came from under `_meta`, so a vector
set can be traced back to the reference that produced it.

## License

Copyright (C) 2026 Roman Passler

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License, version 3, as published by the
Free Software Foundation. This program is distributed WITHOUT ANY WARRANTY,
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

That notice covers this port. The work it derives from is copyright its own
authors and was received under its GPL-3.0 option — see
[Provenance](#provenance).
