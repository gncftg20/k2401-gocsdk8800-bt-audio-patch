#!/usr/bin/env python3
"""Reproducible 11-point binary patcher for K2401 gocsdk_8800 (Jul 22 2026 build).

Applies 8 HFP-A2DP decoupling fixes and 3 SBC Bitpool HD (32 -> 53) patches
using ARM Thumb-2 machine code replacements.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import List, NamedTuple

EXPECTED_ORIG_SIZE = 1463516
EXPECTED_ORIG_MD5 = "a8f4425e05de1c5d990aec1ba1d2baae"
EXPECTED_ORIG_SHA256 = "aa36265fdfd5154b4071e992b516151f0c91280dfd67578999fd70eb7c31bafa"
EXPECTED_PATCHED_MD5 = "3eee08e060b15246ea736b58c404bd56"
EXPECTED_PATCHED_SHA256 = "a42bc382a54865d2dbad78b0cd44de682bf5cdab76c60bfacb7296da73f1d8b5"


class PatchEntry(NamedTuple):
    offset: int
    orig_bytes: bytes
    patched_bytes: bytes
    function_name: str
    description: str


PATCHES: List[PatchEntry] = [
    PatchEntry(
        0x6ECA4,
        b"\x08\xb1",
        b"\x00\xbf",
        "sbc_func",
        "Prevent dropping A2DP packets (free_a2dp_data) when HFP is disconnected",
    ),
    PatchEntry(
        0x6EF3E,
        b"\xd6\xd0",
        b"\x00\xbf",
        "sbc_process_decode",
        "Remove hfpConnect==0 block in SBC decoder",
    ),
    PatchEntry(
        0x647CC,
        b"\x43\xf0\x36\xff",
        b"\x00\xbf\x00\xbf",
        "disconnect_lastaddr_handle",
        "Prevent force-disconnecting active BT/A2DP when HFP is turned off",
    ),
    PatchEntry(
        0x6FA56,
        b"\xf5\xf7\xf5\xf9",
        b"\x00\xbf\x00\xbf",
        "handleAvConnectCfm",
        "Cancel 3s delayed forced HFP reconnect (hfp_connect_delay)",
    ),
    PatchEntry(
        0x6FBBE,
        b"\xf5\xf7\x41\xf9",
        b"\x00\xbf\x00\xbf",
        "handleAvConnectInd",
        "Cancel 3s delayed forced HFP reconnect on incoming A2DP",
    ),
    PatchEntry(
        0x692E2,
        b"\x7b\xd3",
        b"\x7b\xe0",
        "handle_hfp_connectInd",
        "Prevent ExitProcess crash when phone rejects HFP within <20ms",
    ),
    PatchEntry(
        0x694E8,
        b"\xfa\xf7\x26\xfe",
        b"\x00\xbf\x00\xbf",
        "handle_hfp_connectInd",
        "Prevent unpairBt (deleting pairing) on HFP rejection (0x31)",
    ),
    PatchEntry(
        0x694F0,
        b"\xfb\xf7\x08\xfd",
        b"\x00\xbf\x00\xbf",
        "handle_hfp_connectInd",
        "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)",
    ),
    PatchEntry(
        0x6E75E,
        b"\x20\x23",
        b"\x35\x23",
        "sbc_setup",
        "Raise SBC max_bitpool from 32 to 53 (328 kbps HD)",
    ),
    PatchEntry(
        0x6E772,
        b"\x20\x25",
        b"\x35\x25",
        "sbc_get_caps",
        "Raise default SBC capability bitpool from 32 to 53",
    ),
    PatchEntry(
        0x6EB7A,
        b"\x20\x27",
        b"\x35\x27",
        "sbc_init",
        "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)",
    ),
]


def compute_hashes(data: bytes) -> tuple[str, str]:
    """Return (md5_hex, sha256_hex) for the given byte buffer."""
    return hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()


def verify_binary(data: bytes) -> int:
    """Verify whether buffer matches the known original or patched gocsdk_8800 binary."""
    size = len(data)
    md5_hex, sha256_hex = compute_hashes(data)
    print(f"Size   : {size} bytes")
    print(f"MD5    : {md5_hex}")
    print(f"SHA-256: {sha256_hex}")

    if size == EXPECTED_ORIG_SIZE and sha256_hex == EXPECTED_ORIG_SHA256:
        print("Status : VALID ORIGINAL gocsdk_8800 (Jul 22 2026 build, unpatched).")
        return 0
    if size == EXPECTED_ORIG_SIZE and sha256_hex == EXPECTED_PATCHED_SHA256:
        print("Status : VALID PATCHED gocsdk_8800 (all 11 patches verified).")
        return 0

    orig_hits = sum(
        1
        for p in PATCHES
        if p.offset + len(p.orig_bytes) <= size
        and data[p.offset : p.offset + len(p.orig_bytes)] == p.orig_bytes
    )
    patch_hits = sum(
        1
        for p in PATCHES
        if p.offset + len(p.patched_bytes) <= size
        and data[p.offset : p.offset + len(p.patched_bytes)] == p.patched_bytes
    )
    print(
        f"Status : UNKNOWN/MODIFIED binary "
        f"(matched {orig_hits}/{len(PATCHES)} original patterns, "
        f"{patch_hits}/{len(PATCHES)} patched patterns)."
    )
    return 1


def apply_patches(data: bytes, force: bool = False) -> bytes:
    """Validate target offsets and return patched binary bytes, failing closed on mismatch."""
    size = len(data)
    md5_hex, sha256_hex = compute_hashes(data)

    if size == EXPECTED_ORIG_SIZE and sha256_hex == EXPECTED_PATCHED_SHA256:
        raise RuntimeError("Input file is already the exact patched binary.")

    if not force:
        if size != EXPECTED_ORIG_SIZE or md5_hex != EXPECTED_ORIG_MD5 or sha256_hex != EXPECTED_ORIG_SHA256:
            raise RuntimeError(
                "Input checksum/size mismatch! Refusing to patch an unrecognized binary.\n"
                f"  Expected size={EXPECTED_ORIG_SIZE}, md5={EXPECTED_ORIG_MD5}, sha256={EXPECTED_ORIG_SHA256}\n"
                f"  Actual   size={size}, md5={md5_hex}, sha256={sha256_hex}\n"
                "Pass --force only if all 11 exact byte patterns match."
            )

    already_patched_count = 0
    mismatches: List[str] = []

    for idx, p in enumerate(PATCHES, start=1):
        end = p.offset + len(p.orig_bytes)
        if end > size:
            mismatches.append(f"#{idx} 0x{p.offset:x} ({p.function_name}): offset out of bounds")
            continue
        actual = data[p.offset : end]
        if actual == p.patched_bytes:
            already_patched_count += 1
        elif actual != p.orig_bytes:
            mismatches.append(
                f"#{idx} 0x{p.offset:x} ({p.function_name}): "
                f"expected {p.orig_bytes.hex()}, found {actual.hex()}"
            )

    if already_patched_count == len(PATCHES) and not mismatches:
        raise RuntimeError("All 11 patch sites in the input file are already patched.")

    if mismatches:
        detail = "\n  ".join(mismatches)
        raise RuntimeError(f"Byte-pattern verification failed; aborting without changes:\n  {detail}")

    buf = bytearray(data)
    for idx, p in enumerate(PATCHES, start=1):
        end = p.offset + len(p.orig_bytes)
        buf[p.offset : end] = p.patched_bytes
        print(
            f"[{idx:02d}/11] 0x{p.offset:05x} ({p.function_name}): "
            f"{p.orig_bytes.hex()} -> {p.patched_bytes.hex()} | {p.description}"
        )

    return bytes(buf)


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Apply or verify the 11-point K2401 gocsdk_8800 Bluetooth patch."
    )
    parser.add_argument("input", type=Path, help="Path to gocsdk_8800 binary")
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        help="Output path for patched binary (required unless --verify is used)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify whether input matches the known original or patched binary",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Patch even if overall SHA-256 differs, provided all 11 byte patterns match",
    )
    return parser.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if not args.input.is_file():
        print(f"Error: Input file not found: {args.input}", file=sys.stderr)
        return 2

    data = args.input.read_bytes()

    if args.verify:
        return verify_binary(data)

    if args.output is None:
        print("Error: output path is required unless --verify is specified.", file=sys.stderr)
        return 2

    try:
        patched = apply_patches(data, force=args.force)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(patched)

    out_md5, out_sha256 = compute_hashes(patched)
    print("\nPatching completed successfully.")
    print(f"Output : {args.output}")
    print(f"Size   : {len(patched)} bytes")
    print(f"MD5    : {out_md5}")
    print(f"SHA-256: {out_sha256}")
    if out_sha256 == EXPECTED_PATCHED_SHA256:
        print("Verify : Exact match with official patched SHA-256.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
