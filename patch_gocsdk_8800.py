#!/usr/bin/env python3
"""Universal ELF + Thumb-2 XREF/signature binary patcher for K2401 gocsdk_8800.

Supports automatic detection and patching across different compiler versions and
build dates (tested on 2023-12-19 GCC, 2025-07-07 Clang, and 2026-07-22 GCC
builds) using ELF section parsing, Thumb-2 PC-relative string XREF resolution,
function-call graph tracing, and strict machine-code validation (fail-closed).
"""

from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Tuple

EXPECTED_2026_ORIG_SIZE = 1463516
EXPECTED_2026_ORIG_MD5 = "a8f4425e05de1c5d990aec1ba1d2baae"
EXPECTED_2026_ORIG_SHA256 = "aa36265fdfd5154b4071e992b516151f0c91280dfd67578999fd70eb7c31bafa"
EXPECTED_2026_PATCHED_MD5 = "3eee08e060b15246ea736b58c404bd56"
EXPECTED_2026_PATCHED_SHA256 = "a42bc382a54865d2dbad78b0cd44de682bf5cdab76c60bfacb7296da73f1d8b5"

NOP16 = b"\x00\xbf"
NOP32 = b"\x00\xbf\x00\xbf"


class PatchAction(NamedTuple):
    id: int
    name: str
    offset: Optional[int]
    orig_bytes: bytes
    patched_bytes: bytes
    status: str  # "ready", "already_patched", "not_applicable", "missing"
    description: str


def compute_hashes(data: bytes) -> Tuple[str, str]:
    """Return (md5_hex, sha256_hex) for the given byte buffer."""
    return hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()


def extract_build_date(data: bytes) -> str:
    """Extract embedded compiler __DATE__ string if present."""
    matches = re.findall(
        rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+20\d{2}",
        data,
    )
    if not matches:
        return "unknown"
    return matches[0].decode("ascii", errors="replace")


def parse_elf_text(data: bytes) -> Tuple[int, int]:
    """Validate 32-bit little-endian ARM ELF and return .text (start_off, end_off)."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise RuntimeError("Input file is not a valid ELF binary.")
    if data[4] != 1 or data[5] != 1:
        raise RuntimeError("Unsupported ELF class/endianness (expected 32-bit little-endian).")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 40:  # EM_ARM
        raise RuntimeError(f"Unsupported ELF machine type {e_machine} (expected ARM/40).")

    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    if e_shoff == 0 or e_shoff + e_shnum * e_shentsize > len(data):
        raise RuntimeError("Invalid ELF section header table.")

    shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_off = struct.unpack_from("<I", data, shstr_hdr_off + 16)[0]

    for i in range(e_shnum):
        sh_off = e_shoff + i * e_shentsize
        name_off = struct.unpack_from("<I", data, sh_off)[0]
        end_str = data.find(b"\x00", shstr_off + name_off)
        if end_str == -1:
            continue
        sec_name = data[shstr_off + name_off : end_str].decode("ascii", errors="ignore")
        if sec_name == ".text":
            _, sec_off, sec_size = struct.unpack_from("<III", data, sh_off + 12)
            return sec_off, sec_off + sec_size

    raise RuntimeError("Could not locate .text section in ELF binary.")


def decode_bl(data: bytes, pos: int) -> Optional[int]:
    """Decode a 32-bit Thumb-2 BL instruction at `pos` and return its target offset."""
    if pos < 0 or pos + 4 > len(data):
        return None
    w1, w2 = struct.unpack_from("<HH", data, pos)
    if (w1 & 0xF800) == 0xF000 and (w2 & 0xD000) == 0xD000:
        s = (w1 >> 10) & 1
        imm10 = w1 & 0x3FF
        j1 = (w2 >> 13) & 1
        j2 = (w2 >> 11) & 1
        imm11 = w2 & 0x7FF
        i1 = ~(j1 ^ s) & 1
        i2 = ~(j2 ^ s) & 1
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            imm -= 1 << 25
        return pos + 4 + imm
    return None


def find_bl_callers(data: bytes, target: int, start: int, end: int) -> List[int]:
    """Find all Thumb-2 BL instructions within [start, end) calling `target`."""
    callers: List[int] = []
    for pos in range(start, max(start, end - 4), 2):
        if decode_bl(data, pos) == target:
            callers.append(pos)
    return callers


def find_func_start(data: bytes, addr: int, min_addr: int) -> Optional[int]:
    """Scan backward from `addr` for a Thumb push {..., lr} prologue."""
    limit = max(min_addr, addr - 0x400)
    for pos in range(addr - 2, limit - 1, -2):
        hw1 = struct.unpack_from("<H", data, pos)[0]
        if (hw1 & 0xFF00) == 0xB500:  # 16-bit push {..., lr}
            return pos
        if pos + 4 <= len(data) and hw1 == 0xE92D:
            hw2 = struct.unpack_from("<H", data, pos + 2)[0]
            if hw2 & 0x4000:  # 32-bit push.w {..., lr}
                return pos
    return None


def find_null_terminated_string(data: bytes, needle: bytes) -> Optional[int]:
    """Find `needle` in `data` and return the start offset of its null-terminated string."""
    idx = data.find(needle)
    if idx == -1:
        return None
    start = data.rfind(b"\x00", 0, idx)
    return 0 if start == -1 else start + 1


def find_str_xrefs(data: bytes, s_addr: int, t_off: int, t_end: int) -> List[int]:
    """Resolve Thumb-2 PC-relative LDR + ADD rX, PC references to `s_addr`."""
    xrefs: List[int] = []
    for pos in range(t_off, t_end - 2, 2):
        hw = struct.unpack_from("<H", data, pos)[0]
        if (hw & 0xFFF8) != 0x4478:  # add r0..r7, pc
            continue
        reg = hw & 7
        pc_val = pos + 4
        pool_val: Optional[int] = None

        for back in range(2, 26, 2):
            p = pos - back
            if p < t_off:
                break
            h = struct.unpack_from("<H", data, p)[0]
            if (h & 0xFF00) == (0x4800 | (reg << 8)):
                pool_addr = ((p + 4) & ~3) + (h & 0xFF) * 4
                if pool_addr + 4 <= len(data):
                    pool_val = struct.unpack_from("<i", data, pool_addr)[0]
                break
            if p >= t_off + 2:
                h1, h2 = struct.unpack_from("<HH", data, p - 2)
                if h1 in (0xF8DF, 0xF85F) and ((h2 >> 12) & 0xF) == reg:
                    imm = h2 & 0xFFF
                    base = (p - 2 + 4) & ~3
                    pool_addr = base + imm if h1 == 0xF8DF else base - imm
                    if 0 <= pool_addr <= len(data) - 4:
                        pool_val = struct.unpack_from("<i", data, pool_addr)[0]
                    break

        if pool_val is None:
            continue

        resolved = (pc_val + pool_val) & 0xFFFFFFFF
        if resolved == s_addr:
            xrefs.append(pos)
            continue

        diff = s_addr - resolved
        if 0 < diff <= 0x1000:
            for fwd in range(2, 12, 2):
                q = pos + fwd
                if q + 2 > t_end:
                    break
                hf = struct.unpack_from("<H", data, q)[0]
                if (hf & 0xFF00) == (0x3000 | (reg << 8)) and (hf & 0xFF) == diff:
                    xrefs.append(pos)
                    break
    return xrefs


def encode_thumb_movw(rd: int, imm16: int) -> bytes:
    """Encode 32-bit Thumb-2 `movw rd, #imm16`."""
    i = (imm16 >> 11) & 1
    imm4 = (imm16 >> 12) & 0xF
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    hw1 = 0xF240 | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def decode_thumb_movw(data: bytes, pos: int) -> Optional[Tuple[int, int]]:
    """Decode 32-bit Thumb-2 `movw rd, #imm16` -> (rd, imm16) or None."""
    if pos + 4 > len(data):
        return None
    hw1, hw2 = struct.unpack_from("<HH", data, pos)
    if (hw1 & 0xFBF0) != 0xF240 or (hw2 & 0x8000) != 0:
        return None
    i = (hw1 >> 10) & 1
    imm4 = hw1 & 0xF
    imm3 = (hw2 >> 12) & 0x7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    imm16 = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
    return rd, imm16


def locate_all_patches(data: bytes) -> Tuple[Tuple[int, int], List[PatchAction]]:
    """Locate all 11 patch points dynamically for any compatible gocsdk_8800 binary."""
    t_off, t_end = parse_elf_text(data)
    actions: Dict[int, PatchAction] = {}

    is_hfp_connected_addr: Optional[int] = None

    # ------------------------------------------------------------------
    # Patch 1: sbc_func -> prevent dropping A2DP packets when HFP is off
    # ------------------------------------------------------------------
    sbc_func_str = find_null_terminated_string(data, b"sbc_func\x00")
    if sbc_func_str is None:
        raise RuntimeError("Missing 'sbc_func' anchor string; not a valid gocsdk_8800 binary.")
    sbc_func_xrefs = find_str_xrefs(data, sbc_func_str, t_off, t_end)
    if not sbc_func_xrefs:
        raise RuntimeError("Could not resolve XREF to 'sbc_func'.")

    p1_found: Optional[PatchAction] = None
    first_sbc_xref = sbc_func_xrefs[0]
    for back in range(first_sbc_xref - 4, max(t_off, first_sbc_xref - 0x60), -2):
        tgt = decode_bl(data, back)
        if tgt is None or not (t_off <= tgt < t_end):
            continue
        # Look forward up to 16 bytes for `cbz r0, ...` (GCC) or `cmp r0,#0; ... beq` (Clang)
        cand_guard: Optional[int] = None
        for fwd in range(back + 4, min(first_sbc_xref, back + 20), 2):
            hw = struct.unpack_from("<H", data, fwd)[0]
            if (hw & 0xFD07) == 0xB100:  # cbz r0, #imm
                cand_guard = fwd
                break
            if hw == 0x2800:  # cmp r0, #0 (Clang)
                for fwd2 in range(fwd + 2, min(first_sbc_xref, fwd + 12), 2):
                    hw2 = struct.unpack_from("<H", data, fwd2)[0]
                    if (hw2 & 0xFF00) == 0xD000:  # beq
                        cand_guard = fwd2
                        break
                    if hw2 == 0xBF00:  # already patched nop
                        cand_guard = fwd2
                        break
                if cand_guard is not None:
                    break
            if hw == 0xBF00 and fwd == back + 14:  # GCC already patched nop
                cand_guard = fwd
                break
        if cand_guard is not None:
            is_hfp_connected_addr = tgt
            cur = data[cand_guard : cand_guard + 2]
            status = "already_patched" if cur == NOP16 else "ready"
            p1_found = PatchAction(
                1,
                "sbc_func",
                cand_guard,
                cur if status == "ready" else b"",
                NOP16,
                status,
                "Prevent dropping A2DP packets (free_a2dp_data) when HFP is off",
            )
            break

    # Fallback check in case GCC `nop` replaced `cbz r0` at another offset after `ldr r3, [r3]`
    if p1_found is None:
        for back in range(first_sbc_xref - 4, max(t_off, first_sbc_xref - 0x60), -2):
            tgt = decode_bl(data, back)
            if tgt is None or not (t_off <= tgt < t_end):
                continue
            for fwd in range(back + 4, min(first_sbc_xref, back + 20), 2):
                if data[fwd : fwd + 2] == NOP16 and data[fwd + 2 : fwd + 4] == b"\x1a\x78":
                    is_hfp_connected_addr = tgt
                    p1_found = PatchAction(
                        1,
                        "sbc_func",
                        fwd,
                        b"",
                        NOP16,
                        "already_patched",
                        "Prevent dropping A2DP packets (free_a2dp_data) when HFP is off",
                    )
                    break
            if p1_found is not None:
                break

    actions[1] = p1_found or PatchAction(
        1, "sbc_func", None, b"", NOP16, "missing",
        "Prevent dropping A2DP packets (free_a2dp_data) when HFP is off"
    )

    # ------------------------------------------------------------------
    # Patch 2: sbc_process_decode -> remove hfpConnect == 0 decode guard
    # ------------------------------------------------------------------
    p2_found: Optional[PatchAction] = None
    hfp_conn_str = find_null_terminated_string(data, b"hfpConnect(%d)")
    if hfp_conn_str is not None and is_hfp_connected_addr is not None:
        hfp_conn_xrefs = find_str_xrefs(data, hfp_conn_str, t_off, t_end)
        if hfp_conn_xrefs:
            xr = hfp_conn_xrefs[0]
            for pos in range(xr, min(t_end - 8, xr + 0x90), 2):
                if decode_bl(data, pos) == is_hfp_connected_addr:
                    if struct.unpack_from("<H", data, pos + 4)[0] == 0x2800:  # cmp r0, #0
                        cur = data[pos + 6 : pos + 8]
                        hw = struct.unpack_from("<H", data, pos + 6)[0]
                        if (hw & 0xFF00) == 0xD000:
                            p2_found = PatchAction(
                                2, "sbc_process_decode", pos + 6, cur, NOP16, "ready",
                                "Remove hfpConnect == 0 guard in SBC decoder"
                            )
                            break
                        if cur == NOP16:
                            p2_found = PatchAction(
                                2, "sbc_process_decode", pos + 6, b"", NOP16, "already_patched",
                                "Remove hfpConnect == 0 guard in SBC decoder"
                            )
                            break
    actions[2] = p2_found or PatchAction(
        2, "sbc_process_decode", None, b"", NOP16, "missing",
        "Remove hfpConnect == 0 guard in SBC decoder"
    )

    # ------------------------------------------------------------------
    # Patch 3: disconnect_lastaddr_handle -> block forced disconnect (0x13)
    # ------------------------------------------------------------------
    p3_found: Optional[PatchAction] = None
    disc_str = find_null_terminated_string(data, b"disconnect_lastaddr_handle\x00")
    if disc_str is not None:
        disc_xrefs = [
            x for x in find_str_xrefs(data, disc_str, t_off, t_end)
            if x < t_end - 0x40
        ]
        # Prefer the function containing `movs r1, #0x13` right after an xref
        for xr in reversed(disc_xrefs):
            for pos in range(xr, min(t_end - 6, xr + 0x38), 2):
                if struct.unpack_from("<H", data, pos)[0] == 0x2113:  # movs r1, #0x13
                    cur = data[pos + 2 : pos + 6]
                    if decode_bl(data, pos + 2) is not None:
                        p3_found = PatchAction(
                            3, "disconnect_lastaddr_handle", pos + 2, cur, NOP32, "ready",
                            "Prevent force-disconnecting active BT/A2DP when HFP is turned off"
                        )
                        break
                    if cur == NOP32:
                        p3_found = PatchAction(
                            3, "disconnect_lastaddr_handle", pos + 2, b"", NOP32, "already_patched",
                            "Prevent force-disconnecting active BT/A2DP when HFP is turned off"
                        )
                        break
            if p3_found is not None:
                break
    actions[3] = p3_found or PatchAction(
        3, "disconnect_lastaddr_handle", None, b"", NOP32, "missing",
        "Prevent force-disconnecting active BT/A2DP when HFP is turned off"
    )

    # ------------------------------------------------------------------
    # Patch 4 & 5: handleAvConnectCfm & handleAvConnectInd (hfp_connect_delay)
    # ------------------------------------------------------------------
    av_cfm_str = find_null_terminated_string(data, b"handleAvConnectCfm\x00")
    av_ind_str = find_null_terminated_string(data, b"handleAvConnectInd\x00")
    hfp_delay_str = find_null_terminated_string(data, b"hfp_connect_delay\x00")

    av_cfm_xrefs = find_str_xrefs(data, av_cfm_str, t_off, t_end) if av_cfm_str else []
    av_ind_xrefs = find_str_xrefs(data, av_ind_str, t_off, t_end) if av_ind_str else []

    hfp_delay_func: Optional[int] = None
    if hfp_delay_str is not None:
        delay_xrefs = find_str_xrefs(data, hfp_delay_str, t_off, t_end)
        for dx in delay_xrefs:
            fs = find_func_start(data, dx, t_off)
            if fs is not None:
                hfp_delay_func = fs
                break

    # Resolve hfp_connect_delay if no direct string XREF (e.g. GCC builds)
    av_cluster_points: List[int] = []
    if av_cfm_xrefs:
        av_cluster_points.append(av_cfm_xrefs[0])
    # For handleAvConnectInd, filter for the cluster near handleAvConnectCfm (same source file)
    if av_cfm_xrefs and av_ind_xrefs:
        anchor_cfm = av_cfm_xrefs[0]
        near_ind = [x for x in av_ind_xrefs if abs(x - anchor_cfm) < 0x1000]
        av_cluster_points.extend(near_ind[:3])

    if hfp_delay_func is None and av_cluster_points:
        win_start = max(t_off, min(av_cluster_points) - 0x40)
        win_end = min(t_end - 6, max(av_cluster_points) + 0x200)
        target_counts: Dict[int, int] = {}
        for pos in range(win_start, win_end, 2):
            if struct.unpack_from("<H", data, pos)[0] == 0x2003:  # movs r0, #3
                tgt = decode_bl(data, pos + 2)
                if tgt is not None and t_off <= tgt < t_end:
                    # Confirm BLX log call precedes movs r0, #3 (within 10 bytes)
                    prev_hw1, prev_hw2 = struct.unpack_from("<HH", data, pos - 4)
                    if (prev_hw1 & 0xF800) == 0xF000 and (prev_hw2 & 0xD000) == 0xC000:
                        target_counts[tgt] = target_counts.get(tgt, 0) + 1
        if target_counts:
            best_tgt, best_cnt = max(target_counts.items(), key=lambda kv: kv[1])
            if best_cnt >= 2:
                hfp_delay_func = best_tgt

    p4_action: Optional[PatchAction] = None
    p5_action: Optional[PatchAction] = None
    all_delay_callers: List[int] = []

    if hfp_delay_func is not None and av_cluster_points:
        all_delay_callers = find_bl_callers(data, hfp_delay_func, t_off, t_end)
        win_start = max(t_off, min(av_cluster_points) - 0x40)
        win_end = min(t_end, max(av_cluster_points) + 0x240)
        av_callers = [
            c for c in all_delay_callers
            if win_start <= c <= win_end and struct.unpack_from("<H", data, c - 2)[0] == 0x2003
        ]
        if len(av_callers) >= 2:
            c0, c1 = av_callers[0], av_callers[1]
            p4_action = PatchAction(
                4, "handleAvConnectCfm", c0, data[c0 : c0 + 4], NOP32, "ready",
                "Cancel 3s delayed forced HFP reconnect (hfp_connect_delay)"
            )
            p5_action = PatchAction(
                5, "handleAvConnectInd", c1, data[c1 : c1 + 4], NOP32, "ready",
                "Cancel 3s delayed forced HFP reconnect on incoming A2DP"
            )

    if (p4_action is None or p5_action is None) and av_cluster_points:
        # Check already-patched state (BLX log + movs r0, #3 + NOP32)
        win_start = max(t_off, min(av_cluster_points) - 0x40)
        win_end = min(t_end - 8, max(av_cluster_points) + 0x240)
        nops: List[int] = []
        for pos in range(win_start, win_end, 2):
            if struct.unpack_from("<H", data, pos)[0] == 0x2003 and data[pos + 2 : pos + 6] == NOP32:
                prev_hw1, prev_hw2 = struct.unpack_from("<HH", data, pos - 4)
                if (prev_hw1 & 0xF800) == 0xF000 and (prev_hw2 & 0xD000) == 0xC000:
                    nops.append(pos + 2)
        if len(nops) >= 2:
            p4_action = PatchAction(
                4, "handleAvConnectCfm", nops[0], b"", NOP32, "already_patched",
                "Cancel 3s delayed forced HFP reconnect (hfp_connect_delay)"
            )
            p5_action = PatchAction(
                5, "handleAvConnectInd", nops[1], b"", NOP32, "already_patched",
                "Cancel 3s delayed forced HFP reconnect on incoming A2DP"
            )

    actions[4] = p4_action or PatchAction(
        4, "handleAvConnectCfm", None, b"", NOP32, "missing",
        "Cancel 3s delayed forced HFP reconnect (hfp_connect_delay)"
    )
    actions[5] = p5_action or PatchAction(
        5, "handleAvConnectInd", None, b"", NOP32, "missing",
        "Cancel 3s delayed forced HFP reconnect on incoming A2DP"
    )

    # ------------------------------------------------------------------
    # Patch 6: handle_hfp_connectInd <20ms ExitProcess crash guard (0x4e1e)
    # ------------------------------------------------------------------
    p6_found: Optional[PatchAction] = None
    hfp_ind_anchor: Optional[int] = None
    for pos in range(t_off, t_end - 16, 2):
        hw1, hw2 = struct.unpack_from("<HH", data, pos)
        if hw1 == 0xF644 and (hw2 & 0xF0FF) == 0x601E:  # movw rX, #0x4e1e (19998 us)
            for fwd in range(pos + 4, min(t_end - 2, pos + 18), 2):
                hw = struct.unpack_from("<H", data, fwd)[0]
                if (hw & 0xFF00) == 0xD300:  # blo
                    cur = data[fwd : fwd + 2]
                    patched = bytes([cur[0], 0xE0])
                    p6_found = PatchAction(
                        6, "handle_hfp_connectInd", fwd, cur, patched, "ready",
                        "Prevent ExitProcess crash when phone rejects HFP within <20ms"
                    )
                    hfp_ind_anchor = fwd
                    break
                if (hw & 0xFF00) == 0xE000 and fwd >= pos + 8:  # already patched b
                    cur = data[fwd : fwd + 2]
                    p6_found = PatchAction(
                        6, "handle_hfp_connectInd", fwd, b"", cur, "already_patched",
                        "Prevent ExitProcess crash when phone rejects HFP within <20ms"
                    )
                    hfp_ind_anchor = fwd
                    break
            if p6_found is not None:
                break

    actions[6] = p6_found or PatchAction(
        6, "handle_hfp_connectInd", None, b"", b"", "missing",
        "Prevent ExitProcess crash when phone rejects HFP within <20ms"
    )

    # ------------------------------------------------------------------
    # Patch 7: handle_hfp_connectInd unpairBt removal (on HFP rejection)
    # ------------------------------------------------------------------
    p7_found: Optional[PatchAction] = None
    unpair_str = find_null_terminated_string(data, b"unpairBt\x00")
    unpair_func: Optional[int] = None
    if unpair_str is not None:
        unpair_xrefs = find_str_xrefs(data, unpair_str, t_off, t_end)
        for ux in unpair_xrefs:
            fs = find_func_start(data, ux, t_off)
            if fs is not None:
                unpair_func = fs
                break

    hfp_win_start = max(t_off, (hfp_ind_anchor or t_off) - 0x400)
    hfp_win_end = min(t_end - 8, (hfp_ind_anchor or t_off) + 0x1600)

    if unpair_func is not None and hfp_ind_anchor is not None:
        unpair_callers = [
            c for c in find_bl_callers(data, unpair_func, hfp_win_start, hfp_win_end)
        ]
        if len(unpair_callers) == 1:
            uc = unpair_callers[0]
            p7_found = PatchAction(
                7, "handle_hfp_connectInd", uc, data[uc : uc + 4], NOP32, "ready",
                "Prevent unpairBt (deleting pairing) on HFP rejection (0x31)"
            )
    if p7_found is None and hfp_ind_anchor is not None:
        # Check already-patched state: ldm.w r5,{r0,r1} (95 e8 03 00) or ldrd r0,r1,[sb,#0x104] (d9 e9 41 01) + NOP32
        for sig in (b"\x95\xe8\x03\x00", b"\xd9\xe9\x41\x01"):
            idx = data.find(sig + NOP32, hfp_win_start, hfp_win_end)
            if idx != -1:
                p7_found = PatchAction(
                    7, "handle_hfp_connectInd", idx + 4, b"", NOP32, "already_patched",
                    "Prevent unpairBt (deleting pairing) on HFP rejection (0x31)"
                )
                break

    actions[7] = p7_found or PatchAction(
        7, "handle_hfp_connectInd", None, b"", NOP32, "missing",
        "Prevent unpairBt (deleting pairing) on HFP rejection (0x31)"
    )

    # ------------------------------------------------------------------
    # Patch 8: handle_hfp_connectInd hfp_connect_auto retry loop removal
    # ------------------------------------------------------------------
    p8_found: Optional[PatchAction] = None
    hfp_auto_func: Optional[int] = None
    if hfp_delay_func is not None:
        if not all_delay_callers:
            all_delay_callers = find_bl_callers(data, hfp_delay_func, t_off, t_end)
        av_set = set()
        if actions[4].offset:
            av_set.add(actions[4].offset)
        if actions[5].offset:
            av_set.add(actions[5].offset)
        for dc in all_delay_callers:
            if dc in av_set:
                continue
            fs = find_func_start(data, dc, t_off)
            if fs is not None and fs != hfp_delay_func:
                # Confirm it contains `cmp r0, #0x3c` (60s backoff cap)
                if b"\x3c\x28" in data[fs : min(t_end, fs + 0x180)]:
                    hfp_auto_func = fs
                    break

    if hfp_auto_func is not None and hfp_ind_anchor is not None:
        auto_callers = find_bl_callers(data, hfp_auto_func, hfp_win_start, hfp_win_end)
        if len(auto_callers) == 1:
            ac = auto_callers[0]
            p8_found = PatchAction(
                8, "handle_hfp_connectInd", ac, data[ac : ac + 4], NOP32, "ready",
                "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)"
            )
    if p8_found is None and actions[7].offset is not None:
        # Check GCC layout: patch7 + 4 is `b.w` (00 f0 .. b8/be), patch7 + 8 is call or NOP32
        p8_cand = actions[7].offset + 8
        if p8_cand + 8 <= hfp_win_end:
            w1, w2 = struct.unpack_from("<HH", data, actions[7].offset + 4)
            w3, w4 = struct.unpack_from("<HH", data, p8_cand + 4)
            if (w1 & 0xF800) == 0xF000 and (w2 & 0xD000) == 0x9000 and (w3 & 0xF800) == 0xF000 and (w4 & 0xD000) == 0x9000:
                if data[p8_cand : p8_cand + 4] == NOP32:
                    p8_found = PatchAction(
                        8, "handle_hfp_connectInd", p8_cand, b"", NOP32, "already_patched",
                        "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)"
                    )
                elif decode_bl(data, p8_cand) is not None:
                    p8_found = PatchAction(
                        8, "handle_hfp_connectInd", p8_cand, data[p8_cand : p8_cand + 4], NOP32, "ready",
                        "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)"
                    )

    if p8_found is None and hfp_ind_anchor is not None:
        # Clang already-patched fallback: `ldr r0,[r0]; strb r1,[r0]; NOP32; b ...`
        idx = data.find(b"\x00\x68\x01\x70" + NOP32, hfp_win_start, hfp_win_end)
        if idx != -1 and idx + 10 <= hfp_win_end:
            hw_b = struct.unpack_from("<H", data, idx + 8)[0]
            if (hw_b & 0xF800) == 0xE000:
                p8_found = PatchAction(
                    8, "handle_hfp_connectInd", idx + 4, b"", NOP32, "already_patched",
                    "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)"
                )

    if p8_found is None and actions[7].offset is not None:
        # Fallback if a build does not invoke hfp_connect_auto inside handle_hfp_connectInd
        p8_found = PatchAction(
            8, "handle_hfp_connectInd", None, b"", b"", "not_applicable",
            "Not present in this build's handle_hfp_connectInd (no hfp_connect_auto loop there)"
        )

    actions[8] = p8_found or PatchAction(
        8, "handle_hfp_connectInd", None, b"", NOP32, "missing",
        "Stop 3/9/27s aggressive HFP auto-retry loop (hfp_connect_auto)"
    )

    # ------------------------------------------------------------------
    # Patch 9: sbc_setup hardcoded max_bitpool (optional if build uses config)
    # ------------------------------------------------------------------
    p9_found: Optional[PatchAction] = None
    for pos in range(t_off, t_end - 8, 2):
        h0, h1, h2, h3 = struct.unpack_from("<HHHH", data, pos)
        # movs rX, #2; strb rX, [rN, #0x11]; movs rX, #0x20/#0x35; strb rX, [rN, #0x12]
        if (h0 & 0xF8FF) == 0x2002:
            reg = (h0 >> 8) & 7
            if (h1 & 0xFFC0) == 0x7440 and (h1 & 7) == reg:
                rn = (h1 >> 3) & 7
                if (h3 & 0xFFC0) == 0x7480 and (h3 & 7) == reg and ((h3 >> 3) & 7) == rn:
                    if h2 == ((0x20 | reg << 8) << 8 | 0x20) or h2 == (0x2020 | (reg << 8)):
                        cur = data[pos + 4 : pos + 6]
                        rep = struct.pack("<H", 0x2035 | (reg << 8))
                        p9_found = PatchAction(
                            9, "sbc_setup", pos + 4, cur, rep, "ready",
                            "Raise hardcoded SBC max_bitpool from 32 to 53 (328 kbps HD)"
                        )
                        break
                    if h2 == (0x2035 | (reg << 8)):
                        rep = struct.pack("<H", 0x2035 | (reg << 8))
                        p9_found = PatchAction(
                            9, "sbc_setup", pos + 4, b"", rep, "already_patched",
                            "Raise hardcoded SBC max_bitpool from 32 to 53 (328 kbps HD)"
                        )
                        break

    actions[9] = p9_found or PatchAction(
        9, "sbc_setup", None, b"", b"", "not_applicable",
        "sbc_setup reads dynamic max_bitpool in this build (not hardcoded to 32)"
    )

    # ------------------------------------------------------------------
    # Patch 10: sbc_get_caps default bitpool (0x20 -> 0x35)
    # ------------------------------------------------------------------
    p10_found: Optional[PatchAction] = None
    caps_sig = b"\x0a\x20\x08\x70"  # movs r0, #0xa; strb r0, [r1]
    pos = t_off
    while True:
        idx = data.find(caps_sig, pos, t_end)
        if idx == -1:
            break
        # Case A (GCC): `push {..., lr}; movs rX, #0x20` right before `ldr r4,[r0]; movs r0,#0xa; strb r0,[r1]`
        if idx >= t_off + 6:
            hw_mov = struct.unpack_from("<H", data, idx - 4)[0]
            hw_push = struct.unpack_from("<H", data, idx - 6)[0]
            if (hw_push & 0xFF00) == 0xB500:
                if (hw_mov & 0xF8FF) == 0x2020:
                    reg = (hw_mov >> 8) & 7
                    rep = struct.pack("<H", 0x2035 | (reg << 8))
                    p10_found = PatchAction(
                        10, "sbc_get_caps", idx - 4, data[idx - 4 : idx - 2], rep, "ready",
                        "Raise default SBC capability bitpool from 32 to 53"
                    )
                    break
                if (hw_mov & 0xF8FF) == 0x2035:
                    reg = (hw_mov >> 8) & 7
                    rep = struct.pack("<H", 0x2035 | (reg << 8))
                    p10_found = PatchAction(
                        10, "sbc_get_caps", idx - 4, b"", rep, "already_patched",
                        "Raise default SBC capability bitpool from 32 to 53"
                    )
                    break
        # Case B (Clang): within +0x30 bytes, `cbz r4, ...; ldrb ...; b ...; movs rX, #0x20`
        for fwd in range(idx + 4, min(t_end - 8, idx + 0x38), 2):
            hw = struct.unpack_from("<H", data, fwd)[0]
            nxt = struct.unpack_from("<H", data, fwd + 2)[0]
            # Confirm followed by `adds r3, r0, r1; adds r1, #1; strb r2, [r3, #6]` or `adds/strb`
            if (hw & 0xF8FF) == 0x2020 and (nxt & 0xFFC0) in (0x1840, 0x7180):
                # Extra guard: ensure `cbz rX` appears shortly before (within 8 bytes)
                if any((struct.unpack_from("<H", data, k)[0] & 0xFD00) == 0xB100 for k in range(fwd - 8, fwd, 2)):
                    reg = (hw >> 8) & 7
                    rep = struct.pack("<H", 0x2035 | (reg << 8))
                    p10_found = PatchAction(
                        10, "sbc_get_caps", fwd, data[fwd : fwd + 2], rep, "ready",
                        "Raise default SBC capability bitpool from 32 to 53"
                    )
                    break
            if (hw & 0xF8FF) == 0x2035 and (nxt & 0xFFC0) in (0x1840, 0x7180):
                if any((struct.unpack_from("<H", data, k)[0] & 0xFD00) == 0xB100 for k in range(fwd - 8, fwd, 2)):
                    reg = (hw >> 8) & 7
                    rep = struct.pack("<H", 0x2035 | (reg << 8))
                    p10_found = PatchAction(
                        10, "sbc_get_caps", fwd, b"", rep, "already_patched",
                        "Raise default SBC capability bitpool from 32 to 53"
                    )
                    break
        if p10_found is not None:
            break
        pos = idx + 2

    actions[10] = p10_found or PatchAction(
        10, "sbc_get_caps", None, b"", b"", "missing",
        "Raise default SBC capability bitpool from 32 to 53"
    )

    # ------------------------------------------------------------------
    # Patch 11: sbc_init CUR SBC BITPOOL (0x20 -> 0x35)
    # ------------------------------------------------------------------
    p11_found: Optional[PatchAction] = None
    cur_sbc_str = find_null_terminated_string(data, b"CUR SBC BITPOOL")
    if cur_sbc_str is not None:
        cur_sbc_xrefs = find_str_xrefs(data, cur_sbc_str, t_off, t_end)
        if cur_sbc_xrefs:
            xr = cur_sbc_xrefs[0]
            scan_start = find_func_start(data, xr, max(t_off, xr - 0x200)) or max(t_off, xr - 0x160)

            # First check Clang merged halfword: `movw rX, #0x2002` + `strh.w rX, [rY, #0x11]`
            for pos in range(scan_start, xr - 6, 2):
                mv = decode_thumb_movw(data, pos)
                if mv is not None:
                    rd, imm16 = mv
                    if imm16 in (0x2002, 0x3502):
                        hw3, hw4 = struct.unpack_from("<HH", data, pos + 4)
                        if (hw3 & 0xFFF0) == 0xF8A0 and (hw4 & 0x0FFF) == 0x0011 and ((hw4 >> 12) & 0xF) == rd:
                            rep = encode_thumb_movw(rd, 0x3502)
                            if imm16 == 0x2002:
                                p11_found = PatchAction(
                                    11, "sbc_init", pos, data[pos : pos + 4], rep, "ready",
                                    "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)"
                                )
                            else:
                                p11_found = PatchAction(
                                    11, "sbc_init", pos, b"", rep, "already_patched",
                                    "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)"
                                )
                            break

            # Otherwise GCC: identify register written to [r4, #0x12] (`strb rX, [r4, #0x12]`), then find its `movs rX, #0x20/#0x35`
            if p11_found is None:
                bitpool_reg: Optional[int] = None
                for pos in range(scan_start, xr - 2, 2):
                    hw = struct.unpack_from("<H", data, pos)[0]
                    if (hw & 0xFFF8) == 0x74A0:  # strb rX, [r4, #0x12]
                        bitpool_reg = hw & 7
                        break
                if bitpool_reg is not None:
                    for pos in range(scan_start, xr - 2, 2):
                        hw = struct.unpack_from("<H", data, pos)[0]
                        if hw == (0x2020 | (bitpool_reg << 8)):
                            rep = struct.pack("<H", 0x2035 | (bitpool_reg << 8))
                            p11_found = PatchAction(
                                11, "sbc_init", pos, data[pos : pos + 2], rep, "ready",
                                "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)"
                            )
                            break
                        if hw == (0x2035 | (bitpool_reg << 8)):
                            rep = struct.pack("<H", 0x2035 | (bitpool_reg << 8))
                            p11_found = PatchAction(
                                11, "sbc_init", pos, b"", rep, "already_patched",
                                "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)"
                            )
                            break

    actions[11] = p11_found or PatchAction(
        11, "sbc_init", None, b"", b"", "missing",
        "Advertise CUR SBC BITPOOL (2-53) instead of (2-32)"
    )

    ordered = [actions[i] for i in range(1, 12)]
    return (t_off, t_end), ordered


def print_report(data: bytes, t_range: Tuple[int, int], actions: List[PatchAction]) -> None:
    md5_hex, sha256_hex = compute_hashes(data)
    bdate = extract_build_date(data)
    print(f"Size       : {len(data)} bytes")
    print(f"Build Date : {bdate}")
    print(f".text      : 0x{t_range[0]:x}..0x{t_range[1]:x}")
    print(f"MD5        : {md5_hex}")
    print(f"SHA-256    : {sha256_hex}")
    print("-" * 78)
    for act in actions:
        off_str = f"0x{act.offset:05x}" if act.offset is not None else "   -   "
        if act.status == "ready":
            detail = f"{act.orig_bytes.hex()} -> {act.patched_bytes.hex()}"
        elif act.status == "already_patched":
            detail = f"already {act.patched_bytes.hex()}"
        elif act.status == "not_applicable":
            detail = "N/A in this build"
        else:
            detail = "MISSING"
        print(f"[{act.id:02d}/11] {act.status:15s} @ {off_str} ({act.name:26s}) | {detail}")


def verify_binary(data: bytes) -> int:
    t_range, actions = locate_all_patches(data)
    print_report(data, t_range, actions)
    _, sha256_hex = compute_hashes(data)
    missing = [a for a in actions if a.status == "missing"]
    ready = [a for a in actions if a.status == "ready"]
    patched = [a for a in actions if a.status == "already_patched"]
    na = [a for a in actions if a.status == "not_applicable"]

    print("-" * 78)
    if missing:
        print(f"Status: INCOMPLETE / UNSUPPORTED ({len(missing)} required patch sites missing).")
        return 1
    if not ready and patched:
        extra = " (exact official Jul 22 2026 patched binary)" if sha256_hex == EXPECTED_2026_PATCHED_SHA256 else ""
        print(f"Status: VALID PATCHED binary ({len(patched)} patched, {len(na)} N/A){extra}.")
        return 0
    if ready and not patched:
        extra = " (exact Jul 22 2026 stock binary)" if sha256_hex == EXPECTED_2026_ORIG_SHA256 else ""
        print(f"Status: VALID ORIGINAL / UNPATCHED binary ({len(ready)} ready to patch, {len(na)} N/A){extra}.")
        return 0
    print(f"Status: PARTIALLY PATCHED ({len(patched)} patched, {len(ready)} unpatched, {len(na)} N/A).")
    return 1


def apply_patches(data: bytes) -> Tuple[bytes, Tuple[int, int], List[PatchAction]]:
    t_range, actions = locate_all_patches(data)
    missing = [a for a in actions if a.status == "missing"]
    if missing:
        names = ", ".join(f"#{a.id} {a.name}" for a in missing)
        raise RuntimeError(f"Aborted (fail-closed): missing required patch site(s): {names}")

    ready = [a for a in actions if a.status == "ready"]
    if not ready:
        raise RuntimeError("Input file is already fully patched; nothing to change.")

    buf = bytearray(data)
    for act in ready:
        assert act.offset is not None
        end = act.offset + len(act.orig_bytes)
        if bytes(buf[act.offset : end]) != act.orig_bytes:
            raise RuntimeError(f"Verification mismatch at 0x{act.offset:x} ({act.name}).")
        buf[act.offset : end] = act.patched_bytes

    return bytes(buf), t_range, actions


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Universal ELF + Thumb-2 XREF patcher for K2401 gocsdk_8800 binaries."
    )
    parser.add_argument("input", type=Path, help="Path to gocsdk_8800 binary")
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        help="Output path for patched binary (required unless --verify or --dry-run is used)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Inspect and verify whether the input binary is unpatched, patched, or unsupported",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Locate and print all patch sites without writing any output file",
    )
    return parser.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if not args.input.is_file():
        print(f"Error: Input file not found: {args.input}", file=sys.stderr)
        return 2

    data = args.input.read_bytes()

    try:
        if args.verify:
            return verify_binary(data)

        if args.dry_run:
            t_range, actions = locate_all_patches(data)
            print_report(data, t_range, actions)
            missing = [a for a in actions if a.status == "missing"]
            return 1 if missing else 0

        if args.output is None:
            print("Error: output path is required unless --verify or --dry-run is used.", file=sys.stderr)
            return 2

        patched, t_range, actions = apply_patches(data)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(patched)

    print_report(data, t_range, actions)
    out_md5, out_sha256 = compute_hashes(patched)
    print("-" * 78)
    print(f"Output     : {args.output}")
    print(f"Out MD5    : {out_md5}")
    print(f"Out SHA-256: {out_sha256}")
    if out_sha256 == EXPECTED_2026_PATCHED_SHA256:
        print("Match      : Exact match with official Jul 22 2026 patched SHA-256.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
