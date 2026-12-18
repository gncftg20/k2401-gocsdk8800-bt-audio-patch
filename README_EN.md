# K2401 `gocsdk_8800` Bluetooth HFP Decoupling & HD Audio (SBC Bitpool 53) Patch

[🇹🇷 Türkçe](README.md) | [🇬🇧 English](README_EN.md)

An **11-point ARM Thumb-2 binary patch**, reproducible Python patcher, and step-by-step ADB installation guide for the `gocsdk_8800` (`BLINK_8800` / Realtek RTL8822CS, build: `Jul 22 2026 15:41:34`) Bluetooth daemon on **CM215 motherboard / Allwinner A133 (`sun50iw10p1` / `ceres-b3`) / Nuoweida K2401 (`K2401/K2401P/K2401M`, Android 10, `armeabi-v7a`)** head units.

> [!NOTE]
> **Tested Device:** CM215 motherboard / Allwinner A133 / K2401 head unit (sold in Turkey as a **Cadence single-DIN multimedia** unit).
> **AI-Assisted Development:** The reverse-engineering analysis, 11-point ARM Thumb-2 binary patch, Python patcher script, and documentation were created with **AI assistance** and verified on real hardware.

---

## Problems Addressed

The stock `gocsdk_8800` binary suffers from four chronic issues:

1. **Artificial A2DP–HFP Dependency:** The head unit forces the Hands-Free Profile (**Calls / HFP**) to be active for A2DP music playback, which frequently traps audio in low-bandwidth mono/16 kHz call routing.
2. **Complete Silence When Calls (HFP) Are Disabled:** Turning off **Calls** while keeping **Audio / Media** enabled on the phone causes:
   - `sbc_func` to discard incoming A2DP audio packets (`free_a2dp_data`).
   - `sbc_process_decode` to abort SBC decoding due to `hfpConnect(0)`.
3. **Forced Disconnect, Daemon Crash & Unpairing:** When HFP is disabled or rejected by the phone (`0x31` / `<20ms`):
   - `disconnect_lastaddr_handle` tears down the active Bluetooth/A2DP link.
   - `handle_hfp_connectInd` crashes the Bluetooth daemon via `ExitProcess`, deletes the pairing (`unpairBt`), and enters an aggressive 3/9/27s reconnect loop (`hfp_connect_auto`).
4. **Low Audio Quality Cap (`SBC BITPOOL 32`):** The daemon caps SBC negotiation at `Bitpool 32` (~229 kbps), rolling off high frequencies and degrading clarity.

**What this patch does:**
- Fully decouples **A2DP Stereo Music** from **HFP (Calls)**: disabling "Calls" on your phone will no longer mute music, drop Bluetooth, crash `nwdbt`, or delete pairing.
- Raises the **SBC Bitpool cap from `32` to `53` (~328 kbps HD SBC)** for full-spectrum `44.1 kHz / 16-bit / Stereo` audio.

---

## Compatibility

* **Pre-Patched Binary (`bin/gocsdk_8800_patched`):** Built from the `Jul 22 2026` binary; works directly on **K2401 (`CM215` / Allwinner A133 / Android 10 `armeabi-v7a`)** head units using the `gocsdk_8800` Bluetooth daemon.
* **Other Builds (2023 / 2025, etc.):** If your unit runs a different `gocsdk_8800` build date, back up your stock binary to `/data/local/tmp` first and either flash the pre-built `gocsdk_8800_patched` from [Releases](../../releases) **or** patch your own pulled file in-place using the universal `patch_gocsdk_8800.py` script (`--dry-run` / `--verify`).
* *(Exact SHA-256 checksums for release binaries are automatically displayed by GitHub next to each asset on the [Releases](../../releases) page.)*

---

## 11-Point ARM Thumb-2 Patch Table

All patches are applied in-place without changing the ELF structure or file size:

| # | File Offset | Function | Original Bytes (Asm) | Patched Bytes (Asm) | Purpose |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | `0x6eca4` | `sbc_func` | `08 b1` (`cbz r0, #0x6ecaa`) | `00 bf` (`nop`) | Prevent dropping A2DP packets (`free_a2dp_data`) when HFP is off. |
| **2** | `0x6ef3e` | `sbc_process_decode` | `d6 d0` (`beq #0x6eeee`) | `00 bf` (`nop`) | Remove `hfpConnect == 0` guard in SBC decoder. |
| **3** | `0x647cc` | `disconnect_lastaddr_handle` | `43 f0 36 ff` (`bl #0xa863c`) | `00 bf 00 bf` (`nop; nop`) | Prevent force-disconnecting active BT/A2DP when HFP is disabled. |
| **4** | `0x6fa56` | `handleAvConnectCfm` | `f5 f7 f5 f9` (`bl #0x64e44`) | `00 bf 00 bf` (`nop; nop`) | Cancel 3s delayed forced HFP reconnect (`hfp_connect_delay`). |
| **5** | `0x6fbbe` | `handleAvConnectInd` | `f5 f7 41 f9` (`bl #0x64e44`) | `00 bf 00 bf` (`nop; nop`) | Cancel 3s delayed forced HFP reconnect on incoming A2DP. |
| **6** | `0x692e2` | `handle_hfp_connectInd` | `7b d3` (`blo #0x693dc`) | `7b e0` (`b #0x693dc`) | Prevent `ExitProcess` crash when phone rejects HFP within `<20ms`. |
| **7** | `0x694e8` | `handle_hfp_connectInd` | `fa f7 26 fe` (`bl #0x64138`) | `00 bf 00 bf` (`nop; nop`) | Prevent `unpairBt` (deleting BT bond) on HFP rejection (`0x31`). |
| **8** | `0x694f0` | `handle_hfp_connectInd` | `fb f7 08 fd` (`bl #0x64f04`) | `00 bf 00 bf` (`nop; nop`) | Stop 3/9/27s aggressive HFP auto-retry loop (`hfp_connect_auto`). |
| **9** | `0x6e75e` | `sbc_setup` | `20 23` (`movs r3, #0x20`) | `35 23` (`movs r3, #0x35`) | Raise SBC `max_bitpool` cap from `32` to **`53` (328 kbps HD)**. |
| **10** | `0x6e772` | `sbc_get_caps` | `20 25` (`movs r5, #0x20`) | `35 25` (`movs r5, #0x35`) | Raise default SBC capability bitpool from `32` to **`53`**. |
| **11** | `0x6eb7a` | `sbc_init` | `20 27` (`movs r7, #0x20`) | `35 27` (`movs r7, #0x35`) | Advertise `CUR SBC BITPOOL (2-53)` instead of `(2-32)`. |

---

## Usage Options

### Option A: Use the Pre-Patched Binary
A verified patched binary is included at `bin/gocsdk_8800_patched`.

Verify it locally:
```bash
python patch_gocsdk_8800.py --verify bin/gocsdk_8800_patched
```

### Option B: Patch Your Own Pulled Binary (Universal XREF Patcher)
Pull your head unit's existing `gocsdk_8800` (2023, 2025, 2026, or similar builds) and patch it specifically for your binary with the universal script:

```bash
adb pull /system/bin/gocsdk_8800 ./gocsdk_8800

# Optional dry-run check (scans all patch sites without writing any output)
python patch_gocsdk_8800.py --dry-run ./gocsdk_8800

# Apply patches and verify output
python patch_gocsdk_8800.py ./gocsdk_8800 ./gocsdk_8800_patched
python patch_gocsdk_8800.py --verify ./gocsdk_8800_patched
```

### Will the Python Script Work for Everyone?
* **Universal XREF + Signature Scanning:** `patch_gocsdk_8800.py` no longer relies on hardcoded offsets. It parses the ELF `.text` section, resolves Thumb-2 PC-relative string XREFs (`sbc_func`, `hfpConnect(%d)`, `disconnect_lastaddr_handle`, `handleAvConnectCfm`, `handleAvConnectInd`, `unpairBt`, `CUR SBC BITPOOL`), traces call targets, and verifies machine-code patterns dynamically.
* **Verified Builds:** Tested across real **`Dec 19 2023` (GCC)**, **`Jul 7 2025` (Clang)**, and **`Jul 22 2026` (GCC)** `gocsdk_8800` binaries—reproducing the exact `Jul 22 2026` patched binary byte-for-byte while failing closed on incompatible binaries (such as `gocsdk_xr829`).
* **Alternative:** Users can also back up their stock binary to `/data/local/tmp` and directly flash the pre-built `gocsdk_8800_patched` (`Jul 22 2026` build) from [Releases](../../releases).

---

## Step-by-Step ADB Installation Guide (Including 35 MB `/system` Expansion)

### Why `adb remount` Fails and `No space left on device` Occurs
1. **`adb remount is not allowed in user version`:** Android 10 `user` builds disable standard `adb remount`.
2. **0 Bytes Free Space (`No space left on device` / `Read-only file system`):** Under Android 10 **System-as-Root (SAR)**, `/system` is mounted on `/`. The factory image is sized with **0 bytes of free space**, so copying a file or keeping a `.bak` on `/` fails immediately.

Follow these steps to remount `/`, expand `/system` by **~35 MB** using `resize2fs`, and install safely:

### 1. Connect via ADB
> [!TIP]
> On K2401 head units, ADB over TCP port `5555` is generally left open by default. All you need to do is enable **USB Debugging** inside **Developer Options** on the head unit, connect both the head unit and your PC to the **same Wi-Fi network** (or mobile hotspot), and replace `<HEAD_UNIT_IP>` below with the head unit's IP address.

```bash
adb connect <HEAD_UNIT_IP>:5555
adb devices
```

### 2. Gain Root & Remount `/` Read-Write
```bash
adb root
adb shell "mount -o rw,remount /"
```
> If `adb root` is unavailable and your unit uses `su`, wrap the shell commands in `adb shell "su -c '...'"`.

### 3. Expand `/system` by ~35 MB (`resize2fs`)
```bash
adb shell "resize2fs /dev/block/by-name/system"
adb shell "df -h /"
```
> `resize2fs` extends the ext4 filesystem into unused partition blocks without wiping settings or user data, freeing ~35 MB permanently.

### 4. Back Up the Original Binary to `/data/local/tmp`
```bash
adb shell "cp /system/bin/gocsdk_8800 /data/local/tmp/gocsdk_8800.backup"
```

### 5. Push, Install, and Restore Permissions & SELinux Context
```bash
adb push bin/gocsdk_8800_patched /data/local/tmp/gocsdk_8800
adb shell "cp /data/local/tmp/gocsdk_8800 /system/bin/gocsdk_8800"
adb shell "chmod 0755 /system/bin/gocsdk_8800 && chown root:shell /system/bin/gocsdk_8800 && chcon u:object_r:system_file:s0 /system/bin/gocsdk_8800"
```

### 6. Verify Permissions and Reboot
Confirm the file size and permissions (`-rwxr-xr-x`):
```bash
adb shell "ls -l /system/bin/gocsdk_8800"
```
Then reboot:
```bash
adb reboot
```

---

## Post-Install Verification

### 1. Verify Bitpool 53 in Logcat
> [!NOTE]
> The stock vendor binary contains a literal typo in its format string at `0x13f45c`: `bitpoop(%d-->%d)`. Filter on `bitpo` so the line is captured cleanly.

- **Windows (PowerShell / CMD):**
  ```powershell
  adb logcat -s nwdbt | findstr /I "bitpo"
  ```
- **Linux / macOS:**
  ```bash
  adb logcat -s nwdbt | grep -i "bitpo"
  ```

When Bluetooth music starts playing, you should see:
```text
D nwdbt : sbc_init CUR SBC BITPOOL (2-53)
D nwdbt : sbc_remote_caps bitpoop(2-->53) freq(44100) channels(2) bits(16)
```

### 2. HFP-Off Independence Test
1. On your phone, go to **Settings → Bluetooth → Head Unit (gear icon)**.
2. Turn **OFF** **"Calls"** (HFP) and leave only **"Audio / Media"** (A2DP) enabled.
3. Open **BT Music** on the head unit and play music from your phone.
4. Confirm stereo audio plays continuously without muting, disconnecting, or unpairing.

### Quick Log FAQ
- **Why does the log say `A2dpIn 177493 byte/s`? Is that 177 kbps?**
  No. That is the **uncompressed decoded PCM stream rate** (`44100 Hz × 2 bytes × 2 channels = 176,400 bytes/s ≈ 1.41 Mbps`), not the compressed Bluetooth bitrate.
- **Why does the log say `E nwdbt : blink_socket_pcm_open error: rate 44100 channel 2 bit 16`?**
  In the vendor binary, the word `error` is hardcoded in the debug format string (`"%s error: rate %d channel %d bit %d"`). It is harmless when opening at 44.1 kHz, 2 channels, 16-bit.

---

## Known Issues

* **Zlink Background Android Auto Requests:** Even when Zlink is closed, it continues sending Android Auto connection requests to the phone in the background, though it does not actually connect.
* **Very Rare Silent BT Audio:** On very rare occasions (observed ~2 times in 2 months), music audio may not play even though Bluetooth is connected; toggling Bluetooth or reopening the BT Music app resolves it.

---

## Rollback

To restore your backed-up stock binary at any time:

```bash
adb root
adb shell "mount -o rw,remount / && cp /data/local/tmp/gocsdk_8800.backup /system/bin/gocsdk_8800 && chmod 0755 /system/bin/gocsdk_8800 && chown root:shell /system/bin/gocsdk_8800 && chcon u:object_r:system_file:s0 /system/bin/gocsdk_8800"
adb reboot
```

---

## License & Disclaimer

- The Python patcher (`patch_gocsdk_8800.py`) and documentation in this repository are licensed under the **MIT License**.
- The `gocsdk_8800` binary remains the property of its original vendor and is patched/distributed solely for interoperability and bug-fix purposes.
- Modifying `/system` is done at your own risk. Always create a backup and verify checksums before rebooting.
