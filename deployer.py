#!/usr/bin/env python3
"""
deployer.py — DOOM Deployment Pipeline for Cyberdeck Badge Assessor
Part of the flipper-heltec-pi project.

Handles: toolchain detection/installation, binary download + verification,
WAD file acquisition (FreeDOOM), and flashing to the target device.

Supported platforms:
  ESP32 / ESP32-S3 / ESP32-S2 → esptool.py + doom-espidf binary
  RP2040 / Pi Pico            → picotool or UF2 file copy
  STM32F4 / F7 / H7           → openocd or dfu-util
  Linux SBC (Pi, etc.)        → apt or Flatpak / native install

IMPORTANT: This module never auto-executes. The caller must explicitly call
deploy() after receiving informed consent from the user.
"""

import hashlib
import json
import logging
import os
import platform
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Optional

log = logging.getLogger("badge_assessor.deployer")

# ─── Binary / WAD Registry ────────────────────────────────────────────────────
# All entries point to official GitHub release assets.
# sha256 fields are verified before flashing — set to None to skip (not recommended).

DOOM_BINARIES = {
    # ── ESP32 (original, with PSRAM) ──────────────────────────────────────────
    "esp32": {
        "port_name": "doom-espidf",
        "source_url": "https://github.com/nicowillis/doom-espidf",
        "notes": "Requires 4MB PSRAM. Uses SPI TFT (ILI9341). WAD goes on SPIFFS.",
        "flash_method": "esptool",
        "flash_address": "0x0",
        "files": [
            # Update URL to latest release asset when available
            {
                "url": "https://github.com/nicowillis/doom-espidf/releases/latest/download/doom-espidf.bin",
                "dest": "doom-espidf.bin",
                "sha256": None,
                "description": "doom-espidf main firmware binary",
            }
        ],
        "wad_target": "spiffs",
        "chip": "esp32",
    },
    # ── ESP32-S3 ──────────────────────────────────────────────────────────────
    "esp32-s3": {
        "port_name": "doom-espidf (S3)",
        "source_url": "https://github.com/nicowillis/doom-espidf",
        "notes": "ESP32-S3 variant. 8MB PSRAM recommended. Better audio + USB HID.",
        "flash_method": "esptool",
        "flash_address": "0x0",
        "files": [
            {
                "url": "https://github.com/nicowillis/doom-espidf/releases/latest/download/doom-espidf-s3.bin",
                "dest": "doom-espidf-s3.bin",
                "sha256": None,
                "description": "doom-espidf ESP32-S3 firmware binary",
            }
        ],
        "wad_target": "spiffs",
        "chip": "esp32s3",
    },
    # ── RP2040 ────────────────────────────────────────────────────────────────
    "rp2040": {
        "port_name": "rp2040-doom",
        "source_url": "https://github.com/kilograham/rp2040-doom",
        "notes": "kilograham's legendary RP2040 DOOM port. Needs 16MB flash cart (Pico + W25Q128).",
        "flash_method": "uf2",
        "flash_address": None,
        "files": [
            {
                "url": "https://github.com/kilograham/rp2040-doom/releases/latest/download/doom.uf2",
                "dest": "doom-rp2040.uf2",
                "sha256": None,
                "description": "rp2040-doom UF2 binary",
            }
        ],
        "wad_target": "uf2_embedded",
        "chip": "rp2040",
    },
    # ── STM32H7 ───────────────────────────────────────────────────────────────
    "stm32h7": {
        "port_name": "chocolate-doom-stm32",
        "source_url": "https://github.com/fpoussin/stm32-doom",
        "notes": "STM32H743/H750 with external SDRAM and SD card for WAD.",
        "flash_method": "openocd",
        "flash_address": "0x08000000",
        "files": [
            {
                "url": "https://github.com/fpoussin/stm32-doom/releases/latest/download/doom.elf",
                "dest": "doom-stm32h7.elf",
                "sha256": None,
                "description": "Chocolate DOOM STM32H7 ELF binary",
            }
        ],
        "wad_target": "sd_card",
        "chip": "stm32h7",
    },
    # ── Linux SBC (Pi, etc.) ──────────────────────────────────────────────────
    "linux": {
        "port_name": "Crispy DOOM / Chocolate DOOM",
        "source_url": "https://www.chocolate-doom.org",
        "notes": "Native Linux install. Runs on any Pi with display. Full WAD + MIDI support.",
        "flash_method": "apt",
        "flash_address": None,
        "files": [],
        "wad_target": "filesystem",
        "chip": "linux",
    },
    "rpi": {
        "port_name": "Crispy DOOM",
        "source_url": "https://github.com/fabiangreffrath/crispy-doom",
        "notes": "Best Pi-native port. Supports hardware rendering, original WAD format.",
        "flash_method": "apt",
        "flash_address": None,
        "files": [],
        "wad_target": "filesystem",
        "chip": "linux",
    },
}

# FreeDOOM WADs — freely distributable, no copyright concerns
FREEDOOM_RELEASES_API = "https://api.github.com/repos/freedoom/freedoom/releases/latest"
FREEDOOM_FALLBACK_URL = (
    "https://github.com/freedoom/freedoom/releases/download/v0.13.0/freedoom-0.13.0.zip"
)
FREEDOOM_FALLBACK_SHA256 = None  # Set to known SHA256 when pinning a version

DOOM_CACHE_DIR = os.path.expanduser("~/.cyberdeck/doom_cache")
WAD_SEARCH_PATHS = [
    "/usr/share/games/doom",
    "/usr/local/share/games/doom",
    os.path.expanduser("~/.doom"),
    os.path.expanduser("~/.local/share/doom"),
    DOOM_CACHE_DIR,
]
WAD_NAMES = ["doom1.wad", "doom.wad", "doom2.wad", "freedoom1.wad",
             "freedoom2.wad", "DOOM1.WAD", "DOOM.WAD", "DOOM2.WAD"]


# ─── Deploy Progress Log ───────────────────────────────────────────────────────

@dataclass
class DeployProgress:
    """Thread-safe deployment progress tracker — polled by the web UI."""
    stage: str = "idle"
    pct: int = 0
    log_lines: list = field(default_factory=list)
    success: Optional[bool] = None
    error: Optional[str] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def update(self, stage: str, pct: int, msg: str):
        with self._lock:
            self.stage = stage
            self.pct = pct
            self.log_lines.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            log.info("[deploy] %s", msg)

    def finish(self, success: bool, msg: str):
        with self._lock:
            self.success = success
            self.error = None if success else msg
            self.stage = "done" if success else "error"
            self.pct = 100 if success else self.pct
            self.log_lines.append(f"[{time.strftime('%H:%M:%S')}] {'✓ ' if success else '✗ '}{msg}")

    def to_dict(self) -> dict:
        with self._lock:
            return {
                "stage":     self.stage,
                "pct":       self.pct,
                "log_lines": list(self.log_lines),
                "success":   self.success,
                "error":     self.error,
            }


# ─── Toolchain checks ─────────────────────────────────────────────────────────

def _which(cmd: str) -> bool:
    return shutil.which(cmd) is not None

def _run(cmd: list, cwd: str = None, timeout: int = 120,
         progress_cb: Callable = None) -> tuple:
    """Run a subprocess, streaming stdout to progress_cb if provided."""
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            cwd=cwd, text=True
        )
        output_lines = []
        for line in proc.stdout:
            line = line.rstrip()
            output_lines.append(line)
            if progress_cb:
                progress_cb(line)
        proc.wait(timeout=timeout)
        return proc.returncode, "\n".join(output_lines)
    except subprocess.TimeoutExpired:
        proc.kill()
        return -1, "Process timed out"
    except Exception as e:
        return -1, str(e)


def check_esptool() -> bool:
    return _which("esptool.py") or _which("esptool")

def check_picotool() -> bool:
    return _which("picotool")

def check_openocd() -> bool:
    return _which("openocd")

def check_dfu_util() -> bool:
    return _which("dfu-util")

def install_esptool(progress: DeployProgress) -> bool:
    progress.update("toolchain", 5, "Installing esptool.py via pip...")
    rc, out = _run(
        [sys.executable, "-m", "pip", "install", "esptool", "--break-system-packages"],
        progress_cb=lambda l: progress.update("toolchain", 8, l)
    )
    if rc == 0:
        progress.update("toolchain", 10, "esptool.py installed successfully")
        return True
    progress.update("toolchain", 5, f"esptool install failed: {out}")
    return False


# ─── Download helpers ─────────────────────────────────────────────────────────

def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: str, progress: DeployProgress,
               stage: str, pct_start: int, pct_end: int,
               expected_sha256: Optional[str] = None) -> bool:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    progress.update(stage, pct_start, f"Downloading {os.path.basename(dest)}...")
    try:
        def _reporthook(block, block_size, total):
            if total > 0:
                done = min(block * block_size, total)
                pct = pct_start + int((done / total) * (pct_end - pct_start))
                progress.update(stage, pct, f"  {done // 1024} / {total // 1024} KB")

        urllib.request.urlretrieve(url, dest, _reporthook)
        sz = os.path.getsize(dest)
        progress.update(stage, pct_end, f"Downloaded {os.path.basename(dest)} ({sz // 1024} KB)")

        if expected_sha256:
            actual = _sha256_file(dest)
            if actual.lower() != expected_sha256.lower():
                progress.update(stage, pct_end,
                                 f"SHA256 mismatch! expected {expected_sha256[:16]}… got {actual[:16]}…")
                return False
            progress.update(stage, pct_end, "SHA256 verified ✓")
        return True
    except Exception as e:
        progress.update(stage, pct_start, f"Download failed: {e}")
        return False


def _find_existing_wad() -> Optional[str]:
    """Return path to an existing WAD file, or None."""
    for search_dir in WAD_SEARCH_PATHS:
        if not os.path.isdir(search_dir):
            continue
        for name in WAD_NAMES:
            path = os.path.join(search_dir, name)
            if os.path.isfile(path) and os.path.getsize(path) > 100_000:
                return path
    return None


def _get_freedoom_wad(progress: DeployProgress) -> Optional[str]:
    """
    Locate or download a FreeDOOM WAD.
    Returns path to freedoom1.wad, or None on failure.
    """
    os.makedirs(DOOM_CACHE_DIR, exist_ok=True)
    cached = os.path.join(DOOM_CACHE_DIR, "freedoom1.wad")

    # Already cached
    if os.path.isfile(cached) and os.path.getsize(cached) > 1_000_000:
        progress.update("wad", 55, f"Found cached FreeDOOM WAD ({os.path.getsize(cached) // 1024 // 1024} MB)")
        return cached

    # Also check system paths
    existing = _find_existing_wad()
    if existing:
        progress.update("wad", 55, f"Found existing WAD: {existing}")
        return existing

    # Fetch latest GitHub release URL
    progress.update("wad", 45, "Fetching FreeDOOM release info...")
    try:
        req = urllib.request.Request(
            FREEDOOM_RELEASES_API,
            headers={"User-Agent": "cyberdeck-badge-assessor/1.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
        zip_url = None
        for asset in data.get("assets", []):
            name = asset.get("name", "")
            if name.endswith(".zip") and "freedoom" in name.lower():
                zip_url = asset["browser_download_url"]
                break
    except Exception:
        zip_url = FREEDOOM_FALLBACK_URL

    if not zip_url:
        progress.update("wad", 45, "Could not find FreeDOOM release — using fallback URL")
        zip_url = FREEDOOM_FALLBACK_URL

    # Download zip
    zip_path = os.path.join(DOOM_CACHE_DIR, "freedoom.zip")
    if not _download(zip_url, zip_path, progress, "wad", 45, 65, FREEDOOM_FALLBACK_SHA256):
        return None

    # Extract WAD from zip
    progress.update("wad", 65, "Extracting freedoom1.wad from archive...")
    try:
        import zipfile
        with zipfile.ZipFile(zip_path) as zf:
            for name in zf.namelist():
                if name.lower().endswith("freedoom1.wad"):
                    data = zf.read(name)
                    with open(cached, "wb") as f:
                        f.write(data)
                    sz = len(data)
                    progress.update("wad", 70, f"Extracted freedoom1.wad ({sz // 1024 // 1024} MB)")
                    os.remove(zip_path)
                    return cached
        progress.update("wad", 65, "freedoom1.wad not found inside archive")
    except Exception as e:
        progress.update("wad", 65, f"Extraction failed: {e}")
    return None


# ─── Platform-specific flashers ───────────────────────────────────────────────

def _flash_esp32(binary_path: str, port: str, chip: str, progress: DeployProgress) -> bool:
    """Flash ESP32 family using esptool.py."""
    esptool = shutil.which("esptool.py") or shutil.which("esptool")
    if not esptool:
        if not install_esptool(progress):
            return False
        esptool = shutil.which("esptool.py") or shutil.which("esptool") or "esptool.py"

    progress.update("flash", 75, f"Flashing {os.path.basename(binary_path)} to {port} (chip={chip})...")
    progress.update("flash", 75, "NOTE: Hold BOOT button on badge during flash if it doesn't auto-enter download mode")

    cmd = [
        esptool,
        "--chip", chip,
        "--port", port,
        "--baud", "921600",
        "--before", "default_reset",
        "--after", "hard_reset",
        "write_flash",
        "-z", "--flash_mode", "dio", "--flash_freq", "40m", "--flash_size", "detect",
        "0x0", binary_path,
    ]
    rc, out = _run(cmd, timeout=120,
                   progress_cb=lambda l: progress.update("flash", 80, l))
    if rc == 0:
        progress.update("flash", 90, "ESP32 flash complete ✓")
        return True
    progress.update("flash", 75, f"esptool failed (rc={rc}): {out[-500:]}")
    return False


def _upload_wad_spiffs_esp32(wad_path: str, port: str, progress: DeployProgress) -> bool:
    """
    Upload WAD to ESP32 SPIFFS using esptool.
    Requires mkspiffs + a partition table binary (advanced — guide the user instead).
    """
    progress.update("wad_upload", 91,
        "WAD upload to SPIFFS requires mkspiffs and a matching partition table.")
    progress.update("wad_upload", 91,
        "Manual step: use 'Arduino ESP32 Sketch Data Upload' plugin, or:")
    progress.update("wad_upload", 91,
        f"  mkspiffs -c {wad_path} -b 4096 -p 256 -s 0x300000 spiffs.bin")
    progress.update("wad_upload", 91,
        f"  esptool.py --port {port} write_flash 0x110000 spiffs.bin")
    progress.update("wad_upload", 92, "(Cyberdeck will guide you through this in the next release)")
    return True  # Non-blocking — user handles this step


def _flash_rp2040_uf2(uf2_path: str, port: str, progress: DeployProgress) -> bool:
    """Flash RP2040 via picotool (preferred) or manual UF2 copy."""
    if check_picotool():
        progress.update("flash", 75, "Using picotool to flash rp2040-doom...")
        cmd = ["picotool", "load", uf2_path, "--force", "-v"]
        rc, out = _run(cmd, timeout=60,
                       progress_cb=lambda l: progress.update("flash", 80, l))
        if rc == 0:
            progress.update("flash", 90, "RP2040 flash via picotool complete ✓")
            return True
        progress.update("flash", 75, f"picotool failed: {out[-300:]} — trying manual UF2 copy...")

    # Manual UF2 — find mounted RPI-RP2 volume
    progress.update("flash", 75, "Looking for RPI-RP2 USB mass storage volume...")
    progress.update("flash", 75, "Hold BOOTSEL on Pico, then connect USB. Release BOOTSEL.")
    mount_point = None
    for attempt in range(20):
        time.sleep(1)
        progress.update("flash", 75, f"  Waiting for RPI-RP2... ({attempt + 1}/20)")
        for base in ["/media", "/mnt", "/Volumes"]:
            if not os.path.isdir(base):
                continue
            for name in os.listdir(base):
                full = os.path.join(base, name)
                if "RPI-RP2" in name.upper() and os.path.isdir(full):
                    mount_point = full
                    break
                # Check if this mount point contains INFO_UF2.TXT (Pico bootloader marker)
                if os.path.isfile(os.path.join(full, "INFO_UF2.TXT")):
                    mount_point = full
                    break
            if mount_point:
                break
        if mount_point:
            break

    if not mount_point:
        progress.update("flash", 75,
            "RPI-RP2 volume not found. Manual flash: hold BOOTSEL, connect USB, copy doom-rp2040.uf2 to the drive.")
        return False

    dest = os.path.join(mount_point, os.path.basename(uf2_path))
    progress.update("flash", 80, f"Copying UF2 to {mount_point}...")
    try:
        shutil.copy2(uf2_path, dest)
        progress.update("flash", 90, "UF2 copy complete — Pico will reboot automatically ✓")
        return True
    except Exception as e:
        progress.update("flash", 75, f"UF2 copy failed: {e}")
        return False


def _flash_stm32_openocd(elf_path: str, progress: DeployProgress) -> bool:
    """Flash STM32 via openocd (requires ST-Link or J-Link connected)."""
    if not check_openocd():
        progress.update("flash", 75,
            "openocd not found. Install: sudo apt install openocd")
        progress.update("flash", 75,
            "Also needs ST-Link V2 or J-Link debugger connected via SWD.")
        return False

    # Generic STM32H7 config — user may need to adjust
    progress.update("flash", 75, "Flashing STM32 via openocd + ST-Link...")
    cmd = [
        "openocd",
        "-f", "interface/stlink.cfg",
        "-f", "target/stm32h7x.cfg",
        "-c", f"program {elf_path} verify reset exit",
    ]
    rc, out = _run(cmd, timeout=180,
                   progress_cb=lambda l: progress.update("flash", 80, l))
    if rc == 0:
        progress.update("flash", 90, "STM32 flash via openocd complete ✓")
        return True
    progress.update("flash", 75, f"openocd failed (rc={rc})")
    return False


def _install_linux_doom(wad_path: Optional[str], progress: DeployProgress) -> bool:
    """Install Crispy DOOM on Linux via apt."""
    progress.update("install", 75, "Installing crispy-doom via apt...")
    rc, out = _run(
        ["sudo", "apt-get", "install", "-y", "crispy-doom"],
        timeout=120,
        progress_cb=lambda l: progress.update("install", 80, l)
    )
    if rc != 0:
        # Try chocolate-doom as fallback
        progress.update("install", 75, "crispy-doom not found, trying chocolate-doom...")
        rc, out = _run(["sudo", "apt-get", "install", "-y", "chocolate-doom"], timeout=120)

    if rc != 0:
        progress.update("install", 75, f"apt install failed — try: sudo apt install crispy-doom")
        return False

    progress.update("install", 85, "DOOM installed ✓")

    # Place WAD
    wad_dir = "/usr/share/games/doom"
    if wad_path and os.path.isfile(wad_path):
        progress.update("install", 90, f"Copying WAD to {wad_dir}...")
        os.makedirs(wad_dir, exist_ok=True)
        try:
            shutil.copy2(wad_path, os.path.join(wad_dir, os.path.basename(wad_path)))
            progress.update("install", 92, f"WAD placed at {wad_dir}")
        except PermissionError:
            progress.update("install", 90,
                f"Permission denied copying WAD — run: sudo cp {wad_path} {wad_dir}/")

    progress.update("install", 95, "Launch with: crispy-doom  (or crispy-doom -iwad freedoom1.wad)")
    return True


# ─── Main Deployer ─────────────────────────────────────────────────────────────

class DoomDeployer:

    def __init__(self):
        self.progress = DeployProgress()
        self._thread: Optional[threading.Thread] = None

    def _platform_key(self, spec: dict) -> Optional[str]:
        """Map a spec MCU string to a DOOM_BINARIES key."""
        mcu = (spec.get("mcu") or "").lower().replace("-", "").replace("_", "").replace(" ", "")
        if "rpi" in mcu or "raspberry" in mcu or ("linux" in mcu):
            return "rpi"
        if sys.platform.startswith("linux") and not mcu:
            return "linux"
        for key in ["esp32s3", "esp32s2", "esp32c3", "esp32"]:
            if key in mcu:
                # Map to canonical keys in DOOM_BINARIES
                if "s3" in mcu:   return "esp32-s3"
                if "s2" in mcu:   return None  # S2 not enough RAM without heavy mod
                return "esp32"
        if "rp2040" in mcu or "pico" in mcu:
            return "rp2040"
        if "stm32h7" in mcu:
            return "stm32h7"
        return None

    def deploy(self, spec: dict, port: str, confirmed: bool = False) -> DeployProgress:
        """
        Non-blocking: starts deployment in a background thread.
        Returns the DeployProgress object for polling.

        Args:
            spec:      Assessment spec dict (from badge_assessor)
            port:      Serial port the device is on (/dev/ttyUSB0, etc.)
            confirmed: Must be True — caller MUST present user with a confirmation dialog

        Returns:
            DeployProgress — poll .to_dict() for status updates
        """
        if not confirmed:
            self.progress.finish(False, "Deploy not confirmed — user must explicitly approve flashing")
            return self.progress

        if self._thread and self._thread.is_alive():
            self.progress.finish(False, "A deployment is already in progress")
            return self.progress

        # Reset progress
        self.progress = DeployProgress()
        self._thread = threading.Thread(
            target=self._deploy_worker,
            args=(spec, port),
            daemon=True
        )
        self._thread.start()
        return self.progress

    def _deploy_worker(self, spec: dict, port: str):
        p = self.progress
        try:
            self._run_deploy(spec, port, p)
        except Exception as e:
            log.exception("Deploy worker crashed")
            p.finish(False, f"Unexpected error: {e}")

    def _run_deploy(self, spec: dict, port: str, p: DeployProgress):
        p.update("init", 0, "=== Cyberdeck DOOM Deployer starting ===")

        # ── 1. Identify platform ──────────────────────────────────────────────
        p.update("init", 2, f"Identifying platform from spec: mcu={spec.get('mcu')}")
        platform_key = self._platform_key(spec)
        if not platform_key:
            p.finish(False,
                f"Platform '{spec.get('mcu')}' not supported for automated deployment. "
                "See README for manual flashing instructions.")
            return

        platform_cfg = DOOM_BINARIES.get(platform_key)
        if not platform_cfg:
            p.finish(False, f"No deployment config for platform key '{platform_key}'")
            return

        p.update("init", 5, f"Platform: {spec.get('mcu')} → {platform_cfg['port_name']}")
        p.update("init", 5, f"Notes: {platform_cfg['notes']}")

        os.makedirs(DOOM_CACHE_DIR, exist_ok=True)

        # ── 2. Download binary ────────────────────────────────────────────────
        downloaded_binaries = []
        files = platform_cfg.get("files", [])

        if platform_cfg["flash_method"] == "apt":
            p.update("binary", 10, "Linux install — no binary download needed")
        else:
            if not files:
                p.finish(False,
                    f"No download URLs configured for {platform_key}. "
                    f"Visit {platform_cfg['source_url']} to download the binary manually, "
                    f"then re-run with --binary-path <path>.")
                return

            for i, f_info in enumerate(files):
                dest = os.path.join(DOOM_CACHE_DIR, f_info["dest"])
                pct_s = 10 + i * 20
                pct_e = pct_s + 20
                p.update("binary", pct_s, f"Fetching {f_info['description']}...")

                # Use cache if valid
                if os.path.isfile(dest) and os.path.getsize(dest) > 10_000:
                    p.update("binary", pct_e,
                        f"Using cached {f_info['dest']} ({os.path.getsize(dest) // 1024} KB)")
                    downloaded_binaries.append(dest)
                    continue

                ok = _download(f_info["url"], dest, p, "binary", pct_s, pct_e, f_info.get("sha256"))
                if not ok:
                    # Binary download failed — check if we can guide the user
                    p.update("binary", pct_s,
                        f"Could not download binary from {f_info['url']}")
                    p.update("binary", pct_s,
                        f"Manual download: visit {platform_cfg['source_url']}/releases")
                    p.update("binary", pct_s,
                        f"Place the binary at: {dest}")
                    p.finish(False, "Binary download failed — see log for manual steps")
                    return
                downloaded_binaries.append(dest)

        # ── 3. Acquire WAD ────────────────────────────────────────────────────
        p.update("wad", 40, "Locating DOOM WAD file...")
        wad_path = _get_freedoom_wad(p)
        if not wad_path:
            p.update("wad", 45,
                "FreeDOOM WAD download failed. Check internet connection, or:")
            p.update("wad", 45,
                f"  Place freedoom1.wad manually at: {DOOM_CACHE_DIR}/freedoom1.wad")
            p.update("wad", 45,
                "  Or use original doom1.wad (not redistributable — must own a copy)")
            # Non-fatal for some platforms — continue and guide
            wad_path = None

        # ── 4. Flash / install ────────────────────────────────────────────────
        flash_method = platform_cfg["flash_method"]
        success = False

        if flash_method == "esptool":
            if not downloaded_binaries:
                p.finish(False, "No binary to flash")
                return
            chip = platform_cfg.get("chip", "esp32")
            success = _flash_esp32(downloaded_binaries[0], port, chip, p)
            if success and wad_path:
                _upload_wad_spiffs_esp32(wad_path, port, p)

        elif flash_method == "uf2":
            if not downloaded_binaries:
                p.finish(False, "No UF2 binary to flash")
                return
            success = _flash_rp2040_uf2(downloaded_binaries[0], port, p)
            if success and wad_path:
                p.update("wad_upload", 92,
                    "WAD embedding in UF2 is handled by the rp2040-doom build system. "
                    "If your binary doesn't include a WAD, rebuild with the WAD embedded. "
                    f"Source: {platform_cfg['source_url']}")

        elif flash_method == "openocd":
            if not downloaded_binaries:
                p.finish(False, "No ELF binary to flash")
                return
            success = _flash_stm32_openocd(downloaded_binaries[0], p)
            if success and wad_path:
                p.update("wad_upload", 92,
                    f"Copy WAD to SD card: cp {wad_path} /media/<SDCARD>/DOOM1.WAD")

        elif flash_method == "apt":
            success = _install_linux_doom(wad_path, p)

        else:
            p.finish(False, f"Unknown flash method: {flash_method}")
            return

        # ── 5. Done ───────────────────────────────────────────────────────────
        if success:
            p.update("done", 98, "")
            p.update("done", 98, "=== Deployment Summary ===")
            p.update("done", 98, f"Port: {platform_cfg['port_name']}")
            p.update("done", 98, f"WAD:  {wad_path or 'needs manual placement'}")
            if wad_path:
                sz = os.path.getsize(wad_path)
                p.update("done", 98, f"      {sz // 1024 // 1024} MB — {os.path.basename(wad_path)}")
            p.update("done", 98, f"Source: {platform_cfg['source_url']}")
            p.update("done", 98, "")
            p.finish(True, f"DOOM deployed to {spec.get('mcu', 'device')} ✓  — time to rip and tear")
        else:
            p.finish(False, "Deployment failed — check log above for details and manual steps")
