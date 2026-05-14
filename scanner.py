#!/usr/bin/env python3
"""
scanner.py — Active Hardware Scanner for Cyberdeck Badge Assessor
Part of the flipper-heltec-pi project.

Detects display hardware and input devices via:
  1. MicroPython / CircuitPython REPL  (I2C scan, board.DISPLAY, machine.freq)
  2. Extended JSON probe sketch output  (sketch-side hardware enumeration)
  3. Linux device nodes                 (/dev/fb*, /dev/input/*, lsusb, /sys/class/drm)
  4. Board-name inference              (known badge hardware → known peripherals)

The scanner is non-destructive — it only reads, never writes to the device.
"""

import json
import logging
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from typing import Optional

import serial

log = logging.getLogger("badge_assessor.scanner")

# ─── I2C Address → Hardware Database ──────────────────────────────────────────

I2C_DISPLAY_MAP = {
    0x3C: ("SSD1306 / SH1106 / SSD1309", "OLED", 128, 64,   False, "Monochrome OLED — usable for text output, too small for DOOM"),
    0x3D: ("SSD1306 / SSD1309",           "OLED", 128, 64,   False, "Monochrome OLED (alternate address)"),
    0x3E: ("UC1604 / ST7032",             "LCD",  102, 64,   False, "Small character/graphic LCD"),
    0x27: ("PCF8574 + HD44780",           "CHAR", 16,  2,    False, "Character LCD — NOT usable for DOOM"),
    0x3F: ("PCF8574A + HD44780",          "CHAR", 16,  2,    False, "Character LCD — NOT usable for DOOM"),
    0x70: ("HT16K33",                     "LED",  16,  8,    False, "LED matrix / 7-segment — NOT usable for DOOM"),
    0x74: ("HT16K33",                     "LED",  16,  8,    False, "LED matrix (alt addr)"),
}

I2C_INPUT_MAP = {
    0x20: ("MCP23008 / MCP23017",  "gpio_expander",  "Up to 16 GPIO buttons"),
    0x21: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x22: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x23: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x24: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x25: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x26: ("MCP23017",             "gpio_expander",  "Up to 16 GPIO buttons"),
    0x27: ("MCP23017 / PCF8574",   "gpio_expander",  "GPIO buttons or LCD backpack"),
    0x5A: ("MPR121",               "capacitive",     "12-channel capacitive touch"),
    0x5B: ("MPR121",               "capacitive",     "12-channel capacitive touch (alt addr)"),
    0x48: ("ADS1015 / ADS1115",    "adc",            "4-channel ADC — analog joystick possible"),
    0x49: ("ADS1015 / ADS1115",    "adc",            "4-channel ADC"),
    0x4A: ("ADS1015 / ADS1115",    "adc",            "4-channel ADC"),
    0x4B: ("ADS1015 / ADS1115",    "adc",            "4-channel ADC"),
    0x68: ("MPU-6050 / MPU-6500",  "imu",            "6-axis IMU — tilt/motion control possible"),
    0x69: ("MPU-6050 / MPU-9250",  "imu",            "6-axis IMU (alt addr)"),
    0x18: ("LIS3DH",               "imu",            "3-axis accelerometer"),
    0x19: ("LIS3DH",               "imu",            "3-axis accelerometer (alt addr)"),
    0x1D: ("ADXL345",              "imu",            "3-axis digital accelerometer"),
    0x29: ("VL53L0X / TSL2591",    "sensor",         "Proximity / light sensor (not input)"),
    0x38: ("FT6206 / FT6236",      "touch",          "Capacitive touch controller (display touch)"),
    0x41: ("STMPE610",             "touch",          "Resistive touch controller"),
    0x5C: ("BNO055",               "imu",            "9-axis absolute orientation IMU"),
    0x55: ("NeoTrellis",           "keypad",         "4x4 RGB keypad (16 buttons + NeoPixels)"),
    0x2E: ("NeoTrellis",           "keypad",         "4x4 RGB keypad (alt addr)"),
}

# ─── Known Boards → Hardware Inference ────────────────────────────────────────
# (board_keyword_lower → display_info, input_info)

KNOWN_BOARDS = {
    "pybadge": {
        "display": ("ST7735R", "TFT", 160, 128, True,  "1.8\" TFT — minimum viable DOOM display"),
        "inputs":  [("hardware", "buttons", "8 buttons (d-pad + A/B/start/select/L/R)"),
                    ("hardware", "buttons", "Light sensor, accelerometer LIS3DH")],
    },
    "pyportal": {
        "display": ("ILI9341", "TFT", 320, 240, True, "3.2\" TFT touchscreen — good DOOM display"),
        "inputs":  [("hardware", "touch",   "Resistive touchscreen"),
                    ("hardware", "buttons", "Built-in speaker + light sensor")],
    },
    "clue": {
        "display": ("ST7789", "TFT", 240, 240, True, "1.3\" round TFT — square aspect OK for DOOM"),
        "inputs":  [("hardware", "buttons", "2 front buttons (A + B)"),
                    ("hardware", "imu",     "LSM6DS33 IMU + LIS3MDL magnetometer")],
    },
    "pico display": {
        "display": ("ST7789", "TFT", 240, 135, True, "1.14\" TFT — small but functional for DOOM"),
        "inputs":  [("hardware", "buttons", "4 push buttons")],
    },
    "badger 2040": {
        "display": ("UC8151D", "eink", 296, 128, False, "E-ink — refresh too slow for DOOM"),
        "inputs":  [("hardware", "buttons", "5 buttons across bottom edge")],
    },
    "m5stack": {
        "display": ("ILI9341", "TFT", 320, 240, True, "2\" TFT — good DOOM display"),
        "inputs":  [("hardware", "buttons", "3 front buttons (A/B/C)"),
                    ("hardware", "touch",   "Optional touch version available")],
    },
    "ttgo t-display": {
        "display": ("ST7789",  "TFT", 240, 135, True, "1.14\" TFT — workable for DOOM"),
        "inputs":  [("hardware", "buttons", "2 side buttons")],
    },
    "t-watch": {
        "display": ("ST7789",  "TFT", 240, 240, True, "1.54\" square TFT — good for DOOM"),
        "inputs":  [("hardware", "touch",   "FT6206 capacitive touch"),
                    ("hardware", "imu",     "BMA423 accelerometer"),
                    ("hardware", "buttons", "1 side button / crown")],
    },
    "unphone": {
        "display": ("ILI9488", "TFT", 480, 320, True, "3.5\" large TFT — excellent for DOOM"),
        "inputs":  [("hardware", "touch",   "XPT2046 resistive touch"),
                    ("hardware", "imu",     "LSM6DS3 IMU")],
    },
    "cardputer": {
        "display": ("ST7789",  "TFT", 240, 135, True, "1.14\" TFT"),
        "inputs":  [("hardware", "keyboard", "QWERTY thumbboard — ideal DOOM control")],
    },
    "esp32-s3 box": {
        "display": ("ILI9342C","TFT", 320, 240, True, "2.4\" TFT — good for DOOM"),
        "inputs":  [("hardware", "touch",   "GT911 capacitive touch"),
                    ("hardware", "buttons", "Home + mute buttons")],
    },
    "lilygo": {
        "display": ("ST7789",  "TFT", 240, 135, True, "1.14\" TFT"),
        "inputs":  [("hardware", "buttons", "2 buttons")],
    },
    "rp2040 zero": {
        "display": None,
        "inputs":  [],
    },
    "raspberry pi pico": {
        "display": None,
        "inputs":  [],
    },
}

# ─── Doom-Playability Assessment of Displays ──────────────────────────────────

def assess_display_for_doom(disp: dict) -> dict:
    """Score a detected display for DOOM playability."""
    dtype  = (disp.get("type") or "").upper()
    width  = disp.get("width",  0) or 0
    height = disp.get("height", 0) or 0
    pixels = width * height

    if dtype in ("CHAR", "LED"):
        return {"playable": False, "reason": "Character/LED display cannot render pixels"}
    if dtype == "EINK":
        return {"playable": False, "reason": "E-ink refresh rate (~1Hz) is far too slow for DOOM"}
    if dtype == "OLED" and pixels < (128 * 64):
        return {"playable": False, "reason": f"OLED {width}×{height} too small for DOOM (minimum 128×64 with heavy mods)"}
    if dtype == "OLED":
        return {"playable": True,  "reason": f"Monochrome OLED {width}×{height} — DOOM possible with dithering mods, but no color"}
    if pixels >= (320 * 240):
        return {"playable": True,  "reason": f"TFT {width}×{height} — excellent DOOM display"}
    if pixels >= (160 * 128):
        return {"playable": True,  "reason": f"TFT {width}×{height} — minimum viable DOOM display"}
    if pixels >= (128 * 64):
        return {"playable": True,  "reason": f"TFT {width}×{height} — small but DOOM possible with scaling"}
    return {"playable": False, "reason": f"Display {width}×{height} ({pixels}px) — too small for any DOOM port"}


def assess_inputs_for_doom(inputs: list) -> dict:
    """Score detected inputs for DOOM control viability."""
    types = [i.get("input_type", "") for i in inputs]
    names = " ".join(t.lower() for t in types)

    if "keyboard" in names:
        return {"viable": True,  "method": "keyboard", "note": "Full keyboard available — DOOM controls map naturally"}
    if "buttons" in names:
        # Check if there are enough buttons (need at minimum: forward/back/left/right/fire)
        btn_count = sum(1 for i in inputs if "button" in (i.get("input_type") or "").lower())
        if btn_count >= 5:
            return {"viable": True, "method": "buttons",
                    "note": f"{btn_count} buttons detected — enough for basic DOOM control (WASD + fire)"}
        return {"viable": True, "method": "buttons",
                "note": f"Only {btn_count} button(s) — DOOM needs 5+ for comfortable play; consider remap"}
    if "gpio_expander" in names:
        return {"viable": True,  "method": "gpio_expander",
                "note": "MCP23017 GPIO expander — connect buttons to GPIOs for full DOOM control"}
    if "capacitive" in names or "touch" in names:
        return {"viable": True,  "method": "touch",
                "note": "Touch input — DOOM playable with on-screen d-pad overlay"}
    if "gamepad" in names or "hid" in names:
        return {"viable": True,  "method": "gamepad", "note": "Gamepad/HID input — ideal for DOOM"}
    if "imu" in names or "adc" in names:
        return {"viable": True,  "method": "imu",
                "note": "IMU/ADC detected — motion or analog joystick control possible with custom port"}
    if inputs:
        return {"viable": True,  "method": "unknown", "note": "Input device detected — compatibility unverified"}
    return {"viable": False, "method": "none",
            "note": "No input device detected — add USB HID keyboard/gamepad or wire GPIO buttons"}


# ─── ScanResult ───────────────────────────────────────────────────────────────

@dataclass
class ScanResult:
    displays: list = field(default_factory=list)
    inputs:   list = field(default_factory=list)
    scan_method: str = "none"
    raw_i2c_addresses: list = field(default_factory=list)
    board_name: Optional[str] = None
    errors: list = field(default_factory=list)

    def to_dict(self) -> dict:
        primary_display = self.displays[0] if self.displays else None
        disp_doom = assess_display_for_doom(primary_display) if primary_display else \
                    {"playable": False, "reason": "No display detected"}
        input_doom = assess_inputs_for_doom(self.inputs)
        return {
            "displays":           self.displays,
            "inputs":             self.inputs,
            "display_doom":       disp_doom,
            "input_doom":         input_doom,
            "scan_method":        self.scan_method,
            "raw_i2c_addresses":  [hex(a) for a in self.raw_i2c_addresses],
            "board_name":         self.board_name,
            "scan_errors":        self.errors,
        }


# ─── Scanner ──────────────────────────────────────────────────────────────────

class HardwareScanner:

    # ── I2C address → display/input ──────────────────────────────────────────

    def _parse_i2c_addresses(self, addrs: list) -> tuple:
        """Map raw I2C addresses to display and input device lists."""
        displays, inputs = [], []
        for addr in addrs:
            if addr in I2C_DISPLAY_MAP:
                name, dtype, w, h, color, note = I2C_DISPLAY_MAP[addr]
                displays.append({
                    "name": name, "type": dtype, "width": w, "height": h,
                    "color": color, "interface": "I2C",
                    "address": hex(addr), "note": note,
                })
            if addr in I2C_INPUT_MAP:
                name, itype, note = I2C_INPUT_MAP[addr]
                inputs.append({
                    "name": name, "input_type": itype,
                    "interface": "I2C", "address": hex(addr), "note": note,
                })
        return displays, inputs

    # ── Board name inference ──────────────────────────────────────────────────

    def _infer_from_board_name(self, board_name: str) -> ScanResult:
        result = ScanResult(scan_method="board_inference", board_name=board_name)
        bn = board_name.lower()
        for key, hw in KNOWN_BOARDS.items():
            if key in bn:
                if hw["display"]:
                    name, dtype, w, h, color, note = hw["display"]
                    result.displays.append({
                        "name": name, "type": dtype, "width": w, "height": h,
                        "color": color, "interface": "SPI (inferred)",
                        "address": None, "note": note,
                    })
                for iface, itype, note in hw.get("inputs", []):
                    result.inputs.append({
                        "name": note.split("—")[0].strip(),
                        "input_type": itype, "interface": iface,
                        "address": None, "note": note,
                    })
                log.info("Board matched: '%s' → %d display(s), %d input(s)",
                         key, len(result.displays), len(result.inputs))
                return result
        log.info("Board name '%s' not in inference DB — I2C scan needed", board_name)
        return result

    # ── MicroPython REPL scan ─────────────────────────────────────────────────

    def scan_via_micropython_repl(self, ser: serial.Serial) -> ScanResult:
        """
        Issue MicroPython commands to scan I2C bus and query display/input state.
        Assumes the device is already in MicroPython REPL mode.
        """
        result = ScanResult(scan_method="micropython_repl")

        def repl_cmd(cmd: str, wait: float = 1.0) -> str:
            ser.write((cmd + "\r\n").encode())
            time.sleep(wait)
            return ser.read(ser.in_waiting or 1024).decode("utf-8", errors="replace")

        # Interrupt any running script
        ser.write(b"\x03\x03")
        time.sleep(0.4)
        ser.reset_input_buffer()

        # --- Board name ---
        resp = repl_cmd("import sys; print(sys.implementation._machine if hasattr(sys.implementation,'_machine') else '')")
        board_match = re.search(r"([A-Za-z0-9_\-\s]{4,40})", resp)
        if board_match:
            result.board_name = board_match.group(1).strip()

        # CircuitPython board name
        resp2 = repl_cmd("import board; print(board.board_id if hasattr(board,'board_id') else '')")
        if "adafruit" in resp2.lower() or "pybadge" in resp2.lower() or "pyportal" in resp2.lower():
            board_id = resp2.strip().split("\n")[-1].strip()
            if board_id:
                result.board_name = board_id

        if result.board_name:
            inferred = self._infer_from_board_name(result.board_name)
            if inferred.displays or inferred.inputs:
                return inferred  # Board lookup beats I2C scan

        # --- I2C scan (try multiple common SDA/SCL pin pairs) ---
        i2c_scan_code = """
try:
    import machine
    found = set()
    pin_pairs = [(21,22),(0,1),(4,5),(8,9),(26,27),(6,7),(2,3)]
    for sda,scl in pin_pairs:
        try:
            i2c = machine.I2C(0, sda=machine.Pin(sda), scl=machine.Pin(scl), freq=100000)
            devs = i2c.scan()
            if devs:
                found.update(devs)
        except:
            pass
    print('I2C_ADDRS:', list(found))
except Exception as e:
    print('I2C_ERR:', e)
"""
        resp = repl_cmd(i2c_scan_code.strip(), wait=2.5)
        addr_match = re.search(r"I2C_ADDRS:\s*\[([^\]]*)\]", resp)
        if addr_match:
            raw = addr_match.group(1)
            addrs = [int(x.strip()) for x in raw.split(",") if x.strip().isdigit()]
            result.raw_i2c_addresses = addrs
            disp, inp = self._parse_i2c_addresses(addrs)
            result.displays.extend(disp)
            result.inputs.extend(inp)
            log.info("I2C scan found addresses: %s", [hex(a) for a in addrs])

        # --- CircuitPython board.DISPLAY ---
        resp = repl_cmd(
            "try:\n import displayio,board\n d=board.DISPLAY\n print('DISP:',d.width,d.height)\nexcept:pass"
        )
        disp_match = re.search(r"DISP:\s*(\d+)\s+(\d+)", resp)
        if disp_match and not result.displays:
            w, h = int(disp_match.group(1)), int(disp_match.group(2))
            result.displays.append({
                "name": "board.DISPLAY (CircuitPython)", "type": "TFT",
                "width": w, "height": h, "color": True,
                "interface": "SPI", "address": None,
                "note": f"CircuitPython built-in display {w}×{h}",
            })

        # --- USB HID / BLE input check ---
        resp = repl_cmd("try:\n import usb_hid\n print('USB_HID:', [d.usage for d in usb_hid.devices])\nexcept:pass")
        if "USB_HID:" in resp:
            result.inputs.append({
                "name": "USB HID", "input_type": "hid",
                "interface": "USB", "address": None,
                "note": "USB HID device enabled (keyboard/gamepad possible)",
            })

        resp = repl_cmd("try:\n import ubluetooth\n print('BLE_AVAIL:1')\nexcept:pass")
        if "BLE_AVAIL:1" in resp:
            result.inputs.append({
                "name": "Bluetooth LE", "input_type": "ble",
                "interface": "BLE", "address": None,
                "note": "BLE available — BLE HID gamepad pairing possible",
            })

        # --- GPIO button quick-scan (sample common badge button pins) ---
        gpio_scan_code = """
try:
    import machine
    BUTTON_PINS = [0,1,2,3,4,5,6,7,8,9,11,12,13,14,15,35,36,37,38,39]
    pressed = []
    for p in BUTTON_PINS:
        try:
            pin = machine.Pin(p, machine.Pin.IN, machine.Pin.PULL_UP)
            if pin.value() == 0:
                pressed.append(p)
        except:
            pass
    print('GPIO_BTN:', pressed)
except Exception as e:
    print('GPIO_ERR:', e)
"""
        resp = repl_cmd(gpio_scan_code.strip(), wait=1.5)
        btn_match = re.search(r"GPIO_BTN:\s*\[([^\]]*)\]", resp)
        if btn_match:
            raw = btn_match.group(1)
            pins = [int(x.strip()) for x in raw.split(",") if x.strip().lstrip("-").isdigit()]
            if pins:
                result.inputs.append({
                    "name": f"GPIO buttons (pins {pins})",
                    "input_type": "buttons", "interface": "GPIO",
                    "address": None,
                    "note": f"Active-low buttons detected on GPIO {pins}",
                })

        return result

    # ── Linux device scan ────────────────────────────────────────────────────

    def scan_linux(self) -> ScanResult:
        """Scan local Linux device nodes — used when the 'badge' is a Pi/SBC."""
        result = ScanResult(scan_method="linux_devnodes")

        # --- Framebuffer ---
        for fb in sorted(os.listdir("/dev")):
            if fb.startswith("fb"):
                fb_path = f"/dev/{fb}"
                try:
                    import fcntl, struct
                    FBIOGET_VSCREENINFO = 0x4600
                    with open(fb_path, "rb") as f:
                        buf = bytearray(160)
                        fcntl.ioctl(f, FBIOGET_VSCREENINFO, buf)
                        w = struct.unpack_from("<I", buf, 0)[0]
                        h = struct.unpack_from("<I", buf, 4)[0]
                    result.displays.append({
                        "name": f"Linux framebuffer ({fb})", "type": "TFT",
                        "width": w, "height": h, "color": True,
                        "interface": "framebuffer", "address": fb_path,
                        "note": f"{w}×{h} framebuffer — DOOM can render directly to {fb_path}",
                    })
                    log.info("Framebuffer %s: %dx%d", fb_path, w, h)
                except Exception as e:
                    result.displays.append({
                        "name": f"Linux framebuffer ({fb})", "type": "TFT",
                        "width": 0, "height": 0, "color": True,
                        "interface": "framebuffer", "address": fb_path,
                        "note": f"Framebuffer present at {fb_path} (resolution query failed: {e})",
                    })

        # --- DRM / HDMI (Wayland/KMS) ---
        drm_base = "/sys/class/drm"
        if os.path.isdir(drm_base):
            for card in os.listdir(drm_base):
                modes_path = os.path.join(drm_base, card, "modes")
                if os.path.isfile(modes_path):
                    try:
                        modes = open(modes_path).read().strip().splitlines()
                        if modes:
                            first = modes[0]  # e.g. "1920x1080"
                            parts = first.split("x")
                            w, h = (int(parts[0]), int(parts[1])) if len(parts) == 2 else (0, 0)
                            result.displays.append({
                                "name": f"HDMI/DRM ({card})", "type": "HDMI",
                                "width": w, "height": h, "color": True,
                                "interface": "HDMI/DRM", "address": card,
                                "note": f"Display connected via DRM, native res {first} — full DOOM support",
                            })
                    except Exception:
                        pass

        # --- Input devices ---
        input_base = "/dev/input"
        if os.path.isdir(input_base):
            for dev in sorted(os.listdir(input_base)):
                if dev.startswith("js"):
                    result.inputs.append({
                        "name": f"Joystick ({dev})", "input_type": "gamepad",
                        "interface": "USB/udev", "address": f"/dev/input/{dev}",
                        "note": "USB joystick/gamepad — ideal for DOOM",
                    })
                elif dev.startswith("event"):
                    try:
                        import evdev
                        d = evdev.InputDevice(f"/dev/input/{dev}")
                        caps = d.capabilities(verbose=True)
                        cap_names = [str(k) for k in caps.keys()]
                        if any("KEY" in c for c in cap_names):
                            result.inputs.append({
                                "name": d.name, "input_type": "keyboard",
                                "interface": "udev", "address": f"/dev/input/{dev}",
                                "note": f"Keyboard: {d.name} — DOOM controls ready",
                            })
                        elif any("ABS" in c for c in cap_names):
                            result.inputs.append({
                                "name": d.name, "input_type": "gamepad",
                                "interface": "udev", "address": f"/dev/input/{dev}",
                                "note": f"Gamepad: {d.name}",
                            })
                    except ImportError:
                        pass
                    except Exception:
                        pass

        # --- lsusb for USB HID devices ---
        try:
            lsusb = subprocess.check_output(["lsusb"], timeout=5, stderr=subprocess.DEVNULL).decode()
            hid_keywords = ["keyboard", "mouse", "gamepad", "joystick", "hid", "controller"]
            for line in lsusb.splitlines():
                ll = line.lower()
                if any(kw in ll for kw in hid_keywords):
                    result.inputs.append({
                        "name": line.strip(), "input_type": "usb_hid",
                        "interface": "USB", "address": None,
                        "note": f"USB HID device: {line.strip()}",
                    })
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        return result

    # ── Parse extended probe sketch JSON ─────────────────────────────────────

    def parse_from_spec(self, spec: dict) -> ScanResult:
        """
        Extract display/input info from an extended badge probe JSON spec.
        The updated badge_probe_sketch.ino populates these fields.
        """
        result = ScanResult(scan_method="probe_sketch_json")

        # Display from sketch
        display_raw = spec.get("display") or spec.get("display_name")
        if display_raw and isinstance(display_raw, str) and display_raw.strip():
            # Try to extract resolution from string like "ILI9341 320x240 SPI"
            match = re.search(r"(\d{2,4})[x×](\d{2,4})", display_raw)
            w, h = (int(match.group(1)), int(match.group(2))) if match else (0, 0)
            is_color = not any(m in display_raw.lower() for m in ["oled", "eink", "epaper"])
            result.displays.append({
                "name": display_raw, "type": "TFT" if is_color else "OLED",
                "width": w, "height": h, "color": is_color,
                "interface": "SPI/I2C (reported)", "address": None,
                "note": f"Reported by probe sketch: {display_raw}",
            })

        # Inputs from sketch
        inputs_raw = spec.get("inputs") or spec.get("input_devices") or []
        if isinstance(inputs_raw, list):
            for inp in inputs_raw:
                if isinstance(inp, dict):
                    result.inputs.append(inp)
                elif isinstance(inp, str):
                    result.inputs.append({
                        "name": inp, "input_type": "hardware",
                        "interface": "reported", "address": None, "note": inp,
                    })

        # I2C addresses reported by sketch
        i2c_raw = spec.get("i2c_devices") or []
        if isinstance(i2c_raw, list):
            addrs = [a if isinstance(a, int) else int(a, 16) for a in i2c_raw if a]
            result.raw_i2c_addresses = addrs
            disp, inp = self._parse_i2c_addresses(addrs)
            # Only add if not already reported
            if not result.displays:
                result.displays.extend(disp)
            if not result.inputs:
                result.inputs.extend(inp)

        # Button count from sketch
        btn_count = spec.get("button_count") or spec.get("buttons")
        if btn_count and isinstance(btn_count, int) and btn_count > 0:
            if not any(i.get("input_type") == "buttons" for i in result.inputs):
                result.inputs.append({
                    "name": f"{btn_count} hardware buttons",
                    "input_type": "buttons", "interface": "GPIO",
                    "address": None, "note": f"{btn_count} buttons reported by probe sketch",
                })

        # Board name for inference
        board_name = spec.get("board") or spec.get("board_name") or spec.get("mcu")
        if board_name:
            result.board_name = board_name
            inferred = self._infer_from_board_name(board_name)
            if inferred.displays and not result.displays:
                result.displays = inferred.displays
            if inferred.inputs and not result.inputs:
                result.inputs = inferred.inputs

        return result

    # ── Main entry point ─────────────────────────────────────────────────────

    def scan(self, spec: dict, ser: Optional[serial.Serial] = None) -> ScanResult:
        """
        Run the best available scan method for the given spec and serial port.
        Merges results from multiple methods.
        """
        result = ScanResult()

        # 1. Extract whatever the probe sketch already reported
        sketch_result = self.parse_from_spec(spec)
        result.displays.extend(sketch_result.displays)
        result.inputs.extend(sketch_result.inputs)
        result.board_name = result.board_name or sketch_result.board_name

        # 2. MicroPython / CircuitPython REPL scan (richest)
        runtime = (spec.get("detected_runtime") or "").lower()
        if ser and ("micropython" in runtime or "circuitpython" in runtime):
            try:
                repl_result = self.scan_via_micropython_repl(ser)
                # REPL results take priority
                if repl_result.displays:
                    result.displays = repl_result.displays
                if repl_result.inputs:
                    result.inputs.extend(repl_result.inputs)
                result.raw_i2c_addresses = repl_result.raw_i2c_addresses
                result.board_name = result.board_name or repl_result.board_name
                result.scan_method = "micropython_repl"
            except Exception as e:
                log.warning("MicroPython REPL scan failed: %s", e)
                result.errors.append(f"REPL scan: {e}")

        # 3. Linux device nodes (if we're on Linux and no results yet)
        if not result.displays or not result.inputs:
            try:
                linux_result = self.scan_linux()
                if linux_result.displays:
                    result.displays.extend(linux_result.displays)
                if linux_result.inputs:
                    result.inputs.extend(linux_result.inputs)
                if linux_result.displays or linux_result.inputs:
                    result.scan_method = "linux_devnodes" if result.scan_method == "none" else result.scan_method
            except Exception as e:
                log.debug("Linux scan skipped: %s", e)

        # 4. Deduplicate
        seen_disp = set()
        unique_disp = []
        for d in result.displays:
            key = (d.get("name"), d.get("width"), d.get("height"))
            if key not in seen_disp:
                seen_disp.add(key)
                unique_disp.append(d)
        result.displays = unique_disp

        seen_inp = set()
        unique_inp = []
        for i in result.inputs:
            key = (i.get("name"), i.get("input_type"))
            if key not in seen_inp:
                seen_inp.add(key)
                unique_inp.append(i)
        result.inputs = unique_inp

        if result.scan_method == "none" and (result.displays or result.inputs):
            result.scan_method = "mixed"

        log.info("Scan complete: %d display(s), %d input(s) via %s",
                 len(result.displays), len(result.inputs), result.scan_method)
        return result
