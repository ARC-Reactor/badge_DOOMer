# Badge Assessor v2 — Integration Guide

Part of the **flipper-heltec-pi / Cyberdeck** project.

---

## New in v2

- **Active display detection** — I2C bus scan, board inference, Linux framebuffer/DRM/HDMI query, CircuitPython `board.DISPLAY`
- **Input device detection** — GPIO button scan, USB HID, BLE check, I2C gamepad/touch/IMU detection
- **DOOM deployment pipeline** — downloads binary + FreeDOOM WAD, flashes via esptool/picotool/UF2/apt

---

## Files

```
pi/
├── badge_assessor.py          ← Main module (updated)
├── scanner.py                 ← NEW: display + input detection
├── deployer.py                ← NEW: DOOM flash pipeline
├── templates/
│   └── badge_report.html      ← Updated: scanner results + deploy UI
firmware/
└── badge_probe_sketch/
    └── badge_probe_sketch.ino ← Updated: I2C scan + button count in JSON
```

---

## Installation

```bash
# Only new dependency vs v1:
pip install flask --break-system-packages   # already installed in v1

# Copy files
cp badge_assessor.py scanner.py deployer.py pi/
mkdir -p pi/templates
cp templates/badge_report.html pi/templates/
cp -r badge_probe_sketch firmware/
```

---

## How the scanner works

The scanner tries methods in priority order, merging results:

| Method | When used | What it finds |
|---|---|---|
| MicroPython REPL | Badge runs MicroPython/CP | I2C scan, GPIO buttons, BLE, `board.DISPLAY` |
| Extended probe JSON | `badge_probe_sketch.ino` flashed | I2C addresses, button count, display name |
| Board name inference | MCU/board name recognized | Known display + input hardware for 20+ boards |
| Linux device nodes | Badge is a Pi/SBC | `/dev/fb*`, DRM/HDMI, `/dev/input/js*`, `lsusb` |

---

## Display detection

Detected via:
- **I2C scan** — SSD1306 OLED (0x3C/0x3D), character LCDs, LED matrices
- **CircuitPython** — `board.DISPLAY` gives exact resolution
- **Board inference** — PyBadge, PyPortal, CLUE, M5Stack, T-Display, CardPuter, etc.
- **Linux framebuffer** — `/dev/fb0` with resolution from `ioctl FBIOGET_VSCREENINFO`
- **HDMI/DRM** — `/sys/class/drm/*/modes`
- **Probe sketch** — reports `DISPLAY_NAME` if configured

**DOOM playability by display type:**

| Display | DOOM? | Notes |
|---|---|---|
| Character LCD (16×2) | ❌ | Not pixel-addressable |
| OLED 128×64 (SSD1306) | ✅ (mono) | With dithering mods |
| TFT 160×128 (ST7735) | ✅ min | Minimum viable |
| TFT 240×240 (ST7789) | ✅ good | Pico Display, CLUE, T-Watch |
| TFT 320×240 (ILI9341) | ✅ best | M5Stack, PyPortal, ESP32-S3 Box |
| E-ink | ❌ | Refresh rate ~1Hz |
| HDMI/framebuffer | ✅ full | Pi — run any port |

---

## Input detection

| Device type | Detection method | DOOM viability |
|---|---|---|
| GPIO buttons | REPL scan / probe sketch | ✅ 5+ buttons = full DOOM |
| USB HID keyboard | lsusb / `/dev/input/event*` | ✅ Best option |
| USB gamepad / joystick | `/dev/input/js*` | ✅ Ideal |
| BLE available | ubluetooth module check | ✅ Pair BLE HID gamepad |
| MCP23017 (I2C 0x20–0x27) | I2C scan | ✅ Up to 16 GPIO buttons |
| Capacitive touch (MPR121) | I2C scan (0x5A) | ✅ On-screen d-pad possible |
| IMU (MPU-6050, LIS3DH) | I2C scan | ⚠️ Tilt control possible |
| ADC (ADS1115) | I2C scan | ⚠️ Analog joystick possible |
| QWERTY thumbboard | Board inference (CardPuter) | ✅ Ideal |

---

## DOOM deployment

### Supported platforms

| Platform | Tool | Binary source | WAD |
|---|---|---|---|
| ESP32 / ESP32-S3 | esptool.py (auto-install) | doom-espidf GitHub releases | FreeDOOM (auto-download) |
| RP2040 / Pico | picotool or UF2 copy | rp2040-doom GitHub releases | Embedded in UF2 |
| STM32H7 | openocd (must install) | stm32-doom GitHub releases | SD card (manual) |
| Linux SBC (Pi) | apt | crispy-doom / chocolate-doom | FreeDOOM (auto-download) |

### What happens when you click "Deploy DOOM"

1. Confirm modal prevents accidental flashing
2. Platform identified from assessment spec
3. Binary downloaded (or pulled from `~/.cyberdeck/doom_cache/`)
4. FreeDOOM WAD fetched from GitHub releases (or existing WAD used if found)
5. SHA256 verified (when hash is configured)
6. Device flashed with platform toolchain
7. WAD copied / upload guided
8. Progress streamed live to web UI and terminal

### Binary download notes

Pre-built binary URLs in `deployer.py` point to GitHub releases. If a release
URL returns 404 (project hasn't cut a release yet), the deployer logs the
source repo URL and instructions for manual build. This is expected for some
ports — they require building from source with your specific display/pin config.

### WAD source

FreeDOOM (https://freedoom.github.io) is used by default — it's open source,
freely redistributable, and fully compatible with all DOOM ports. If you own
the original `doom1.wad` or `doom2.wad`, place it in any of these paths and
the deployer will use it instead:
```
/usr/share/games/doom/
~/.doom/
~/.local/share/doom/
~/.cyberdeck/doom_cache/
```

---

## API endpoints

| Endpoint | Method | Description |
|---|---|---|
| `GET  /` | GET | Web UI dashboard |
| `/submit` | POST | Submit JSON spec, run assessment |
| `/result` | GET | Get last assessment as JSON |
| `/probe` | POST | Trigger UART probe (auto-scan or fixed port) |
| `/scan` | POST | Run display + input hardware scan |
| `/deploy` | POST | Start DOOM deployment (requires `confirmed: true`) |
| `/deploy/status` | GET | Poll deployment progress |

---

## MQTT

All assessments published to: `cyberdeck/badge/assessment` (retain=True)

Result now includes `hardware_scan` with `displays`, `inputs`, `display_doom`, `input_doom`.
