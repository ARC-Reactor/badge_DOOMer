#!/usr/bin/env python3
"""
badge_assessor.py — Cyberdeck Badge / Microcontroller Assessment Tool v2
Part of the flipper-heltec-pi project.

Now integrates:
  - scanner.py  → active display + input device detection
  - deployer.py → DOOM flash pipeline (ESP32, RP2040, STM32, Linux)

Usage:
    python3 badge_assessor.py [--port /dev/ttyUSB0] [--baud 115200] [--web-port 5001]
    python3 badge_assessor.py --probe-now
    python3 badge_assessor.py --port /dev/ttyUSB0 --listen
"""

import argparse
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Optional

import paho.mqtt.client as mqtt
import serial
import serial.tools.list_ports
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

from deployer import DoomDeployer
from scanner import HardwareScanner

# ─── Config ───────────────────────────────────────────────────────────────────

load_dotenv(os.path.expanduser("~/.flipper-heltec.env"))

MQTT_HOST  = os.getenv("MQTT_HOST", "localhost")
MQTT_PORT  = int(os.getenv("MQTT_PORT", 1883))
MQTT_USER  = os.getenv("MQTT_USER", "")
MQTT_PASS  = os.getenv("MQTT_PASS", "")
MQTT_TOPIC = "cyberdeck/badge/assessment"

LOG_DIR    = "/var/log/flipper-heltec"
LOG_FILE   = os.path.join(LOG_DIR, "badge_assessor.log")

# ─── Logging ──────────────────────────────────────────────────────────────────

os.makedirs(LOG_DIR, exist_ok=True)
log = logging.getLogger("badge_assessor")
log.setLevel(logging.DEBUG)
_fh = RotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=5)
_fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
_sh = logging.StreamHandler()
_sh.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
log.addHandler(_fh)
log.addHandler(_sh)

# ─── DOOM Capability Database ─────────────────────────────────────────────────

KNOWN_MCU_DOOM = {
    "esp32":     (4096, 4096, 240, "doom-espidf / PrBoom-ESP32",
                  "Requires 4MB PSRAM. Many badge variants have this."),
    "esp32-s2":  (4096, 2048, 240, "Possible with PSRAM mod",
                  "320KB internal SRAM is too small; needs 8MB PSRAM."),
    "esp32-s3":  (4096, 8192, 240, "doom-espidf / PrBoom-ESP32",
                  "Best ESP32 variant for DOOM — 512KB SRAM + PSRAM support."),
    "esp32-c3":  (4096,  400, 160, "No",
                  "RISC-V core, only 400KB SRAM — insufficient without heavy porting."),
    "esp32-c6":  (4096,  512, 160, "No", "Same limitation as C3."),
    "esp8266":   (4096,   80,  80, "No", "80KB SRAM — far too small."),
    "rp2040":    (2048,  264, 133, "doom-rp2040 (with flash cart)",
                  "264KB SRAM is borderline. Pico + 16MB external flash can run DOOM."),
    "rp2350":    (4096,  520, 150, "doom-rp2040 (adapted)",
                  "Improved successor to RP2040."),
    "stm32f4":   (1024,  192, 168, "Chocolate Doom (stripped)",
                  "F429/F469 with 2MB flash and external SDRAM."),
    "stm32f7":   (2048,  512, 216, "Chocolate Doom",
                  "F746/F769 with SDRAM is a solid DOOM target."),
    "stm32h7":   (2048, 1024, 480, "Full Chocolate Doom",
                  "H743/H750 — most capable STM32. Runs DOOM well."),
    "stm32f1":   ( 128,   20,  72, "No", "Too little RAM/flash."),
    "stm32f3":   ( 256,   48, 168, "No", "Insufficient RAM."),
    "atmega328": (  32,    2,  20, "No", "2KB SRAM — not feasible."),
    "atmega2560":(  256,   8,  16, "No", "8KB SRAM — not enough."),
    "atmega32u4":(  32,    2,  16, "No", "Too small."),
    "nrf52840":  (1024,  256,  64, "Possible (no sound)",
                  "256KB RAM + 1MB flash — tight but community ports exist."),
    "nrf52832":  ( 512,   64,  64, "No", "64KB RAM — insufficient."),
    "rpi":       (0, 512_000, 1400, "Full DOOM / any port",
                  "Linux-based — runs Chocolate Doom, GZDoom, Crispy DOOM natively."),
    "rpi-pico":  (2048,  264, 133, "doom-rp2040 (with flash cart)", "Same as RP2040."),
    "ch32v003":  (  16,    2,  48, "No", "2KB RAM."),
    "samd21":    ( 256,   32,  48, "No", "32KB RAM — insufficient."),
    "samd51":    ( 512,  192, 120, "No", "192KB RAM — too small without external RAM."),
}

DOOM_REQ = {
    "flash_kb": 4096, "ram_kb": 4096, "mhz": 80, "bits": 32, "display": True,
}
DOOM_STRETCH_REQ = {
    "flash_kb": 1024, "ram_kb": 512, "mhz": 48, "bits": 32, "display": True,
}

# ─── UART Probe Sequences ──────────────────────────────────────────────────────

PROBE_SEQUENCES = [
    {
        "name": "MicroPython REPL",
        "init": [b"\r\n", b"\x03\x03"],
        "query": b"import sys; print(sys.implementation)\r\n",
        "expect": "micropython",
        "followup": [
            b"import machine; print('CPU:', machine.freq())\r\n",
            b"import gc; print('RAM free:', gc.mem_free(), 'alloc:', gc.mem_alloc())\r\n",
        ]
    },
    {
        "name": "CircuitPython REPL",
        "init": [b"\r\n", b"\x03\x03"],
        "query": b"import sys; print(sys.implementation)\r\n",
        "expect": "circuitpython",
        "followup": [
            b"import microcontroller; print('CPU:', microcontroller.cpu.frequency)\r\n",
            b"import gc; print('RAM:', gc.mem_free())\r\n",
        ]
    },
    {
        "name": "Arduino/Cyberdeck JSON probe",
        "init": [],
        "query": b"PROBE\r\n",
        "expect": "{",
        "followup": []
    },
    {
        "name": "ESP AT firmware",
        "init": [],
        "query": b"AT\r\n",
        "expect": "OK",
        "followup": [b"AT+GMR\r\n"]
    },
    {
        "name": "Zephyr shell",
        "init": [b"\r\n"],
        "query": b"kernel version\r\n",
        "expect": "Zephyr",
        "followup": [b"cpu\r\n", b"mem\r\n"]
    },
]

# ─── Assessment Engine ─────────────────────────────────────────────────────────

class BadgeAssessor:
    def __init__(self):
        self.last_result: Optional[dict] = None
        self._mqtt = None
        self._scanner = HardwareScanner()
        self._deployer = DoomDeployer()
        self._connect_mqtt()

    def _connect_mqtt(self):
        try:
            c = mqtt.Client(client_id="badge_assessor")
            if MQTT_USER:
                c.username_pw_set(MQTT_USER, MQTT_PASS)
            c.on_disconnect = self._on_mqtt_disconnect
            c.connect(MQTT_HOST, MQTT_PORT, keepalive=60)
            c.loop_start()
            self._mqtt = c
            log.info("MQTT connected to %s:%s", MQTT_HOST, MQTT_PORT)
        except Exception as e:
            log.warning("MQTT unavailable: %s", e)

    def _on_mqtt_disconnect(self, client, userdata, rc):
        log.warning("MQTT disconnected (rc=%s), retrying...", rc)
        while True:
            try:
                client.reconnect()
                return
            except Exception:
                time.sleep(5)

    def _publish(self, result: dict):
        if self._mqtt:
            try:
                self._mqtt.publish(MQTT_TOPIC, json.dumps(result), qos=1, retain=True)
            except Exception as e:
                log.warning("MQTT publish failed: %s", e)

    # ── UART Probe ─────────────────────────────────────────────────────────────

    def probe_uart(self, port: str, baud: int = 115200, timeout: float = 3.0,
                   run_scan: bool = True) -> dict:
        log.info("Probing %s @ %d baud", port, baud)
        spec = {"source": "uart", "port": port, "baud": baud, "raw_responses": []}
        ser = None

        try:
            ser = serial.Serial(port, baud, timeout=timeout)
            time.sleep(0.5)

            for seq in PROBE_SEQUENCES:
                ser.reset_input_buffer()
                for init_cmd in seq["init"]:
                    ser.write(init_cmd)
                    time.sleep(0.3)
                ser.write(seq["query"])
                time.sleep(0.8)
                response = ser.read(ser.in_waiting or 512).decode("utf-8", errors="replace")
                spec["raw_responses"].append({"probe": seq["name"], "response": response})

                if seq["expect"].lower() in response.lower():
                    log.info("Identified runtime: %s", seq["name"])
                    spec["detected_runtime"] = seq["name"]
                    for fu_cmd in seq["followup"]:
                        ser.write(fu_cmd)
                        time.sleep(0.8)
                        fu_resp = ser.read(ser.in_waiting or 512).decode("utf-8", errors="replace")
                        spec["raw_responses"].append(
                            {"probe": f"{seq['name']} followup", "response": fu_resp}
                        )
                    break

            # Try to extract JSON blob from any response
            for r in spec["raw_responses"]:
                txt = r.get("response", "")
                start = txt.find("{")
                if start != -1:
                    try:
                        blob = json.loads(txt[start:txt.rfind("}") + 1])
                        spec.update(blob)
                    except json.JSONDecodeError:
                        pass

            # ── Hardware scan via REPL ─────────────────────────────────────
            if run_scan:
                log.info("Running hardware scan on %s...", port)
                try:
                    scan_result = self._scanner.scan(spec, ser=ser)
                    spec["hardware_scan"] = scan_result.to_dict()
                    log.info("Scan: %d display(s), %d input(s)",
                             len(scan_result.displays), len(scan_result.inputs))
                except Exception as e:
                    log.warning("Hardware scan failed: %s", e)
                    spec["hardware_scan"] = {"scan_errors": [str(e)]}

        except serial.SerialException as e:
            log.error("UART error on %s: %s", port, e)
            spec["error"] = str(e)
        finally:
            if ser and ser.is_open:
                ser.close()

        return spec

    def auto_scan_uart(self) -> Optional[dict]:
        ports = serial.tools.list_ports.comports()
        if not ports:
            log.warning("No serial ports found")
            return None
        for p in ports:
            log.info("Trying port: %s (%s)", p.device, p.description)
            for baud in [115200, 9600, 57600, 38400]:
                spec = self.probe_uart(p.device, baud)
                if "detected_runtime" in spec or spec.get("mcu"):
                    return spec
        return None

    # ── Spec parsing ───────────────────────────────────────────────────────────

    def _parse_micropython_responses(self, raw_responses: list) -> dict:
        spec = {}
        for r in raw_responses:
            txt = r.get("response", "")
            if "CPU:" in txt:
                try:
                    hz = int("".join(filter(str.isdigit, txt.split("CPU:")[1].split("\n")[0])))
                    spec["mhz"] = hz // 1_000_000
                except Exception:
                    pass
            if "RAM free:" in txt:
                try:
                    parts = txt.split("RAM free:")[1].split()
                    free = int(parts[0])
                    alloc = int(parts[2]) if "alloc:" in txt else 0
                    spec["ram_kb"] = (free + alloc) // 1024
                except Exception:
                    pass
        return spec

    # ── DOOM Scoring ───────────────────────────────────────────────────────────

    def score_doom(self, spec: dict) -> dict:
        mcu_key      = (spec.get("mcu") or "").lower().replace(" ", "").replace("-", "")
        flash_kb     = spec.get("flash_kb", 0) or 0
        ram_kb       = spec.get("ram_kb", 0) or 0
        mhz          = spec.get("mhz", 0) or 0
        bits         = spec.get("bits", 0) or 0
        psram_kb     = spec.get("psram_kb", 0) or 0
        effective_ram_kb = ram_kb + psram_kb

        # Hardware scan enrichment
        hw_scan     = spec.get("hardware_scan", {})
        displays    = hw_scan.get("displays", [])
        inputs      = hw_scan.get("inputs", [])
        disp_doom   = hw_scan.get("display_doom", {})
        input_doom  = hw_scan.get("input_doom", {})

        # Use scan-detected display info if spec doesn't have one
        has_disp    = bool(spec.get("display")) or bool(displays)
        disp_playable = disp_doom.get("playable", has_disp)

        known_port  = None
        known_notes = None
        for key, (req_flash, req_ram, req_mhz, port, notes) in KNOWN_MCU_DOOM.items():
            if key in mcu_key or mcu_key in key:
                known_port  = port
                known_notes = notes
                break

        score = 0
        gaps  = []
        suggestions = []

        if bits >= 32:
            score += 25
        elif bits == 16:
            score += 5
            gaps.append("16-bit CPU — need 32-bit for any DOOM port")
            suggestions.append("No feasible DOOM port exists for 16-bit architectures.")
        elif bits == 8:
            gaps.append("8-bit CPU — DOOM is impossible on 8-bit hardware")
            suggestions.append("8-bit MCUs cannot run DOOM under any circumstances.")
        else:
            gaps.append("CPU bitness unknown")

        if mhz >= DOOM_REQ["mhz"]:
            score += 25
        elif mhz >= DOOM_STRETCH_REQ["mhz"]:
            score += 10
            gaps.append(f"CPU {mhz} MHz below recommended {DOOM_REQ['mhz']} MHz")
            suggestions.append(f"Overclock to ≥{DOOM_REQ['mhz']} MHz if possible.")
        elif mhz > 0:
            gaps.append(f"CPU {mhz} MHz is very slow for DOOM")
            suggestions.append("Extensive optimization needed; expect low frame rates.")
        else:
            gaps.append("CPU speed unknown")

        if effective_ram_kb >= DOOM_REQ["ram_kb"]:
            score += 25
            if psram_kb > 0:
                suggestions.append(
                    f"PSRAM ({psram_kb} KB) detected — use a PSRAM-aware port (e.g. doom-espidf)."
                )
        elif effective_ram_kb >= DOOM_STRETCH_REQ["ram_kb"]:
            score += 10
            gaps.append(f"RAM {effective_ram_kb} KB below the 4 MB needed for standard ports")
            suggestions.append("Use a stripped WAD or Chocolate DOOM fork with <512KB RAM mode.")
        elif effective_ram_kb > 0:
            gaps.append(f"RAM {effective_ram_kb} KB — severely insufficient")
            suggestions.append("Add external PSRAM/SDRAM — minimum 4 MB needed.")
        else:
            gaps.append("RAM size unknown")

        if flash_kb >= DOOM_REQ["flash_kb"]:
            score += 25
        elif flash_kb >= DOOM_STRETCH_REQ["flash_kb"]:
            score += 10
            gaps.append(f"Flash {flash_kb} KB — shareware DOOM.WAD alone is ~4.2 MB")
            suggestions.append("Add SD card or SPI flash (W25Q128) for WAD storage.")
        elif flash_kb > 0:
            gaps.append(f"Flash {flash_kb} KB — far too small for any DOOM WAD")
            suggestions.append("External storage is mandatory.")
        else:
            gaps.append("Flash size unknown")

        if not disp_playable:
            if displays:
                gap_msg = disp_doom.get("reason", "Display not suitable for DOOM")
                gaps.append(gap_msg)
                suggestions.append("Replace with a color TFT (ILI9341 320×240 or ST7789 240×240 min).")
            else:
                gaps.append("No display detected")
                suggestions.append(
                    "Add a SPI TFT display (ILI9341 240×320 or similar). "
                    "Or connect HDMI if the platform supports it."
                )
            score = max(0, score - 10)

        # Input gap
        if not input_doom.get("viable"):
            gaps.append(f"No suitable input: {input_doom.get('note', 'no input detected')}")
            suggestions.append(
                "Add: USB HID keyboard/gamepad, wire GPIO buttons (5 min for WASD+fire), "
                "or use BLE HID gamepad."
            )

        if known_port == "No":
            verdict = "cannot_run"
        elif score >= 75 and disp_playable:
            verdict = "can_run"
        elif score >= 40:
            verdict = "needs_work"
        elif bits >= 32 and mhz >= 20:
            verdict = "heavy_porting"
        else:
            verdict = "cannot_run"

        recommended_port = known_port
        if recommended_port is None:
            if effective_ram_kb >= 4096 and mhz >= 80 and bits >= 32:
                recommended_port = "Chocolate Doom / PrBoom"
            elif effective_ram_kb >= 512 and mhz >= 48 and bits >= 32:
                recommended_port = "doom-rp2040 (adapted)"
            elif bits < 32:
                recommended_port = "None"
            else:
                recommended_port = "Unknown — manual assessment needed"

        return {
            "verdict":           verdict,
            "score":             score,
            "gaps":              gaps,
            "suggestions":       suggestions,
            "recommended_port":  recommended_port,
            "known_notes":       known_notes,
            "effective_ram_kb":  effective_ram_kb,
            "display_assessment": disp_doom,
            "input_assessment":  input_doom,
        }

    # ── Full Assessment ─────────────────────────────────────────────────────────

    def assess(self, spec: dict) -> dict:
        if spec.get("detected_runtime", "").lower().startswith("micro"):
            extra = self._parse_micropython_responses(spec.get("raw_responses", []))
            spec.update({k: v for k, v in extra.items() if v})

        # Run scanner on spec if not already done
        if "hardware_scan" not in spec:
            try:
                scan_result = self._scanner.scan(spec)
                spec["hardware_scan"] = scan_result.to_dict()
            except Exception as e:
                log.warning("Post-probe scan failed: %s", e)
                spec["hardware_scan"] = {"scan_errors": [str(e)]}

        doom = self.score_doom(spec)
        result = {
            "timestamp": datetime.utcnow().isoformat(),
            "spec": spec,
            "doom": doom,
        }
        self.last_result = result
        self._publish(result)
        self._print_terminal_report(result)
        log.info("Assessment complete — verdict: %s score: %s/100",
                 doom["verdict"], doom["score"])
        return result

    # ── Terminal Report ─────────────────────────────────────────────────────────

    def _print_terminal_report(self, result: dict):
        spec = result["spec"]
        doom = result["doom"]
        hw   = spec.get("hardware_scan", {})

        verdict_labels = {
            "can_run":       "✅  CAN RUN DOOM",
            "needs_work":    "⚠️   NEEDS HARDWARE/SOFTWARE CHANGES",
            "heavy_porting": "🔧  HEAVY PORTING REQUIRED",
            "cannot_run":    "❌  CANNOT RUN DOOM",
        }
        sep = "─" * 62
        print(f"\n{sep}")
        print(" CYBERDECK BADGE ASSESSMENT REPORT")
        print(f" {result['timestamp']}")
        print(sep)
        print(f"  MCU/Platform : {spec.get('mcu', 'Unknown')}")
        print(f"  Runtime      : {spec.get('detected_runtime', 'Unknown')}")
        print(f"  CPU          : {spec.get('mhz', '?')} MHz  |  {spec.get('bits', '?')}-bit")
        ram_str = f"{spec.get('ram_kb', '?')} KB"
        if spec.get("psram_kb"):
            ram_str += f" + {spec.get('psram_kb')} KB PSRAM"
        print(f"  RAM          : {ram_str}")
        print(f"  Flash        : {spec.get('flash_kb', '?')} KB")
        print(f"  Source       : {spec.get('source', '?')}")

        displays = hw.get("displays", [])
        inputs   = hw.get("inputs", [])
        if displays:
            for d in displays:
                print(f"  Display      : {d['name']} {d.get('width','')}×{d.get('height','')} "
                      f"({'color' if d.get('color') else 'mono'}) via {d.get('interface','?')}")
        else:
            print("  Display      : Not detected")

        if inputs:
            for i in inputs:
                print(f"  Input        : {i['name']} ({i.get('input_type','?')}) via {i.get('interface','?')}")
        else:
            print("  Input        : Not detected")

        print(sep)
        print(f"  DOOM SCORE   : {doom['score']} / 100")
        print(f"  VERDICT      : {verdict_labels.get(doom['verdict'], doom['verdict'])}")
        if doom.get("recommended_port"):
            print(f"  PORT         : {doom['recommended_port']}")
        da = doom.get("display_assessment", {})
        ia = doom.get("input_assessment", {})
        if da:
            icon = "✅" if da.get("playable") else "❌"
            print(f"  Display OK   : {icon} {da.get('reason','')}")
        if ia:
            icon = "✅" if ia.get("viable") else "❌"
            print(f"  Input OK     : {icon} {ia.get('note','')}")
        print()
        if doom["gaps"]:
            print("  GAPS:")
            for g in doom["gaps"]:
                print(f"    • {g}")
        if doom["suggestions"]:
            print("  WHAT TO DO:")
            for s in doom["suggestions"]:
                print(f"    → {s}")
        if doom.get("known_notes"):
            print(f"  NOTES: {doom['known_notes']}")
        print(sep)


# ─── Flask Web UI ──────────────────────────────────────────────────────────────

assessor = BadgeAssessor()
app = Flask(__name__, template_folder="templates")


@app.route("/")
def index():
    return render_template("badge_report.html", result=assessor.last_result)


@app.route("/submit", methods=["POST"])
def submit():
    """Accept a JSON spec over HTTP POST and run assessment."""
    try:
        spec = request.get_json(force=True)
        if not spec or not isinstance(spec, dict):
            return jsonify({"error": "Invalid JSON body"}), 400
        spec["source"] = spec.get("source", "wifi")
        result = assessor.assess(spec)
        return jsonify(result), 200
    except Exception as e:
        log.exception("Error in /submit")
        return jsonify({"error": str(e)}), 500


@app.route("/result")
def get_result():
    if assessor.last_result is None:
        return jsonify({"status": "no_assessment_yet"}), 204
    return jsonify(assessor.last_result)


@app.route("/probe", methods=["POST"])
def trigger_uart_probe():
    """Trigger a UART probe (auto-scan or fixed port)."""
    body = request.get_json(force=True) or {}
    port = body.get("port")
    baud = int(body.get("baud", 115200))

    def _probe():
        if port:
            spec = assessor.probe_uart(port, baud)
        else:
            spec = assessor.auto_scan_uart() or {
                "source": "uart_autoscan", "error": "No responsive device found"
            }
        assessor.assess(spec)

    threading.Thread(target=_probe, daemon=True).start()
    return jsonify({"status": "probe_started"}), 202


@app.route("/scan", methods=["POST"])
def trigger_scan():
    """
    Trigger a hardware scan (display + input detection) on a connected device.
    Body: {"port": "/dev/ttyUSB0", "baud": 115200}  (both optional)
    Uses the last assessment spec if no new probe is requested.
    """
    body  = request.get_json(force=True) or {}
    port  = body.get("port")
    baud  = int(body.get("baud", 115200))

    def _scan():
        spec = {}
        ser  = None
        if port:
            try:
                ser = serial.Serial(port, baud, timeout=3.0)
                time.sleep(0.3)
            except Exception:
                pass
        if assessor.last_result:
            spec = dict(assessor.last_result.get("spec", {}))
        try:
            scan_result = assessor._scanner.scan(spec, ser=ser)
            spec["hardware_scan"] = scan_result.to_dict()
            assessor.assess(spec)
        finally:
            if ser and ser.is_open:
                ser.close()

    threading.Thread(target=_scan, daemon=True).start()
    return jsonify({"status": "scan_started"}), 202


@app.route("/deploy", methods=["POST"])
def deploy_doom():
    """
    Trigger DOOM deployment to the assessed device.

    Body:
        port      : str   Serial port (/dev/ttyUSB0)
        confirmed : bool  MUST be true — user must have explicitly confirmed
    """
    body = request.get_json(force=True) or {}
    port      = body.get("port", "")
    confirmed = bool(body.get("confirmed", False))

    if not confirmed:
        return jsonify({"error": "confirmed must be true — user must approve flashing"}), 400
    if not assessor.last_result:
        return jsonify({"error": "No assessment result — run a probe first"}), 400

    spec = assessor.last_result.get("spec", {})
    verdict = assessor.last_result.get("doom", {}).get("verdict", "cannot_run")
    if verdict == "cannot_run":
        return jsonify({
            "error": "Device cannot run DOOM. Deployment blocked.",
            "verdict": verdict,
        }), 400

    progress = assessor._deployer.deploy(spec, port, confirmed=confirmed)
    return jsonify({"status": "deploy_started", "progress": progress.to_dict()}), 202


@app.route("/deploy/status")
def deploy_status():
    """Poll deployment progress."""
    return jsonify(assessor._deployer.progress.to_dict())


# ─── UART Background Listener ──────────────────────────────────────────────────

def uart_listener(port: str, baud: int):
    log.info("UART listener active on %s @ %d", port, baud)
    while True:
        try:
            with serial.Serial(port, baud, timeout=1.0) as ser:
                while True:
                    line = ser.readline().decode("utf-8", errors="replace").strip()
                    if line.startswith("{"):
                        try:
                            spec = json.loads(line)
                            spec["source"] = "uart_passive"
                            assessor.assess(spec)
                        except json.JSONDecodeError:
                            pass
        except serial.SerialException as e:
            log.warning("UART error: %s — retrying in 5s", e)
            time.sleep(5)


# ─── Entry Point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Cyberdeck Badge Assessor v2")
    parser.add_argument("--port",       help="Serial port (auto-scan if omitted)")
    parser.add_argument("--baud",       type=int, default=115200)
    parser.add_argument("--web-port",   type=int, default=5001)
    parser.add_argument("--host",       default="0.0.0.0")
    parser.add_argument("--probe-now",  action="store_true", help="Probe on startup")
    parser.add_argument("--listen",     action="store_true", help="Start UART background listener")
    args = parser.parse_args()

    if args.probe_now:
        log.info("Running startup UART probe...")
        if args.port:
            spec = assessor.probe_uart(args.port, args.baud)
        else:
            spec = assessor.auto_scan_uart() or {
                "source": "uart_autoscan", "error": "No device found"
            }
        assessor.assess(spec)

    if args.listen and args.port:
        threading.Thread(
            target=uart_listener, args=(args.port, args.baud), daemon=True
        ).start()

    log.info("Web UI at http://%s:%d", args.host, args.web_port)
    app.run(host=args.host, port=args.web_port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
