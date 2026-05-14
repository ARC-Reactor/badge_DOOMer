/**
 * badge_probe_sketch.ino  — v2
 * Cyberdeck Badge Assessor — Device-Side Probe Responder
 *
 * Responds to "PROBE\r\n" on serial with a full JSON spec including:
 *   - MCU name, CPU MHz, flash KB, RAM KB, PSRAM KB
 *   - I2C bus scan results (hex addresses of all detected devices)
 *   - Configured display (edit DISPLAY_NAME/WIDTH/HEIGHT below)
 *   - Button count on known GPIO pins
 *   - BLE availability
 *
 * Platforms: ESP32 / ESP32-S2 / ESP32-S3 / ESP32-C3 (Arduino-ESP32 core)
 *            RP2040 (Arduino-Pico core by Earle Philhower)
 *            STM32 (STM32duino core)
 *            Generic AVR (reports what it can)
 *
 * ── CONFIGURE THESE FOR YOUR BADGE ──────────────────────────────────────────
 *
 * Set DISPLAY_NAME to your actual display driver, e.g. "ILI9341 320x240 SPI"
 * Leave blank ("") if no display, or the assessor will scan I2C for one.
 *
 * Set BUTTON_PINS[] to the GPIO pins your badge uses for buttons.
 * The sketch scans each pin (pull-up mode) and counts how many are wired low.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 */

// ── User config — edit these ──────────────────────────────────────────────────
#define DISPLAY_NAME  ""          // e.g. "ILI9341 320x240 SPI" or "" to auto-scan
#define I2C_SDA_PIN   21          // SDA pin (ESP32 default; adjust for your board)
#define I2C_SCL_PIN   22          // SCL pin
#define I2C_FREQ      100000UL    // 100kHz safe for most devices
#define PROBE_BAUD    115200

// Button GPIO pins to scan (active-low with pull-up)
// Edit this list to match your badge's physical buttons
#if defined(ARDUINO_ARCH_RP2040)
  static const int BUTTON_PINS[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
#elif defined(ESP32)
  static const int BUTTON_PINS[] = {0, 2, 4, 5, 12, 13, 14, 15, 25, 26, 34, 35, 36, 39};
#else
  static const int BUTTON_PINS[] = {2, 3, 4, 5, 6, 7, 8, 9};
#endif
static const int NUM_BUTTON_PINS = sizeof(BUTTON_PINS) / sizeof(BUTTON_PINS[0]);

// ── Platform detection ────────────────────────────────────────────────────────

#if defined(ESP32)
  #include <esp_system.h>
  #include <esp_chip_info.h>
  #include <esp_flash.h>
  #include <Wire.h>

  #if defined(CONFIG_IDF_TARGET_ESP32S3)
    #define MCU_NAME "ESP32-S3"
  #elif defined(CONFIG_IDF_TARGET_ESP32S2)
    #define MCU_NAME "ESP32-S2"
  #elif defined(CONFIG_IDF_TARGET_ESP32C3)
    #define MCU_NAME "ESP32-C3"
  #elif defined(CONFIG_IDF_TARGET_ESP32C6)
    #define MCU_NAME "ESP32-C6"
  #else
    #define MCU_NAME "ESP32"
  #endif

  #define MCU_BITS 32
  #define MCU_MHZ  (getCpuFrequencyMhz())
  #define PLATFORM_ESP32 1

  uint32_t getFlashKB() {
    uint32_t size = 0;
    esp_flash_get_size(NULL, &size);
    return size / 1024;
  }
  uint32_t getRAMkB() {
    return (esp_get_free_heap_size() +
            heap_caps_get_total_size(MALLOC_CAP_8BIT) -
            esp_get_free_heap_size()) / 1024
           + esp_get_free_heap_size() / 1024;
  }
  uint32_t getPSRAMkB() { return (uint32_t)esp_psram_get_size() / 1024; }
  bool hasBLE() {
    #if defined(CONFIG_BT_ENABLED)
      return true;
    #else
      return false;
    #endif
  }

#elif defined(ARDUINO_ARCH_RP2040)
  #include <hardware/clocks.h>
  #include <Wire.h>
  #define MCU_NAME "RP2040"
  #define MCU_BITS 32
  #define MCU_MHZ  (clock_get_hz(clk_sys) / 1000000)
  #define PLATFORM_RP2040 1

  uint32_t getFlashKB() { return (uint32_t)PICO_FLASH_SIZE_BYTES / 1024; }
  uint32_t getRAMkB()   { return 264; }
  uint32_t getPSRAMkB() { return 0; }
  bool hasBLE()         { return false; }

#elif defined(STM32F4xx) || defined(STM32F7xx) || defined(STM32H7xx)
  #include <Wire.h>
  #define MCU_BITS 32
  #if defined(STM32H7xx)
    #define MCU_NAME "STM32H7"
  #elif defined(STM32F7xx)
    #define MCU_NAME "STM32F7"
  #else
    #define MCU_NAME "STM32F4"
  #endif
  #define MCU_MHZ  (SystemCoreClock / 1000000)
  #define PLATFORM_STM32 1

  uint32_t getFlashKB() { return (uint32_t)(FLASHEND + 1) / 1024; }
  uint32_t getRAMkB()   { return 0; }
  uint32_t getPSRAMkB() { return 0; }
  bool hasBLE()         { return false; }

#elif defined(__AVR__)
  #include <Wire.h>
  #define MCU_NAME "AVR"
  #define MCU_BITS 8
  #define MCU_MHZ  (F_CPU / 1000000)
  #define PLATFORM_AVR 1

  uint32_t getFlashKB() { return (uint32_t)(FLASHEND + 1) / 1024; }
  uint32_t getRAMkB()   { return (uint32_t)(RAMEND - RAMSTART + 1) / 1024; }
  uint32_t getPSRAMkB() { return 0; }
  bool hasBLE()         { return false; }

#else
  #define MCU_NAME "Unknown"
  #define MCU_BITS 0
  #define MCU_MHZ  0

  uint32_t getFlashKB() { return 0; }
  uint32_t getRAMkB()   { return 0; }
  uint32_t getPSRAMkB() { return 0; }
  bool hasBLE()         { return false; }
#endif

// ── I2C Scanner ───────────────────────────────────────────────────────────────

// Returns number of devices found; fills addrs[] with their addresses
uint8_t scanI2C(uint8_t* addrs, uint8_t maxAddrs) {
  uint8_t count = 0;
#if defined(PLATFORM_ESP32) || defined(PLATFORM_RP2040) || defined(PLATFORM_STM32) || defined(PLATFORM_AVR)
  Wire.begin(I2C_SDA_PIN, I2C_SCL_PIN);
  Wire.setClock(I2C_FREQ);
  for (uint8_t addr = 1; addr < 127 && count < maxAddrs; addr++) {
    Wire.beginTransmission(addr);
    uint8_t err = Wire.endTransmission();
    if (err == 0) {
      addrs[count++] = addr;
    }
  }
#endif
  return count;
}

// ── Button Scanner ────────────────────────────────────────────────────────────

int countPressedButtons() {
  int pressed = 0;
  for (int i = 0; i < NUM_BUTTON_PINS; i++) {
    int pin = BUTTON_PINS[i];
    // Skip pins that will panic on some platforms (RP2040 pins > 29, etc.)
#if defined(ARDUINO_ARCH_RP2040)
    if (pin > 29) continue;
#endif
    pinMode(pin, INPUT_PULLUP);
    delay(2);
    if (digitalRead(pin) == LOW) {
      pressed++;
    }
  }
  return pressed;
}

// ── JSON Spec Builder ─────────────────────────────────────────────────────────

void sendSpec() {
  uint8_t i2cAddrs[32];
  uint8_t i2cCount = scanI2C(i2cAddrs, 32);
  int buttonCount   = countPressedButtons();

  Serial.print(F("{"));
  Serial.print(F("\"mcu\":\"")); Serial.print(MCU_NAME); Serial.print(F("\","));
  Serial.print(F("\"bits\":")); Serial.print(MCU_BITS); Serial.print(F(","));
  Serial.print(F("\"mhz\":")); Serial.print(MCU_MHZ); Serial.print(F(","));
  Serial.print(F("\"flash_kb\":")); Serial.print(getFlashKB()); Serial.print(F(","));
  Serial.print(F("\"ram_kb\":")); Serial.print(getRAMkB()); Serial.print(F(","));
  Serial.print(F("\"psram_kb\":")); Serial.print(getPSRAMkB()); Serial.print(F(","));

  // Display — use defined name or leave empty for scanner to probe
  Serial.print(F("\"display\":\""));
  Serial.print(DISPLAY_NAME);
  Serial.print(F("\","));

  // I2C devices found
  Serial.print(F("\"i2c_devices\":["));
  for (uint8_t i = 0; i < i2cCount; i++) {
    Serial.print(F("\"0x"));
    if (addrs[i] < 0x10) Serial.print(F("0"));
    Serial.print(i2cAddrs[i], HEX);
    Serial.print(F("\""));
    if (i < i2cCount - 1) Serial.print(F(","));
  }
  Serial.print(F("],"));

  // Buttons
  Serial.print(F("\"button_count\":")); Serial.print(buttonCount); Serial.print(F(","));

  // BLE
  Serial.print(F("\"ble\":")); Serial.print(hasBLE() ? F("true") : F("false")); Serial.print(F(","));

  Serial.print(F("\"source\":\"uart_probe\""));
  Serial.println(F("}"));
}

// ── Setup / Loop ──────────────────────────────────────────────────────────────

String inputBuffer = "";

void setup() {
  Serial.begin(PROBE_BAUD);
  while (!Serial) { delay(10); }
}

void loop() {
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      inputBuffer.trim();
      if (inputBuffer.equalsIgnoreCase("PROBE")) {
        sendSpec();
      }
      inputBuffer = "";
    } else {
      inputBuffer += c;
    }
  }
}
