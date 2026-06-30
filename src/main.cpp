// ESP32 E-Paper Victron System Status Display
// For LilyGo T5-4.7 inch ESP32-S3 E-Paper
// Uses epdiy library with a local framebuffer approach.

#include <Arduino.h>
#include "epd_driver.h" // Main epdiy driver
#include "firasans.h" // Provides (GFXfont *)&FiraSans

//Bluetooth https://github.com/hoberman/Victron_BLE_Advertising_example/blob/main/Victron_BLE_Advertising_example.ino
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

#include <aes/esp_aes.h>        // AES library for decrypting the Victron manufacturer data.

#define USE_String
// --- BLE Related Globals ---
BLEScan* pBLEScan;
bool g_victronDeviceFoundThisScan = false;
bool g_victronDataAvailable = false;
String g_statusMessage = "Initializing...";
// --- Placeholder Data (will be updated by BLE) ---
float g_batteryPercentage = 0.0;
float g_powerWatts = 0.0;
float g_powerAmps = 0.0;
int g_estimatedDays = -1;     // -1 means N/A
int g_estimatedHours = -1;    // -1 means N/A
int g_estimatedMinutes = -1;  // -1 means N/A
float g_batteryVoltage = 0.0;
float g_consumedAh = 0.0;
/* How to: Get encrpytion key
The data in the BLE advertising broadcast from the SmartSolar device is encrypted by a 128-bit
 AES-CTR key. The key is created when you pair your SmartSolar device with the VictronConnect
 application; it's needed by this code in order to decrypt the BLE broadcast data.

 To obtain the key for your device, do the following (Apple iOS app; instructions for other
 platforms may differ):
   1) If you haven't already, pair your SmartSolar device with the VictronConnect app.
   2) Connect to the SmartSolar device in the application; you should see the device's "STATUS" page.
   3) Touch the gear icon at the upper right to get to the "Settings" page.
   4) Touch the three-vertical-dot icon at the upper right to get a popup menu; select "Product info".
   5) Scroll to the bottom of the Product info page and ensure "Instant readout via Bluetooth" is enabled.
   6) Touch the "SHOW" button in the "Encryption data" section; you'll get a popup that shows
      the device's MAC address (informational; not used by this code) and the encryption key that
      you need.
   7) Touching the Encryption Key in the iOS app puts it into your paste buffer. Put it into a comment
      in your source by pasting or by typing it manually.  (case is unimportant).
   8) Convert the hex string into an ESP32/C byte array by splitting it into two-character pairs, adding
      commas and '0x' as appropriate, etc.

 Here's my copy-pasted Victron SmartSolar charge controller encryption key:
   dc73cb155351cf950f9f3a958b5cd96f

 And then split the key into two-character pairs:
   cf ae da bc 11 23 a0 e8 3e 21 1b d3 5a fa b3 ba

 And finally, reformatted into the array definition needed by this code:
*/
uint8_t victron_bind_key[16]={
    0xcf, 0xae, 0xda, 0xbc, 0x11, 0x23, 0xa0, 0xe8,
    0x3e, 0x21, 0x1b, 0xd3, 0x5a, 0xfa, 0xb3, 0xba
};

// Global pointer for our local framebuffer
uint8_t *framebuffer = NULL;

// --- Configuration ---
const int UPDATE_INTERVAL_MS = 100000; // Update every 10 seconds (10000 ms)
const int BLE_SCAN_TIME_SECONDS = 5;  // Scan for 5 seconds each fetch cycle
const uint16_t VICTRON_COMPANY_ID = 0x02E1;
const uint8_t EPD_COLOR_BLACK = 0;    // Black for 4bpp grayscale
const uint8_t EPD_COLOR_WHITE = 15;   // White for 4bpp grayscale (0x0F)

char savedDeviceName[32]; // To save the device name from the BLE scan
// Victron docs on the manufacturer data in advertisement packets can be found at:
//   https://community.victronenergy.com/storage/attachments/48745-extra-manufacturer-data-2022-12-14.pdf

// --- Data Structures for Victron Payload ---
// Use __attribute__((packed)) to prevent compiler padding.

//Raw Manufacturer Data (len=25): 
// E1 02 company id
// beacon type 10
// unkown 02, 39, C0
// 02 victron record type
// 5A 08  nonce data counter
// CF encrpyt key[0] match
// 8A A9 5D CA 3B B4 22 89 DD 28 73 CB 34 6F 46 


// Structure to map the raw, unencrypted part of the BLE advertisement
struct __attribute__((packed)) VictronBLEHeader {
    uint16_t companyId;
    uint8_t beaconType;                   // Should be 0x10 (Product Advertisement) for the packets we want
    uint8_t unknownData1[3];              // Unknown data
    uint8_t victronRecordType;            // Should be 0x01 (Solar Charger) for the packets we want
    uint16_t nonceDataCounter;            // Nonce
    uint8_t encryptKeyMatch;              // Should match pre-shared encryption key byte 0
    uint8_t victronEncryptedData[21];     // (31 bytes max per BLE spec - size of previous elements)
    uint8_t nullPad;   
};

struct __attribute__((packed)) VictronBatteryMonitorData {
    // --- First 8 bytes (perfectly aligned) ---
    uint16_t timeToGo;
    int16_t  batteryVoltage;
    uint16_t alarmReason;
    int16_t  auxValue; // Its meaning depends on the auxInput field

    // --- Second 8 bytes (64 bits total, mapped with bitfields) ---
    // The order of bitfields within a larger type (like uint64_t)
    // is critical and must match the data stream.
    uint64_t auxInput       : 2;  // Specifies what auxValue represents
    int64_t  batteryCurrent : 22; // Signed value for charge/discharge
    uint64_t consumedAh     : 20;
    uint64_t soc            : 10; // State of Charge
    uint64_t unused         : 10; // Reserved/unused bits
};

// --- Decryption Function ---
// This function decrypts the Victron advertising data payload.
// It's adapted from the example by hoberman.
bool decrypt_payload(const uint8_t *payload, size_t len, const uint8_t *key, uint8_t *iv, uint8_t *out) {
    
    esp_aes_context ctx;
    esp_aes_init(&ctx);

    if (esp_aes_setkey(&ctx, key, 128) != 0) {
        Serial.println("Decryption Error: Failed to set key");
        esp_aes_free(&ctx);
        return false;
    }

    size_t nonce_offset=0;
    u_int8_t stream_block[16] = {0};
    int ret = esp_aes_crypt_ctr(&ctx, len, &nonce_offset, iv, stream_block, payload, out);

    esp_aes_free(&ctx);

    if (ret != 0) {
        Serial.printf("Decryption Error: esp_aes_crypt_ctr failed with error code -0x%04X\n", -ret);
        return false;
    }

    return true;
}
// --- BLE Scan Callback ---
class MyAdvertisedDeviceCallbacks: public BLEAdvertisedDeviceCallbacks {
    void onResult(BLEAdvertisedDevice advertisedDevice) {
        if (advertisedDevice.haveManufacturerData()) {
            
            std::string strManufacturerData = advertisedDevice.getManufacturerData();
            const uint8_t* data = (const uint8_t*)strManufacturerData.data();
            size_t len = strManufacturerData.length();
            uint8_t manCharBuf[len+1];

            strManufacturerData.copy((char *)manCharBuf, len);
            // Now let's setup a pointer to a struct to get to the data more cleanly.
            VictronBLEHeader * vicData=(VictronBLEHeader *)manCharBuf;
            
            if (len >= 2) { 
                //uint16_t companyId = data[0] | (data[1] << 8); 
                if (vicData -> companyId == VICTRON_COMPANY_ID) {
                    Serial.print("Found Victron Device by Company ID: ");
                    Serial.println(advertisedDevice.getAddress().toString().c_str());

                    // ADDED: Print the raw manufacturer data for debugging
                    Serial.print("  Raw Manufacturer Data (len=");
                    Serial.print(len);
                    Serial.print("): ");
                    for (size_t i = 0; i < len; i++) {
                        if (data[i] < 0x10) Serial.print("0");
                        Serial.print(data[i], HEX);
                        Serial.print(" ");
                    }
                    Serial.println();

                    // CORRECTED: Check for minimum total length (21 bytes for keys + >0 for payload)
                    if (vicData -> victronRecordType == 0x02 && len > 21) { 
                        // construct the 16-byte nonce counter array by piecing it together byte-by-byte.
                        uint8_t data_counter_lsb=(vicData->nonceDataCounter) & 0xff;
                        uint8_t data_counter_msb=((vicData->nonceDataCounter) >> 8) & 0xff;
                        u_int8_t nonce_counter[16] = {data_counter_lsb, data_counter_msb, 0};

                        const uint8_t *encrypted_data = vicData -> victronEncryptedData;
                        int encrypted_len = len - 10; // 10 = 2 (company ID) + 1 (beacon type) + 3 (unknown data) + 1 (record type) + 2 (nonce counter) + 1 (key match)
                        // Ensure we have enough data to decrypt
                        uint8_t decrypted_data[16]; 

                        if (encrypted_len >= 4 && decrypt_payload(encrypted_data, encrypted_len, victron_bind_key, nonce_counter, decrypted_data)) {
                            Serial.println("  Decryption successful!");
                            // Cast the decrypted buffer to our data struct
                            VictronBatteryMonitorData* victronData = (VictronBatteryMonitorData*)decrypted_data;
                            g_batteryVoltage = victronData->batteryVoltage / 100.0f;
                            g_powerAmps = victronData->batteryCurrent / 1000.0f;
                            g_batteryPercentage = victronData->soc / 10.0f;
                            g_consumedAh = -1 * victronData->consumedAh / 100.0f; // Convert to Ah
                            g_powerWatts = g_batteryVoltage * g_powerAmps;

                            int16_t ttg_minutes = victronData->timeToGo;
                            if (ttg_minutes != -1 && ttg_minutes != (int16_t)0xFFFF && ttg_minutes >= 0) {
                                if (ttg_minutes < 60) {
                                    g_estimatedDays = 0; 
                                    g_estimatedHours = 0;
                                    g_estimatedMinutes = ttg_minutes;
                                } else if (ttg_minutes < 1440) { // Less than a day
                                    g_estimatedDays = 0; 
                                    g_estimatedHours = ttg_minutes / 60;
                                    g_estimatedMinutes = ttg_minutes % 60;
                                } else { // More than a day
                                    g_estimatedDays = ttg_minutes / (24 * 60);
                                    ttg_minutes -= g_estimatedDays * (24 * 60);
                                    g_estimatedHours = ttg_minutes / 60;
                                    g_estimatedMinutes = ttg_minutes % 60;
                                }
                            } else {
                                g_estimatedDays = -1; 
                                g_estimatedHours = -1;
                                g_estimatedMinutes = -1;
                            }

                            g_victronDataAvailable = true;
                            g_victronDeviceFoundThisScan = true;
                            g_statusMessage = "Victron Data OK";

                            Serial.printf("    Voltage: %.2fV, Current: %.2fA, SoC: %.1f%%, Watts: %.1fW\n",
                                          g_batteryVoltage, g_powerAmps, g_batteryPercentage, g_powerWatts);
                            if (g_estimatedHours != -1) Serial.printf("    TTG: %dd %dh %dm\n",g_estimatedDays, g_estimatedHours, g_estimatedMinutes);
                        } else {
                            Serial.println("  Decryption failed!");
                        }   
                    }
                }
            }
        }
    }
};


// --- UI Element Coordinates & Dimensions ---
const int COMMON_X_START = 20;

const int BATT_LABEL_X = COMMON_X_START;
const int BATT_LABEL_Y = 50; // Baseline for "BATTERY"
const int BATT_PERCENT_X = COMMON_X_START;
const int BATT_PERCENT_Y = BATT_LABEL_Y + FiraSans.advance_y + 10; // Baseline for percentage, spaced down
const int BATT_VOLTAGE_X = COMMON_X_START;
const int BATT_VOLTAGE_Y = BATT_PERCENT_Y + FiraSans.advance_y + 5; // Baseline for voltage

const int BATT_BAR_X = 400; 
const int BATT_BAR_Y = BATT_LABEL_Y + 10; 
const int BATT_BAR_WIDTH = 250;
const int BATT_BAR_HEIGHT = 35;
const int BATT_BAR_NUB_WIDTH = 15;
const int BATT_BAR_NUB_HEIGHT = 20;

const int POWER_LABEL_X = COMMON_X_START;
const int POWER_LABEL_Y = BATT_VOLTAGE_Y + FiraSans.advance_y + 20; // Spaced down
const int POWER_WATT_X = COMMON_X_START;
const int POWER_WATT_Y = POWER_LABEL_Y + FiraSans.advance_y + 10;
const int POWER_AMP_X = BATT_BAR_X; 
const int POWER_AMP_Y = POWER_WATT_Y; 

const int RUNTIME_LABEL_X = COMMON_X_START;
const int RUNTIME_LABEL_Y = POWER_WATT_Y + FiraSans.advance_y + 20; // Spaced down
const int RUNTIME_VALUE_X = COMMON_X_START;
const int RUNTIME_VALUE_Y = RUNTIME_LABEL_Y + FiraSans.advance_y + 10;

char g_displayBuffer[128]; // For snprintf

// --- Helper Functions ---
void initBLE() {
    Serial.println("Initializing BLE...");
    BLEDevice::init(""); // Initialize BLE, device name can be empty for a scanner
    pBLEScan = BLEDevice::getScan(); 
    pBLEScan->setAdvertisedDeviceCallbacks(new MyAdvertisedDeviceCallbacks(), true); // Pass true to be notified of duplicates (for continuous update) - or false if only first adv
    pBLEScan->setActiveScan(true); // Active scan gets more data but uses more power
    pBLEScan->setInterval(1349); // Non-standard interval to reduce collisions with WiFi
    pBLEScan->setWindow(449);    // Scan window
    Serial.println("BLE Initialized.");
    g_statusMessage = "BLE Initialized";
}

void fetchData() {
    Serial.println("Starting BLE scan...");
    g_statusMessage = "Scanning...";
    g_victronDeviceFoundThisScan = false; 
    
    if (pBLEScan) {
        // The start() function is blocking and will run for BLE_SCAN_TIME_SECONDS.
        // During this time, the onResult() callback will be invoked for each found device.
        BLEScanResults foundDevices = pBLEScan->start(BLE_SCAN_TIME_SECONDS, false); 

        Serial.print("Scan finished. Devices found: ");
        Serial.println(foundDevices.getCount());

        // After the scan, check if our callback found the device.
        if (!g_victronDeviceFoundThisScan) {
            Serial.println("Victron device not found in this scan cycle.");
            g_statusMessage = "Victron Not Found";
        }
    } else {
        Serial.println("BLEScan not initialized!");
        g_statusMessage = "BLE Not Initialized";
    }
}

// Draws static elements of the layout (titles) into the local framebuffer
void drawStaticLayout() {
    int32_t cursor_x, cursor_y;
    const GFXfont* font = (GFXfont *)&FiraSans;

    cursor_x = BATT_LABEL_X; cursor_y = BATT_LABEL_Y;
    writeln(font, "➸ BATTERY  😀 \n", &cursor_x, &cursor_y, NULL);

    // Battery Icon
    cursor_x = BATT_BAR_X; cursor_y = BATT_BAR_Y;
    int fillWidth = (int)(((BATT_BAR_WIDTH - 4) * g_batteryPercentage) / 100.0);
    epd_draw_rect(BATT_BAR_X - 10 , BATT_BAR_Y - 7, BATT_BAR_WIDTH + 15, BATT_BAR_HEIGHT + 15, EPD_COLOR_BLACK, framebuffer);
    epd_draw_grayscale_image(epd_full_screen(), framebuffer);

    cursor_x = POWER_LABEL_X; cursor_y = POWER_LABEL_Y;
    writeln(font, "➸ POWER DRAW ⚡️ \n", &cursor_x, &cursor_y, NULL);
    
    cursor_x = RUNTIME_LABEL_X; cursor_y = RUNTIME_LABEL_Y;
    writeln(font, "➸ EST. RUNTIME LEFT ⏳ \n", &cursor_x, &cursor_y, NULL);
}

// Draws all dynamic data into the local framebuffer
// Assumes the relevant parts of the framebuffer have been cleared beforehand if needed,
// or the entire buffer is cleared before calling this and drawStaticLayout.
void drawDynamicData() {
    int32_t cursor_x, cursor_y;
    const GFXfont* font = (GFXfont *)&FiraSans;

    // --- Battery Section ---
    cursor_x = BATT_PERCENT_X; cursor_y = BATT_PERCENT_Y;
    Rect_t area = {
            .x = cursor_x-5,
            .y = cursor_y-50,
            .width = 100,
            .height = 50,
        };
    epd_clear_area(area);
    snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%.1f %%", g_batteryPercentage);
    writeln(font, g_displayBuffer, &cursor_x, &cursor_y, NULL);
    // Battery Voltage
    cursor_x = BATT_VOLTAGE_X; cursor_y = BATT_VOLTAGE_Y;
    area = {
            .x = cursor_x-5,
            .y = cursor_y-50,
            .width = 100,
            .height = 50,
        };
    epd_clear_area(area);
    
    snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%.1f V", g_batteryVoltage);
    writeln(font, g_displayBuffer, &cursor_x, &cursor_y, NULL);
    // Battery Bar
    cursor_x = BATT_BAR_X; cursor_y = BATT_BAR_Y;
    area = {
            .x = cursor_x,
            .y = cursor_y,
            .width = BATT_BAR_WIDTH - 4, // Width of the bar + nub
            .height = BATT_BAR_HEIGHT - 4, // Height of the bar minus the nub
        };
    epd_clear_area(area);

    int fillWidth = (int)(((BATT_BAR_WIDTH - 4) * g_batteryPercentage) / 100.0);
    if (fillWidth > 0) {
        epd_fill_rect(BATT_BAR_X + 2, BATT_BAR_Y, fillWidth, BATT_BAR_HEIGHT - 4, EPD_COLOR_BLACK, framebuffer);
        epd_draw_grayscale_image(epd_full_screen(), framebuffer);
    }
    // --- Power Section ---
    cursor_x = POWER_WATT_X; cursor_y = POWER_WATT_Y;
    area = {
            .x = cursor_x-5,
            .y = cursor_y-50,
            .width = 500,
            .height = 50,
        };
    epd_clear_area(area);
    snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%.1f W", g_powerWatts);
    writeln(font, g_displayBuffer, &cursor_x, &cursor_y, NULL);
    // Power Amps
    cursor_x = POWER_AMP_X; cursor_y = POWER_AMP_Y;
    area = {
            .x = cursor_x-5,
            .y = cursor_y-50,
            .width = 500,
            .height = 50,
        };
    epd_clear_area(area);
    snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%.1f A", g_powerAmps);
    writeln(font, g_displayBuffer, &cursor_x, &cursor_y, NULL);
    
    // --- Runtime Section ---
    cursor_x = RUNTIME_VALUE_X; cursor_y = RUNTIME_VALUE_Y;
    area = {
            .x = cursor_x,
            .y = cursor_y-50,
            .width = 500,
            .height = 50,
        };
    epd_clear_area(area);
    if( g_estimatedDays == -1 || g_estimatedHours == -1 || g_estimatedMinutes == -1) {
        snprintf(g_displayBuffer, sizeof(g_displayBuffer), "N/A");
    } else if (g_estimatedDays == 0 && g_estimatedHours == 0) {
        snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%02dm", g_estimatedMinutes);
    } else if (g_estimatedDays == 0) {
        snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%02dh %02dm", g_estimatedHours, g_estimatedMinutes);
    } else {
        snprintf(g_displayBuffer, sizeof(g_displayBuffer), "%02dd %02dh %02dm",g_estimatedDays ,g_estimatedHours, g_estimatedMinutes);
    }
    writeln(font, g_displayBuffer, &cursor_x, &cursor_y, NULL);
}

void setup() {
    Serial.begin(115200);
    Serial.println("Setup starting: Victron E-Paper Display (Local Framebuffer)");

    initBLE(); // Initialize BLE for Victron data fetching

    framebuffer = (uint8_t *)ps_calloc(sizeof(uint8_t), EPD_WIDTH * EPD_HEIGHT / 2);
    if (!framebuffer) {
        Serial.println("alloc memory failed !!!");
        while (1);
    }
    memset(framebuffer, 0xFF, EPD_WIDTH * EPD_HEIGHT / 2);

    epd_init(); 
    Serial.println("EPD Initialized.");

    // Initial draw in setup
    epd_poweron();      
    Serial.println("EPD Powered ON for initial draw.");

    epd_clear();
    
    drawStaticLayout(); 

    epd_poweroff_all(); 
    Serial.println("EPD Powered OFF after initial draw. Setup complete.");
}

void loop() {
    fetchData(); 

    epd_poweron();      
    // Serial.println("EPD Powered ON for update.");
    // Draw dynamic data
    drawDynamicData();
    
    epd_poweroff_all(); 
    // Serial.println("Display updated and EPD Powered OFF.");

    delay(UPDATE_INTERVAL_MS);
    //Serial.println("Entering deep sleep for 30 sec ...");
    //esp_sleep_enable_timer_wakeup(30 * 1 * 1000000ULL);
    //esp_deep_sleep_start(); // Enter deep sleep for 30 seconds
}

