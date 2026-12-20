#include "hid_payload.h"
#include "class/hid/hid_device.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "tinyusb.h"
#include <ctype.h>
#include <string.h>


static const char *TAG = "badusb";

static volatile bool s_running = false;
static volatile uint8_t s_progress = 0;
static char *s_payload_script = NULL;
static TaskHandle_t s_payload_task = NULL;

/*
 * TinyUSB HID Descriptor for a Keyboard
 */
static const uint8_t hid_report_descriptor[] = {TUD_HID_REPORT_DESC_KEYBOARD()};

/* Callback for GET HID REPORT descriptor */
uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance) {
  return hid_report_descriptor;
}

/* Callback for GET HID REPORT */
uint16_t tud_hid_get_report_cb(uint8_t instance, uint8_t report_id,
                               hid_report_type_t report_type, uint8_t *buffer,
                               uint16_t reqlen) {
  return 0;
}

/* Callback for SET HID REPORT (e.g. Num Lock LED) */
void tud_hid_set_report_cb(uint8_t instance, uint8_t report_id,
                           hid_report_type_t report_type, uint8_t const *buffer,
                           uint16_t bufsize) {}

/* Initialize TinyUSB for HID */
esp_err_t hid_payload_init(void) {
  ESP_LOGI(TAG, "Initializing USB HID...");

  const tinyusb_config_t tusb_cfg = {
      .device_descriptor = NULL, // Use default ESP32-S3 descriptor
      .string_descriptor = NULL, // Use default
      .external_phy = false,
      .configuration_descriptor = NULL,
  };

  esp_err_t err = tinyusb_driver_install(&tusb_cfg);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to install tinyusb driver");
    return err;
  }

  return ESP_OK;
}

/* Convert ASCII char to HID Keycode */
static uint8_t char_to_hid(char c, bool *shift) {
  *shift = false;

  if (c >= 'a' && c <= 'z')
    return HID_KEY_A + (c - 'a');
  if (c >= 'A' && c <= 'Z') {
    *shift = true;
    return HID_KEY_A + (c - 'A');
  }

  if (c >= '1' && c <= '9')
    return HID_KEY_1 + (c - '1');
  if (c == '0')
    return HID_KEY_0;

  switch (c) {
  case ' ':
    return HID_KEY_SPACE;
  case '\n':
    return HID_KEY_ENTER;
  case '\t':
    return HID_KEY_TAB;
  case '-':
    return HID_KEY_MINUS;
  case '=':
    return HID_KEY_EQUAL;
  case '[':
    return HID_KEY_BRACKET_LEFT;
  case ']':
    return HID_KEY_BRACKET_RIGHT;
  case '\\':
    return HID_KEY_BACKSLASH;
  case ';':
    return HID_KEY_SEMICOLON;
  case '\'':
    return HID_KEY_APOSTROPHE;
  case '`':
    return HID_KEY_GRAVE;
  case ',':
    return HID_KEY_COMMA;
  case '.':
    return HID_KEY_PERIOD;
  case '/':
    return HID_KEY_SLASH;

  // Shifted chars
  case '!':
    *shift = true;
    return HID_KEY_1;
  case '@':
    *shift = true;
    return HID_KEY_2;
  case '#':
    *shift = true;
    return HID_KEY_3;
  case '$':
    *shift = true;
    return HID_KEY_4;
  case '%':
    *shift = true;
    return HID_KEY_5;
  case '^':
    *shift = true;
    return HID_KEY_6;
  case '&':
    *shift = true;
    return HID_KEY_7;
  case '*':
    *shift = true;
    return HID_KEY_8;
  case '(':
    *shift = true;
    return HID_KEY_9;
  case ')':
    *shift = true;
    return HID_KEY_0;
  case '_':
    *shift = true;
    return HID_KEY_MINUS;
  case '+':
    *shift = true;
    return HID_KEY_EQUAL;
  case '{':
    *shift = true;
    return HID_KEY_BRACKET_LEFT;
  case '}':
    *shift = true;
    return HID_KEY_BRACKET_RIGHT;
  case '|':
    *shift = true;
    return HID_KEY_BACKSLASH;
  case ':':
    *shift = true;
    return HID_KEY_SEMICOLON;
  case '"':
    *shift = true;
    return HID_KEY_APOSTROPHE;
  case '<':
    *shift = true;
    return HID_KEY_COMMA;
  case '>':
    *shift = true;
    return HID_KEY_PERIOD;
  case '?':
    *shift = true;
    return HID_KEY_SLASH;
  case '~':
    *shift = true;
    return HID_KEY_GRAVE;
  }

  return 0; // Not printable map
}

static void send_key(uint8_t keycode, uint8_t modifier) {
  if (!tud_hid_ready())
    return;

  uint8_t keycode_arr[6] = {keycode, 0, 0, 0, 0, 0};
  tud_hid_keyboard_report(HID_ITF_PROTOCOL_KEYBOARD, modifier, keycode_arr);
  vTaskDelay(pdMS_TO_TICKS(15)); // Keys held for 15ms

  /* Key release */
  tud_hid_keyboard_report(HID_ITF_PROTOCOL_KEYBOARD, 0, NULL);
  vTaskDelay(pdMS_TO_TICKS(15)); // Wait before next keystroke
}

static void send_string(const char *str) {
  while (*str) {
    bool shift_required = false;
    uint8_t kc = char_to_hid(*str, &shift_required);
    if (kc != 0) {
      send_key(kc, shift_required ? KEYBOARD_MODIFIER_LEFTSHIFT : 0);
    }
    str++;
  }
}

/*
 * Very basic DuckyScript parser
 */
static void payload_task(void *pvParam) {
  ESP_LOGI(TAG, "Executing payload...");

  // Wait for USB connection to host
  int wait_cycles = 0;
  while (!tud_mounted() && wait_cycles < 50) {
    vTaskDelay(pdMS_TO_TICKS(100));
    wait_cycles++;
  }

  if (!tud_mounted()) {
    ESP_LOGE(TAG, "USB not mounted, aborting payload.");
    goto cleanup;
  }

  char *script = s_payload_script;
  size_t script_len = strlen(script);
  size_t consumed = 0;

  char *line = strtok(script, "\n");
  while (line != NULL && s_running) {
    consumed += strlen(line) + 1; // +1 for the newline replaced by strtok
    s_progress = (uint8_t)((consumed * 100) / script_len);
    if (s_progress > 100)
      s_progress = 100;

    // Trim leading spaces
    while (isspace((unsigned char)*line))
      line++;
    if (strlen(line) == 0)
      goto next_line;

    if (strncmp(line, "REM", 3) == 0) {
      // Comment
    } else if (strncmp(line, "DELAY ", 6) == 0) {
      int ms = atoi(line + 6);
      if (ms > 0)
        vTaskDelay(pdMS_TO_TICKS(ms));
    } else if (strncmp(line, "STRING ", 7) == 0) {
      send_string(line + 7);
    } else if (strncmp(line, "GUI r", 5) == 0 ||
               strncmp(line, "WINDOWS r", 9) == 0) { // Windows + R
      send_key(HID_KEY_R, KEYBOARD_MODIFIER_LEFTGUI);
      vTaskDelay(pdMS_TO_TICKS(200)); // Wait for Run dialog
    } else if (strcmp(line, "ENTER") == 0) {
      send_key(HID_KEY_ENTER, 0);
    } else if (strcmp(line, "GUI D") == 0 ||
               strcmp(line, "WINDOWS d") == 0) { // Windows + D
      send_key(HID_KEY_D, KEYBOARD_MODIFIER_LEFTGUI);
    } else if (strcmp(line, "TAB") == 0) {
      send_key(HID_KEY_TAB, 0);
    } else if (strcmp(line, "SPACE") == 0) {
      send_key(HID_KEY_SPACE, 0);
    }

  next_line:
    line = strtok(NULL, "\n");
  }

cleanup:
  free(s_payload_script);
  s_payload_script = NULL;
  s_running = false;
  s_progress = 100;
  ESP_LOGI(TAG, "Payload execution finished");
  s_payload_task = NULL;
  vTaskDelete(NULL);
}

esp_err_t hid_payload_execute(const char *payload) {
  if (s_running) {
    return ESP_ERR_INVALID_STATE;
  }

  if (!payload || strlen(payload) == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  s_payload_script = strdup(payload);
  if (!s_payload_script)
    return ESP_ERR_NO_MEM;

  s_running = true;
  s_progress = 0;

  xTaskCreate(payload_task, "hid_payload", 4096, NULL, 5, &s_payload_task);

  return ESP_OK;
}

bool hid_payload_is_running(void) { return s_running; }

uint8_t hid_payload_get_progress(void) { return s_progress; }
