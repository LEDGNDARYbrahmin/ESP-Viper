#include "power_mgr.h"
#include "driver/gpio.h"
#include "driver/rtc_io.h"
#include "esp_log.h"
#include "esp_sleep.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/timers.h"
#include <stdbool.h>

static const char *TAG = "power_mgr";

/* BOOT button is GPIO0 on most ESP32-S3 boards */
#define BOOT_BUTTON_GPIO GPIO_NUM_0
#define LONG_PRESS_MS 2000
#define DEBOUNCE_MS 50

static volatile bool s_button_pressed = false;
static volatile int64_t s_press_start_time = 0;
static TaskHandle_t s_monitor_task = NULL;
static bool s_deep_sleep_wake = false;

/* Forward declarations */
static void boot_button_isr(void *arg);
static void button_monitor_task(void *pvParam);

static void enter_deep_sleep(void) {
  ESP_LOGW(TAG, "╔══════════════════════════════════════╗");
  ESP_LOGW(TAG, "║     ENTERING DEEP SLEEP MODE...      ║");
  ESP_LOGW(TAG, "║  Press BOOT button again to wake up  ║");
  ESP_LOGW(TAG, "╚══════════════════════════════════════╝");

  /* Small delay to let logs flush */
  vTaskDelay(pdMS_TO_TICKS(200));

  /* Configure GPIO0 as RTC wakeup source (low level = button pressed) */
  esp_sleep_enable_ext0_wakeup(BOOT_BUTTON_GPIO, 0);

  /* Isolate unused RTC GPIOs to save power */
  rtc_gpio_isolate(GPIO_NUM_12);

  /* Enter deep sleep */
  esp_deep_sleep_start();
}

static void IRAM_ATTR boot_button_isr(void *arg) {
  int level = gpio_get_level(BOOT_BUTTON_GPIO);
  if (level == 0) {
    /* Button pressed (active low) */
    s_button_pressed = true;
    s_press_start_time = esp_timer_get_time();
  } else {
    /* Button released */
    s_button_pressed = false;
  }
}

static void button_monitor_task(void *pvParam) {
  ESP_LOGI(TAG, "Button monitor task started (GPIO%d)", BOOT_BUTTON_GPIO);

  while (1) {
    vTaskDelay(pdMS_TO_TICKS(100));

    if (s_button_pressed) {
      int64_t now = esp_timer_get_time();
      int64_t held_ms = (now - s_press_start_time) / 1000;

      if (held_ms >= LONG_PRESS_MS) {
        ESP_LOGW(TAG, "BOOT button long-press detected (%lld ms) → Power OFF",
                 held_ms);

        /* Wait for button release to avoid wake-up bounce */
        while (gpio_get_level(BOOT_BUTTON_GPIO) == 0) {
          vTaskDelay(pdMS_TO_TICKS(50));
        }
        vTaskDelay(pdMS_TO_TICKS(200)); /* Extra debounce */

        enter_deep_sleep();
      }
    }
  }
}

esp_err_t power_mgr_init(void) {
  /* Check if we woke from deep sleep */
  esp_sleep_wakeup_cause_t cause = esp_sleep_get_wakeup_cause();
  s_deep_sleep_wake = (cause == ESP_SLEEP_WAKEUP_EXT0);

  if (s_deep_sleep_wake) {
    ESP_LOGI(TAG, "★ Woke up from deep sleep (BOOT button press)");
  } else {
    ESP_LOGI(TAG, "Fresh boot (cause=%d)", (int)cause);
  }

  /* Configure GPIO0 as input with internal pull-up */
  gpio_config_t io_conf = {
      .pin_bit_mask = (1ULL << BOOT_BUTTON_GPIO),
      .mode = GPIO_MODE_INPUT,
      .pull_up_en = GPIO_PULLUP_ENABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
      .intr_type = GPIO_INTR_ANYEDGE,
  };
  gpio_config(&io_conf);

  /* Install ISR service and attach handler */
  gpio_install_isr_service(0);
  gpio_isr_handler_add(BOOT_BUTTON_GPIO, boot_button_isr, NULL);

  /* Start monitor task */
  xTaskCreate(button_monitor_task, "pwr_mon", 4096, NULL, 3, &s_monitor_task);

  ESP_LOGI(TAG,
           "Power Manager initialized — long-press BOOT (GPIO0) to sleep");
  return ESP_OK;
}

void power_mgr_shutdown(void) {
  ESP_LOGW(TAG, "Manual shutdown requested via API");
  enter_deep_sleep();
}

bool power_mgr_was_deep_sleep_wake(void) { return s_deep_sleep_wake; }
