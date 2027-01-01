"""Firmware MMIO Peripheral Cross-Referencer (Zero-Dependency ARM Cortex-M & ESP32 + CMSIS-SVD).

Deterministically resolves hardware peripherals, registers, and bitfields touched by
stripped MCU firmware images (.bin, .hex, .srec, .uf2, or ELF) using:
  - Built-in peripheral & register maps for STM32F1, STM32F4, STM32G4, STM32H7, TI MSPM0,
    ESP32, ESP32-S3/C3/C6, plus ARM Cortex-M System Control Space (SCS/NVIC/SCB/SysTick)
  - Optional zero-dependency CMSIS-SVD XML parsing (`xml.etree.ElementTree`) with full
    `derivedFrom` peripheral inheritance, register offset mapping, and bitfield extraction
  - Dual address discovery:
      1. Aligned 32-bit literal pool scan + Thumb/Thumb-2 `LDR [PC, #imm]` code xref lookup
      2. Thumb-2 `MOVW`/`MOVT` 32-bit immediate pair synthesis (GCC/Clang `-O2` MMIO loads)
  - Subsequent `LDR`/`STR [Rn, #imm]` immediate register-offset recovery around each xref
  - Driver/init region clustering and enriched `re_hardware_hints.json` export for `agent-mcu-flow`
"""

from __future__ import annotations

import json
import re
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from agent_re_flow.binary_parser import compute_hashes, parse_elf
from agent_re_flow.firmware import (
    decode_intel_hex,
    decode_srec,
    decode_uf2,
    detect_cortex_m_vector_table,
    detect_esp_idf_image,
    detect_rtos_and_middleware,
    scan_mmio_literal_hints,
)

SUPPORTED_MCU_PROFILES: tuple[str, ...] = (
    "auto",
    "stm32f1",
    "stm32f4",
    "stm32g4",
    "stm32h7",
    "mspm0",
    "esp32",
    "esp32s3",
)

# ---------------------------------------------------------------------------
# Built-in Compact Register & Bitfield Templates (shared across peripheral families)
# Format: {offset: (reg_name, [(field_name, bit_range, summary), ...])}
# ---------------------------------------------------------------------------

_REG_TEMPLATES: dict[str, dict[int, tuple[str, list[tuple[str, str, str]]]]] = {
    "stm32_usart_v1": {
        0x00: ("SR", [("TXE", "[7:7]", "TX data empty"), ("TC", "[6:6]", "TX complete"), ("RXNE", "[5:5]", "RX not empty")]),
        0x04: ("DR", [("DR", "[8:0]", "Data value")]),
        0x08: ("BRR", [("DIV_Mantissa", "[15:4]", "Baud mantissa"), ("DIV_Fraction", "[3:0]", "Baud fraction")]),
        0x0C: ("CR1", [("UE", "[13:13]", "USART enable"), ("RXNEIE", "[5:5]", "RX interrupt"), ("TE", "[3:3]", "TX enable"), ("RE", "[2:2]", "RX enable")]),
        0x10: ("CR2", [("STOP", "[13:12]", "Stop bits")]),
        0x14: ("CR3", [("DMAT", "[7:7]", "DMA TX"), ("DMAR", "[6:6]", "DMA RX")]),
    },
    "stm32_usart_v2": {
        0x00: ("CR1", [("RXNEIE", "[5:5]", "RX interrupt"), ("TE", "[3:3]", "TX enable"), ("RE", "[2:2]", "RX enable"), ("UE", "[0:0]", "USART enable")]),
        0x04: ("CR2", [("STOP", "[13:12]", "Stop bits")]),
        0x08: ("CR3", [("DMAT", "[7:7]", "DMA TX"), ("DMAR", "[6:6]", "DMA RX")]),
        0x0C: ("BRR", [("BRR", "[15:0]", "Baud divisor")]),
        0x1C: ("ISR", [("TXE", "[7:7]", "TX empty"), ("TC", "[6:6]", "TX complete"), ("RXNE", "[5:5]", "RX not empty")]),
        0x24: ("RDR", [("RDR", "[8:0]", "Receive data")]),
        0x28: ("TDR", [("TDR", "[8:0]", "Transmit data")]),
    },
    "stm32_spi": {
        0x00: ("CR1", [("SPE", "[6:6]", "SPI enable"), ("BR", "[5:3]", "Baud prescaler"), ("MSTR", "[2:2]", "Master mode")]),
        0x04: ("CR2", [("TXDMAEN", "[1:1]", "TX DMA"), ("RXDMAEN", "[0:0]", "RX DMA")]),
        0x08: ("SR", [("BSY", "[7:7]", "Busy"), ("TXE", "[1:1]", "TX empty"), ("RXNE", "[0:0]", "RX not empty")]),
        0x0C: ("DR", [("DR", "[15:0]", "SPI data")]),
    },
    "stm32_i2c_v1": {
        0x00: ("CR1", [("SWRST", "[15:15]", "SW reset"), ("ACK", "[10:10]", "Ack enable"), ("STOP", "[9:9]", "Stop"), ("START", "[8:8]", "Start"), ("PE", "[0:0]", "Peripheral enable")]),
        0x04: ("CR2", [("FREQ", "[5:0]", "Clock MHz")]),
        0x10: ("DR", [("DR", "[7:0]", "I2C data")]),
        0x14: ("SR1", [("TXE", "[7:7]", "TX empty"), ("RXNE", "[6:6]", "RX not empty"), ("ADDR", "[1:1]", "Address sent"), ("SB", "[0:0]", "Start bit")]),
        0x1C: ("CCR", [("FS", "[15:15]", "Fast mode"), ("CCR", "[11:0]", "Clock control")]),
    },
    "stm32_i2c_v2": {
        0x00: ("CR1", [("PE", "[0:0]", "Peripheral enable")]),
        0x04: ("CR2", [("NBYTES", "[23:16]", "Byte count"), ("START", "[13:13]", "Start"), ("SADD", "[9:0]", "Slave addr")]),
        0x10: ("TIMINGR", [("PRESC", "[31:28]", "Prescaler")]),
        0x18: ("ISR", [("TXIS", "[1:1]", "TX interrupt status"), ("RXNE", "[2:2]", "RX not empty")]),
        0x24: ("RXDR", [("RXDATA", "[7:0]", "RX byte")]),
        0x28: ("TXDR", [("TXDATA", "[7:0]", "TX byte")]),
    },
    "stm32_bxcan": {
        0x00: ("MCR", [("INRQ", "[0:0]", "Init request"), ("SLEEP", "[1:1]", "Sleep"), ("ABOM", "[6:6]", "Auto bus-off")]),
        0x04: ("MSR", [("INAK", "[0:0]", "Init ack"), ("SLAK", "[1:1]", "Sleep ack")]),
        0x08: ("TSR", [("TME0", "[26:26]", "TX mailbox 0 empty")]),
        0x1C: ("BTR", [("SILM", "[31:31]", "Silent"), ("LBKM", "[30:30]", "Loopback"), ("BRP", "[9:0]", "Baud prescaler")]),
        0x180: ("TI0R", [("STID", "[31:21]", "Standard ID"), ("TXRQ", "[0:0]", "TX request")]),
    },
    "stm32_fdcan": {
        0x00: ("CREL", [("REL", "[31:28]", "Core release")]),
        0x18: ("CCCR", [("INIT", "[0:0]", "Init"), ("CCE", "[1:1]", "Config change enable"), ("FDOE", "[8:8]", "FD enable")]),
        0x1C: ("NBTP", [("NBRP", "[24:16]", "Nominal prescaler")]),
    },
    "stm32_tim": {
        0x00: ("CR1", [("ARPE", "[7:7]", "Auto-reload preload"), ("CEN", "[0:0]", "Counter enable")]),
        0x0C: ("DIER", [("UIE", "[0:0]", "Update interrupt enable")]),
        0x10: ("SR", [("UIF", "[0:0]", "Update interrupt flag")]),
        0x24: ("CNT", [("CNT", "[15:0]", "Counter value")]),
        0x28: ("PSC", [("PSC", "[15:0]", "Prescaler")]),
        0x2C: ("ARR", [("ARR", "[15:0]", "Auto-reload")]),
        0x34: ("CCR1", [("CCR1", "[15:0]", "Capture/compare 1")]),
    },
    "stm32_gpio_v2": {
        0x00: ("MODER", [("MODE", "[31:0]", "Pin mode 00=IN,01=OUT,10=AF,11=ANA")]),
        0x04: ("OTYPER", [("OT", "[15:0]", "Push-pull / open-drain")]),
        0x08: ("OSPEEDR", [("OSPEED", "[31:0]", "Output speed")]),
        0x0C: ("PUPDR", [("PUPD", "[31:0]", "Pull-up / pull-down")]),
        0x10: ("IDR", [("ID", "[15:0]", "Input data")]),
        0x14: ("ODR", [("OD", "[15:0]", "Output data")]),
        0x18: ("BSRR", [("BR", "[31:16]", "Atomic reset"), ("BS", "[15:0]", "Atomic set")]),
        0x20: ("AFRL", [("AFSEL0_7", "[31:0]", "Alt function pins 0..7")]),
        0x24: ("AFRH", [("AFSEL8_15", "[31:0]", "Alt function pins 8..15")]),
    },
    "stm32_gpio_f1": {
        0x00: ("CRL", [("CNF_MODE0_7", "[31:0]", "Config/mode pins 0..7")]),
        0x04: ("CRH", [("CNF_MODE8_15", "[31:0]", "Config/mode pins 8..15")]),
        0x08: ("IDR", [("IDR", "[15:0]", "Input data")]),
        0x0C: ("ODR", [("ODR", "[15:0]", "Output data")]),
        0x10: ("BSRR", [("BR", "[31:16]", "Reset"), ("BS", "[15:0]", "Set")]),
    },
    "stm32_rcc_f4": {
        0x00: ("CR", [("PLLRDY", "[25:25]", "PLL ready"), ("PLLON", "[24:24]", "PLL on"), ("HSERDY", "[17:17]", "HSE ready"), ("HSEON", "[16:16]", "HSE on")]),
        0x04: ("PLLCFGR", [("PLLSRC", "[22:22]", "PLL source"), ("PLLN", "[14:6]", "Multiplier")]),
        0x08: ("CFGR", [("SWS", "[3:2]", "Sysclk switch status"), ("SW", "[1:0]", "Sysclk switch")]),
        0x30: ("AHB1ENR", [("DMA2EN", "[22:22]", "DMA2"), ("DMA1EN", "[21:21]", "DMA1"), ("GPIOAEN", "[0:0]", "GPIOA")]),
        0x40: ("APB1ENR", [("CAN1EN", "[25:25]", "CAN1"), ("I2C1EN", "[21:21]", "I2C1"), ("USART2EN", "[17:17]", "USART2")]),
        0x44: ("APB2ENR", [("SPI1EN", "[12:12]", "SPI1"), ("USART1EN", "[4:4]", "USART1"), ("TIM1EN", "[0:0]", "TIM1")]),
    },
    "stm32_rcc_f1": {
        0x00: ("CR", [("PLLON", "[24:24]", "PLL on"), ("HSEON", "[16:16]", "HSE on")]),
        0x04: ("CFGR", [("PLLMUL", "[21:18]", "PLL multiplier"), ("SW", "[1:0]", "Sysclk switch")]),
        0x14: ("AHBENR", [("DMA1EN", "[0:0]", "DMA1"), ("CRCEN", "[6:6]", "CRC")]),
        0x18: ("APB2ENR", [("USART1EN", "[14:14]", "USART1"), ("SPI1EN", "[12:12]", "SPI1"), ("IOPAEN", "[2:2]", "GPIOA")]),
        0x1C: ("APB1ENR", [("CAN1EN", "[25:25]", "CAN1"), ("I2C1EN", "[21:21]", "I2C1"), ("USART2EN", "[17:17]", "USART2")]),
    },
    "stm32_dma": {
        0x00: ("LISR_ISR", [("TCIF", "[5:5]", "Transfer complete")]),
        0x08: ("LIFCR_CCR", [("CTCIF", "[5:5]", "Clear TC flag")]),
        0x10: ("S0CR", [("EN", "[0:0]", "Stream enable"), ("DIR", "[7:6]", "Direction")]),
    },
    "stm32_flash": {
        0x00: ("ACR", [("LATENCY", "[3:0]", "Wait states")]),
        0x04: ("KEYR", [("KEY", "[31:0]", "Flash unlock key")]),
        0x08: ("OPTKEYR", [("OPTKEY", "[31:0]", "Option bytes key")]),
        0x0C: ("SR", [("BSY", "[16:16]", "Busy")]),
        0x10: ("CR", [("LOCK", "[31:31]", "Lock"), ("STRT", "[16:16]", "Erase start"), ("PG", "[0:0]", "Program")]),
    },
    "stm32_iwdg": {
        0x00: ("KR", [("KEY", "[15:0]", "0xAAAA reload / 0xCCCC start / 0x5555 unlock")]),
        0x04: ("PR", [("PR", "[2:0]", "Prescaler divider")]),
        0x08: ("RLR", [("RL", "[11:0]", "Reload value")]),
        0x0C: ("SR", [("RVU", "[1:1]", "Reload update"), ("PVU", "[0:0]", "Prescaler update")]),
    },
    "stm32_rtc": {
        0x00: ("TR", [("HT", "[21:20]", "Hour tens"), ("HU", "[19:16]", "Hour units")]),
        0x04: ("DR", [("YT", "[23:20]", "Year tens"), ("YU", "[19:16]", "Year units")]),
        0x0C: ("ISR", [("INIT", "[7:7]", "Init mode"), ("INITF", "[6:6]", "Init flag")]),
        0x24: ("WPR", [("KEY", "[7:0]", "Write protection key 0xCA/0x53")]),
    },
    "stm32_eth": {
        0x00: ("MACCR", [("FES", "[14:14]", "Fast Ethernet 100M"), ("DM", "[11:11]", "Duplex"), ("TE", "[3:3]", "TX enable"), ("RE", "[2:2]", "RX enable")]),
        0x10: ("MACMIIAR", [("MB", "[0:0]", "MII busy")]),
        0x1000: ("DMABMR", [("SR", "[0:0]", "DMA SW reset")]),
    },
    "cortex_systick": {
        0x00: ("CTRL", [("COUNTFLAG", "[16:16]", "Underflow"), ("CLKSOURCE", "[2:2]", "Core clock"), ("TICKINT", "[1:1]", "IRQ enable"), ("ENABLE", "[0:0]", "Enable")]),
        0x04: ("LOAD", [("RELOAD", "[23:0]", "Reload value")]),
        0x08: ("VAL", [("CURRENT", "[23:0]", "Current counter")]),
    },
    "cortex_scb": {
        0x00: ("CPUID", [("PARTNO", "[15:4]", "Cortex-M part number")]),
        0x04: ("ICSR", [("PENDSVSET", "[28:28]", "PendSV set")]),
        0x08: ("VTOR", [("TBLOFF", "[31:7]", "Vector table offset")]),
        0x0C: ("AIRCR", [("VECTKEY", "[31:16]", "0x05FA key"), ("SYSRESETREQ", "[2:2]", "System reset")]),
        0x24: ("SHCSR", [("USGFAULTENA", "[18:18]", "UsageFault"), ("BUSFAULTENA", "[17:17]", "BusFault")]),
    },
    "esp_uart": {
        0x00: ("FIFO", [("RXFIFO_RD_BYTE", "[7:0]", "UART FIFO data")]),
        0x04: ("INT_RAW", [("RXFIFO_FULL", "[0:0]", "RX FIFO full")]),
        0x14: ("CLKDIV", [("CLKDIV", "[19:0]", "Baud clock divider")]),
        0x1C: ("STATUS", [("RXFIFO_CNT", "[7:0]", "RX FIFO byte count")]),
        0x20: ("CONF0", [("STOP_BIT_NUM", "[5:4]", "Stop bits"), ("BIT_NUM", "[3:2]", "Data bits")]),
    },
    "esp_gpio": {
        0x04: ("OUT", [("DATA", "[31:0]", "GPIO output 0..31")]),
        0x08: ("OUT_W1TS", [("W1TS", "[31:0]", "Atomic set")]),
        0x0C: ("OUT_W1TC", [("W1TC", "[31:0]", "Atomic clear")]),
        0x20: ("ENABLE", [("DATA", "[31:0]", "Output enable")]),
        0x3C: ("IN", [("DATA", "[31:0]", "GPIO input 0..31")]),
    },
    "esp_spi": {
        0x00: ("CMD", [("USR", "[18:18]", "User-defined transaction start")]),
        0x08: ("CTRL", [("FASTRD_MODE", "[13:13]", "Fast read")]),
        0x18: ("CLOCK", [("CLKCNT_N", "[11:6]", "Clock divider")]),
    },
    "mspm0_uart": {
        0x1100: ("CTL0", [("ENABLE", "[0:0]", "UART enable"), ("TXE", "[3:3]", "TX enable"), ("RXE", "[4:4]", "RX enable")]),
        0x1110: ("IBRD", [("DIVINT", "[15:0]", "Integer baud divisor")]),
        0x1120: ("TXDATA", [("DATA", "[7:0]", "TX data")]),
        0x1124: ("RXDATA", [("DATA", "[7:0]", "RX data")]),
    },
}

# Cortex-M core peripherals shared across STM32 & MSPM0 profiles
_CORTEX_M_CORE_PERIPHERALS: list[tuple[str, int, int, str, str, str]] = [
    ("DWT", 0xE0001000, 0x1000, "core", "SCS", ""),
    ("SysTick", 0xE000E010, 0x20, "timer", "SCS", "cortex_systick"),
    ("NVIC", 0xE000E100, 0x400, "core", "SCS", ""),
    ("SCB", 0xE000ED00, 0x90, "core", "SCS", "cortex_scb"),
    ("MPU", 0xE000ED90, 0x30, "security", "SCS", ""),
    ("FPU", 0xE000EF30, 0x20, "core", "SCS", ""),
]

# Peripheral table schema: (name, base_addr, size, category, bus, template_key)
BUILTIN_MCU_PROFILES: dict[str, dict[str, Any]] = {
    "stm32f1": {
        "family": "STM32F1 (ARM Cortex-M3)",
        "arch": "ARM Cortex-M",
        "default_flash_base": 0x08000000,
        "peripherals": [
            ("TIM2", 0x40000000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM3", 0x40000400, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM4", 0x40000800, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM5", 0x40000C00, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM6", 0x40001000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM7", 0x40001400, 0x400, "timer", "APB1", "stm32_tim"),
            ("RTC", 0x40002800, 0x400, "clock", "APB1", "stm32_rtc"),
            ("WWDG", 0x40002C00, 0x400, "watchdog", "APB1", ""),
            ("IWDG", 0x40003000, 0x400, "watchdog", "APB1", "stm32_iwdg"),
            ("SPI2", 0x40003800, 0x400, "spi", "APB1", "stm32_spi"),
            ("SPI3", 0x40003C00, 0x400, "spi", "APB1", "stm32_spi"),
            ("USART2", 0x40004400, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("USART3", 0x40004800, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("UART4", 0x40004C00, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("UART5", 0x40005000, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("I2C1", 0x40005400, 0x400, "i2c", "APB1", "stm32_i2c_v1"),
            ("I2C2", 0x40005800, 0x400, "i2c", "APB1", "stm32_i2c_v1"),
            ("USB", 0x40005C00, 0x400, "usb", "APB1", ""),
            ("CAN1", 0x40006400, 0x400, "can", "APB1", "stm32_bxcan"),
            ("CAN2", 0x40006800, 0x400, "can", "APB1", "stm32_bxcan"),
            ("BKP", 0x40006C00, 0x400, "power", "APB1", ""),
            ("PWR", 0x40007000, 0x400, "power", "APB1", ""),
            ("DAC", 0x40007400, 0x400, "analog", "APB1", ""),
            ("AFIO", 0x40010000, 0x400, "gpio", "APB2", ""),
            ("EXTI", 0x40010400, 0x400, "interrupt", "APB2", ""),
            ("GPIOA", 0x40010800, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOB", 0x40010C00, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOC", 0x40011000, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOD", 0x40011400, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOE", 0x40011800, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOF", 0x40011C00, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("GPIOG", 0x40012000, 0x400, "gpio", "APB2", "stm32_gpio_f1"),
            ("ADC1", 0x40012400, 0x400, "analog", "APB2", ""),
            ("ADC2", 0x40012800, 0x400, "analog", "APB2", ""),
            ("TIM1", 0x40012C00, 0x400, "timer", "APB2", "stm32_tim"),
            ("SPI1", 0x40013000, 0x400, "spi", "APB2", "stm32_spi"),
            ("TIM8", 0x40013400, 0x400, "timer", "APB2", "stm32_tim"),
            ("USART1", 0x40013800, 0x400, "uart", "APB2", "stm32_usart_v1"),
            ("ADC3", 0x40013C00, 0x400, "analog", "APB2", ""),
            ("SDIO", 0x40018000, 0x400, "storage", "AHB", ""),
            ("DMA1", 0x40020000, 0x400, "dma", "AHB", "stm32_dma"),
            ("DMA2", 0x40020400, 0x400, "dma", "AHB", "stm32_dma"),
            ("RCC", 0x40021000, 0x400, "clock", "AHB", "stm32_rcc_f1"),
            ("FLASH", 0x40022000, 0x400, "flash", "AHB", "stm32_flash"),
            ("CRC", 0x40023000, 0x400, "crypto", "AHB", ""),
            ("ETH", 0x40028000, 0x1400, "ethernet", "AHB", "stm32_eth"),
            ("USB_OTG_FS", 0x50000000, 0x40000, "usb", "AHB", ""),
            *_CORTEX_M_CORE_PERIPHERALS,
        ],
    },
    "stm32f4": {
        "family": "STM32F4 (ARM Cortex-M4)",
        "arch": "ARM Cortex-M",
        "default_flash_base": 0x08000000,
        "peripherals": [
            ("TIM2", 0x40000000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM3", 0x40000400, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM4", 0x40000800, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM5", 0x40000C00, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM6", 0x40001000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM7", 0x40001400, 0x400, "timer", "APB1", "stm32_tim"),
            ("RTC", 0x40002800, 0x400, "clock", "APB1", "stm32_rtc"),
            ("WWDG", 0x40002C00, 0x400, "watchdog", "APB1", ""),
            ("IWDG", 0x40003000, 0x400, "watchdog", "APB1", "stm32_iwdg"),
            ("SPI2", 0x40003800, 0x400, "spi", "APB1", "stm32_spi"),
            ("SPI3", 0x40003C00, 0x400, "spi", "APB1", "stm32_spi"),
            ("USART2", 0x40004400, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("USART3", 0x40004800, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("UART4", 0x40004C00, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("UART5", 0x40005000, 0x400, "uart", "APB1", "stm32_usart_v1"),
            ("I2C1", 0x40005400, 0x400, "i2c", "APB1", "stm32_i2c_v1"),
            ("I2C2", 0x40005800, 0x400, "i2c", "APB1", "stm32_i2c_v1"),
            ("I2C3", 0x40005C00, 0x400, "i2c", "APB1", "stm32_i2c_v1"),
            ("CAN1", 0x40006400, 0x400, "can", "APB1", "stm32_bxcan"),
            ("CAN2", 0x40006800, 0x400, "can", "APB1", "stm32_bxcan"),
            ("PWR", 0x40007000, 0x400, "power", "APB1", ""),
            ("DAC", 0x40007400, 0x400, "analog", "APB1", ""),
            ("TIM1", 0x40010000, 0x400, "timer", "APB2", "stm32_tim"),
            ("TIM8", 0x40010400, 0x400, "timer", "APB2", "stm32_tim"),
            ("USART1", 0x40011000, 0x400, "uart", "APB2", "stm32_usart_v1"),
            ("USART6", 0x40011400, 0x400, "uart", "APB2", "stm32_usart_v1"),
            ("ADC1", 0x40012000, 0x100, "analog", "APB2", ""),
            ("ADC2", 0x40012100, 0x100, "analog", "APB2", ""),
            ("ADC3", 0x40012200, 0x100, "analog", "APB2", ""),
            ("SDIO", 0x40012C00, 0x400, "storage", "APB2", ""),
            ("SPI1", 0x40013000, 0x400, "spi", "APB2", "stm32_spi"),
            ("SPI4", 0x40013400, 0x400, "spi", "APB2", "stm32_spi"),
            ("SYSCFG", 0x40013800, 0x400, "core", "APB2", ""),
            ("EXTI", 0x40013C00, 0x400, "interrupt", "APB2", ""),
            ("GPIOA", 0x40020000, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOB", 0x40020400, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOC", 0x40020800, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOD", 0x40020C00, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOE", 0x40021000, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOF", 0x40021400, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOG", 0x40021800, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOH", 0x40021C00, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("GPIOI", 0x40022000, 0x400, "gpio", "AHB1", "stm32_gpio_v2"),
            ("CRC", 0x40023000, 0x400, "crypto", "AHB1", ""),
            ("RCC", 0x40023800, 0x400, "clock", "AHB1", "stm32_rcc_f4"),
            ("FLASH", 0x40023C00, 0x400, "flash", "AHB1", "stm32_flash"),
            ("DMA1", 0x40026000, 0x400, "dma", "AHB1", "stm32_dma"),
            ("DMA2", 0x40026400, 0x400, "dma", "AHB1", "stm32_dma"),
            ("ETH", 0x40028000, 0x1400, "ethernet", "AHB1", "stm32_eth"),
            ("USB_OTG_HS", 0x40040000, 0x40000, "usb", "AHB1", ""),
            ("USB_OTG_FS", 0x50000000, 0x40000, "usb", "AHB2", ""),
            ("CRYP", 0x50060000, 0x400, "crypto", "AHB2", ""),
            ("HASH", 0x50060400, 0x400, "crypto", "AHB2", ""),
            ("RNG", 0x50060800, 0x400, "crypto", "AHB2", ""),
            *_CORTEX_M_CORE_PERIPHERALS,
        ],
    },
    "stm32g4": {
        "family": "STM32G4 (ARM Cortex-M4)",
        "arch": "ARM Cortex-M",
        "default_flash_base": 0x08000000,
        "peripherals": [
            ("TIM2", 0x40000000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM3", 0x40000400, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM4", 0x40000800, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM6", 0x40001000, 0x400, "timer", "APB1", "stm32_tim"),
            ("TIM7", 0x40001400, 0x400, "timer", "APB1", "stm32_tim"),
            ("RTC", 0x40002800, 0x400, "clock", "APB1", "stm32_rtc"),
            ("WWDG", 0x40002C00, 0x400, "watchdog", "APB1", ""),
            ("IWDG", 0x40003000, 0x400, "watchdog", "APB1", "stm32_iwdg"),
            ("SPI2", 0x40003800, 0x400, "spi", "APB1", "stm32_spi"),
            ("SPI3", 0x40003C00, 0x400, "spi", "APB1", "stm32_spi"),
            ("USART2", 0x40004400, 0x400, "uart", "APB1", "stm32_usart_v2"),
            ("USART3", 0x40004800, 0x400, "uart", "APB1", "stm32_usart_v2"),
            ("UART4", 0x40004C00, 0x400, "uart", "APB1", "stm32_usart_v2"),
            ("UART5", 0x40005000, 0x400, "uart", "APB1", "stm32_usart_v2"),
            ("I2C1", 0x40005400, 0x400, "i2c", "APB1", "stm32_i2c_v2"),
            ("I2C2", 0x40005800, 0x400, "i2c", "APB1", "stm32_i2c_v2"),
            ("USB", 0x40005C00, 0x400, "usb", "APB1", ""),
            ("FDCAN1", 0x40006400, 0x400, "can", "APB1", "stm32_fdcan"),
            ("FDCAN2", 0x40006800, 0x400, "can", "APB1", "stm32_fdcan"),
            ("FDCAN3", 0x40006C00, 0x400, "can", "APB1", "stm32_fdcan"),
            ("PWR", 0x40007000, 0x400, "power", "APB1", ""),
            ("I2C3", 0x40007800, 0x400, "i2c", "APB1", "stm32_i2c_v2"),
            ("LPUART1", 0x40008000, 0x400, "uart", "APB1", "stm32_usart_v2"),
            ("SYSCFG", 0x40010000, 0x400, "core", "APB2", ""),
            ("EXTI", 0x40010400, 0x400, "interrupt", "APB2", ""),
            ("TIM1", 0x40012C00, 0x400, "timer", "APB2", "stm32_tim"),
            ("SPI1", 0x40013000, 0x400, "spi", "APB2", "stm32_spi"),
            ("TIM8", 0x40013400, 0x400, "timer", "APB2", "stm32_tim"),
            ("USART1", 0x40013800, 0x400, "uart", "APB2", "stm32_usart_v2"),
            ("DMA1", 0x40020000, 0x400, "dma", "AHB1", "stm32_dma"),
            ("DMA2", 0x40020400, 0x400, "dma", "AHB1", "stm32_dma"),
            ("DMAMUX1", 0x40020800, 0x400, "dma", "AHB1", ""),
            ("CORDIC", 0x40020C00, 0x400, "math", "AHB1", ""),
            ("RCC", 0x40021000, 0x400, "clock", "AHB1", ""),
            ("FMAC", 0x40021400, 0x400, "math", "AHB1", ""),
            ("FLASH", 0x40022000, 0x400, "flash", "AHB1", "stm32_flash"),
            ("CRC", 0x40023000, 0x400, "crypto", "AHB1", ""),
            ("GPIOA", 0x48000000, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOB", 0x48000400, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOC", 0x48000800, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOD", 0x48000C00, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOE", 0x48001000, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOF", 0x48001400, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("GPIOG", 0x48001800, 0x400, "gpio", "AHB2", "stm32_gpio_v2"),
            ("ADC1", 0x50000000, 0x100, "analog", "AHB2", ""),
            ("ADC2", 0x50000100, 0x100, "analog", "AHB2", ""),
            ("DAC1", 0x50000800, 0x400, "analog", "AHB2", ""),
            ("AES", 0x50060000, 0x400, "crypto", "AHB2", ""),
            ("RNG", 0x50060800, 0x400, "crypto", "AHB2", ""),
            *_CORTEX_M_CORE_PERIPHERALS,
        ],
    },
    "stm32h7": {
        "family": "STM32H7 (ARM Cortex-M7)",
        "arch": "ARM Cortex-M",
        "default_flash_base": 0x08000000,
        "peripherals": [
            ("TIM2", 0x40000000, 0x400, "timer", "APB1L", "stm32_tim"),
            ("TIM3", 0x40000400, 0x400, "timer", "APB1L", "stm32_tim"),
            ("TIM4", 0x40000800, 0x400, "timer", "APB1L", "stm32_tim"),
            ("SPI2", 0x40003800, 0x400, "spi", "APB1L", "stm32_spi"),
            ("SPI3", 0x40003C00, 0x400, "spi", "APB1L", "stm32_spi"),
            ("USART2", 0x40004400, 0x400, "uart", "APB1L", "stm32_usart_v2"),
            ("USART3", 0x40004800, 0x400, "uart", "APB1L", "stm32_usart_v2"),
            ("UART4", 0x40004C00, 0x400, "uart", "APB1L", "stm32_usart_v2"),
            ("UART5", 0x40005000, 0x400, "uart", "APB1L", "stm32_usart_v2"),
            ("I2C1", 0x40005400, 0x400, "i2c", "APB1L", "stm32_i2c_v2"),
            ("I2C2", 0x40005800, 0x400, "i2c", "APB1L", "stm32_i2c_v2"),
            ("I2C3", 0x40005C00, 0x400, "i2c", "APB1L", "stm32_i2c_v2"),
            ("FDCAN1", 0x4000A000, 0x400, "can", "APB1H", "stm32_fdcan"),
            ("FDCAN2", 0x4000A400, 0x400, "can", "APB1H", "stm32_fdcan"),
            ("TIM1", 0x40010000, 0x400, "timer", "APB2", "stm32_tim"),
            ("TIM8", 0x40010400, 0x400, "timer", "APB2", "stm32_tim"),
            ("USART1", 0x40011000, 0x400, "uart", "APB2", "stm32_usart_v2"),
            ("USART6", 0x40011400, 0x400, "uart", "APB2", "stm32_usart_v2"),
            ("SPI1", 0x40013000, 0x400, "spi", "APB2", "stm32_spi"),
            ("SPI4", 0x40013400, 0x400, "spi", "APB2", "stm32_spi"),
            ("DMA1", 0x40020000, 0x400, "dma", "AHB1", "stm32_dma"),
            ("DMA2", 0x40020400, 0x400, "dma", "AHB1", "stm32_dma"),
            ("DMAMUX1", 0x40020800, 0x400, "dma", "AHB1", ""),
            ("ETH", 0x40028000, 0x1400, "ethernet", "AHB1", "stm32_eth"),
            ("USB1_OTG_HS", 0x40040000, 0x40000, "usb", "AHB1", ""),
            ("USB2_OTG_FS", 0x40080000, 0x40000, "usb", "AHB1", ""),
            ("CRYP", 0x48021000, 0x400, "crypto", "AHB2", ""),
            ("HASH", 0x48021400, 0x400, "crypto", "AHB2", ""),
            ("RNG", 0x48021800, 0x400, "crypto", "AHB2", ""),
            ("FLASH", 0x52002000, 0x400, "flash", "AHB3", "stm32_flash"),
            ("RTC", 0x58004000, 0x400, "clock", "APB4", "stm32_rtc"),
            ("IWDG1", 0x58004800, 0x400, "watchdog", "APB4", "stm32_iwdg"),
            ("GPIOA", 0x58020000, 0x400, "gpio", "AHB4", "stm32_gpio_v2"),
            ("GPIOB", 0x58020400, 0x400, "gpio", "AHB4", "stm32_gpio_v2"),
            ("GPIOC", 0x58020800, 0x400, "gpio", "AHB4", "stm32_gpio_v2"),
            ("GPIOD", 0x58020C00, 0x400, "gpio", "AHB4", "stm32_gpio_v2"),
            ("GPIOE", 0x58021000, 0x400, "gpio", "AHB4", "stm32_gpio_v2"),
            ("RCC", 0x58024400, 0x400, "clock", "AHB4", ""),
            ("PWR", 0x58024800, 0x400, "power", "AHB4", ""),
            ("CRC", 0x58024C00, 0x400, "crypto", "AHB4", ""),
            *_CORTEX_M_CORE_PERIPHERALS,
        ],
    },
    "mspm0": {
        "family": "TI MSPM0G/L (ARM Cortex-M0+)",
        "arch": "ARM Cortex-M",
        "default_flash_base": 0x00000000,
        "peripherals": [
            ("WWDT0", 0x40080000, 0x2000, "watchdog", "APB", ""),
            ("WWDT1", 0x40082000, 0x2000, "watchdog", "APB", ""),
            ("TIMG0", 0x40084000, 0x2000, "timer", "APB", ""),
            ("TIMG6", 0x40086000, 0x2000, "timer", "APB", ""),
            ("TIMG7", 0x40088000, 0x2000, "timer", "APB", ""),
            ("TIMG8", 0x40090000, 0x2000, "timer", "APB", ""),
            ("RTC", 0x40094000, 0x2000, "clock", "APB", ""),
            ("GPIOA", 0x400A0000, 0x2000, "gpio", "APB", ""),
            ("GPIOB", 0x400A2000, 0x2000, "gpio", "APB", ""),
            ("SYSCTL", 0x400AF000, 0x2000, "clock", "APB", ""),
            ("FLASHCTL", 0x400CD000, 0x2000, "flash", "APB", ""),
            ("I2C0", 0x400F0000, 0x2000, "i2c", "APB", ""),
            ("I2C1", 0x400F2000, 0x2000, "i2c", "APB", ""),
            ("UART1", 0x40100000, 0x2000, "uart", "APB", "mspm0_uart"),
            ("UART2", 0x40102000, 0x2000, "uart", "APB", "mspm0_uart"),
            ("UART0", 0x40108000, 0x2000, "uart", "APB", "mspm0_uart"),
            ("IOMUX", 0x40428000, 0x2000, "gpio", "AHB", ""),
            ("DMA", 0x4042A000, 0x2000, "dma", "AHB", ""),
            ("CRC", 0x40440000, 0x2000, "crypto", "AHB", ""),
            ("AES", 0x40442000, 0x2000, "crypto", "AHB", ""),
            ("SPI0", 0x40468000, 0x2000, "spi", "AHB", ""),
            ("SPI1", 0x4046A000, 0x2000, "spi", "AHB", ""),
            ("UART3", 0x40500000, 0x2000, "uart", "AHB", "mspm0_uart"),
            ("CANFD0", 0x40540000, 0x2000, "can", "AHB", ""),
            ("ADC0", 0x4055A000, 0x2000, "analog", "AHB", ""),
            ("ADC1", 0x4055C000, 0x2000, "analog", "AHB", ""),
            ("TIMA0", 0x40860000, 0x2000, "timer", "AHB", ""),
            ("TIMA1", 0x40862000, 0x2000, "timer", "AHB", ""),
            *_CORTEX_M_CORE_PERIPHERALS,
        ],
    },
    "esp32": {
        "family": "Espressif ESP32 (Xtensa LX6)",
        "arch": "ESP32",
        "default_flash_base": 0x400D0000,
        "peripherals": [
            ("DPORT", 0x3FF00000, 0x1000, "clock", "DPORT", ""),
            ("AES", 0x3FF01000, 0x1000, "crypto", "DPORT", ""),
            ("RSA", 0x3FF02000, 0x1000, "crypto", "DPORT", ""),
            ("SHA", 0x3FF03000, 0x1000, "crypto", "DPORT", ""),
            ("UART0", 0x3FF40000, 0x1000, "uart", "APB", "esp_uart"),
            ("SPI1", 0x3FF42000, 0x1000, "spi", "APB", "esp_spi"),
            ("SPI0", 0x3FF43000, 0x1000, "spi", "APB", "esp_spi"),
            ("GPIO", 0x3FF44000, 0x1000, "gpio", "APB", "esp_gpio"),
            ("RTC_CNTL", 0x3FF48000, 0x1000, "clock", "APB", ""),
            ("IO_MUX", 0x3FF49000, 0x1000, "gpio", "APB", ""),
            ("UART1", 0x3FF50000, 0x1000, "uart", "APB", "esp_uart"),
            ("I2C0", 0x3FF53000, 0x1000, "i2c", "APB", ""),
            ("LEDC", 0x3FF59000, 0x1000, "timer", "APB", ""),
            ("EFUSE", 0x3FF5A000, 0x1000, "security", "APB", ""),
            ("MCPWM0", 0x3FF5E000, 0x1000, "timer", "APB", ""),
            ("TIMG0", 0x3FF5F000, 0x1000, "timer", "APB", ""),
            ("TIMG1", 0x3FF60000, 0x1000, "timer", "APB", ""),
            ("SPI2", 0x3FF64000, 0x1000, "spi", "APB", "esp_spi"),
            ("SPI3", 0x3FF65000, 0x1000, "spi", "APB", "esp_spi"),
            ("I2C1", 0x3FF67000, 0x1000, "i2c", "APB", ""),
            ("EMAC_ETH", 0x3FF69000, 0x1000, "ethernet", "APB", ""),
            ("TWAI_CAN", 0x3FF6B000, 0x1000, "can", "APB", ""),
            ("UART2", 0x3FF6E000, 0x1000, "uart", "APB", "esp_uart"),
        ],
    },
    "esp32s3": {
        "family": "Espressif ESP32-S3 / C3 / C6",
        "arch": "ESP32-S3",
        "default_flash_base": 0x42000000,
        "peripherals": [
            ("UART0", 0x60000000, 0x1000, "uart", "PERIPH", "esp_uart"),
            ("SPI1", 0x60002000, 0x1000, "spi", "PERIPH", "esp_spi"),
            ("SPI0", 0x60003000, 0x1000, "spi", "PERIPH", "esp_spi"),
            ("GPIO", 0x60004000, 0x1000, "gpio", "PERIPH", "esp_gpio"),
            ("RTC_CNTL", 0x60008000, 0x1000, "clock", "PERIPH", ""),
            ("IO_MUX", 0x60009000, 0x1000, "gpio", "PERIPH", ""),
            ("UART1", 0x60010000, 0x1000, "uart", "PERIPH", "esp_uart"),
            ("I2C0", 0x60013000, 0x1000, "i2c", "PERIPH", ""),
            ("LEDC", 0x60019000, 0x1000, "timer", "PERIPH", ""),
            ("EFUSE", 0x6001A000, 0x1000, "security", "PERIPH", ""),
            ("TIMG0", 0x6001F000, 0x1000, "timer", "PERIPH", ""),
            ("TIMG1", 0x60020000, 0x1000, "timer", "PERIPH", ""),
            ("SPI2", 0x60024000, 0x1000, "spi", "PERIPH", "esp_spi"),
            ("SPI3", 0x60025000, 0x1000, "spi", "PERIPH", "esp_spi"),
            ("I2C1", 0x60027000, 0x1000, "i2c", "PERIPH", ""),
            ("TWAI_CAN", 0x6002B000, 0x1000, "can", "PERIPH", ""),
            ("UART2", 0x6002E000, 0x1000, "uart", "PERIPH", "esp_uart"),
            ("USB_SERIAL_JTAG", 0x60038000, 0x1000, "usb", "PERIPH", ""),
            ("AES", 0x6003A000, 0x1000, "crypto", "PERIPH", ""),
            ("SHA", 0x6003B000, 0x1000, "crypto", "PERIPH", ""),
            ("GDMA", 0x6003F000, 0x1000, "dma", "PERIPH", ""),
            ("USB_OTG", 0x60080000, 0x40000, "usb", "PERIPH", ""),
            ("SYSTEM", 0x600C0000, 0x1000, "clock", "PERIPH", ""),
        ],
    },
}


def _infer_category(name: str, group: str = "") -> str:
    s = f"{name} {group}".upper()
    if any(k in s for k in ("USART", "UART", "LPUART")):
        return "uart"
    if "SPI" in s:
        return "spi"
    if "I2C" in s:
        return "i2c"
    if "CAN" in s or "TWAI" in s:
        return "can"
    if "ETH" in s or "EMAC" in s:
        return "ethernet"
    if "USB" in s:
        return "usb"
    if "GPIO" in s or "IOMUX" in s or "AFIO" in s or "IO_MUX" in s:
        return "gpio"
    if "DMA" in s:
        return "dma"
    if "TIM" in s or "PWM" in s or "SYSTICK" in s or "LEDC" in s:
        return "timer"
    if "WDG" in s or "WDT" in s:
        return "watchdog"
    if "FLASH" in s:
        return "flash"
    if "RCC" in s or "RTC" in s or "SYSCTL" in s or "DPORT" in s or "SYSTEM" in s:
        return "clock"
    if any(k in s for k in ("AES", "SHA", "CRYP", "HASH", "RNG", "CRC", "RSA")):
        return "crypto"
    if any(k in s for k in ("ADC", "DAC", "COMP")):
        return "analog"
    if any(k in s for k in ("NVIC", "SCB", "DWT", "FPU", "EXTI", "SYSCFG")):
        return "core"
    if any(k in s for k in ("PWR", "BKP")):
        return "power"
    return "peripheral"


def _parse_int(text: str | None, default: int = 0) -> int:
    if not text:
        return default
    t = text.strip()
    try:
        return int(t, 0)
    except ValueError:
        return default


def _parse_svd_bit_range(field_el: ET.Element) -> str:
    br = field_el.findtext("bitRange")
    if br and br.strip():
        return br.strip()
    bo = field_el.findtext("bitOffset")
    bw = field_el.findtext("bitWidth")
    if bo is not None and bw is not None:
        lo = _parse_int(bo)
        width = max(1, _parse_int(bw, 1))
        return f"[{lo + width - 1}:{lo}]"
    lsb = field_el.findtext("lsb")
    msb = field_el.findtext("msb")
    if lsb is not None and msb is not None:
        return f"[{_parse_int(msb)}:{_parse_int(lsb)}]"
    return ""


def parse_cmsis_svd(svd_path: str | Path) -> dict[str, Any]:
    """Parse a CMSIS-SVD XML file with zero third-party deps (supports `derivedFrom` inheritance)."""
    p = Path(svd_path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"CMSIS-SVD file not found: {p}")

    raw_text = p.read_text(encoding="utf-8", errors="replace")
    if re.search(r"<!\s*(?:ENTITY|DOCTYPE)", raw_text, flags=re.IGNORECASE):
        raise ValueError("Refusing SVD XML containing DOCTYPE/ENTITY declarations.")

    root = ET.fromstring(raw_text)
    device_name = (root.findtext("name") or p.stem).strip()
    cpu_name = (root.findtext("cpu/name") or "unknown").strip()

    periph_els = root.findall("./peripherals/peripheral")
    parsed_by_name: dict[str, dict[str, Any]] = {}
    pending_derived: list[tuple[ET.Element, str]] = []

    def _extract_periph(el: ET.Element, parent: dict[str, Any] | None = None) -> dict[str, Any]:
        pname = (el.findtext("name") or "").strip()
        base_addr = _parse_int(el.findtext("baseAddress"), parent["base"] if parent else 0)
        group = (el.findtext("groupName") or (parent["group"] if parent else "")).strip()
        desc = (el.findtext("description") or (parent["description"] if parent else "")).strip()

        size = parent["size"] if parent else 0x400
        ab_spans: list[int] = []
        for ab in el.findall("addressBlock"):
            ab_off = _parse_int(ab.findtext("offset"), 0)
            ab_sz = _parse_int(ab.findtext("size"), 0)
            if ab_sz > 0:
                ab_spans.append(ab_off + ab_sz)
        if ab_spans:
            size = max(ab_spans)

        registers: dict[int, dict[str, Any]] = (
            {off: dict(r) for off, r in parent["registers"].items()} if parent else {}
        )
        for reg_el in el.findall("./registers/register"):
            rname = (reg_el.findtext("name") or "").strip()
            if not rname:
                continue
            roff = _parse_int(reg_el.findtext("addressOffset"), 0)
            rsize = _parse_int(reg_el.findtext("size"), 32)
            rdesc = " ".join((reg_el.findtext("description") or "").split())[:140]
            fields: list[dict[str, str]] = []
            for f_el in reg_el.findall("./fields/field"):
                fname = (f_el.findtext("name") or "").strip()
                if not fname:
                    continue
                fields.append(
                    {
                        "name": fname,
                        "bits": _parse_svd_bit_range(f_el),
                        "description": " ".join((f_el.findtext("description") or "").split())[:90],
                    }
                )
            registers[roff] = {
                "name": rname,
                "offset": roff,
                "size_bits": rsize,
                "description": rdesc,
                "fields": fields[:16],
            }
            if roff + max(4, rsize // 8) > size:
                size = ((roff + 0x400) // 0x400) * 0x400

        return {
            "name": pname,
            "base": base_addr,
            "size": max(0x10, size),
            "group": group,
            "category": _infer_category(pname, group),
            "bus": group or "SVD",
            "description": " ".join(desc.split())[:160],
            "registers": registers,
        }

    for el in periph_els:
        derived = el.attrib.get("derivedFrom")
        if derived:
            pending_derived.append((el, derived))
        else:
            rec = _extract_periph(el)
            if rec["name"]:
                parsed_by_name[rec["name"]] = rec

    # Resolve derivedFrom in up to 3 passes (handles chained inheritance)
    for _ in range(3):
        still: list[tuple[ET.Element, str]] = []
        for el, parent_name in pending_derived:
            parent = parsed_by_name.get(parent_name)
            if parent is not None:
                rec = _extract_periph(el, parent=parent)
                if rec["name"]:
                    parsed_by_name[rec["name"]] = rec
            else:
                still.append((el, parent_name))
        pending_derived = still
        if not pending_derived:
            break

    # Fall back for any unresolved derivedFrom
    for el, _ in pending_derived:
        rec = _extract_periph(el)
        if rec["name"]:
            parsed_by_name[rec["name"]] = rec

    peripherals = sorted(parsed_by_name.values(), key=lambda x: x["base"])
    return {
        "source": str(p),
        "device_name": device_name,
        "cpu_name": cpu_name,
        "peripheral_count": len(peripherals),
        "peripherals": peripherals,
    }


def _build_builtin_catalog(profile_key: str) -> dict[str, Any]:
    prof = BUILTIN_MCU_PROFILES[profile_key]
    peripherals: list[dict[str, Any]] = []
    for pname, base, size, cat, bus, tmpl_key in prof["peripherals"]:
        regs: dict[int, dict[str, Any]] = {}
        for roff, (rname, flds) in _REG_TEMPLATES.get(tmpl_key, {}).items():
            regs[roff] = {
                "name": rname,
                "offset": roff,
                "size_bits": 32,
                "description": "",
                "fields": [{"name": fn, "bits": br, "description": fd} for fn, br, fd in flds],
            }
        peripherals.append(
            {
                "name": pname,
                "base": base,
                "size": size,
                "group": bus,
                "category": cat,
                "bus": bus,
                "description": f"{prof['family']} {pname}",
                "registers": regs,
            }
        )
    peripherals.sort(key=lambda x: x["base"])
    return {
        "source": f"builtin:{profile_key}",
        "device_name": prof["family"],
        "cpu_name": prof["arch"],
        "default_flash_base": prof["default_flash_base"],
        "peripheral_count": len(peripherals),
        "peripherals": peripherals,
    }


def _select_mcu_profile(
    image: bytes,
    requested_mcu: str,
    cortex_m: dict[str, Any],
    esp_idf: dict[str, Any],
) -> tuple[str, str]:
    req = requested_mcu.lower().strip()
    if req != "auto":
        if req not in BUILTIN_MCU_PROFILES:
            raise ValueError(
                f"Unsupported MCU profile {requested_mcu!r}. Choose one of: {', '.join(SUPPORTED_MCU_PROFILES)}"
            )
        return req, "explicit_user_selection"

    # 1. ESP-IDF header is authoritative
    if esp_idf.get("app_header", {}).get("detected"):
        chip = str(esp_idf["app_header"].get("chip_name", "")).upper()
        if chip == "ESP32":
            return "esp32", "esp_idf_header_chip_id"
        return "esp32s3", f"esp_idf_header_chip_id({chip})"

    # 2. Explicit banner / SDK string markers
    blob_u = image[: min(len(image), 2 * 1024 * 1024)].upper()
    marker_rules: list[tuple[str, bytes]] = [
        ("stm32h7", b"STM32H7"),
        ("stm32g4", b"STM32G4"),
        ("stm32f4", b"STM32F4"),
        ("stm32f1", b"STM32F1"),
        ("mspm0", b"MSPM0"),
        ("esp32s3", b"ESP32-S3"),
        ("esp32s3", b"ESP32-C3"),
        ("esp32s3", b"ESP32-C6"),
        ("esp32", b"ESP32"),
    ]
    for prof_key, marker in marker_rules:
        if marker in blob_u:
            return prof_key, f"firmware_marker({marker.decode('ascii')})"

    # 3. Discriminating MMIO literal voting across candidate profiles
    words: set[int] = set()
    limit = min(len(image) - 3, 1024 * 1024)
    for off in range(0, limit, 4):
        w = struct.unpack_from("<I", image, off)[0]
        if (w & 0x3) == 0 and (0x3FF00000 <= w <= 0x60100000):
            words.add(w)

    # Strong family-unique discriminator bases
    if any(0x58020000 <= w < 0x58025000 or 0x52002000 <= w < 0x52002400 for w in words):
        return "stm32h7", "mmio_discriminator(0x5802xxxx/0x52002xxx)"
    if any(0x48000000 <= w < 0x48001C00 for w in words):
        return "stm32g4", "mmio_discriminator(0x4800xxxx_GPIO)"
    if any(0x400AF000 <= w < 0x400B1000 or 0x40428000 <= w < 0x4042C000 or 0x40108000 <= w < 0x4010A000 for w in words):
        return "mspm0", "mmio_discriminator(MSPM0_SYSCTL/IOMUX/UART0)"
    if any(0x60000000 <= w < 0x600D0000 for w in words) and not cortex_m.get("detected"):
        return "esp32s3", "mmio_discriminator(0x600xxxxx_ESP32S3)"
    if any(0x3FF40000 <= w < 0x3FF70000 for w in words) and not cortex_m.get("detected"):
        return "esp32", "mmio_discriminator(0x3FF4xxxx_ESP32)"
    if any(0x40023800 <= w < 0x40024000 or 0x40011000 <= w < 0x40011400 for w in words):
        return "stm32f4", "mmio_discriminator(STM32F4_RCC/USART1)"
    if any(0x40021000 <= w < 0x40021400 or 0x40013800 <= w < 0x40013C00 or 0x40010800 <= w < 0x40010C00 for w in words):
        return "stm32f1", "mmio_discriminator(STM32F1_RCC/USART1/GPIOA)"

    return "stm32f4", "default_cortex_m_fallback"


def _load_firmware_segments(
    path: Path,
    base_address: int | None,
) -> tuple[bytes, str, int | None, list[tuple[int, bytes]], dict[str, Any]]:
    """Decode firmware container (.hex/.srec/.uf2/.elf/.bin) into image + (vaddr, bytes) segments."""
    raw = path.read_bytes()
    ext = path.suffix.lower()
    container = "raw_bin"
    load_base = base_address
    extra: dict[str, Any] = {}

    if len(raw) >= 52 and raw[:4] == b"\x7fELF":
        elf = parse_elf(raw)
        if elf.get("valid"):
            container = elf["format"].lower()
            segs: list[tuple[int, bytes]] = []
            for sec in elf.get("sections", []):
                perms = str(sec.get("permissions", ""))
                sz = int(sec.get("size", 0) or 0)
                off = int(sec.get("offset", 0) or 0)
                vaddr = int(str(sec.get("address", "0x0")), 16)
                if "A" in perms and sz > 0 and off + sz <= len(raw):
                    segs.append((vaddr, raw[off : off + sz]))
            if segs:
                segs.sort(key=lambda x: x[0])
                load_base = load_base if load_base is not None else segs[0][0]
                return raw, container, load_base, segs, {"elf_machine": elf.get("machine")}

    if ext == ".hex" or raw.lstrip().startswith(b":"):
        image, hex_base = decode_intel_hex(raw.decode("ascii", errors="ignore"))
        if image:
            container = "intel_hex"
            load_base = load_base if load_base is not None else hex_base
            return image, container, load_base, [(load_base, image)], extra
    elif ext in (".srec", ".s19", ".s28", ".s37", ".mot") or raw.lstrip()[:2] in (b"S0", b"S1", b"S2", b"S3"):
        image, srec_base = decode_srec(raw.decode("ascii", errors="ignore"))
        if image:
            container = "srec"
            load_base = load_base if load_base is not None else srec_base
            return image, container, load_base, [(load_base, image)], extra
    elif len(raw) >= 512 and raw[:8] == b"UF2\nWQ]\x9e":
        image, uf2_base, uf2_meta = decode_uf2(raw)
        if image:
            container = "uf2"
            load_base = load_base if load_base is not None else uf2_base
            extra["uf2"] = uf2_meta
            return image, container, load_base, [(load_base, image)], extra

    return raw, container, load_base, [(load_base or 0, raw)], extra


def _resolve_address(addr: int, peripherals: list[dict[str, Any]]) -> tuple[dict[str, Any], int] | None:
    """Resolve a 32-bit MMIO address into (peripheral_dict, register_offset) or None."""
    for p in peripherals:
        base = p["base"]
        if base <= addr < base + p["size"]:
            return p, addr - base
    return None


def _is_thumb2_32bit(hw1: int) -> bool:
    top5 = hw1 >> 11
    return top5 in (0x1D, 0x1E, 0x1F)


def _decode_thumb2_movw_movt(hw1: int, hw2: int) -> tuple[str, int, int] | None:
    """Decode Thumb-2 MOVW / MOVT immediate instruction -> (kind, Rd, imm16)."""
    if (hw2 & 0x8000) != 0:
        return None
    op = hw1 & 0xFBF0
    if op not in (0xF240, 0xF2C0):
        return None
    imm4 = hw1 & 0x000F
    i_bit = (hw1 >> 10) & 0x1
    imm3 = (hw2 >> 12) & 0x7
    rd = (hw2 >> 8) & 0xF
    imm8 = hw2 & 0xFF
    if rd in (13, 15):  # SP / PC not valid targets
        return None
    imm16 = (imm4 << 12) | (i_bit << 11) | (imm3 << 8) | imm8
    return ("MOVW" if op == 0xF240 else "MOVT", rd, imm16)


def _scan_nearby_thumb_reg_accesses(
    seg: bytes,
    start_off: int,
    base_reg: int,
    *,
    max_insns: int = 12,
) -> list[tuple[int, str, int]]:
    """Scan instructions following a base-pointer load for `LDR`/`STR [base_reg, #imm]` accesses."""
    accesses: list[tuple[int, str, int]] = []
    pos = start_off
    end = min(len(seg), start_off + max_insns * 4)
    count = 0
    while pos + 2 <= end and count < max_insns:
        hw1 = struct.unpack_from("<H", seg, pos)[0]
        if _is_thumb2_32bit(hw1) and pos + 4 <= len(seg):
            hw2 = struct.unpack_from("<H", seg, pos + 2)[0]
            # Thumb-2 STR.W / LDR.W [Rn, #imm12] (word/halfword/byte)
            rn = hw1 & 0xF
            op12 = hw1 & 0xFFF0
            if rn == base_reg:
                if op12 in (0xF8C0, 0xF8A0, 0xF880):  # STR.W / STRH.W / STRB.W
                    accesses.append((pos, "write", hw2 & 0xFFF))
                elif op12 in (0xF8D0, 0xF8B0, 0xF890):  # LDR.W / LDRH.W / LDRB.W
                    accesses.append((pos, "read", hw2 & 0xFFF))
            # Stop if base_reg is overwritten by MOVW/MOVT/LDR.W
            rt = (hw2 >> 12) & 0xF
            if op12 in (0xF8D0, 0xF850) and rt == base_reg:
                break
            pos += 4
        else:
            # 16-bit Thumb STR/LDR [Rn, #imm5*4]: 0110 0 imm5 Rn Rt (STR) / 0110 1 imm5 Rn Rt (LDR)
            if (hw1 & 0xF800) == 0x6000:
                rn = (hw1 >> 3) & 0x7
                if rn == base_reg:
                    imm = ((hw1 >> 6) & 0x1F) * 4
                    accesses.append((pos, "write", imm))
            elif (hw1 & 0xF800) == 0x6800:
                rn = (hw1 >> 3) & 0x7
                rt = hw1 & 0x7
                if rn == base_reg:
                    imm = ((hw1 >> 6) & 0x1F) * 4
                    accesses.append((pos, "read", imm))
                if rt == base_reg:
                    break
            elif (hw1 & 0xF800) == 0x8000:  # STRH [Rn, #imm5*2]
                rn = (hw1 >> 3) & 0x7
                if rn == base_reg:
                    accesses.append((pos, "write", ((hw1 >> 6) & 0x1F) * 2))
            elif (hw1 & 0xF800) == 0x8800:  # LDRH [Rn, #imm5*2]
                rn = (hw1 >> 3) & 0x7
                rt = hw1 & 0x7
                if rn == base_reg:
                    accesses.append((pos, "read", ((hw1 >> 6) & 0x1F) * 2))
                if rt == base_reg:
                    break
            elif (hw1 & 0xFF87) == 0x4700 or (hw1 & 0xFF00) == 0xBD00:  # BX / POP {..., PC}
                break
            pos += 2
        count += 1
    return accesses


def _find_thumb_pc_ldr_xrefs(seg: bytes, seg_vaddr: int) -> dict[int, list[tuple[int, int, int]]]:
    """Map literal-pool target offset -> list of (insn_off, next_insn_off, Rt) for Thumb PC-relative loads."""
    xrefs: dict[int, list[tuple[int, int, int]]] = {}
    n = len(seg)
    pos = 0
    while pos + 2 <= n:
        hw1 = struct.unpack_from("<H", seg, pos)[0]
        if _is_thumb2_32bit(hw1) and pos + 4 <= n:
            hw2 = struct.unpack_from("<H", seg, pos + 2)[0]
            # Thumb-2 LDR.W Rt, [PC, #+/-imm12]: 0xF8DF (add) / 0xF85F (sub)
            if hw1 in (0xF8DF, 0xF85F):
                rt = (hw2 >> 12) & 0xF
                imm12 = hw2 & 0xFFF
                pc_aligned = ((seg_vaddr + pos + 4) & ~3) - seg_vaddr
                target = pc_aligned + imm12 if hw1 == 0xF8DF else pc_aligned - imm12
                if 0 <= target <= n - 4 and (target & 3) == 0:
                    xrefs.setdefault(target, []).append((pos, pos + 4, rt))
            pos += 4
        else:
            # 16-bit Thumb LDR Rt, [PC, #imm8*4]: 0100 1 Rt imm8 (0x4800..0x4FFF)
            if (hw1 & 0xF800) == 0x4800:
                rt = (hw1 >> 8) & 0x7
                imm8 = hw1 & 0xFF
                pc_aligned = ((seg_vaddr + pos + 4) & ~3) - seg_vaddr
                target = pc_aligned + imm8 * 4
                if 0 <= target <= n - 4:
                    xrefs.setdefault(target, []).append((pos, pos + 2, rt))
            pos += 2
    return xrefs


def _scan_thumb2_movw_movt_pairs(
    seg: bytes,
    seg_vaddr: int,
    peripherals: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Scan Thumb-2 code for `MOVW Rd, #lo` + `MOVT Rd, #hi` pairs synthesizing MMIO addresses."""
    hits: list[dict[str, Any]] = []
    # Track recent MOVW/MOVT per register: {rd: (kind, imm16, insn_off, next_off)}
    pending: dict[int, tuple[str, int, int, int]] = {}
    n = len(seg)
    pos = 0
    while pos + 2 <= n:
        hw1 = struct.unpack_from("<H", seg, pos)[0]
        if _is_thumb2_32bit(hw1) and pos + 4 <= n:
            hw2 = struct.unpack_from("<H", seg, pos + 2)[0]
            decoded = _decode_thumb2_movw_movt(hw1, hw2)
            if decoded is not None:
                kind, rd, imm16 = decoded
                prev = pending.get(rd)
                if prev is not None and prev[0] != kind and (pos - prev[2]) <= 24:
                    lo = prev[1] if prev[0] == "MOVW" else imm16
                    hi = imm16 if kind == "MOVT" else prev[1]
                    addr = (hi << 16) | lo
                    resolved = _resolve_address(addr, peripherals)
                    if resolved is not None:
                        periph, reg_off = resolved
                        accesses = _scan_nearby_thumb_reg_accesses(seg, pos + 4, rd)
                        hits.append(
                            {
                                "address": addr,
                                "peripheral": periph,
                                "reg_offset": reg_off,
                                "source": "thumb2_movw_movt",
                                "code_vaddr": seg_vaddr + prev[2],
                                "literal_vaddr": None,
                                "register_used": f"r{rd}",
                                "nearby_accesses": [
                                    {"code_vaddr": seg_vaddr + ao, "op": op, "offset": reg_off + disp}
                                    for ao, op, disp in accesses
                                ],
                            }
                        )
                    pending.pop(rd, None)
                else:
                    pending[rd] = (kind, imm16, pos, pos + 4)
            pos += 4
        else:
            # Clear pending if branch/return boundary crossed
            if (hw1 & 0xFF00) == 0xBD00 or (hw1 & 0xFF87) == 0x4700:
                pending.clear()
            pos += 2
    return hits


def _infer_driver_clusters(raw_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cluster nearby MMIO references into inferred functional driver / init regions."""
    dated = sorted(
        [ev for ev in raw_events if ev.get("cluster_addr") is not None],
        key=lambda e: int(e["cluster_addr"]),
    )
    if not dated:
        return []

    clusters: list[dict[str, Any]] = []
    cur_start = int(dated[0]["cluster_addr"])
    cur_end = cur_start
    cur_periphs: dict[str, set[str]] = {}
    cur_cats: set[str] = set()

    def _flush() -> None:
        if not cur_periphs:
            return
        pnames = sorted(cur_periphs.keys())
        # Infer readable subsystem purpose from touched categories
        roles: list[str] = []
        if "uart" in cur_cats:
            roles.append("uart_serial")
        if "can" in cur_cats:
            roles.append("can_bus")
        if "spi" in cur_cats:
            roles.append("spi_bus")
        if "i2c" in cur_cats:
            roles.append("i2c_bus")
        if "ethernet" in cur_cats:
            roles.append("ethernet_mac")
        if "usb" in cur_cats:
            roles.append("usb_stack")
        if "dma" in cur_cats:
            roles.append("dma_engine")
        if "flash" in cur_cats:
            roles.append("flash_storage")
        if "watchdog" in cur_cats:
            roles.append("watchdog_guard")
        if "crypto" in cur_cats:
            roles.append("hw_crypto")
        if "timer" in cur_cats and not roles:
            roles.append("timer_pwm")
        if "clock" in cur_cats and "gpio" in cur_cats:
            roles.insert(0, "board_clock_gpio_init")
        elif not roles:
            roles.append("system_control")

        clusters.append(
            {
                "region_start": hex(cur_start),
                "region_end": hex(cur_end),
                "inferred_role": "+".join(roles[:3]),
                "peripherals": pnames,
                "registers": {k: sorted(v)[:8] for k, v in sorted(cur_periphs.items()) if v},
            }
        )

    for ev in dated:
        addr = int(ev["cluster_addr"])
        if addr - cur_end > 0x200:
            _flush()
            cur_start = addr
            cur_end = addr
            cur_periphs = {}
            cur_cats = set()
        else:
            cur_end = addr
        pname = str(ev["peripheral_name"])
        cur_periphs.setdefault(pname, set())
        if ev.get("register_name"):
            cur_periphs[pname].add(str(ev["register_name"]))
        cur_cats.add(str(ev["category"]))
    _flush()
    return clusters[:30]


def analyze_firmware_mmio(
    path: str | Path,
    *,
    mcu: str = "auto",
    svd_path: str | Path | None = None,
    base_address: int | None = None,
    export_mcu_hints_path: str | Path | None = None,
) -> dict[str, Any]:
    """Cross-reference stripped MCU firmware MMIO accesses against built-in MCU maps or CMSIS-SVD XML."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Firmware not found: {p}")

    raw_bytes = p.read_bytes()
    image, container_format, load_base, segments, extra_meta = _load_firmware_segments(p, base_address)
    cortex_m = detect_cortex_m_vector_table(image, base_address=load_base)
    esp_idf = detect_esp_idf_image(image)
    rtos_mw = detect_rtos_and_middleware(image)

    svd_meta: dict[str, Any] | None = None
    if svd_path is not None:
        catalog = parse_cmsis_svd(svd_path)
        profile_key = f"svd:{catalog['device_name']}"
        profile_reason = "user_supplied_cmsis_svd"
        svd_meta = {
            "path": catalog["source"],
            "device_name": catalog["device_name"],
            "cpu_name": catalog["cpu_name"],
            "peripheral_count": catalog["peripheral_count"],
        }
        is_arm_thumb = "CM" in catalog["cpu_name"].upper() or "CORTEX" in catalog["cpu_name"].upper() or cortex_m.get("detected", False)
    else:
        profile_key, profile_reason = _select_mcu_profile(image, mcu, cortex_m, esp_idf)
        catalog = _build_builtin_catalog(profile_key)
        is_arm_thumb = not profile_key.startswith("esp32")

    # Resolve effective load base for raw images
    effective_base = load_base
    if effective_base is None:
        if cortex_m.get("detected"):
            effective_base = int(str(cortex_m["estimated_flash_base"]), 16)
        else:
            effective_base = int(catalog.get("default_flash_base", 0))
        if len(segments) == 1 and segments[0][0] == 0:
            segments = [(effective_base, segments[0][1])]

    peripherals = catalog["peripherals"]

    # Accumulators per touched peripheral
    touched: dict[str, dict[str, Any]] = {}
    cluster_events: list[dict[str, Any]] = []
    literal_hit_count = 0
    movw_movt_hit_count = 0

    def _record_touch(
        periph: dict[str, Any],
        reg_off: int,
        *,
        source: str,
        addr: int,
        code_vaddr: int | None,
        literal_vaddr: int | None,
        access_op: str = "ref",
    ) -> None:
        pname = periph["name"]
        rec = touched.setdefault(
            pname,
            {
                "name": pname,
                "base_address": hex(periph["base"]),
                "category": periph["category"],
                "bus": periph["bus"],
                "description": periph.get("description", ""),
                "reference_count": 0,
                "sources": set(),
                "code_xrefs": set(),
                "literal_addresses": set(),
                "registers": {},
            },
        )
        rec["reference_count"] += 1
        rec["sources"].add(source)
        if code_vaddr is not None:
            rec["code_xrefs"].add(hex(code_vaddr))
        if literal_vaddr is not None:
            rec["literal_addresses"].add(hex(literal_vaddr))

        reg_info = periph["registers"].get(reg_off)
        if reg_info is not None:
            rname = reg_info["name"]
            r_entry = rec["registers"].setdefault(
                rname,
                {
                    "name": rname,
                    "offset": hex(reg_off),
                    "address": hex(periph["base"] + reg_off),
                    "ops": set(),
                    "hit_count": 0,
                    "fields": reg_info.get("fields", [])[:8],
                },
            )
            r_entry["ops"].add(access_op)
            r_entry["hit_count"] += 1
            cluster_reg = rname
        elif reg_off != 0:
            rname = f"OFF_{hex(reg_off)}"
            r_entry = rec["registers"].setdefault(
                rname,
                {
                    "name": rname,
                    "offset": hex(reg_off),
                    "address": hex(periph["base"] + reg_off),
                    "ops": set(),
                    "hit_count": 0,
                    "fields": [],
                },
            )
            r_entry["ops"].add(access_op)
            r_entry["hit_count"] += 1
            cluster_reg = rname
        else:
            cluster_reg = ""

        cluster_events.append(
            {
                "cluster_addr": code_vaddr if code_vaddr is not None else literal_vaddr,
                "peripheral_name": pname,
                "category": periph["category"],
                "register_name": cluster_reg,
            }
        )

    for seg_vaddr, seg_bytes in segments:
        capped = seg_bytes[: min(len(seg_bytes), 2 * 1024 * 1024)]
        pc_xrefs = _find_thumb_pc_ldr_xrefs(capped, seg_vaddr) if is_arm_thumb else {}

        # 1. Literal pool 32-bit aligned constants
        for off in range(0, len(capped) - 3, 4):
            val = struct.unpack_from("<I", capped, off)[0]
            if (val & 0x3) != 0:
                continue
            resolved = _resolve_address(val, peripherals)
            if resolved is None:
                continue
            periph, reg_off = resolved
            # Reject accidental noise in vector table area (first 64 bytes of flash)
            if off < 64 and cortex_m.get("detected") and seg_vaddr == effective_base:
                continue
            literal_hit_count += 1
            lit_va = seg_vaddr + off
            refs = pc_xrefs.get(off, [])
            if refs:
                for insn_off, next_off, rt in refs[:6]:
                    _record_touch(
                        periph,
                        reg_off,
                        source="thumb_ldr_literal",
                        addr=val,
                        code_vaddr=seg_vaddr + insn_off,
                        literal_vaddr=lit_va,
                    )
                    for acc_off, op, disp in _scan_nearby_thumb_reg_accesses(capped, next_off, rt):
                        total_off = reg_off + disp
                        if total_off < periph["size"]:
                            _record_touch(
                                periph,
                                total_off,
                                source="thumb_reg_offset",
                                addr=periph["base"] + total_off,
                                code_vaddr=seg_vaddr + acc_off,
                                literal_vaddr=lit_va,
                                access_op=op,
                            )
            else:
                _record_touch(
                    periph,
                    reg_off,
                    source="literal_pool_u32",
                    addr=val,
                    code_vaddr=None,
                    literal_vaddr=lit_va,
                )

        # 2. Thumb-2 MOVW/MOVT immediate pairs (ARM Cortex-M only)
        if is_arm_thumb:
            for mhit in _scan_thumb2_movw_movt_pairs(capped, seg_vaddr, peripherals):
                movw_movt_hit_count += 1
                periph = mhit["peripheral"]
                reg_off = mhit["reg_offset"]
                _record_touch(
                    periph,
                    reg_off,
                    source="thumb2_movw_movt",
                    addr=mhit["address"],
                    code_vaddr=mhit["code_vaddr"],
                    literal_vaddr=None,
                )
                for acc in mhit["nearby_accesses"]:
                    if acc["offset"] < periph["size"]:
                        _record_touch(
                            periph,
                            acc["offset"],
                            source="thumb2_movw_movt_reg",
                            addr=periph["base"] + acc["offset"],
                            code_vaddr=acc["code_vaddr"],
                            literal_vaddr=None,
                            access_op=acc["op"],
                        )

    # Finalize sorted JSON-serializable peripheral records
    periph_list: list[dict[str, Any]] = []
    by_category: dict[str, list[str]] = {}
    total_regs_resolved = 0

    for pname in sorted(touched.keys(), key=lambda n: (-touched[n]["reference_count"], n)):
        rec = touched[pname]
        regs_out: list[dict[str, Any]] = []
        for r in sorted(rec["registers"].values(), key=lambda x: int(x["offset"], 16)):
            regs_out.append(
                {
                    "name": r["name"],
                    "offset": r["offset"],
                    "address": r["address"],
                    "ops": sorted(r["ops"]),
                    "hit_count": r["hit_count"],
                    "fields": r["fields"],
                }
            )
        total_regs_resolved += len(regs_out)
        by_category.setdefault(rec["category"], []).append(pname)
        periph_list.append(
            {
                "name": pname,
                "base_address": rec["base_address"],
                "category": rec["category"],
                "bus": rec["bus"],
                "description": rec["description"],
                "reference_count": rec["reference_count"],
                "sources": sorted(rec["sources"]),
                "code_xrefs": sorted(rec["code_xrefs"])[:16],
                "literal_addresses": sorted(rec["literal_addresses"])[:12],
                "registers": regs_out[:24],
            }
        )

    driver_clusters = _infer_driver_clusters(cluster_events)
    inferred_arch = catalog["cpu_name"]
    if cortex_m.get("detected"):
        inferred_arch = "ARM Cortex-M (Thumb)"
    elif esp_idf.get("app_header", {}).get("detected"):
        inferred_arch = f"Espressif {esp_idf['app_header']['chip_name']}"

    result: dict[str, Any] = {
        "target": str(p),
        "container_format": container_format,
        "hashes": compute_hashes(raw_bytes),
        "load_base": hex(effective_base),
        "inferred_architecture": inferred_arch,
        "mcu_profile": profile_key,
        "profile_device": catalog["device_name"],
        "profile_selection_reason": profile_reason,
        "svd": svd_meta,
        "scan_stats": {
            "literal_pool_hits": literal_hit_count,
            "thumb2_movw_movt_hits": movw_movt_hit_count,
            "peripherals_touched": len(periph_list),
            "registers_resolved": total_regs_resolved,
            "driver_clusters": len(driver_clusters),
        },
        "peripherals_by_category": {k: sorted(v) for k, v in sorted(by_category.items())},
        "peripherals": periph_list,
        "driver_clusters": driver_clusters,
        "cortex_m_vector_table": cortex_m,
        "esp_idf": esp_idf,
        "rtos_middleware": rtos_mw,
        **extra_meta,
    }

    if export_mcu_hints_path is not None:
        out_p = Path(export_mcu_hints_path).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        mcu_hints_payload = {
            "schema": "agent-re-flow/mcu-hints/v1",
            "schema_revision": "1.1",
            "compatible_with": ["agent-mcu-flow", "agent-eda-flow"],
            "source_firmware": p.name,
            "sha256": result["hashes"]["sha256"],
            "inferred_architecture": inferred_arch,
            "flash_base": result["load_base"],
            "cortex_m_vector_table": cortex_m,
            "esp_idf": esp_idf,
            "rtos_middleware": rtos_mw,
            "mmio_peripheral_hints": scan_mmio_literal_hints(image),
            "mmio_cross_reference": {
                "mcu_profile": profile_key,
                "profile_device": catalog["device_name"],
                "svd": svd_meta,
                "peripherals_by_category": result["peripherals_by_category"],
                "peripherals": periph_list,
                "driver_clusters": driver_clusters,
            },
        }
        out_p.write_text(json.dumps(mcu_hints_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        result["exported_mcu_hints"] = str(out_p)

    return result
