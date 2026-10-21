# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>

platform-qemu_imx7d-cflags-y +=

platform-qemu_imx7d-$(CONFIG_QEMU_IMX7D) += cpu-power.o
