# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>

platform-qemu_andes_ae350_riscv32-cflags-y +=

platform-qemu_andes_ae350_riscv32-$(CONFIG_QEMU_ANDES_AE350_RISCV32) += cpu-power.o
