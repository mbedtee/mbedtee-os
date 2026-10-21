# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2022 Xing Loong <xing.xl.loong@gmail.com>

platform-qemu_sifive_u_riscv64-cflags-y +=

platform-qemu_sifive_u_riscv64-$(CONFIG_QEMU_SIFIVE_U_RISCV64) += cpu-power.o
