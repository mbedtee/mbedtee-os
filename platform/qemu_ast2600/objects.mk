# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>

platform-qemu_ast2600-cflags-y +=

platform-qemu_ast2600-$(CONFIG_QEMU_AST2600) += cpu-power.o
