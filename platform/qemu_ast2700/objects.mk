# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>

platform-qemu_ast2700-cflags-y +=

platform-qemu_ast2700-$(CONFIG_QEMU_AST2700) += cpu-power.o
