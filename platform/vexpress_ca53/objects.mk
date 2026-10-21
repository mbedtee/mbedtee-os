# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>

platform-vexpress_ca53-cflags-y +=

platform-vexpress_ca53-$(CONFIG_VEXPRESS_CA53) += cpu-power.o
