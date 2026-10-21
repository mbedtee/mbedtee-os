# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>

platform-vexpress_ca5-cflags-y +=

platform-vexpress_ca5-$(CONFIG_VEXPRESS_CA5) += cpu-power.o
