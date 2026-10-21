# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>

platform-vexpress_ca15-cflags-y +=

platform-vexpress_ca15-$(CONFIG_VEXPRESS_CA15) += cpu-power.o
