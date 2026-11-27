# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>

drivers-mtd-$(CONFIG_MTD) += mtd.o
drivers-mtd-$(CONFIG_MTD_SPI_NOR) += spi-nor.o sfdp.o
