# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>

drivers-spi-$(CONFIG_SPI) += spi.o
drivers-spi-$(CONFIG_SPI_SIFIVE) += spi_sifive.o
drivers-spi-$(CONFIG_SPI_ASPEED) += spi_aspeed.o
drivers-spi-$(CONFIG_SPI_XLNX_QSPI) += spi_xlnx_qspi.o
