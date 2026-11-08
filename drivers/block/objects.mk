# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>

drivers-block-$(CONFIG_BLK) += block.o
drivers-block-$(CONFIG_BLK_CRYPTO) += blk_crypto.o
