# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>

drivers-rng-$(CONFIG_RNG) += rng.o
drivers-rng-$(CONFIG_PRNG) += prng.o
drivers-rng-$(CONFIG_RNG_VIRTIO) += rng_virtio.o
