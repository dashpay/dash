/*
 * Copyright Supranational LLC
 * Licensed under the Apache License, Version 2.0, see LICENSE for details.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * BLS24-509, one translation unit, as server.c is for BLS12-381.
 */

/* The C arithmetic of this unit is on 64-bit limbs, see vect.h. */
#ifdef __SIZEOF_INT128__
# define __BLST_LIMB64__
#endif

#include "fp24_tower.c"
#include "e24.c"
#include "pairing24.c"
#include "mult24.c"
#include "map_to_g1_24.c"
#include "exports24.c"
