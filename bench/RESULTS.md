# Results

Measured on January 1, 2027, 7:32 to 7:36 PM PST, at commit 7c9fe80 ([what changed since](#since-then-ghash-and-the-switch)), in an
x86-64 Linux container with 20 processors. 11 rounds, each program once per round, in an order drawn anew for each round. Nanoseconds per
operation: the median, and the minimum in brackets.

**The host wasn't quiet.** Nothing else ran in the container, but outside it browsers without a window, a photo indexer and a file indexer
did, and macOS held the processor at 86 percent of its speed (`CPU_Speed_Limit`) before the run and 84 after it. One round of new_cargo was
disturbed so much that a few of its workloads took up to 4.1 times as long as in its fastest. So the comparisons within rounds say more
than the times do: see [Round by round](#round-by-round).

Every program printed the same checksum of its results for a workload ("same").

| Column | What it is |
|---|---|
| crates | sha2 0.10.9, hmac 0.12.1, hkdf 0.12.4, blake2 0.10.6, aes-gcm 0.11.1, base64 0.23.1, ring 0.17.14, built by rustc 1.96.1 |
| new_cargo | this library, built by rustc 1.96.1: the twin of the proved code, but for AES-256-GCM and the encoding of base64, which use the processor's instructions and are tested, not proved |
| new_rattle | this library, the proved code, built by Rattle 3237c1496 with `o3`. That build itself skips the proofs |
| old_cargo | this library before the proofs, with C and AES instructions for AES-GCM |
| rattlebell | rattlebell/fundamentals bc097fd: sha2, hmac, hkdf, aead, base64, rsa. Our proved AES-GCM comes from its aead, and its key stream is changed |
| safdafang | safdafang/rattle-crypto c3fed3c |
| mikekelly | mikekelly/rattle-sha2 70a0029 |
| papaonlegs | papaonlegs/rattle-crypto afa8c52 |

The rivals were built by Rattle with `o3`, like new_rattle. A dash means that the rival lacks the function, or that the program
doesn't measure it.

| ns per operation, median (minimum) | crates | new_cargo | new_rattle | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs | results |
|---|---|---|---|---|---|---|---|---|---|
| sha256_1mib | 4,265,331 (4,150,868) | 3,954,595 (3,858,025) | 3,120,979 (3,007,138) | 4,083,695 (3,998,451) | 4,360,423 (4,079,706) | 3,931,749 (3,757,796) | 4,687,517 (4,417,817) | 3,421,314 (3,270,823) | same |
| hmac_sha256_short | 1,333 (1,312) | 1,253 (1,213) | 992 (963) | 1,292 (1,248) | 1,658 (1,572) | 1,238 (1,176) | - | 1,332 (1,294) | same |
| hkdf_sha256_derive | 2,176 (2,105) | 2,082 (2,011) | 1,652 (1,602) | 2,152 (2,071) | 2,744 (2,666) | 2,018 (1,978) | - | - | same |
| blake2s_4_short | 116 (112) | 104 (100) | 120 (117) | 119 (117) | - | - | - | - | same |
| aes256gcm_seal_64kib | 30,724 (29,847) | 22,701 (21,086) | 318,739 (302,883) | 22,772 (21,865) | 720,456 (696,082) | - | - | - | same |
| aes256gcm_open_64kib | 31,591 (29,930) | 22,178 (21,227) | 321,109 (305,685) | 23,086 (22,311) | 720,954 (699,046) | - | - | - | same |
| aes256gcm_seal_256b | 296 (284) | 211 (202) | 2,261 (2,126) | 212 (207) | 3,764 (3,649) | - | - | - | same |
| aes256gcm_open_256b | 294 (278) | 213 (206) | 2,311 (2,166) | 236 (224) | 3,820 (3,681) | - | - | - | same |
| base64_encode_1mib | 580,646 (550,754) | 205,611 (194,744) | 282,733 (268,859) | 1,875,441 (1,737,915) | 1,825,950 (1,773,572) | - | - | 590,650 (576,018) | same |
| base64_decode_1mib | 617,705 (569,006) | 747,709 (690,474) | 513,307 (469,748) | 816,106 (758,690) | 7,951,563 (7,760,054) | - | - | - | same |
| base64url_round_trip_32b | 146 (141) | 163 (158) | 132 (128) | 214 (201) | 252 (245) | - | - | - | same |
| rs256_verify_2048 | 18,837 (18,372) | 43,427 (41,519) | 35,684 (34,596) | 44,414 (42,062) | 44,006 (41,706) | - | - | - | same |
| rs256_verify_4096 | 68,684 (65,969) | 162,829 (157,853) | 139,227 (131,893) | 163,322 (159,277) | 191,237 (181,641) | - | - | - | same |

## Round by round

The time of this library over that of the other program in the same round, as the median of the 11 rounds: below 1 it is faster. In brackets
are the rounds in which it was faster. We call it faster only if that is 10 or 11 of 11.

| new_rattle, against | crates | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs |
|---|---|---|---|---|---|---|
| sha256_1mib | 0.73 (11) | 0.76 (11) | 0.73 (11) | 0.81 (10) | 0.68 (11) | 0.91 (10) |
| hmac_sha256_short | 0.74 (11) | 0.76 (11) | 0.61 (11) | 0.83 (11) | - | 0.74 (11) |
| hkdf_sha256_derive | 0.75 (11) | 0.76 (11) | 0.59 (11) | 0.80 (11) | - | - |
| blake2s_4_short | 1.03 (3) | 1.00 (5) | - | - | - | - |
| aes256gcm_seal_64kib | 10.3 (0) | 14.2 (0) | 0.43 (11) | - | - | - |
| aes256gcm_open_64kib | 10.2 (0) | 14.1 (0) | 0.45 (11) | - | - | - |
| aes256gcm_seal_256b | 7.58 (0) | 10.3 (0) | 0.58 (11) | - | - | - |
| aes256gcm_open_256b | 7.78 (0) | 9.57 (0) | 0.59 (11) | - | - | - |
| base64_encode_1mib | 0.48 (11) | 0.15 (11) | 0.15 (11) | - | - | 0.47 (11) |
| base64_decode_1mib | 0.83 (11) | 0.62 (11) | 0.06 (11) | - | - | - |
| base64url_round_trip_32b | 0.90 (10) | 0.62 (11) | 0.52 (11) | - | - | - |
| rs256_verify_2048 | 1.89 (0) | 0.81 (11) | 0.83 (11) | - | - | - |
| rs256_verify_4096 | 1.97 (0) | 0.84 (11) | 0.73 (11) | - | - | - |

| new_cargo, against | crates | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs |
|---|---|---|---|---|---|---|
| sha256_1mib | 0.92 (11) | 0.97 (10) | 0.93 (11) | 1.02 (2) | 0.84 (11) | 1.15 (0) |
| hmac_sha256_short | 0.94 (10) | 0.97 (9) | 0.77 (11) | 1.05 (3) | - | 0.95 (10) |
| hkdf_sha256_derive | 0.96 (10) | 0.97 (10) | 0.75 (10) | 1.02 (3) | - | - |
| blake2s_4_short | 0.89 (10) | 0.86 (10) | - | - | - | - |
| aes256gcm_seal_64kib | 0.75 (10) | 0.99 (7) | 0.03 (11) | - | - | - |
| aes256gcm_open_64kib | 0.71 (11) | 0.96 (8) | 0.03 (11) | - | - | - |
| aes256gcm_seal_256b | 0.72 (9) | 1.00 (5) | 0.06 (11) | - | - | - |
| aes256gcm_open_256b | 0.72 (9) | 0.91 (9) | 0.06 (11) | - | - | - |
| base64_encode_1mib | 0.36 (11) | 0.11 (11) | 0.11 (11) | - | - | 0.35 (10) |
| base64_decode_1mib | 1.24 (0) | 0.92 (9) | 0.09 (11) | - | - | - |
| base64url_round_trip_32b | 1.13 (0) | 0.79 (10) | 0.66 (10) | - | - | - |
| rs256_verify_2048 | 2.31 (0) | 0.99 (7) | 0.99 (6) | - | - | - |
| rs256_verify_4096 | 2.40 (0) | 1.00 (5) | 0.87 (10) | - | - | - |

## Where it loses

- **AES-256-GCM, built by Rattle.** The proved code uses no AES instructions: Rattle has no proofs for them yet. It took about 10 times as
  long as aes-gcm on 64 KiB and 8 times on 256 bytes, in every round. It makes its key stream sixteen blocks at a time on vectors, and takes
  43 to 59 percent of the time of the rattlebell code that it comes from.
- **AES-256-GCM, built by cargo, on a processor without AES, PCLMULQDQ and AVX.** There the twin of the proved code does the work, on plain words.
  It was last measured on the same day at 5:25 PM PST, at 785,397 ns to encrypt 64 KiB: 25 times as long as aes-gcm took on a processor
  with the instructions.
- **RS256**: about 2 times slower than ring, which has assembly, in every round.
- **base64, built by cargo**: the crate decodes 1 MiB faster, and a round trip of 32 bytes, in every round.
- **SHA-256, built by cargo**: papaonlegs is faster in every round.

## Where it wins

Built by Rattle, in at least 10 of 11 rounds:

- faster than the crates on SHA-256, HMAC, HKDF and all three workloads of base64. It encodes 1 MiB in about half of the crate's time.
- faster than every rival in Rattle on each workload that both have.

On BLAKE2s it is level with the crate.

Built by cargo, in at least 10 of 11 rounds:

- faster than the crates on AES-256-GCM with 64 KiB, by 25 to 29 percent, and on encoding 1 MiB of base64, in 36 percent of the crate's time.
- faster than them by 4 to 11 percent on SHA-256, HMAC, HKDF and BLAKE2s.

On AES-256-GCM with 256 bytes it took 0.72 of the crate's time, but won only 9 of 11 rounds, which is too few for us to claim.

## Since then: GHASH, and the switch

The tables above are of commit 7c9fe80. Two things changed after it, and each was measured by itself, in rounds of random order in the same
container. We have not measured everything again together: a game ran on the host when we tried, so we don't use
those numbers.

**The proved GHASH takes sixteen blocks to one reduction.** January 1, 2027, 7:37 PM PST, 11 rounds, processor at 84 percent, both built by
Rattle with `o3`. Nanoseconds, medians; the last column is the time now over the time before, and the rounds in which it is faster.

| AES-256-GCM | before | now | now / before (rounds of 11) |
|---|---|---|---|
| encrypt 64 KiB | 308,591 | 215,299 | 0.71 (11) |
| encrypt 4 KiB | 19,839 | 14,024 | 0.71 (11) |
| encrypt 1,000 bytes | 5,600 | 4,467 | 0.80 (11) |
| encrypt 256 bytes | 1,936 | 1,595 | 0.82 (11) |
| encrypt 64 bytes | 1,362 | 1,415 | 1.03 (3) |
| a new key | 2,635 | 3,534 | 1.34 (0) |
| a new key, and encrypt 256 bytes with it | 3,921 | 4,343 | 1.11 (1) |

A new key costs more, since it computes sixteen powers of the hash key. For messages of 256 bytes that pays off from the third one on.

Against aes-gcm, whose time wasn't taken in that run, 64 KiB now takes about 7 times as long instead of 10: that is calculated, as 0.71 times
10.3. Cargo's copy of this code, which runs on processors without AES instructions, got 11 percent slower on 64 KiB (15 rounds, 13 of them
slower), since stable Rust has no vectors for it.

**With `--define=rattle_crypto_aes=instructions`**, Rattle's build uses the C of `native/gcm`, whose contract is trusted and not proved. January 1,
2027, 6:27 PM PST, 11 rounds, processor at 80 percent:

| ns per operation, median | crates | with the switch | ratio (rounds of 11) |
|---|---|---|---|
| encrypt 64 KiB | 32,668 | 23,398 | 0.73 (10) |
| decrypt 64 KiB | 32,895 | 22,742 | 0.70 (11) |
| encrypt 256 bytes | 302 | 292 | 0.97 (9) |
| decrypt 256 bytes | 304 | 281 | 0.95 (9) |

With 256 bytes we call it level with the crate: it expands the key in each call.

## Commands

```sh
bazel build //bench:bench_crypto                                # new_rattle
(cd bench && cargo build --release)                             # new_cargo
(cd bench/original && cargo build --release)                    # crates
python3 bench/medians.py 11 NAME=PROGRAM ...                    # the first table and the raw numbers
```

`bench/rivals/main.rs` is the program over the rivals. `medians.py` runs the programs in a fixed order; for this run a copy of it drew
the order of each round at random and compared the programs within each.

## Raw numbers

Nanoseconds per operation, one number for each round.

```
sha256_1mib crates 4596325.1 4771044.3 4370275.1 4431168.5 4358337.1 4248646.4 4255415.8 4150868.2 4265330.8 4229678.5 4203457.2
sha256_1mib new_cargo 4012678.8 4222338.6 3993282.3 4134274.1 4087532.3 3882674.2 3914696.0 3948658.2 3915255.3 3954595.4 3858024.7
sha256_1mib new_rattle 3977604.8 3608481.6 3196160.4 3148418.1 3206220.9 3018813.9 3073890.2 3084489.4 3120979.0 3007137.9 3089352.5
sha256_1mib old_cargo 4180563.4 4286415.6 4288558.2 4144318.5 4055254.1 4017138.7 4012972.0 3998451.2 4112789.0 4054368.6 4083695.2
sha256_1mib rattlebell 5065338.0 5058786.9 4396267.4 12027406.0 4360423.3 4172929.1 4079706.2 4135428.2 4409384.5 4233989.4 4088285.2
sha256_1mib safdafang 3939277.0 4051249.4 4083076.7 4055252.3 4178847.1 3862671.2 3766778.1 3786465.0 3757795.7 3931748.7 3823555.3
sha256_1mib mikekelly 4880450.0 5031924.5 4889046.2 5313814.2 4845649.0 4417817.5 4624508.5 4687516.8 4546912.4 4452968.4 4543237.8
sha256_1mib papaonlegs 3487574.7 4035482.0 3598123.1 3450553.4 3566549.5 3270822.8 3338497.4 3275894.4 3421313.7 3345393.4 3418937.3
hmac_sha256_short crates 1413.7 1473.0 1393.6 1402.7 1329.9 1387.9 1327.4 1311.8 1318.5 1333.0 1317.5
hmac_sha256_short new_cargo 1234.9 1410.6 1299.2 3048.8 1275.2 1245.8 1258.2 1245.8 1230.8 1253.1 1213.5
hmac_sha256_short new_rattle 1183.3 1134.3 1004.1 1008.8 1023.8 972.2 992.0 988.0 979.9 963.4 975.3
hmac_sha256_short old_cargo 1374.3 1402.5 1335.3 1359.4 1305.3 1287.2 1289.8 1247.9 1292.1 1290.7 1277.2
hmac_sha256_short rattlebell 1717.4 1766.8 1687.8 4047.9 1657.9 1604.6 1572.4 1608.6 1676.7 1574.5 1576.5
hmac_sha256_short safdafang 1313.5 1310.4 1330.7 1239.9 1454.2 1238.2 1198.3 1184.5 1176.0 1187.0 1180.7
hmac_sha256_short papaonlegs 1351.5 1475.7 1395.9 1385.6 1372.2 1309.5 1331.7 1298.6 1294.1 1309.0 1308.6
hkdf_sha256_derive crates 2279.4 2337.6 2269.2 2291.6 2163.3 2162.9 2137.9 2104.5 2178.3 2175.8 2153.7
hkdf_sha256_derive new_cargo 2162.0 2246.9 2088.2 5264.1 2104.4 2045.8 2081.9 2067.9 2011.2 2065.9 2065.5
hkdf_sha256_derive new_rattle 1819.1 1694.2 1710.1 1689.9 1682.5 1632.0 1602.0 1651.9 1626.1 1622.7 1634.0
hkdf_sha256_derive old_cargo 2666.6 2325.0 2242.7 2255.5 2151.7 2071.3 2119.7 2142.1 2081.3 2088.5 2341.0
hkdf_sha256_derive rattlebell 3084.3 3021.9 3047.1 4401.9 3158.9 2744.1 2742.3 2731.2 2730.5 2671.9 2666.2
hkdf_sha256_derive safdafang 2129.6 2321.9 2142.1 2141.9 2196.2 1978.4 2017.0 1989.0 1995.2 2018.2 2013.0
blake2s_4_short crates 124.7 133.7 116.5 129.6 115.8 113.4 114.9 112.2 115.0 115.8 121.6
blake2s_4_short new_cargo 119.0 107.3 105.7 227.7 106.0 99.6 103.1 99.7 100.0 103.3 103.7
blake2s_4_short new_rattle 132.9 118.6 118.0 121.7 119.6 121.7 119.4 121.5 120.6 117.4 120.0
blake2s_4_short old_cargo 130.6 154.4 124.8 125.7 119.2 118.9 116.6 119.5 118.8 117.7 120.2
aes256gcm_seal_64kib crates 30364.9 30724.4 32137.6 35832.4 32845.7 29977.1 30991.1 29847.1 30115.6 30351.3 32175.0
aes256gcm_seal_64kib new_cargo 28015.6 26677.7 24158.1 41013.5 22353.3 22749.1 21896.3 21450.8 21085.6 22700.9 22052.4
aes256gcm_seal_64kib new_rattle 368480.8 341476.5 334595.0 318739.2 320182.1 314437.6 304966.9 306360.2 302883.4 312593.6 328764.9
aes256gcm_seal_64kib old_cargo 25251.7 27316.0 23236.7 22169.4 22603.1 23231.0 22031.1 23291.0 22716.1 21865.5 22772.0
aes256gcm_seal_64kib rattlebell 871701.2 815913.3 746542.2 798920.3 900492.8 705199.9 711730.1 719678.6 720456.4 697553.6 696082.2
aes256gcm_open_64kib crates 32451.3 31189.6 32880.9 36575.4 30594.8 30418.0 31973.1 29930.0 30616.8 31590.7 32378.7
aes256gcm_open_64kib new_cargo 25442.0 22178.0 22568.8 35604.4 22811.9 21226.9 21645.4 21538.1 22087.5 22591.3 22048.9
aes256gcm_open_64kib new_rattle 366043.5 320043.5 320563.1 334622.2 396134.4 335294.9 310300.9 305685.4 322228.5 321073.5 321108.8
aes256gcm_open_64kib old_cargo 23820.7 28872.4 28221.2 23264.5 22997.5 23195.2 22356.6 22765.3 22912.0 22311.4 23085.9
aes256gcm_open_64kib rattlebell 920071.4 855820.0 740033.6 742816.2 766691.7 713332.1 720954.4 699046.2 709336.7 703216.4 710626.5
aes256gcm_seal_256b crates 295.9 294.2 362.8 309.1 302.2 300.5 283.7 284.8 288.5 311.2 289.7
aes256gcm_seal_256b new_cargo 375.5 224.3 210.6 414.3 216.2 207.7 207.0 204.7 201.6 213.4 210.0
aes256gcm_seal_256b new_rattle 2595.1 2416.2 2306.6 2229.7 2350.3 2326.3 2140.4 2159.9 2261.4 2125.7 2151.9
aes256gcm_seal_256b old_cargo 221.9 244.3 231.1 207.8 206.6 225.0 206.6 212.4 216.1 207.4 208.0
aes256gcm_seal_256b rattlebell 4111.6 4080.1 4103.5 4016.2 3897.6 3649.5 3729.9 3706.5 3764.0 3655.6 3698.6
aes256gcm_open_256b crates 293.9 293.0 299.6 399.1 278.1 297.8 278.7 289.1 292.6 329.3 303.6
aes256gcm_open_256b new_cargo 735.9 216.7 217.2 435.1 218.0 207.5 213.0 207.7 207.5 209.3 206.1
aes256gcm_open_256b new_rattle 2635.6 2521.0 2769.6 2383.8 2300.4 2317.2 2181.4 2207.1 2166.4 2311.4 2175.6
aes256gcm_open_256b old_cargo 241.1 263.5 262.0 249.9 274.3 224.1 225.1 236.3 227.0 226.1 230.4
aes256gcm_open_256b rattlebell 4502.0 4181.6 3925.4 4013.1 3975.4 3692.5 3681.3 3819.9 3689.1 3741.2 3692.2
base64_encode_1mib crates 655657.5 632093.5 673778.5 977418.9 567441.1 589065.0 550754.3 552648.0 580646.4 578044.4 574879.6
base64_encode_1mib new_cargo 302791.8 284038.7 216594.1 805474.8 217283.5 194743.9 197434.6 202310.8 205610.8 197838.7 197361.5
base64_encode_1mib new_rattle 327978.4 276854.6 301615.7 277865.6 286712.3 280458.4 282733.3 293981.4 291588.7 270921.0 268858.6
base64_encode_1mib old_cargo 1876345.5 2241360.2 1997330.1 1882006.9 1827887.7 1875440.8 1781237.5 1922429.5 1737915.5 1771452.7 1786191.9
base64_encode_1mib rattlebell 2270658.5 1984197.2 1939546.0 1889835.8 1888103.7 1809663.1 1773571.7 1811534.4 1791667.6 1825949.8 1791009.2
base64_encode_1mib papaonlegs 609989.9 764655.9 594270.8 590649.9 625968.1 603632.6 582268.9 576017.8 580907.3 578291.1 587571.4
base64_decode_1mib crates 628018.6 640828.4 644026.6 748875.3 578061.3 635937.3 575074.0 591203.1 604016.3 569006.4 617705.0
base64_decode_1mib new_cargo 781991.3 795078.6 749409.3 1646780.5 747709.3 703584.0 712405.4 715173.4 810468.8 736833.9 690473.9
base64_decode_1mib new_rattle 553154.1 553770.3 536412.1 527767.2 484663.7 513306.6 469747.9 510871.9 518702.3 471122.8 475391.9
base64_decode_1mib old_cargo 826870.6 964383.2 826827.7 790275.4 817479.9 761415.3 816105.6 820225.2 758689.6 791990.7 773930.9
base64_decode_1mib rattlebell 8999295.3 8414944.3 8141485.6 8074181.7 8124211.8 7919401.1 7760054.4 7951563.5 7922078.6 7879373.2 7878264.1
base64url_round_trip_32b crates 156.1 148.4 164.1 175.6 154.2 146.1 146.4 141.9 142.9 140.9 141.4
base64url_round_trip_32b new_cargo 210.6 161.4 174.1 584.8 176.6 165.0 161.2 157.7 159.6 161.9 162.8
base64url_round_trip_32b new_rattle 161.1 128.8 132.3 132.8 131.7 133.1 127.6 127.7 134.2 131.1 129.5
base64url_round_trip_32b old_cargo 220.8 223.3 214.2 215.8 236.0 206.6 211.7 219.2 201.1 212.1 202.5
base64url_round_trip_32b rattlebell 270.1 275.6 257.6 252.5 246.0 250.2 253.5 244.8 280.5 250.4 245.3
rs256_verify_2048 crates 20621.2 20175.8 21669.6 24235.4 18486.9 18596.7 18837.1 18371.5 19914.8 18453.4 18801.1
rs256_verify_2048 new_cargo 49301.8 44477.3 47434.9 117832.3 43562.1 41735.9 43427.3 42611.1 42732.7 42862.7 41519.3
rs256_verify_2048 new_rattle 43110.3 37257.5 38023.3 37116.5 35672.2 35082.9 35684.0 34596.2 34959.2 36039.4 35455.6
rs256_verify_2048 old_cargo 48163.7 45745.2 47211.9 46791.9 44413.8 43235.0 42545.1 44193.4 42912.9 44421.1 42061.6
rs256_verify_2048 rattlebell 48897.3 48166.2 45429.5 44687.6 44005.9 42979.3 41705.9 42984.4 47441.0 41883.3 42308.5
rs256_verify_4096 crates 71168.6 75824.1 73176.5 79539.2 66171.4 68684.0 68319.3 65969.2 69100.9 67311.9 68515.3
rs256_verify_4096 new_cargo 186001.3 171125.4 172138.9 429511.1 158942.2 158735.4 165510.4 160202.5 162829.3 162537.5 157853.2
rs256_verify_4096 new_rattle 149617.9 144606.7 142498.3 139226.8 146310.3 131892.9 133562.5 135857.0 137967.2 139665.3 134607.3
rs256_verify_4096 old_cargo 168795.1 170155.8 167427.2 165349.6 161419.4 161378.7 159276.8 164476.6 163321.9 162333.0 162372.0
rs256_verify_4096 rattlebell 239558.3 192811.1 196088.7 191237.1 191642.5 185173.4 189528.5 186701.8 192265.6 181641.5 181941.0
```

The GHASH step, AES-256-GCM built by Rattle:

```
seal_64kib before 305890.2 309678.6 307357.1 305383.1 308590.7 304876.4 309231.4 313971.4 311604.1 345041.6 305902.8
seal_64kib now 223547.5 221185.4 237555.9 215298.6 207462.7 205201 221882.9 205649.3 210102 212718.1 217383.7
seal_4096 before 19894.9 19960 20079.2 19219.7 19179.8 19733 19712.6 20876.2 19838.8 20655.9 19693
seal_4096 now 14148.4 14885.7 13925.7 14024.2 13707.6 13581.7 15413.9 14152.7 13806.4 13916.9 14142.7
seal_1000 before 5985.9 5743.7 5740.5 5500.2 5422.2 5436.2 5571.6 5726.2 5507.1 5742.9 5600.3
seal_1000 now 4869.6 4670.5 4458.9 4533.3 4363.7 4417.2 4466.5 4460.6 4391.2 4475.7 4758.2
seal_256 before 2083.5 1921.5 1885.7 1901.7 1959.4 1908 1952.4 1936.1 1925.3 2023.1 2148.8
seal_256 now 1928.9 1648.6 1651.6 1568.9 1594.6 1525.2 1608.4 1739.6 1550.5 1516.6 1565.7
seal_64 before 1324.1 1343.9 1413.9 1380.2 1493.1 1317.9 1370.5 1362.1 1355.1 1351.7 1424.1
seal_64 now 1558.8 1473.7 1414.7 1368.7 1413.9 1380.5 1452.3 1379.7 1390.5 1422 1418.1
new_key before 2591.9 2656.4 2629.7 2566.7 2608.1 2732.6 2641.4 2644.3 2642 2623.9 2635.2
new_key now 3849.1 3514.1 3534.4 3494.8 3581.7 3542.7 3522.9 3474.1 3462.2 3912.5 3570.3
new_key_256 before 4020.8 3838.6 3943.7 3831.2 3916.9 4516.7 3920.9 3924.6 3908.5 4082.5 3911.4
new_key_256 now 4453.6 4314.3 4365.7 4311.9 4700.8 4342.8 4334.7 4958.5 4226.8 4270.2 4612
```

With the switch:

```
aes256gcm_seal_64kib crates 30546.4 33088.6 32825.5 32667.9 31092.4 31662.2 31178.5 31099.7 33515.9 32688.8 35180.4
aes256gcm_seal_64kib new_native 25307.8 24644.3 22377.1 22702.2 23398.2 23186.8 33245.2 23886.8 22514.4 23462.7 22626.2
aes256gcm_open_64kib crates 32767.0 33887.8 33681.9 30449.0 32145.8 30632.0 31524.5 33284.4 33123.2 32895.2 32954.0
aes256gcm_open_64kib new_native 22289.1 23360.7 21196.1 22716.8 22741.7 22481.2 29711.9 23424.8 22521.3 23267.1 22989.7
aes256gcm_seal_256b crates 300.9 301.6 322.7 289.3 293.5 299.2 301.1 305.3 324.7 301.7 313.6
aes256gcm_seal_256b new_native 285.4 310.2 274.3 283.7 290.6 284.5 380.1 304.0 291.7 292.2 297.7
aes256gcm_open_256b crates 287.6 304.3 303.5 295.4 295.7 292.4 331.1 310.1 340.4 308.4 313.7
aes256gcm_open_256b new_native 267.9 337.2 292.8 267.2 281.3 267.2 379.4 298.5 277.3 293.0 268.7
```
