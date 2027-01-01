# Results

Measured on January 1, 2027, 1:00 to 1:03 PM PST, in an x86-64 Linux container with 20 processors, reserved for this run
(load average 2.5 to 3.3). 7 rounds, each program once per round. Nanoseconds per operation: the median, and the minimum in
brackets. The machine was not quiet: outside the container a game ran, and the processor was probably slowed down for
heat. So the numbers are too high, and they are to be measured again. The slowest round of a program took up to 2.6 times as long as its fastest, for
new_rattle on AES-GCM. So read small differences as none.
Every program printed the same checksum of its results for a workload ("same").

| Column | What it is |
|---|---|
| crates | sha2 0.10.9, hmac 0.12.1, hkdf 0.12.4, blake2 0.10.6, aes-gcm 0.11.1, base64 0.23.1, ring 0.17.14, built by rustc 1.96.1 |
| new_cargo | this library, the twin of the proved code, built by rustc 1.96.1 |
| new_rattle | this library, the proved code, built by Rattle 3237c1496 with `o3`. That build itself skips the proofs |
| old_cargo | this library before the proofs, with C and AES instructions for AES-GCM |
| rattlebell | rattlebell/fundamentals bc097fd: sha2, hmac, hkdf, aead, base64, rsa. Our AES-GCM comes from its aead, and its key stream is changed |
| safdafang | safdafang/rattle-crypto c3fed3c |
| mikekelly | mikekelly/rattle-sha2 70a0029 |
| papaonlegs | papaonlegs/rattle-crypto afa8c52 |

The rivals were built by Rattle with `o3`, like new_rattle. A dash means that the rival lacks the function, or that the program
doesn't measure it.

| ns per operation, median (minimum) | crates | new_cargo | new_rattle | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs | results |
|---|---|---|---|---|---|---|---|---|---|
| sha256_1mib | 5,343,142 (4,611,742) | 4,755,911 (4,262,097) | 3,586,853 (3,307,029) | 4,846,476 (4,363,236) | 4,966,848 (4,541,898) | 4,675,276 (4,119,259) | 5,774,787 (4,994,763) | 4,003,059 (3,731,885) | same |
| hmac_sha256_short | 1,650 (1,471) | 1,473 (1,355) | 1,149 (1,063) | 1,493 (1,405) | 1,933 (1,863) | 1,450 (1,288) | - | 1,603 (1,462) | same |
| hkdf_sha256_derive | 2,734 (2,402) | 2,431 (2,181) | 1,869 (1,617) | 2,575 (2,354) | 3,191 (3,031) | 2,392 (2,153) | - | - | same |
| blake2s_4_short | 140 (125) | 127 (113) | 141 (126) | 146 (128) | - | - | - | - | same |
| aes256gcm_seal_64kib | 38,262 (33,573) | 937,594 (759,195) | 449,980 (337,424) | 27,846 (23,874) | 865,306 (813,982) | - | - | - | same |
| aes256gcm_open_64kib | 36,987 (33,309) | 934,646 (832,172) | 385,133 (341,219) | 27,297 (25,273) | 879,025 (820,082) | - | - | - | same |
| aes256gcm_seal_256b | 360 (338) | 4,586 (4,082) | 2,582 (2,316) | 256 (226) | 4,479 (4,153) | - | - | - | same |
| aes256gcm_open_256b | 358 (328) | 4,881 (4,334) | 2,619 (2,351) | 284 (248) | 4,562 (4,315) | - | - | - | same |
| base64_encode_1mib | 722,556 (655,470) | 1,015,697 (807,646) | 1,325,565 (1,099,876) | 2,162,134 (1,911,829) | 2,203,178 (1,938,118) | - | - | 782,149 (638,068) | same |
| base64_decode_1mib | 737,189 (657,012) | 889,810 (776,133) | 621,836 (527,941) | 882,263 (844,531) | 9,580,487 (8,481,543) | - | - | - | same |
| base64url_round_trip_32b | 180 (169) | 325 (279) | 256 (224) | 257 (222) | 295 (265) | - | - | - | same |
| rs256_verify_2048 | 22,449 (20,029) | 52,404 (46,573) | 43,674 (38,326) | 51,981 (46,190) | 51,605 (45,776) | - | - | - | same |
| rs256_verify_4096 | 81,402 (73,442) | 197,007 (182,531) | 159,132 (148,594) | 189,122 (172,672) | 218,711 (201,067) | - | - | - | same |

## Where it loses

- **AES-256-GCM**, which uses no AES instructions, unlike the crate and our old version with C. How many times slower it is, by the
  medians (by the minima, Rattle's 12 and 16 are 10 and 14):

  | | 64 KiB, encrypt | 64 KiB, decrypt | 256 bytes, encrypt | 256 bytes, decrypt |
  |---|---|---|---|---|
  | Rattle, against aes-gcm | 12 | 10 | 7 | 7 |
  | cargo, against aes-gcm | 25 | 25 | 13 | 14 |
  | Rattle, against our old C | 16 | 14 | 10 | 9 |
  | cargo, against our old C | 34 | 34 | 18 | 17 |

  Rattle's build makes the key stream sixteen blocks at a time on vectors, and takes about half the time of the rattlebell code that it
  comes from. Cargo's build is no faster than that code: stable Rust lacks the vector types, so it does the same steps on
  plain words.
- **RS256**: about 2 times slower than ring, which has assembly.
- **base64**: the crate and papaonlegs encode 1 MiB faster than both of our builds, and the crate does short round trips faster.

Built by Rattle, it is the fastest in this table on SHA-256, HMAC, HKDF and decoding 1 MiB of base64. BLAKE2s is level with the crate.

## Commands

```sh
bazel build //bench:bench_crypto                                # new_rattle
(cd bench && cargo build --release)                             # new_cargo
(cd bench/original && cargo build --release)                    # crates
python3 bench/medians.py 7 NAME=PROGRAM ...                     # the table and the raw numbers
```

`bench/rivals/main.rs` is the program over the rivals.

## Raw numbers

Nanoseconds per operation, one number for each round.

```
sha256_1mib crates 6642241.9 5343142.4 5041320.9 4611741.9 5435114.7 5098223.9 6166838.2
sha256_1mib new_cargo 5097197.7 4383432.8 4262096.9 4529661.0 4755911.2 4972654.8 5329422.8
sha256_1mib new_rattle 4517386.0 3565440.5 3429258.0 3307028.9 3734658.6 4261663.5 3586853.4
sha256_1mib old_cargo 4575437.4 4846475.9 4363236.4 4564018.7 4894426.6 6204789.5 5043135.2
sha256_1mib rattlebell 4966848.3 5738455.6 4541897.6 4735846.2 5968946.5 5690466.8 4896035.6
sha256_1mib safdafang 4604253.0 4119259.0 4406452.3 4675275.9 4784710.3 4926609.9 5295845.9
sha256_1mib mikekelly 5790082.1 4994763.4 5956737.3 5510948.2 5525747.2 6251671.6 5774786.9
sha256_1mib papaonlegs 4003059.1 3731885.1 3815599.9 4195033.0 3918939.2 4594792.3 4259955.2
hmac_sha256_short crates 1970.5 1650.1 1541.7 1471.5 1661.7 1587.8 1957.6
hmac_sha256_short new_cargo 1713.1 1383.3 1358.9 1354.8 1549.9 1473.4 1559.0
hmac_sha256_short new_rattle 1450.9 1149.4 1127.1 1062.6 1200.3 1593.9 1149.3
hmac_sha256_short old_cargo 1432.7 1517.4 1405.0 1424.5 1565.3 1757.9 1492.9
hmac_sha256_short rattlebell 1933.4 1947.0 1863.1 1862.7 2091.0 2265.7 1881.9
hmac_sha256_short safdafang 1366.4 1288.4 1504.6 1410.2 1450.4 1657.0 1458.7
hmac_sha256_short papaonlegs 1603.0 1476.7 1461.9 1656.2 1543.5 2004.3 1785.7
hkdf_sha256_derive crates 3221.3 2734.1 2401.6 2466.4 2745.7 2583.4 3152.8
hkdf_sha256_derive new_cargo 2650.7 2431.0 2180.8 2254.7 2608.1 2407.1 2753.4
hkdf_sha256_derive new_rattle 3852.8 1869.4 1815.2 1787.5 1992.4 1617.0 2313.9
hkdf_sha256_derive old_cargo 2734.0 2502.2 2354.1 2385.8 3051.3 2917.8 2574.6
hkdf_sha256_derive rattlebell 3190.9 3177.6 3031.2 3548.9 3708.1 3648.1 3082.5
hkdf_sha256_derive safdafang 2200.8 2153.3 2617.9 2349.9 2392.0 2674.2 2494.4
blake2s_4_short crates 168.5 139.3 124.9 127.6 139.6 192.2 156.4
blake2s_4_short new_cargo 132.6 113.2 115.6 120.7 134.6 136.0 126.8
blake2s_4_short new_rattle 186.0 140.9 129.6 126.0 147.3 143.4 141.2
blake2s_4_short old_cargo 172.8 146.4 141.4 127.5 147.2 158.6 134.6
aes256gcm_seal_64kib crates 43273.8 40589.0 33572.8 34698.6 38261.9 35420.8 41895.5
aes256gcm_seal_64kib new_cargo 949946.4 937594.1 769647.0 759195.0 915384.6 982559.0 1006510.1
aes256gcm_seal_64kib new_rattle 779567.3 429943.2 337424.1 340216.0 449980.0 869220.4 452262.9
aes256gcm_seal_64kib old_cargo 25794.4 27867.6 24626.2 23874.2 31017.8 29067.6 27845.6
aes256gcm_seal_64kib rattlebell 842790.0 813982.1 928285.8 865305.9 972369.9 913323.0 824689.4
aes256gcm_open_64kib crates 45870.9 36987.3 33308.8 33438.3 40008.1 35491.6 47345.0
aes256gcm_open_64kib new_cargo 1084809.7 920674.5 854728.0 832172.5 959504.2 934645.6 1116537.9
aes256gcm_open_64kib new_rattle 389664.9 377762.3 341218.7 362863.2 428841.8 487746.4 385132.9
aes256gcm_open_64kib old_cargo 27456.1 26707.2 25526.2 25273.2 27297.2 31212.2 27891.2
aes256gcm_open_64kib rattlebell 820082.1 858841.0 912516.6 879025.4 962187.3 923208.9 825744.9
aes256gcm_seal_256b crates 499.9 356.2 357.1 360.0 359.9 337.7 451.8
aes256gcm_seal_256b new_cargo 4764.5 4337.8 4413.8 4082.2 4874.9 4585.7 5370.9
aes256gcm_seal_256b new_rattle 2480.8 2581.9 2548.6 2316.5 2915.5 2895.9 2684.7
aes256gcm_seal_256b old_cargo 259.3 255.9 225.8 251.0 287.6 266.5 228.7
aes256gcm_seal_256b rattlebell 4349.4 4152.8 4177.6 4479.0 4879.7 4932.7 4662.6
aes256gcm_open_256b crates 459.0 357.8 359.1 349.6 346.3 327.8 550.9
aes256gcm_open_256b new_cargo 4896.6 4881.0 4441.2 4333.6 4793.8 4948.9 5154.3
aes256gcm_open_256b new_rattle 3166.8 2625.0 2455.6 2351.2 2867.6 2544.5 2619.4
aes256gcm_open_256b old_cargo 291.5 283.6 247.6 271.5 288.9 309.7 259.6
aes256gcm_open_256b rattlebell 4749.8 4314.5 4448.5 4717.9 4562.1 4684.6 4383.7
base64_encode_1mib crates 838352.6 722555.8 655470.1 705932.5 698378.9 788957.8 802394.2
base64_encode_1mib new_cargo 1007552.9 870965.4 1015697.1 807645.8 1031501.8 1123870.0 1060472.4
base64_encode_1mib new_rattle 1251866.6 1335892.5 1099875.8 1123013.4 1325564.7 1343539.4 1485307.5
base64_encode_1mib old_cargo 2100409.8 2487460.6 1911828.6 1964808.6 2726212.5 2437404.0 2162133.6
base64_encode_1mib rattlebell 2358163.8 1938118.4 2192384.4 2202250.2 2203178.4 2329759.5 2319857.4
base64_encode_1mib papaonlegs 1164463.4 638068.2 683057.8 783730.7 742597.4 871714.5 782148.7
base64_decode_1mib crates 804222.6 683557.0 657011.8 727513.6 737188.7 896607.6 833056.7
base64_decode_1mib new_cargo 940713.0 814007.6 816715.4 776133.5 915958.2 889810.5 990859.7
base64_decode_1mib new_rattle 614571.5 640243.2 527941.3 585951.4 623536.3 635175.8 621836.5
base64_decode_1mib old_cargo 872564.7 1394463.4 849336.0 844530.7 1078029.8 1002868.3 882263.4
base64_decode_1mib rattlebell 9580487.4 8481543.0 9032329.9 10023402.3 9945146.2 10361230.0 9257713.3
base64url_round_trip_32b crates 194.6 169.8 174.8 185.0 180.2 168.8 234.2
base64url_round_trip_32b new_cargo 330.4 298.2 278.8 333.2 324.8 311.8 327.1
base64url_round_trip_32b new_rattle 248.0 312.3 235.6 224.4 269.4 302.8 256.1
base64url_round_trip_32b old_cargo 229.2 343.2 224.0 222.4 272.9 281.3 256.5
base64url_round_trip_32b rattlebell 294.8 265.3 269.5 330.7 344.6 319.1 290.3
rs256_verify_2048 crates 24376.7 22826.8 20029.1 22318.6 22410.4 22449.1 24754.4
rs256_verify_2048 new_cargo 53889.4 47932.9 49486.7 46572.8 54673.6 52404.5 54812.6
rs256_verify_2048 new_rattle 42726.6 45631.7 39564.5 38325.7 48821.5 50164.0 43674.4
rs256_verify_2048 old_cargo 47974.9 57501.6 50273.3 46189.8 59456.5 54604.0 51980.9
rs256_verify_2048 rattlebell 51604.6 45776.3 49050.2 55991.3 52990.4 57841.2 45835.1
rs256_verify_4096 crates 89133.7 83010.8 73442.4 76271.3 81402.2 81208.7 86240.8
rs256_verify_4096 new_cargo 244931.7 196927.5 194618.6 182531.2 201564.6 202135.1 197006.5
rs256_verify_4096 new_rattle 158651.4 159132.4 148593.6 153774.3 175177.6 200359.5 180868.9
rs256_verify_4096 old_cargo 176372.9 189121.8 175708.2 172672.2 199470.7 208450.7 196737.8
rs256_verify_4096 rattlebell 235312.3 201067.0 212362.9 237273.3 218710.6 253472.0 202466.8
```
