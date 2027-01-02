# Results

Measured on January 1, 2027, 5:25 to 5:30 PM PST, in an x86-64 Linux container with 20 processors. 11 rounds, each program once per
round, in an order drawn anew for each round. Nanoseconds per operation: the median, and the minimum in brackets.

**The host wasn't quiet.** Nothing else ran in the container, but outside it browsers without a window, a video encoder and a photo
indexer did, and macOS held the processor at 78 percent of its speed (`CPU_Speed_Limit`), before and after the run. The slowest round of a
program took up to 2.1 times as long as its fastest. So the times are higher than on a quiet machine, and the comparisons within rounds
say more than they do: see [Round by round](#round-by-round).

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
| sha256_1mib | 4,551,810 (4,235,359) | 4,243,715 (3,952,471) | 3,290,247 (2,942,341) | 4,332,542 (3,900,155) | 4,683,739 (4,327,640) | 4,124,050 (3,644,109) | 5,002,929 (4,649,175) | 3,574,865 (3,258,556) | same |
| hmac_sha256_short | 1,451 (1,380) | 1,362 (1,268) | 1,054 (926) | 1,365 (1,283) | 1,845 (1,669) | 1,344 (1,207) | - | 1,428 (1,274) | same |
| hkdf_sha256_derive | 2,325 (2,215) | 2,329 (1,939) | 1,714 (1,534) | 2,314 (2,147) | 3,060 (2,746) | 2,229 (1,882) | - | - | same |
| blake2s_4_short | 126 (110) | 112 (99) | 124 (113) | 131 (115) | - | - | - | - | same |
| aes256gcm_seal_64kib | 32,673 (29,137) | 785,397 (740,421) | 331,993 (287,930) | 24,193 (22,721) | 793,266 (722,845) | - | - | - | same |
| aes256gcm_open_64kib | 32,081 (29,390) | 847,431 (775,513) | 347,026 (300,495) | 25,259 (22,528) | 798,919 (680,190) | - | - | - | same |
| aes256gcm_seal_256b | 307 (279) | 4,168 (3,563) | 2,402 (2,186) | 233 (202) | 4,059 (3,654) | - | - | - | same |
| aes256gcm_open_256b | 307 (288) | 4,248 (3,697) | 2,490 (2,159) | 251 (222) | 4,016 (3,591) | - | - | - | same |
| base64_encode_1mib | 650,828 (570,514) | 910,076 (705,195) | 1,163,173 (932,543) | 1,944,446 (1,686,711) | 2,004,867 (1,820,788) | - | - | 658,455 (551,369) | same |
| base64_decode_1mib | 647,102 (588,384) | 843,377 (803,366) | 541,756 (490,217) | 809,022 (722,895) | 8,603,842 (7,620,722) | - | - | - | same |
| base64url_round_trip_32b | 154 (140) | 293 (274) | 225 (217) | 222 (187) | 271 (232) | - | - | - | same |
| rs256_verify_2048 | 20,842 (18,189) | 46,247 (43,706) | 38,560 (34,889) | 45,780 (39,326) | 47,511 (42,833) | - | - | - | same |
| rs256_verify_4096 | 72,004 (65,436) | 184,051 (170,905) | 147,634 (135,965) | 168,680 (151,274) | 205,334 (184,091) | - | - | - | same |

## Round by round

The time of this library over that of the other program in the same round, as the median of the 11 rounds: below 1 it is faster. In brackets
are the rounds in which it was faster. We call it faster only if that is 10 or 11 of 11.

| new_rattle, against | crates | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs |
|---|---|---|---|---|---|---|
| sha256_1mib | 0.71 (11) | 0.76 (10) | 0.72 (11) | 0.80 (11) | 0.67 (11) | 0.92 (9) |
| hmac_sha256_short | 0.72 (11) | 0.77 (11) | 0.57 (11) | 0.81 (11) | - | 0.71 (11) |
| hkdf_sha256_derive | 0.74 (11) | 0.74 (11) | 0.57 (11) | 0.78 (11) | - | - |
| blake2s_4_short | 1.00 (6) | 0.94 (8) | - | - | - | - |
| aes256gcm_seal_64kib | 10.1 (0) | 14.0 (0) | 0.43 (11) | - | - | - |
| aes256gcm_open_64kib | 10.7 (0) | 12.7 (0) | 0.42 (11) | - | - | - |
| aes256gcm_seal_256b | 8.2 (0) | 10.3 (0) | 0.58 (10) | - | - | - |
| aes256gcm_open_256b | 8.1 (0) | 10.0 (0) | 0.60 (11) | - | - | - |
| base64_encode_1mib | 1.68 (0) | 0.59 (11) | 0.58 (11) | - | - | 1.69 (0) |
| base64_decode_1mib | 0.83 (11) | 0.68 (11) | 0.06 (11) | - | - | - |
| base64url_round_trip_32b | 1.47 (0) | 1.06 (4) | 0.86 (9) | - | - | - |
| rs256_verify_2048 | 1.89 (0) | 0.83 (10) | 0.82 (10) | - | - | - |
| rs256_verify_4096 | 2.01 (0) | 0.86 (10) | 0.71 (11) | - | - | - |

| new_cargo, against | crates | old_cargo | rattlebell | safdafang | mikekelly | papaonlegs |
|---|---|---|---|---|---|---|
| sha256_1mib | 0.93 (9) | 1.00 (5) | 0.92 (11) | 1.03 (3) | 0.87 (11) | 1.21 (1) |
| hmac_sha256_short | 0.92 (10) | 1.02 (5) | 0.78 (11) | 1.05 (3) | - | 0.97 (7) |
| hkdf_sha256_derive | 0.95 (7) | 0.98 (8) | 0.74 (11) | 1.02 (4) | - | - |
| blake2s_4_short | 0.89 (10) | 0.86 (10) | - | - | - | - |
| aes256gcm_seal_64kib | 24.8 (0) | 33.7 (0) | 0.99 (6) | - | - | - |
| aes256gcm_open_64kib | 26.5 (0) | 33.5 (0) | 1.06 (3) | - | - | - |
| aes256gcm_seal_256b | 13.8 (0) | 18.2 (0) | 1.01 (5) | - | - | - |
| aes256gcm_open_256b | 13.9 (0) | 17.1 (0) | 1.04 (2) | - | - | - |
| base64_encode_1mib | 1.38 (0) | 0.47 (11) | 0.46 (11) | - | - | 1.43 (0) |
| base64_decode_1mib | 1.30 (0) | 1.07 (4) | 0.10 (11) | - | - | - |
| base64url_round_trip_32b | 1.96 (0) | 1.40 (0) | 1.15 (2) | - | - | - |
| rs256_verify_2048 | 2.25 (0) | 1.06 (5) | 0.99 (6) | - | - | - |
| rs256_verify_4096 | 2.46 (0) | 1.06 (0) | 0.92 (9) | - | - | - |

## Where it loses

- **AES-256-GCM**, which uses no AES instructions, unlike the crate and our old version with C. It lost every round. How many times slower it
  is, as the median over the rounds:

  | | 64 KiB, encrypt | 64 KiB, decrypt | 256 bytes, encrypt | 256 bytes, decrypt |
  |---|---|---|---|---|
  | Rattle, against aes-gcm | 10 | 11 | 8 | 8 |
  | cargo, against aes-gcm | 25 | 26 | 14 | 14 |
  | Rattle, against our old C | 14 | 13 | 10 | 10 |
  | cargo, against our old C | 34 | 34 | 18 | 17 |

  Rattle's build makes the key stream sixteen blocks at a time on vectors, and takes 42 to 60 percent of the time of the rattlebell code
  that it comes from. Cargo's build is no faster than that code: stable Rust lacks the vector types, so it does the same steps on plain
  words.
- **RS256**: about 2 times slower than ring, which has assembly, in every round. With 4096 bits cargo's build is also 6 percent slower than
  our old version.
- **base64**: the crate and papaonlegs encode 1 MiB faster than both of our builds in every round, and the crate does short round trips
  faster. Cargo's build also decodes slower than the crate, and is slower than our old version on short round trips.
- **SHA-256, built by cargo**: papaonlegs is faster, in 10 of 11 rounds.

## Where it wins

Built by Rattle, it was faster than the crates in all 11 rounds on SHA-256, HMAC, HKDF and decoding 1 MiB of base64. Of the rivals in Rattle,
it was faster than each that it was compared with on HMAC, HKDF and that decoding, and on SHA-256 than all but papaonlegs: there it won 9
rounds, which is too few for us to claim. On BLAKE2s it is level with the crate.

Built by cargo, it was faster than the crates on HMAC, by 8 percent, and on BLAKE2s, by 11 percent, in 10 of 11 rounds each, and on nothing else.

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
sha256_1mib crates 4474555.1 4410649.1 4770050.0 4744235.6 4539192.1 4551809.6 4775586.2 4972680.5 4445794.3 5894275.2 4235359.4
sha256_1mib new_cargo 4029923.8 4219742.8 4243715.0 4098377.3 4223197.6 4326325.3 4464251.3 4355124.4 4592481.5 3952471.3 4400560.4
sha256_1mib new_rattle 3192945.0 3290247.1 3442643.2 3783580.3 3214207.3 3127126.4 3170258.0 3404635.2 3442673.4 2942341.3 4136521.6
sha256_1mib old_cargo 4021734.0 4117374.1 4548555.8 4477359.2 4332541.9 4251500.7 4204230.5 4333422.9 5013820.4 4906727.7 3900155.0
sha256_1mib rattlebell 4388494.4 4811297.2 4567062.9 4674752.8 5003245.8 4572437.4 4760154.9 4740248.3 4683738.8 4327639.8 4966374.0
sha256_1mib safdafang 3644108.6 4323002.2 4770162.9 3983314.2 4124429.1 4030126.5 3949762.6 4186808.8 4124050.2 4052120.2 4373983.4
sha256_1mib mikekelly 4649175.3 5111152.3 5109284.1 4827206.3 4826795.4 4681246.3 4765813.5 5920165.1 5175115.8 5926760.9 5002929.2
sha256_1mib papaonlegs 3335953.9 3270597.1 4118604.7 3676782.2 3258555.9 3460683.4 3463982.9 3808938.3 3574865.1 3847208.4 5090110.2
hmac_sha256_short crates 1433.0 1563.5 1520.9 1451.3 1390.4 1420.2 1507.0 1523.8 1379.6 1406.2 1566.7
hmac_sha256_short new_cargo 1312.3 1375.7 1472.8 1312.0 1350.8 1343.0 1467.4 1393.0 1546.2 1267.8 1362.5
hmac_sha256_short new_rattle 1029.3 1121.9 1077.3 1074.7 1038.9 1022.3 1005.6 1074.9 1053.6 926.0 1182.5
hmac_sha256_short old_cargo 1282.9 1291.2 1431.1 1364.6 1368.0 1360.6 1310.3 1360.6 1510.2 1402.6 1370.7
hmac_sha256_short rattlebell 1668.9 1941.5 1840.4 1922.2 1862.6 1684.2 1851.3 2255.2 1845.4 1782.5 1751.4
hmac_sha256_short safdafang 1207.1 1391.7 1391.7 1284.1 1268.4 1375.0 1373.2 1988.2 1231.1 1206.9 1344.1
hmac_sha256_short papaonlegs 1384.4 1354.8 1611.0 1459.7 1274.5 1345.5 1428.4 1536.6 1524.9 1302.2 2250.1
hkdf_sha256_derive crates 2324.6 2347.1 2542.8 2558.3 2293.4 2258.2 2530.8 2271.0 2267.4 2214.6 2587.5
hkdf_sha256_derive new_cargo 2412.4 2223.9 2360.6 2186.7 2215.6 2317.0 2339.1 2426.0 2328.9 1938.8 2366.7
hkdf_sha256_derive new_rattle 1700.7 1794.0 1885.4 1777.6 1713.7 1706.5 1653.0 1617.6 1791.7 1533.5 1907.0
hkdf_sha256_derive old_cargo 2147.4 2186.0 2400.5 2306.3 2314.5 2360.1 2268.4 2443.7 2595.4 2299.0 2489.3
hkdf_sha256_derive rattlebell 2762.2 3060.3 3146.5 3160.1 2989.8 2746.4 2941.2 3261.4 3146.3 2920.2 3683.7
hkdf_sha256_derive safdafang 1900.8 2506.2 2364.9 2067.5 2210.3 2268.5 2228.9 2459.9 2569.1 1881.9 2033.2
blake2s_4_short crates 137.6 125.9 131.8 126.8 118.4 129.0 123.0 122.5 121.5 110.4 138.8
blake2s_4_short new_cargo 106.8 108.7 115.8 113.1 111.6 112.0 117.6 149.5 107.8 99.4 124.4
blake2s_4_short new_rattle 120.1 130.2 128.2 126.6 123.7 123.2 129.5 113.3 120.3 112.9 140.1
blake2s_4_short old_cargo 114.7 125.1 158.0 128.1 136.4 130.7 122.4 132.1 137.4 123.4 145.2
aes256gcm_seal_64kib crates 35085.3 32763.6 35080.3 35825.7 39722.9 30989.3 32415.1 30699.4 30319.6 29136.8 32672.7
aes256gcm_seal_64kib new_cargo 749767.7 767604.9 870671.5 765353.9 810049.4 822258.1 740420.8 904394.1 784058.8 785397.5 869594.1
aes256gcm_seal_64kib new_rattle 326856.5 341695.5 350824.3 335521.6 350516.1 314166.9 331993.1 287930.3 306812.7 318648.5 353335.0
aes256gcm_seal_64kib old_cargo 23921.3 22868.4 25101.0 22725.6 24270.1 23375.3 24193.4 24841.9 24235.9 22720.9 24240.0
aes256gcm_seal_64kib rattlebell 764408.5 793266.0 863682.9 787265.4 824174.9 782476.2 746245.9 890103.5 926358.3 722844.7 797119.2
aes256gcm_open_64kib crates 31174.6 30803.6 34702.4 32080.7 43410.2 33518.1 32780.3 32022.9 31431.1 29389.6 33764.9
aes256gcm_open_64kib new_cargo 832627.0 866963.9 836667.9 860046.4 829223.6 786440.5 848431.5 847431.4 923944.6 775512.6 906296.3
aes256gcm_open_64kib new_rattle 317114.0 347783.5 332828.0 347025.6 357434.1 367743.8 352012.1 300495.1 315362.2 341107.4 390838.2
aes256gcm_open_64kib old_cargo 23895.4 22990.9 29050.5 24530.2 32381.8 23986.7 27710.5 25268.5 25259.0 22528.4 32421.8
aes256gcm_open_64kib rattlebell 744444.6 818776.4 787158.1 822390.8 841270.8 827140.2 791372.4 897169.1 798919.4 680189.5 791215.9
aes256gcm_seal_256b crates 289.4 293.5 315.1 302.4 320.6 339.3 308.3 307.3 288.7 278.9 308.3
aes256gcm_seal_256b new_cargo 3989.2 4330.0 4167.8 4159.7 4262.7 4053.1 4077.5 7589.4 4781.3 3562.7 4353.4
aes256gcm_seal_256b new_rattle 2401.8 2414.1 2615.1 2710.9 2300.0 2271.1 2309.7 2246.0 2625.7 2186.4 4128.9
aes256gcm_seal_256b old_cargo 201.6 212.0 272.5 233.4 233.6 222.4 243.6 219.0 258.1 207.3 262.3
aes256gcm_seal_256b rattlebell 4001.3 4292.4 4945.9 4326.8 4238.1 4059.1 4000.0 4645.0 3858.3 3654.2 3738.1
aes256gcm_open_256b crates 287.5 292.8 304.8 345.1 318.0 308.9 306.5 294.4 298.7 311.4 311.7
aes256gcm_open_256b new_cargo 4212.0 4369.5 4224.6 3911.0 4248.0 4274.0 4203.5 4823.5 5030.7 3697.4 4428.8
aes256gcm_open_256b new_rattle 2375.9 2636.2 2605.5 2625.1 2567.5 2485.4 2342.0 2490.4 2160.4 2158.8 3048.2
aes256gcm_open_256b old_cargo 221.9 237.3 262.7 240.7 254.9 302.3 234.7 260.5 294.1 230.3 250.6
aes256gcm_open_256b rattlebell 3827.6 4219.4 4560.7 4403.5 4178.4 3947.1 4015.9 4620.7 3657.2 3590.9 3725.7
base64_encode_1mib crates 658666.8 629233.2 742388.2 711189.5 654628.8 650827.7 570513.7 632896.8 639745.4 608710.9 658597.7
base64_encode_1mib new_cargo 910076.5 859763.7 1103426.1 908820.2 885924.4 887358.7 915035.7 984332.5 982272.7 705194.7 1098429.0
base64_encode_1mib new_rattle 1108711.7 1224264.1 1163172.9 1171748.1 1449223.6 1046466.2 1144830.6 1626794.9 932542.8 955011.5 1206735.9
base64_encode_1mib old_cargo 1715134.2 1914969.0 2189552.6 2052512.7 2025685.9 2007203.6 1944446.0 1983735.1 1874207.9 1686711.4 1847185.8
base64_encode_1mib rattlebell 1833628.0 2178002.4 2200524.0 2004866.9 1991779.7 1947697.7 1971188.6 2280068.9 2114270.4 1820788.3 2083764.6
base64_encode_1mib papaonlegs 551369.3 724315.3 621629.8 826897.0 560670.5 621631.5 669900.2 658455.3 826053.6 648404.7 738172.3
base64_decode_1mib crates 614359.3 641413.4 667184.4 647102.1 719569.0 596627.2 717102.1 662462.9 588384.2 637349.3 650440.6
base64_decode_1mib new_cargo 827030.7 836100.2 803366.1 817475.9 843377.4 847933.0 881059.9 1081990.7 1002510.7 827960.0 875796.7
base64_decode_1mib new_rattle 592639.3 556992.4 496765.5 643589.7 624463.5 497817.9 631939.8 540191.6 490217.0 491286.7 541756.2
base64_decode_1mib old_cargo 771307.9 861774.2 872755.7 822332.4 855139.4 791942.8 809021.5 846167.6 796878.3 722894.6 763592.1
base64_decode_1mib rattlebell 8552666.8 9582885.5 8881627.9 8603842.2 8639220.0 8401144.0 8417375.8 10667169.9 8515525.8 7620722.3 9045271.8
base64url_round_trip_32b crates 154.3 154.3 204.3 160.3 162.3 148.8 152.3 170.2 140.0 149.1 153.4
base64url_round_trip_32b new_cargo 335.3 288.6 282.9 314.2 292.6 303.0 309.7 404.4 291.0 273.9 275.8
base64url_round_trip_32b new_rattle 224.4 291.5 224.3 235.5 229.4 216.5 224.9 227.8 225.0 221.2 287.4
base64url_round_trip_32b old_cargo 195.2 202.8 242.9 224.0 238.5 222.6 212.3 231.7 207.2 186.6 221.7
base64url_round_trip_32b rattlebell 260.6 282.4 296.9 270.2 254.3 255.2 287.5 303.8 271.5 232.3 284.9
rs256_verify_2048 crates 21057.1 20960.6 22292.6 20295.4 19707.4 20841.5 19910.8 21453.5 18188.9 19335.5 21062.7
rs256_verify_2048 new_cargo 45505.6 45995.3 47689.1 48556.3 44277.4 46246.8 44393.4 59453.1 51927.4 43705.7 48682.0
rs256_verify_2048 new_rattle 39211.6 41263.1 39185.7 37740.2 38560.0 35431.6 39215.8 37183.8 34888.6 36465.1 71177.9
rs256_verify_2048 old_cargo 42811.3 42302.7 49045.6 45942.4 46489.5 46841.4 44817.3 45779.8 41997.2 39325.6 48904.4
rs256_verify_2048 rattlebell 46832.2 52640.3 48028.6 47511.4 47665.3 44841.8 46050.5 43716.2 51466.0 42832.8 49266.3
rs256_verify_4096 crates 69402.9 75352.6 75489.7 73795.7 71371.2 72004.0 70316.5 74160.0 65436.0 71120.1 85026.7
rs256_verify_4096 new_cargo 170905.4 192116.0 181275.0 216451.9 175533.3 184050.6 172710.3 180209.5 246419.7 189510.4 208091.0
rs256_verify_4096 new_rattle 135965.0 141183.6 149734.2 148139.3 149778.6 140054.5 142780.9 158501.1 147634.0 136307.9 209315.3
rs256_verify_4096 old_cargo 168679.8 151273.5 178490.1 176940.5 170162.2 180301.2 165709.8 169453.7 163966.1 167311.9 154002.7
rs256_verify_4096 rattlebell 207833.9 225253.9 209198.8 213902.5 203005.3 199264.6 203633.8 184091.3 205334.0 190817.7 220074.4
```
