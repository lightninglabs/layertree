Witness data for the sparse profile is measured on a 6-leaf tree (compressed proofs);
add 41 bytes per additional non-empty sibling (about log2 N in total); the S/65536 row is the measured exit of a member of a 2^16-leaf tree.

| profile | D | transition | script (B) | witness data (B) | control block (B) | total witness (WU) | varops used | sigops |
|---|---|---|---|---|---|---|---|---|
| D | 8 | EXIT_1 (owner) | 1397 | 574 | 129 | 2100 | 2330849 | 1 |
| D | 8 | EXIT_1 (evict) | 1397 | 575 | 129 | 2101 | 2331244 | 1 |
| D | 8 | JOIN_2 | 1137 | 415 | 129 | 1681 | 2280970 | 1 |
| D | 8 | JOIN_0 | 1313 | 498 | 129 | 1940 | 2319452 | 1 |
| D | 8 | JOINK_2 | 2137 | 869 | 129 | 3135 | 2473473 | 1 |
| D | 8 | UPDATE | 1433 | 752 | 129 | 2314 | 2839671 | 2 |
| D | 8 | CLAIM | 2469 | 1026 | 129 | 3624 | 2528447 | 1 |
| D | 8 | EXIT_2 | 2339 | 1085 | 129 | 3553 | 2996728 | 2 |
| D | 8 | EXIT_1 (terminal) | 1397 | 0 | 129 | 1526 | 1498287 | 1 |
| D | 12 | EXIT_1 (owner) | 1749 | 738 | 129 | 2616 | 2407765 | 1 |
| D | 12 | EXIT_1 (evict) | 1749 | 739 | 129 | 2617 | 2408160 | 1 |
| D | 12 | JOIN_2 | 1489 | 579 | 129 | 2197 | 2357886 | 1 |
| D | 12 | JOIN_0 | 1665 | 662 | 129 | 2456 | 2396380 | 1 |
| D | 12 | JOINK_2 | 2841 | 1197 | 129 | 4167 | 2627329 | 1 |
| D | 12 | UPDATE | 1785 | 916 | 129 | 2830 | 2916599 | 2 |
| D | 12 | CLAIM | 3173 | 1358 | 129 | 4660 | 2682315 | 1 |
| D | 12 | EXIT_2 | 3043 | 1413 | 129 | 4585 | 3150584 | 2 |
| D | 12 | EXIT_1 (terminal) | 1749 | 0 | 129 | 1878 | 1575179 | 1 |
| D | 16 | EXIT_1 (owner) | 2101 | 902 | 129 | 3132 | 2484681 | 1 |
| D | 16 | EXIT_1 (evict) | 2101 | 903 | 129 | 3133 | 2485076 | 1 |
| D | 16 | JOIN_2 | 1841 | 743 | 129 | 2713 | 2434802 | 1 |
| D | 16 | JOIN_0 | 2017 | 826 | 129 | 2972 | 2473308 | 1 |
| D | 16 | JOINK_2 | 3545 | 1525 | 129 | 5199 | 2781185 | 1 |
| D | 16 | UPDATE | 2137 | 1080 | 129 | 3346 | 2993527 | 2 |
| D | 16 | CLAIM | 3877 | 1690 | 129 | 5696 | 2836183 | 1 |
| D | 16 | EXIT_2 | 3747 | 1741 | 129 | 5617 | 3304440 | 2 |
| D | 16 | EXIT_1 (terminal) | 2101 | 0 | 129 | 2230 | 1652071 | 1 |
| D | 20 | EXIT_1 (owner) | 2453 | 1066 | 129 | 3648 | 2561597 | 1 |
| D | 20 | EXIT_1 (evict) | 2453 | 1067 | 129 | 3649 | 2561992 | 1 |
| D | 20 | JOIN_2 | 2193 | 907 | 129 | 3229 | 2511718 | 1 |
| D | 20 | JOIN_0 | 2369 | 990 | 129 | 3488 | 2550236 | 1 |
| D | 20 | JOINK_2 | 4249 | 1853 | 129 | 6231 | 2935041 | 1 |
| D | 20 | UPDATE | 2489 | 1244 | 129 | 3862 | 3070455 | 2 |
| D | 20 | CLAIM | 4581 | 2022 | 129 | 6732 | 2990051 | 1 |
| D | 20 | EXIT_2 | 4451 | 2069 | 129 | 6649 | 3458296 | 2 |
| D | 20 | EXIT_1 (terminal) | 2453 | 0 | 129 | 2582 | 1728963 | 1 |
| S | 32 | EXIT_1 (owner) | 5147 | 326 | 129 | 5602 | 3074978 | 1 |
| S | 32 | EXIT_1 (evict) | 5147 | 327 | 129 | 5603 | 3075373 | 1 |
| S | 32 | JOIN_0 | 5131 | 367 | 129 | 5627 | 3073100 | 1 |
| S | 32 | JOINK_2 | 9773 | 606 | 129 | 10508 | 3980769 | 1 |
| S | 32 | UPDATE | 5347 | 547 | 129 | 6023 | 3596390 | 2 |
| S | 32 | CLAIM | 9971 | 688 | 129 | 10788 | 4016373 | 1 |
| S | 32 | EXIT_2 | 9839 | 630 | 129 | 10598 | 4484660 | 2 |
| S | 32 | EXIT_1 (terminal) | 5147 | 0 | 129 | 5276 | 2242843 | 1 |
| S | 64 | EXIT_1 (owner) | 9499 | 326 | 129 | 9954 | 3966661 | 1 |
| S | 64 | EXIT_1 (evict) | 9499 | 327 | 129 | 9955 | 3967056 | 1 |
| S | 64 | JOIN_0 | 9483 | 326 | 129 | 9938 | 3964827 | 1 |
| S | 64 | JOINK_2 | 18477 | 606 | 129 | 19212 | 5763919 | 1 |
| S | 64 | UPDATE | 9699 | 547 | 129 | 10375 | 4488244 | 2 |
| S | 64 | CLAIM | 18675 | 647 | 129 | 19451 | 5800098 | 1 |
| S | 64 | EXIT_2 | 18543 | 671 | 129 | 19343 | 6267721 | 2 |
| S | 64 | EXIT_1 (terminal) | 9499 | 0 | 129 | 9628 | 3134508 | 1 |
| S | 256 | EXIT_1 (owner) | 35611 | 285 | 129 | 36025 | 9296589 | 1 |
| S | 256 | EXIT_1 (evict) | 35611 | 286 | 129 | 36026 | 9296984 | 1 |
| S | 256 | JOIN_0 | 35595 | 367 | 129 | 36091 | 9293755 | 1 |
| S | 256 | JOINK_2 | 70701 | 688 | 129 | 71518 | 16421829 | 1 |
| S | 256 | UPDATE | 35811 | 588 | 129 | 36528 | 9818912 | 2 |
| S | 256 | CLAIM | 70899 | 688 | 129 | 71716 | 16460515 | 1 |
| S | 256 | EXIT_2 | 70767 | 548 | 129 | 71444 | 16927207 | 2 |
| S | 256 | EXIT_1 (terminal) | 35611 | 0 | 129 | 35740 | 8464248 | 1 |
| D | 16 | UPDATE_X | 2144 | 1144 | 129 | 3417 | 3494028 | 3 |
| S | 32 | UPDATE_X | 5354 | 611 | 129 | 6094 | 4096882 | 3 |
| D | 16 | CLAIM_H | 3885 | 1722 | 129 | 5736 | 2840303 | 1 |
| S | 32 | CLAIM_H | 9979 | 515 | 129 | 10623 | 4021511 | 1 |
| D | 16 | SPLIT | 3765 | 1674 | 129 | 5568 | 2816654 | 1 |
| S | 32 | SPLIT | 9859 | 483 | 129 | 10471 | 3997985 | 1 |
| D | 16 | CLAIM_X | 3884 | 1754 | 129 | 5767 | 3336633 | 2 |
| D | 16 | CLAIM_HX | 3892 | 1786 | 129 | 5807 | 3340795 | 2 |
| S | 32 | CLAIM_X | 9978 | 547 | 129 | 10654 | 4517904 | 2 |
| S | 32 | CLAIM_HX | 9986 | 579 | 129 | 10694 | 4522066 | 2 |
| D | 16 | EXIT_1_TOWER | 2207 | 902 | 129 | 3238 | 2496617 | 1 |
| S | 32 | EXIT_1_TOWER | 5253 | 326 | 129 | 5708 | 3086914 | 1 |
| S/bitmap | 32 | EXIT_1 (owner) | 5423 | 330 | 129 | 5882 | 3080946 | 1 |
| S/bitmap | 32 | JOIN_0 | 5407 | 371 | 129 | 5907 | 3079436 | 1 |
| S/bitmap | 64 | EXIT_1 (owner) | 10063 | 334 | 129 | 10526 | 3979013 | 1 |
| S/bitmap | 64 | JOIN_0 | 10047 | 334 | 129 | 10510 | 3977179 | 1 |
| S/65536 | 32 | EXIT_1 (owner) | 5147 | 900 | 129 | 6176 | 3072262 | 1 |
| D/minimal | 8 | EXIT_1 (owner) | 1538 | 566 | 129 | 2233 | 2696051 | 1 |
| D/minimal | 16 | EXIT_1 (owner) | 2378 | 886 | 129 | 3393 | 2855147 | 1 |
| D/subtree | 16 | EVICT_SUBTREE_2 (4 positions) | 2709 | 1051 | 129 | 3889 | 2498069 | 1 |
| D | 16 | EXIT_4 (evictions, for comparison) | 7039 | - | 129 | - | - | 4 |
| D/subtree | 16 | EVICT_SUBTREE_4 (16 positions) | 5281 | 2129 | 129 | 7539 | 2689863 | 1 |
| D | 16 | EXIT_16 (evictions, for comparison) | 26791 | - | 129 | - | - | 16 |
| D/subtree | 16 | EVICT_SUBTREE_6 (64 positions) | 16097 | 6455 | 129 | 22681 | 3552831 | 1 |
| D | 16 | EXIT_64 (evictions, for comparison) | 105847 | - | 129 | - | - | 64 |
| D/subtree | 20 | EVICT_SUBTREE_8 (256 positions) | 60242 | 24401 | 129 | 84772 | 7239651 | 1 |
| D | 20 | EXIT_256 (evictions, for comparison) | 512184 | - | 129 | - | - | 256 |
| D/subtree | 16 | REWRITE_2 (4 positions, mixed) | 2843 | 1528 | 129 | 4500 | 3578674 | 3 |
| D/subtree | 16 | REWRITE_4 (16 positions, mixed) | 5784 | 4099 | 129 | 10012 | 7527477 | 10 |
| D/subtree | 16 | REWRITE_6 (64 positions, mixed) | 18236 | 14104 | 129 | 32469 | 22942248 | 37 |
| D/subtree | 16 | REWRITE_X_4 (16 positions, mixed) | 6082 | 4675 | 129 | 10886 | 12037089 | 19 |
| D/subtree | 16 | REWRITE_4 (16 positions, top-up) | 5784 | 4333 | 129 | 10246 | 3093885 | 1 |
| D/subtree | 16 | REWRITE_4 (16 positions, top-up, amount-only elements) | 5784 | 2605 | 129 | 8518 | 3110461 | 1 |
| D/subtree | 16 | REWRITE_6 (64 positions, top-up) | 18236 | 15387 | 129 | 33752 | 5227781 | 1 |
| D/subtree | 16 | REWRITE_6 (64 positions, top-up, amount-only elements) | 18236 | 8475 | 129 | 26840 | 5294085 | 1 |
| D/subtree | 16 | DETACH_8 | 1548 | 497 | 129 | 2174 | 3152083 | 1 |
| MID/D | 16 | EXIT_1 (owner) | 3371 | 978 | 129 | 4478 | n/a (0xC0) | 1 |
| MID/D | 16 | EXIT_1 (evict) | 3371 | 979 | 129 | 4479 | n/a (0xC0) | 1 |
| MID/D | 16 | JOIN_2 | 2884 | 794 | 129 | 3807 | n/a (0xC0) | 1 |
| MID/D | 16 | JOINK_2 | 5885 | 1637 | 129 | 7651 | n/a (0xC0) | 1 |
| MID/D | 16 | UPDATE | 3479 | 1156 | 129 | 4764 | n/a (0xC0) | 2 |
| MID/D | 16 | CLAIM | 6530 | 1840 | 129 | 8499 | n/a (0xC0) | 1 |
| MID/S | 31 | EXIT_1 (owner) | 9406 | 796 | 129 | 10331 | n/a (0xC0) | 1 |
| MID/S | 31 | EXIT_1 (evict) | 9406 | 797 | 129 | 10332 | n/a (0xC0) | 1 |
| MID/S | 31 | JOIN_0 | 9382 | 783 | 129 | 10294 | n/a (0xC0) | 1 |
| MID/S | 31 | JOINK_2 | 18241 | 1433 | 129 | 19803 | n/a (0xC0) | 1 |
| MID/S | 31 | UPDATE | 9525 | 1002 | 129 | 10656 | n/a (0xC0) | 2 |
| MID/S | 31 | CLAIM | 18600 | 1551 | 129 | 20280 | n/a (0xC0) | 1 |
| MID/D | 16 | UPDATE_X | 3483 | 1225 | 129 | 4837 | n/a (0xC0) | 3 |
| MID/S | 31 | UPDATE_X | 9529 | 1032 | 129 | 10690 | n/a (0xC0) | 3 |
| MID/D | 16 | CLAIM_H | 6538 | 1869 | 129 | 8536 | n/a (0xC0) | 1 |
| MID/S | 31 | CLAIM_H | 18608 | 1446 | 129 | 20183 | n/a (0xC0) | 1 |
| MID/D | 16 | SPLIT | 6375 | 1821 | 129 | 8325 | n/a (0xC0) | 1 |
| MID/S | 31 | SPLIT | 18445 | 1420 | 129 | 19994 | n/a (0xC0) | 1 |
| MID/D | 16 | CLAIM_X | 6534 | 1901 | 129 | 8564 | n/a (0xC0) | 2 |
| MID/D | 16 | CLAIM_HX | 6542 | 1933 | 129 | 8604 | n/a (0xC0) | 2 |
| MID/S | 31 | CLAIM_X | 18604 | 1483 | 129 | 20216 | n/a (0xC0) | 2 |
| MID/S | 31 | CLAIM_HX | 18612 | 1515 | 129 | 20256 | n/a (0xC0) | 2 |
| MID/D | 16 | EXIT_1_TOWER | 3492 | 978 | 129 | 4599 | n/a (0xC0) | 1 |
| MID/S | 31 | EXIT_1_TOWER | 9527 | 796 | 129 | 10452 | n/a (0xC0) | 1 |
| MID/D | 16 | DETACH_8 | 2174 | 534 | 129 | 2837 | n/a (0xC0) | 1 |
| MID/D | 16 | EVICT_SUBTREE_2 (4 positions, every fifth exited) | 4185 | 1157 | 129 | 5471 | n/a (0xC0) | 1 |
| MID/D | 16 | EVICT_SUBTREE_4 (16 positions, every fifth exited) | 8041 | 2417 | 129 | 10587 | n/a (0xC0) | 1 |
| MID/D | 16 | EVICT_SUBTREE_6 (64 positions, every fifth exited) | 24425 | 7461 | 129 | 32015 | n/a (0xC0) | 1 |
| MID/D | 16 | EVICT_SUBTREE_5 (32 positions, all occupied) | 13449 | 4907 | 129 | 18485 | n/a (0xC0) | 1 |
| MID/D | 16 | REWRITE_2 (4 positions, mixed) | 5047 | 1642 | 129 | 6818 | n/a (0xC0) | 3 |
| MID/D | 16 | REWRITE_4 (16 positions, mixed) | 11556 | 4436 | 129 | 16121 | n/a (0xC0) | 10 |
| MID/D | 16 | REWRITE_X_4 (16 positions, mixed) | 11716 | 5012 | 129 | 16857 | n/a (0xC0) | 19 |
| MID/D | 16 | REWRITE_5 (32 positions, update) | 20522 | 10787 | 129 | 31438 | n/a (0xC0) | 33 |
| MID/D | 16 | REWRITE_5 (32 positions, exit) | 20522 | 6851 | 129 | 27502 | n/a (0xC0) | 33 |
| MID/D | 16 | REWRITE_5 (32 positions, top-up) | 20522 | 8739 | 129 | 29390 | n/a (0xC0) | 1 |
| MID/D | 16 | REWRITE_5 (32 positions, top-up, amount-only slots) | 20522 | 5027 | 129 | 25678 | n/a (0xC0) | 1 |
| MIN/D | 16 | EXIT_1 (owner) | 3668 | 1175 | 129 | 4972 | n/a (0xC0) | 2 |
| MIN/D | 16 | SPLIT | 6683 | 2018 | 129 | 8830 | n/a (0xC0) | 2 |
| CCV/D | 16 | EXIT_1 (owner) | 1722 | 838 | 129 | 2689 | 2319297 | 1 |
| CCV/D | 16 | EXIT_1 (evict) | 1722 | 839 | 129 | 2690 | 2319708 | 1 |
| CCV/D | 16 | EXIT_1 (terminal) | 1722 | 837 | 129 | 2688 | 1819116 | 1 |
| CCV/D | 16 | JOIN_2 | 1462 | 679 | 129 | 2270 | 1769620 | 1 |
| CCV/D | 16 | JOINK_2 | 3166 | 1461 | 129 | 4756 | 2116003 | 1 |
| CCV/D | 16 | UPDATE | 1766 | 1016 | 129 | 2911 | 2328505 | 2 |
| CCV/D | 16 | EXIT_2 | 3368 | 1677 | 129 | 5174 | 3638843 | 2 |
| CCV/D | 16 | EVICT_SUBTREE_1 | 1968 | 681 | 129 | 2778 | 1797718 | 1 |
| CCV/D | 16 | UPDATE_X | 1773 | 1080 | 129 | 2982 | 2829006 | 3 |
| CCV/D | 16 | SPLIT | 3384 | 1610 | 129 | 5123 | 2151472 | 1 |
| CCV/S | 32 | EXIT_1 (owner) | 4768 | 262 | 129 | 5159 | 2909594 | 1 |
| CCV/S | 32 | EXIT_1 (evict) | 4768 | 263 | 129 | 5160 | 2910005 | 1 |
| CCV/S | 32 | EXIT_1 (terminal) | 4768 | 180 | 129 | 5077 | 2409888 | 1 |
| CCV/S | 32 | JOIN_0 | 4752 | 303 | 129 | 5184 | 2407918 | 1 |
| CCV/S | 32 | JOINK_2 | 9394 | 542 | 129 | 10065 | 3315587 | 1 |
| CCV/S | 32 | UPDATE | 4976 | 483 | 129 | 5588 | 2931368 | 2 |
| CCV/S | 32 | EXIT_2 | 9460 | 566 | 129 | 10155 | 4819006 | 2 |
| CCV/S | 32 | UPDATE_X | 4983 | 547 | 129 | 5659 | 3431860 | 3 |
| CCV/S | 32 | SPLIT | 9478 | 419 | 129 | 10026 | 3332803 | 1 |
| CCV-c0/D | 16 | EXIT_1 (owner, c0) | 3009 | 914 | 129 | 4052 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | EXIT_1 (evict, c0) | 3009 | 915 | 129 | 4053 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | EXIT_1 (terminal, c0) | 3009 | 904 | 129 | 4042 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | JOIN_2 (c0) | 2519 | 730 | 129 | 3378 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | UPDATE (c0) | 3122 | 1092 | 129 | 4343 | n/a (0xC0) | 2 |
| CCV-c0/D | 16 | UPDATE_X (c0) | 3126 | 1156 | 129 | 4411 | n/a (0xC0) | 3 |
| CCV-c0/D | 16 | EXIT_2 (c0) | 5894 | 1824 | 129 | 7847 | n/a (0xC0) | 2 |
| CCV-c0/S | 31 | EXIT_1 (owner, c0) | 9044 | 732 | 129 | 9905 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | EXIT_1 (evict, c0) | 9044 | 733 | 129 | 9906 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | EXIT_1 (terminal, c0) | 9044 | 656 | 129 | 9829 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | JOIN_0 (c0) | 9017 | 719 | 129 | 9865 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | UPDATE (c0) | 9168 | 905 | 129 | 10202 | n/a (0xC0) | 2 |
| CCV-c0/S | 31 | UPDATE_X (c0) | 9172 | 969 | 129 | 10270 | n/a (0xC0) | 3 |
| CCV-c0/S | 31 | EXIT_2 (c0) | 17964 | 1443 | 129 | 19536 | n/a (0xC0) | 2 |
| CCV/D | 16 | EVICT_SUBTREE_2 (4 positions, every fifth exited) | 2346 | 987 | 129 | 3462 | 3332386 | 1 |
| CCV/D | 16 | EVICT_SUBTREE_4 (16 positions, every fifth exited) | 4966 | 2065 | 129 | 7160 | 8522510 | 1 |
| CCV/D | 16 | EVICT_SUBTREE_6 (64 positions, every fifth exited) | 15974 | 6391 | 129 | 22494 | 28379132 | 1 |
| CCV-c0/D | 16 | EVICT_SUBTREE_2 (4 positions, every fifth exited) | 3836 | 1093 | 129 | 5058 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | EVICT_SUBTREE_4 (16 positions, every fifth exited) | 7740 | 2353 | 129 | 10222 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | EVICT_SUBTREE_6 (64 positions, every fifth exited) | 24316 | 7397 | 129 | 31842 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | SPLIT | 6008 | 1757 | 129 | 7894 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | SPLIT | 18078 | 1356 | 129 | 19563 | n/a (0xC0) | 1 |
| CCV/D | 16 | CLAIM | 3496 | 1626 | 129 | 5251 | 2170959 | 1 |
| CCV/D | 16 | CLAIM_H | 3504 | 1658 | 129 | 5291 | 2175121 | 1 |
| CCV/S | 32 | CLAIM | 9590 | 419 | 129 | 10138 | 3352194 | 1 |
| CCV/S | 32 | CLAIM_H | 9598 | 451 | 129 | 10178 | 3356356 | 1 |
| CCV-c0/D | 16 | CLAIM | 6163 | 1773 | 129 | 8065 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | CLAIM_H | 6171 | 1805 | 129 | 8105 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | CLAIM | 18233 | 1350 | 129 | 19712 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | CLAIM_H | 18241 | 1382 | 129 | 19752 | n/a (0xC0) | 1 |
| CCV/D | 16 | CLAIM_X | 3503 | 1690 | 129 | 5322 | 2671451 | 2 |
| CCV/D | 16 | CLAIM_HX | 3511 | 1722 | 129 | 5362 | 2675613 | 2 |
| CCV/S | 32 | CLAIM_X | 9597 | 483 | 129 | 10209 | 3852722 | 2 |
| CCV/S | 32 | CLAIM_HX | 9605 | 515 | 129 | 10249 | 3856884 | 2 |
| CCV-c0/D | 16 | CLAIM_X | 6167 | 1837 | 129 | 8133 | n/a (0xC0) | 2 |
| CCV-c0/D | 16 | CLAIM_HX | 6175 | 1869 | 129 | 8173 | n/a (0xC0) | 2 |
| CCV-c0/S | 31 | CLAIM_X | 18237 | 1419 | 129 | 19785 | n/a (0xC0) | 2 |
| CCV-c0/S | 31 | CLAIM_HX | 18245 | 1451 | 129 | 19825 | n/a (0xC0) | 2 |
| CCV/D | 16 | DETACH_8 | 979 | 433 | 129 | 1541 | 2154472 | 1 |
| CCV-c0/D | 16 | DETACH_8 | 1631 | 470 | 129 | 2230 | n/a (0xC0) | 1 |
| CCV/D | 16 | REWRITE_2 (4 positions, mixed) | 2488 | 1464 | 129 | 4081 | 3413485 | 3 |
| CCV/D | 16 | REWRITE_4 (16 positions, mixed) | 5477 | 4035 | 129 | 9641 | 7862121 | 10 |
| CCV/D | 16 | REWRITE_X_4 (16 positions, mixed) | 5775 | 4611 | 129 | 10515 | 12371733 | 19 |
| CCV/D | 16 | REWRITE_6 (64 positions, mixed) | 18121 | 14040 | 129 | 32290 | 26775723 | 37 |
| CCV/D | 16 | REWRITE_6 (64 positions, update) | 18121 | 19419 | 129 | 37669 | 36573255 | 65 |
| CCV/D | 16 | REWRITE_6 (64 positions, exit) | 18121 | 11995 | 129 | 30245 | 67828173 | 65 |
| CCV-c0/D | 16 | REWRITE_2 (4 positions, mixed) | 4706 | 1578 | 129 | 6413 | n/a (0xC0) | 3 |
| CCV-c0/D | 16 | REWRITE_4 (16 positions, mixed) | 11263 | 4372 | 129 | 15764 | n/a (0xC0) | 10 |
| CCV-c0/D | 16 | REWRITE_X_4 (16 positions, mixed) | 11423 | 4948 | 129 | 16500 | n/a (0xC0) | 19 |
| CCV-c0/D | 16 | REWRITE_5 (32 positions, update) | 20293 | 10723 | 129 | 31145 | n/a (0xC0) | 33 |
| CCV-c0/D | 16 | REWRITE_5 (32 positions, exit) | 20293 | 6787 | 129 | 27209 | n/a (0xC0) | 33 |
| CCV/D | 16 | REWRITE_6 (64 positions, top-up) | 18121 | 15323 | 129 | 33573 | 4562759 | 1 |
| CCV/D | 16 | REWRITE_6 (64 positions, top-up, amount-only elements) | 18121 | 8411 | 129 | 26661 | 4629063 | 1 |
| CCV-c0/D | 16 | REWRITE_5 (32 positions, top-up) | 20293 | 8675 | 129 | 29097 | n/a (0xC0) | 1 |
| CCV-c0/D | 16 | REWRITE_5 (32 positions, top-up, amount-only elements) | 20293 | 4963 | 129 | 25385 | n/a (0xC0) | 1 |
| CCV/D | 16 | EXIT_1_TOWER | 1832 | 838 | 129 | 2799 | 2331249 | 1 |
| CCV/S | 32 | EXIT_1_TOWER | 4878 | 262 | 129 | 5269 | 2921546 | 1 |
| CCV-c0/D | 16 | EXIT_1_TOWER | 3130 | 914 | 129 | 4173 | n/a (0xC0) | 1 |
| CCV-c0/S | 31 | EXIT_1_TOWER | 9165 | 732 | 129 | 10026 | n/a (0xC0) | 1 |
