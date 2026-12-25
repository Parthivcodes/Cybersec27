# SentinelFlow upload evaluation

These are development-informed comparisons. No untouched external test remains. The first four tables use rows excluded from the new fit. All captures were examined previously. The last three tables include development data and measure reproduction only.

The baseline used 78,589 CIC-IDS2017 flows. The new classifier used 171,824 distinct flows across 2017 and 2018. Both are 64-tree random forests. All predictions below exclude Isolation Forest review flags. A dash means a rate is undefined. The final five columns give predicted counts by actual class.

## How the rows were separated

2018 rows were grouped by the eight compact inputs rounded to whole units. The fixed pandas group hash modulo five selected remainder zero for testing, excluding keys in the baseline training data. This deterministic assignment yielded uneven group sizes and class proportions. It is not a random 20% sample. All members of each held group were excluded from fitting across both years. Related flows can still cross groups. Source files lack reliable session identifiers. No model settings were chosen from these holdout results.

Friday 2018 had 1,048,574 valid rows. Of those, 188,489 were reserved, 858,332 available for development and 1,753 excluded to protect Friday 2017 test groups. March had 211,618 valid rows, 130,692 reserved and 80,920 available for development. The grouped Friday copy contributed no training data. The fit sampled up to 25,000 unique rows per 2018 source and family, excluding conflicting vectors. Only 45 distinct SlowHTTPTest rows entered training. The many repeated examples make the high recall sensitive to capture-specific patterns.

The original Friday 2017 test contained 13,197 rows. The eight-feature model scored 99.73% on it. The paired comparison uses 13,185 with usable extended features. Matching the original training inputs to extended features retained 78,500 of 78,589 before group exclusions. The Monday benign check excludes keys seen in either training set. Monday has been used for previous evaluations.

Labels are used only in fitting and evaluation. Both Hulk and SlowHTTPTest map to DoS. The input has no trustworthy unit declaration. The uploader assumes microseconds and checks integer counts and consistency of duration with mean inter-arrival time. Consistent rescaling of both time columns can escape detection. Initial window -1 is encoded as 65536 for missing. Window values and flags can reflect local devices or capture software. No claim about another network follows from these scores.

## Reserved rows

### 2017 Friday · 13,185 rows

Before accuracy 99.727%, benign false-positive rate 0.401%.

After accuracy 99.742%, benign false-positive rate 0.369%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 99.855% | 99.599% | 6214 | 17 | 0 | 8 | 0 |
| before | Bot | 94.551% | 99.327% | 2 | 295 | 0 | 0 | 0 |
| before | DDoS | 100.000% | 99.936% | 4 | 0 | 6245 | 0 | 0 |
| before | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | PortScan | 100.000% | 98.750% | 3 | 0 | 0 | 2 | 395 |
| after | BENIGN | 99.855% | 99.631% | 6216 | 16 | 0 | 7 | 0 |
| after | Bot | 94.839% | 98.990% | 3 | 294 | 0 | 0 | 0 |
| after | DDoS | 100.000% | 99.952% | 3 | 0 | 6246 | 0 | 0 |
| after | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | PortScan | 100.000% | 98.750% | 3 | 0 | 0 | 2 | 395 |

### IDS2018-Friday-full.csv · 188,489 rows

Before accuracy 51.169%, benign false-positive rate 0.026%.

After accuracy 99.986%, benign false-positive rate 0.030%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 49.353% | 99.974% | 89669 | 0 | 0 | 23 | 0 |
| before | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 99.662% | 6.861% | 92019 | 0 | 0 | 6778 | 0 |
| before | PortScan | — | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 100.000% | 99.970% | 89665 | 0 | 0 | 27 | 0 |
| after | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 99.973% | 100.000% | 0 | 0 | 0 | 98797 | 0 |
| after | PortScan | — | — | 0 | 0 | 0 | 0 | 0 |

### March-Bot-grouped.csv · 130,692 rows

Before accuracy 71.599%, benign false-positive rate 0.538%.

After accuracy 95.043%, benign false-positive rate 0.286%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 71.939% | 99.462% | 93574 | 0 | 0 | 498 | 8 |
| before | Bot | — | 0.000% | 36500 | 0 | 0 | 112 | 0 |
| before | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 93.791% | 99.714% | 93811 | 134 | 0 | 11 | 124 |
| after | Bot | 99.561% | 83.038% | 6210 | 30402 | 0 | 0 | 0 |
| after | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |

### 2017 Monday · 504,771 rows

Before accuracy 99.703%, benign false-positive rate 0.297%.

After accuracy 99.814%, benign false-positive rate 0.186%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 100.000% | 99.703% | 503274 | 35 | 85 | 1045 | 332 |
| before | Bot | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | DDoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 100.000% | 99.814% | 503830 | 7 | 73 | 849 | 12 |
| after | Bot | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | DDoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |

## Whole-file checks with training overlap

### IDS2018-Friday-full.csv · 1,048,574 rows

Before accuracy 45.706%, benign false-positive rate 0.021%.

After accuracy 99.989%, benign false-positive rate 0.025%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 43.969% | 99.979% | 446680 | 0 | 0 | 92 | 0 |
| before | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 99.718% | 5.413% | 569224 | 0 | 0 | 32578 | 0 |
| before | PortScan | — | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 100.000% | 99.975% | 446661 | 0 | 0 | 108 | 3 |
| after | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 99.982% | 100.000% | 1 | 0 | 0 | 601801 | 0 |
| after | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |

### March-Bot-grouped.csv · 211,618 rows

Before accuracy 71.985%, benign false-positive rate 0.433%.

After accuracy 96.930%, benign false-positive rate 0.188%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 72.252% | 99.567% | 152333 | 0 | 0 | 647 | 16 |
| before | Bot | — | 0.000% | 58504 | 0 | 0 | 117 | 1 |
| before | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| before | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 96.092% | 99.812% | 152709 | 142 | 0 | 16 | 129 |
| after | Bot | 99.730% | 89.407% | 6210 | 52412 | 0 | 0 | 0 |
| after | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 0.000% | — | 0 | 0 | 0 | 0 | 0 |
| after | PortScan | 0.000% | — | 0 | 0 | 0 | 0 | 0 |

### SentinelFlow-Friday-2018-grouped.csv · 189,483 rows

Before accuracy 50.855%, benign false-positive rate 0.026%.

After accuracy 99.986%, benign false-positive rate 0.030%.

| Model | Actual | Precision | Recall | BENIGN | Bot | DDoS | DoS | PortScan |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| before | BENIGN | 49.011% | 99.974% | 89488 | 0 | 0 | 23 | 0 |
| before | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| before | DoS | 99.667% | 6.876% | 93098 | 0 | 0 | 6874 | 0 |
| before | PortScan | — | — | 0 | 0 | 0 | 0 | 0 |
| after | BENIGN | 100.000% | 99.970% | 89484 | 0 | 0 | 27 | 0 |
| after | Bot | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DDoS | — | — | 0 | 0 | 0 | 0 | 0 |
| after | DoS | 99.973% | 100.000% | 0 | 0 | 0 | 99972 | 0 |
| after | PortScan | — | — | 0 | 0 | 0 | 0 | 0 |

## Additional Wednesday check

Both classifiers were tested on 15,712 Wednesday attack records after excluding rounded compact feature groups appearing in the baseline training set or either complete 2018 training source. These files had been evaluated previously. GoldenEye was excluded from fitting. The extended fit included SlowHTTPTest from 2018, so the Wednesday SlowHTTPTest rows check transfer across years. This attack-only subset cannot measure benign false positives or deployment precision.

| Actual attack | Model | Predicted benign | Predicted DoS | Predicted PortScan | DoS recall |
|---|---|---:|---:|---:|---:|
| GoldenEye | Before | 5,407 | 4,806 | 0 | 47.06% |
| GoldenEye | After | 8,332 | 1,881 | 0 | 18.42% |
| SlowHTTPTest | Before | 4,713 | 784 | 2 | 14.26% |
| SlowHTTPTest | After | 3,555 | 1,942 | 2 | 35.32% |

No rows were predicted as Bot or DDoS. Combined DoS recall decreased from 5,590/15,712 (35.58%) to 3,823/15,712 (24.33%). This regression limits claims about unfamiliar attacks.

## Why past figures differ

The Friday-only 2017 model trained on 39,589 records reproduced 99.78% on the 13,197-row Friday 2017 split. It predicted benign on every full Friday 2018 row, yielding 42.61%. The expanded 2017 baseline reproduced 99.73% on that same 2017 split and 45.71% on full Friday 2018. The 43.74% figure could not be linked to a saved run or reproduced. The supplied March report used a different 29-feature model and included training-day traffic.

The grouped Friday 2018 median Hulk flow lasted 12,256 microseconds and carried zero forward bytes. The Wednesday 2017 median Hulk flow lasted 84,929,190 microseconds and carried 334 forward bytes. On both grouped files, the small upload and Wednesday, all defined ratios of mean inter-arrival time times packet gaps to duration were within 2% of one. That checks internal consistency only. Schema aliases and numeric parsing alone cannot resolve this shift.
