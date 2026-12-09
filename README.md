# CSC380_TOTP

TOTP (RFC 6238) generator, verifier and experiments studying how the acceptance
window trades off usability (clock-offset tolerance) against security
(guessing and replay).

| Part | Files |
|------|-------|
| 1 — Generator | `totp.h`, `totp.cpp`, `test_totp.cpp` |
| 2 — Verifier | `verifier.h`, `verifier.cpp` |
| 3 — Experiments | `experiments.cpp` → CSV files below |
| 4 — Demo & integration | `main.cpp`, `Makefile`, `generate_summary.ps1` |

HMAC-SHA-1 is written by hand in `totp.cpp` (RFC 2104); only SHA-1 comes from
Crypto++.

## Build

Requires a C++17 compiler and Crypto++ (`brew install cryptopp` on macOS,
`sudo apt install libcrypto++-dev` on Ubuntu).

```bash
make            # builds test_totp, experiments and totp_demo
make test       # RFC 6238 vectors + verifier checks
make results    # reruns all three experiments and writes the CSVs
./totp_demo     # interactive demo: generate/verify codes, change window and clock offset
make clean
```

| experiment | per-trial CSV | summary CSV |
|---|---|---|
| 1 — clock offset | `results.csv` | `acceptance_summary.csv` |
| 2 — guessing | `guessing_results.csv` | `guessing_summary.csv` |
| 3 — reuse | `reuse_results.csv` | `reuse_summary.csv` |

## Experiment 1 — window vs. clock offset (`results.csv`)

The server verifies at a fixed time; the client's clock is off by
`clock_offset_s` seconds (−90…+90, step 5). Repeated for `window` 0 and 1 and
for 7 positions inside the server's 30-second step (518 trials).

| column | meaning |
|---|---|
| `window` | 0 = current step only, 1 = previous + current + next |
| `position_in_step` | seconds into the server's 30 s step (0–29) |
| `clock_offset_s` | client clock minus server clock, in seconds |
| `accepted` | 1 if the legitimate code was accepted, else 0 |
| `matched_offset` | step that matched (−1, 0, +1); empty if rejected |
| `reason` | verifier reason: `ok`, `no match`, `malformed`, `reused`, `locked` |
| `distinct_valid_codes` | how many different codes the verifier accepts at that moment |

`acceptance_summary.csv` gives the acceptance percent per window and offset.

Result: with window = 0 a legitimate code is accepted only when the offset
keeps the client inside the server's current step (100% at 0 s, 43–57% at
15 s off, 0% at 30 s or more). With window = 1 every offset within ±30 s is
accepted, and partially up to ±55 s, at the cost of 3 valid codes instead of 1.

## Experiment 2 — guessing with and without an attempt limit (`guessing_results.csv`)

An attacker who does not know the secret sends random 6-digit codes at 10
guesses per second for one hour (at most 36,000 guesses, about as long as the
AuthQuake attack). Tested for `window` 0 and 1, each with no attempt limit, the
NIST maximum of 100, and a strict limit of 10. 200 trials per setting, each with
its own random secret and start time; fixed seed 380.

| column | meaning |
|---|---|
| `window` | 0 or 1 |
| `max_failures` | attempt limit before the account locks (0 = no limit) |
| `trial` | trial number (1–200) |
| `guesses_made` | guesses sent before success, lockout or the hour ending |
| `locked` | 1 if the account locked |
| `success` | 1 if a guess was accepted |
| `guesses_to_success` | which guess got in; empty if none did |

`guessing_summary.csv` gives per setting the average guesses, successes, the
simulated success rate and the expected rate `1 − (1 − (2w+1)/10^6)^n`, where n
is the number of guesses allowed.

| window | limit | successes / 200 | simulated | expected |
|---|---|---|---|---|
| 0 | none | 12 | 6.00% | 3.54% |
| 0 | 100 | 0 | 0% | 0.01% |
| 0 | 10 | 0 | 0% | 0.001% |
| 1 | none | 22 | 11.00% | 10.24% |
| 1 | 100 | 0 | 0% | 0.03% |
| 1 | 10 | 0 | 0% | 0.003% |

Result: without a limit, one hour of guessing breaks in about 4–6% of the time
with window 0 and about 10–11% with window 1. Window 1 roughly triples the
attacker's chance, but an attempt limit is what actually stops guessing: with a
limit of 100 the attacker gets 100 tries and the risk drops to 0.01–0.03%.

## Experiment 3 — reusing a code (`reuse_results.csv`)

A real user logs in with a correct code; an attacker who saw it sends the same
code again 0–90 s later (step 5), for `window` 0 and 1 and the same positions
inside the step as Experiment 1. A second scenario sends the code from the step
*before* the login code, which window 1 would otherwise accept. A fresh verifier
with no reuse history is used as a control to tell whether the code was still
valid at the moment of the replay.

| column | meaning |
|---|---|
| `scenario` | `same_code` = replay the login code; `older_code` = replay the previous step's code |
| `window` | 0 or 1 |
| `position_in_step` | seconds into the 30 s step when the user logged in |
| `replay_delay_s` | seconds between the real login and the replay |
| `login_accepted` | 1 if the real login succeeded |
| `valid_without_blocking` | 1 if a verifier with no reuse history would have accepted the replay |
| `replay_accepted` | 1 if the replay got in (should always be 0) |
| `replay_reason` | `reused` (blocked by the reuse rule) or `no match` (code already expired) |

`reuse_summary.csv` totals these per scenario and window:

| scenario | window | replays | accepted | still valid | blocked as `reused` | expired |
|---|---|---|---|---|---|---|
| same_code | 0 | 133 | 0 | 22 | 22 | 111 |
| same_code | 1 | 133 | 0 | 64 | 64 | 69 |
| older_code | 0 | 7 | 0 | 0 | 0 | 7 |
| older_code | 1 | 7 | 0 | 7 | 7 | 0 |

Result: 0 of 280 replays were accepted. Every replay sent while the code was
still valid (22 with window 0, 64 with window 1, plus all 7 older-code replays
with window 1) was rejected with reason `reused`, so reuse blocking, not code
expiry, is what stopped them.

## Reproducibility

Experiments 1 and 3 use no randomness and give identical results everywhere.
Experiment 2 uses a fixed seed, but `std::uniform_int_distribution` differs
between standard libraries (libc++ on macOS vs. libstdc++ on Linux), so its
exact numbers can differ slightly by platform. The CSVs in the repo were made on
macOS.
