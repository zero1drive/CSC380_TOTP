# CSC380_TOTP

TOTP (RFC 6238) generator, verifier and experiments studying how the acceptance
window trades off usability (clock-offset tolerance) against security.

| Part | Files |
|------|-------|
| 1 — Generator | `totp.h`, `totp.cpp`, `test_totp.cpp` |
| 2 — Verifier | `verifier.h`, `verifier.cpp` |
| 3 — Experiments | `experiments.cpp` → `results.csv` |
| 4 — Demo & integration | `main.cpp`, `Makefile`, results summary |

## Build

Requires a C++17 compiler and Crypto++ (`brew install cryptopp` on macOS,
`sudo apt install libcrypto++-dev` on Ubuntu).

```bash
make            # builds test_totp, experiments (and totp_demo once main.cpp exists)
make test       # RFC 6238 vectors + verifier checks
make results    # reruns all three experiments and writes the CSVs
make clean
```

## Experiment 1 — window vs. clock offset (`results.csv`)

The server verifies at a fixed time; the client's clock is off by
`clock_offset_s` seconds (−90…+90, step 5). Repeated for `window` 0 and 1 and
for several positions inside the server's 30-second step.

CSV columns:

| column | meaning |
|---|---|
| `window` | 0 = current step only, 1 = previous + current + next |
| `position_in_step` | seconds into the server's 30 s step (0–29) |
| `clock_offset_s` | client clock minus server clock, in seconds |
| `accepted` | 1 if the legitimate code was accepted, else 0 |
| `matched_offset` | step that matched (−1, 0, +1); empty if rejected |
| `reason` | verifier reason: `ok`, `no match`, `malformed`, `reused`, `locked` |
| `distinct_valid_codes` | how many different codes the verifier accepts at that moment |

Preliminary result: with window = 0 a legitimate code is accepted only when the
offset keeps the client inside the server's current step (0–29 s of tolerance,
depending on position). With window = 1 every offset within ±30 s is accepted,
and partially up to ±59 s, at the cost of 3 valid codes instead of 1.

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

`reuse_summary.csv` totals these per scenario and window.

Result: 0 of 280 replays were accepted. Every replay sent while the code was
still valid (22 with window 0, 64 with window 1, plus all 7 older-code replays
with window 1) was rejected with reason `reused`, so reuse blocking, not code
expiry, is what stopped them.

Note: Experiment 2 uses `std::uniform_int_distribution`, whose output differs
between standard libraries (libc++ on macOS vs. libstdc++ on Linux), so its
exact numbers can differ slightly by platform. Experiments 1 and 3 use no
randomness and give identical results everywhere.