// Experiment 1: acceptance window vs. clock offset
//
// The server checks a code at a fixed serverTime. The client's clock is off by
// `clock_offset_s` seconds, so the client generates its code at
// serverTime + clock_offset_s. We test window = 0 (current step only) and
// window = 1 (previous, current, next) at several positions inside the
// server's 30-second step, and record whether the legitimate code is accepted
// and how many distinct codes the verifier would accept at that moment.
//
// Experiment 2: guessing with and without an attempt limit
//
// An attacker who does not know the secret sends random 6-digit codes at a
// fixed rate for one hour. We test window = 0 and 1, each with no attempt
// limit, the NIST maximum of 100, and a strict limit of 10, and record how many
// guesses the verifier allowed and whether any guess got in.
//
// Experiment 3: reusing a code (replay)
//
// A real user logs in with a correct code. An attacker who saw that code
// (shoulder-surfing, phishing, a keylogger) sends the same code again
// 0 to 90 seconds later. We test window = 0 and 1 at several positions inside
// the 30-second step and record whether the replay is rejected and why. A
// fresh verifier with no reuse history is used as a control to show whether
// the code was still valid at that moment, i.e. whether reuse blocking is what
// stopped the attacker. A second scenario replays the code from the step
// BEFORE the one the user logged in with, which window = 1 would otherwise
// still accept.
//
// Usage: ./experiments [results.csv]
// Writes results.csv and acceptance_summary.csv (Experiment 1),
// guessing_results.csv and guessing_summary.csv (Experiment 2), and
// reuse_results.csv and reuse_summary.csv (Experiment 3).

#include "totp.h"
#include "verifier.h"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

const std::string kSecret = "12345678901234567890";  // RFC 6238 SHA-1 test key
const int kStep = 30;
const uint64_t kBaseStep = 41152263;  // step containing t = 1234567890 (fixed for reproducibility)

const std::vector<int> kWindows = {0, 1};
const std::vector<int> kPositions = {0, 5, 10, 15, 20, 25, 29};
const int kMinOffset = -90;
const int kMaxOffset = 90;
const int kOffsetStride = 5;

// Experiment 2 settings
const int kGuessesPerSecond = 10;
const int kAttackSeconds = 60 * 60;  // one hour, about as long as the AuthQuake attack
const int kMaxGuesses = kGuessesPerSecond * kAttackSeconds;  // 36,000
const std::vector<int> kAttemptLimits = {0, 100, 10};  // 0 = no limit, 100 = NIST maximum
const int kTrials = 200;
const unsigned kSeed = 380;  // fixed seed so every run gives the same results

// Experiment 3 settings
const int kMaxReplayDelay = 90;   // replay up to 90 s after the real login
const int kReplayDelayStride = 5;

// Number of distinct codes the verifier accepts at serverTime with this window.
int distinctValidCodes(uint64_t serverTime, int window) {
    const int64_t current = static_cast<int64_t>(serverTime / kStep);
    std::set<std::string> codes;
    for (int k = -window; k <= window; ++k) {
        const int64_t step = current + k;
        if (step < 0) continue;
        codes.insert(generate_totp(kSecret, static_cast<uint64_t>(step) * kStep, kStep));
    }
    return static_cast<int>(codes.size());
}

// Percent with at most 2 decimals and no trailing zeros (14.29, 100, 0),
// the same format the PowerShell summary script produced.
std::string formatPercent(double value) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2) << value;
    std::string s = oss.str();
    s.erase(s.find_last_not_of('0') + 1);
    if (s.back() == '.') s.pop_back();
    return s;
}

// Write one CSV row with every field in quotes.
void writeQuotedRow(std::ofstream& out, const std::vector<std::string>& fields) {
    for (size_t i = 0; i < fields.size(); ++i) {
        out << '"' << fields[i] << '"' << (i + 1 < fields.size() ? "," : "\n");
    }
}

int runClockOffsetExperiment(const std::string& outPath) {
    std::ofstream out(outPath);
    if (!out) {
        std::cerr << "Cannot open " << outPath << " for writing\n";
        return 1;
    }

    out << "window,position_in_step,clock_offset_s,accepted,matched_offset,reason,"
           "distinct_valid_codes\n";

    // window -> offset -> (accepted count, total count)
    std::map<int, std::map<int, std::pair<int, int>>> summary;
    int rows = 0;

    for (int window : kWindows) {
        for (int pos : kPositions) {
            const uint64_t serverTime = kBaseStep * kStep + pos;
            const int distinct = distinctValidCodes(serverTime, window);

            for (int offset = kMinOffset; offset <= kMaxOffset; offset += kOffsetStride) {
                const uint64_t clientTime = static_cast<uint64_t>(
                    static_cast<int64_t>(serverTime) + offset);
                const std::string code = generate_totp(kSecret, clientTime, kStep);

                // Fresh verifier per trial so reuse blocking doesn't affect results.
                TotpVerifier verifier(kSecret, window);
                const VerifyResult r = verifier.verify(code, serverTime);

                out << window << ',' << pos << ',' << offset << ','
                    << (r.accepted ? 1 : 0) << ','
                    << (r.accepted ? std::to_string(r.matchedOffset) : "") << ','
                    << r.reason << ',' << distinct << '\n';

                auto& cell = summary[window][offset];
                cell.first += r.accepted ? 1 : 0;
                cell.second += 1;
                ++rows;
            }
        }
    }

    // acceptance_summary.csv: acceptance rate for each window and offset
    std::ofstream summaryOut("acceptance_summary.csv");
    if (!summaryOut) {
        std::cerr << "Cannot open acceptance_summary.csv for writing\n";
        return 1;
    }
    writeQuotedRow(summaryOut, {"window", "clock_offset_s", "accepted_trials",
                                "total_trials", "acceptance_percent"});
    for (int w : kWindows) {
        for (int offset = kMinOffset; offset <= kMaxOffset; offset += kOffsetStride) {
            const auto& c = summary[w][offset];
            writeQuotedRow(summaryOut, {std::to_string(w), std::to_string(offset),
                                        std::to_string(c.first), std::to_string(c.second),
                                        formatPercent(100.0 * c.first / c.second)});
        }
    }

    std::cout << "Experiment 1: wrote " << rows << " rows to " << outPath
              << " and the summary to acceptance_summary.csv\n\n";
    std::cout << "Acceptance rate of a legitimate code by clock offset\n"
              << "(averaged over positions ";
    for (size_t i = 0; i < kPositions.size(); ++i) {
        std::cout << kPositions[i] << (i + 1 < kPositions.size() ? "," : "");
    }
    std::cout << " s into the 30 s step)\n\n";

    std::cout << std::setw(10) << "offset_s";
    for (int w : kWindows) std::cout << std::setw(12) << ("window=" + std::to_string(w));
    std::cout << '\n';
    for (int offset = kMinOffset; offset <= kMaxOffset; offset += kOffsetStride) {
        std::cout << std::setw(10) << offset;
        for (int w : kWindows) {
            const auto& c = summary[w][offset];
            std::cout << std::setw(11) << std::fixed << std::setprecision(0)
                      << (100.0 * c.first / c.second) << '%';
        }
        std::cout << '\n';
    }

    std::cout << "\nDistinct codes accepted at any moment: ";
    for (int w : kWindows) {
        std::cout << "window=" << w << " -> "
                  << distinctValidCodes(kBaseStep * kStep, w) << "  ";
    }
    std::cout << "\n\n";
    return 0;
}

int runGuessingExperiment() {
    std::ofstream trialsOut("guessing_results.csv");
    std::ofstream summaryOut("guessing_summary.csv");
    if (!trialsOut || !summaryOut) {
        std::cerr << "Cannot open the guessing CSV files for writing\n";
        return 1;
    }
    trialsOut << "window,max_failures,trial,guesses_made,locked,success,guesses_to_success\n";
    summaryOut << "window,max_failures,trials,avg_guesses_made,successes,"
                  "success_rate_percent,expected_success_percent\n";

    std::mt19937 rng(kSeed);
    std::uniform_int_distribution<int> guessDigits(0, 999999);
    std::uniform_int_distribution<int> secretByte(0, 255);
    // random start time between 2023 and 2026 so trials don't share time steps
    std::uniform_int_distribution<uint64_t> startTime(1700000000ULL, 1790000000ULL);

    std::cout << "Experiment 2: random guessing for " << kAttackSeconds / 60 << " minutes at "
              << kGuessesPerSecond << " guesses/s (" << kMaxGuesses << " guesses max), "
              << kTrials << " trials per setting\n\n";
    std::cout << std::setw(8) << "window" << std::setw(14) << "limit"
              << std::setw(16) << "avg guesses" << std::setw(12) << "successes"
              << std::setw(14) << "simulated" << std::setw(12) << "expected" << '\n';

    for (int window : kWindows) {
        for (int limit : kAttemptLimits) {
            long long totalGuesses = 0;
            int successes = 0;

            for (int trial = 1; trial <= kTrials; ++trial) {
                // each trial attacks a different account with its own random secret
                std::string secret(20, '\0');
                for (char& c : secret) c = static_cast<char>(secretByte(rng));
                const uint64_t start = startTime(rng);

                TotpVerifier verifier(secret, window, limit, kStep);
                int guesses = 0;
                int guessesToSuccess = 0;
                bool success = false;

                // stop when a guess gets in, the account locks, or the hour is over
                while (guesses < kMaxGuesses && !verifier.locked()) {
                    char code[7];
                    std::snprintf(code, sizeof(code), "%06d", guessDigits(rng));
                    const uint64_t now = start + guesses / kGuessesPerSecond;
                    ++guesses;
                    if (verifier.verify(code, now).accepted) {
                        success = true;
                        guessesToSuccess = guesses;
                        break;
                    }
                }

                totalGuesses += guesses;
                successes += success ? 1 : 0;
                trialsOut << window << ',' << limit << ',' << trial << ',' << guesses << ','
                          << (verifier.locked() ? 1 : 0) << ',' << (success ? 1 : 0) << ','
                          << (success ? std::to_string(guessesToSuccess) : "") << '\n';
            }

            // chance that at least one of n guesses hits one of the (2w+1) valid codes
            const int allowed = (limit == 0) ? kMaxGuesses : limit;
            const double perGuess = (2.0 * window + 1.0) / 1e6;
            const double expected = 100.0 * (1.0 - std::pow(1.0 - perGuess, allowed));
            const double avgGuesses = static_cast<double>(totalGuesses) / kTrials;
            const double simulated = 100.0 * successes / kTrials;

            summaryOut << window << ',' << limit << ',' << kTrials << ','
                       << std::fixed << std::setprecision(1) << avgGuesses << ','
                       << successes << ',' << std::setprecision(2) << simulated << ','
                       << std::setprecision(4) << expected << '\n';

            std::cout << std::setw(8) << window
                      << std::setw(14) << (limit == 0 ? std::string("none") : std::to_string(limit))
                      << std::setw(16) << std::fixed << std::setprecision(1) << avgGuesses
                      << std::setw(12) << successes
                      << std::setw(13) << std::setprecision(2) << simulated << '%'
                      << std::setw(11) << std::setprecision(4) << expected << "%\n";
        }
    }

    std::cout << "\nWrote guessing_results.csv and guessing_summary.csv\n\n";
    return 0;
}

// Per-window totals for the Experiment 3 summary.
struct ReuseTally {
    int replays = 0;             // replay attempts
    int replaysAccepted = 0;     // replays that got in (should stay 0)
    int stillValid = 0;          // replays sent while the code was still valid
    int blockedByReuseRule = 0;  // still-valid replays rejected with reason "reused"
    int expired = 0;             // replays sent after the code had expired
};

int runReuseExperiment() {
    std::ofstream out("reuse_results.csv");
    std::ofstream summaryOut("reuse_summary.csv");
    if (!out || !summaryOut) {
        std::cerr << "Cannot open the reuse CSV files for writing\n";
        return 1;
    }
    out << "scenario,window,position_in_step,replay_delay_s,login_accepted,"
           "valid_without_blocking,replay_accepted,replay_reason\n";

    std::map<std::string, std::map<int, ReuseTally>> tally;  // scenario -> window -> totals

    // Records one replay attempt.
    // login     = verifier the real user just logged in on (keeps its reuse history)
    // replayAt  = server time of the replay
    auto recordReplay = [&](const std::string& scenario, int window, int pos, int delay,
                            bool loginOk, const std::string& code, uint64_t replayAt,
                            TotpVerifier& login) {
        // control: a verifier with no history tells us if the code is still valid
        TotpVerifier control(kSecret, window);
        const bool validWithoutBlocking = control.verify(code, replayAt).accepted;

        const VerifyResult r = login.verify(code, replayAt);

        out << scenario << ',' << window << ',' << pos << ',' << delay << ','
            << (loginOk ? 1 : 0) << ',' << (validWithoutBlocking ? 1 : 0) << ','
            << (r.accepted ? 1 : 0) << ',' << r.reason << '\n';

        ReuseTally& t = tally[scenario][window];
        ++t.replays;
        if (r.accepted) ++t.replaysAccepted;
        if (validWithoutBlocking) {
            ++t.stillValid;
            if (!r.accepted && r.reason == "reused") ++t.blockedByReuseRule;
        } else {
            ++t.expired;
        }
    };

    for (int window : kWindows) {
        for (int pos : kPositions) {
            const uint64_t loginTime = kBaseStep * kStep + pos;
            const std::string code = generate_totp(kSecret, loginTime, kStep);

            // Scenario 1: replay the exact code the user logged in with.
            // A new verifier per delay, so each replay only sees the one real login.
            for (int delay = 0; delay <= kMaxReplayDelay; delay += kReplayDelayStride) {
                TotpVerifier verifier(kSecret, window);
                const bool loginOk = verifier.verify(code, loginTime).accepted;
                recordReplay("same_code", window, pos, delay, loginOk, code,
                             loginTime + delay, verifier);
            }

            // Scenario 2: the user logs in with the current code, then the attacker
            // sends the code from the step before (e.g. one they saw earlier).
            // Window 1 would accept it on a fresh verifier, so this checks that
            // reuse blocking also covers older steps, not just the exact same code.
            {
                TotpVerifier verifier(kSecret, window);
                const bool loginOk = verifier.verify(code, loginTime).accepted;
                const std::string olderCode =
                    generate_totp(kSecret, loginTime - kStep, kStep);
                recordReplay("older_code", window, pos, 0, loginOk, olderCode,
                             loginTime, verifier);
            }
        }
    }

    summaryOut << "scenario,window,replays,replays_accepted,sent_while_still_valid,"
                  "blocked_by_reuse_rule,sent_after_expiry\n";

    std::cout << "Experiment 3: replaying a code after a successful login\n\n";
    std::cout << std::setw(12) << "scenario" << std::setw(8) << "window"
              << std::setw(10) << "replays" << std::setw(11) << "accepted"
              << std::setw(14) << "still valid" << std::setw(16) << "blocked (reuse)"
              << std::setw(10) << "expired" << '\n';

    for (const std::string scenario : {"same_code", "older_code"}) {
        for (int window : kWindows) {
            const ReuseTally& t = tally[scenario][window];
            summaryOut << scenario << ',' << window << ',' << t.replays << ','
                       << t.replaysAccepted << ',' << t.stillValid << ','
                       << t.blockedByReuseRule << ',' << t.expired << '\n';
            std::cout << std::setw(12) << scenario << std::setw(8) << window
                      << std::setw(10) << t.replays << std::setw(11) << t.replaysAccepted
                      << std::setw(14) << t.stillValid << std::setw(16) << t.blockedByReuseRule
                      << std::setw(10) << t.expired << '\n';
        }
    }

    std::cout << "\nWrote reuse_results.csv and reuse_summary.csv\n";
    return 0;
}

}  // namespace

int main(int argc, char* argv[]) {
    const std::string outPath = argc > 1 ? argv[1] : "results.csv";
    if (runClockOffsetExperiment(outPath) != 0) return 1;
    if (runGuessingExperiment() != 0) return 1;
    return runReuseExperiment();
}