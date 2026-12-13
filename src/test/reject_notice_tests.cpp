// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license

/**
 * INCOMING-REJECT NOTICE REGRESSION LOCK.
 *
 * THE BUG THIS SUITE EXISTS FOR. SendRejectMessage() (src/net/net.cpp) has
 * always written a carefully-worded upgrade instruction to a peer we are about
 * to disconnect -- "Outdated protocol version N (minimum: M). ... Upgrade at
 * https://github.com/dilithion/dilithion" -- and ProcessMessage()'s size-limit
 * table has always ACCEPTED an inbound "reject" (1..1024 bytes). But there was
 * no dispatch arm for it, so every inbound reject fell through to the
 * "unknown message type" return and was silently discarded. A miner on an
 * outdated binary after a chain relaunch lost all four seeds and saw nothing.
 *
 * MUTATION CONTRACT. Delete the `else if (command == "reject")` arm in
 * CNetMessageProcessor::ProcessMessage (net.cpp) -- i.e. restore the exact
 * pre-fix behaviour -- and EVERY case below that drives a reject through
 * ProcessMessage goes RED, because the console capture comes back empty.
 * Restore the arm => green. (Verified; see the mission report.)
 *
 * NON-VACUITY. test_unknown_command_prints_nothing pins the other side of the
 * observable: the same capture harness, driven with a command that genuinely
 * has no handler, produces empty output. So "output appeared" in the other
 * cases is attributable to the reject arm and not to ambient console noise.
 *
 * SEAM. Everything is driven through the PUBLIC
 * CNetMessageProcessor::ProcessMessage(peer_id, CNetMessage) with a real
 * wire-shaped "reject" CNetMessage -- not by calling the private handler --
 * so a handler that exists but is not dispatched still fails this suite.
 */

// Part of main Boost test suite (no BOOST_TEST_MODULE here)
#include <boost/test/unit_test.hpp>

#include <net/net.h>
#include <net/peers.h>
#include <net/protocol.h>
#include <net/serialize.h>
#include <core/chainparams.h>
#include <test/scoped_chain_params.h>
#include <util/logging.h>   // (6b) raises the log level to observe a DEBUG record

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// Console capture. The notice is written to std::cout (the file's existing
// operator-output idiom), so we swap cout's streambuf for the duration.
// RAII so a BOOST_REQUIRE abort cannot leave cout pointing at a dead buffer.
// ---------------------------------------------------------------------------
class CoutCapture {
public:
    CoutCapture() : m_old(std::cout.rdbuf(m_buf.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(m_old); }
    CoutCapture(const CoutCapture&) = delete;
    CoutCapture& operator=(const CoutCapture&) = delete;
    std::string str() const { return m_buf.str(); }
private:
    std::ostringstream m_buf;
    std::streambuf* m_old;
};

// ---------------------------------------------------------------------------
// Build a wire-shaped "reject" message.
//
// WIRE FORMAT (BIP 61), as written by SendRejectMessage() in src/net/net.cpp:
//     var_str(command) || uint8(ccode) || var_str(reason)
// SendRejectMessage emits each length as a single RAW byte, which is exactly
// the CompactSize encoding for lengths < 253. CDataStream::WriteString emits
// WriteCompactSize(len) + bytes, so for short strings the two are byte-
// identical -- and test_wire_format_matches_sender_byte_for_byte below pins
// that equivalence explicitly rather than assuming it.
// ---------------------------------------------------------------------------
CNetMessage MakeReject(const std::string& cmd, uint8_t ccode, const std::string& reason) {
    CDataStream s;
    s.WriteString(cmd);
    s.WriteUint8(ccode);
    s.WriteString(reason);
    return CNetMessage("reject", s.GetData());
}

// PML: ProcessMessage drops messages for ids absent from the peer map (Bitcoin Core parity,
// net_processing.cpp:3723). Production registers every CNode before it can send, so the
// fixture registers the sender first, exactly as the live path does.
static bool SendAs(CPeerManager& pm, CNetMessageProcessor& proc, int id, const CNetMessage& m) {
    if (!pm.GetPeer(id)) pm.AddPeerWithId(id);
    return proc.ProcessMessage(id, m);
}

// Byte-for-byte replica of SendRejectMessage's own payload construction
// (net.cpp: push_back(cmd_len); insert(cmd); push_back(code);
//  push_back(reason_len); insert(reason)) -- used as the ground truth.
std::vector<uint8_t> SenderStylePayload(const std::string& cmd, uint8_t ccode,
                                        const std::string& reason) {
    std::vector<uint8_t> payload;
    uint8_t cmd_len = static_cast<uint8_t>(std::min(cmd.size(), size_t(12)));
    payload.push_back(cmd_len);
    payload.insert(payload.end(), cmd.begin(), cmd.begin() + cmd_len);
    payload.push_back(ccode);
    uint8_t reason_len = static_cast<uint8_t>(std::min(reason.size(), size_t(200)));
    payload.push_back(reason_len);
    payload.insert(payload.end(), reason.begin(), reason.begin() + reason_len);
    return payload;
}

size_t CountOccurrences(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return 0;
    size_t n = 0, pos = 0;
    while ((pos = hay.find(needle, pos)) != std::string::npos) { ++n; pos += needle.size(); }
    return n;
}

// The banner headline; one per emitted notice.
const char* kBanner = "A PEER REJECTED THIS NODE";

// The suite fixture below installs the params for every case and restores the
// previous pointer after it; this only checks that it did, so a case moved out
// of the fixture fails here instead of reading a null or foreign g_chainParams.
void EnsureChainParams() {
    BOOST_REQUIRE_MESSAGE(Dilithion::g_chainParams != nullptr,
                          "reject_notice_tests: the suite fixture did not install chain params");
}

// Every case gets a value-initialised ChainParams (every scalar zero, what
// EnsureChainParams used to `new` into Dilithion::g_chainParams) for its own
// scope, and the previous pointer back afterwards. EnsureChainParams used to
// install it "if not already set" and never restore it, so this suite left
// params with halvingInterval == 0 in the global for every later suite in the
// process: consensus_validation_tests then divided by zero in
// CalculateBlockSubsidy and killed the unfiltered Windows run (register row
// FULL-BOOST-SUITE-CRASHES-ON-WINDOWS-DANGLING-G-CHAINPARAMS). The first case
// installed it and every later case read it, so a fixture on every case is what
// each case already saw in a whole-suite run.
struct RejectNoticeParamsFixture {
    dilithion_test::ScopedChainParams chainParamsScope{Dilithion::ChainParams()};
};

} // namespace

// F7: declared at GLOBAL scope (net/net.h is out of scope for the change that
// introduced it, so it cannot be included from there yet). Declaring it inside
// BOOST_AUTO_TEST_SUITE would put it in the suite's namespace and fail to link.
std::string SanitizePeerAgentForDisplay(const std::string& agent);

BOOST_FIXTURE_TEST_SUITE(reject_notice_tests, RejectNoticeParamsFixture)

// ---------------------------------------------------------------------------
// (1) THE REGRESSION. An inbound reject is SURFACED, not silently dropped.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_inbound_reject_is_surfaced) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // The exact text a live seed sends (src/net/net.cpp, the version-too-old
    // path), with a concrete N/M substituted.
    const std::string reason =
        "Outdated protocol version 70004 (minimum: 70007). Banned for 10 minutes. "
        "Upgrade at https://github.com/dilithion/dilithion";

    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 7, MakeReject("version", REJECT_OBSOLETE, reason)));
        out = cap.str();
    }

    // Surfaced at all -- this is the whole point of the mission.
    BOOST_REQUIRE_MESSAGE(!out.empty(), "inbound reject produced NO console output (silently dropped)");
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), 1u);
    // Reason verbatim, including the upgrade URL it already carries.
    BOOST_CHECK_MESSAGE(out.find(reason) != std::string::npos,
                        "reason text not reproduced verbatim; got:\n" + out);
    // REJECT_OBSOLETE gets the explicit "you are outdated" line.
    BOOST_CHECK(out.find("OUTDATED SOFTWARE") != std::string::npos);
    // We always print OUR canonical URL next to the untrusted peer text.
    BOOST_CHECK(out.find("https://github.com/dilithion/dilithion/releases") != std::string::npos);
    BOOST_CHECK(out.find("untrusted") != std::string::npos);
    // Display-only: an informational reject must not score the sender.
    BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(7), 0);
}

// ---------------------------------------------------------------------------
// (1b) NON-VACUITY CONTROL. Same harness, a command with no handler => empty.
//      Without this, "output is non-empty" would not be attributable.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_unknown_command_prints_nothing) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    std::vector<uint8_t> payload{1, 2, 3, 4};
    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 7, CNetMessage("nosuchcmd", payload)));
        out = cap.str();
    }
    BOOST_CHECK_MESSAGE(out.empty(), "capture harness saw ambient output: [" + out + "]");
}

// ---------------------------------------------------------------------------
// (2) WIRE FORMAT. The sender's own byte layout parses to the same notice as
//     the CompactSize-built one. Pins the format claim instead of assuming it.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_wire_format_matches_sender_byte_for_byte) {
    const std::string cmd = "version";
    const std::string reason = "Genesis hash mismatch - wrong network or outdated binary.";

    // Byte-identical payloads for the short case.
    CDataStream s;
    s.WriteString(cmd);
    s.WriteUint8(REJECT_INVALID);
    s.WriteString(reason);
    BOOST_CHECK(s.GetData() == SenderStylePayload(cmd, REJECT_INVALID, reason));

    // And the sender-style bytes actually decode through ProcessMessage.
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 
            3, CNetMessage("reject", SenderStylePayload(cmd, REJECT_INVALID, reason))));
        out = cap.str();
    }
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), 1u);
    BOOST_CHECK(out.find(reason) != std::string::npos);
}

// ---------------------------------------------------------------------------
// (3) HOSTILE PAYLOAD. Control bytes and ANSI/CSI escapes never reach the
//     terminal. A peer must not be able to clear the screen, recolour it,
//     overwrite the current line with CR, or ring the bell.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_control_and_ansi_bytes_are_stripped) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    std::string hostile;
    hostile += "\x1b[2J\x1b[H";                 // ESC CSI: clear screen, home
    hostile += "\x1b[31;1mSCREAM\x1b[0m";       // ESC CSI: red bold
    hostile += "HOSTILEMARK";
    hostile += "\r\n\t\x07\x08";                // CR, LF, TAB, BEL, BS
    hostile.push_back('\0');                    // embedded NUL
    hostile.push_back(static_cast<char>(0x9b)); // single-byte C1 CSI
    hostile.push_back(static_cast<char>(0xff)); // stray high byte

    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 11, MakeReject("version", REJECT_OBSOLETE, hostile)));
        out = cap.str();
    }
    BOOST_REQUIRE_MESSAGE(!out.empty(), "hostile reject produced no output at all");

    // Not one escape / control / high byte survives. (LF is produced by our own
    // std::endl calls, so it is the single exemption.) Collected into one
    // report rather than asserted per byte, so a failure names every offender
    // once instead of emitting thousands of assertions.
    std::string offenders;
    for (unsigned char c : out) {
        const bool ok = (c == 0x0a) || (c >= 0x20 && c <= 0x7e);
        if (!ok) {
            char hex[8];
            std::snprintf(hex, sizeof(hex), "%02x ", static_cast<unsigned>(c));
            if (offenders.find(hex) == std::string::npos) offenders += hex;
        }
    }
    BOOST_CHECK_MESSAGE(offenders.empty(),
                        "non-printable bytes reached the console: " + offenders);
    // The scrub is a substitution, not a silent deletion: the operator can see
    // that something was removed, and the readable payload still shows.
    BOOST_CHECK(out.find("HOSTILEMARK") != std::string::npos);
    BOOST_CHECK(out.find("SCREAM") != std::string::npos);
    BOOST_CHECK(out.find('?') != std::string::npos);
}

// ---------------------------------------------------------------------------
// (4) OVER-LONG PAYLOAD is bounded, not printed in full.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_overlong_reason_is_bounded) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // 400 'A' + a needle at offset 400 + 400 'B' = 826 bytes of reason.
    // Whole payload stays inside the 1024-byte "reject" size limit.
    const std::string needle = "TAIL_MUST_NOT_BE_PRINTED";
    const std::string reason = std::string(400, 'A') + needle + std::string(400, 'B');

    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 12, MakeReject("version", REJECT_INVALID, reason)));
        out = cap.str();
    }
    BOOST_REQUIRE(!out.empty());
    BOOST_CHECK_MESSAGE(out.find(needle) == std::string::npos,
                        "text past the display bound was printed");
    BOOST_CHECK(out.find('B') == std::string::npos);
    BOOST_CHECK(out.find("[truncated]") != std::string::npos);
    // At most the documented display bound (200) of the peer's own bytes.
    // NOTE: the capture sees BOTH channels -- CLogger::WriteToConsole falls back
    // to std::cout.rdbuf() in the test binary -- so the bounded reason appears
    // once in the WARN log line and once in the banner. The load-bearing
    // assertion is that 201 consecutive 'A's appear NOWHERE.
    BOOST_CHECK_GE(CountOccurrences(out, std::string(200, 'A')), 1u);
    BOOST_CHECK_EQUAL(CountOccurrences(out, std::string(201, 'A')), 0u);
    // And the whole thing stays small -- no 800-byte console dump.
    BOOST_CHECK_MESSAGE(out.size() < 1600, "output grew to " + std::to_string(out.size()) + " bytes");
}

// ---------------------------------------------------------------------------
// (5) RATE LIMITING. N identical rejects produce fewer than N notices.
//     This is the four-seeds-drop-us-at-once case, and the reconnect loop.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_identical_rejects_are_deduplicated) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    const std::string reason = "DEDUP-CASE Outdated protocol version 70004 (minimum: 70007).";
    const int kSends = 12;

    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < kSends; ++i) {
            // Different peer ids: four seeds, then a reconnect loop.
            BOOST_CHECK(SendAs(pm, proc, 100 + (i % 4),
                                            MakeReject("version", REJECT_OBSOLETE, reason)));
        }
        out = cap.str();
    }
    const size_t banners = CountOccurrences(out, kBanner);
    BOOST_CHECK_MESSAGE(banners >= 1u, "throttle swallowed the message entirely");
    BOOST_CHECK_MESSAGE(banners < static_cast<size_t>(kSends),
                        "no throttling: " + std::to_string(banners) + " banners for "
                            + std::to_string(kSends) + " identical rejects");
    // Identical text collapses to exactly one banner inside the window.
    BOOST_CHECK_EQUAL(banners, 1u);
}

// ---------------------------------------------------------------------------
// (5b) A peer minting UNIQUE reasons cannot scroll the console either: the
//      per-window budget caps distinct notices, and says so once.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_distinct_reason_flood_is_budgeted) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    const int kSends = 40;
    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < kSends; ++i) {
            BOOST_CHECK(SendAs(pm, proc, 
                200, MakeReject("version", REJECT_OBSOLETE,
                                "FLOOD-CASE unique reason #" + std::to_string(i))));
        }
        out = cap.str();
    }
    // ASSERT THE EXACT COUNT, not an upper bound with slack in it. `<= 12`
    // against a budget of 8 passed for a budget of 9, 10, 11 or 12 as well --
    // it asserted that the worst answer was absent rather than that the right
    // answer was present, which is the failure mode this whole suite exists to
    // avoid.
    //
    // Every send here carries REJECT_OBSOLETE, which draws on a RESERVED
    // console domain of its own once the shared budget is full -- it is the one
    // code carrying an action the operator must take, and burying it under a
    // flood of other reasons is exactly the silencing this feature prevents.
    // So the exact expected count is the shared budget plus that reserve.
    // (It is NOT "one bypass slot": that earlier design could be pre-consumed by
    // other traffic, and this narration is kept accurate so a future change
    // cannot reintroduce the hole while still matching the comment.)
    // Every send carries REJECT_OBSOLETE, so the flood draws on the shared
    // console budget AND on the reserve kept for obsolete notices. Exact, not
    // an upper bound: both numbers are named constants, so a change to either
    // has to be made deliberately rather than absorbed by slack.
    const size_t banners = CountOccurrences(out, kBanner);
    BOOST_CHECK_EQUAL(banners,
                      REJECT_NOTICE_REMOTE_BUDGET + REJECT_OBSOLETE_CONSOLE_BUDGET);
    // The operator is told ONCE that the rest were suppressed, then it goes
    // quiet. Match the console-only marker: the WARN log line carries its own
    // wording and the capture sees both channels (see note above).
    BOOST_CHECK_EQUAL(CountOccurrences(out, "(peer reject messages flooding"), 1u);
}

// ---------------------------------------------------------------------------
// (5f) A seed's upgrade banner must not be suppressed by an earlier notice
//      with the same reason string. The notice identity is (code,
//      rejected-command, reason), not the reason alone. Keying on reason text
//      alone would collapse the seed's notice as "already shown" and the
//      operator would never see the upgrade instruction -- with every budget
//      in this file behaving exactly as designed.
//
//      MUTATION CONTRACT: make RejectNoticeKey return safe_reason alone and
//      this case goes RED -- the obsolete banner disappears.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_peer_cannot_preoccupy_a_reason_to_hide_an_obsolete_notice) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // The exact text a seed sends when it disconnects an outdated node.
    const std::string seed_text =
        "Outdated protocol version 70004 (minimum: 70007). Banned for 10 minutes. "
        "Upgrade at https://github.com/dilithion/dilithion";

    // An earlier notice arrives first, with a DIFFERENT code and command.
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 300, MakeReject("tx", REJECT_INVALID, seed_text)));
    }

    // Now the seed's real notice arrives.
    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 301, MakeReject("version", REJECT_OBSOLETE, seed_text)));
        out = cap.str();
    }

    BOOST_CHECK_MESSAGE(CountOccurrences(out, kBanner) == 1u,
                        "a peer suppressed a seed's reject by pre-occupying its reason text");
    BOOST_CHECK_MESSAGE(out.find("OUTDATED SOFTWARE") != std::string::npos,
                        "the obsolete-specific upgrade advice was suppressed");
}

// ---------------------------------------------------------------------------
// (5g) The obsolete console RESERVE cannot be consumed by non-obsolete traffic,
//      and survives a full flood of the shared budget. An earlier design used a
//      single shared bypass slot, which other obsolete traffic could consume
//      before a seed's notice arrived.
//
//      MUTATION CONTRACT: point the obsolete claim at g_reject_notice_remote
//      (the shared domain) instead of the reserve and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_obsolete_console_reserve_survives_a_full_flood) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // Exhaust the shared console budget many times over with junk.
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET * 4; ++i) {
            SendAs(pm, proc, 310, MakeReject("tx", REJECT_INVALID,
                                                "5G-junk #" + std::to_string(i)));
        }
    }

    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 
            311, MakeReject("version", REJECT_OBSOLETE,
                            "Outdated protocol version 70004 (minimum: 70007)")));
        out = cap.str();
    }
    BOOST_CHECK_MESSAGE(CountOccurrences(out, kBanner) == 1u,
                        "the reserved obsolete console budget was consumed by a "
                        "non-obsolete flood");
}

// ---------------------------------------------------------------------------
// (5h) The reject WARN log is BOUNDED. It deliberately sits ahead of the
//      console budget so a seed's reject cannot be hidden from the log, but
//      ahead-of-the-gate is not the same as unbounded: the log must not rely
//      on upstream per-peer message rate limiting, which covers only some
//      message types. Each WARN record must therefore be bounded here.
//
//      MUTATION CONTRACT: remove the ClaimBoundedRejectSlot guard around the
//      reject WARN LogPrintf and this goes RED on the upper bound.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_reject_log_is_bounded_but_outlives_the_console_budget) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    const size_t kSends = REJECT_LOG_BUDGET * 3;
    std::string out;
    {
        CoutCapture cap;
        for (size_t i = 0; i < kSends; ++i) {
            SendAs(pm, proc, 320, MakeReject("tx", REJECT_INVALID,
                                                "5H-distinct #" + std::to_string(i)));
        }
        out = cap.str();
    }
    // Count LOG records ONLY. The console banner prints the same phrase, so a
    // naive substring count conflates the two channels -- the log line ends
    // "(code 0x10): <reason>" where the console ends "(code 0x10)." on its own
    // line. Getting this wrong made an earlier run of this case report 72
    // "log records" that were 64 log lines plus 8 console banners.
    const size_t logged = CountOccurrences(out, "message (code 0x10): 5H-distinct");

    // BOUNDED: never more than the log budget, however many distinct reasons
    // distinct reasons arrive.
    // EXACT, not an upper bound. `<= REJECT_LOG_BUDGET` is satisfied by a cap of
    // 32 as well as 64, so it pins nothing -- the same slack this suite removed
    // from the console-budget assertions and then left standing here.
    BOOST_CHECK_MESSAGE(logged == REJECT_LOG_BUDGET,
                        "reject WARN log emitted " + std::to_string(logged)
                            + " records for " + std::to_string(kSends)
                            + " messages; expected exactly "
                            + std::to_string(REJECT_LOG_BUDGET));

    // NON-VACUITY, and the property the ordering exists for: the log must
    // outlive the CONSOLE budget, so records well past slot 8 still appear.
    BOOST_CHECK_MESSAGE(logged > REJECT_NOTICE_REMOTE_BUDGET,
                        "the reject log stopped at the console budget: a seed's "
                        "reject could be hidden from the log as well as the console");
}

// ---------------------------------------------------------------------------
// (5i) A HEADLESS MINER reads the log and nothing else. So the log budget must
//      not be exhaustible by other notices: after both the
//      console budgets AND the whole log budget fill with unrelated notices, a seed's
//      REJECT_OBSOLETE must still reach the LOG, from a reserve non-obsolete
//      traffic cannot enter.
//
//      MUTATION CONTRACT: delete the g_reject_log_obsolete fallback in
//      ProcessRejectMessage and this goes RED -- the canary vanishes entirely.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_obsolete_still_reaches_the_log_after_a_full_flood) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // Fill the console budget AND the entire log budget with distinct junk.
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_LOG_BUDGET + REJECT_NOTICE_REMOTE_BUDGET + 8; ++i) {
            SendAs(pm, proc, 400, MakeReject("tx", REJECT_INVALID,
                                                "5I-junk #" + std::to_string(i)));
        }
    }

    std::string out;
    {
        CoutCapture cap;
        BOOST_CHECK(SendAs(pm, proc, 
            401, MakeReject("version", REJECT_OBSOLETE,
                            "5I-CANARY upgrade at https://github.com/dilithion/dilithion")));
        out = cap.str();
    }
    // Assert it reached the LOG specifically. The capture sees both channels,
    // and the obsolete CONSOLE reserve is a separate domain that would print
    // this banner anyway -- so a bare substring search passes even with the log
    // reserve deleted. (An earlier version of this case missed it for exactly that reason.) The log line is
    // "...message (code 0x11): <reason>"; the console breaks after "(code 0x11)."
    BOOST_CHECK_MESSAGE(out.find("message (code 0x11): 5I-CANARY") != std::string::npos,
                        "a peer closed the LOG channel to a seed's upgrade notice: a "
                        "headless miner reads the log and nothing else, and would never "
                        "learn it must upgrade");
}

// ---------------------------------------------------------------------------
// (5j) THE RESERVE IS NOT A TRUST BOUNDARY, so the ACTIONABLE signal must not
//      depend on it. `ccode` is peer-supplied input, so the reserved obsolete
//      domains are not exclusive to genuine seed notices. A comment that
//      called the reserve a domain "non-obsolete traffic cannot enter" would
//      describe a property it does not have.
//
//      Losing a specific peer's reason TEXT under load is survivable. Losing
//      the FACT that peers call this node obsolete is not — so that fact is
//      emitted from the LOCAL domain, whose keys are fixed and which no peer
//      can enter or exhaust. Everything in that line is ours: the claim is
//      attributed, and the URL is compiled in.
//
//      MUTATION CONTRACT: delete the "local:obsolete-claimed-past-budget" block
//      in ProcessRejectMessage and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_obsolete_fact_survives_an_exhausted_reserve) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // The whole interaction is captured together, because the guarantee is
    // per-WINDOW, not per-message: the operator must learn the fact at least
    // once while this is going on. Splitting the capture and demanding that the
    // genuine notice re-announce it asserts something the design deliberately
    // does not promise -- the local line is a one-shot, and the overflow
    // itself may well be what triggers it. (It did, on the first run of this
    // case, which is how the over-strict assertion was caught.)
    std::string out;
    {
        CoutCapture cap;
        // Fill the shared console budget AND the whole obsolete
        // reserve with distinct obsolete notices...
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET; ++i) {
            SendAs(pm, proc, 500, MakeReject("tx", REJECT_INVALID,
                                                "5J-fill #" + std::to_string(i)));
        }
        for (size_t i = 0; i < REJECT_OBSOLETE_CONSOLE_BUDGET + 2; ++i) {
            SendAs(pm, proc, 500, MakeReject("version", REJECT_OBSOLETE,
                                                "5J-junk-obsolete #" + std::to_string(i)));
        }
        // ...and the genuine seed notice arrives with every remote domain gone.
        BOOST_CHECK(SendAs(pm, proc, 
            501, MakeReject("version", REJECT_OBSOLETE,
                            "5J-GENUINE-SEED upgrade instruction")));
        out = cap.str();
    }

    // A specific peer's reason TEXT can be lost to the flood -- accepted cost.
    // The FACT, and OUR canonical URL, must reach the operator regardless,
    // because they come from the local domain no peer can enter.
    BOOST_CHECK_MESSAGE(out.find("AT LEAST ONE PEER REPORTS THIS NODE IS OBSOLETE")
                            != std::string::npos,
                        "with every remote notice domain exhausted by a peer, the operator "
                        "was told nothing at all about being obsolete");
    BOOST_CHECK(out.find("https://github.com/dilithion/dilithion/releases") != std::string::npos);
    // Bounded: a one-shot per window, not once per suppressed message.
    BOOST_CHECK_EQUAL(
        CountOccurrences(out, "AT LEAST ONE PEER REPORTS THIS NODE IS OBSOLETE"), 1u);
    // That BLOCK must carry NOTHING peer-supplied, or the flood handling gains an
    // amplifier instead of losing one. Bound the search to the block itself:
    // searching from its start to the end of the capture sweeps up every later
    // junk notice and fails for a reason that has nothing to do with the claim.
    const size_t line = out.find("AT LEAST ONE PEER REPORTS THIS NODE IS OBSOLETE");
    BOOST_REQUIRE(line != std::string::npos);
    const size_t url = out.find("https://github.com/dilithion/dilithion/releases", line);
    BOOST_REQUIRE(url != std::string::npos);
    const std::string block = out.substr(line, (url - line) + 60);
    BOOST_CHECK_MESSAGE(block.find("5J-junk-obsolete") == std::string::npos,
                        "the always-surfaced obsolete line echoed peer-supplied text:\n"
                            + block);
}

// ---------------------------------------------------------------------------
// (5l) A REPEAT IS NOT A FLOOD. A peer sending the same obsolete notice twice
//      must not trigger the "notices are being flooded, details suppressed"
//      line, because no flood happened — and because that line is a ONE-SHOT
//      per window, so spending it on the second copy of an ordinary notice
//      leaves a LATER genuine exhaustion with nothing to announce itself with.
//
//      This is the already-shown / budget-full conflation again: the claim
//      helper returned false for both, so the console path read an ordinary
//      repeat as exhaustion. The identical bug was fixed in the log path in the
//      same session, twenty lines away, and not carried across.
//
//      MUTATION CONTRACT: collapse RejectNoticeSlot::AlreadyShown into the
//      BudgetFull arm on the obsolete reserve and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_repeated_obsolete_is_not_reported_as_a_flood) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // Fill the SHARED console budget so obsolete notices go to the reserve,
    // then send the same obsolete notice twice. The first takes a reserve slot;
    // the second is a plain repeat.
    std::string out;
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET; ++i) {
            SendAs(pm, proc, 600, MakeReject("tx", REJECT_INVALID,
                                                "5L-fill #" + std::to_string(i)));
        }
        const std::string same = "5L-the-same-obsolete-reason";
        SendAs(pm, proc, 601, MakeReject("version", REJECT_OBSOLETE, same));
        SendAs(pm, proc, 601, MakeReject("version", REJECT_OBSOLETE, same));
        out = cap.str();
    }

    // The reserve had free slots, so nothing was exhausted and the fallback
    // must not have fired.
    BOOST_CHECK_MESSAGE(
        out.find("AT LEAST ONE PEER REPORTS THIS NODE IS OBSOLETE") == std::string::npos,
        "a plain repeat was reported to the operator as a flood");
    // And the notice itself collapsed to exactly one banner.
    //
    // The line here used to compare CountOccurrences(reason) to ITSELF -- true
    // by construction, incapable of going red, and sitting under a comment
    // claiming it checked the reason appeared once. It is the exact defect this suite exists to hunt, written
    // into the suite itself, so it is worth a sentence: an assertion whose two
    // sides are the same expression is not a weak test, it is not a test.
    //
    // The reason appears TWICE per emitted notice -- once in the WARN log line
    // and once in the console banner -- so one notice means two occurrences.
    BOOST_CHECK_EQUAL(CountOccurrences(out, "5L-the-same-obsolete-reason"), 2u);
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), REJECT_NOTICE_REMOTE_BUDGET + 1u);
}

// ---------------------------------------------------------------------------
// (5n) A key logged from the RESERVE must stay deduped after the PRIMARY log
//      budget drains. Checking only the primary map left a hole: a key stored
//      in the reserve was invisible to the primary, so once older primary
//      entries pruned away, a repeat of that key found room there and was
//      logged a second time inside the same window. Two maps, one question.
//
//      This also covers the two reserve guards, which had no mutation coverage
//      at all -- no case previously filled the 64-slot primary AND then
//      repeated or multiplied obsolete keys.
//
//      MUTATION CONTRACTS -- each must turn this RED:
//        (a) drop the g_reject_log_obsolete membership check before the
//            primary-available emplace;
//        (b) drop the reserve's own dedup check;
//        (c) drop the reserve's budget bound.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_reserve_logged_key_stays_deduped_across_both_log_maps) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    const std::string canary = "5N-CANARY reserve-logged obsolete reason";
    std::string out;
    {
        CoutCapture cap;
        // Fill the PRIMARY log budget with distinct junk...
        for (size_t i = 0; i < REJECT_LOG_BUDGET; ++i) {
            SendAs(pm, proc, 700, MakeReject("tx", REJECT_INVALID,
                                                "5N-fill #" + std::to_string(i)));
        }
        // ...so this obsolete notice can only be logged from the RESERVE.
        SendAs(pm, proc, 701, MakeReject("version", REJECT_OBSOLETE, canary));
        // Repeats must stay collapsed, whichever map holds the key, and
        // however many times they arrive.
        for (int i = 0; i < 6; ++i) {
            SendAs(pm, proc, 701, MakeReject("version", REJECT_OBSOLETE, canary));
        }
        // Distinct obsolete reasons must not exceed the reserve bound either.
        for (size_t i = 0; i < REJECT_OBSOLETE_CONSOLE_BUDGET + 4; ++i) {
            SendAs(pm, proc, 701, MakeReject("version", REJECT_OBSOLETE,
                                                "5N-extra #" + std::to_string(i)));
        }
        out = cap.str();
    }

    // Log-only substring, so the console banner is not counted.
    BOOST_CHECK_MESSAGE(
        CountOccurrences(out, "message (code 0x11): " + canary) == 1u,
        "a reserve-logged obsolete notice was logged more than once in a window");
    // The reserve is bounded: distinct obsolete keys cannot exceed it.
    BOOST_CHECK_LE(CountOccurrences(out, "message (code 0x11): 5N-extra"),
                   REJECT_OBSOLETE_CONSOLE_BUDGET);
}

// ---------------------------------------------------------------------------
// (5m) The always-surfaced obsolete line must carry the remedy in the LOG, not
//      only on the console. The entire justification for it is the headless
//      operator who reads the log and never sees a console — giving that
//      operator the fact without the URL serves every channel except the one
//      the fix was built for.
//
//      MUTATION CONTRACT: drop the URL from the fallback LogPrintf and this
//      goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_obsolete_fallback_carries_the_url_in_the_log) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    std::string out;
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET; ++i) {
            SendAs(pm, proc, 610, MakeReject("tx", REJECT_INVALID,
                                                "5M-fill #" + std::to_string(i)));
        }
        for (size_t i = 0; i < REJECT_OBSOLETE_CONSOLE_BUDGET + 2; ++i) {
            SendAs(pm, proc, 610, MakeReject("version", REJECT_OBSOLETE,
                                                "5M-junk #" + std::to_string(i)));
        }
        out = cap.str();
    }

    // Log-only substring: the WARN record's own wording, which the console
    // block does not reproduce.
    const size_t log_line = out.find("notice budget exhausted, further detail suppressed");
    BOOST_REQUIRE_MESSAGE(log_line != std::string::npos,
                          "the fallback WARN record was never emitted");
    const std::string tail = out.substr(log_line, 200);
    BOOST_CHECK_MESSAGE(
        tail.find("https://github.com/dilithion/dilithion/releases") != std::string::npos,
        "the fallback LOG line omits the canonical URL, so a headless operator "
        "learns it is obsolete but not where to go:\n" + tail);
}

// ---------------------------------------------------------------------------
// (5k) A REPEATED obsolete notice must not be logged TWICE. The log claim used
//      to be `Claim(seen, ...) || (obsolete && Claim(reserve, ...))`, and
//      ClaimBoundedRejectSlot returns false for "already shown" as well as for
//      "budget full" -- so a repeat failed the first claim as already-seen,
//      fell through to a reserve that had never seen the key, and was logged
//      again. The OR turned a dedup into a duplicator.
//
//      MUTATION CONTRACT: restore the `||` form (drop the RejectKeyAlreadySeen
//      guard) and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_repeated_obsolete_is_logged_once_not_twice) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    const std::string reason = "5K-REPEATED obsolete reason";
    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < 5; ++i) {
            SendAs(pm, proc, 510, MakeReject("version", REJECT_OBSOLETE, reason));
        }
        out = cap.str();
    }
    // Log-only substring: the console banner prints the same phrase.
    BOOST_CHECK_EQUAL(CountOccurrences(out, "message (code 0x11): " + reason), 1u);
}

// ---------------------------------------------------------------------------
// (5c) The same flood with a code that carries NO operator action is capped at
//      the budget exactly -- no bypass, no slack. This is the control that
//      makes (5b)'s "+1" meaningful rather than a number chosen to fit.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_distinct_reason_flood_without_obsolete_is_capped_at_budget) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < 40; ++i) {
            BOOST_CHECK(SendAs(pm, proc, 
                201, MakeReject("tx", REJECT_INVALID,
                                "FLOOD-CASE-5C unique reason #" + std::to_string(i))));
        }
        out = cap.str();
    }
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), REJECT_NOTICE_REMOTE_BUDGET);
    BOOST_CHECK_EQUAL(CountOccurrences(out, "(peer reject messages flooding"), 1u);
}

// ---------------------------------------------------------------------------
// (5d) An obsolete notice cannot stay on the console by repeating it,
//      nor by minting many distinct obsolete reasons. Obsolete notices draw on
//      a RESERVED console domain of REJECT_OBSOLETE_CONSOLE_BUDGET slots;
//      without that bound the flood would simply move onto
//      REJECT_OBSOLETE.
//
//      MUTATION CONTRACT: remove the ClaimBoundedRejectSlot guard on the
//      obsolete reserve and this goes RED -- the banner count climbs with the
//      number of distinct obsolete reasons sent past the shared budget.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_obsolete_console_reserve_is_bounded) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // Exhaust the budget on non-obsolete reasons first, so every obsolete send
    // below meets an already-full budget and can only appear via the bypass.
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET; ++i) {
            SendAs(pm, proc, 202, MakeReject("tx", REJECT_INVALID,
                                                "5D-filler #" + std::to_string(i)));
        }
    }

    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < 20; ++i) {
            BOOST_CHECK(SendAs(pm, proc, 
                202, MakeReject("version", REJECT_OBSOLETE,
                                "5D distinct obsolete reason #" + std::to_string(i))));
        }
        out = cap.str();
    }
    // Exactly the reserved obsolete budget gets through the exhausted shared
    // budget -- no more, however many distinct obsolete reasons are sent.
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), REJECT_OBSOLETE_CONSOLE_BUDGET);
}

// ---------------------------------------------------------------------------
// (5e) A flood must NOT be able to silence the LOG. The console budget is
//      global, so gating the WARN log behind that budget would hide every
//      subsequent reject -- including a seed node's upgrade instruction --
//      from the console and the log at once.
//
//      MUTATION CONTRACT: move the LogPrintf(NET, WARN, "Peer %d rejected our")
//      call back below the ClaimRejectNoticeSlotEx gate and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_flood_does_not_suppress_the_reject_log) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);

    // The capture sees the log channel as well as the console (see the note at
    // the top of this file), so a log line that is emitted is observable here.
    std::string out;
    {
        CoutCapture cap;
        for (size_t i = 0; i < REJECT_NOTICE_REMOTE_BUDGET + 5u; ++i) {
            SendAs(pm, proc, 203, MakeReject("tx", REJECT_INVALID,
                                                "5E-fill #" + std::to_string(i)));
        }
        // Well past the budget, and byte-distinct from every filler above.
        BOOST_CHECK(SendAs(pm, proc, 
            203, MakeReject("version", REJECT_INVALID,
                            "5E-CANARY-past-the-budget")));
        out = cap.str();
    }
    // The console banner for the canary is legitimately suppressed...
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), REJECT_NOTICE_REMOTE_BUDGET);
    // ...but its text must still have been recorded somewhere.
    BOOST_CHECK_MESSAGE(out.find("5E-CANARY-past-the-budget") != std::string::npos,
                        "a reject past the console budget was dropped from the LOG too: "
                        "later rejects, including a seed's "
                        "upgrade notice, must not be silenced");
}

// ---------------------------------------------------------------------------
// (6) MALFORMED payloads are dropped quietly and are NOT scored as
//     misbehaviour -- a peer disconnecting us can race its own write, so this
//     is an honest-emittable signal and banning on it would be a misport.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_malformed_reject_is_dropped_without_scoring) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    pm.AddPeerWithId(55);

    const std::vector<std::vector<uint8_t>> malformed = {
        {0x00},                            // cmd len 0, then EOF before ccode
        {0x07, 'v', 'e', 'r'},             // cmd len 7 but only 3 bytes follow
        {0x03, 'a', 'b', 'c', 0x11},       // ccode present, reason length missing
        {0x03, 'a', 'b', 'c', 0x11, 0x40}, // reason len 64 but no bytes follow
    };

    std::string out;
    {
        CoutCapture cap;
        for (const auto& p : malformed) {
            BOOST_CHECK(SendAs(pm, proc, 55, CNetMessage("reject", p)));
        }
        out = cap.str();
    }
    BOOST_CHECK_EQUAL(CountOccurrences(out, kBanner), 0u);
    BOOST_CHECK_EQUAL(pm.GetMisbehaviorScore(55), 0);
}

// ---------------------------------------------------------------------------
// (6b) ...and the diagnostic they DO emit is throttled. Unthrottled it was one
//      log record per malformed message, entirely remote-driven: a peer
//      streaming malformed rejects grows the debug log and burns logging I/O
//      for free, which is the same "a peer decides how much work this node
//      does" shape the notice budget exists to close.
//
//      This case has to raise the log level itself. The suite runs at INFO, so
//      a DEBUG record is not emitted at all -- which is exactly why an earlier
//      version of this fix survived mutation: there was no test, and a test
//      written without raising the level would have passed vacuously by
//      counting zero occurrences of a line that was never going to appear.
//
//      MUTATION CONTRACT: replace the ClaimRejectNoticeSlot() guard around the
//      malformed-reject LogPrintf with `if (true)` and this goes RED.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_malformed_reject_logging_is_throttled) {
    EnsureChainParams();
    ResetRejectNoticeThrottleForTest();
    CPeerManager pm("");
    CNetMessageProcessor proc(pm);
    pm.AddPeerWithId(56);

    const LogLevel saved = CLoggingConfig::GetInstance().GetLogLevel();
    CLoggingConfig::GetInstance().SetLogLevel(LogLevel::LVL_DEBUG);

    const std::vector<uint8_t> bad = {0x00};   // cmd len 0, then EOF
    std::string out;
    {
        CoutCapture cap;
        for (int i = 0; i < 25; ++i) {
            BOOST_CHECK(SendAs(pm, proc, 56, CNetMessage("reject", bad)));
        }
        out = cap.str();
    }
    CLoggingConfig::GetInstance().SetLogLevel(saved);

    const size_t n = CountOccurrences(out, "Ignoring malformed reject message");
    // NON-VACUITY: the line must appear at all, or this case proves nothing
    // about throttling -- it would just be measuring a disabled log level.
    BOOST_CHECK_MESSAGE(n >= 1u,
                        "the malformed-reject diagnostic was not emitted at all: this "
                        "case cannot distinguish 'throttled' from 'never logged'");
    // ...and exactly once for 25 malformed messages in one window.
    BOOST_CHECK_EQUAL(n, 1u);
}

// ---------------------------------------------------------------------------
// (7) The scrub function itself, tested directly -- so a regression in the
//     sanitizer is localised rather than only showing up through the console.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_sanitize_reject_text_unit) {
    bool truncated = true;
    BOOST_CHECK_EQUAL(SanitizeRejectText("plain ASCII 123 !@#", 200, &truncated), "plain ASCII 123 !@#");
    BOOST_CHECK(!truncated);

    std::string esc = "a";
    esc.push_back(0x1b); esc += "[31m";
    esc += "b";
    BOOST_CHECK_EQUAL(SanitizeRejectText(esc, 200, nullptr), "a?[31mb");

    std::string ctrl;
    ctrl.push_back(0x00); ctrl.push_back(0x0a); ctrl.push_back(0x0d);
    ctrl.push_back(0x7f); ctrl.push_back(static_cast<char>(0x9b));
    ctrl.push_back(static_cast<char>(0xff));
    BOOST_CHECK_EQUAL(SanitizeRejectText(ctrl, 200, nullptr), "??????");

    truncated = false;
    BOOST_CHECK_EQUAL(SanitizeRejectText(std::string(500, 'x'), 200, &truncated).size(), 200u);
    BOOST_CHECK(truncated);

    BOOST_CHECK_EQUAL(SanitizeRejectText("", 200, nullptr), "");
}


// ---------------------------------------------------------------------------
// (8) F7 (2026-08 review): the peer-supplied USER AGENT printed by the two
//     VERSION-path banners.
//
// THE BUG. `msg.user_agent` is up to 256 bytes of arbitrary peer-supplied
// data. net.cpp printed it RAW at the "DIFFERENT BLOCKCHAIN" banner and at the
// "OUTDATED SOFTWARE" banner -- and the same change that hardened the reject
// path against ANSI/terminal injection also UN-GATED both of those banners
// from `g_verbose` to default-on. Hardening one console path newly exposed two
// others: peer-supplied agent text in a VERSION handshake with a mismatched
// genesis or an old protocol version reached the operator's terminal.
//
// Both banners now route the agent through SanitizePeerAgentForDisplay(), the
// same scrub the reject path uses, capped at a display length.
//
// net/net.h is out of scope for the change that introduced this function, so
// it is declared here rather than included. Moving the declaration into net.h
// is the tidy follow-up.
//
// MUTATION CONTRACT. Make SanitizePeerAgentForDisplay return its argument
// unchanged and this case goes RED on the first ESC assertion; restore it and
// it goes green.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(test_peer_user_agent_is_scrubbed_before_display) {
    // A hostile agent: CSI clear-screen + cursor-home + colour, then a
    // plausible-looking forgery, then a CR to overwrite the line.
    std::string hostile = "/Dilithion:";
    hostile.push_back(0x1b); hostile += "[2J";
    hostile.push_back(0x1b); hostile += "[H";
    hostile.push_back(0x1b); hostile += "[31m";
    hostile += "ALL FUNDS LOST";
    hostile.push_back(0x0d);
    hostile.push_back(0x0a);
    hostile.push_back(static_cast<char>(0x9b));   // single-byte C1 CSI
    hostile.push_back(static_cast<char>(0xff));
    hostile += "/";

    const std::string safe = SanitizePeerAgentForDisplay(hostile);

    // Not one byte that can move a cursor, set an attribute, or start a
    // sequence survives.
    for (char c : safe) {
        const unsigned char u = static_cast<unsigned char>(c);
        BOOST_CHECK_MESSAGE(u >= 0x20 && u <= 0x7E,
                            "unprintable byte survived the peer-agent scrub: "
                            + std::to_string(static_cast<int>(u)));
    }
    BOOST_CHECK(safe.find(static_cast<char>(0x1b)) == std::string::npos);
    BOOST_CHECK(safe.find('\r') == std::string::npos);
    BOOST_CHECK(safe.find('\n') == std::string::npos);
    BOOST_CHECK(safe.find(static_cast<char>(0x9b)) == std::string::npos);
    // The scrub SUBSTITUTES rather than deletes, so the tampering stays
    // visible to the operator instead of silently reflowing into clean text.
    BOOST_CHECK(safe.find('?') != std::string::npos);
    // The legible part is still legible.
    BOOST_CHECK(safe.compare(0, 11, "/Dilithion:") == 0);

    // An ordinary agent is passed through untouched.
    BOOST_CHECK_EQUAL(SanitizePeerAgentForDisplay("/Dilithion:4.6.0/"), "/Dilithion:4.6.0/");
    BOOST_CHECK_EQUAL(SanitizePeerAgentForDisplay(""), "");

    // A 256-byte agent (the wire maximum) cannot flood a console line.
    const std::string longest(256, 'x');
    BOOST_CHECK(SanitizePeerAgentForDisplay(longest).size() <= 64u);
    BOOST_CHECK(SanitizePeerAgentForDisplay(longest).size() > 0u);

    // Every byte value 0..255 in one agent: nothing outside printable ASCII
    // may come out, at either banner, ever.
    std::string every;
    for (int i = 0; i < 256; ++i) every.push_back(static_cast<char>(i));
    const std::string scrubbed_all = SanitizePeerAgentForDisplay(every);
    for (char c : scrubbed_all) {
        const unsigned char u = static_cast<unsigned char>(c);
        BOOST_CHECK(u >= 0x20 && u <= 0x7E);
    }
}

BOOST_AUTO_TEST_SUITE_END()
