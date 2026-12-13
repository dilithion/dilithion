// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// Amounts read from RPC input are exact: one parser, range checked before any
// multiply. Rows AN-01 to AN-15 of the wallet/node contract.
//
//   AN-01  parse_text_accepts       texts that are amounts, to the ion
//   AN-02  parse_text_refuses       texts that are not
//   AN-03  json_value_exact         JSON numbers and strings, by value
//   AN-04  wire_send_object_exponent  sendtoaddress over the real listener
//   AN-05..09  wire_send_*, wire_estimate_forms  the object and array forms
//   AN-10..12  wire_createhtlc/initiateswap/acceptswap_amounts
//   AN-13..15  x402_rpc_amounts, x402_http_amounts, x402_requirements_amount
//
// Nothing here opens a wallet file; the funded wallet is in memory and its
// UTXO database sits in a temp directory the fixture removes.

#include <boost/test/unit_test.hpp>

#include <rpc/json_util.h>
#include <util/moneystr.h>
#include <test/rpc_test_fixtures.h>

#include <3rdparty/json.hpp>
#include <x402/facilitator.h>
#include <x402/x402_types.h>

#include <string>
#include <utility>
#include <vector>

namespace {

using nlohmann::json;
using namespace rpc_test;

// Returns the ions for `text`, or -1 if the parser refused it.
CAmount ParseText(const std::string& text) {
    CAmount out = -1;
    std::string why;
    if (!ParseAmountText(text, out, &why)) return -1;
    return out;
}

// Runs AmountFromJson on a value written as JSON text. Returns true and the
// ions when accepted; on refusal returns false and the message in `why`.
bool FromToken(const std::string& token, CAmount& out, std::string& why) {
    const json v = json::parse(token);
    try {
        out = RPCUtil::AmountFromJson(v, "amount");
        return true;
    } catch (const std::runtime_error& e) {
        why = e.what();
        return false;
    }
}

} // namespace

BOOST_AUTO_TEST_SUITE(rpc_amount_tests)

// AN-01
BOOST_AUTO_TEST_CASE(parse_text_accepts) {
    const std::vector<std::pair<std::string, CAmount>> good = {
        {"0", 0},
        {"0.0005", 50000},
        {"0.29", 29000000},
        {"1", 100000000},
        {"20999999.99999999", 2099999999999999LL},
        {"21000000", MAX_MONEY},
    };
    for (const auto& g : good) {
        CAmount out = -1;
        std::string why;
        const bool ok = ParseAmountText(g.first, out, &why);
        BOOST_CHECK_MESSAGE(ok, "'" << g.first << "' must be accepted; got: " << why);
        BOOST_CHECK_MESSAGE(out == g.second,
                            "'" << g.first << "' must read as " << g.second << " ions, read " << out);
    }
}

// AN-02
BOOST_AUTO_TEST_CASE(parse_text_refuses) {
    const std::vector<std::string> bad = {
        "", " 1", "1 ", "+1", "-1", "1e-5", "5e-05", "1E2", "0x10", "inf", "nan",
        ".5", "5.", "00.5", "01.5", "1,5", "1.5abc",
        "1.000000001", "1.500000000", "21000000.00000001", "123456789",
        "\xEF\xBC\x91",  // full-width digit one (U+FF11)
    };
    for (const auto& t : bad) {
        CAmount out = -1;
        std::string why;
        const bool ok = ParseAmountText(t, out, &why);
        BOOST_CHECK_MESSAGE(!ok, "'" << t << "' must be refused; read as " << out << " ions");
        if (!ok) BOOST_CHECK_MESSAGE(!why.empty(), "'" << t << "' was refused without a reason");
    }
}

// AN-03
BOOST_AUTO_TEST_CASE(json_value_exact) {
    const std::vector<std::pair<std::string, CAmount>> exact = {
        {"0.29", 29000000},
        {"0.0005", 50000},
        {"0.00005", 5000},
        {"1.23456789", 123456789},
        {"20999999.99999999", 2099999999999999LL},
        {"1e-3", 100000},
        {"1e2", 10000000000LL},
        {"0.29000000000000000001", 29000000},
        {"5", 500000000},
        {"21000000", MAX_MONEY},
        {"-0.0", 0},
        {"-0", 0},
        {"\"0.29\"", 29000000},
    };
    for (const auto& e : exact) {
        CAmount out = -1;
        std::string why;
        const bool ok = FromToken(e.first, out, why);
        BOOST_CHECK_MESSAGE(ok, "token " << e.first << " must be accepted; got: " << why);
        BOOST_CHECK_MESSAGE(out == e.second,
                            "token " << e.first << " must read as " << e.second << " ions, read " << out);
    }

    const std::vector<std::string> refused = {
        "0.123456789", "0.30000000000000004", "-0.5", "1e300", "21000000.5",
        "21000001", "92233720369", "184467440738", "18446744073709551615", "-1",
        "true", "null", "{}", "[]",
    };
    for (const auto& t : refused) {
        CAmount out = -1;
        std::string why;
        const bool ok = FromToken(t, out, why);
        BOOST_CHECK_MESSAGE(!ok, "token " << t << " must be refused; read as " << out << " ions");
        if (!ok) {
            BOOST_CHECK_MESSAGE(why.rfind("Invalid amount for 'amount'", 0) == 0,
                                "token " << t << " refusal text: " << why);
        }
    }
}

// AN-04: the pages post sendtoaddress as an object. nlohmann re-writes
// 0.00005 as 5e-05 before the handler reads it; the handler must refuse it
// (below the 0.0005 minimum), and must not pay 5 coins.
BOOST_AUTO_TEST_CASE(wire_send_object_exponent) {
    FundedFixture fx("amount_send", 4);
    CWallet recipient;
    BOOST_REQUIRE(recipient.GenerateNewKey());
    const std::string to = recipient.GetNewAddress().ToString();

    LiveServer live("amount_send", [&](CRPCServer& s) { fx.Register(s); });
    const std::string body =
        std::string("{\"jsonrpc\":\"2.0\",\"method\":\"sendtoaddress\",\"params\":{\"address\":\"") + to +
        "\",\"amount\":0.00005},\"id\":1}";
    const std::string reply = live.Post(body);

    BOOST_CHECK_MESSAGE(reply.find("0.0005") != std::string::npos,
                        "the refusal must name the 0.0005 minimum; reply: " << reply);
    BOOST_CHECK_MESSAGE(reply.find("\"txid\"") == std::string::npos,
                        "an amount of 0.00005 must not be sent; reply: " << reply);
    BOOST_CHECK_EQUAL(fx.mempool.Size(), 0u);
    BOOST_CHECK_MESSAGE(fx.wallet.ListLockedCoins().empty(), "no coin may be left locked");
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// AN-05 to AN-09: sendtoaddress and estimatesendfee over the real listener.
// Each scenario that can pay gets its own funded wallet, so one payment never
// uses the coins another one is checking.
// ---------------------------------------------------------------------------
namespace {

struct SendRig {
    FundedFixture fx;
    CWallet recipient;
    std::string to;
    std::vector<uint8_t> to_script;
    LiveServer live;

    static std::string NewAddress(CWallet& w) {
        BOOST_REQUIRE(w.GenerateNewKey());
        return w.GetNewAddress().ToString();
    }

    explicit SendRig(const std::string& tag, CAmount coin_value = 5 * 100000000LL)
        : fx(tag, 4, coin_value),
          to(NewAddress(recipient)),
          to_script(WalletCrypto::CreateScriptPubKey(recipient.GetPubKeyHash())),
          live(tag, [this](CRPCServer& s) { fx.Register(s); }) {}

    std::string Call(const std::string& method, const std::string& params_json) {
        return live.Post(std::string("{\"jsonrpc\":\"2.0\",\"method\":\"") + method +
                         "\",\"params\":" + params_json + ",\"id\":1}");
    }

    // The handler called directly with the params text, as the dispatcher does after it has
    // parsed the request: a number token the HTTP parse would refuse still reaches the handler
    // here. Returns the response's error text, or the result text.
    std::string Direct(const std::string& method, const std::string& params_text) {
        try {
            return live.server->InvokeRPCForTest(method, params_text);
        } catch (const std::exception& e) {
            return std::string("THROWN: ") + e.what();
        }
    }

    // object form: {"address":A,"amount":<raw>}
    std::string Obj(const std::string& method, const std::string& raw_amount) {
        return Call(method, "{\"address\":\"" + to + "\",\"amount\":" + raw_amount + "}");
    }
    // array form: [A,<raw>]
    std::string Arr(const std::string& method, const std::string& raw_amount) {
        return Call(method, "[\"" + to + "\"," + raw_amount + "]");
    }

    // Value of every output that pays the recipient, over all mempool entries.
    std::vector<uint64_t> PaidToRecipient() const {
        std::vector<uint64_t> paid;
        for (const auto& tx : fx.mempool.GetOrderedTxs()) {
            for (const auto& out : tx->vout) {
                if (out.scriptPubKey == to_script) paid.push_back(out.nValue);
            }
        }
        return paid;
    }
};

// The send paid the recipient exactly `ions` and nothing else came out.
void CheckPaid(SendRig& rig, const std::string& reply, uint64_t ions, const std::string& what) {
    BOOST_CHECK_MESSAGE(reply.find("\"txid\"") != std::string::npos,
                        what << ": the send must succeed; reply: " << reply);
    const std::vector<uint64_t> paid = rig.PaidToRecipient();
    BOOST_CHECK_MESSAGE(paid.size() == 1 && paid[0] == ions,
                        what << ": recipient output must be " << ions << " ions; got "
                             << (paid.empty() ? std::string("none") : std::to_string(paid[0])));
}

// The send was refused: an error reply, no txid, an empty mempool, no coin held.
void CheckNotSent(SendRig& rig, const std::string& reply, const std::string& what) {
    BOOST_TEST_MESSAGE(what << " -> " << reply);
    BOOST_CHECK_MESSAGE(reply.find("\"error\"") != std::string::npos,
                        what << ": must be refused; reply: " << reply);
    BOOST_CHECK_MESSAGE(reply.find("\"txid\"") == std::string::npos,
                        what << ": must not be sent; reply: " << reply);
    BOOST_CHECK_MESSAGE(rig.fx.mempool.Size() == 0u, what << ": the mempool must be empty");
    BOOST_CHECK_MESSAGE(rig.fx.wallet.ListLockedCoins().empty(), what << ": no coin may stay locked");
}

} // namespace

BOOST_AUTO_TEST_SUITE(rpc_amount_tests)

// AN-05: the object form with a number that has no exact binary value.
// nlohmann writes 0.29 back as 0.29; the old read cast 28.999999..e6 down.
BOOST_AUTO_TEST_CASE(wire_send_object_exact) {
    SendRig rig("amount_obj_exact");
    CheckPaid(rig, rig.Obj("sendtoaddress", "0.29"), 29000000, "object 0.29");
}

// AN-06: the pages post the amount as text.
BOOST_AUTO_TEST_CASE(wire_send_object_string) {
    SendRig rig("amount_obj_string");
    CheckPaid(rig, rig.Obj("sendtoaddress", "\"0.29000000\""), 29000000, "object \"0.29000000\"");
}

// AN-07: 1e+16 is written back in exponent form; the old scanner stopped at
// the 'e' and paid 1 coin.
BOOST_AUTO_TEST_CASE(wire_send_object_large_exponent) {
    SendRig rig("amount_obj_big");
    const std::string reply = rig.Obj("sendtoaddress", "1e+16");
    CheckNotSent(rig, reply, "object 1e+16");
    BOOST_CHECK_MESSAGE(reply.find("maximum supply") != std::string::npos,
                        "the refusal must say the amount is above the supply; reply: " << reply);
}

// AN-08: the array forms, number and text.
BOOST_AUTO_TEST_CASE(wire_send_array_forms) {
    {
        SendRig rig("amount_arr_num");
        CheckPaid(rig, rig.Arr("sendtoaddress", "0.29"), 29000000, "array 0.29");
    }
    {
        SendRig rig("amount_arr_str");
        CheckPaid(rig, rig.Arr("sendtoaddress", "\"0.29000000\""), 29000000, "array \"0.29000000\"");
    }
    const char* refused[] = {"1.5abc", "1e0", "1e-1", " 1.5", "+1.5", ".5", "5.", "01.5", "nan", "inf"};
    for (const char* t : refused) {
        SendRig rig("amount_arr_bad");
        const std::string reply = rig.Arr("sendtoaddress", std::string("\"") + t + "\"");
        CheckNotSent(rig, reply, std::string("array \"") + t + "\"");
        BOOST_CHECK_MESSAGE(reply.find("Invalid amount for 'amount'") != std::string::npos,
                            "array \"" << t << "\" must be refused as an invalid amount text; reply: " << reply);
    }
}

// AN-09: estimatesendfee, object and array, number and text.
BOOST_AUTO_TEST_CASE(wire_estimate_forms) {
    struct Form { const char* name; bool object; const char* raw; };
    const Form exact[] = {
        {"object number", true, "0.29"},
        {"object text", true, "\"0.29000000\""},
        {"array number", false, "0.29"},
        {"array text", false, "\"0.29000000\""},
    };
    for (const Form& f : exact) {
        SendRig rig("amount_est_ok");
        const std::string reply = f.object ? rig.Obj("estimatesendfee", f.raw)
                                           : rig.Arr("estimatesendfee", f.raw);
        BOOST_CHECK_MESSAGE(reply.find("\"amount\":0.29000000") != std::string::npos,
                            f.name << ": the estimate must be for exactly 0.29; reply: " << reply);
    }
    const Form refused[] = {
        {"object number 0.00005", true, "0.00005"},
        {"array number 0.00005", false, "0.00005"},
        {"object text 0.00005", true, "\"0.00005\""},
        {"array text 0.00005", false, "\"0.00005\""},
    };
    for (const Form& f : refused) {
        SendRig rig("amount_est_bad");
        const std::string reply = f.object ? rig.Obj("estimatesendfee", f.raw)
                                           : rig.Arr("estimatesendfee", f.raw);
        BOOST_CHECK_MESSAGE(reply.find("\"error\"") != std::string::npos &&
                                reply.find("0.0005") != std::string::npos,
                            f.name << ": must be refused naming the 0.0005 minimum; reply: " << reply);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// AN-10 to AN-12: createhtlc, initiateswap and acceptswap over the real
// listener. The handlers refuse below the script V2 activation height, so the
// rig lowers it in the fixture's own copy of the chain parameters. The swap
// store is in memory (no data directory), so no file is written.
// ---------------------------------------------------------------------------
namespace {

struct SwapRig : SendRig {
    // 50-coin outputs: a read that pays 5 coins must be able to complete, so the RED is the amount and not the funds.
    explicit SwapRig(const std::string& tag) : SendRig(tag, 50 * 100000000LL) {
        fx.params_guard.params.scriptV2ActivationHeight = -1;
    }

    const std::string hash_lock = std::string(64, 'a');
    const std::string their_txid = std::string(64, 'b');

    bool HasOutputValue(uint64_t ions) const {
        for (const auto& tx : fx.mempool.GetOrderedTxs()) {
            for (const auto& out : tx->vout) {
                if (out.nValue == ions) return true;
            }
        }
        return false;
    }

    // createhtlc
    std::string HtlcObj(const std::string& raw_amount) {
        return Call("createhtlc", "{\"amount\":" + raw_amount + ",\"recipient_address\":\"" + to +
                                      "\",\"hash_lock\":\"" + hash_lock + "\",\"timeout_blocks\":144}");
    }
    std::string HtlcArr(const std::string& raw_amount) {
        return Call("createhtlc", "[" + raw_amount + ",\"" + to + "\",\"" + hash_lock + "\",144]");
    }
    // initiateswap
    std::string InitObj(const std::string& send, const std::string& recv) {
        return Call("initiateswap", "{\"their_chain\":\"dil\",\"send_amount\":" + send +
                                        ",\"receive_amount\":" + recv + ",\"their_claim_address\":\"" + to +
                                        "\",\"timeout_blocks\":384}");
    }
    std::string InitArr(const std::string& send, const std::string& recv) {
        return Call("initiateswap", "[\"dil\"," + send + "," + recv + ",\"" + to + "\",\"" + to + "\",384]");
    }
    // acceptswap
    std::string AcceptObj(const std::string& amount, const std::string& recv) {
        return Call("acceptswap", "{\"hash_lock\":\"" + hash_lock + "\",\"amount\":" + amount +
                                      ",\"their_htlc_txid\":\"" + their_txid + "\",\"their_htlc_vout\":0," +
                                      "\"their_claim_address\":\"" + to + "\",\"timeout_blocks\":192," +
                                      "\"their_chain\":\"dil\",\"receive_amount\":" + recv + "}");
    }
    std::string AcceptArr(const std::string& amount, const std::string& recv) {
        return Call("acceptswap", "[\"" + hash_lock + "\"," + amount + ",\"" + their_txid + "\",0,\"" + to +
                                      "\",192,\"dil\"," + recv + "]");
    }
    std::string Swaps() { return Call("listswaps", "[]"); }
};

bool Contains(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

void CheckLocked(SwapRig& rig, const std::string& reply, uint64_t ions, const std::string& what) {
    BOOST_CHECK_MESSAGE(!Contains(reply, "\"error\""), what << ": must succeed; reply: " << reply);
    BOOST_CHECK_MESSAGE(rig.fx.mempool.Size() == 1u, what << ": exactly one transaction must be in the mempool");
    BOOST_CHECK_MESSAGE(rig.HasOutputValue(ions), what << ": an output of " << ions << " ions must exist");
}

} // namespace

BOOST_AUTO_TEST_SUITE(rpc_amount_tests)

// AN-10: createhtlc, object and array forms.
BOOST_AUTO_TEST_CASE(wire_createhtlc_amounts) {
    {
        SwapRig rig("amount_htlc_obj");
        CheckLocked(rig, rig.HtlcObj("0.29"), 29000000, "createhtlc object 0.29");
    }
    {
        SwapRig rig("amount_htlc_arr");
        CheckLocked(rig, rig.HtlcArr("0.29"), 29000000, "createhtlc array 0.29");
    }
    {
        SwapRig rig("amount_htlc_obj_dust");
        CheckNotSent(rig, rig.HtlcObj("0.00005"), "createhtlc object 0.00005");
    }
    {
        SwapRig rig("amount_htlc_arr_dust");
        CheckNotSent(rig, rig.HtlcArr("0.00005"), "createhtlc array 0.00005");
    }
    {
        SwapRig rig("amount_htlc_arr_big");
        const std::string reply = rig.HtlcArr("1e30");
        CheckNotSent(rig, reply, "createhtlc array 1e30");
        BOOST_CHECK_MESSAGE(Contains(reply, "Invalid amount for 'amount'"),
                            "array 1e30 must be refused by the amount parser; reply: " << reply);
    }
    {
        SwapRig rig("amount_htlc_obj_big");
        const std::string reply = rig.HtlcObj("1e30");
        CheckNotSent(rig, reply, "createhtlc object 1e30");
        BOOST_CHECK_MESSAGE(Contains(reply, "Invalid amount for 'amount'"),
                            "object 1e30 must be refused by the amount parser; reply: " << reply);
    }
}

// AN-11: initiateswap; the counterparty command carries the receive amount
// with exactly 8 decimals.
BOOST_AUTO_TEST_CASE(wire_initiateswap_amounts) {
    {
        SwapRig rig("amount_init_obj");
        const std::string reply = rig.InitObj("0.29", "0.57");
        CheckLocked(rig, reply, 29000000, "initiateswap object send 0.29");
        BOOST_CHECK_MESSAGE(Contains(reply, "0.57000000"),
                            "the command text must carry 0.57000000; reply: " << reply);
    }
    {
        SwapRig rig("amount_init_arr");
        const std::string reply = rig.InitArr("0.29", "0.57");
        CheckLocked(rig, reply, 29000000, "initiateswap array send 0.29");
        BOOST_CHECK_MESSAGE(Contains(reply, "0.57000000"),
                            "the command text must carry 0.57000000; reply: " << reply);
    }
    {
        SwapRig rig("amount_init_recv");
        const std::string reply = rig.InitObj("0.29", "0.00005");
        CheckLocked(rig, reply, 29000000, "initiateswap object receive 0.00005");
        const std::string swaps = rig.Swaps();
        BOOST_CHECK_MESSAGE(Contains(swaps, "\"their_amount\":0.00005000"),
                            "receive 0.00005 must be stored as 5,000 ions; swaps: " << swaps);
    }
    {
        SwapRig rig("amount_init_dust");
        CheckNotSent(rig, rig.InitObj("0.00005", "1"), "initiateswap object send 0.00005");
    }
    {
        SwapRig rig("amount_init_big");
        const std::string reply = rig.InitObj("1e30", "1");
        CheckNotSent(rig, reply, "initiateswap object send 1e30");
        BOOST_CHECK_MESSAGE(Contains(reply, "Invalid amount for 'send_amount'"),
                            "send 1e30 must be refused by the amount parser; reply: " << reply);
    }
}

// AN-12: acceptswap, object and array forms.
BOOST_AUTO_TEST_CASE(wire_acceptswap_amounts) {
    {
        SwapRig rig("amount_acc_obj");
        const std::string reply = rig.AcceptObj("0.29", "0.00005");
        CheckLocked(rig, reply, 29000000, "acceptswap object amount 0.29");
        const std::string swaps = rig.Swaps();
        BOOST_CHECK_MESSAGE(Contains(swaps, "\"our_amount\":0.29000000"),
                            "our amount must be stored as 29,000,000 ions; swaps: " << swaps);
        BOOST_CHECK_MESSAGE(Contains(swaps, "\"their_amount\":0.00005000"),
                            "receive 0.00005 must be stored as 5,000 ions; swaps: " << swaps);
    }
    {
        SwapRig rig("amount_acc_obj_recv");
        const std::string reply = rig.AcceptObj("0.29", "0.57");
        CheckLocked(rig, reply, 29000000, "acceptswap object amount 0.29, receive 0.57");
        const std::string swaps = rig.Swaps();
        BOOST_CHECK_MESSAGE(Contains(swaps, "\"their_amount\":0.57000000"),
                            "receive 0.57 must be stored exactly; swaps: " << swaps);
    }
    {
        SwapRig rig("amount_acc_arr");
        const std::string reply = rig.AcceptArr("0.29", "0.57");
        CheckLocked(rig, reply, 29000000, "acceptswap array amount 0.29");
        const std::string swaps = rig.Swaps();
        BOOST_CHECK_MESSAGE(Contains(swaps, "\"their_amount\":0.57000000"),
                            "receive 0.57 must be stored exactly; swaps: " << swaps);
    }
    {
        SwapRig rig("amount_acc_dust");
        CheckNotSent(rig, rig.AcceptObj("0.00005", "1"), "acceptswap object amount 0.00005");
    }
    {
        SwapRig rig("amount_acc_big");
        const std::string reply = rig.AcceptArr("1e30", "1");
        CheckNotSent(rig, reply, "acceptswap array amount 1e30");
        BOOST_CHECK_MESSAGE(Contains(reply, "Invalid amount for 'amount'"),
                            "amount 1e30 must be refused by the amount parser; reply: " << reply);
    }
}

// A-9(b): a number token past the double range reaches the handler and comes back as a
// refusal on every object-form path, never the generic internal error.
BOOST_AUTO_TEST_CASE(wire_object_overflow_token) {
    auto check = [&](const std::string& reply, const std::string& what) {
        BOOST_CHECK_MESSAGE(Contains(reply, "mount") && !Contains(reply, "json.exception"),
                            what << ": 1e400 must be refused as an amount problem, not an internal error; reply: " << reply);
    };
    {
        SwapRig rig("amount_ovf_htlc");
        check(rig.Direct("createhtlc", "{\"amount\":1e400,\"recipient_address\":\"" + rig.to + "\",\"hash_lock\":\"" + rig.hash_lock + "\",\"timeout_blocks\":144}"), "createhtlc object");
        BOOST_CHECK(rig.fx.mempool.Size() == 0u);
    }
    {
        SwapRig rig("amount_ovf_init");
        check(rig.Direct("initiateswap", "{\"their_chain\":\"dil\",\"send_amount\":1e400,\"receive_amount\":1,\"their_claim_address\":\"" + rig.to + "\",\"timeout_blocks\":384}"), "initiateswap object");
        BOOST_CHECK(rig.fx.mempool.Size() == 0u);
    }
    {
        SwapRig rig("amount_ovf_accept");
        check(rig.Direct("acceptswap", "{\"hash_lock\":\"" + rig.hash_lock + "\",\"amount\":1e400,\"their_htlc_txid\":\"" + rig.their_txid + "\",\"their_htlc_vout\":0,\"their_claim_address\":\"" + rig.to + "\",\"timeout_blocks\":192,\"their_chain\":\"dil\",\"receive_amount\":1}"), "acceptswap object");
        BOOST_CHECK(rig.fx.mempool.Size() == 0u);
    }
    {
        SwapRig rig("amount_ovf_send");
        check(rig.Direct("sendtoaddress", "{\"address\":\"" + rig.to + "\",\"amount\":1e400}"), "sendtoaddress object");
        BOOST_CHECK(rig.fx.mempool.Size() == 0u);
    }
    {
        SwapRig rig("amount_ovf_est");
        check(rig.Direct("estimatesendfee", "{\"address\":\"" + rig.to + "\",\"amount\":1e400}"), "estimatesendfee object");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// AN-13 to AN-15: x402 amounts are whole ions, read by value.
// ---------------------------------------------------------------------------
namespace {

// Raw JSON tokens for the amount, as they would sit after "amount":.
const char* const kIonsRefused[] = {
    "1.5", "1e20", "-1", "-1.0",
    "\"12345678901234567890\"",   // 20 digits, below 2^64: the length check refuses it
    "\"18446744073709551617\"",   // 2^64 + 1: wraps to 1 without the length check
    "\"36893488147419103232\"",   // 2^65: wraps to 0 without the length check
    "\"21000000000000001\"",      // 17 digits
    "\"2100000000000001\"",       // 16 digits, above MAX_MONEY
    "\"+5\"", "\"05\"", "\" 5\"", "\"\"",
};
const char* const kIonsAccepted[] = {"100000", "\"100000\"", "100000.0", "\"2100000000000000\""};
const char* const kIonsZero[] = {"0", "\"0\"", "-0.0"};

struct X402Rig {
    FundedFixture fx;
    x402::CFacilitator facilitator;
    LiveServer live;

    explicit X402Rig(const std::string& tag)
        : fx(tag, 1),
          live(tag, [this](CRPCServer& s) { fx.Register(s); s.RegisterX402Facilitator(&facilitator); }) {}

    std::string Call(const std::string& method, const std::string& raw_amount) {
        return live.Post(std::string("{\"jsonrpc\":\"2.0\",\"method\":\"") + method +
                         "\",\"params\":{\"rawTransaction\":\"00\",\"recipient\":\"x\",\"amount\":" +
                         raw_amount + "},\"id\":1}");
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(rpc_amount_tests)

// AN-13: every vector through IonsFromJson directly, then through both RPCs.
BOOST_AUTO_TEST_CASE(x402_rpc_amounts) {
    for (const char* t : kIonsRefused) {
        const json v = json::parse(t);
        bool refused = false;
        std::string why;
        try { RPCUtil::IonsFromJson(v, "amount"); } catch (const std::runtime_error& e) { refused = true; why = e.what(); }
        BOOST_CHECK_MESSAGE(refused, "IonsFromJson must refuse " << t);
        BOOST_CHECK_MESSAGE(why.rfind("Invalid amount for 'amount'", 0) == 0, t << " refusal text: " << why);
    }
    {
        const std::pair<const char*, CAmount> good[] = {
            {"100000", 100000}, {"\"100000\"", 100000}, {"100000.0", 100000},
            {"\"2100000000000000\"", MAX_MONEY}, {"0", 0}, {"\"0\"", 0}, {"-0.0", 0}};
        for (const auto& g : good) {
            CAmount out = -1;
            try {
                out = RPCUtil::IonsFromJson(json::parse(g.first), "amount");
            } catch (const std::exception& e) {
                BOOST_ERROR("IonsFromJson must accept " << g.first << ": " << e.what());
            }
            BOOST_CHECK_MESSAGE(out == g.second, g.first << " must read as " << g.second << ", read " << out);
        }
    }

    for (const char* method : {"verifyx402payment", "settlex402payment"}) {
        X402Rig rig("amount_x402_rpc");
        for (const char* t : kIonsRefused) {
            const std::string reply = rig.Call(method, t);
            BOOST_CHECK_MESSAGE(Contains(reply, "Invalid amount for 'amount'"),
                                method << " " << t << " must be refused by the amount parser; reply: " << reply);
        }
        for (const char* t : kIonsAccepted) {
            const std::string reply = rig.Call(method, t);
            BOOST_CHECK_MESSAGE(!Contains(reply, "Invalid amount") && !Contains(reply, "must be positive"),
                                method << " " << t << " must pass the amount parse; reply: " << reply);
        }
        for (const char* t : kIonsZero) {
            const std::string reply = rig.Call(method, t);
            BOOST_CHECK_MESSAGE(!Contains(reply, "Invalid amount") && Contains(reply, "Amount must be positive"),
                                method << " " << t << " must read as 0 and be refused as not positive; reply: " << reply);
        }
    }
}

// A-9(b): 1e400 through both x402 RPCs is a refusal, not the generic internal error.
BOOST_AUTO_TEST_CASE(x402_rpc_overflow_token) {
    for (const char* method : {"verifyx402payment", "settlex402payment"}) {
        X402Rig rig("amount_x402_ovf");
        std::string reply;
        try {
            reply = rig.live.server->InvokeRPCForTest(method, "{\"rawTransaction\":\"00\",\"recipient\":\"x\",\"amount\":1e400}");
        } catch (const std::exception& e) {
            reply = std::string("THROWN: ") + e.what();
        }
        BOOST_CHECK_MESSAGE(Contains(reply, "mount") && !Contains(reply, "json.exception"),
                            method << " 1e400 must be refused as an amount problem, not an internal error; reply: " << reply);
    }
}

// AN-14: the /x402/verify and /x402/settle bodies.
BOOST_AUTO_TEST_CASE(x402_http_amounts) {
    x402::CFacilitator fac;
    fac.GetVMA().SetMicropaymentThreshold(1000);
    auto post = [&](const char* endpoint, const std::string& body) {
        return fac.HandleRequest("POST", std::string("/x402/") + endpoint, body, "127.0.0.1");
    };
    auto body = [](const std::string& tail) {
        return std::string("{\"rawTransaction\":\"00\",\"recipient\":\"x\"") + tail + "}";
    };

    for (const char* ep : {"verify", "settle"}) {
        const std::string what = std::string(ep) + " ";
        std::string r = post(ep, body(",\"amount\":1.5"));
        BOOST_CHECK_MESSAGE(Contains(r, " 400 ") && Contains(r, "Missing or invalid amount field"),
                            what << "amount 1.5 must be refused 400; reply: " << r);
        r = post(ep, body(",\"amount\":100,\"amount\":1"));
        BOOST_CHECK_MESSAGE(Contains(r, " 400 ") && Contains(r, "Missing or invalid amount field"),
                            what << "two top-level amount keys must be refused 400; reply: " << r);
        r = post(ep, std::string("not json {\"rawTransaction\":\"00\",\"recipient\":\"x\",\"amount\":100}"));
        BOOST_CHECK_MESSAGE(Contains(r, " 400 ") && Contains(r, "Invalid JSON body"),
                            what << "a body that is not JSON must be refused 400; reply: " << r);
        r = post(ep, body(",\"amount\":100,\"meta\":{\"amount\":1}"));
        BOOST_CHECK_MESSAGE(!Contains(r, "Missing or invalid amount field") && !Contains(r, "Invalid JSON body"),
                            what << "a nested second amount must be ignored; reply: " << r);
        r = post(ep, body(",\"amount\":\"100\""));
        BOOST_CHECK_MESSAGE(!Contains(r, "Missing or invalid amount field") && !Contains(r, "Invalid JSON body"),
                            what << "amount \"100\" must be accepted; reply: " << r);
    }
    // The amount that was read is visible on verify (tier by the 1000 threshold):
    // the top-level 5000 is used, never the nested 1.
    const std::string r = post("verify", body(",\"amount\":5000,\"meta\":{\"amount\":1}"));
    BOOST_CHECK_MESSAGE(Contains(r, "\"tier\":\"standard\""),
                        "the top-level amount (5000) must be the one read; reply: " << r);
    // Nested amount written first in the text: a first-match text read would take the 1.
    for (const char* ep : {"verify", "settle"}) {
        const std::string r2 = post(ep, body(",\"meta\":{\"amount\":1},\"amount\":5000"));
        BOOST_CHECK_MESSAGE(!Contains(r2, "Missing or invalid amount field") && !Contains(r2, "Invalid JSON body"),
                            ep << ": a nested amount ahead of the top-level one must be ignored; reply: " << r2);
    }
    const std::string r3 = post("verify", body(",\"meta\":{\"amount\":1},\"amount\":5000"));
    BOOST_CHECK_MESSAGE(Contains(r3, "\"tier\":\"standard\""),
                        "the top-level amount (5000) must be read even when a nested amount comes first; reply: " << r3);
}

// AN-15: the requirements text reads accepts[0].amount.
BOOST_AUTO_TEST_CASE(x402_requirements_amount) {
    auto text = [](const std::string& accepts) {
        return std::string("{\"version\":1,\"error\":\"\",\"resource\":{\"url\":\"u\",\"description\":\"d\","
                           "\"mimeType\":\"m\"},\"accepts\":[") + accepts + "]}";
    };
    auto entry = [](const std::string& amounts) {
        return std::string("{\"scheme\":\"exact\",\"network\":\"n\",\"asset\":\"a\",") + amounts +
               ",\"recipient\":\"r\",\"timeout\":60}";
    };
    auto parse = [](const std::string& t, x402::PaymentRequired& out) {
        std::string err;
        return x402::PaymentRequired::FromJSON(t, out, err);
    };

    x402::PaymentRequired pr;
    BOOST_CHECK_MESSAGE(!parse(text(entry("\"amount\":1.5")), pr), "accepts[0].amount 1.5 must be refused");
    {
        x402::PaymentRequired p;
        const bool ok = parse(text(entry("\"amount\":100") + "," + entry("\"amount\":200")), p);
        BOOST_CHECK_MESSAGE(ok && p.accepts.size() == 1 && p.accepts[0].amount == 100,
                            "two entries (100, 200): 100 must be read");
    }
    BOOST_CHECK_MESSAGE(!parse(text(entry("\"amount\":100,\"amount\":200")), pr),
                        "two amount keys inside accepts[0] must be refused");
    BOOST_CHECK_MESSAGE(!parse("not json \"version\":1,\"accepts\":[{\"scheme\":\"exact\",\"network\":\"n\","
                               "\"amount\":100}]", pr),
                        "a text that is not valid JSON must be refused");
    {
        // An amount inside resource, ahead of accepts: a first-match text read would take the 1.
        const std::string t = "{\"version\":1,\"error\":\"\",\"resource\":{\"url\":\"u\",\"description\":\"d\","
                              "\"mimeType\":\"m\",\"amount\":1},\"accepts\":[" + entry("\"amount\":100") + "]}";
        x402::PaymentRequired p;
        const bool ok = parse(t, p);
        BOOST_CHECK_MESSAGE(ok && p.accepts.size() == 1 && p.accepts[0].amount == 100,
                            "an amount inside resource must not be read; accepts[0].amount (100) must be");
    }
    {
        // accepts[0] without an amount is refused (it used to succeed with amount 0).
        x402::PaymentRequired p;
        std::string err;
        const bool ok = x402::PaymentRequired::FromJSON(text(entry("\"memo\":\"none\"")), p, err);
        BOOST_CHECK_MESSAGE(!ok && err.find("Missing amount in accepts[0]") != std::string::npos,
                            "accepts[0] with no amount must be refused; ok=" << ok << " err=" << err);
        x402::PaymentRequired q;
        std::string err2;
        const std::string empty = "{\"version\":1,\"scheme\":\"exact\",\"network\":\"n\",\"recipient\":\"r\",\"accepts\":[]}";
        const bool ok2 = x402::PaymentRequired::FromJSON(empty, q, err2);
        BOOST_CHECK_MESSAGE(!ok2 && err2.find("Missing amount in accepts[0]") != std::string::npos,
                            "empty accepts with a top-level scheme must be refused; ok=" << ok2 << " err=" << err2);
    }
    {
        // A-9(a): every accepts[0] field is read by value, so top-level look-alikes are not read.
        const std::string t = "{\"version\":1,\"amount\":999999,\"scheme\":\"TOPSCHEME\",\"network\":\"other-net\","
                              "\"asset\":\"TOPASSET\",\"recipient\":\"OTHER\",\"timeout\":999,"
                              "\"accepts\":[{\"scheme\":\"exact\",\"network\":\"right-net\",\"asset\":\"RIGHTASSET\","
                              "\"amount\":1000000,\"recipient\":\"RIGHT\",\"timeout\":60}]}";
        x402::PaymentRequired p;
        std::string err;
        const bool ok = x402::PaymentRequired::FromJSON(t, p, err);
        BOOST_CHECK_MESSAGE(ok && p.accepts.size() == 1, "A-9(a) document must parse; err=" << err);
        if (ok && p.accepts.size() == 1) {
            const x402::PaymentOption& o = p.accepts[0];
            BOOST_CHECK_MESSAGE(o.scheme == "exact", "scheme must be read from accepts[0]: " << o.scheme);
            BOOST_CHECK_MESSAGE(o.network == "right-net", "network must be read from accepts[0]: " << o.network);
            BOOST_CHECK_MESSAGE(o.asset == "RIGHTASSET", "asset must be read from accepts[0]: " << o.asset);
            BOOST_CHECK_MESSAGE(o.amount == 1000000, "amount must be read from accepts[0]: " << o.amount);
            BOOST_CHECK_MESSAGE(o.recipient == "RIGHT", "recipient must be read from accepts[0]: " << o.recipient);
            BOOST_CHECK_MESSAGE(o.timeout == 60, "timeout must be read from accepts[0]: " << o.timeout);
        }
        const char* dups[] = {"\"recipient\":\"A\",\"recipient\":\"B\"", "\"scheme\":\"exact\",\"scheme\":\"exact\"",
                              "\"network\":\"x\",\"network\":\"y\"", "\"asset\":\"a\",\"asset\":\"b\"",
                              "\"timeout\":1,\"timeout\":2"};
        for (const char* d : dups) {
            const std::string td = std::string("{\"version\":1,\"accepts\":[{\"amount\":100,") + d + "}]}";
            x402::PaymentRequired q;
            std::string e2;
            BOOST_CHECK_MESSAGE(!x402::PaymentRequired::FromJSON(td, q, e2),
                                "a duplicate inside accepts[0] must be refused: " << d);
        }
    }
    {
        // A1-10: a document that does not carry a complete accepts[0] is refused, never parsed to an empty list.
        struct Row { const char* doc; const char* want; };
        const Row rows[] = {
            {"{\"version\":1,\"scheme\":\"exact\",\"network\":\"n\"}", "Missing accepts"},
            {"[1,2,3]", "Root is not an object"},
            {"123", "Root is not an object"},
            {"{\"version\":1,\"accepts\":[{\"amount\":100}]}", "Missing scheme in accepts[0]"},
            {"{\"version\":1,\"accepts\":[{\"scheme\":\"exact\",\"amount\":100}]}", "Missing network in accepts[0]"},
            {"{\"version\":1,\"accepts\":[{\"scheme\":1,\"network\":\"n\",\"amount\":100}]}", "Missing scheme in accepts[0]"},
            {"{\"version\":1,\"accepts\":[{\"scheme\":\"exact\",\"network\":2,\"amount\":100}]}", "Missing network in accepts[0]"},
            {"{\"version\":1,\"accepts\":{}}", "Missing amount in accepts[0]"},
            {"{\"version\":1,\"accepts\":{\"a\":1}}", "Missing amount in accepts[0]"},
            {"{\"version\":1,\"accepts\":\"x\"}", "Missing amount in accepts[0]"},
            {"{\"version\":1,\"accepts\":[1]}", "Missing amount in accepts[0]"},
            {"{\"version\":1,\"accepts\":[]}", "Missing amount in accepts[0]"},
            {"{\"version\":1,\"accepts\":[{\"scheme\":\"exact\",\"network\":\"n\"}]}", "Missing amount in accepts[0]"},
        };
        for (const Row& r : rows) {
            x402::PaymentRequired p;
            std::string err;
            const bool ok = x402::PaymentRequired::FromJSON(r.doc, p, err);
            BOOST_CHECK_MESSAGE(!ok && err.find(r.want) != std::string::npos && p.accepts.empty(),
                                "A1-10 must refuse with '" << r.want << "': " << r.doc << " ok=" << ok << " err=" << err);
        }
    }
    {
        // A-9(b): a number token past the double range is a refusal, not an escaped exception.
        const std::string t = "{\"version\":1,\"accepts\":[{\"scheme\":\"exact\",\"network\":\"n\",\"amount\":1e400,"
                              "\"recipient\":\"r\",\"timeout\":60}]}";
        x402::PaymentRequired p;
        std::string err;
        bool ok = true, threw = false;
        try { ok = x402::PaymentRequired::FromJSON(t, p, err); } catch (...) { threw = true; }
        BOOST_CHECK_MESSAGE(!threw && !ok && !err.empty(),
                            "1e400 must be refused with a message; threw=" << threw << " ok=" << ok << " err=" << err);
    }
}

BOOST_AUTO_TEST_SUITE_END()
