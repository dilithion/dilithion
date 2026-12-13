// Copyright (c) 2026 The Dilithion Core developers
// Distributed under the MIT software license
//
// The one gate every token-carrying page goes through
// (rpc::CheckTokenPageGate): four outcomes, checked in a fixed order.

#include <boost/test/unit_test.hpp>

#include <rpc/host_validator.h>
#include <rpc/server.h>

#include <string>

namespace {

std::string Req(const std::string& host) {
    return "GET /miner HTTP/1.1\r\nHost: " + host + "\r\n\r\n";
}

struct Gate {
    rpc::HostValidator hv;
    Gate() { hv.Configure(8332, {}); }
    rpc::TokenPageGate Check(bool publicAPI, const std::string& peer, bool ready,
                             const std::string& host) const {
        return rpc::CheckTokenPageGate(publicAPI, peer, ready, hv, Req(host));
    }
};

}  // namespace

BOOST_AUTO_TEST_SUITE(rpc_token_page_gate_tests)

BOOST_AUTO_TEST_CASE(loopback_peer_and_host_are_allowed) {
    Gate g;
    BOOST_CHECK(g.Check(false, "127.0.0.1", true, "127.0.0.1:8332") == rpc::TokenPageGate::Allowed);
    BOOST_CHECK(g.Check(false, "::1", true, "localhost:8332") == rpc::TokenPageGate::Allowed);
}

BOOST_AUTO_TEST_CASE(public_api_node_is_refused) {
    Gate g;
    BOOST_CHECK(g.Check(true, "127.0.0.1", true, "127.0.0.1:8332") == rpc::TokenPageGate::PublicApiDisabled);
}

BOOST_AUTO_TEST_CASE(non_loopback_peer_is_refused) {
    Gate g;
    BOOST_CHECK(g.Check(false, "203.0.113.7", true, "127.0.0.1:8332") == rpc::TokenPageGate::NonLoopbackPeer);
    BOOST_CHECK(g.Check(false, "", true, "127.0.0.1:8332") == rpc::TokenPageGate::NonLoopbackPeer);
}

// IPv4-mapped peers: loopback only when the mapped address is loopback.
BOOST_AUTO_TEST_CASE(ipv4_mapped_peers_are_classified_by_the_mapped_address) {
    BOOST_CHECK(rpc::HostValidator::IsLoopbackIP("::ffff:127.0.0.1"));
    BOOST_CHECK(rpc::HostValidator::IsLoopbackIP("::ffff:127.1.2.3"));
    BOOST_CHECK(rpc::HostValidator::IsLoopbackIP("::ffff:7f00:1"));
    BOOST_CHECK(!rpc::HostValidator::IsLoopbackIP("::ffff:203.0.113.5"));
    BOOST_CHECK(!rpc::HostValidator::IsLoopbackIP("::ffff:cb00:7105"));  // 203.0.113.5 in hex
    BOOST_CHECK(!rpc::HostValidator::IsLoopbackIP("::ffff:10.0.0.1"));
    Gate g;
    BOOST_CHECK(g.Check(false, "::ffff:127.0.0.1", true, "127.0.0.1:8332") == rpc::TokenPageGate::Allowed);
    BOOST_CHECK(g.Check(false, "::ffff:203.0.113.5", true, "127.0.0.1:8332") == rpc::TokenPageGate::NonLoopbackPeer);
}

BOOST_AUTO_TEST_CASE(non_loopback_host_is_refused) {
    Gate g;
    BOOST_CHECK(g.Check(false, "127.0.0.1", true, "example.com") == rpc::TokenPageGate::NonLoopbackHost);
}

BOOST_AUTO_TEST_CASE(an_unready_validator_refuses) {
    Gate g;
    BOOST_CHECK(g.Check(false, "127.0.0.1", false, "127.0.0.1:8332") == rpc::TokenPageGate::NonLoopbackHost);
}

// The order: public API first, then the peer, then the Host.
BOOST_AUTO_TEST_CASE(the_checks_run_in_a_fixed_order) {
    Gate g;
    // Public API refuses even a loopback peer with a loopback Host.
    BOOST_CHECK(g.Check(true, "127.0.0.1", true, "localhost:8332") == rpc::TokenPageGate::PublicApiDisabled);
    // ...and it wins over a bad peer and a bad Host.
    BOOST_CHECK(g.Check(true, "203.0.113.7", true, "example.com") == rpc::TokenPageGate::PublicApiDisabled);
    // A non-loopback peer is refused even with Host: 127.0.0.1.
    BOOST_CHECK(g.Check(false, "203.0.113.7", true, "127.0.0.1:8332") == rpc::TokenPageGate::NonLoopbackPeer);
    // The peer outranks the Host.
    BOOST_CHECK(g.Check(false, "203.0.113.7", true, "example.com") == rpc::TokenPageGate::NonLoopbackPeer);
}

BOOST_AUTO_TEST_SUITE_END()
