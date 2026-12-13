"""
Comprehensive test suite for bridge relayer components.
Tests OP_RETURN parsing, state DB, and relayer logic without needing live chains.

Run: python -m pytest relayer/test_relayer.py -v
  or: python relayer/test_relayer.py
"""

import os
import sys
import tempfile
import unittest
from unittest import mock

# Add relayer dir to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from state_db import StateDB
from relayer import BridgeRelayer, MAX_BURN_SCAN_SPAN


class TestStateDB(unittest.TestCase):
    """Test SQLite state database operations."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    # ── Deposits ───────────────────────────────────────────────

    def test_insert_deposit(self):
        result = self.db.insert_deposit(
            "dil", "abc123", 0, 100_000_000, "0xDEAD", 100, "hash100"
        )
        self.assertTrue(result)

    def test_insert_duplicate_deposit_is_idempotent(self):
        self.db.insert_deposit("dil", "abc123", 0, 100_000_000, "0xDEAD", 100, "hash100")
        result = self.db.insert_deposit("dil", "abc123", 0, 100_000_000, "0xDEAD", 100, "hash100")
        self.assertFalse(result, "Duplicate deposit should return False")

    def test_same_txid_different_vout_allowed(self):
        r1 = self.db.insert_deposit("dil", "abc123", 0, 100_000_000, "0xDEAD", 100, "hash100")
        r2 = self.db.insert_deposit("dil", "abc123", 1, 50_000_000, "0xBEEF", 100, "hash100")
        self.assertTrue(r1)
        self.assertTrue(r2)

    def test_pending_deposits_returned(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        self.db.insert_deposit("dilv", "tx2", 0, 200, "0xB", 20, "h20")
        pending = self.db.get_pending_deposits()
        self.assertEqual(len(pending), 2)

    def test_pending_deposits_filtered_by_chain(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        self.db.insert_deposit("dilv", "tx2", 0, 200, "0xB", 20, "h20")
        dil_pending = self.db.get_pending_deposits("dil")
        self.assertEqual(len(dil_pending), 1)
        self.assertEqual(dil_pending[0]["chain"], "dil")

    def test_deposit_confirmation_flow(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        deposits = self.db.get_pending_deposits()
        dep_id = deposits[0]["id"]

        # Update confirmations
        self.db.update_deposit_confirmations(dep_id, 5)
        updated = self.db.get_pending_deposits()[0]
        self.assertEqual(updated["confirmations"], 5)

        # Confirm deposit
        self.db.confirm_deposit(dep_id, 15)
        self.assertEqual(len(self.db.get_pending_deposits()), 0)
        confirmed = self.db.get_confirmed_deposits()
        self.assertEqual(len(confirmed), 1)

    def test_deposit_mint_flow(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        dep_id = self.db.get_pending_deposits()[0]["id"]
        self.db.confirm_deposit(dep_id, 15)
        self.db.mark_deposit_minted(dep_id, "0xMintTxHash")

        # Should no longer appear in confirmed
        self.assertEqual(len(self.db.get_confirmed_deposits()), 0)

    def test_deposit_reorg_marks_pending_and_confirmed(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 50, "h50")
        self.db.insert_deposit("dil", "tx2", 0, 200, "0xB", 60, "h60")
        self.db.insert_deposit("dil", "tx3", 0, 300, "0xC", 40, "h40")
        dep_id = self.db.get_pending_deposits("dil")[1]["id"]
        self.db.confirm_deposit(dep_id, 15)

        # Reorg at height 50 — should mark tx1 (h=50) and tx2 (h=60), not tx3 (h=40)
        reorged = self.db.mark_deposits_reorged("dil", 50)
        self.assertEqual(reorged, 2)  # tx1 (pending, h=50) + tx2 (confirmed, h=60)

        # tx3 should still be pending
        pending = self.db.get_pending_deposits("dil")
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["native_txid"], "tx3")

    def test_deposit_failed_state(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        dep_id = self.db.get_pending_deposits()[0]["id"]
        self.db.confirm_deposit(dep_id, 15)
        self.db.mark_deposit_failed(dep_id, "Gas exhausted")

        confirmed = self.db.get_confirmed_deposits()
        self.assertEqual(len(confirmed), 0)

    # ── Withdrawals ────────────────────────────────────────────

    def test_insert_withdrawal(self):
        result = self.db.insert_withdrawal("dil", "0xBurnTx", 0, 12345, 100, "DAddress123")
        self.assertTrue(result)

    def test_insert_duplicate_withdrawal_idempotent(self):
        self.db.insert_withdrawal("dil", "0xBurnTx", 0, 12345, 100, "DAddress123")
        result = self.db.insert_withdrawal("dil", "0xBurnTx", 0, 12345, 100, "DAddress123")
        self.assertFalse(result)

    def test_same_burn_tx_different_log_index(self):
        r1 = self.db.insert_withdrawal("dil", "0xBurnTx", 0, 12345, 100, "DAddr1")
        r2 = self.db.insert_withdrawal("dil", "0xBurnTx", 1, 12345, 200, "DAddr2")
        self.assertTrue(r1)
        self.assertTrue(r2)

    def test_withdrawal_full_flow(self):
        self.db.insert_withdrawal("dil", "0xBurn1", 0, 100, 500, "DAddr")
        pending = self.db.get_pending_withdrawals()
        self.assertEqual(len(pending), 1)

        w_id = pending[0]["id"]
        self.db.confirm_withdrawal(w_id)
        confirmed = self.db.get_confirmed_withdrawals()
        self.assertEqual(len(confirmed), 1)

        self.db.mark_withdrawal_sent(w_id, "native_txid_123")
        self.assertEqual(len(self.db.get_confirmed_withdrawals()), 0)

        self.db.mark_withdrawal_completed(w_id)

    def test_withdrawal_failed_state(self):
        self.db.insert_withdrawal("dil", "0xBurn1", 0, 100, 500, "DAddr")
        w_id = self.db.get_pending_withdrawals()[0]["id"]
        self.db.confirm_withdrawal(w_id)
        self.db.mark_withdrawal_failed(w_id, "RPC timeout")
        self.assertEqual(len(self.db.get_confirmed_withdrawals()), 0)

    # ── Sync state ─────────────────────────────────────────────

    def test_sync_state_initial_none(self):
        self.assertIsNone(self.db.get_sync_state("dil"))

    def test_sync_state_set_and_get(self):
        self.db.set_sync_state("dil", 1000, "hash1000")
        result = self.db.get_sync_state("dil")
        self.assertEqual(result, (1000, "hash1000"))

    def test_sync_state_upsert(self):
        self.db.set_sync_state("dil", 1000, "hash1000")
        self.db.set_sync_state("dil", 1001, "hash1001")
        result = self.db.get_sync_state("dil")
        self.assertEqual(result, (1001, "hash1001"))

    def test_sync_state_per_chain(self):
        self.db.set_sync_state("dil", 100, "hD")
        self.db.set_sync_state("dilv", 200, "hV")
        self.assertEqual(self.db.get_sync_state("dil"), (100, "hD"))
        self.assertEqual(self.db.get_sync_state("dilv"), (200, "hV"))

    # ── Daily mints ────────────────────────────────────────────

    def test_daily_minted_starts_at_zero(self):
        self.assertEqual(self.db.get_daily_minted("dil"), 0)

    def test_add_daily_minted(self):
        self.db.add_daily_minted("dil", 100_000_000)
        self.assertEqual(self.db.get_daily_minted("dil"), 100_000_000)

    def test_daily_minted_accumulates(self):
        self.db.add_daily_minted("dil", 100)
        self.db.add_daily_minted("dil", 200)
        self.assertEqual(self.db.get_daily_minted("dil"), 300)

    def test_daily_minted_per_chain(self):
        self.db.add_daily_minted("dil", 100)
        self.db.add_daily_minted("dilv", 500)
        self.assertEqual(self.db.get_daily_minted("dil"), 100)
        self.assertEqual(self.db.get_daily_minted("dilv"), 500)

    # ── Stats ──────────────────────────────────────────────────

    def test_stats_empty_db(self):
        stats = self.db.get_stats()
        self.assertEqual(stats["deposits_pending"], 0)
        self.assertEqual(stats["deposits_minted"], 0)
        self.assertEqual(stats["withdrawals_pending"], 0)

    def test_stats_with_data(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        self.db.insert_deposit("dil", "tx2", 0, 200, "0xB", 20, "h20")
        dep_id = self.db.get_pending_deposits()[0]["id"]
        self.db.confirm_deposit(dep_id, 15)
        self.db.mark_deposit_minted(dep_id, "0xMint")

        stats = self.db.get_stats()
        self.assertEqual(stats["deposits_pending"], 1)
        self.assertEqual(stats["deposits_minted"], 1)


class TestOpReturnParsing(unittest.TestCase):
    """Test OP_RETURN parsing logic from the relayer."""

    BRIDGE_TAG = b"DBRG"

    def parse_op_return(self, script_hex):
        """Extract Base address from OP_RETURN script. Returns address or None."""
        try:
            script = bytes.fromhex(script_hex)
        except ValueError:
            return None

        # Must start with OP_RETURN (0x6a)
        if not script or script[0] != 0x6a:
            return None

        # Next byte is push length
        if len(script) < 2:
            return None
        push_len = script[1]

        # Payload must be exactly 24 bytes (4 tag + 20 address)
        if push_len != 24:
            return None

        if len(script) < 2 + push_len:
            return None

        payload = script[2:2 + push_len]
        tag = payload[:4]
        addr_bytes = payload[4:]

        # Validate tag
        if tag != self.BRIDGE_TAG:
            return None

        # Validate address is non-zero
        if addr_bytes == b'\x00' * 20:
            return None

        return "0x" + addr_bytes.hex()

    # ── Valid OP_RETURN ─────────────────────────────────────

    def test_valid_op_return(self):
        # OP_RETURN + push 24 + "DBRG" + 20-byte address
        addr = "758F0063417E13Ab20C360454AA95C3dD5e7ffB7"
        script = "6a18" + "44425247" + addr.lower()
        result = self.parse_op_return(script)
        self.assertEqual(result, "0x" + addr.lower())

    def test_valid_with_different_address(self):
        addr = "aabbccddee" * 4  # 20 bytes
        script = "6a18" + "44425247" + addr
        result = self.parse_op_return(script)
        self.assertEqual(result, "0x" + addr)

    # ── Invalid OP_RETURN: wrong tag ───────────────────────

    def test_wrong_tag(self):
        addr = "758F0063417E13Ab20C360454AA95C3dD5e7ffB7"
        script = "6a18" + "42414442" + addr.lower()  # "BADB" instead of "DBRG"
        self.assertIsNone(self.parse_op_return(script))

    # ── Invalid OP_RETURN: wrong length ────────────────────

    def test_too_short_payload(self):
        # Only 10 bytes instead of 24
        script = "6a0a" + "44425247" + "aabbccddee00"
        self.assertIsNone(self.parse_op_return(script))

    def test_too_long_payload(self):
        # 25 bytes instead of 24
        script = "6a19" + "44425247" + "aa" * 21
        self.assertIsNone(self.parse_op_return(script))

    # ── Invalid OP_RETURN: zero address ────────────────────

    def test_zero_address_rejected(self):
        script = "6a18" + "44425247" + "00" * 20
        self.assertIsNone(self.parse_op_return(script))

    # ── Invalid OP_RETURN: not OP_RETURN ───────────────────

    def test_not_op_return(self):
        # Regular P2PKH script instead of OP_RETURN
        script = "76a914" + "aa" * 20 + "88ac"
        self.assertIsNone(self.parse_op_return(script))

    def test_empty_script(self):
        self.assertIsNone(self.parse_op_return(""))

    def test_invalid_hex(self):
        self.assertIsNone(self.parse_op_return("not-hex-at-all"))

    def test_just_op_return_no_data(self):
        self.assertIsNone(self.parse_op_return("6a"))

    # ── Edge cases ─────────────────────────────────────────

    def test_op_return_with_extra_trailing_bytes(self):
        # Valid 24-byte payload but script has extra bytes after
        addr = "758F0063417E13Ab20C360454AA95C3dD5e7ffB7"
        script = "6a18" + "44425247" + addr.lower() + "ffff"
        # Should still parse (we read exactly push_len bytes)
        result = self.parse_op_return(script)
        self.assertEqual(result, "0x" + addr.lower())

    def test_truncated_script(self):
        # Script says 24 bytes but only has 10
        script = "6a18" + "44425247" + "aabbcc"
        self.assertIsNone(self.parse_op_return(script))


class TestWithdrawalCrashSafety(unittest.TestCase):
    """Test the CAS + durable attempt ledger for withdrawal crash safety."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _make_confirmed_withdrawal(self, burn_txid="0xBurn", amount=500):
        self.db.insert_withdrawal("dil", burn_txid, 0, 100, amount, "DTestAddr")
        w = self.db.get_pending_withdrawals()[0]
        self.db.confirm_withdrawal(w["id"])
        return w["id"]

    def test_cas_from_confirmed_to_sending(self):
        wid = self._make_confirmed_withdrawal()
        result = self.db.mark_withdrawal_sending(wid, "1_0")
        self.assertTrue(result)
        self.assertEqual(len(self.db.get_confirmed_withdrawals()), 0)
        self.assertEqual(len(self.db.get_sending_withdrawals()), 1)

    def test_cas_fails_if_not_confirmed(self):
        wid = self._make_confirmed_withdrawal()
        # Already in sending
        self.db.mark_withdrawal_sending(wid, "1_0")
        # Second CAS should fail
        result = self.db.mark_withdrawal_sending(wid, "1_1")
        self.assertFalse(result)

    def test_cas_fails_on_pending(self):
        self.db.insert_withdrawal("dil", "0xBurn", 0, 100, 500, "DAddr")
        w = self.db.get_pending_withdrawals()[0]
        result = self.db.mark_withdrawal_sending(w["id"], "1_0")
        self.assertFalse(result, "CAS should fail on 'pending' status")

    def test_sending_not_in_confirmed_query(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "1_0")
        self.assertEqual(len(self.db.get_confirmed_withdrawals()), 0)

    def test_tentative_txid_persists(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "1_0")
        self.db.update_withdrawal_tentative_txid(wid, "native_tx_abc")
        sending = self.db.get_sending_withdrawals()
        self.assertEqual(sending[0]["tentative_txid"], "native_tx_abc")

    def test_reset_to_confirmed_clears_attempt(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "1_0")
        self.db.update_withdrawal_tentative_txid(wid, "native_tx_abc")
        self.db.reset_withdrawal_to_confirmed(wid)

        confirmed = self.db.get_confirmed_withdrawals()
        self.assertEqual(len(confirmed), 1)
        self.assertIsNone(confirmed[0]["tentative_txid"])
        self.assertIsNone(confirmed[0]["attempt_id"])
        self.assertEqual(confirmed[0]["retry_count"], 1)

    def test_mark_sent_from_sending(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "1_0")
        self.db.mark_withdrawal_sent(wid, "final_txid")
        self.assertEqual(len(self.db.get_sending_withdrawals()), 0)

    def test_attempt_id_is_recorded(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "42_3")
        sending = self.db.get_sending_withdrawals()
        self.assertEqual(sending[0]["attempt_id"], "42_3")

    def test_sent_intent_at_is_set(self):
        wid = self._make_confirmed_withdrawal()
        self.db.mark_withdrawal_sending(wid, "1_0")
        sending = self.db.get_sending_withdrawals()
        self.assertIsNotNone(sending[0]["sent_intent_at"])


class TestRefundCrashSafety(unittest.TestCase):
    """Test the CAS pattern for refund crash safety."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _make_over_limit_deposit(self):
        self.db.insert_deposit("dil", "tx1", 0, 200_000_000_000, "0xA", 10, "h10", "DSender")
        dep = self.db.get_pending_deposits()[0]
        # Manually set to over_limit
        self.db.conn.execute(
            "UPDATE deposits SET status = 'over_limit' WHERE id = ?",
            (dep["id"],)
        )
        self.db.conn.commit()
        return dep["id"]

    def test_cas_from_over_limit_to_refunding(self):
        did = self._make_over_limit_deposit()
        result = self.db.mark_deposit_refunding(did)
        self.assertTrue(result)
        refunding = self.db.get_refunding_deposits()
        self.assertEqual(len(refunding), 1)

    def test_cas_fails_if_not_over_limit(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 10, "h10")
        dep = self.db.get_pending_deposits()[0]
        result = self.db.mark_deposit_refunding(dep["id"])
        self.assertFalse(result, "CAS should fail on 'pending' status")

    def test_refunding_not_in_pending_refunds(self):
        did = self._make_over_limit_deposit()
        self.db.mark_deposit_refunding(did)
        # get_pending_refunds only returns 'over_limit'
        self.assertEqual(len(self.db.get_pending_refunds()), 0)

    def test_tentative_refund_txid_persists(self):
        did = self._make_over_limit_deposit()
        self.db.mark_deposit_refunding(did)
        self.db.update_deposit_tentative_refund_txid(did, "refund_tx_123")
        refunding = self.db.get_refunding_deposits()
        self.assertEqual(refunding[0]["tentative_refund_txid"], "refund_tx_123")

    def test_reset_to_over_limit(self):
        did = self._make_over_limit_deposit()
        self.db.mark_deposit_refunding(did)
        self.db.reset_deposit_to_over_limit(did)
        self.assertEqual(len(self.db.get_pending_refunds()), 1)
        self.assertEqual(len(self.db.get_refunding_deposits()), 0)


class TestBlockHashHistory(unittest.TestCase):
    """Test block hash storage for reorg detection."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def test_store_and_retrieve(self):
        self.db.store_block_hash("dil", 100, "hash100")
        self.assertEqual(self.db.get_block_hash("dil", 100), "hash100")

    def test_missing_returns_none(self):
        self.assertIsNone(self.db.get_block_hash("dil", 999))

    def test_overwrite(self):
        self.db.store_block_hash("dil", 100, "hash_old")
        self.db.store_block_hash("dil", 100, "hash_new")
        self.assertEqual(self.db.get_block_hash("dil", 100), "hash_new")

    def test_per_chain_isolation(self):
        self.db.store_block_hash("dil", 100, "dil_hash")
        self.db.store_block_hash("dilv", 100, "dilv_hash")
        self.assertEqual(self.db.get_block_hash("dil", 100), "dil_hash")
        self.assertEqual(self.db.get_block_hash("dilv", 100), "dilv_hash")

    def test_prune_keeps_recent(self):
        for h in range(1, 301):
            self.db.store_block_hash("dil", h, f"hash_{h}")
        self.db.prune_block_hashes("dil", keep_last=200)
        # SQL: DELETE WHERE height < MAX(300) - 200 = 100
        # So height 99 is pruned, height 100+ survives
        self.assertIsNone(self.db.get_block_hash("dil", 99))
        self.assertIsNotNone(self.db.get_block_hash("dil", 100))
        self.assertIsNotNone(self.db.get_block_hash("dil", 300))

    def test_minted_deposits_above_height(self):
        self.db.insert_deposit("dil", "tx1", 0, 100, "0xA", 50, "h50")
        self.db.insert_deposit("dil", "tx2", 0, 200, "0xB", 60, "h60")
        self.db.insert_deposit("dil", "tx3", 0, 300, "0xC", 40, "h40")

        # Mark tx1 and tx2 as minted
        for dep in self.db.get_pending_deposits():
            self.db.confirm_deposit(dep["id"], 15)
        for dep in self.db.get_confirmed_deposits():
            self.db.mark_deposit_minted(dep["id"], "mint_" + str(dep["id"]))

        # Only tx1 (h=50) and tx2 (h=60) should be returned for height >= 50
        at_risk = self.db.get_minted_deposits_above_height("dil", 50)
        self.assertEqual(len(at_risk), 2)

        # Only tx2 (h=60) for height >= 55
        at_risk = self.db.get_minted_deposits_above_height("dil", 55)
        self.assertEqual(len(at_risk), 1)


class TestInvariantCheck(unittest.TestCase):
    """Test the invariant check DB methods."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def test_record_invariant_check(self):
        self.db.record_invariant_check(
            "dil", 100_000_000, 50_000_000, 0, "ok", 50_000_000
        )
        # No assertion needed — just verify it doesn't throw

    def test_inflight_total_empty(self):
        total = self.db.get_inflight_withdrawal_total("dil")
        self.assertEqual(total, 0)

    def test_inflight_total_counts_confirmed_and_sending(self):
        self.db.insert_withdrawal("dil", "0xB1", 0, 100, 500, "D1")
        self.db.insert_withdrawal("dil", "0xB2", 1, 100, 300, "D2")
        w1 = self.db.get_pending_withdrawals()[0]
        w2 = self.db.get_pending_withdrawals()[1]

        self.db.confirm_withdrawal(w1["id"])
        self.db.confirm_withdrawal(w2["id"])
        self.db.mark_withdrawal_sending(w2["id"], "2_0")

        total = self.db.get_inflight_withdrawal_total("dil")
        self.assertEqual(total, 800)  # 500 confirmed + 300 sending

    def test_inflight_excludes_sent(self):
        self.db.insert_withdrawal("dil", "0xB1", 0, 100, 500, "D1")
        w = self.db.get_pending_withdrawals()[0]
        self.db.confirm_withdrawal(w["id"])
        self.db.mark_withdrawal_sent(w["id"], "native_tx")

        total = self.db.get_inflight_withdrawal_total("dil")
        self.assertEqual(total, 0)


class TestRelayerSafetyChecks(unittest.TestCase):
    """Test relayer-side safety limit logic."""

    def test_daily_cap_check(self):
        """Simulate daily cap enforcement."""
        daily_cap = 10_000_00000000  # 10,000 DIL
        minted_today = 9_500_00000000  # 9,500 DIL already minted
        new_deposit = 600_00000000  # 600 DIL

        would_exceed = (minted_today + new_deposit) > daily_cap
        self.assertTrue(would_exceed, "Should detect cap would be exceeded")

    def test_per_deposit_check(self):
        """Simulate per-deposit limit enforcement."""
        max_per_deposit = 1_000_00000000  # 1,000 DIL
        deposit_amount = 1_001_00000000  # 1,001 DIL

        exceeds = deposit_amount > max_per_deposit
        self.assertTrue(exceeds, "Should detect per-deposit limit exceeded")

    def test_confirmation_threshold(self):
        """Simulate confirmation threshold check."""
        required = 15
        current_height = 1000
        deposit_height = 990
        confirmations = current_height - deposit_height

        self.assertEqual(confirmations, 10)
        self.assertFalse(confirmations >= required, "10 < 15, not yet confirmed")

        current_height = 1005
        confirmations = current_height - deposit_height
        self.assertEqual(confirmations, 15)
        self.assertTrue(confirmations >= required, "15 >= 15, confirmed")


class TestBurnScanSyncPointer(unittest.TestCase):
    """The Base burn-scan sync pointer must not advance past a range that
    was not actually read (a failed get_logs on any chain)."""

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        # Bypass __init__ (it opens RPC/Web3 connections); wire only what
        # _scan_base_burns touches.
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.w3 = mock.Mock()
        self.relayer.w3.eth.block_number = 1500
        self.relayer.w3.eth.get_block.return_value.hash.hex.return_value = "0xblockhash"
        # Prior sync state -> scan range is 1001..1500
        self.db.set_sync_state("base", 1000, "0xold")

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    @staticmethod
    def _contract(get_logs_side_effect=None, events=()):
        c = mock.Mock()
        burn = c.events.BridgeBurn.return_value
        if get_logs_side_effect is not None:
            burn.get_logs.side_effect = get_logs_side_effect
        else:
            burn.get_logs.return_value = list(events)
        return c

    def test_pointer_not_advanced_when_get_logs_fails_for_one_chain(self):
        """T1: one chain's get_logs raises -> pointer stays; WARNING names chain + range."""
        self.relayer.chain_config = {
            "dil":  {"contract": self._contract(), "coin": "DIL"},
            "dilv": {"contract": self._contract(RuntimeError("429 Too Many Requests")),
                     "coin": "DilV"},
        }
        with mock.patch.object(self.db, "set_sync_state",
                               wraps=self.db.set_sync_state) as set_sync, \
             self.assertLogs("relayer", level="WARNING") as captured:
            self.relayer._scan_base_burns()

        set_sync.assert_not_called()
        self.assertEqual(self.db.get_sync_state("base"), (1000, "0xold"))
        warnings = [r for r in captured.records if r.levelname == "WARNING"]
        self.assertEqual(len(warnings), 1)
        msg = warnings[0].getMessage()
        self.assertIn("dilv", msg)
        self.assertIn("1001", msg)
        self.assertIn("1500", msg)

    def test_pointer_advances_when_all_chains_succeed(self):
        """T2 (control): every chain reads cleanly and the head is within the
        span -> the whole [pointer+1, head] range is read and the pointer moves
        to the head (unchanged behaviour)."""
        dil, dilv = self._contract(), self._contract()
        self.relayer.chain_config = {
            "dil":  {"contract": dil, "coin": "DIL"},
            "dilv": {"contract": dilv, "coin": "DilV"},
        }
        with mock.patch.object(self.db, "set_sync_state",
                               wraps=self.db.set_sync_state) as set_sync:
            self.relayer._scan_base_burns()

        for c in (dil, dilv):
            c.events.BridgeBurn.return_value.get_logs.assert_called_once_with(
                from_block=1001, to_block=1500)
        set_sync.assert_called_once_with("base", 1500, "0xblockhash")
        self.assertEqual(self.db.get_sync_state("base"), (1500, "0xblockhash"))

    def test_scan_window_is_bounded_when_head_is_far_ahead(self):
        """T5 (liveness): head far ahead of the pointer -> get_logs is asked for
        at most MAX_BURN_SCAN_SPAN blocks and the pointer advances to the end
        of that window, not to the head, so a backlog drains window by window."""
        self.relayer.w3.eth.block_number = 1000 + 50 * MAX_BURN_SCAN_SPAN
        dil, dilv = self._contract(), self._contract()
        self.relayer.chain_config = {
            "dil":  {"contract": dil, "coin": "DIL"},
            "dilv": {"contract": dilv, "coin": "DilV"},
        }
        with mock.patch.object(self.db, "set_sync_state",
                               wraps=self.db.set_sync_state) as set_sync:
            self.relayer._scan_base_burns()

        # inclusive window of exactly MAX_BURN_SCAN_SPAN blocks
        expected_to = 1000 + MAX_BURN_SCAN_SPAN
        for c in (dil, dilv):
            c.events.BridgeBurn.return_value.get_logs.assert_called_once_with(
                from_block=1001, to_block=expected_to)
        self.relayer.w3.eth.get_block.assert_called_once_with(expected_to)
        set_sync.assert_called_once_with("base", expected_to, "0xblockhash")
        self.assertEqual(self.db.get_sync_state("base"), (expected_to, "0xblockhash"))

        # Second pass drains the next window from where the first left off.
        set_sync.reset_mock()
        for c in (dil, dilv):
            c.events.BridgeBurn.return_value.get_logs.reset_mock()
        with mock.patch.object(self.db, "set_sync_state",
                               wraps=self.db.set_sync_state) as set_sync2:
            self.relayer._scan_base_burns()
        for c in (dil, dilv):
            c.events.BridgeBurn.return_value.get_logs.assert_called_once_with(
                from_block=expected_to + 1, to_block=expected_to + MAX_BURN_SCAN_SPAN)
        set_sync2.assert_called_once_with(
            "base", expected_to + MAX_BURN_SCAN_SPAN, "0xblockhash")


class TestOverLimitDepositIdempotency(unittest.TestCase):
    """Re-scanning a block must not reset an already-refunded over-limit
    deposit back to 'over_limit' (which would refund it a second time)."""

    BRIDGE_ADDR = "DBridgeAddr"
    SENDER_ADDR = "DSenderAddr"
    # 6a 18 44425247 + 20-byte address -> valid bridge OP_RETURN
    OP_RETURN_HEX = "6a18" + "44425247" + "ab" * 20

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.retired_addresses = {}
        self.relayer.chain_config = {
            "dil": {
                "bridge_address": self.BRIDGE_ADDR,
                "max_per_deposit": 1_000_00000000,   # 1,000 DIL
                "coin": "DIL",
            },
        }

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _over_limit_tx(self, amount):
        return {
            "txid": "overlimit_tx",
            "vout": [
                {"n": 0, "address": self.BRIDGE_ADDR, "value": amount,
                 "scriptPubKey": ""},
                {"n": 1, "address": "", "value": 0,
                 "scriptPubKey": self.OP_RETURN_HEX},
                {"n": 2, "address": self.SENDER_ADDR, "value": 5, "scriptPubKey": ""},
            ],
        }

    def _status(self, txid, vout):
        row = self.db.conn.execute(
            "SELECT status FROM deposits WHERE native_txid = ? AND native_vout = ?",
            (txid, vout),
        ).fetchone()
        return row["status"] if row else None

    def test_rescan_does_not_reset_refunded_deposit(self):
        """T3: deposit already 'refunded' -> re-running the over-limit path leaves it."""
        amount = 2_000_00000000  # 2,000 DIL > limit
        tx = self._over_limit_tx(amount)
        # First scan: becomes over_limit
        self.relayer._check_tx_for_deposit("dil", "overlimit_tx", tx, 100, "h100",
                                           self.BRIDGE_ADDR)
        self.assertEqual(self._status("overlimit_tx", 0), "over_limit")
        # Refund loop completes it
        dep_id = self.db.conn.execute(
            "SELECT id FROM deposits WHERE native_txid = 'overlimit_tx'"
        ).fetchone()["id"]
        self.assertTrue(self.db.mark_deposit_refunding(dep_id))
        self.db.mark_deposit_refunded(dep_id, "refund_txid")
        self.assertEqual(self._status("overlimit_tx", 0), "refunded")

        # Re-scan of the same block (reorg / restart / rescan)
        self.relayer._check_tx_for_deposit("dil", "overlimit_tx", tx, 100, "h100",
                                           self.BRIDGE_ADDR)

        self.assertEqual(self._status("overlimit_tx", 0), "refunded",
                         "Re-scan must not reset a refunded deposit to over_limit")
        self.assertEqual(len(self.db.get_pending_refunds()), 0)

    def test_new_over_limit_deposit_is_marked_over_limit(self):
        """T4 (control): a first-seen over-limit deposit still ends up 'over_limit'."""
        amount = 2_000_00000000
        tx = self._over_limit_tx(amount)
        self.relayer._check_tx_for_deposit("dil", "overlimit_tx", tx, 100, "h100",
                                           self.BRIDGE_ADDR)
        self.assertEqual(self._status("overlimit_tx", 0), "over_limit")
        pending = self.db.get_pending_refunds()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["amount"], amount)
        self.assertEqual(pending[0]["sender_address"], self.SENDER_ADDR)


class TestRetiredAddressOverLimitIdempotency(unittest.TestCase):
    """Third site of the same shape: the retired-address over-limit branch in
    _check_tx_for_retired_deposit must not reset a refunded deposit either."""

    RETIRED_ADDR = "DRetiredAddr"
    BRIDGE_ADDR = "DBridgeAddr"
    SENDER_ADDR = "DSenderAddr"
    OP_RETURN_HEX = "6a18" + "44425247" + "cd" * 20

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.retired_addresses = {"dil": [self.RETIRED_ADDR]}
        self.relayer.chain_config = {
            "dil": {
                "bridge_address": self.BRIDGE_ADDR,
                "max_per_deposit": 1_000_00000000,
                "coin": "DIL",
            },
        }

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _retired_tx(self, amount):
        """Shaped like a getblock verbosity=2 tx dict: txid/vin/vout only.
        Dilithion's getblock emits NO per-tx 'blockhash' field, so this
        fixture must not carry one either — the block hash comes from the
        caller (the block scanner)."""
        return {
            "txid": "retired_tx",
            "vin": [],
            "vout": [
                {"n": 0, "address": self.RETIRED_ADDR, "value": amount,
                 "scriptPubKey": ""},
                {"n": 1, "address": "", "value": 0,
                 "scriptPubKey": self.OP_RETURN_HEX},
                {"n": 2, "address": self.SENDER_ADDR, "value": 5, "scriptPubKey": ""},
            ],
        }

    def _row(self, txid, vout):
        return self.db.conn.execute(
            "SELECT * FROM deposits WHERE native_txid = ? AND native_vout = ?",
            (txid, vout),
        ).fetchone()

    def _scan(self, tx):
        # Same arguments the block scanner passes at the call site.
        self.relayer._check_tx_for_retired_deposit("dil", "retired_tx", tx, 200, "h200")

    def test_rescan_does_not_reset_refunded_retired_deposit(self):
        """T3': retired-address over-limit deposit already 'refunded' stays refunded."""
        amount = 2_000_00000000
        tx = self._retired_tx(amount)
        self._scan(tx)
        row = self._row("retired_tx", 0)
        self.assertEqual(row["status"], "over_limit")
        self.assertTrue(self.db.mark_deposit_refunding(row["id"]))
        self.db.mark_deposit_refunded(row["id"], "refund_txid")
        self.assertEqual(self._row("retired_tx", 0)["status"], "refunded")

        # Re-scan of the same block
        self._scan(tx)

        self.assertEqual(self._row("retired_tx", 0)["status"], "refunded",
                         "Re-scan must not reset a refunded retired deposit to over_limit")
        self.assertEqual(len(self.db.get_pending_refunds()), 0)

    def test_new_retired_over_limit_deposit_is_marked_over_limit(self):
        """T4' (control): first-seen retired over-limit deposit lands in over_limit,
        records the CALLER-supplied block hash (tx has no blockhash field), and
        records the real sender — not the retired address — as sender_address."""
        amount = 2_000_00000000
        tx = self._retired_tx(amount)
        self.assertNotIn("blockhash", tx)
        self._scan(tx)
        row = self._row("retired_tx", 0)
        self.assertEqual(row["status"], "over_limit")
        self.assertEqual(row["amount"], amount)
        self.assertEqual(row["block_hash"], "h200")
        self.assertEqual(row["sender_address"], self.SENDER_ADDR)
        self.assertEqual(len(self.db.get_pending_refunds()), 1)

    def test_under_limit_retired_deposit_records_caller_block_hash(self):
        """T6: the retired_pending sibling also records the caller's block hash
        (its own tx.get('blockhash') was dead code too)."""
        amount = 500_00000000  # under the 1,000 limit
        tx = self._retired_tx(amount)
        self._scan(tx)
        row = self._row("retired_tx", 0)
        self.assertEqual(row["status"], "retired_pending")
        self.assertEqual(row["block_hash"], "h200")
        self.assertEqual(row["sender_address"], self.SENDER_ADDR)

    def test_sender_address_skips_retired_bridge_address(self):
        """T7: _get_sender_address must skip retired bridge addresses, otherwise
        the auto-refund for a retired-address deposit pays the retired
        (unspendable) address and strands the funds."""
        tx = self._retired_tx(2_000_00000000)
        self.assertEqual(self.relayer._get_sender_address("dil", tx), self.SENDER_ADDR)
        # Live bridge address is still skipped too
        tx["vout"][0]["address"] = self.BRIDGE_ADDR
        self.assertEqual(self.relayer._get_sender_address("dil", tx), self.SENDER_ADDR)
        # No candidate at all -> None
        tx["vout"][2]["address"] = self.RETIRED_ADDR
        self.assertIsNone(self.relayer._get_sender_address("dil", tx))


class TestReservedRangeDeposit(unittest.TestCase):
    """O6 (tier G11, reserved transaction-id range): a deposit whose displayed txid
    ends in 5f6f646e (compared lower-case) is neither minted nor refunded: the coin
    can never be spent by the bridge. It is recorded with its own status and a
    warning that names the txid. A near miss, and an id that only STARTS with the
    same hex characters (the raw byte order), are credited as today."""

    BRIDGE_ADDR = "DBridgeAddr"
    SENDER_ADDR = "DSenderAddr"
    OP_RETURN_HEX = "6a18" + "44425247" + "ab" * 20
    SUFFIX = "5f6f646e"
    IN_RANGE = "ab" * 28 + SUFFIX                 # displayed id ends in the suffix
    IN_RANGE_UPPER = ("ab" * 28 + SUFFIX).upper()  # the same id in upper case
    IN_RANGE_MIXED = "AB" * 28 + "5f6F646E"
    NEAR_MISS = "ab" * 28 + "5f6f646f"             # one hex digit away
    LEADING_ONLY = SUFFIX + "ab" * 28              # starts with it, does not end with it
    LEADING_RAW = "6e646f5f" + "ab" * 28           # the raw byte order at the front

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.retired_addresses = {}
        self.relayer.chain_config = {
            "dil": {
                "bridge_address": self.BRIDGE_ADDR,
                "max_per_deposit": 1_000_00000000,
                "coin": "DIL",
            },
        }

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _tx(self, txid, amount=5_00000000):
        return {
            "txid": txid,
            "vout": [
                {"n": 0, "address": self.BRIDGE_ADDR, "value": amount, "scriptPubKey": ""},
                {"n": 1, "address": "", "value": 0, "scriptPubKey": self.OP_RETURN_HEX},
                {"n": 2, "address": self.SENDER_ADDR, "value": 5, "scriptPubKey": ""},
            ],
        }

    def _scan(self, txid, amount=5_00000000):
        self.relayer._check_tx_for_deposit("dil", txid, self._tx(txid, amount), 100, "h100",
                                           self.BRIDGE_ADDR)

    def _status(self, txid):
        row = self.db.conn.execute(
            "SELECT status FROM deposits WHERE native_txid = ? AND native_vout = 0", (txid,)
        ).fetchone()
        return row["status"] if row else None

    def test_in_range_deposit_is_recorded_not_minted_not_refunded(self):
        for txid in (self.IN_RANGE, self.IN_RANGE_UPPER, self.IN_RANGE_MIXED):
            with self.subTest(txid=txid):
                with self.assertLogs("relayer", level="WARNING") as cm:
                    self._scan(txid)
                self.assertTrue(any(txid in line for line in cm.output),
                                "the warning names the txid")
                self.assertEqual(self._status(txid), "reserved_range")
        self.assertEqual(len(self.db.get_pending_deposits()), 0, "nothing is minted")
        self.assertEqual(len(self.db.get_pending_refunds()), 0, "nothing is refunded")

    def test_in_range_deposit_over_the_limit_is_still_not_refunded(self):
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.IN_RANGE, amount=2_000_00000000)
        self.assertEqual(self._status(self.IN_RANGE), "reserved_range")
        self.assertEqual(len(self.db.get_pending_refunds()), 0)

    def test_rescan_keeps_the_status(self):
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.IN_RANGE)
            self._scan(self.IN_RANGE)
        self.assertEqual(self._status(self.IN_RANGE), "reserved_range")
        self.assertEqual(len(self.db.get_pending_deposits()), 0)

    def test_near_miss_and_leading_characters_are_credited_as_today(self):
        for txid in (self.NEAR_MISS, self.LEADING_ONLY, self.LEADING_RAW):
            with self.subTest(txid=txid):
                self._scan(txid)
                self.assertEqual(self._status(txid), "pending")
        self.assertEqual(len(self.db.get_pending_deposits()), 3)


class TestReservedRangeRetiredDeposit(unittest.TestCase):
    """O6 sibling (K8b): a deposit to a RETIRED bridge address whose displayed txid ends
    in 5f6f646e is recorded as reserved_range: not minted (no retired_pending), not
    refunded (no over_limit), over or under the per-deposit limit. A near miss takes the
    normal retired path."""

    RETIRED_ADDR = "DRetiredAddr"
    BRIDGE_ADDR = "DBridgeAddr"
    SENDER_ADDR = "DSenderAddr"
    OP_RETURN_HEX = "6a18" + "44425247" + "ef" * 20
    IN_RANGE = "cd" * 28 + "5f6f646e"
    IN_RANGE_UPPER = ("cd" * 28 + "5f6f646e").upper()
    NEAR_MISS = "cd" * 28 + "5f6f646f"

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.retired_addresses = {"dil": [self.RETIRED_ADDR]}
        self.relayer.chain_config = {
            "dil": {
                "bridge_address": self.BRIDGE_ADDR,
                "max_per_deposit": 1_000_00000000,
                "coin": "DIL",
            },
        }

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _scan(self, txid, amount):
        tx = {
            "txid": txid,
            "vin": [],
            "vout": [
                {"n": 0, "address": self.RETIRED_ADDR, "value": amount, "scriptPubKey": ""},
                {"n": 1, "address": "", "value": 0, "scriptPubKey": self.OP_RETURN_HEX},
                {"n": 2, "address": self.SENDER_ADDR, "value": 5, "scriptPubKey": ""},
            ],
        }
        self.relayer._check_tx_for_retired_deposit("dil", txid, tx, 200, "h200")

    def _status(self, txid):
        row = self.db.conn.execute(
            "SELECT status FROM deposits WHERE native_txid = ? AND native_vout = 0", (txid,)
        ).fetchone()
        return row["status"] if row else None

    def _assert_recorded_only(self, txid):
        self.assertEqual(self._status(txid), "reserved_range")
        self.assertEqual(len(self.db.get_pending_deposits()), 0, "nothing is minted")
        self.assertEqual(len(self.db.get_pending_refunds()), 0, "nothing is refunded")

    def test_in_range_over_the_limit_is_not_refunded(self):
        for txid in (self.IN_RANGE, self.IN_RANGE_UPPER):
            with self.subTest(txid=txid):
                with self.assertLogs("relayer", level="WARNING") as cm:
                    self._scan(txid, 2_000_00000000)
                self.assertTrue(any(txid in line and "reserved range" in line
                                    for line in cm.output))
                self._assert_recorded_only(txid)

    def test_in_range_under_the_limit_is_not_queued_for_minting(self):
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.IN_RANGE, 5_00000000)
        self._assert_recorded_only(self.IN_RANGE)

    def test_rescan_keeps_the_status(self):
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.IN_RANGE, 2_000_00000000)
            self._scan(self.IN_RANGE, 2_000_00000000)
        self._assert_recorded_only(self.IN_RANGE)

    def test_near_miss_takes_the_normal_retired_path(self):
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.NEAR_MISS, 5_00000000)
        self.assertEqual(self._status(self.NEAR_MISS), "retired_pending")
        near_over = "ef" * 28 + "5f6f646f"
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(near_over, 2_000_00000000)
        self.assertEqual(self._status(near_over), "over_limit")


class TestReservedRangeFoldF2(unittest.TestCase):
    """R6 round 1, finding F2: a deposit in the reserved range is never left pending.
    (a) a new in-range deposit is recorded in one write, already reserved_range;
    (b) a row recorded earlier as pending is moved to reserved_range on the next scan;
    (c) a row recorded earlier as over_limit is moved too, and is not refunded;
    (d) the mint, refund and confirmation workers skip an in-range row they are handed.
    Rows in any other state (minted, refunded) are history and stay as they are."""

    BRIDGE_ADDR = "DBridgeAddr"
    SENDER_ADDR = "DSenderAddr"
    OP_RETURN_HEX = "6a18" + "44425247" + "ab" * 20
    IN_RANGE = "ab" * 28 + "5f6f646e"
    OTHER = "ab" * 28 + "5f6f646f"

    def setUp(self):
        self.db_file = tempfile.mktemp(suffix=".db")
        self.db = StateDB(self.db_file)
        self.relayer = BridgeRelayer.__new__(BridgeRelayer)
        self.relayer.db = self.db
        self.relayer.retired_addresses = {}
        self.relayer.account = mock.MagicMock()
        self.relayer.dry_run = False
        self.rpc = mock.MagicMock()
        self.contract = mock.MagicMock()
        self.relayer.chain_config = {
            "dil": {
                "bridge_address": self.BRIDGE_ADDR,
                "max_per_deposit": 1_000_00000000,
                "coin": "DIL",
                "rpc": self.rpc,
                "contract": self.contract,
                "confirmations": 3,
            },
        }

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_file):
            os.unlink(self.db_file)

    def _tx(self, txid, amount=5_00000000):
        return {
            "txid": txid,
            "vout": [
                {"n": 0, "address": self.BRIDGE_ADDR, "value": amount, "scriptPubKey": ""},
                {"n": 1, "address": "", "value": 0, "scriptPubKey": self.OP_RETURN_HEX},
                {"n": 2, "address": self.SENDER_ADDR, "value": 5, "scriptPubKey": ""},
            ],
        }

    def _scan(self, txid, amount=5_00000000):
        self.relayer._check_tx_for_deposit("dil", txid, self._tx(txid, amount), 100, "h100",
                                           self.BRIDGE_ADDR)

    def _status(self, txid):
        row = self.db.conn.execute(
            "SELECT status FROM deposits WHERE native_txid = ? AND native_vout = 0", (txid,)
        ).fetchone()
        return row["status"] if row else None

    def _set_status(self, txid, status):
        self.db.conn.execute(
            "UPDATE deposits SET status = ? WHERE native_txid = ?", (status, txid))
        self.db.conn.commit()

    def _row(self, txid, **extra):
        row = {"id": 1, "chain": "dil", "native_txid": txid, "native_vout": 0,
               "amount": 5_00000000, "base_address": "0x" + "ab" * 20, "block_height": 100,
               "block_hash": "h100", "sender_address": self.SENDER_ADDR, "confirmations": 9}
        row.update(extra)
        return row

    def test_a_new_in_range_deposit_is_one_write_with_the_reserved_status(self):
        statements = []
        self.db.conn.set_trace_callback(statements.append)
        try:
            with self.assertLogs("relayer", level="WARNING"):
                self._scan(self.IN_RANGE)
        finally:
            self.db.conn.set_trace_callback(None)
        writes = [s.split()[0].upper() for s in statements
                  if s.split() and s.split()[0].upper() in ("INSERT", "UPDATE", "DELETE", "COMMIT")]
        self.assertEqual(writes, ["INSERT", "COMMIT"], "one statement, one commit: %r" % statements)
        self.assertEqual(self._status(self.IN_RANGE), "reserved_range")

    def test_b_a_pending_row_recorded_earlier_becomes_reserved_and_is_not_minted(self):
        self.db.insert_deposit("dil", self.IN_RANGE, 0, 5_00000000, "0x" + "ab" * 20, 100, "h100",
                               self.SENDER_ADDR)
        self.assertEqual(self._status(self.IN_RANGE), "pending")
        with self.assertLogs("relayer", level="WARNING") as cm:
            self._scan(self.IN_RANGE)
        self.assertTrue(any(self.IN_RANGE in line for line in cm.output))
        self.assertEqual(self._status(self.IN_RANGE), "reserved_range")
        self.assertEqual(len(self.db.get_pending_deposits()), 0)
        self.assertEqual(len(self.db.get_confirmed_deposits()), 0)

    def test_c_an_over_limit_row_recorded_earlier_becomes_reserved_and_is_not_refunded(self):
        self.db.insert_deposit("dil", self.IN_RANGE, 0, 2_000_00000000, "0x" + "ab" * 20, 100, "h100",
                               self.SENDER_ADDR)
        self._set_status(self.IN_RANGE, "over_limit")
        self.assertEqual(len(self.db.get_pending_refunds()), 1)
        # The refund worker runs on the row while it is still over_limit: the worker's own range
        # skip is what keeps the coins from being sent, so this assertion can fail.
        with self.assertLogs("relayer", level="WARNING"):
            self.relayer._process_refunds()
        self.rpc.send_to_address.assert_not_called()
        self.assertEqual(self._status(self.IN_RANGE), "over_limit")
        with self.assertLogs("relayer", level="WARNING"):
            self._scan(self.IN_RANGE, amount=2_000_00000000)
        self.assertEqual(self._status(self.IN_RANGE), "reserved_range")
        self.assertEqual(len(self.db.get_pending_refunds()), 0)
        self.relayer._process_refunds()
        self.rpc.send_to_address.assert_not_called()

    def test_rows_in_other_states_are_history_and_stay(self):
        for status in ("minted", "refunded", "confirmed"):
            with self.subTest(status=status):
                txid = self.IN_RANGE
                self.db.conn.execute("DELETE FROM deposits")
                self.db.conn.commit()
                self.db.insert_deposit("dil", txid, 0, 5_00000000, "0x" + "ab" * 20, 100, "h100",
                                       self.SENDER_ADDR)
                self._set_status(txid, status)
                with self.assertLogs("relayer", level="WARNING"):
                    self._scan(txid)
                self.assertEqual(self._status(txid), status)

    def test_a_row_outside_the_range_is_not_touched_by_the_scan(self):
        self.db.insert_deposit("dil", self.OTHER, 0, 5_00000000, "0x" + "ab" * 20, 100, "h100",
                               self.SENDER_ADDR)
        self._scan(self.OTHER)
        self.assertEqual(self._status(self.OTHER), "pending")

    def test_d_the_refund_worker_skips_an_in_range_row(self):
        row = self._row(self.IN_RANGE, amount=2_000_00000000)
        with mock.patch.object(self.db, "get_pending_refunds", return_value=[row]), \
             mock.patch.object(self.db, "mark_deposit_refunding") as cas:
            with self.assertLogs("relayer", level="WARNING") as cm:
                self.relayer._process_refunds()
        self.assertTrue(any(self.IN_RANGE[:16] in line for line in cm.output))
        cas.assert_not_called()
        self.rpc.send_to_address.assert_not_called()

    def test_d_the_mint_worker_skips_an_in_range_row(self):
        row = self._row(self.IN_RANGE)
        with mock.patch.object(self.db, "get_confirmed_deposits", return_value=[row]), \
             mock.patch.object(self.db, "get_retryable_deposits", return_value=[]):
            with self.assertLogs("relayer", level="WARNING") as cm:
                self.relayer._process_confirmed_deposits()
        self.assertTrue(any(self.IN_RANGE[:16] in line for line in cm.output))
        self.contract.functions.minted.assert_not_called()
        self.contract.functions.mint.assert_not_called()

    def test_d_the_confirmation_step_does_not_confirm_an_in_range_row(self):
        row = self._row(self.IN_RANGE)
        self.rpc.get_block_count.return_value = 1000
        self.relayer.chain_config["dilv"] = dict(self.relayer.chain_config["dil"])
        with mock.patch.object(self.db, "get_pending_deposits", return_value=[row]), \
             mock.patch.object(self.db, "confirm_deposit") as confirm:
            with self.assertLogs("relayer", level="WARNING"):
                self.relayer._update_confirmations()
        confirm.assert_not_called()


if __name__ == "__main__":
    # Run with verbose output
    unittest.main(verbosity=2)
