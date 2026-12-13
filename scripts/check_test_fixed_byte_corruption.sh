#!/bin/bash
# check_test_fixed_byte_corruption.sh
#
# Guard: a test must not "corrupt" random, hashed, signed, keyed or scrambled
# data by writing a FIXED value over it. If the original byte already equals
# the fixed value the write is a no-op, the data stays valid, and the test
# fails about 1 run in 2^bits (fee_persist corrupt_footer_cold_start wrote 0xCC
# over a footer byte that is XOR-scrambled with a random key: 1 run in 256).
# Corrupt by FLIPPING the original (read it, write it back ^ 0xFF / ^= 0x01).
#
# Two patterns are flagged in src/test (including src/test/fuzz):
#   A) a stream seek (seekp) followed within 8 lines by a write()/put() with no
#      XOR/NOT of an original value in that window.
#   B) an indexed element or memset assigned a LITERAL, on a line that is
#      within 3 lines of a corrupt / tamper / flip / mutate / forge / modify
#      keyword, and that does not flip with ^= or ^.
#
# Exit 0 = clean, 1 = unallowed instance found, 2 = usage / self-test failure.
# `--self-test` feeds a known-bad and a known-good snippet through the scanner
# and checks it rejects the first and accepts the second.
#
# ALLOWLIST: entries are "<path>|<trimmed text of the flagged line>" and are
# keyed on text, not line number, so edits elsewhere in a file do not break
# them. Every entry says why the fixed value can never equal the original.
# Add an entry only with that argument; otherwise flip the original instead.

ALLOWLIST=(
  # Byte 0 of the fee estimates file is the unscrambled format version byte
  # (SCHEMA_VERSION = 0x01). It is never 0xFF, so writing 0xFF always changes it.
  "src/test/fee_persist_tests.cpp|const uint8_t bad = 0xFF;"
  # Same layout for the mempool dump: byte 0 is the version byte (1), never 0xFF.
  "src/test/mempool_persist_tests.cpp|const uint8_t bad = 0xFF;"
  # Hand-built leveldb tx-index records for "forged txid" tests: the record is
  # constructed here (schema byte 0x01 / 0x02 written into a zeroed buffer),
  # not read back from stored data, so there is no original value to collide.
  "src/test/tx_index_integration_tests.cpp|value[0] = 0x01;  // schema"
  # Fabricated hash fixtures (zeroed 32-byte buffer with one byte set), named
  # "wrong" / "unknown" / "Bad": constructed, not read back, and the chain
  # under test never contains them.
  "src/test/chain_selector_tests.cpp|wrongHash.data[0] = 0xAB;  // distinct from C's 0xF2 seed"
  "src/test/chain_selector_tests.cpp|unknown.data[0] = 0xFF;"
  "src/test/legacy_vs_port_differential_tests.cpp|std::memset(hBad.data, 0, 32);  hBad.data[0]  = 0xC1; hBad.data[1]  = 1;"
  "src/test/legacy_vs_port_differential_tests.cpp|std::memset(hGood.data, 0, 32); hGood.data[0] = 0xC2; hGood.data[1] = 1;"
  # Magic bytes "SMP1" written into a fresh zeroed buffer to BUILD an envelope
  # whose length field is wrong; the original is the zero fill, never 'S','M','P','1'.
  "src/test/dna_propagation_tests.cpp|t[0]='S'; t[1]='M'; t[2]='P'; t[3]='1';"
  # (The tx_index / coinstatsindex "wrong schema" and "wrong truncated hash" entries were removed in v4.6.0:
  # the BaseIndex port rewrote those tests and the lines no longer exist.)
  # v4.6.0 tests that BUILD a fixture rather than corrupt stored data:
  # vtx[0] of a two-transaction block is the compact-size count 0x02; the test wants the unsupported
  # count prefix 0xFE, which can never equal 0x02.
  "src/test/activation_gate_tests.cpp|CBlock badCount = honestPlusTx; badCount.vtx[0] = 0xFE;"
  # payload[1] of a one-item getdata is the item-type byte, MSG_BLOCK_INV (2); the test writes the
  # out-of-range type 9, never 2.
  "src/test/p2p_size_cap_tests.cpp|gd.payload[1] = 0x09;    // item type 9 (little endian uint32 at offset 1): out of range"
  # key is a fresh zeroed uint256 whose first two bytes are set to build a distinct map key; nothing is
  # read back, so there is no original to collide with.
  "src/test/vdf_window_reorg_repair_tests.cpp|key.data[0] = 0x4b;"
  # message[i] = i in that test, so message[0] is the fixed value 0; 0xFF differs.
  "src/test/wallet_tests.cpp|message[0] = 0xFF;"
)

# scan_stream <label>  : reads a C++ source on stdin, prints flagged lines as
# "<label>|<lineno>|<trimmed line>".
scan_stream() {
  awk -v label="$1" '
    { line[NR] = $0 }
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function flips(s) { return (s ~ /\^/ || s ~ /~/) }
    # Remove // and /* */ comment text (block comments may span lines) so a
    # caret in a comment never counts as a flip.
    function strip(s,   out, c, n, k) {
      out = ""; n = length(s); k = 1
      while (k <= n) {
        if (inblock) {
          c = index(substr(s, k), "*/")
          if (c == 0) return out
          k += c + 1; inblock = 0
        } else if (substr(s, k, 2) == "//") { return out
        } else if (substr(s, k, 2) == "/*") { inblock = 1; k += 2
        } else { out = out substr(s, k, 1); k++ }
      }
      return out
    }
    END {
      # Context words: the test says it is breaking something on purpose.
      kw = "corrupt|tamper|flip|mutat|forge|modif|scribbl|bad|wrong|invalid|broken|garbage|malformed"
      inblock = 0
      for (i = 1; i <= NR; i++) clean[i] = strip(line[i])
      for (i = 1; i <= NR; i++) {
        # Pattern A: seekp then write/put within 8 lines. The write is OK only if
        # the ^ or ~ is on the write statement itself, or on an assignment to the
        # variable being written (code only, comments stripped).
        if (clean[i] ~ /seekp[ \t]*\(/) {
          wstart = 0
          for (j = i; j <= i + 8 && j <= NR; j++)
            if (clean[j] ~ /\.(write|put)[ \t]*\(/) { wstart = j; break }
          if (wstart) {
            ok = flips(clean[wstart])
            if (!ok) {
              v = ""
              if (match(clean[wstart], /&[ \t]*[A-Za-z_][A-Za-z_0-9]*/)) {
                v = substr(clean[wstart], RSTART, RLENGTH); sub(/^&[ \t]*/, "", v)
              } else if (match(clean[wstart], /\.(write|put)[ \t]*\([ \t]*[A-Za-z_][A-Za-z_0-9]*/)) {
                v = substr(clean[wstart], RSTART, RLENGTH); sub(/^.*\([ \t]*/, "", v)
              }
              if (v != "")
                for (j = (i > 16 ? i - 16 : 1); j < wstart && !ok; j++)
                  if (clean[j] ~ ("(^|[^A-Za-z_0-9])" v "[ \t]*[^ \t=A-Za-z0-9_]?=[^=]") && flips(clean[j])) ok = 1
            }
            if (!ok) {
              # report the literal that feeds the write: nearest "= <literal>;"
              rep = wstart
              for (j = i; j <= wstart; j++)
                if (clean[j] ~ /=[ \t]*(static_cast<[^>]+>\()?(0x[0-9A-Fa-f]+|\x27.\x27|[0-9]+)\)?[ \t]*;/) rep = j
              print label "|" rep "|" trim(line[rep])
            }
          }
        }
        # Pattern B: literal assignment near a corruption keyword.
        isassign = (clean[i] ~ /\][ \t]*=[ \t]*(static_cast<[^>]+>\()?(0x[0-9A-Fa-f]+|\x27.\x27|[0-9]+)\)?[ \t]*;/)
        # memset of a NONZERO constant over a short region (< 32 bytes). A
        # 32-byte-or-longer constant (a fabricated hash) collides with a real
        # digest with probability 2^-256, so those are not flagged.
        ismemset = 0
        if (clean[i] ~ /memset[ \t]*\([^,]+,[ \t]*(0x0*[1-9A-Fa-f][0-9A-Fa-f]*|[1-9][0-9]*),[ \t]*[0-9]+[ \t]*\)/) {
          mlen = clean[i]; sub(/\)[^)]*$/, "", mlen); sub(/^.*,[ \t]*/, "", mlen)
          if (mlen + 0 < 32) ismemset = 1
        }
        if ((isassign || ismemset) && !flips(clean[i])) {
          ctx = ""
          for (j = (i > 3 ? i - 3 : 1); j <= i; j++) ctx = ctx "\n" tolower(line[j])
          if (ctx ~ kw) print label "|" i "|" trim(line[i])
        }
      }
    }'
}

allowed() { # allowed <path> <text>
  local e
  for e in "${ALLOWLIST[@]}"; do
    [ "$e" = "$1|$2" ] && return 0
  done
  return 1
}

# filter_allowlist: stdin "<path>|<lineno>|<text>" -> prints those not allowed
filter_allowlist() {
  local path ln text
  while IFS='|' read -r path ln text; do
    [ -z "$path" ] && continue
    allowed "$path" "$text" || echo "$path:$ln: $text"
  done
}

self_test() {
  local bad good rc=0 out
  bad='f.seekp(file_size - 1);
const uint8_t flipped = 0xCC;
f.write(reinterpret_cast<const char*>(&flipped), 1);'
  good='f.seekg(file_size - 1);
f.read(reinterpret_cast<char*>(&original), 1);
const uint8_t flipped = static_cast<uint8_t>(original ^ 0xFF);
f.seekp(file_size - 1);
f.write(reinterpret_cast<const char*>(&flipped), 1);'
  local badB goodB
  badB='// corrupt the signature
sig[100] = 0x01;'
  goodB='// corrupt the signature
sig[100] ^= 0x01;'
  # Round-2 cases. bad-C: the original is read, but the constant is what is
  # written, and "^ 0xFF" appears only in a comment. bad-D: a "bad signature"
  # test (keyword "bad", not "corrupt") writing a fixed byte. good-C: the xor
  # is on the assignment of the variable that is written.
  local badC badD goodC
  badC='f.seekg(n - 1);
f.read(reinterpret_cast<char*>(&original), 1);
// should be original ^ 0xFF but we write a constant
/* ~original */
const uint8_t flipped = 0xCC;
f.seekp(n - 1);
f.write(reinterpret_cast<const char*>(&flipped), 1);'
  badD='// bad signature must be rejected
sig[5] = 0xCC;'
  goodC='f.seekg(n - 1);
f.read(reinterpret_cast<char*>(&original), 1);
uint8_t flipped = original;
flipped ^= 0xFF;
f.seekp(n - 1);
f.write(reinterpret_cast<const char*>(&flipped), 1);'
  out=$(printf '%s\n' "$badC" | scan_stream selftest-bad-C)
  [ -n "$out" ] || { echo "SELF-TEST FAIL: comment-only xor snippet was accepted"; rc=2; }
  out=$(printf '%s\n' "$badD" | scan_stream selftest-bad-D)
  [ -n "$out" ] || { echo "SELF-TEST FAIL: 'bad signature' literal snippet was accepted"; rc=2; }
  out=$(printf '%s\n' "$goodC" | scan_stream selftest-good-C)
  [ -z "$out" ] || { echo "SELF-TEST FAIL: xor-on-written-variable snippet was rejected: $out"; rc=2; }
  out=$(printf '%s\n' "$bad" | scan_stream selftest-bad-A)
  [ -n "$out" ] || { echo "SELF-TEST FAIL: pattern A bad snippet was accepted"; rc=2; }
  out=$(printf '%s\n' "$good" | scan_stream selftest-good-A)
  [ -z "$out" ] || { echo "SELF-TEST FAIL: pattern A good snippet was rejected: $out"; rc=2; }
  out=$(printf '%s\n' "$badB" | scan_stream selftest-bad-B)
  [ -n "$out" ] || { echo "SELF-TEST FAIL: pattern B bad snippet was accepted"; rc=2; }
  out=$(printf '%s\n' "$goodB" | scan_stream selftest-good-B)
  [ -z "$out" ] || { echo "SELF-TEST FAIL: pattern B good snippet was rejected: $out"; rc=2; }
  [ $rc -eq 0 ] && echo "self-test OK: bad snippets rejected, XOR snippets accepted"
  return $rc
}

if [ "$1" = "--self-test" ]; then
  self_test; exit $?
fi

# Optional: --stdin <label> scans one source from stdin (used to show the guard
# failing on a historical version of a file without touching the working tree).
if [ "$1" = "--stdin" ]; then
  hits=$(scan_stream "${2:-stdin}" | filter_allowlist)
  if [ -n "$hits" ]; then echo "FAIL: fixed-value corruption:"; echo "$hits"; exit 1; fi
  echo "OK"; exit 0
fi

cd "$(dirname "$0")/.." || exit 2
hits=""
raw=""
while IFS= read -r f; do
  r=$(scan_stream "$f" < "$f")
  [ -n "$r" ] && raw="$raw$r"$'\n'
  h=$(printf '%s\n' "$r" | filter_allowlist)
  [ -n "$h" ] && hits="$hits$h"$'\n'
done < <(find src/test -type f \( -name '*.cpp' -o -name '*.h' \) | sort)

# An allowlist entry that no longer matches any flagged line is stale and
# would silently re-allow a future instance: report it as an error.
unused=""
for e in "${ALLOWLIST[@]}"; do
  p="${e%%|*}"; t="${e#*|}"
  printf '%s\n' "$raw" | awk -F'|' -v p="$p" -v t="$t" '
    { path = $1; txt = $0; sub(/^[^|]*\|[^|]*\|/, "", txt); if (path == p && txt == t) found = 1 }
    END { exit found ? 0 : 1 }' || unused="$unused  unused allowlist entry: $e"$'\n'
done
if [ -n "$unused" ]; then
  echo "FAIL: stale allowlist entries (remove them):"
  printf '%s' "$unused"
  [ -z "$hits" ] && exit 1
fi

if [ -n "$hits" ]; then
  echo "FAIL: test corrupts data by writing a fixed value (a no-op 1 time in 2^bits"
  echo "      when the original is random/hashed/scrambled). Read the original and"
  echo "      write it back ^ 0xFF, or allowlist with a reason in this script:"
  printf '%s' "$hits"
  exit 1
fi
echo "OK: no fixed-value corruption in src/test"
exit 0
