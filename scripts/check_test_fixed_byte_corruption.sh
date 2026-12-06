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
  "src/test/tx_index_tests.cpp|value[0] = 0x02;"
)

# scan_stream <label>  : reads a C++ source on stdin, prints flagged lines as
# "<label>|<lineno>|<trimmed line>".
scan_stream() {
  awk -v label="$1" '
    { line[NR] = $0 }
    function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
    function flips(s) { return (s ~ /\^/ || s ~ /~/) }
    END {
      kw = "corrupt|tamper|flip|mutat|forge|modif|scribbl"
      for (i = 1; i <= NR; i++) {
        # Pattern A: seekp then write/put in the next 8 lines, no flip in window.
        if (line[i] ~ /seekp[ \t]*\(/) {
          wstart = 0; window = ""
          for (j = (i > 8 ? i - 8 : 1); j <= i + 8 && j <= NR; j++) {
            window = window "\n" line[j]
            if (j >= i && !wstart && line[j] ~ /\.(write|put)[ \t]*\(/) wstart = j
          }
          if (wstart && !flips(window)) {
            # report the literal that feeds the write: nearest preceding
            # "= <literal>;" line in the window, else the write line itself.
            rep = wstart
            for (j = i; j <= wstart; j++)
              if (line[j] ~ /=[ \t]*(static_cast<[^>]+>\()?(0x[0-9A-Fa-f]+|\x27.\x27|[0-9]+)\)?[ \t]*;/) rep = j
            print label "|" rep "|" trim(line[rep])
          }
        }
        # Pattern B: literal assignment near a corruption keyword.
        isassign = (line[i] ~ /\][ \t]*=[ \t]*(static_cast<[^>]+>\()?(0x[0-9A-Fa-f]+|\x27.\x27|[0-9]+)\)?[ \t]*;/)
        # memset of a NONZERO constant over a short region (< 32 bytes). A
        # 32-byte-or-longer constant (a fabricated hash) collides with a real
        # digest with probability 2^-256, so those are not flagged.
        ismemset = 0
        if (line[i] ~ /memset[ \t]*\([^,]+,[ \t]*(0x0*[1-9A-Fa-f][0-9A-Fa-f]*|[1-9][0-9]*),[ \t]*[0-9]+[ \t]*\)/) {
          mlen = line[i]; sub(/\)[^)]*$/, "", mlen); sub(/^.*,[ \t]*/, "", mlen)
          if (mlen + 0 < 32) ismemset = 1
        }
        if ((isassign || ismemset) && !flips(line[i])) {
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
while IFS= read -r f; do
  h=$(scan_stream "$f" < "$f" | filter_allowlist)
  [ -n "$h" ] && hits="$hits$h"$'\n'
done < <(find src/test -type f \( -name '*.cpp' -o -name '*.h' \) | sort)

if [ -n "$hits" ]; then
  echo "FAIL: test corrupts data by writing a fixed value (a no-op 1 time in 2^bits"
  echo "      when the original is random/hashed/scrambled). Read the original and"
  echo "      write it back ^ 0xFF, or allowlist with a reason in this script:"
  printf '%s' "$hits"
  exit 1
fi
echo "OK: no fixed-value corruption in src/test"
exit 0
