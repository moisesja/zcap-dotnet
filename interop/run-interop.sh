#!/usr/bin/env bash
#
# Live cross-stack RDFC interop harness for ZCAP-LD: capability DELEGATION + Data
# Integrity INVOCATION proofs.
#
# Proves, end-to-end and at runtime, that zcap-dotnet's RDFC-1.0 path is wire-
# compatible with the @digitalbazaar/zcap v9 reference implementation, both ways:
#
#   delegation (1-6): dotnet<->db verify single + 2-level chains, + tamper rejects.
#   invocation (7-12): dotnet<->db verify root + delegated DI capabilityInvocation,
#                      + tamper rejects.
#
# Scope: delegation + DI invocation. HTTP-Signature invocations (the deployed ezcap
# transport, "Path B") are not covered. See docs/ZCAP-LD-ROADMAP.md and
# docs/ZCAP-LD-INTEROP-COMPATIBILITY-ANALYSIS.md.
#
# Usage:  interop/run-interop.sh
# Exit:   0 if every expectation held; 1 otherwise.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # interop/
VEC="$HERE/vectors"
JS="$HERE/js"
PROJ="$HERE/ZcapLd.Interop"
DLL="$PROJ/bin/Release/net10.0/ZcapLd.Interop.dll"
mkdir -p "$VEC"

cyan() { printf '\033[36m%s\033[0m\n' "$1"; }
red()  { printf '\033[31m%s\033[0m\n' "$1"; }
grn()  { printf '\033[32m%s\033[0m\n' "$1"; }

PASS_COUNT=0
FAIL_COUNT=0

# expect <label> <want> <verify command...>
# Runs the command, prints its output and checks the answer as interop/README.md describes it. <want> is PASS,
# or the exact reason of a refusal. A fault is never the expected answer, whatever its message says.
expect() {
  local label="$1" want="$2" out code answer reason ok=no
  shift 2
  out="$("$@")"
  code=$?
  printf '%s\n' "$out"
  { read -r answer; read -r reason; } <<< "$out"
  if [[ "$want" == PASS ]]; then
    [[ "$code" -eq 0 && "$answer" == PASS ]] && ok=yes
  else
    [[ "$code" -eq 1 && "$answer" == FAIL && "$reason" == "$want" ]] && ok=yes
  fi
  if [[ "$ok" == yes ]]; then
    grn "  OK   $label  (expected $want)"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    red "  FAIL $label  (exit $code, expected $want)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

# must_reject <fault> <want> <command...>
# Self-test: the output of the command must contain <want>, and expect must still not take it for that answer.
# The subshell keeps the counts.
must_reject() {
  local fault="$1" want="$2"
  shift 2
  if [[ "$("$@")" == *"$want"* ]] && ( expect "$fault" "$want" "$@" >/dev/null; [[ "$FAIL_COUNT" -eq 1 ]] ); then
    grn "  OK   not taken for an answer: $fault"
  else
    red "self-test failed: $fault"
    exit 1
  fi
}

# tamper <jq filter> <in> <out>
tamper() { jq "$1" "$2" > "$3" || { red "jq failed on $2"; exit 1; }; }

dotnet_cli() { dotnet "$DLL" "$@"; }
js_verify()  { ( cd "$JS" && node verify.mjs "$@" ); }
js_invoke_verify() { ( cd "$JS" && node invoke-verify.mjs "$@" ); }

DOTNET_BAD_DELEGATION='InvalidSignature: Delegation proof signature did not verify.'
DOTNET_BAD_INVOCATION='InvalidSignature: Invocation proof signature did not verify.'
JS_BAD_SIGNATURE='Invalid signature.'

# Faults for the self-test. The first is what a .NET CLI that reported CouldNotVerify as a refusal would print.
# The second goes through the reporting code of both JavaScript verifiers.
dotnet_fault() { printf 'FAIL\nCouldNotVerify: %s\n' "$DOTNET_BAD_INVOCATION"; return 1; }
js_fault() {
  ( cd "$JS" && node --input-type=module -e "import {runVerifier} from './lib.mjs';
      await runVerifier(() => { throw new Error('$JS_BAD_SIGNATURE'); });" )
}

cyan "== Setup =="
echo "-- building .NET harness (Release) --"
dotnet build "$PROJ" -c Release --disable-build-servers -m:1 -v quiet -nologo || { red "dotnet build failed"; exit 1; }

if [[ ! -d "$JS/node_modules" ]]; then
  echo "-- installing JS deps (npm ci) --"
  ( cd "$JS" && npm ci ) || { red "npm ci failed"; exit 1; }
fi

cyan "== Self-test: a fault is not an answer =="
must_reject ".NET fault whose message names the expected reason" "$DOTNET_BAD_INVOCATION" dotnet_fault
must_reject "JS error thrown with the expected reason" "$JS_BAD_SIGNATURE" js_fault
must_reject "exit code 0 without an answer" PASS echo "no PASS"

cyan "== Generate fresh vectors (both stacks) =="
rm -f "$VEC"/dotnet-*.json "$VEC"/js-*.json   # a generator that wrote nothing must not leave old files to verify
dotnet_cli gen "$VEC/dotnet-root.json" "$VEC/dotnet-delegated.json" || { red "dotnet gen failed"; exit 1; }
dotnet_cli gen-multi "$VEC/dotnet-multi-root.json" "$VEC/dotnet-multi-l1.json" "$VEC/dotnet-multi-l2.json" \
  || { red "dotnet gen-multi failed"; exit 1; }
dotnet_cli gen-invocation "$VEC" || { red "dotnet gen-invocation failed"; exit 1; }
( cd "$JS" && node gen.mjs ) >/dev/null || { red "js gen failed"; exit 1; }
( cd "$JS" && node gen-multi.mjs ) >/dev/null || { red "js gen-multi failed"; exit 1; }
( cd "$JS" && node invoke-gen.mjs ) >/dev/null || { red "js invoke-gen failed"; exit 1; }
echo "  wrote delegation + invocation, dotnet-*.json and js-*.json under interop/vectors/"

cyan "== 1. OUTBOUND: @digitalbazaar/zcap verifies the dotnet RDFC capability =="
expect "dotnet -> db   (delegation verifies upstream)" PASS \
  js_verify "$VEC/dotnet-delegated.json" "$VEC/dotnet-root.json"

cyan "== 2. INBOUND: zcap-dotnet verifies the @digitalbazaar/zcap capability =="
expect "db -> dotnet   (delegation verifies locally)" PASS \
  dotnet_cli verify "$VEC/js-delegated.json" "$VEC/js-root.json"

cyan "== 3. NEGATIVE (outbound): tampered dotnet capability must be rejected by db =="
tamper '.allowedAction=["read","write"]' "$VEC/dotnet-delegated.json" "$VEC/dotnet-delegated.tampered.json"
expect "dotnet(tampered) -> db   (signature rejected)" "$JS_BAD_SIGNATURE" \
  js_verify "$VEC/dotnet-delegated.tampered.json" "$VEC/dotnet-root.json"

cyan "== 4. NEGATIVE (inbound): tampered db capability must be rejected by dotnet =="
tamper '.allowedAction=["read","write"]' "$VEC/js-delegated.json" "$VEC/js-delegated.tampered.json"
expect "db(tampered) -> dotnet   (signature rejected)" "$DOTNET_BAD_DELEGATION" \
  dotnet_cli verify "$VEC/js-delegated.tampered.json" "$VEC/js-root.json"

cyan "== 5. MULTI-LEVEL outbound: db verifies the dotnet 2-level chain [rootId, {parent}] =="
expect "dotnet -> db   (depth-2 chain verifies upstream)" PASS \
  js_verify "$VEC/dotnet-multi-l2.json" "$VEC/dotnet-multi-root.json"

cyan "== 6. MULTI-LEVEL inbound: zcap-dotnet verifies the db 2-level chain =="
expect "db -> dotnet   (depth-2 chain verifies locally)" PASS \
  dotnet_cli verify "$VEC/js-multi-l2.json" "$VEC/js-multi-root.json"

# ── Invocation (Data Integrity capabilityInvocation, Path A) ──
T=https://example.com/api/items

cyan "== 7. INVOCATION outbound (root): db verifies the dotnet DI invocation =="
expect "dotnet -> db   (root invocation verifies upstream)" PASS \
  js_invoke_verify "$VEC/dotnet-invocation-root.json" "$VEC/dotnet-invocation-root-zcap.json" read "$T"

cyan "== 8. INVOCATION inbound (root): zcap-dotnet verifies the db DI invocation =="
expect "db -> dotnet   (root invocation verifies locally)" PASS \
  dotnet_cli verify-invocation "$VEC/js-invocation-root.json" "$VEC/js-invocation-root-zcap.json"

cyan "== 9. INVOCATION outbound (delegated): db verifies the dotnet DI invocation =="
expect "dotnet -> db   (delegated invocation verifies upstream)" PASS \
  js_invoke_verify "$VEC/dotnet-invocation-delegated.json" "$VEC/dotnet-invocation-delegated-root.json" read "$T"

cyan "== 10. INVOCATION inbound (delegated): zcap-dotnet verifies the db DI invocation =="
expect "db -> dotnet   (delegated invocation verifies locally)" PASS \
  dotnet_cli verify-invocation "$VEC/js-invocation-delegated.json" "$VEC/js-invocation-delegated-root.json"

# The verifier expects the tampered action in 11 and 12. If it expected the original one, it would refuse
# the document for the action and never check the signature.
cyan "== 11. INVOCATION negative (outbound): tampered action must be rejected by db =="
tamper '.proof.capabilityAction="write"' "$VEC/dotnet-invocation-root.json" "$VEC/dotnet-invocation-root.tampered.json"
expect "dotnet(tampered invocation) -> db   (signature rejected)" "$JS_BAD_SIGNATURE" \
  js_invoke_verify "$VEC/dotnet-invocation-root.tampered.json" "$VEC/dotnet-invocation-root-zcap.json" write "$T"

cyan "== 12. INVOCATION negative (inbound): tampered action must be rejected by dotnet =="
tamper '.proof.capabilityAction="write"' "$VEC/js-invocation-root.json" "$VEC/js-invocation-root.tampered.json"
expect "db(tampered invocation) -> dotnet   (signature rejected)" "$DOTNET_BAD_INVOCATION" \
  dotnet_cli verify-invocation "$VEC/js-invocation-root.tampered.json" "$VEC/js-invocation-root-zcap.json" write "$T"

rm -f "$VEC/dotnet-delegated.tampered.json" "$VEC/js-delegated.tampered.json" \
      "$VEC/dotnet-invocation-root.tampered.json" "$VEC/js-invocation-root.tampered.json"

cyan "== v0.4 supported-profile matrix (#149) =="
( cd "$JS" && node profile.mjs "$DLL" ) || { red "profile matrix failed"; exit 1; }

echo
if [[ "$FAIL_COUNT" -eq 0 ]]; then
  grn "ALL $PASS_COUNT CHECKS PASSED — RDFC delegation + invocation interop with @digitalbazaar/zcap proven end-to-end."
  exit 0
else
  red "$FAIL_COUNT check(s) failed, $PASS_COUNT passed."
  exit 1
fi
