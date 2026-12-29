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

# How each verifier reports a signature that does not verify: the VerificationOutcome that the .NET CLI
# prints, and the error message of the reference library.
DOTNET_BAD_SIGNATURE='InvalidSignature:'
JS_BAD_SIGNATURE='"message": "Invalid signature."'

# expect <label> <want> <verify command...>
# Runs the command and prints its output. With <want> = PASS it must exit 0. Otherwise it must exit 1 and
# its output must contain <want>, the reason for the refusal: an exit code alone would also accept a crash
# or a refusal by another check.
expect() {
  local label="$1" want="$2" out code
  shift 2
  out="$("$@")"
  code=$?
  printf '%s\n' "$out"
  if [[ "$want" == PASS && "$code" -eq 0 ]] ||
     [[ "$want" != PASS && "$code" -eq 1 && "$out" == *"$want"* ]]; then
    grn "  OK   $label  (expected $want)"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    red "  FAIL $label  (exit $code, expected $want)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

dotnet_cli() { dotnet "$DLL" "$@"; }
js_verify()  { ( cd "$JS" && node verify.mjs "$@" ); }
js_invoke_verify() { ( cd "$JS" && node invoke-verify.mjs "$@" ); }

cyan "== Setup =="
echo "-- building .NET harness (Release) --"
dotnet build "$PROJ" -c Release --disable-build-servers -m:1 -v quiet -nologo || { red "dotnet build failed"; exit 1; }

if [[ ! -d "$JS/node_modules" ]]; then
  echo "-- installing JS deps (npm ci) --"
  ( cd "$JS" && npm ci ) || { red "npm ci failed"; exit 1; }
fi

cyan "== Generate fresh vectors (both stacks) =="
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
jq '.allowedAction=["read","write"]' "$VEC/dotnet-delegated.json" > "$VEC/dotnet-delegated.tampered.json"
expect "dotnet(tampered) -> db   (signature rejected)" "$JS_BAD_SIGNATURE" \
  js_verify "$VEC/dotnet-delegated.tampered.json" "$VEC/dotnet-root.json"

cyan "== 4. NEGATIVE (inbound): tampered db capability must be rejected by dotnet =="
jq '.allowedAction=["read","write"]' "$VEC/js-delegated.json" > "$VEC/js-delegated.tampered.json"
expect "db(tampered) -> dotnet   (signature rejected)" "$DOTNET_BAD_SIGNATURE" \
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
jq '.proof.capabilityAction="write"' "$VEC/dotnet-invocation-root.json" > "$VEC/dotnet-invocation-root.tampered.json"
expect "dotnet(tampered invocation) -> db   (signature rejected)" "$JS_BAD_SIGNATURE" \
  js_invoke_verify "$VEC/dotnet-invocation-root.tampered.json" "$VEC/dotnet-invocation-root-zcap.json" write "$T"

cyan "== 12. INVOCATION negative (inbound): tampered action must be rejected by dotnet =="
jq '.proof.capabilityAction="write"' "$VEC/js-invocation-root.json" > "$VEC/js-invocation-root.tampered.json"
expect "db(tampered invocation) -> dotnet   (signature rejected)" "$DOTNET_BAD_SIGNATURE" \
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
