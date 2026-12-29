# ZCAP-LD JS interop harness

Node.js scripts that sign and verify ZCAP-LD documents with the reference library
[`@digitalbazaar/zcap`](https://github.com/digitalbazaar/zcap) 9.0.3. They cover capability **delegation** proofs and
Data Integrity capability **invocation** proofs, all with `Ed25519Signature2020`. HTTP-signature invocations are not
covered.

[`../run-interop.sh`](../run-interop.sh) runs these scripts against the `zcap-dotnet` CLI in both directions.
[`../README.md`](../README.md) lists what that run checks and what it leaves out.

## Files

| File | Purpose |
| --- | --- |
| `lib.mjs` | Shared helpers: did:key from a seed, the document loader, `signInvocation`, `verifyInvocation` and `verifyDelegation`. |
| `gen.mjs` | Writes a root and a capability delegated from it: `js-root.json`, `js-delegated.json`. |
| `gen-multi.mjs` | Writes a root and a two-level delegation chain: `js-multi-root.json`, `js-multi-l1.json`, `js-multi-l2.json`. |
| `verify.mjs` | Verifies a delegated capability: `node verify.mjs <delegatedFile> <rootFile>`. |
| `invoke-gen.mjs` | Writes an invocation of a root (`js-invocation-root.json`, with the root in `js-invocation-root-zcap.json`) and of a delegated capability (`js-invocation-delegated.json`, with the root in `js-invocation-delegated-root.json`). |
| `invoke-verify.mjs` | Verifies an invocation: `node invoke-verify.mjs <securedDocFile> <rootFile> [expectedAction] [expectedTarget]`. The defaults are `read` and `https://example.com/api/items`. |
| `profile.mjs` | Checks target attenuation in both directions, and that .NET refuses caveats: `node profile.mjs <path to ZcapLd.Interop.dll>`. It calls the .NET CLI and works in a temporary directory that it deletes. |

The three generators write into `../vectors/`, which Git ignores. The two verifiers print `PASS`, or `FAIL` with the
reason and the error chain. [`../README.md`](../README.md#answers-of-the-verify-commands) lists every answer and exit
code.

## Setup

Use Node.js 22, as `ci-interop` does. Run every command in this file from `interop/js`.

```bash
npm ci
```

`npm ci` installs exactly what `package-lock.json` pins. `run-interop.sh` runs it only when `node_modules` is missing,
so run it yourself after the lockfile changes.

## Delegation

```bash
npm run selftest
```

This runs `gen.mjs`, then `verify.mjs` on its output. The last line is `PASS`. `npm run gen` and `npm run verify` run
the two halves separately.

For the two-level chain:

```bash
node gen-multi.mjs
node verify.mjs ../vectors/js-multi-l2.json ../vectors/js-multi-root.json   # PASS
```

`verify.mjs` checks the delegation proofs, not whether the capability can still be used. The reference library refuses
an expired ancestor, but checks the expiry of the capability itself only when it is invoked. An expired one-level
capability therefore still gives `PASS` here.

## Invocation

```bash
node invoke-gen.mjs
node invoke-verify.mjs ../vectors/js-invocation-root.json ../vectors/js-invocation-root-zcap.json             # PASS
node invoke-verify.mjs ../vectors/js-invocation-delegated.json ../vectors/js-invocation-delegated-root.json   # PASS
```

The second argument is always the root capability, not the signed invocation.

## Negative control

Changing a signed value, such as `allowedAction`, breaks the signature:

```bash
node gen.mjs
node -e "const fs=require('node:fs');const d=JSON.parse(fs.readFileSync('../vectors/js-delegated.json','utf8'));d.allowedAction=['read','write'];fs.writeFileSync('/tmp/js-delegated-tampered.json',JSON.stringify(d,null,2));"
node verify.mjs /tmp/js-delegated-tampered.json ../vectors/js-root.json
```

The last command exits 1 and prints:

```
FAIL
Invalid signature.
{
  "name": "VerificationError",
  "message": "Verification error(s).",
  "errors": [
    {
      "name": "Error",
      "message": "Invalid signature."
    }
  ]
}
```

Check the reason as well as the exit code, because a test can fail before it reaches the signature:

- Adding a property that the contexts do not define gives a JSON-LD `Safe mode validation error.`
- Changing an invocation's `capabilityAction` gives `Did not verify any proofs` unless you also pass the changed action
  as `expectedAction`. With it, the result is `Invalid signature.`

## Against zcap-dotnet

The full run needs the .NET 10 SDK and `jq`:

```bash
bash ../run-interop.sh
```

It exits 0, and its last line starts with `ALL <n> CHECKS PASSED`. The profile matrix reports its own line just before,
`ALL <n> PROFILE CHECKS PASSED`. The run leaves the .NET documents in `../vectors/` as `dotnet-*.json`, so you can
verify one alone:

```bash
node verify.mjs ../vectors/dotnet-delegated.json ../vectors/dotnet-root.json   # PASS
```

To run only the profile matrix, build the CLI first:

```bash
dotnet build ../ZcapLd.Interop -c Release
node profile.mjs ../ZcapLd.Interop/bin/Release/net10.0/ZcapLd.Interop.dll
```

## Document shapes

Both stacks write these shapes, and the verifiers here need only the JSON and the root file. The document loader serves
the two contexts, the root by its `id`, and `did:key` documents. It refuses any other URL and never uses the network.

- **Root**: `@context` is the string `https://w3id.org/zcap/v1`, and `id` is
  `urn:zcap:root:<encodeURIComponent(invocationTarget)>`. The other fields are `controller` and `invocationTarget`. A
  root has no proof.
- **Delegated capability**: `@context` is `["https://w3id.org/zcap/v1",
  "https://w3id.org/security/suites/ed25519-2020/v1"]`. The other fields are `id` (`urn:uuid:…`), `controller`,
  `invocationTarget`, `allowedAction`, `expires`, `parentCapability` (the parent's `id`) and `proof`.
  - The proof has `proofPurpose: capabilityDelegation`, and its `verificationMethod` is a key of the **parent's**
    controller.
  - `capabilityChain` is `[rootId]` at the first level and `[rootId, {level 1 capability}]` at the second.
- **Invocation**: an application document with the same two contexts and a `capabilityInvocation` proof.
  - `capability`, `capabilityAction` and `invocationTarget` are in the proof, not in the body. `capability` is the `id`
    string for a root and the whole object for a delegated capability.
  - The body needs a property that yields RDF, such as `type`. With only `@context` and `id`, signing throws a safe mode
    error.

The order of JSON keys does not matter, because RDFC-1.0 canonicalizes the document before it is hashed.

The keys come from fixed seeds: 32 bytes of `0x01` for the root controller, `0x02` for its delegate and `0x03` for the
second-level delegate. The .NET CLI uses different seeds.

The rest of what the three generators write is partly fixed:

- **Same on every run**: the root capability, whose `id` comes from its `invocationTarget`, and the `id` of the signed
  application document in an invocation, `urn:uuid:00000000-0000-0000-0000-000000000001`.
- **New on every run**: the `id` of each delegated capability, which is a random UUID, and so every signature that
  covers it.
- **Taken from the clock, to the second**: `created` and `expires`. Two runs of `invoke-gen.mjs` within one second write
  an identical `js-invocation-root.json`, signature included.

Only delegated capabilities expire: `js-multi-l2.json` after 20 days and the others after 30. A root has no `expires`.
