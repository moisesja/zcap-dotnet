# Architecture

zcap-dotnet separates capability policy from cryptographic proof machinery and
application key/storage infrastructure. The supported profile targets ZCAP v0.4.0;
see [requirements](docs/ZCAP-LD-SPECIFICATION-REQUIREMENTS.md).

## Packages and boundaries

- **ZcapLd.Core**: models, creation/delegation, signing, chain validation, native
  attenuation, replay protection and signed revocation.
- **ZcapLd.AspNetCore**: dependency injection and authenticated revocation endpoints.
  It does not install an invocation HTTP-signature transport or private-key store.
- **NetCrypto / NetDid**: cryptographic primitives, key types and DID resolution.
- **DataProofsDotnet**: legacy cryptosuites and RDFC-1.0 canonicalization.
- **NetCid**: multibase encoding and RFC 8785 (JCS). Core contains thin adapters rather than
  separate implementations of these cryptographic foundations.

## Models

`Capability` represents root and delegated capabilities. `ControllerSet`,
`ProofSet`, and `InvocationCapability` preserve string/array/object wire shapes.
Roots contain only context, ID, controller and invocation target; delegated
capabilities add parent, expiry, action restrictions and delegation proofs.

`AdditionalProperties` preserves unknown capability fields. It does not make
unknown terms signature-bound under RDFC. Security decisions use supported fields.
Without a `CaveatTypeRegistry` the reserved `caveat` field is always rejected, even when
stored as extension data. With one (the opt-in caveat extension profile, #157), `Caveat`
subclasses carry signed parameters plus `Validate`/`IsAttenuationOf` rules but never decide
authorization; resource-owned `ICaveatHandler`s do. See [the caveat profile](docs/CAVEAT-PROFILE.md).

`Invocation` is the convenience in-stack envelope. The interoperable DI invocation
API signs an application document and places capability, action and target in its
proof. `VerificationResult` carries an outcome and optional diagnostic; bool APIs
return its `IsValid`. `CouldNotVerify` distinguishes infrastructure faults from
provably invalid authority. Denials are logged at Debug; unexpected faults at Warning.

A proof's key lookup is classified on its own (#179). A `CapabilityValidationException` without an
inner exception, or an empty `verificationMethod`, means the key can never resolve: `InvalidSignature`
for an invoker, `InvalidDelegation` for a delegator. Any other exception, or one that wraps another, is a
fault: `CouldNotVerify`, logged at the level of the exception it wraps. The same exception from a root
resolver, store or caveat handler is not reclassified. A failed lookup of a delegator's key is logged where the
call's result is decided, so the lookups of a set of junk proofs cost at most one Warning, and none when another
proof decides the call. A client can still cause that one Warning per request by naming a DID whose host is down.

## Services and extension points

| Service | Responsibility |
| --- | --- |
| `ICapabilityService` | Create roots and delegations, check native attenuation, construct unsigned invocations. |
| `ISigningService` | Produce proofs with consumer-provided `IDidSigner`; self-verify signatures against the resolved public key. |
| `IVerificationService` | Check proof/controller relationships, chains, target/action/expiry policy, freshness, revocation and replay. |
| `IDidSigner` | Sign using application-owned keys (HSM/KMS/Key Vault). No default implementation. |
| `IDidResolver` | Resolve key material; `DidKeyResolver` uses NetDid. `CompositeDidResolver` routes key and controller-relationship checks by DID method and fails closed for key-only adapters (#148). Its exceptions decide between a denial and a fault (#179). |
| `IVerificationRelationshipResolver` | Authorize verification methods for the controller and proof purpose. |
| `IRootCapabilityResolver` | Resolve root trust anchors referenced by ID. Explicit-root overloads are also available. |
| `IRevocationService` / `IRevocationStore` | Record/check verifier-owned revocation state. In-memory implementations are for local development. |
| `INonceStore` | Atomic replay tracking. Share across replicas and keep each entry until the end the verifier asks for; `NullNonceStore` explicitly opts out. |
| `CaveatTypeRegistry` | Opt-in custom caveat types. Generates each type's pinned context (`urn:zcap-dotnet:caveat-context:v1:<Type>`); frozen once a service receives it. |
| `ICaveatHandler` | Resource-owned enforcement of one caveat type, run last at invocation with authenticated grants (`GrantKey`, chain, action, target, invocation id). |

A resolver that also supplies relationship/root resolution is detected automatically; an
explicit relationship resolver passed to the constructor or registered in DI takes precedence.
The composite routes relationship checks by the controller's DID, never by the verification
method's DID, and never infers authority from successful key resolution. An unregistered
method reports `methodNotSupported`, which any caller can cause, so it logs at Debug. A
key-only or faulting adapter reports `internalError`, which only the operator can fix, so it
logs at Warning. Only cancellation requested through the caller's token propagates.
No verification path fetches delegated ancestors by their IDs: they travel in the
embedded chain. Root resolution is an explicit trust boundary.

## Capability profile and target attenuation

`CapabilityProfile` walks capability locations before signing or trusting authority.
It inspects every proof-set member and embedded ancestor, handles typed models and
wire JSON, and bounds depth/work to reject cycles. Each inspection permits depth 64
and 65,536 visited values, accommodating ten-entry chains with array-form proofs and
large action lists. Exceeding these resource limits reports a distinct diagnostic
instead of an unsupported-vocabulary message. These are local resource limits, not
ZCAP specification limits. Extension JSON is scanned too:
JSON-LD nesting or a nested object sharing the capability ID can contribute the
same restricted RDF property.

A second limit bounds the work of canonicalization, which the size of the JSON does not. The JSON-LD processor
goes through an array again for every value it adds, each statement repeats the id of its node, and a context or a
proof multiplies whatever is under it. `CanonicalizationBudget` therefore charges each value for the array entries,
repeated text, contexts and proofs around it, and refuses a total over 1,048,576 units. It runs with the profile
check, before a key is resolved or a list of ids is checked. Rules to keep:

- A capability has the same budget on its own, in an invocation and in a revocation, so one that verifies can also
  be invoked. The proof that invokes it, and a Data Integrity document, each have their own.
- Signing charges the finished proof, so an issuer learns of a capability that a verifier would refuse. A
  co-signer's proof is added later and is not known then.
- A trusted root is not canonicalized, so it is not charged. A capability in an invocation body always is.
- The charge follows how the JSON-LD processor merges values: nested arrays, `@set`, several names for one term, and
  objects with one id. In an application document, inline definitions can do all of this, so an object with its own
  definitions counts as one array. A new context the loader serves must pass
  `ServedContexts_OnlyMergeAndScopeWhatTheBudgetKnows`.
- The units are an estimate, not a promise of time. A chain is canonicalized once for each link, an invocation once
  more with its proof, and a revocation up to twice, once for each of its two walks (see
  [Revocation scope](#revocation-scope)). So a request within the limit can cost several times the budget of one
  capability. The README has [the measured times](README.md#limit-requests-before-they-reach-the-verifier).
- A signature check that is added to a path repeats the work of the capability it covers. Let it use the results of
  an earlier check of the same proof, as the pass over the co-signers does, or measure the largest input again.

RDFC signs statements, not their position in the JSON, so three rules keep a capability's own terms and proofs
where the model reads them (#175, #195). The first two apply to signing and verification, to embedded ancestors and trusted roots:

- An object nested in a capability's extension members, at any depth, may not carry that capability's id.
  Otherwise, where the delegator signed a reference to that id (`"publicAlias": "<own id>"`), a holder could move
  `allowedAction` or `expires` under it.
- `allowedAction`, `invocationTarget`, `parentCapability` and `capabilityChain` may appear only on a capability or
  its proof. The id rule cannot see the case where a capability describes a second one that refers back to it: the
  holder writes the second at the top and nests the first, whose id then differs from the outer one. Nor can it see
  a proof member that names the capability embedded in that proof. There a holder can put an object and move one of
  the embedded capability's proofs into it: the signature still verifies, but the co-signer is gone from the model,
  so revoking the parent as taken from that copy misses the co-signer's scope (#195). `capability` on a delegation
  proof is such a member too; only an invocation or revocation proof embeds a capability there. Only proofs can
  move that way, because the embedded capability's own signature covers its other terms. `controller` and `expires`
  are not on this list. Verification-method objects carry `controller`, and the id rule keeps both from being
  hidden.
- `SignCapabilityAsync` refuses a capability that names its own id in any extension member, even as a string,
  because 6.x verifiers accept altered copies of it. Verification accepts the plain string: it is harmless once
  altered copies are refused, and the capability must stay revocable. Parents in the chain are not held to this
  rule, so such a capability can still be delegated.

The id comparison is exact. That is enough because DataProofs refuses a document with an IRI it would respell. A
proof's own terms need no such rule: DataProofs refuses a proof whose id anything refers to.

Absolute-IRI and `sec:caveat` keys are always rejected; the
compact `caveat` key is rejected (including null/empty values) unless a registry is configured.
Then it is admitted only at a capability's top level, and `CaveatCodec` checks it: registered
types, declared parameters only, the type's context in that object's own `@context`, and JSON
literal rules (RFC 8785 numbers in a JCS-equal domain, no null, bounded size). Each of these
refuses an input RDFC would otherwise drop from the signature. In every profile, `:` keys and
keywords other than `@context` are refused: `"@nest": {"allowedAction": …}`, an `@included` node
with the capability's id, or a full-IRI key signs the same triples as the term itself, so a holder
could otherwise hide a signed `allowedAction` or `expires` from the model. Under a registry, caveat
type names outside caveat entries are refused too. A revocation proof's `revocationMetadata` is a JSON
literal: it must be an object, its values count towards the inspection limits, and none of these rules
look at its member names. One check applies the vocabulary rules to a proof's extension members in both
forms, typed and wire JSON, and requires a proof's own `expires` to be a string. The JSON types of the
other members that DataProofs models, such as `domain`, are checked once an embedded ancestor has been
parsed. The exemption admits nothing into a delegation
proof. A capability may not carry the context that defines the term, so DataProofs refuses the proof
(`ProofMemberParityTests`).
Contexts on capabilities/proofs must be zcap/v1, a supported proof suite or a registered caveat
context; inline aliases and unrelated vocabularies are refused. A proof may not carry `@context`
at all, typed or as wire JSON: it is canonicalized under the document's, so its own is never signed.
A null proof extension member is refused too, on every proof path: null makes no RDF statement, so a
holder could add one to a signed proof (#176). Members that `Proof` models read null as absent. A null
inside `revocationMetadata` is part of the signed literal, so the profile treats it as data; the
revocation path then refuses the request, as it does for every metadata value that is not a string.
Generated proofs pass the same profile gate before signing. Standalone proof verification applies the
guard before its proofless-root shortcut. Envelope invocation checks its separate
capability argument, body capability and proof capability independently. Signed revocation
also checks these representations and its explicit root before recording state. The DI
application document may have its own unrelated fields. Their layout is not signed; see the remarks on
`IVerificationService.VerifyCapabilityInvocationAsync`.

`InvocationTargetPolicy` shares ordinal `/`, `?`, `&` suffix checks and literal
path-traversal protection between creation and verification. Delegation creation
accepts an optional narrower `invocationTarget`; verification requires explicit
`VerificationPolicy.AllowTargetAttenuation = true`. Default false matches the JS
reference's exact-target default. Applications enforce query semantics and ensure
that routing and URL normalization agree with the authenticated target.

## Proof and chain flow

1. Create a root and register it with a trusted root resolver, or pass it explicitly.
2. Delegate a subset of actions with a bounded expiry, which a delegation needs, and an optional narrower target.
3. Build `[rootId]` for the first delegation or
   `[rootId, ...ancestorIds, {immediateParent}]` for deeper delegations.
4. Sign with an authorized parent controller through `IDidSigner`.
5. At invocation, validate every chain link, authority restriction and revocation.
6. Verify the invoker's signature and controller relationship, enforce freshness,
   then atomically record the nonce before authorizing the action.
7. With caveats (#157), require a handler per caveat type before step 6 and run the
   handlers after it, in ordinal type order, releasing earlier ones on a denial.

Ids used as keys (capability, chain, invocation, document and revocation-request ids) must be
absolute IRIs in `Uri.AbsoluteUri` form, because RDFC signs only the normalized IRI and drops one
it considers malformed. `CanonicalIri` decides whether an id (`IsCanonical`) or a target
(`IsSignedTarget`) is signed as written by canonicalizing the IRI itself. Do not predict the signed
form from `System.Uri`; dotNetRDF also rewrites IRIs .NET leaves alone. Controllers and verification
methods need only be well formed (`IsBindable`), so that RDFC keeps them. The rules are listed in
[the caveat profile](docs/CAVEAT-PROFILE.md#identifiers) and apply in every profile. The answers are cached under
strings that come from requests, so the cache is bounded in entries and in size: a string over 128 characters is
kept only as its SHA-256 hash.

A normalized id is not enough for a Data Integrity document, whose id is the replay nonce. The signature covers
the document's statements, not its JSON layout, so `@included`, `@reverse` or a reference cycle can put another
node on top without changing a signed byte. `SignedDocumentRoot` therefore reads the canonical statements and
accepts the id only when it is the one subject that no other subject refers to. That node is a function of the
signed statements, so one signature admits one id. Statements in named graphs are ignored, so an embedded
credential with a proof is fine. Signing applies the same check before it calls the signer, as it does with every
check of the document that needs no signature: the key may be in a remote and audited service. It runs once DataProofs
has canonicalized the document, so a document that DataProofs refuses keeps that exception. Do not replace the check
with a ban on JSON-LD keywords: a cycle needs none. Do not key replay on `proofValue`: a P-256 signature has a second
valid value.

Envelope invocations and signed revocations have no `@context` of their own. They are canonicalized
under zcap/v1 plus the suite context so `created` and `proofPurpose` are signed, and revocations also
under `urn:zcap-dotnet:revocation-context:v1`, which defines their purpose, reason and metadata.
A proof set can name several chains, for example two representations of the
same parent. The chain walk tries each one, depth first and at most 16, and verifies every link only
with the delegation proof whose chain named its parent. The first chain that verifies is used for
caveats, root pinning and revocation sweeps.

`LegacyProofCrypto` delegates to DataProofs' Ed25519Signature2020 and
EcdsaSecp256r1Signature2019 suites. `ZcapSuiteCatalog` binds proof type, key type and
context; it is a closed list, not a plugin registry. `ProofSigningPayloadBuilder` supplies
clone helpers and the test oracle.
Signing bytes remain `SHA-256(RDFC(proofOptions)) || SHA-256(RDFC(document))`.
`RdfcContextDocumentLoader` serves embedded contexts offline; `ZcapJsonOptions`
provides consistent serialization and rejects duplicate JSON properties (see
[Serialization](#serialization)). A P-256 capability
carries zcap-dotnet's own suite context, `urn:zcap-dotnet:ecdsa-secp256r1-2019-context:v1`
(the ed25519-2020/v1 shape with the P-256 suite and key type names), because no suite context
is published for `EcdsaSecp256r1Signature2019` (#159). It defines the same terms as the Ed25519
suite context, so the signed N-Quads do not depend on it. The loader derives its suite entries
from `ZcapSuiteCatalog`, which also drives the caveat reserved terms, and a test loads every
catalog context. The
DataProofs legacy suites are constructed with `LegacyVariantVerification.ConstructedVariantOnly`, so a
JCS-variant proof of the same type does not verify; a test pins the refusal. DataProofs also
refuses undefined terms and dropped or respelled IRIs, and compares the proof members it models with
the signed N-Quads. zcap's own checks run first and report a specific outcome, so do not remove one
because DataProofs would also refuse the input.

The DI verifier requires expected action/targets and can pin root IDs. It validates
the application context before trusting the proof so invocation fields cannot be
dropped from the signed RDF dataset. After the invoker's authorization, it checks that the signature
binds the document's id (above). That check canonicalizes the document again, so it must not come first.
Golden vectors and the live JS harness pin
canonicalization and proof interoperability. Modern v0.4 example suites do not
require replacing this explicitly supported proof format.

## Serialization

Source-generated `System.Text.Json` metadata is the single source of serializer behaviour (#154).
`ZcapJsonContext` (internal, `JsonSourceGenerationMode.Metadata`) lists every type zcap puts on the
wire or hands to a canonicalizer: the wire models, the JSON DOM types, the field dictionaries and
the collection shapes the services pass to the serializer. `ZcapJsonOptions.Default` resolves
through it first; when `JsonSerializer.IsReflectionEnabledByDefault` is true (a JIT application that
has not opted out) a `DefaultJsonTypeInfoResolver` is combined after it, for the consumer's own
types only, under an `UnconditionalSuppressMessage` the trimmer honours because the switch is a
feature switch. Under native AOT, trimming or a .NET 10 file-based app the context is the only
resolver and an unlisted type fails with `NotSupportedException`. Metadata mode drives the same
converters reflection does, so the bytes are identical by construction; `SourceGeneratedJsonTests`
pin them against a reflection-only options instance, and the golden vectors, payload oracle and
live interop harness are unchanged.

Library code resolves metadata through `ZcapJsonOptions.TypeInfo<T>()`, never through
`ZcapJsonContext.Default.X`: those properties bind to the context's own options, whose default
encoder escapes `+<>&'` and would change the signed bytes. The generator cannot express the encoder,
so it lives on the options.

Timestamps such as `created` and `expires` are stored as the strings that were on the wire, with a parsed
accessor beside them. Reformatting one through a `DateTime` and a converter would change the signed
bytes, and a round trip through this library alone would not show it. The accessor is null when the string is
missing or is not an `xsd:dateTime` (see [Time](#time-revocation-and-replay)).

Two union members keep their `object` types and gain converters: `ContextJsonConverter`
(`Capability.Context`) and `CapabilityChainJsonConverter` (`Proof.CapabilityChain`), both over
`UnionJsonValue`. Reads yield `JsonElement`s, as the reflection object converter did; writes handle
a string, a `JsonElement`, a `JsonNode`, an embedded `Capability` (chain only) and enumerables of
those directly, and any other CLR type through `options.GetTypeInfo(runtimeType)`, which works in
JIT through the reflection resolver and throws a `NotSupportedException` naming the member and type
where reflection is disabled.

RFC 8785 canonicalization is a direct call to `NetCid.JcsCanonicalizer`, with no wrapper in ZcapLd.
`RevocationScope.KeyFor`, caveat grant keys, generated caveat context documents and `CaveatCodec.Write`
pass it a `JsonNode`; the check that a caveat number is in its RFC 8785 form and the verifier's content
comparison pass a `JsonElement`. NetCid refuses an unpaired surrogate, which would otherwise be written
as U+FFFD and give two ids one key. 1.7.0 is the minimum version: from there the `JsonNode` overload is
reflection-free (OpaqAI/net-cid#65), and that refusal also holds beside an object whose member names
collide case-insensitively (#177). The bytes are the ones 6.0.0 produced and `JcsTests` pin them; an
upgrade that changes one would make existing revocation records unfindable. The DataProofs proof model
is read through DataProofs' own generated metadata.

Caveat metadata is resolved per registration (`CaveatCodec.ResolveTypeInfo`): both
`CaveatTypeRegistry.Register` overloads build the strict caveat options (unmapped members
disallowed, strict numbers, nullability and `required` honoured, the overriding `Type` property
dropped) over the registration's resolver, a `DefaultJsonTypeInfoResolver` or the originating
resolver of the caller's `JsonSerializerContext`, and prove at registration that it covers every
parameter type. Every caveat read, write and comparison goes through that `JsonTypeInfo`.

Its encoder, `CaveatJsonEncoder`, always writes the bytes of `UnsafeRelaxedJsonEscaping`, which puts U+FFFD
in place of an unpaired surrogate or invalid UTF-8 (#186). `CaveatCodec.Write` asks it to refuse such text; a
check on the output would come too late. A comparison serializes each caveat once and asks it to record the
text behind every U+FFFD, in the order in which the serializer gets it. If any was ill formed, the two are
equal only when the JSON and the records are the same. Ill-formed text throws nothing here, and converters see
the text they would see without #186. That matters because the verifier checks attenuation before revocation: a
fault there would turn `Revoked` into `CouldNotVerify`, and a holder could cause it by adding a caveat below
the revoked link. The request belongs to the operation (an `AsyncLocal`) and ends with it. It is not on the
options, because a converter may keep the options it is given. When the library runs caveat or handler code to
register, issue, read or verify, it does so outside of the request, because a getter may use the library while its
own caveat is written. `CaveatCodeScopeTests` logs each such call; wrap a new one in `CaveatJsonEncoder.Outside`.
Resolvers, stores and signers are not wrapped. The request reaches one only if it serializes with options that a
caveat converter kept.

`Caveat.IsAttenuationOf`, which has no registry in scope, compares parameters through a
process-wide `Type -> JsonTypeInfo` metadata cache that both overloads fill; the cache holds
serializer metadata, not accepted types, so the no-global-registry rule is unchanged. The
reflection overload is annotated `[RequiresUnreferencedCode]`/`[RequiresDynamicCode]` and throws
with a message naming the typed overload where reflection is disabled. The adapter's
`ZcapAspNetCoreJsonContext` covers only its two HTTP contracts and sits right after Core's context
in `ZcapAspNetCoreJsonOptions.Default`, so every Core model still resolves through Core's context.

`IsAotCompatible` on both package projects turns the trim, single-file and AOT analyzers on, and
`src/.editorconfig` raises every diagnostic in those categories to an error; `ci-aot` publishes the
sample natively and fails on any IL2xxx/IL3xxx warning that names a ZcapLd, DataProofsDotnet or
NetCid assembly. Rule: every new `JsonSerializer` call in `src/` takes a `JsonTypeInfo`; a new wire
type goes into `ZcapJsonContext` (or the AspNetCore context) and into the byte-identity tests.

## Time, revocation and replay

Delegated capabilities expire. The optional `EnforceMaxDelegationExpiration`
policy bounds each retained link's future expiration (three months by default). Delegation
`created` must be parseable when present and cannot exceed allowed clock skew (one minute by
default); requiring it is optional. It has no lower bound, because a capability delegated months
ago is valid until it expires. Invocation/revocation `created` is required and also has a lower
freshness bound, the nonce window, which applies even with `NullNonceStore`. The outcomes are
separate: `InvalidProofTime` for a delegation's `created`, `StaleProof` for an invocation's, and
`Expired` for the capability's own `expires`.

`ZcapTimestamps` is the only parser for these dates, and it reads only the `xsd:dateTime` form that the
contexts give them (#185): `yyyy-MM-ddTHH:mm:ss`, an optional fraction, and an optional `Z` or `±hh:mm`.
One without an offset is UTC. The form is checked before .NET parses the string, because .NET fills in a
missing part from the current date: `23:59:59` would mean today at every check. XSD also has the year 0000,
years without four digits, the hour 24 and instants outside the UTC years 0001 to 9999 once rounded to 100 ns,
which .NET cannot read; they are refused. The form also limits seconds to 00 to 59, as XSD 1.1 does, so the
answer for a leap second never depends on what .NET supports on a host.

A string that cannot be read is refused and never means "no limit". Only `created` on a delegation proof has
exceptions: an empty string counts as missing, and the standalone path does not check an ancestor's.

A nonce entry must outlast every moment at which the date is still accepted, or the same request passes again. The
last such moment is `created` plus the nonce window, and `created` may lie ahead of the verifier's clock. So
`GetNonceEntryEnd` returns the later of now and `created`, plus the window, plus a margin. All three paths use it: both
invocation formats and the signed revocation. The margin is the clock tolerance, and at least one minute. It covers
verifiers and stores whose clocks differ, which a stricter limit on client dates does not change.

The lookups come between the date check and the nonce store, so `UseInvocationNonceAsync` reads the age again on both
sides of the store call. Before it, so that an invocation that got too old is `StaleProof` and does not use up its
nonce. After it, because "not used" means nothing once the date has passed: a store that answers late may already have
forgotten the entry. Only the age is read again, never the limit on future dates. The entry covers a future `created`,
and a small backward correction of the verifier's clock must not refuse an invocation that it had accepted.

A delegated capability whose `expires` is missing or unreadable is `MalformedCapability` on every verification
path, for each link. The check is in `VerifySingleDelegationProofAsync`, which every path runs, because the
later comparisons skip a null date. It is not in `CapabilityProfile`, which also runs before a revocation and
would make the capability impossible to revoke.

Issuance refuses such a capability before it resolves a key. `DelegateCapabilityAsync` uses the `expires` it is
given, or else the parent's string as written. For a missing or unreadable date it throws in three cases:

- The parent's `expires` cannot be read. The parent must be reissued.
- The parent is delegated and has no `expires`. A date on the child does not help, so this parent must be reissued
  too. A parent counts as delegated if it has a `parentCapability` or a delegation proof.
- The parent is a root without an `expires`, and none is given.

`SignCapabilityAsync` refuses a capability with a `parentCapability` whose `expires` is missing, and any capability
whose `expires` cannot be read. It does not check the parent's date.

Neither checks the proofs' dates or the dates further up the chain. A proof set can embed several copies of an
ancestor, and one bad copy does not decide for the others, so only full verification gives the answer. Verify a
parent from elsewhere before delegating from it.

A proof may carry its own `expires`, which the signature covers and zcap never writes (#176). It is
compared with the verifier's clock and without skew, as the capability's is, never with the
invocation's `created`: the invoker chooses that and could backdate it to revive an expired
delegation. On a delegation proof, a passed date is `Expired` and an unparseable one is
`InvalidProofTime`; on an invocation proof both are `StaleProof`. It fails that proof alone, so
another member of the set can still authorize. A value that is not a JSON string is
`MalformedCapability` for the whole capability, typed or as wire JSON, as a null member is.

When verifying, the chain search does not follow a delegation proof whose date has passed or cannot be
parsed, at any level: such a proof neither counts toward the 16 chains nor costs a key lookup. So a
parent renewed under the same id does not hide behind copies whose proofs have expired, however many
chains lead to them. The search filters a link's proofs once, when it reaches that link, so this covers
the proofs that have expired by then. Proofs that expire while the search is running can still count,
and if they fill the limit before a valid chain is tried, verification fails closed. A retry can then
succeed, because it filters them out. The search reports the date only when it had no other chain to
try.

A slow DID host could carry a call past a date, so these dates are read again after lookups. For a
chain or an invocation, the last reads are:

- **A capability's own `expires`**: for each link, after that link's delegator has been resolved. The
  chain is walked from the root, so the leaf comes last, and it cannot outlive its ancestors.
- **A delegation proof's own `expires`**: after the key and controller of the last delegator have
  been resolved.
- **An invocation proof's own `expires`**: after the invoker's key and controller have been resolved,
  just before the nonce store is asked. An invocation that has expired by then does not use up its
  nonce.
- **An invocation's age** (`created` against the nonce window): just before the nonce store is asked,
  and once more after it has answered.

So the first two can still pass while the revocation store, the invoker's DID, the nonce store or a
caveat handler answers, and the third while the nonce store or a caveat handler does. The age can pass
only while a caveat handler answers, when the nonce is already used. The standalone
path starts at the leaf and reads both dates of a link after that link's own lookups, so there they
can also pass while an ancestor is resolved. Revocation is not read again either: a capability that is
revoked while the invoker's key or controller is looked up is still accepted by that call.

Both invocation formats also read the invocation's date before the first lookup, so one that has
already expired costs none. It is then `StaleProof` even if its chain is revoked or could not be
checked.

The standalone path applies a proof's `expires` to ancestors too, although it skips their `created`:
otherwise a co-signer's expired proof would be an unrevoked route around a parent revoked under the
other co-signer.

Revocation authorization intentionally exempts the expiration ceiling, a missing or unreadable `expires`, the
delegation-`created` checks and a delegation proof's own `expires` so removing authority remains
possible; it does not exempt unsupported caveats (caveat integrity stays required; caveat policy is
skipped). A co-signer whose proof has expired is recorded with the others, because a verifier with a
slower clock, or a 6.x one that shares the store, still accepts that proof. Revocation therefore
follows expired proofs too, in a second walk with its own limit of 16 chains, so that proofs which
have already expired cannot keep a live chain from being recorded (#195). The revocation request's own
`expires` is enforced. A chain that is past a capability's own `expires`, or has a revoked ancestor,
cannot authorize a new revocation record.
Revoking a root authorizes against the trusted root
(explicit or resolved), never the request's copy: a root-only chain has no delegation
proof, so the caller's `controller` is never consulted. Whether an id is a root is decided
by the verifier's trust store, not by the request's shape, and an unresolvable root-shaped
or `urn:zcap:root:`-named id fails closed. An explicit root scopes the call: only that root,
or a chain ending at it, can be revoked through it. A configured resolver is still asked
whether the revoked id names a root, so a resolver fault fails the revocation closed; the
request can be retried because its nonce is not consumed. Records are scoped to the
delegator that signed the capability; see [Revocation scope](#revocation-scope).

ASP.NET registers `AddZcapServices`, custom signer/resolver/root/nonce/revocation
implementations, and `MapZcapRevocationEndpoints`. The revoke POST authenticates a
signed request and caps its body at 1 MB. There is no status GET: the specification and the
reference stack define only the POST, and a scoped record has no bare-id status. The
endpoint addresses a capability as `{prefix}/{encodeURIComponent(id)}` and
recovers the id from the raw request target, decoded exactly once; ASP.NET Core's route
value is already decoded except for `%2F`, so decoding it again corrupted every root
id (#155). A host without a raw target (TestServer) falls back to the route value, and
an intermediary that decodes and re-encodes the path reintroduces the double decode.
Revocation `reason`/`metadata` are signed under zcap-dotnet's revocation context
but remain informational, never authorization policy.

Replicated verifiers must share authoritative revocation and replay stores. The
library does not discover unknown verifiers, distribute revocations between
independent operators, or poll a capability-supplied URI. See the
[revocation guide](docs/REVOCATION-INTEGRATION.md).

### Revocation scope

<a name="revocation-scope-known-limitation"></a>

A capability id does not identify a capability on its own: a delegated id is chosen by
whoever signs the delegation. Records keyed by the bare id (through 5.x) therefore let
anyone with a valid chain under any root a verifier trusts mint a copy of another
capability's id under their own chain, revoke it, and revoke the victim's capability with
it: siblings under one root, delegations under any other root the verifier trusts, and
custom root ids trusted only by another verifier sharing the store (#158).

Since 6.0.0 a record is keyed by the id and a `RevocationScope`, following
`bedrock-zcap-storage`, which indexes `(delegator, capability.id)`, and
`@digitalbazaar/zcap`, which reports each verified link's `delegator` to its revocation
hook. The ZCAP specification defines no record key; it says only that a revocation is
submitted to the verifier for the invocation target and stored until the capability expires.

- `Delegated(delegator)`: a delegated capability, where the delegator is the controller
  identifier of the verification method that signed the link's delegation proof (the DID
  before `#`). A verifier looks each link up under the delegator of the proof it has just
  verified. The signed revocation path records the delegator of the proof the accepted
  chain followed, plus every co-signer whose proof names the same chain and verifies, so a
  proof set cannot be revived by dropping the recorded signer's proof. When the proofs name
  several chains, it records each one on which the revoker may revoke (see below).
- `Root`: a root capability, authorized through the trust boundary (#155).
- `Unscoped`: applies to the id on every link. Only migrated 5.x records and operator
  writes through `IRevocationService.RevokeAsync` are unscoped; the signed path never
  writes one.

A forged copy of an id under another chain is signed by the forger, so its record lands in
the forger's scope, where no genuine chain looks. Writing a record in delegator D's scope
needs a chain link signed by D's key, and D may already revoke what it delegated. The
residual cases match the reference stack: a delegator that issues two children with one id
(the library mints `urn:uuid` ids); a holder who re-routes a revoked capability under
another chain they already hold, which grants nothing they lacked; a capability that also
verifies on a chain the request does not present; and verifiers that share a store but
disagree on what a root id means. The first case includes a parent whose older copy has
lapsed by its proof's own `expires`, which does not bar a revocation (#176): a controller named
only in that copy can still revoke a child of the newer copy. Two further consequences are
documented on `RevokeCapabilityAsync`: a capability co-signed by several co-controllers
and revoked from a one-proof copy stays alive under the other signer's proof until that
proof or co-controller revokes it, and a revoked delegated id re-presented as a
self-asserted root is not matched, which matters only to an application that accepts a
holder-supplied root object.

A successful signed revocation means that chain and invocation verification refuse the presented
capability on that verifier, whichever of its proofs a holder keeps (#195). An id that the verifier's root resolver
knows means that root: the request revokes the root, whatever capability is presented with it. The proofs of a leaf can name different
copies of its parent, so the revocation walks every chain that verification would follow, not
only the first that matches, and judges the revoker on each: controlling a link of one chain
gives no authority over a chain that another delegator closed.

The first walk reads the copy exactly as verification does and tries the same chains in the same
order. That gives the rule to keep: whatever verification accepts within its limit of 16 chains, the
revocation reaches within the same limit, whatever a holder adds to the copy. A second walk, with its
own limit, adds what verification does not follow in this copy but may accept elsewhere. It runs only
when the first met a proof past its own `expires`, which a verifier with a slower clock might still
accept, a proof whose own `expires` cannot be read, or something written differently from the way it was
signed (see below). Such proofs can add any number of chains, so a live chain must never depend on that walk.

If a walk was cut short, a check failed or a chain could not be read, one more pass takes the leaf's
other proofs that name the first granted chain, embedded parent included, and stops after 16
failures. It starts with the signers that the parent lists as controllers. The call returns false, keeps what it recorded and does not consume the nonce when:

- a live chain is not the revoker's to revoke, or is only suspended by an ancestor's record that
  lapses before the capability expires. A chain that only a missing or unreadable date closes, on a
  capability or on a proof, counts too: a 6.x verifier on the same store may accept an `expires` that cannot
  be read here. One that is past a proof's own `expires` does not;
- a lookup failed: a signer's key, a controller document or a root, also for a proof past its own
  `expires`, which another verifier sharing the store may still accept. If it failed above the leaf, the
  leaf's own signature was not reached, so it is checked, and one that does not verify settles the
  proof. "Not checked" belongs to the delegator's scope. Only a record in that scope settles it, from
  another proof of the same signer, from an earlier call or from an operator, because the store key
  has no chain in it: the record then covers every chain that signer closed. A refusal on another
  chain settles nothing, since it was judged against another parent;
- either walk was cut short, and a delegator on the leaf is not recorded;
- a proof names a chain that this verifier refuses to read, and its signature verifies or its key
  cannot be looked up. RDFC signs statements, not their spelling, so a holder can write a genuine
  proof in a form that is refused (the root reference as an object, an embedded parent without its
  own `@context`, a value as an array of one) and keep the original. The signature is checked for the
  proofs of this kind that the walks reached. One that does not verify counts as junk, even if it is a
  genuine proof with a member added that no context defines, or whose suite context was taken out of the
  capability's `@context`: the copy then says no more about that signer than one from which the proof was
  removed;
- the same for a chain on which a signature above the leaf does not verify, also when the leaf's proof
  led to other chains as well. DataProofs refuses some proofs for the way they are written, and its answer
  does not differ from the one for a forged proof.

Three spellings need no such rule, because the second walk reads them the way they were signed: a
delegation purpose written as an IRI, a null in a `capabilityChain` or an `allowedAction`, which RDFC
drops, and a blank node identifier as a proof's `id`, which adds no statement. Verification passes over
the first and refuses the others. To attenuation, a null among the parent's actions looks like an action
that the grandparent does not allow. The same walk reads a chain entry of a type that only code can set,
such as a `JsonNode`, as the JSON it stands for.

One Warning per call names the delegators left out for a failed lookup, an unreadable chain or the
limit, and for the limit it also says what to do. It names up to 16 and says when there are more. The
controllers of the first recorded chain's parent come first. A co-signer under another copy of the parent, or one
whose key belongs to a DID that the parent does not list, has no such place, so junk can take the 16. A name
longer than 4,096 characters is cut and marked `… (shortened)`. If the limit is reached and nothing could be
recorded, a Warning says that instead.

Past the limit the records of the remaining delegators are read one delegator at a time, because
`IRevocationService` has no call that returns several records. The reads stop once 17 are missing, one more than the Warning
names. A delegator with a record of its own costs one read, or two if that record lapses before the
capability, and only the size of the request bounds how many there are. An unscoped record that lasts settles all
of them with one read. These reads come after the revoker's authority over one of the chains has been verified.

A proof that can never verify does not count, or a junk proof whose host never answers would keep
a revocation from succeeding. So a revocation asks the controllers of the parent, which is
verified by then, before it looks up the signer's key, where verification checks the signature
first. If all refuse, the key is not looked up. If some give no answer, the signature is checked next, and one
that does not verify settles the proof. A holder who wants a `false` can still get one, because each of these might be genuine: a
forged proof under the name of a listed controller, while that controller cannot be reached; the
same under a copy of the parent that the holder delegated from another capability of their own,
with a controller they chose; a proof on a chain that gives no answer, whose signature verifies or
whose signer cannot be looked up; a chain of their own under any trusted root; more chains than
the limit. The chain on which verification accepts the copy is recorded in each case, and so is everything else
that could be checked. The copy without that proof can be revoked.

What is an answer and what is a fault follows the resolver contracts: a resolver that reports an
outage as `notFound` lets the revocation succeed without that co-signer. An answer holds for that
moment: a DID document that lists the signer's key later, or a root that is registered later, can
bring a refused chain to life.

A controller that refuses a signer is not asked about that signer again, one that gives no answer is
asked about it at most twice, and a root that cannot be looked up once per walk. No answer about one
signer says nothing about another: a resolver may throw on what a holder wrote as a junk proof's
`verificationMethod`, and the genuine signer and the revoker still have to be judged. A capability
under a parent with n controllers can cost up to n questions for each proof examined, but no more than
16 unanswered ones for a proof whose signature does not verify.

An existing record is left as it is, so a repeated revocation succeeds without rewriting who
revoked first and why. Like the reference server, which refuses a duplicate, the signed path
never overwrites one, except a record in the same scope that would lapse before the capability
expires. The lookup and the write are two steps, so of two concurrent first revocations the
later one is kept.

A signed request binds the capability id. It does not bind the copy presented with it, and
it does not name a verifier: `invocationTarget` is signed but only compared with the request
body. Records are written before the nonce is consumed, so a failed write can be retried
with the same request. The request's age and its own `expires` are read again after the search, before
anything is recorded, because the nonce cannot stop a write that comes before it. They are read once for
all records, so that a date that passes meanwhile does not leave only some of the co-signers recorded. They
are not read after the write: the record exists, so a slow store must not turn success into a failure. This has one
accepted consequence: a replay whose own write or nonce store call outlasts the nonce entry of the first use returns
true as well. So true means that the capability is revoked and recorded, never that the request was used for the first
time. An incomplete revocation does not use up the nonce, so the same request can be sent again until its date is
no longer accepted.

Because records come before the nonce, a captured request can be re-posted while it is fresh (until five
minutes after its `created`, by default) with another copy of the id, which records that copy's scopes before
the answer is false, or sent to another verifier that trusts the chain, which records it too.
Every recorded scope still comes from a proof verified on a chain that verifier trusts, or
would but for a proof's own expiry, and on which the signer may revoke, so a replay can only
widen a revocation the signer could have made, and it grants nothing. This is accepted for
6.0.0; binding the request to the copy is not planned (#161, closed as won't fix).

The store key is `RevocationScope.KeyFor(id)`, a SHA-256 over the RFC 8785 form of the id
and the scope's text, so no bare id is ever a key and collation cannot merge records.
Stores implement `UpsertAsync`, a batched `GetAsync(keys)` and `DeleteAsync(key)`.
`RevocationService` refuses a returned record whose key it did not request or whose stored
id and scope disagree with its key, so a store that drops or rewrites the scope fails
verification closed instead of widening a revocation.

It reads each record back after writing it, and the write counts only if the store returns that id and
scope with a record that lasts as long (#195). A record under the key need not be the one just written: the
write may have been lost over a lapsed one, or a concurrent write that lapses earlier may have replaced it. One
that comes after the read-back is not noticed. A permanent write needs a permanent record back. For a dated
one, a second of rounding is allowed, since many stores keep fewer digits than `DateTime`. Whether a record covers a capability is decided without that
allowance: it has to last until the capability's `expires` exactly. A capability whose `expires` is missing or
cannot be read (#185) counts as one that never expires, so only a record without a date covers it.

A comparison of `DateTime` values ignores their `Kind`, so the service converts the date of a record to UTC
before it stores it, and compares the date of a returned one in UTC. Local time is converted, and a
date without a kind is UTC. A store is therefore always given UTC. `GetRevocationAsync` returns the record as the
store returned it.

A signed revocation that finds a record which lasts writes nothing, so that the first record stays. A
verifier that takes revocations therefore has to read the latest state and not a replica.

Checking a capability never deletes a revocation record (#195). A record past its `ExpiresAt` is
ignored, and removing it is up to the store. Until 7.0.0 a check deleted it by key after reading it, so a
revocation that replaced the record in between was deleted too, after its signer was told
`true`. A store therefore removes lapsed records in one step that looks at the record it removes:
the in-memory store does so on one write in 100, and the demo's SQLite store with a single `DELETE`
from a background service. The library no longer calls `DeleteAsync`; it stays in the interface for
the application. Verification only reads, so it also works on a read-only replica.

Revocation is looked up after a
link's proof verifies, once per chain, where the JS stack runs `inspectCapabilityChain`;
the standalone proof path evaluates each leaf proof as its own candidate (link first, then
its ancestry), reaches every ancestor through the nested embedded parents, and verifies
each ancestor's delegation proof as a chain link before trusting its delegator, failing
that candidate closed when an embedded parent has no proof that fits its route and
verifies: the presented ancestry is otherwise unauthenticated, and a revoked delegator
could re-sign a child around a copy of its capability with the proof stripped or its
verification method swapped. Candidate isolation is recursive: each ancestor proof is
walked as its own route with its own lookups, a route that fails is discarded with
everything it collected, and an ancestor fits through any of its proofs that reaches the
root, so a failing candidate never vetoes a valid one at any level, up to the work bound:
the chain walk tries at most 16 chains, this path keeps at most 16 ancestor routes per
level, and past either bound verification fails closed. The same independence holds
through revocation: a co-signed ancestor yields one route per co-signer, each route is
checked against its own links only, and the first unrevoked route is accepted, as the
chain walk accepts the first unrevoked chain.

When no candidate is accepted, both paths report a revocation first, then a fault, then the last failure
(#179): a failed key lookup never hides a revocation that another candidate established, and a broken proof
never hides that a retry may succeed. A key lookup that fails is not remembered, so another chain through the
same link asks again. The standalone proof check stops after 16 key lookups that raise
`OperationCanceledException`, as an `HttpClient` timeout does. A chain beyond a limit is never tried, so a
revocation found before it is reported even if that chain would verify; only a standalone check that kept 16
of an ancestor's routes, all revoked, reports `InvalidDelegation`. This covers key lookups: a root resolver
or a revocation store that throws can still refuse the call.

Root resolvers return null for unknown ids rather than throwing, because
revocation looks up the revoked id and a fault fails the revocation closed.

## Concurrency and limits

Core holds no private keys. Shared stores/signers/resolvers supplied by consumers
must be safe for their application concurrency. In-memory implementations use
concurrent storage. Chain traversal is bounded (maximum length 10). Canonicalization work is bounded per
capability and per document (`CanonicalizationBudget`); hosts still need a body limit and a rate limit. HTTP-signature
invocation transport is not planned (#119, closed as won't fix); WASM integration and a
negotiated modern cryptosuite profile remain separate work; the current interop harness
tests Ed25519 delegation and DI invocation, not every feature of every peer.
