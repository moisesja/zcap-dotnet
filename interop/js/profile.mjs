// #149: independently signed target-policy matrix in both directions and caveat negatives.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import jsigs from 'jsonld-signatures';
import {CapabilityDelegation, createRootCapability} from '@digitalbazaar/zcap';
import {Ed25519Signature2020} from '@digitalbazaar/ed25519-signature-2020';
import {didKeyFromSeed, makeDocumentLoader, signInvocation, verifyInvocation, verifyDelegation,
  ZCAP_CONTEXT_URL, ED25519_2020_CONTEXT_URL} from './lib.mjs';
const dll = process.argv[2];
const directory = mkdtempSync(join(tmpdir(), 'zcap-profile-'));
const path = name => join(directory, name + '.json');
const read = name => JSON.parse(readFileSync(path(name), 'utf8'));
const write = (name, value) => writeFileSync(path(name), JSON.stringify(value));
let assertions = 0;
function check(actual, expected, label) {
  assert.equal(actual, expected, label);
  assertions++;
}
function dotnet(...args) {
  const result = spawnSync('dotnet', [dll, ...args], {encoding: 'utf8', timeout: 30000});
  if(result.error || result.signal || ![0, 1].includes(result.status))
    throw result.error ?? new Error(result.stderr || `CLI failed: ${result.signal}`);
  return result;
}
// The answer of each verifier: 'PASS' or the reason for the refusal. Every negative check compares the reason,
// because a crash or another check refuses the document too.
function dotnetAnswer(...args) {
  const {status, stdout} = dotnet(...args);
  return status === 0 ? 'PASS' : /^FAIL\n(\w+):/.exec(stdout)?.[1] ?? stdout;
}
async function jsAnswer(verification) {
  const {verified, error} = await verification;
  return verified ? 'PASS' : (error.errors ?? [error]).map(e => e.message).join('; ');
}
const owner = await didKeyFromSeed(new Uint8Array(32).fill(1));
const holder = await didKeyFromSeed(new Uint8Array(32).fill(2));
const cases = [
  ['', '', true], ['', '/child', true], ['', '?day=tuesday', true],
  ['?day=tuesday', '&hour=12', true], ['', 'child', false], ['', '&hour=12', false],
  ['?day=tuesday', '?hour=12', false], ['?day=tuesday', '/child', false]
];
try {
  for(const [baseSuffix, suffix, allowed] of cases) {
    const base = 'https://example.com/profile' + baseSuffix;
    const target = base + suffix;
    assert.equal(dotnet('gen-profile', directory, base, target).status, 0);
    const dotnetRoot = read('root');
    for(const mode of [false, true]) {
      const accepted = suffix === '' || (mode && allowed);
      check(await jsAnswer(verifyDelegation({delegated: read('delegated'), root: dotnetRoot,
        allowTargetAttenuation: mode})), accepted ? 'PASS' : 'The "invocationTarget" in a delegated capability must ' +
          (mode ? 'not be less restrictive than its parent.' : 'be equivalent to its parent.'),
      `.NET → JS delegation ${target}, ${mode}`);
      for(const kind of ['root', 'delegated']) {
        check(await jsAnswer(verifyInvocation({securedDocument: read(kind + '-invocation'), root: dotnetRoot,
          expectedAction: 'read', expectedTarget: target, expectedRootCapability: dotnetRoot.id,
          allowTargetAttenuation: mode})),
        accepted ? 'PASS' : `Invocation target (${target}) does not match capability target (${base}).`,
        `.NET → JS ${kind} invocation ${target}, ${mode}`);
      }
    }
    const root = createRootCapability({controller: owner.did, invocationTarget: base});
    const loader = makeDocumentLoader({roots: [root]});
    async function delegate(invocationTarget) {
      return jsigs.sign({'@context': [ZCAP_CONTEXT_URL, ED25519_2020_CONTEXT_URL],
        id: 'urn:uuid:' + randomUUID(), controller: holder.did, invocationTarget,
        allowedAction: ['read'], expires: new Date(Date.now() + 86400000).toISOString(), parentCapability: root.id}, {
        suite: new Ed25519Signature2020({key: owner.key}),
        purpose: new CapabilityDelegation({parentCapability: root.id}), documentLoader: loader});
    }
    const delegated = await delegate(base);
    write('root', root); write('delegated', await delegate(target));
    for(const kind of ['root', 'delegated']) {
      write(kind + '-invocation', await signInvocation({
        applicationDocument: {'@context': [ZCAP_CONTEXT_URL, ED25519_2020_CONTEXT_URL],
          id: 'urn:uuid:' + randomUUID(), type: 'https://example.com/Request'},
        capability: kind === 'root' ? root.id : delegated, capabilityAction: 'read', invocationTarget: target,
        key: kind === 'root' ? owner.key : holder.key, roots: [root]}));
    }
    for(const mode of [false, true]) {
      const accepted = suffix === '' || (mode && allowed);
      check(dotnetAnswer('verify', path('delegated'), path('root'), String(mode)),
        accepted ? 'PASS' : 'AttenuationViolation', `JS → .NET delegation ${target}, ${mode}`);
      for(const kind of ['root', 'delegated'])
        check(dotnetAnswer('verify-invocation', path(kind + '-invocation'), path('root'), 'read', target, String(mode)),
          accepted ? 'PASS' : 'InvalidTarget', `JS → .NET ${kind} invocation ${target}, ${mode}`);
    }
    // Distinguish JSON-LD safe-mode failures from validly signed but unenforced restrictions.
    if(suffix === '' && baseSuffix === '') {
      const sign = unsigned => jsigs.sign(unsigned, {
        suite: new Ed25519Signature2020({key: owner.key}),
        purpose: new CapabilityDelegation({parentCapability: root.id}), documentLoader: loader});
      for(const [caveat, code, field, value] of [
        [[{type: 'UsageCount', maxUses: 1000000}], 'invalid property', 'property', 'maxUses'],
        [[{type: 'ValidWhileTrue', uri: 'https://holder.example/always-valid'}], 'relative @type reference', 'type', 'ValidWhileTrue'],
        [[{type: 'Expiration', expires: '2099-01-01T00:00:00Z'}], 'relative @type reference', 'type', 'Expiration']
      ]) {
        const received = {...delegated, caveat};
        write('legacy', received);
        check(dotnetAnswer('verify', path('legacy'), path('root')), 'MalformedCapability', '.NET caveat rejection');
        const unsigned = {...received}; delete unsigned.proof;
        await assert.rejects(() => sign(unsigned), error => {
          assert.equal(error.name, 'jsonld.ValidationError');
          assert.equal(error.details.event.code, code);
          assert.equal(error.details.event.details[field], value);
          return true;
        });
        assertions++;
      }
      for(const key of ['caveat', 'https://w3id.org/security#caveat']) {
        for(const caveat of [null, [], {}, [{type: 'Unknown', value: 1}]]) {
          write('legacy', {...delegated, [key]: caveat});
          check(dotnetAnswer('verify', path('legacy'), path('root')), 'MalformedCapability', `.NET forbidden ${key} shape`);
        }
        // This node is valid JSON-LD. JS signs and verifies it without enforcing its meaning;
        // .NET must refuse the capability even though its signature is authentic.
        const unsigned = {...delegated, [key]: [{id: 'urn:restriction:usage-limit-1'}]};
        delete unsigned.proof;
        const signed = await sign(unsigned);
        check(await jsAnswer(verifyDelegation({delegated: signed, root})), 'PASS', `JS signed ${key} node`);
        write('legacy', signed);
        check(dotnetAnswer('verify', path('legacy'), path('root')), 'MalformedCapability', `.NET signed ${key} rejection`);
        signed[key][0].id = 'urn:restriction:altered';
        check(await jsAnswer(verifyDelegation({delegated: signed, root})), 'Invalid signature.',
          'post-signature restriction tamper rejected');
      }
      const nested = {...delegated, '@nest': {caveat: [{id: 'urn:restriction:usage-limit-1'}]}};
      delete nested.proof;
      const signedNested = await sign(nested);
      check(await jsAnswer(verifyDelegation({delegated: signedNested, root})), 'PASS', 'JS signed @nest restriction');
      write('legacy', signedNested);
      check(dotnetAnswer('verify', path('legacy'), path('root')), 'MalformedCapability', '.NET signed @nest restriction rejection');
    }
  }
  console.log(`ALL ${assertions} PROFILE CHECKS PASSED — target policies and caveat rejection.`);
} finally {
  rmSync(directory, {recursive: true, force: true});
}
