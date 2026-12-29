/*!
 * invoke-verify.mjs <securedDocFile> <rootFile> [expectedAction] [expectedTarget]
 *
 * Loads a secured application document (carrying a `capabilityInvocation` proof)
 * plus the root capability it ultimately authorizes, and verifies the
 * invocation using the REAL @digitalbazaar/zcap v9 reference library.
 * `../README.md` describes the answers and exit codes.
 *
 * The root id used as `expectedRootCapability` is taken from the root file's
 * `id`. `expectedAction` defaults to "read" and `expectedTarget` defaults to
 * "https://example.com/api/items" (the interop defaults) if not supplied.
 *
 * Examples:
 *   # root invocation
 *   node invoke-verify.mjs ../vectors/js-invocation-root.json \
 *     ../vectors/js-invocation-root-zcap.json read https://example.com/api/items
 *
 *   # delegated invocation
 *   node invoke-verify.mjs ../vectors/js-invocation-delegated.json \
 *     ../vectors/js-invocation-delegated-root.json
 */
import {readFileSync} from 'node:fs';

import {runVerifier, verifyInvocation} from './lib.mjs';

const DEFAULT_ACTION = 'read';
const DEFAULT_TARGET = 'https://example.com/api/items';

function loadJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

const [, , securedDocFile, rootFile, actionArg, targetArg] = process.argv;
if(!securedDocFile || !rootFile) {
  console.error(
    'Usage: node invoke-verify.mjs <securedDocFile> <rootFile> ' +
    '[expectedAction] [expectedTarget]');
  process.exit(2);
}

await runVerifier(() => {
  const root = loadJson(rootFile);
  return verifyInvocation({
    securedDocument: loadJson(securedDocFile),
    expectedAction: actionArg || DEFAULT_ACTION,
    expectedTarget: targetArg || DEFAULT_TARGET,
    // the chain's root MUST match this id; the documentLoader serves it by id
    expectedRootCapability: root.id,
    root
  });
});
