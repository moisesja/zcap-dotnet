/*!
 * verify.mjs <delegatedFile> <rootFile>
 *
 * Loads a delegated capability + its root capability from JSON files and
 * verifies the *capability delegation* proof using the REAL @digitalbazaar/zcap
 * v9 reference library. `../README.md` describes the answers and exit codes.
 *
 * The delegated capability is verified purely from its JSON + did:key
 * resolution; the root is registered in the documentLoader by its `id`.
 *
 * Example:
 *   node verify.mjs ../vectors/js-delegated.json ../vectors/js-root.json
 */
import {readFileSync} from 'node:fs';

import {runVerifier, verifyDelegation} from './lib.mjs';

function loadJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

const [, , delegatedFile, rootFile] = process.argv;
if(!delegatedFile || !rootFile) {
  console.error('Usage: node verify.mjs <delegatedFile> <rootFile>');
  process.exit(2);
}

await runVerifier(() => verifyDelegation({
  delegated: loadJson(delegatedFile),
  root: loadJson(rootFile)
}));
