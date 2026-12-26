// The panva/jose adapter: jwtVerify with a local JWK set and an algorithm allow-list.
//
// It only calls the public API. One request per line on stdin, one {id, outcome, detail} per line
// on stdout (see attacks/matrix.py). A JOSEError is "reject" and any other exception is "crash".
//
//   node adapters/node/jose_adapter.mjs [--info]

import { readFileSync } from 'node:fs'
import { createInterface } from 'node:readline'

import { createLocalJWKSet, errors, jwtVerify } from 'jose'

const ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ES256']

async function check(request) {
  const keys = createLocalJWKSet(request.jwks)
  if (request.op === 'load_jwks') return
  await jwtVerify(request.token, keys, {
    algorithms: request.algorithms,
    issuer: request.issuer,
    audience: request.audience,
    requiredClaims: ['exp'],
  })
}

async function answer(request) {
  try {
    await check(request)
    return { id: request.id, outcome: 'accept', detail: '' }
  } catch (error) {
    const outcome = error instanceof errors.JOSEError ? 'reject' : 'crash'
    return { id: request.id, outcome, detail: `${error?.name}: ${error?.message}` }
  }
}

if (process.argv[2] === '--info') {
  // Without ML-DSA in the runtime, every answer would be about Node and not about the library.
  try {
    await crypto.subtle.generateKey('ML-DSA-44', false, ['sign', 'verify'])
  } catch (error) {
    console.error(`Node ${process.version} has no ML-DSA (${error.name}); set NODE to a newer one`)
    process.exit(2)
  }
  const manifest = new URL('./node_modules/jose/package.json', import.meta.url)
  console.log(
    JSON.stringify({
      library: 'panva/jose',
      version: JSON.parse(readFileSync(manifest, 'utf8')).version,
      runtime: `Node ${process.version}, OpenSSL ${process.versions.openssl}`,
      algorithms: ALGORITHMS,
    }),
  )
} else {
  for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    console.log(JSON.stringify(await answer(JSON.parse(line))))
  }
}
