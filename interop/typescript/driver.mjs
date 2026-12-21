import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import * as keysmith from '@filoz/keysmith'
import { hashTypedData, hexToBytes } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'

const group = 'group:admin/finance'
const base64 = bytes => Buffer.from(bytes).toString('base64')

function binary(text) {
  const bytes = Buffer.from(text, 'base64')
  assert.equal(base64(bytes), text)
  return new Uint8Array(bytes)
}

async function verifyHeader(header, options, bearer, node) {
  const prefix = 'FOC-Grant '
  assert(header.startsWith(prefix))
  const raw = Buffer.from(header.slice(prefix.length), 'base64url')
  assert.equal(prefix + raw.toString('base64url'), header)
  const { chain, request } = keysmith.decodePresentation(raw)
  assert(raw.equals(keysmith.encodePresentation(chain, request)))
  assert.equal(request.pieceCid === undefined, node === group)
  const claim = await keysmith.verifyPresentation(raw, options)
  assert.equal(claim.bearer, bearer)
  assert.equal(claim.node, node)
}

async function run(input) {
  assert.equal(process.versions.unicode, '17.0')
  assert.equal(Object.keys(keysmith).length, 56)
  const path = new URL('../../testdata/claims-vectors.json', import.meta.url)
  const { keys, groupKeyId, chainId, now, rootExpires } = JSON.parse(readFileSync(path, 'utf8'))
  const owner = privateKeyToAccount(keys.owner.privateKey)
  const a = privateKeyToAccount(keys.A.privateKey)
  const b = privateKeyToAccount(keys.B.privateKey)
  const ref = { owner: owner.address, groupKeyId }
  const lifetime = { now, expiresIn: 120 }

  switch (input.op) {
    case 'derive': {
      assert.equal(typeof input.password, 'string')
      const { commitment } = await keysmith.deriveGroupKey(owner, ref, { password: input.password })
      return { commitment }
    }
    case 'typed':
      return { digest: base64(hexToBytes(hashTypedData(input.typed))) }
    case 'grant': {
      const bytes = binary(input.grant)
      try {
        const grant = keysmith.decodeGrant(bytes)
        return { accepted: true, grant: base64(keysmith.encodeGrant(grant)) }
      } catch (err) {
        if (err instanceof keysmith.KeysmithError) return { accepted: false }
        throw err
      }
    }
    case 'issue': {
      const pieceCid = binary(input.cid)
      const { groupKey } = await keysmith.deriveGroupKey(owner, ref)
      const root = await keysmith.rootClaim(owner, {
        ...ref, groupKey, chainId: BigInt(chainId), expires: rootExpires, now,
        node: group, bearer: a.address, maxDepth: 1,
      })
      const node = keysmith.pieceNode(input.labels)
      const child = await keysmith.delegateClaim(a, root.chain, {
        parentKey: root.nodeKey, node, bearer: b.address, maxDepth: 0,
        piece: input.labels, pieceCid, now,
      })
      const grant = await keysmith.wrapTo(
        keysmith.publicKeyOf(keys.B.privateKey), child.nodeKey, keysmith.grantDescriptor(ref, node)
      )
      return {
        delivery: base64(keysmith.encodeDelivery(child.chain, grant)),
        grant: base64(keysmith.encodeGrant(grant)),
        pieceHeader: await keysmith.authorizationHeader(b, child.chain, { ...lifetime, pieceCid }),
        scopeHeader: await keysmith.scopeAuthorizationHeader(a, root.chain, lifetime),
      }
    }
    case 'inspect': {
      const info = await keysmith.inspectDelivery(b.address, binary(input.delivery), { now })
      assert.deepEqual(info.uncheckedLinks, [1])
      assert.equal(info.owner, owner.address)
      assert.equal(info.expired, false)
      const pieceCid = binary(input.cid)
      return { pieceHeader: await keysmith.authorizationHeader(b, info.chain, { ...lifetime, pieceCid }) }
    }
    case 'open': {
      const piece = input.labels
      const options = { now, chainId: BigInt(chainId), piece, pieceCid: binary(input.cid) }
      await verifyHeader(input.pieceHeader, options, b.address, keysmith.pieceNode(piece))
      await verifyHeader(input.scopeHeader, options, a.address, group)
      const opened = await keysmith.openDelivery(keys.B.privateKey, binary(input.delivery), { now, piece })
      assert.equal(opened.expired, false)
      assert.equal(opened.claim.owner, ref.owner)
      assert.equal(opened.claim.groupKeyId, groupKeyId)
      assert.equal(opened.claim.chainId, options.chainId)
      assert.equal(base64(keysmith.encodeDelivery(opened.chain, opened.grant)), input.delivery)
      const grant = keysmith.decodeGrant(binary(input.grant))
      assert.equal(base64(keysmith.encodeGrant(grant)), input.grant)
      const key = keysmith.keyForEnvelope(opened.key, piece, opened.grant)
      assert.deepEqual(await keysmith.unwrapWith(keys.B.privateKey, grant), key)
      return { key: base64(key) }
    }
    default:
      throw new Error('Unknown operation')
  }
}

try {
  const result = await run(JSON.parse(readFileSync(0, 'utf8')))
  process.stdout.write(JSON.stringify(result) + '\n')
} catch {
  process.stderr.write('Keysmith interoperability check failed\n')
  process.exitCode = 1
}
