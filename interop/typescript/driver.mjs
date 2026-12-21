import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const group = 'group:admin/finance'
const base64 = bytes => Buffer.from(bytes).toString('base64')
let stage = 'input'

function binary(text) {
  const bytes = Buffer.from(text, 'base64')
  assert.equal(base64(bytes), text)
  return new Uint8Array(bytes)
}

async function verifyHeader(keysmith, header, options, bearer, node) {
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
  stage = 'initialization'
  const keysmith = await import('@filoz/keysmith')
  const { hashTypedData, hexToBytes } = await import('viem')
  const { privateKeyToAccount } = await import('viem/accounts')
  assert.equal(process.versions.unicode, '17.0')
  assert.equal(Object.keys(keysmith).length, 56)
  stage = 'fixtures'
  const path = new URL('../../testdata/claims-vectors.json', import.meta.url)
  const { keys, groupKeyId, chainId, now, rootExpires } = JSON.parse(readFileSync(path, 'utf8'))
  const owner = privateKeyToAccount(keys.owner.privateKey)
  const a = privateKeyToAccount(keys.A.privateKey)
  const b = privateKeyToAccount(keys.B.privateKey)
  const ref = { owner: owner.address, groupKeyId }
  const lifetime = { now, expiresIn: 120 }

  stage = 'dispatch'
  switch (input.op) {
    case 'derive': {
      stage = 'derive'
      assert.equal(typeof input.password, 'string')
      const { commitment } = await keysmith.deriveGroupKey(owner, ref, { password: input.password })
      return { commitment }
    }
    case 'owner-write': {
      stage = 'owner.write'
      const ref = { owner: owner.address, groupKeyId: keysmith.newGroupKeyId() }
      const { groupKey, descriptor, commitment } = await keysmith.deriveGroupKey(owner, ref, {
        password: input.password || undefined,
      })
      const labels = keysmith.pieceMetadata(ref, { salt: keysmith.newSalt(), group: input.group || undefined })
      const key = keysmith.keyForEnvelope(groupKey, labels, descriptor)
      return { metadata: keysmith.dataSetMetadata(ref, commitment), labels, key: base64(key) }
    }
    case 'owner-read': {
      stage = 'owner.read'
      const { groupKeyId } = keysmith.readPieceMetadata(input.labels)
      const ref = { owner: owner.address, groupKeyId }
      const options = { password: input.password || undefined }
      if (keysmith.groupKeyIdOf(input.metadata) === groupKeyId) {
        options.commitment = input.metadata[keysmith.COMMITMENT_KEY]
        assert.equal(typeof options.commitment, 'string')
      }
      try {
        const { groupKey, descriptor } = await keysmith.deriveGroupKey(owner, ref, options)
        return { key: base64(keysmith.keyForEnvelope(groupKey, input.labels, descriptor)) }
      } catch (err) {
        if (err instanceof keysmith.KeysmithError) return { code: err.code }
        throw err
      }
    }
    case 'typed':
      stage = 'typed'
      return { digest: base64(hexToBytes(hashTypedData(input.typed))) }
    case 'grant': {
      stage = 'grant'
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
      stage = 'issue.root'
      const pieceCid = binary(input.cid)
      const { groupKey } = await keysmith.deriveGroupKey(owner, ref)
      const root = await keysmith.rootClaim(owner, {
        ...ref, groupKey, chainId: BigInt(chainId), expires: rootExpires, now,
        node: group, bearer: a.address, maxDepth: 1,
      })
      stage = 'issue.delegation'
      const node = keysmith.pieceNode(input.labels)
      const child = await keysmith.delegateClaim(a, root.chain, {
        parentKey: root.nodeKey, node, bearer: b.address, maxDepth: 0,
        piece: input.labels, pieceCid, now,
      })
      stage = 'issue.grant'
      const grant = await keysmith.wrapTo(
        keysmith.publicKeyOf(keys.B.privateKey), child.nodeKey, keysmith.grantDescriptor(ref, node)
      )
      // Go maps cannot directly represent these two kinds of keys.
      grant.note = [new Map([[[1, 2], 'array'], [new Map([['k', 3]]), 'map']])]
      const encodedGrant = base64(keysmith.encodeGrant(grant))
      stage = 'issue.delivery'
      const delivery = base64(keysmith.encodeDelivery(child.chain, grant))
      stage = 'issue.piece'
      const pieceHeader = await keysmith.authorizationHeader(b, child.chain, { ...lifetime, pieceCid })
      stage = 'issue.scope'
      const scopeHeader = await keysmith.scopeAuthorizationHeader(a, root.chain, lifetime)
      return { delivery, grant: encodedGrant, pieceHeader, scopeHeader }
    }
    case 'inspect': {
      stage = 'inspect.delivery'
      const info = await keysmith.inspectDelivery(b.address, binary(input.delivery), { now })
      assert.deepEqual(info.uncheckedLinks, [1])
      assert.equal(info.owner, owner.address)
      assert.equal(info.expired, false)
      stage = 'inspect.piece'
      const pieceCid = binary(input.cid)
      return { pieceHeader: await keysmith.authorizationHeader(b, info.chain, { ...lifetime, pieceCid }) }
    }
    case 'open': {
      stage = 'open.piece'
      const piece = input.labels
      const options = { now, chainId: BigInt(chainId), piece, pieceCid: binary(input.cid) }
      await verifyHeader(keysmith, input.pieceHeader, options, b.address, keysmith.pieceNode(piece))
      stage = 'open.scope'
      await verifyHeader(keysmith, input.scopeHeader, options, a.address, group)
      stage = 'open.delivery'
      const opened = await keysmith.openDelivery(keys.B.privateKey, binary(input.delivery), { now, piece })
      assert.equal(opened.expired, false)
      assert.equal(opened.claim.owner, ref.owner)
      assert.equal(opened.claim.groupKeyId, groupKeyId)
      assert.equal(opened.claim.chainId, options.chainId)
      assert.equal(base64(keysmith.encodeDelivery(opened.chain, opened.grant)), input.delivery)
      stage = 'open.grant'
      const grant = keysmith.decodeGrant(binary(input.grant))
      assert.equal(base64(keysmith.encodeGrant(grant)), input.grant)
      const unwrapped = await keysmith.unwrapWith(keys.B.privateKey, grant)
      stage = 'open.key'
      const key = keysmith.keyForEnvelope(opened.key, piece, opened.grant)
      assert.deepEqual(unwrapped, key)
      return { key: base64(key) }
    }
    default:
      throw new Error('Unknown operation')
  }
}

try {
  const result = await run(JSON.parse(readFileSync(0, 'utf8')))
  stage = 'output'
  process.stdout.write(JSON.stringify(result) + '\n')
} catch {
  process.stderr.write(`Keysmith interoperability check failed at ${stage}\n`)
  process.exitCode = 1
}
