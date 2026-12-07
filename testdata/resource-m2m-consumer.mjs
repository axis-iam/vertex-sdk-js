import 'reflect-metadata'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { spawnSync } from 'node:child_process'
import express from 'express'
import { ClientCredentialsTokenClient, AccessTokenVerifier, machineFromVerifiedJwt } from '@axis-iam/vertex/server'
import { iamAuth, requireMachineScope, requireUser } from '@axis-iam/vertex-express'
import { IamModule, RequireMachineScope, RequirePerm } from '@axis-iam/vertex-nestjs'
import { permKey } from '@axis-iam/vertex'
import { Controller, Get, Module } from '@nestjs/common'
import { NestFactory } from '@nestjs/core'

const fixture = JSON.parse(readFileSync(process.env.RESOURCE_M2M_FIXTURE))
const credentials = fixture.primary.caller
const config = { endpoint: fixture.issuer, issuer: fixture.issuer, resourceAudience: fixture.primary.app.resourceAudience,
  acceptedTokenFormats: ['JWT', 'OPAQUE'], introspection: { endpoint: fixture.issuer + '/oauth2/introspect',
    clientId: fixture.primary.resource.client.clientId, clientSecret: fixture.primary.resource.clientSecret },
  clientId: fixture.primary.resource.client.clientId, clientSecret: fixture.primary.resource.clientSecret, allowMachineTokens: true }
let permissionCalls = 0
const originalFetch = globalThis.fetch
globalThis.fetch = (...args) => {
  const address = args[0] instanceof Request ? args[0].url : String(args[0])
  if (address.includes('/permissions')) permissionCalls++
  return originalFetch(...args)
}
const caller = new ClientCredentialsTokenClient({ issuer: fixture.issuer, clientId: credentials.client.clientId,
  clientSecret: credentials.clientSecret, scopes: ['orders:read'] })
function control(operation, ...args) {
  const result = spawnSync(fixture.controlPython, [fixture.controlScript, 'control', operation, ...args], { stdio: 'pipe' })
  assert.equal(result.status, 0, 'Owned runtime control failed')
}
control('JWT')
control('JWT', '--group', 'other')
let token = await caller.requestToken()
const otherCaller = new ClientCredentialsTokenClient({ issuer: fixture.issuer, clientId: fixture.other.caller.client.clientId,
  clientSecret: fixture.other.caller.clientSecret, scopes: ['orders:read'] })
let other = await otherCaller.requestToken()
const verifier = new AccessTokenVerifier(config)
const payload = await verifier.verify(token.accessToken)
assert.equal(payload.exp - payload.iat, 300)
assert.equal(payload.token_use, 'machine')
assert.equal(machineFromVerifiedJwt(payload).clientId, credentials.client.clientId)
await assert.rejects(new AccessTokenVerifier({ ...config, allowMachineTokens: false }).verify(token.accessToken))
await assert.rejects(verifier.verify(other.accessToken))
assert.equal(JSON.stringify(token).includes(token.accessToken), false)
const require = createRequire(import.meta.url)
assert.equal(typeof require('@axis-iam/vertex/server').ClientCredentialsTokenClient, 'function')

async function requests(origin) {
  for (const format of ['JWT', 'OPAQUE', 'JWT']) {
  control(format)
  control(format, '--group', 'other')
  token = await caller.requestToken()
  other = await otherCaller.requestToken()
  assert.equal(token.accessToken.startsWith('av_at_v1_'), format === 'OPAQUE')
  const cases = [['/read', token.accessToken, 200], ['/write', token.accessToken, 403], ['/user', token.accessToken, 403],
    ['/read', '', 401], ['/read', 'invalid', 401], ['/read', other.accessToken, 401], ['/read', '', 401], ['/read', token.accessToken, 200]]
  for (const [path, bearer, status] of cases) {
    const response = await fetch(origin + path, { headers: bearer ? { Authorization: `Bearer ${bearer}` } : {} })
    assert.equal(response.status, status, `${path}: expected ${status}`)
  }
  if (format === 'OPAQUE') {
    const send = bearer => fetch(origin + '/read', { headers: { Authorization: `Bearer ${bearer}` } })
    assert.equal((await send('av_at_v1_' + 'a'.repeat(43))).status, 401)
    control('unlicense', '--client', 'resource')
    assert.equal((await send(token.accessToken)).status, 503)
    control('license', '--client', 'resource')
    assert.equal((await send(token.accessToken)).status, 200)
    const revoked = await fetch(fixture.issuer + '/oauth2/revoke', { method: 'POST',
      headers: { Authorization: 'Basic ' + Buffer.from(credentials.client.clientId + ':' + credentials.clientSecret).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: token.accessToken }) })
    assert.equal(revoked.status, 200)
    assert.equal((await send(token.accessToken)).status, 401)
    token = await caller.requestToken()
    assert.equal((await send(token.accessToken)).status, 200)
    control('expire')
    assert.equal((await send(token.accessToken)).status, 401)
    token = await caller.requestToken()
    control('disable')
    assert.equal((await send(token.accessToken)).status, 401)
    control('enable')
    assert.equal((await send(token.accessToken)).status, 401)
  }
  }
}
const app = express()
app.use(iamAuth(config))
app.get('/read', requireMachineScope('orders:read'), (request, response) => {
  assert.equal(request.user, undefined)
  assert.equal(request.machine.clientId, credentials.client.clientId)
  response.json({ allowed: true })
})
app.get('/write', requireMachineScope('orders:write'), (request, response) => response.json({ allowed: true }))
app.get('/user', requireUser(), (request, response) => response.json({ allowed: true }))
const server = app.listen(0, 'localhost')
await new Promise(resolve => server.once('listening', resolve))
try { await requests(`http://localhost:${server.address().port}`) }
finally { await new Promise(resolve => server.close(resolve)) }

class ResourceController { read() { return { allowed: true } } write() { return {} } user() { return {} } }
Controller()(ResourceController)
for (const [method, scope] of [['read', 'orders:read'], ['write', 'orders:write']]) {
  const descriptor = Object.getOwnPropertyDescriptor(ResourceController.prototype, method)
  Get(method)(ResourceController.prototype, method, descriptor)
  RequireMachineScope(scope)(ResourceController.prototype, method, descriptor)
}
const descriptor = Object.getOwnPropertyDescriptor(ResourceController.prototype, 'user')
Get('user')(ResourceController.prototype, 'user', descriptor)
RequirePerm(permKey('orders', 'read'))(ResourceController.prototype, 'user', descriptor)
class ResourceModule {}
Module({ imports: [IamModule.forRoot(config)], controllers: [ResourceController] })(ResourceModule)
const nest = await NestFactory.create(ResourceModule, { logger: false })
try { await nest.listen(0, 'localhost'); await requests(await nest.getUrl()) }
finally { await nest.close() }
const unavailable = express()
unavailable.use(iamAuth({ ...config, endpoint: 'http://localhost:1', introspection: { ...config.introspection, endpoint: 'http://localhost:1/oauth2/introspect' } }))
unavailable.get('/read', (request, response) => response.json({ allowed: true }))
const outage = unavailable.listen(0, 'localhost')
await new Promise(resolve => outage.once('listening', resolve))
try { assert.equal((await fetch(`http://localhost:${outage.address().port}/read`, { headers: { Authorization: `Bearer ${token.accessToken}` } })).status, 503) }
finally { await new Promise(resolve => outage.close(resolve)) }
assert.equal(permissionCalls, 0, 'Machine authorization must not call user permission resolver')
console.log('Actual packaged Express/Nest JWT/Opaque/JWT and strict state requests PASS; tokens redacted')
