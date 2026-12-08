import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const work = join(root, 'build/dependency-security')
const runDirectory = join(work, `consumer-${Date.now()}-${process.pid}`)
const proxy = 'http://127.0.0.1:7897'
const environment = {
  ...process.env,
  HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy,
  NO_PROXY: 'localhost,127.0.0.1,::1', no_proxy: 'localhost,127.0.0.1,::1',
  NODE_OPTIONS: '--max-old-space-size=384',
}
const pnpmScript = process.env.DEPENDENCY_SECURITY_PNPM_SCRIPT
const packageDirectories = ['core', 'express', 'nestjs']
const packageNames = ['@axis-iam/vertex', '@axis-iam/vertex-express', '@axis-iam/vertex-nestjs']

function run(command, args, cwd, timeout = 120_000) {
  const result = spawnSync(command, args, { cwd, env: environment, encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024 })
  if (result.error || result.status !== 0) {
    throw new Error(`${command} ${args.join(' ')} failed (${result.status}): ${result.error?.message ?? ''}\n${result.stdout}\n${result.stderr}`)
  }
  return result.stdout
}

function digest(content) { return createHash('sha256').update(content).digest('hex') }

function assertMinimumVersion(version, minimum, name) {
  const installed = version.split('.').map(Number)
  const required = minimum.split('.').map(Number)
  assert.equal(installed.length, 3, `${name} release version`)
  assert.equal(installed.every(Number.isInteger), true, `${name} release version`)
  const difference = installed.map((part, index) => part - required[index]).find(part => part !== 0)
  assert.equal(difference === undefined || difference > 0, true, `${name}@${version} must be >=${minimum}`)
}

function inspectArchive(archive) {
  const files = run('tar', ['-tzf', archive], root).trim().split('\n').filter(name => !name.endsWith('/')).sort()
  const contents = {}
  for (const file of files) {
    assert.match(file, /^package\/(?:package\.json|README\.md|LICENSE(?:\.md)?|dist\/[A-Za-z0-9_./-]+)$/)
    assert.equal(file.includes('..'), false, `Invalid archive path ${file}`)
    const content = run('tar', ['-xOzf', archive, file], root)
    assert.equal(/["']workspace:[^"']*["']|\/home\/chaos\/|TASK-202\d|\.private-history\/|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(content), false, `Forbidden artifact content in ${file}`)
    contents[file] = digest(content)
    if (file === 'package/package.json') {
      const manifest = JSON.parse(content)
      assert.equal(manifest.private, undefined)
      for (const format of ['import', 'require']) {
        for (const entry of Object.values(manifest.exports)) {
          for (const kind of ['types', 'default']) {
            assert.equal(files.includes(`package/${entry[format][kind].slice(2)}`), true, `Missing ${format}/${kind} in ${manifest.name}`)
          }
        }
      }
      if (manifest.name === '@axis-iam/vertex') assert.deepEqual(Object.keys(manifest.dependencies).sort(), ['jose', 'lru-cache'])
      if (manifest.name === '@axis-iam/vertex-express') assert.equal(manifest.peerDependencies.express, '^4.0.0 || ^5.0.0')
      if (manifest.name === '@axis-iam/vertex-nestjs') {
        assert.equal(manifest.peerDependencies['@nestjs/common'], '^10.0.0 || ^11.0.0')
        assert.equal(manifest.peerDependencies['@nestjs/core'], '^10.0.0 || ^11.0.0')
      }
    }
  }
  return { sha256: digest(readFileSync(archive)), files: contents }
}

function sourceIdentity() {
  const files = run('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], root).split('\0').filter(Boolean).sort()
  assert.equal(files.some(file => file.startsWith('build/')), false)
  const hash = createHash('sha256')
  for (const file of files) hash.update(file).update('\0').update(readFileSync(join(root, file))).update('\0')
  return { head: run('git', ['rev-parse', 'HEAD'], root).trim(), sha256: hash.digest('hex'), fileCount: files.length }
}

async function verifyRuntime() {
  const { default: assert } = await import('node:assert/strict')
  const { createServer, request } = await import('node:http')
  const { deflateSync, gzipSync } = await import('node:zlib')
  const { createRequire } = await import('node:module')
  const { writeFileSync } = await import('node:fs')
  await import('reflect-metadata')
  const { default: express } = await import('express')
  const { exportJWK, generateKeyPair, SignJWT } = await import('jose')
  const { permKey } = await import('@axis-iam/vertex')
  const { AccessTokenVerifier } = await import('@axis-iam/vertex/server')
  const { iamAuth, requirePerm } = await import('@axis-iam/vertex-express')
  const { IamModule, Public, RequirePerm } = await import('@axis-iam/vertex-nestjs')
  const { Controller, Get, Module } = await import('@nestjs/common')
  const { NestFactory } = await import('@nestjs/core')
  const require = createRequire(import.meta.url)
  for (const [name, exported] of [
    ['@axis-iam/vertex', 'permKey'], ['@axis-iam/vertex/server', 'AccessTokenVerifier'],
    ['@axis-iam/vertex-express', 'iamAuth'], ['@axis-iam/vertex-nestjs', 'IamModule'],
  ]) assert.equal(typeof require(name)[exported], 'function', `${name} CJS export`)
  const keys = await generateKeyPair('ES256')
  const jwk = { ...await exportJWK(keys.publicKey), kid: 'dependency-security', alg: 'ES256', use: 'sig' }
  const permissionRequests = []
  const issuerServer = createServer(async (req, res) => {
    if (req.url === '/oauth2/jwks') {
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ keys: [jwk] }))
      return
    }
    if (req.url === '/open/v1/permissions:resolve' && req.method === 'POST') {
      let body = ''
      for await (const chunk of req) body += chunk
      const parsed = JSON.parse(body)
      assert.equal(req.headers.authorization, 'Basic ' + Buffer.from('security-consumer:fixture-only').toString('base64'))
      assert.deepEqual(parsed, { clientId: 'security-consumer', roles: ['reader'] })
      permissionRequests.push(parsed.roles)
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ permissions: ['posts:read'] }))
      return
    }
    res.writeHead(404).end()
  })
  const listen = server => new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`))
  })
  const close = server => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve())
    server.closeIdleConnections()
  })
  const issuer = await listen(issuerServer)
  const config = { endpoint: issuer, resourceAudience: 'api://dependency-security', clientId: 'security-consumer', clientSecret: 'fixture-only' }
  const token = await new SignJWT({ app_id: '019a9fff-1234-7000-8000-000000000001', roles: ['reader'], sid: 'fixture-session' })
    .setProtectedHeader({ alg: 'ES256', kid: jwk.kid }).setSubject('fixture-user').setIssuer(issuer)
    .setAudience(config.resourceAudience).setJti('fixture-jti').setIssuedAt().setExpirationTime('5m').sign(keys.privateKey)
  assert.equal((await new AccessTokenVerifier(config).verify(token)).sub, 'fixture-user')
  const observations = []
  async function send(origin, path, expected, bearer, body) {
    const headers = { 'Content-Type': 'application/json' }
    if (bearer) headers.Authorization = `Bearer ${bearer}`
    const response = await fetch(origin + path, { method: body === undefined ? 'GET' : 'POST', headers, body, signal: AbortSignal.timeout(4000) })
    assert.equal(response.status, expected, `${path} status`)
    const text = await response.text()
    assert.equal(text.includes(token), false, 'Token must not appear in response')
    observations.push({ path, status: response.status })
    return text
  }
  async function authorization(origin) {
    assert.equal(JSON.parse(await send(origin, '/read', 200, token)).allowed, true)
    await send(origin, '/read', 401)
    await send(origin, '/read', 401, 'invalid')
    await send(origin, '/write', 403, token)
    await send(origin, '/read', 200, token)
  }
  async function compressedTail(origin, encoding) {
    const json = Buffer.from('{"a":1}')
    const frame = encoding === 'deflate' ? deflateSync(json) : gzipSync(json)
    const first = Buffer.concat([frame, Buffer.from([0])])
    const tail = Buffer.alloc(1024, 0x58)
    await new Promise((resolve, reject) => {
      const client = request(origin + '/json', {
        method: 'POST', agent: false,
        headers: { 'Content-Type': 'application/json', 'Content-Encoding': encoding, 'Content-Length': first.length + tail.length },
      }, response => {
        const chunks = []
        response.on('data', chunk => chunks.push(chunk))
        response.on('error', reject)
        response.on('end', () => {
          try {
            assert.equal(response.statusCode, 200, `${encoding} frame status`)
            assert.equal(Buffer.concat(chunks).equals(json), true, `${encoding} parsed payload`)
            observations.push({ path: '/json', encoding, status: response.statusCode, delayedTailBytes: tail.length })
            resolve()
          } catch (error) { reject(error) }
        })
        client.end(tail)
      })
      client.on('error', reject)
      client.setTimeout(4000, () => client.destroy(new Error(`${encoding} request timeout`)))
      client.write(first)
    })
    await send(origin, '/json', 200, undefined, '{"a":1}')
  }
  const app = express()
  assert.throws(() => express.json({ limit: 'invalid-limit' }))
  app.use(express.json())
  app.post('/json', (req, res) => res.json(req.body))
  app.use(iamAuth(config))
  app.get('/read', requirePerm(permKey('posts', 'read')), (req, res) => {
    assert.equal(req.user.sub, 'fixture-user')
    res.json({ allowed: true })
  })
  app.get('/write', requirePerm(permKey('posts', 'write')), (req, res) => res.json({ allowed: true }))
  let expressServer
  let nest
  try {
    expressServer = createServer(app)
    const origin = await listen(expressServer)
    assert.equal(JSON.parse(await send(origin, '/json', 200, undefined, '{"a":1}')).a, 1)
    await send(origin, '/json', 400, undefined, '{invalid')
    await compressedTail(origin, 'deflate')
    await compressedTail(origin, 'gzip')
    await authorization(origin)
    class ResourceController {
      read() { return { allowed: true } }
      write() { return { allowed: true } }
      health() { return { healthy: true } }
    }
    Controller()(ResourceController)
    for (const [method, permission] of [['read', 'read'], ['write', 'write']]) {
      const descriptor = Object.getOwnPropertyDescriptor(ResourceController.prototype, method)
      Get(method)(ResourceController.prototype, method, descriptor)
      RequirePerm(permKey('posts', permission))(ResourceController.prototype, method, descriptor)
    }
    const health = Object.getOwnPropertyDescriptor(ResourceController.prototype, 'health')
    Get('health')(ResourceController.prototype, 'health', health)
    Public()(ResourceController.prototype, 'health', health)
    class ResourceModule {}
    Module({ imports: [IamModule.forRoot(config)], controllers: [ResourceController] })(ResourceModule)
    nest = await NestFactory.create(ResourceModule, { logger: false, abortOnError: false })
    await nest.listen(0, '127.0.0.1')
    await send(await nest.getUrl(), '/health', 200)
    await authorization(await nest.getUrl())
    assert.equal(permissionRequests.length, 2, 'Each native adapter must resolve verified user permissions')
    writeFileSync('runtime-result.json', JSON.stringify({ status: 'PASS', observations, permissionRequests: permissionRequests.length }, null, 2))
  } finally {
    if (nest) await nest.close()
    if (expressServer) await close(expressServer)
    await close(issuerServer)
  }
}

mkdirSync(runDirectory, { recursive: true })
const candidate = sourceIdentity()
const artifacts = {}
const archives = []
for (const directory of packageDirectories) {
  const args = ['pack', '--pack-destination', runDirectory]
  run(pnpmScript ? process.execPath : 'pnpm', pnpmScript ? [pnpmScript, ...args] : args, join(root, 'packages', directory))
  const manifest = JSON.parse(readFileSync(join(root, 'packages', directory, 'package.json'), 'utf8'))
  const name = `${manifest.name.replace('@', '').replace('/', '-')}-${manifest.version}.tgz`
  const archive = join(runDirectory, name)
  artifacts[name] = inspectArchive(archive)
  archives.push(archive)
}
for (const [directory, entry, names] of [
  ['core', 'server', ['jose', 'lru-cache']],
  ['express', 'index', ['@axis-iam/vertex', '@axis-iam/vertex/server']],
  ['nestjs', 'index', ['@nestjs/common', '@nestjs/core', '@axis-iam/vertex-express']],
]) {
  for (const extension of ['js', 'cjs']) {
    const bundle = readFileSync(join(root, 'packages', directory, `dist/${entry}.${extension}`), 'utf8')
    for (const name of names) assert.equal(bundle.includes(`"${name}"`) || bundle.includes(`'${name}'`), true, `${name} must remain external in ${directory}/${extension}`)
  }
}
const variants = [
  { name: 'express5-nest11', express: '5.2.1', nest: '11.2.12', overrides: {} },
  { name: 'express4-nest10', express: '4.22.3', nest: '10.4.22', overrides: {
    express: '4.22.3', 'body-parser': '1.20.9', multer: '2.5.0', 'proxy-addr': '2.0.8', qs: '6.16.2',
  } },
]
const results = []
for (const variant of variants) {
  const consumer = join(runDirectory, variant.name)
  mkdirSync(consumer)
  writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module', overrides: variant.overrides }))
  run('npm', ['install', '--save-exact', '--ignore-scripts', '--no-audit', '--no-fund', '--registry=https://registry.npmjs.org', ...archives,
    `express@${variant.express}`, `@nestjs/common@${variant.nest}`, `@nestjs/core@${variant.nest}`, `@nestjs/platform-express@${variant.nest}`,
    'reflect-metadata@0.2.2', 'rxjs@7.8.2', 'typescript@5.9.3', '@types/node@22', `@types/express@${variant.express.startsWith('4') ? '4' : '5'}`], consumer)
  for (const name of packageNames) {
    assert.equal(realpathSync(join(consumer, 'node_modules', name)).startsWith(consumer + '/node_modules/'), true, `${name} clean install`)
  }
  const tree = JSON.parse(run('npm', ['ls', '--all', '--json'], consumer))
  writeFileSync(join(consumer, 'dependency-tree.json'), JSON.stringify(tree, null, 2))
  const lock = JSON.parse(readFileSync(join(consumer, 'package-lock.json'), 'utf8'))
  const parserVersions = {}
  for (const [path, dependency] of Object.entries(lock.packages)) {
    if (!path) continue
    assert.equal(dependency.link, undefined, `Linked dependency ${path}`)
    if (path.includes('@axis-iam/')) assert.match(dependency.resolved, /\.tgz$/)
    for (const [name, minimum] of Object.entries({ 'proxy-addr': '2.0.8', qs: '6.16.1', multer: '2.5.0',
      'body-parser': dependency.version.startsWith('1.') ? '1.20.9' : '2.4.0' })) {
      if (path.endsWith(`node_modules/${name}`)) {
        assertMinimumVersion(dependency.version, minimum, name)
        parserVersions[path] = dependency.version
      }
    }
  }
  const types = `import { permKey } from '@axis-iam/vertex'\nimport { AccessTokenVerifier } from '@axis-iam/vertex/server'\nimport { iamAuth, requirePerm } from '@axis-iam/vertex-express'\nimport { IamModule, RequirePerm } from '@axis-iam/vertex-nestjs'\nconst config = { endpoint: 'http://127.0.0.1:1', resourceAudience: 'api://security', clientId: 'fixture', clientSecret: 'fixture-only' }\nconst permission = permKey('posts', 'read')\nnew AccessTokenVerifier(config)\niamAuth(config)\nrequirePerm(permission)\nIamModule.forRoot(config)\nRequirePerm(permission)\n`
  for (const extension of ['mts', 'cts']) {
    writeFileSync(join(consumer, `check.${extension}`), types)
    run(process.execPath, ['node_modules/typescript/bin/tsc', '--noEmit', '--strict', '--target', 'ES2022', '--module', 'NodeNext',
      '--moduleResolution', 'NodeNext', '--esModuleInterop', `check.${extension}`], consumer, 45_000)
  }
  writeFileSync(join(consumer, 'verify.mjs'), `(${verifyRuntime.toString()})().catch(error => { console.error(error); process.exitCode = 1 })\n`)
  run(process.execPath, ['--max-old-space-size=384', 'verify.mjs'], consumer, 30_000)
  results.push({ variant: variant.name, overrides: variant.overrides, runtime: JSON.parse(readFileSync(join(consumer, 'runtime-result.json'), 'utf8')),
    parserVersions, lockSha256: digest(readFileSync(join(consumer, 'package-lock.json'))) })
}
assert.deepEqual(sourceIdentity(), candidate, 'Source changed during consumer verification')
writeFileSync(join(work, 'result.json'), JSON.stringify({ status: 'PASS', source: candidate, runDirectory, artifacts, results }, null, 2))
console.log(JSON.stringify({ status: 'PASS', source: candidate, runDirectory, variants: results.map(result => result.variant), artifacts: Object.fromEntries(Object.entries(artifacts).map(([name, artifact]) => [name, artifact.sha256])) }))
