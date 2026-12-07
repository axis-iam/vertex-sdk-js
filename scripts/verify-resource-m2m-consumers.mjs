import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync, realpathSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const work = join(root, 'build/resource-m2m')
const consumer = join(work, 'consumer')
const packages = ['core', 'express', 'nestjs']
const environment = { ...process.env, HTTP_PROXY: 'http://127.0.0.1:7897', HTTPS_PROXY: 'http://127.0.0.1:7897',
  http_proxy: 'http://127.0.0.1:7897', https_proxy: 'http://127.0.0.1:7897', NO_PROXY: 'localhost,127.0.0.1,::1',
  no_proxy: 'localhost,127.0.0.1,::1' }
function run(command, args, cwd = root) {
  const result = spawnSync(command, args, { cwd, env: environment, stdio: 'inherit' })
  if (result.status !== 0) throw new Error(`Consumer step failed: ${command} ${args.join(' ')}`)
}
function archiveContents(archive) {
  const listing = spawnSync('tar', ['-tzf', archive], { encoding: 'utf8' })
  if (listing.status !== 0) throw new Error('Cannot inspect candidate archive')
  return Object.fromEntries(listing.stdout.trim().split('\n').filter(name => !name.endsWith('/') && name !== 'package/README.md').sort().map(name => {
    const entry = spawnSync('tar', ['-xOzf', archive, name])
    if (entry.status !== 0) throw new Error('Cannot read candidate archive entry')
    return [name, createHash('sha256').update(entry.stdout).digest('hex')]
  }))
}
mkdirSync(work, { recursive: true })
const resultPath = join(work, 'result.json')
const previous = existsSync(resultPath) ? JSON.parse(readFileSync(resultPath, 'utf8')) : null
const previousContents = new Map()
if (previous?.status === 'PASS') {
  for (const [name, expected] of Object.entries(previous.artifacts)) {
    const archive = join(work, name)
    if (existsSync(archive) && createHash('sha256').update(readFileSync(archive)).digest('hex') === expected) {
      previousContents.set(name, archiveContents(archive))
    }
  }
}
const priorConsumer = join(consumer, 'verify.mjs')
let codeUnchanged = previousContents.size === packages.length && existsSync(priorConsumer)
  && readFileSync(priorConsumer).equals(readFileSync(join(root, 'testdata/resource-m2m-consumer.mjs')))
if (!process.env.RESOURCE_M2M_FIXTURE) throw new Error('Explicit task-owned RESOURCE_M2M_FIXTURE is required')
const fixture = resolve(process.env.RESOURCE_M2M_FIXTURE)
const runtime = JSON.parse(readFileSync(fixture, 'utf8'))
const health = await fetch(runtime.issuer + '/actuator/health', { signal: AbortSignal.timeout(5000) })
if (!health.ok || (await health.json()).status !== 'UP') throw new Error('Task-owned Server candidate must be ready before SDK consumers')
environment.RESOURCE_M2M_FIXTURE = fixture
for (const name of packages) run('pnpm', ['exec', 'tsup'], join(root, 'packages', name))
const archives = []
for (const name of packages) {
  run('pnpm', ['pack', '--pack-destination', work], join(root, 'packages', name))
  const manifest = JSON.parse(readFileSync(join(root, 'packages', name, 'package.json')))
  archives.push(join(work, `${manifest.name.replace('@', '').replace('/', '-')}-${manifest.version}.tgz`))
}
for (const archive of archives) {
  codeUnchanged = codeUnchanged && JSON.stringify(previousContents.get(archive.split('/').at(-1))) === JSON.stringify(archiveContents(archive))
}
if (!codeUnchanged) {
  run('pnpm', ['exec', 'vitest', 'run', 'src/jwt/resource-m2m.test.ts', 'src/jwt/verifier.test.ts'], join(root, 'packages/core'))
  run('pnpm', ['exec', 'vitest', 'run', 'src/iam-auth.middleware.test.ts', 'src/require-perm.middleware.test.ts'], join(root, 'packages/express'))
  run('pnpm', ['exec', 'vitest', 'run', 'src/iam-auth.guard.test.ts', 'src/require-perm.guard.test.ts'], join(root, 'packages/nestjs'))
}
rmSync(consumer, { recursive: true, force: true })
mkdirSync(consumer)
writeFileSync(join(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }))
run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--registry=https://registry.npmjs.org',
  ...archives, 'express@5', '@nestjs/common@11', '@nestjs/core@11', '@nestjs/platform-express@11', 'reflect-metadata@0.2', 'rxjs@7'], consumer)
for (const name of ['vertex', 'vertex-express', 'vertex-nestjs']) {
  const installed = realpathSync(join(consumer, 'node_modules/@axis-iam', name))
  if (!installed.startsWith(consumer + '/node_modules/')) throw new Error('Workspace SDK consumption is forbidden')
  const metadata = JSON.parse(readFileSync(join(installed, 'package.json')))
  if (JSON.stringify(metadata).includes('workspace:')) throw new Error('Unrewritten workspace dependency in archive')
}
writeFileSync(join(consumer, 'verify.mjs'), readFileSync(join(root, 'testdata/resource-m2m-consumer.mjs')))
run('node', ['verify.mjs'], consumer)
const artifacts = Object.fromEntries(archives.map(path => [path.split('/').at(-1), createHash('sha256').update(readFileSync(path)).digest('hex')]))
const paths = spawnSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'], { cwd: root, encoding: 'utf8' }).stdout.split('\0').filter(Boolean).sort()
if (paths.some(path => path.startsWith('build/'))) throw new Error('Generated consumer artifacts must be ignored before recording source identity')
const source = createHash('sha256')
for (const path of paths) { source.update(path); source.update('\0'); source.update(readFileSync(join(root, path))); source.update('\0') }
const lock = JSON.parse(readFileSync(join(consumer, 'package-lock.json')))
const dependencies = Object.fromEntries(Object.entries(lock.packages).filter(([path]) => path.startsWith('node_modules/@axis-iam/'))
  .map(([path, value]) => [path, { resolved: value.resolved, integrity: value.integrity }]))
writeFileSync(resultPath, JSON.stringify({ status: 'PASS', sourceSha256: source.digest('hex'), artifacts, dependencies,
  publicServerExports: ['ClientCredentialsTokenClient', 'JwtVerifier', 'AccessTokenVerifier', 'MachineTokenError'], fixture: runtime.runtimeIdentity,
  consumer: 'fresh npm tarball installation', requests: 'Express/Nest JWT/Opaque/JWT 200,401,403,503; actual cross-App and strict revoke',
  behaviorEvidence: codeUnchanged ? { reusedFromSource: previous.sourceSha256,
    reason: 'All three verified archives have identical non-README bytes and the consumer is unchanged; refreshed build, archives and dependency origins',
    reusedEvidence: previous.behaviorEvidence ?? null } : { executed: 'named tests and actual Server framework requests' } }, null, 2))
console.log(JSON.stringify({ status: 'PASS', artifacts, consumer: 'tarball-only' }))
