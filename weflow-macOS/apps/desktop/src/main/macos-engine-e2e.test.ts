import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { copyFile, mkdir, mkdtemp, readFile, realpath, rename } from 'node:fs/promises'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { transformSync } from 'esbuild'
import { aggregateSnapshotFromWire, aggregateStartRequest, aggregateStartedFromWire } from './aggregate-analysis-wire.ts'
import { chatExportAttemptRecord, chatExportAttemptRecords } from './chat-export-attempt-wire.ts'
import { chatExportHistoryRecord, chatExportHistoryRecords } from './chat-export-history-wire.ts'
import { projectExportManifest } from './chat-export-manifest.ts'
import { revealChatExportDirectory } from './chat-export-reveal.ts'
import { mapChatSchedulePlan, mapChatScheduleRun, parseChatScheduleSave } from './chat-export-schedule-wire.ts'
import {
  chatExportCapabilitiesFromWire, chatExportJobFinished, chatExportJobRequest,
  chatExportSnapshotFromWire, chatExportStatsFromWire, chatExportStatsRequest
} from './chat-export-v2-wire.ts'
import { encodeLengthDelimitedFrame, LengthDelimitedFrameDecoder } from './length-delimited-framing.ts'

const REPO_ROOT = new URL('../../../../', import.meta.url)
const PROTOCOL_ROOT = new URL('generated/ts/', REPO_ROOT)
const packagedApp = process.env.WEFLOW_TEST_PACKAGED_APP
const RUNTIME_BIN = packagedApp
  ? join(packagedApp, 'Contents/Resources/runtime-payload/weflow-lite-runtime-release')
  : fileURLToPath(new URL('../../resources/runtime/runtime-payload/weflow-lite-runtime-release', import.meta.url))

const md5 = (value: string) => createHash('md5').update(value).digest('hex')

function createPlaintextWechatFixture(root: string): { accountDir: string } {
  const accountDir = join(root, 'xwechat_files', 'wxid_macos_e2e_001')
  const dbStorage = join(accountDir, 'db_storage')
  for (const sub of ['session', 'contact', 'message', 'hardlink', 'sns']) {
    mkdirSync(join(dbStorage, sub), { recursive: true })
  }

  const sessionDb = new DatabaseSync(join(dbStorage, 'session', 'session.db'))
  sessionDb.exec(`
    CREATE TABLE SessionTable (
      username TEXT PRIMARY KEY,
      type INTEGER,
      unread_count INTEGER,
      summary TEXT,
      last_timestamp INTEGER,
      sort_timestamp INTEGER,
      is_hidden INTEGER,
      is_pinned INTEGER
    );
    INSERT INTO SessionTable VALUES ('wxid_alice', 0, 1, 'hello', 1710000100, 1710000100, 0, 1);
    INSERT INTO SessionTable VALUES ('12345@chatroom', 2, 0, 'group', 1710000200, 1710000200, 0, 0);
  `)
  sessionDb.close()

  const contactDb = new DatabaseSync(join(dbStorage, 'contact', 'contact.db'))
  contactDb.exec(`
    CREATE TABLE contact (
      username TEXT PRIMARY KEY,
      alias TEXT,
      remark TEXT,
      nick_name TEXT,
      local_type INTEGER,
      flag INTEGER,
      verify_flag INTEGER,
      small_head_url TEXT,
      big_head_url TEXT
    );
    INSERT INTO contact VALUES ('wxid_macos_e2e_001', 'me_mac', '', '我本人', 1, 0, 0, '', '');
    INSERT INTO contact VALUES ('wxid_alice', 'alice_id', 'Alice Remark', 'Alice', 1, 0, 0, '', '');
    INSERT INTO contact VALUES ('12345@chatroom', '', '测试群', 'Core Group', 2, 0, 0, '', '');
  `)
  contactDb.close()

  const aliceTbl = `Msg_${md5('wxid_alice')}`
  const roomTbl = `Msg_${md5('12345@chatroom')}`
  const t1 = 1710000000 // 2024-03-09 UTC
  const t2 = 1710000060
  const t3 = 1710000120
  const msgDb = new DatabaseSync(join(dbStorage, 'message', 'message_0.db'))
  msgDb.exec(`
    CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
    INSERT INTO Name2Id VALUES (1, 'wxid_macos_e2e_001'), (2, 'wxid_alice'), (3, '12345@chatroom');
    CREATE TABLE ${aliceTbl} (
      local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER,
      real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB, source TEXT
    );
    CREATE TABLE ${roomTbl} (
      local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, sort_seq INTEGER,
      real_sender_id INTEGER, create_time INTEGER, message_content TEXT, compress_content BLOB, source TEXT
    );
  `)
  msgDb.prepare(`INSERT INTO ${aliceTbl} VALUES (?, ?, ?, ?, ?, ?, ?, X'', '')`)
    .run(1, 5001, 1, t1 * 1000, 2, t1, '周末快乐！')
  msgDb.prepare(`INSERT INTO ${aliceTbl} VALUES (?, ?, ?, ?, ?, ?, ?, X'', '')`)
    .run(2, 5002, 1, t2 * 1000, 1, t2, '同乐，一会见')
  msgDb.prepare(`INSERT INTO ${aliceTbl} VALUES (?, ?, ?, ?, ?, ?, ?, X'', '')`)
    .run(3, 5003, 3, t3 * 1000, 2, t3, '<msg><img md5="0123456789abcdef0123456789abcdef" /></msg>')
  msgDb.prepare(`INSERT INTO ${roomTbl} VALUES (?, ?, ?, ?, ?, ?, ?, X'', ?)`)
    .run(10, 6001, 1, t2 * 1000, 2, t2, 'wxid_alice:\n@所有人 请看会议纪要', '<msgsource><atuserlist>notify@all</atuserlist></msgsource>')
  msgDb.close()

  // XOR-encoded JPEG image (.dat) + hardlink entry
  const imgDir = join(accountDir, 'msg', 'attach', md5('wxid_alice'))
  mkdirSync(imgDir, { recursive: true })
  const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9])
  const xored = Buffer.from(fakeJpeg.map(b => b ^ 0x3c))
  const datFile = join(imgDir, '0123456789abcdef0123456789abcdef.dat')
  writeFileSync(datFile, xored)

  const hardlinkDb = new DatabaseSync(join(dbStorage, 'hardlink', 'hardlink.db'))
  hardlinkDb.exec(`
    CREATE TABLE image_hardlink_info_v4 (md5 TEXT, file_name TEXT, dir1 TEXT, dir2 TEXT);
    INSERT INTO image_hardlink_info_v4 VALUES ('0123456789abcdef0123456789abcdef', '0123456789abcdef0123456789abcdef.dat', 'msg/attach', '');
  `)
  hardlinkDb.close()

  const snsDb = new DatabaseSync(join(dbStorage, 'sns', 'sns.db'))
  snsDb.exec(`
    CREATE TABLE SnsTimeLine (user_name TEXT, create_time INTEGER, type INTEGER);
    INSERT INTO SnsTimeLine VALUES ('wxid_macos_e2e_001', 1710000000, 1);
  `)
  snsDb.close()

  return { accountDir }
}

test('live compiled macOS Rust engine passes full Protobuf wire validation across all subsystems', {
  skip: process.platform !== 'darwin' || (!packagedApp && !existsSync(RUNTIME_BIN)),
  timeout: 30_000
}, async t => {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier.startsWith('@weflow-lite/protocol/')) {
        return next(new URL(specifier.slice('@weflow-lite/protocol/'.length) + '.ts', PROTOCOL_ROOT).href, context)
      }
      if (specifier === '@bufbuild/protobuf' || specifier.startsWith('@bufbuild/protobuf/')) {
        return next(specifier, { ...context, parentURL: import.meta.url })
      }
      if (context.parentURL?.startsWith(REPO_ROOT.href) && specifier.startsWith('.') && !extname(specifier)) {
        const url = new URL(specifier + '.ts', context.parentURL)
        if (existsSync(url)) return next(url.href, context)
      }
      return next(specifier, context)
    },
    load(url, context, next) {
      if (url.startsWith(REPO_ROOT.href) && url.endsWith('.ts')) {
        const source = transformSync(readFileSync(new URL(url), 'utf8'), { loader: 'ts', format: 'esm', target: 'es2023' }).code
        return { format: 'module', source, shortCircuit: true }
      }
      return next(url, context)
    }
  })
  t.after(() => hooks.deregister())

  const { EngineClientFrame, EngineServerFrame } = await import('@weflow-lite/protocol/alpha/transport/v1/desktop_engine')

  const base = await mkdtemp(join(await realpath(tmpdir()), 'weflow-macos-engine-e2e-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const { accountDir } = createPlaintextWechatFixture(base)

  const dataDir = join(base, 'userData')
  const artifactDir = join(dataDir, 'artifacts')
  const vaultDir = join(dataDir, 'vault')
  const snapshotRoot = join(dataDir, 'snapshots')
  const mediaCacheRoot = join(dataDir, 'media-cache')
  const exportDir = join(base, 'exports')
  await Promise.all([dataDir, artifactDir, vaultDir, snapshotRoot, mediaCacheRoot, exportDir].map(d => mkdir(d, { recursive: true })))

  if (!packagedApp) chmodSync(RUNTIME_BIN, 0o755)
  const child = spawn(RUNTIME_BIN, [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      PATH: process.env.PATH,
      HOME: base,
      ALPHA_DATA_DIR: dataDir,
      ALPHA_ARTIFACT_DIR: artifactDir,
      ALPHA_WCDB_SNAPSHOT_ROOT: snapshotRoot,
      ALPHA_NATIVE_VAULT_DIR: vaultDir,
      ALPHA_NATIVE_VAULT_KEY_PROVIDER: 'file',
      ALPHA_NATIVE_VAULT_ROOT_KEY_FILE: join(vaultDir, 'vault-root.key'),
      ALPHA_MEDIA_CACHE_ROOT: mediaCacheRoot
    }
  })
  t.after(() => {
    if (child.exitCode === null) child.kill('SIGKILL')
  })

  // Wait for LITE_RUNTIME_WATCH_READY on stderr
  await new Promise<void>((resolve, reject) => {
    let buf = ''
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for LITE_RUNTIME_WATCH_READY: ${buf}`)), 8000)
    const onData = (chunk: Buffer) => {
      buf += chunk.toString('utf8')
      if (buf.includes('LITE_RUNTIME_WATCH_READY')) {
        clearTimeout(timer)
        child.stderr.off('data', onData)
        resolve()
      }
    }
    child.stderr.on('data', onData)
  })

  const decoder = new LengthDelimitedFrameDecoder()
  const pending = new Map<bigint, (frame: ReturnType<typeof EngineServerFrame.decode>) => void>()
  child.stdout.on('data', chunk => {
    for (const payload of decoder.push(chunk)) {
      const server = EngineServerFrame.decode(payload)
      const waiter = pending.get(server.requestId)
      if (waiter) {
        pending.delete(server.requestId)
        waiter(server)
      }
    }
  })

  let nextId = 1n
  const rpc = async (payload: Record<string, unknown>) => {
    const requestId = nextId++
    const bytes = EngineClientFrame.encode(EngineClientFrame.fromPartial({ requestId, ...payload })).finish()
    const framePromise = new Promise<ReturnType<typeof EngineServerFrame.decode>>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`RPC timeout for req ${requestId}`)), 8000)
      pending.set(requestId, res => {
        clearTimeout(timer)
        resolve(res)
      })
    })
    child.stdin.write(encodeLengthDelimitedFrame(bytes))
    const response = await framePromise
    assert.equal(response.error, undefined, `Unexpected Engine error: ${response.error?.code}`)
    return response
  }

  // 1. Hello + Capabilities
  const { version } = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'))
  const hello = (await rpc({
    hello: {
      protocol: { major: 1, minor: 0 },
      desktopVersion: version,
      desktopBuildId: 'macos-e2e',
      clientNonce: new Uint8Array([1, 2, 3, 4]),
      bootstrapProof: new Uint8Array()
    }
  })).hello
  assert.ok(hello)
  assert.equal(hello.components.find(c => c.component === 'weflow-lite-runtime')?.version, version)
  assert.equal(hello.supportsExportTimeRange, true)
  assert.ok(hello.supportedMethodIds.includes(120))

  const caps = (await rpc({ getCapabilities: {} })).getCapabilities
  assert.equal(caps?.entitlements?.productId, 'weflow-lite')

  // 2. Discover plaintext account + configure image XOR key
  const disc = (await rpc({ discoverAccounts: { sourceLocation: accountDir } })).discoverAccounts
  assert.equal(disc?.accounts.length, 1)
  const acc = disc!.accounts[0]
  assert.equal(acc.usable, true)
  const accountId = acc.id

  const imgCfg = (await rpc({ configureImageKey: { accountId, mode: 1, xorKey: 0, aesKey: new Uint8Array() } })).configureImageKey
  assert.equal(imgCfg?.status?.verified, true)

  // 3. Conversations, contacts, messages, search
  const convs = (await rpc({ listConversations: { accountId } })).listConversations
  assert.equal(convs?.items.length, 2)
  const aliceConv = convs?.items.find(item => item.id === 'wxid_alice')
  assert.equal(aliceConv?.remark, 'Alice Remark')
  assert.equal(aliceConv?.nickname, 'Alice')

  const contacts = (await rpc({ listContacts: { accountId, query: '', limit: 50, offset: 0, ascending: true } })).listContacts
  assert.ok((contacts?.response?.items.length ?? 0) >= 3)

  const msgs = (await rpc({ listMessages: { accountId, conversationId: 'wxid_alice', ascending: true } })).listMessages
  assert.equal(msgs?.items.length, 3)

  const search = (await rpc({ searchMessages: { accountId, conversationId: 'wxid_alice', query: '周末', ascending: true } })).searchMessages
  assert.equal(search?.items.length, 1)

  // 4. Export capabilities + stats + real job + manifest validation
  const exportCaps = chatExportCapabilitiesFromWire((await rpc({ getChatExportCapabilities: {} })).getChatExportCapabilities)
  assert.equal(exportCaps.maxConversations, 500)

  const statsReq = chatExportStatsRequest(accountId, ['wxid_alice', 'missing_conv'], {})
  const statsRes = chatExportStatsFromWire((await rpc({ getChatExportStats: statsReq })).getChatExportStats, statsReq)
  assert.equal(statsRes.items[0].total, 3)
  assert.deepEqual(statsRes.failed, ['missing_conv'])

  const startJobReq = chatExportJobRequest({
    accountId,
    conversationIds: ['wxid_alice'],
    format: 'html',
    outputDirectory: exportDir,
    media: ['image'],
    voiceTranscripts: true
  }, 480)
  const startedJob = (await rpc({ startChatExport: startJobReq })).startChatExport!
  let jobSnap
  for (let i = 0; i < 60; i++) {
    const raw = (await rpc({ watchChatExport: { jobId: startedJob.jobId } })).watchChatExport
    const parsed = chatExportSnapshotFromWire(raw)
    if (chatExportJobFinished(parsed)) {
      jobSnap = parsed
      break
    }
    await new Promise(r => setTimeout(r, 30))
  }
  assert.equal(jobSnap?.state, 'completed')
  assert.equal(jobSnap?.items[0].mediaSaved, 1)
  const manifest = projectExportManifest(await readFile(jobSnap!.items[0].mediaManifestPath!, 'utf8'))
  assert.equal(manifest.saved, 1)

  // 5. Schedules + Run Now + History + Attempts + Artifact Reveal
  const scheduleId = randomUUID()
  const saveReq = parseChatScheduleSave({
    plan: {
      accountId,
      scheduleId,
      conversationId: 'wxid_alice',
      formats: ['json'],
      includeMedia: true,
      intervalSeconds: 3600,
      lookbackSeconds: 0,
      nextRunUnixMs: '0',
      enabled: true,
      createdAtUnixMs: '0',
      updatedAtUnixMs: '0',
      conversationIds: ['wxid_alice'],
      options: {
        outputDirectory: exportDir,
        outputLayout: 'fixed',
        conflictPolicy: 'overwrite',
        displayNamePreference: '',
        xlsxColumns: [],
        avatars: false,
        messageTypes: [],
        mediaKinds: ['image'],
        voiceTranscripts: true,
        rangeMode: 'lookback'
      },
      stopAtUnixMs: null,
      maxRuns: 0,
      successCount: 0,
      lastSuccessUnixMs: null
    },
    mode: 'create',
    expectedUpdatedAtUnixMs: '0'
  })
  const savedPlan = mapChatSchedulePlan((await rpc({ saveChatExportSchedule: saveReq })).saveChatExportSchedule, accountId, scheduleId)
  const runNow = mapChatScheduleRun(
    (await rpc({ runChatExportScheduleNow: { accountId, scheduleId, expectedUpdatedAtUnixMs: BigInt(savedPlan.updatedAtUnixMs) } })).runChatExportScheduleNow,
    { accountId, scheduleId, expectedUpdatedAtUnixMs: BigInt(savedPlan.updatedAtUnixMs) }
  )
  assert.equal(runNow.outcome, 'requested')

  const runs = chatExportHistoryRecords(
    (await rpc({ listChatExportRuns: { accountId, scheduleId, limit: 10 } })).listChatExportRuns,
    { accountId, scheduleId, limit: 10 }
  )
  assert.equal(runs.records.length, 1)
  const runRec = chatExportHistoryRecord((await rpc({ getChatExportRun: { accountId, runId: runs.records[0].runId } })).getChatExportRun, accountId, runs.records[0].runId)
  assert.ok(runRec.artifactCount > 0)

  const attempts = chatExportAttemptRecords(
    (await rpc({ listChatExportAttempts: { accountId, scheduleId, limit: 10 } })).listChatExportAttempts,
    { accountId, scheduleId, limit: 10 }
  )
  assert.equal(attempts.records.length, 1)
  const attemptRec = chatExportAttemptRecord((await rpc({ getChatExportAttempt: { accountId, attemptId: attempts.records[0].attemptId } })).getChatExportAttempt, accountId, attempts.records[0].attemptId)
  assert.equal(attemptRec.state, 'submitted')

  let revealedPath = ''
  await revealChatExportDirectory(artifactDir, runRec.runId, { check: async () => {}, reveal: p => { revealedPath = p } })
  assert.equal(revealedPath, join(artifactDir, runRec.runId))

  // 6. Aggregate analysis across ALL 15 scopes validated through the real wire mappers
  const y2024From = Date.UTC(2024, 0, 1) - 480 * 60_000
  const y2024To = Date.UTC(2025, 0, 1) - 480 * 60_000
  const cases: Array<{ options: Record<string, unknown>; check: (s: ReturnType<typeof aggregateSnapshotFromWire>) => void }> = [
    { options: { scope: 'private', utcOffsetMinutes: 480 }, check: s => assert.equal(s.report?.totalMessages, 3) },
    { options: { scope: 'group', conversationId: '12345@chatroom', utcOffsetMinutes: 480 }, check: s => assert.equal(s.report?.scope, 'group') },
    { options: { scope: 'annual', utcOffsetMinutes: 480 }, check: s => assert.equal(s.annualReport?.moments?.posts, 1) },
    { options: { scope: 'dual', conversationId: 'wxid_alice', utcOffsetMinutes: 480 }, check: s => assert.equal(s.dualReport?.totals.messages, 3) },
    { options: { scope: 'mentions', utcOffsetMinutes: 480 }, check: s => assert.equal(s.mentionReport?.mentionAllTotal, 1) },
    { options: { scope: 'footprint', utcOffsetMinutes: 480 }, check: s => assert.equal(s.footprintReport?.mentions.mentionAllTotal, 1) },
    { options: { scope: 'group_annual', conversationId: '12345@chatroom', utcOffsetMinutes: 480 }, check: s => assert.equal(s.groupAnnualReport?.conversationId, '12345@chatroom') },
    {
      options: { scope: 'group_annual', conversationId: '12345@chatroom', fromUnixMs: y2024From, toUnixMs: y2024To, utcOffsetMinutes: 480 },
      check: s => {
        assert.equal(s.groupAnnualReport?.year, 2024)
        assert.equal(s.groupAnnualReport?.monthly.length, 12)
      }
    },
    { options: { scope: 'groups_annual', utcOffsetMinutes: 480 }, check: s => assert.ok((s.groupsAnnualReport?.overview.groupsAnalyzed ?? 0) >= 1) },
    { options: { scope: 'moments', utcOffsetMinutes: 480 }, check: s => { assert.equal(s.momentsReport?.status, 'ok'); assert.equal(s.momentsReport?.overview.totalPosts, 1) } },
    { options: { scope: 'media', utcOffsetMinutes: 480 }, check: s => assert.ok((s.mediaReport?.overview.conversationsAnalyzed ?? 0) >= 1) },
    { options: { scope: 'ledger', utcOffsetMinutes: 480 }, check: s => assert.ok((s.ledgerReport?.overview.conversationsAnalyzed ?? 0) >= 1) },
    { options: { scope: 'worklife', utcOffsetMinutes: 480 }, check: s => assert.ok((s.workLifeReport?.overview.conversationsAnalyzed ?? 0) >= 1) },
    { options: { scope: 'chronicle', utcOffsetMinutes: 480 }, check: s => assert.ok((s.chronicleReport?.overview.totalMessages ?? 0) >= 3) },
    { options: { scope: 'shares', utcOffsetMinutes: 480 }, check: s => assert.ok((s.sharesReport?.overview.conversationsAnalyzed ?? 0) >= 1) },
    { options: { scope: 'circle', conversationIds: ['wxid_alice', 'wxid_bob'], utcOffsetMinutes: 480 }, check: s => assert.equal(s.circleReport?.members.length, 2) }
  ]
  for (const c of cases) {
    const startReq = aggregateStartRequest(accountId, c.options)
    const started = aggregateStartedFromWire((await rpc({ startAggregateAnalysis: startReq })).startAggregateAnalysis)
    let done
    for (let i = 0; i < 60; i++) {
      const raw = (await rpc({ watchAggregateAnalysis: { analysisId: started.analysisId } })).watchAggregateAnalysis
      if (raw && raw.state === 2) {
        try {
          done = aggregateSnapshotFromWire(raw, started.analysisId)
          break
        } catch (err) {
          throw new Error(`${err instanceof Error ? err.message : String(err)} for ${JSON.stringify(c.options)}: ${Buffer.from(raw.reportJson).toString('utf8')}`, { cause: err })
        }
      }
      const snap = aggregateSnapshotFromWire(raw, started.analysisId)
      if (snap.state === 'failed') {
        assert.fail(`Aggregate failed: ${snap.errorCode}`)
      }
      await new Promise(r => setTimeout(r, 25))
    }
    assert.ok(done, `Aggregate timed out for ${JSON.stringify(c.options)}`)
    c.check(done)
  }

  // 7. Integration lifecycle
  const appCreated = (await rpc({
    createIntegrationApplication: {
      grant: {
        name: 'e2e-client',
        accountId,
        allConversations: true,
        conversationIds: [],
        operations: ['conversations.list'],
        expiresAt: BigInt(Date.now() + 60_000)
      }
    }
  })).createIntegrationApplication!
  const appId = appCreated.application!.id
  const cred = appCreated.credential

  const authed = (await rpc({ authenticateIntegrationApplication: { credential: cred } })).authenticateIntegrationApplication
  assert.equal(authed?.application?.id, appId)

  const called = (await rpc({
    callIntegration: {
      applicationId: appId,
      credential: cred,
      listConversations: { accountId }
    }
  })).callIntegration
  assert.equal(called?.listConversations?.items.length, 2)

  const revoked = (await rpc({ revokeIntegrationApplication: { applicationId: appId } })).revokeIntegrationApplication
  assert.equal(revoked?.revoked, true)

  // The renderer must receive a specific, recoverable error instead of
  // treating the replacement at the same path as an already open account.
  const db = join(accountDir, 'db_storage', 'session', 'session.db')
  await rename(db, db + '.original')
  await copyFile(db + '.original', db)
  const changed = (await rpc({ listAccounts: {} })).listAccounts!.accounts[0]
  assert.equal(changed.id, accountId)
  assert.equal(changed.usable, false)
  assert.equal(changed.lastErrorCode, 'ACCOUNT_SOURCE_IDENTITY_CHANGED')
  await rename(db + '.original', db)
  assert.equal((await rpc({ listAccounts: {} })).listAccounts!.accounts[0].usable, true)

  // Clean shutdown via stdin EOF
  child.stdin.end()
  const [exitCode] = await once(child, 'exit')
  assert.equal(exitCode, 0)
})
