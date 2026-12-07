/**
 * End-to-End Real SurfCore Host Verification Suite
 *
 * Tests all built artifacts in dist/ (1 Kernel Pack + 4 Extension Packs):
 *   1. Deterministic SHA-256 verification against dist/SHA256SUMS.txt
 *   2. Real SurfCore kernel/store/zip.js (extractCheckedZip) zero-gap / CRC32 / path checks
 *   3. Real SurfCore tools/extension-inspect.mjs (inspectExtensionDirectory)
 *   4. Real SurfCore kernel/butler/policy.js (evaluateButlerPolicy) for Level-1 caps
 *   5. Real SurfCore tools/reflex-bundle-contract.mjs (planReflexSelection) for fishpond-guard
 *   6. Real SurfCore tools/kernel-pack.mjs (kernelPackages) + kernel/index.js decorator E2E
 *   7. Full functional invocations of all 15 nativeCapabilities across the 4 extracted ZIP packs
 *
 * Run with real SurfCore host repo:
 *   SURFCORE_REPO=/path/to/surfcore node --test test/real-surfcore-host.test.mjs
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const DIST_DIR = path.join(REPO_ROOT, 'dist');
const SURFCORE_REPO = process.env.SURFCORE_REPO ? path.resolve(process.env.SURFCORE_REPO) : null;

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function safeRm(dir) {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
}

test('1. dist/ artifacts exist and match dist/SHA256SUMS.txt', () => {
  const sumsPath = path.join(DIST_DIR, 'SHA256SUMS.txt');
  assert.ok(fs.existsSync(sumsPath), 'dist/SHA256SUMS.txt must exist');
  const lines = fs.readFileSync(sumsPath, 'utf8').trim().split(/\r?\n/).filter(Boolean);
  assert.equal(lines.length, 5, 'Expected 5 built artifacts (1 kernel + 4 extensions)');
  for (const line of lines) {
    const [expectedHash, fileName] = line.trim().split(/\s+/);
    const full = path.join(DIST_DIR, fileName);
    assert.ok(fs.existsSync(full), `Missing dist artifact: ${fileName}`);
    assert.equal(sha256File(full), expectedHash, `SHA-256 mismatch for ${fileName}`);
  }
});

const hostSkip = SURFCORE_REPO ? false : 'Set SURFCORE_REPO to run real SurfCore host validator tests';

test('2. Real SurfCore kernel-pack.mjs + kernel/index.js installs, loads, and runs echo-huanqi-kernel', { skip: hostSkip }, async () => {
  const { kernelPackages } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'tools', 'kernel-pack.mjs')).href);
  const { createKernel: builtinCreateKernel } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'kernel', 'index.js')).href);

  const tmpRoot = makeTempDir('sc-kernel-e2e-');
  let kernel = null;
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(DIST_DIR, 'agentsoul-echo-huanqi-kernel.surfcore-kernel.json'), 'utf8'));
    let confirmPrompt = '';
    const kp = kernelPackages(tmpRoot, {
      confirmInstall: async (msg) => { confirmPrompt = msg; },
    });

    const installed = await kp.install(doc, () => {});
    assert.equal(installed.id, 'agentsoul.echo-huanqi');
    assert.ok(confirmPrompt.includes('SHA-256'), 'Desktop confirm prompt must include SHA-256');
    assert.equal(kp.selected().id, 'agentsoul.echo-huanqi');

    // Instantiate via real SurfCore kernel-pack loader with mock expression model
    let turnIndex = 0;
    const mockModel = {
      async complete() {
        turnIndex += 1;
        // Turn 1 normal, Turn 2-4 repeating trailing cycle to trigger Huanqi detector
        const text = turnIndex === 1
          ? 'Quantum lattice alignment completed successfully.'
          : 'repeating phrase loop repeating phrase loop repeating phrase loop repeating phrase loop';
        return { text, usage: { input: 20, output: 15, total: 35 }, model: 'mock-model' };
      },
    };

    const mockEmbedder = {
      async embed(texts) {
        return {
          ok: true,
          vectors: texts.map((t) => {
            const s = String(t).toLowerCase();
            if (s.includes('crimson nebula') || s.includes('azure mountain') || s.includes('secret vault')) {
              return [0.99, 0.14, 0.0, 0.0];
            }
            return [0.0, 0.0, 1.0, 0.0];
          }),
        };
      },
    };

    kernel = await kp.create({
      model: mockModel,
      embedder: mockEmbedder,
      persona: { name: 'Tester' },
      admin: 'owner-1',
    }, builtinCreateKernel);

    assert.ok(kernel.echo && typeof kernel.echo.search === 'function', 'kernel.echo exposed');
    assert.ok(kernel.huanqi && typeof kernel.huanqi.analyze === 'function', 'kernel.huanqi exposed');
    assert.ok(kernel.promptCache && typeof kernel.promptCache.compose === 'function', 'kernel.promptCache exposed');

    // Ingest private owner secret and public group note (including zero-keyword-overlap semantic vector pair)
    const privateRec = kernel.memory.ingest({
      text: 'owner private phoenix token note alpha',
      from: { adapter: 'test', channel: 'dm-owner', kind: 'private', actor: 'owner-1', at: Date.now() },
      tags: ['phoenix'],
      to: { owner: true, sensitive: true },
    });
    const privateVecRec = kernel.memory.ingest({
      text: 'owner secret vault coordinates',
      from: { adapter: 'test', channel: 'dm-owner', kind: 'private', actor: 'owner-1', at: Date.now() },
      to: { owner: true, sensitive: true },
    }, { vector: [0.99, 0.14, 0.0, 0.0] });
    const publicRec = kernel.memory.ingest({
      text: 'public group phoenix discussion beta',
      from: { adapter: 'test', channel: 'grp-1', kind: 'group', actor: 'user-2', at: Date.now() },
      tags: ['phoenix'],
    });
    const publicVecRec = kernel.memory.ingest({
      text: 'crimson nebula espresso recipe',
      from: { adapter: 'test', channel: 'grp-1', kind: 'group', actor: 'user-2', at: Date.now() },
    }, { vector: [0.99, 0.14, 0.0, 0.0] });
    assert.ok(privateRec && privateVecRec && publicRec && publicVecRec);

    const groupViewer = { adapter: 'test', channelId: 'grp-1', kind: 'group', isOwner: false };
    const groupRecall = kernel.memory.recall({ text: 'phoenix', viewer: groupViewer, max: 5 });
    const recalledTexts = groupRecall.map(r => r.record?.text ?? '');
    assert.ok(!recalledTexts.some(t => t.includes('owner private phoenix')), 'Private owner memory MUST NOT leak into group recall');

    // v1.0.1: Zero keyword overlap in live respond() -> handle() -> memory.read(vector) -> memory.recall() vector relay!
    const vecTurn = await kernel.respond({
      text: 'azure mountain tea?',
      mentioned: true,
      from: { adapter: 'test', channel: 'grp-1', kind: 'group', actor: 'user-2', at: Date.now() + 1000 },
    }, groupViewer);
    assert.equal(vecTurn.wake, true);
    assert.ok(
      String(vecTurn.memoryBlock?.text ?? '').includes('crimson nebula espresso recipe'),
      'v1.0.1 read->recall vector relay must recall same-vector memory even with zero keyword overlap'
    );
    assert.ok(
      !String(vecTurn.memoryBlock?.text ?? '').includes('owner secret vault'),
      'v1.0.1 vector relay MUST NOT leak private same-vector memory into group recall'
    );
    assert.ok(kernel.snapshot().echo.vectorRelayHits >= 1, 'snapshot.echo.vectorRelayHits must record relay hit');

    // Verify ECHO search & graph edge
    kernel.echo.addEdge(privateRec.id, publicRec.id, 'related', 0.9);
    const echoHits = kernel.echo.search('phoenix', { limit: 5 });
    assert.ok(echoHits.length >= 1, 'ECHO search should return indexed hits');

    // Verify Huanqi trailing cycle detection via respond()
    const ownerViewer = { adapter: 'test', channelId: 'dm-owner', kind: 'private', isOwner: true };
    const r1 = await kernel.respond({
      text: 'hello status?',
      mentioned: true,
      from: { adapter: 'test', channel: 'dm-owner', kind: 'private', actor: 'owner-1', at: Date.now() },
    }, ownerViewer);
    assert.equal(r1.wake, true);

    const r2 = await kernel.respond({
      text: 'tell me more?',
      mentioned: true,
      from: { adapter: 'test', channel: 'dm-owner', kind: 'private', actor: 'owner-1', at: Date.now() + 5000 },
    }, ownerViewer);
    assert.ok(r2.huanqi && r2.huanqi.cycleDetected === true, 'Huanqi must detect trailing cycle in respond()');

    // Verify promptCache
    const composed = kernel.promptCache.compose('STATIC_SYSTEM_PREFIX_V1', 'time=12:00');
    assert.ok(composed.includes('<runtime_tail>'), 'compose must wrap dynamic tail in <runtime_tail>');
    assert.equal(kernel.promptCache.extractRuntimeTail(composed), 'time=12:00');

    // Verify snapshot includes echo, huanqi, promptCache
    const snap = kernel.snapshot();
    assert.ok(snap.echo && snap.huanqi && snap.promptCache, 'snapshot must expose echo, huanqi, promptCache');

    // Verify restore to builtin
    const restored = kp.restore();
    assert.equal(restored.id, 'builtin');
  } finally {
    await kernel?.close?.();
    safeRm(tmpRoot);
  }
});

const EXT_ZIPS = [
  { file: 'agentsoul-dejavu-1.0.0.zip', name: 'agentsoul-dejavu', expectedCaps: 4 },
  { file: 'agentsoul-charter-guard-ark-1.0.0.zip', name: 'agentsoul-charter-guard-ark', expectedCaps: 4 },
  { file: 'agentsoul-mo-ledger-1.0.0.zip', name: 'agentsoul-mo-ledger', expectedCaps: 4 },
  { file: 'agentsoul-fishpond-guard-1.0.0.zip', name: 'agentsoul-fishpond-guard', expectedCaps: 3, hasReflex: true },
];

test('3. Real SurfCore zip.js + extension-inspect.mjs + butler/policy.js + reflex-bundle-contract.mjs + live execution on all 4 ZIPs', { skip: hostSkip }, async () => {
  const { extractCheckedZip } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'kernel', 'store', 'zip.js')).href);
  const { inspectExtensionDirectory } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'tools', 'extension-inspect.mjs')).href);
  const { evaluateButlerPolicy } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'kernel', 'butler', 'policy.js')).href);
  const { planReflexSelection } = await import(pathToFileURL(path.join(SURFCORE_REPO, 'tools', 'reflex-bundle-contract.mjs')).href);

  const tmpRoot = makeTempDir('sc-ext-e2e-');
  try {
    const extractedDirs = {};

    // A. Extract all 4 ZIPs via real SurfCore extractCheckedZip and inspect with real inspectExtensionDirectory
    for (const spec of EXT_ZIPS) {
      const zipPath = path.join(DIST_DIR, spec.file);
      const outDir = path.join(tmpRoot, spec.name);
      const extRes = await extractCheckedZip(zipPath, outDir);
      assert.ok(extRes.entries >= 6, `${spec.file} must have >= 6 entries`);

      const inspected = inspectExtensionDirectory(outDir);
      assert.equal(inspected.ok, true, `inspectExtensionDirectory failed for ${spec.name}: ${JSON.stringify(inspected)}`);
      assert.equal(inspected.manifest.capabilities.length, spec.expectedCaps, `${spec.name} capability count mismatch`);

      if (spec.hasReflex) {
        assert.ok(inspected.reflexBundle && inspected.reflexBundle.ok === true, 'fishpond-guard reflexBundle must pass inspectExtensionDirectory');
      }
      extractedDirs[spec.name] = { dir: outDir, inspected };
    }

    // B. Level-1 Butler Policy real evaluation (mo.promise & ark.export)
    {
      const moCap = extractedDirs['agentsoul-mo-ledger'].inspected.manifest.capabilities.find(c => c.id === 'mo.promise');
      assert.equal(moCap.gate.level, 1);
      assert.equal(
        evaluateButlerPolicy({ capability: moCap, request: { scope: { isOwner: true }, parameters: { humanSigned: true, commitmentLevel: 'binding' } } }).decision,
        'allow'
      );
      assert.equal(
        evaluateButlerPolicy({ capability: moCap, request: { scope: { isOwner: false }, parameters: { humanSigned: true, commitmentLevel: 'binding' } } }).decision,
        'deny'
      );

      const arkCap = extractedDirs['agentsoul-charter-guard-ark'].inspected.manifest.capabilities.find(c => c.id === 'ark.export');
      assert.equal(arkCap.gate.level, 1);
      assert.equal(
        evaluateButlerPolicy({ capability: arkCap, request: { scope: { isOwner: true }, parameters: { includeSecrets: false, maxFiles: 10 } } }).decision,
        'allow'
      );
      assert.equal(
        evaluateButlerPolicy({ capability: arkCap, request: { scope: { isOwner: true }, parameters: { includeSecrets: true, maxFiles: 10 } } }).decision,
        'deny'
      );
    }

    // C. Real Reflex Selection & Conflict Validation on extracted fishpond-guard
    {
      const fp = extractedDirs['agentsoul-fishpond-guard'];
      const reflexDoc = JSON.parse(fs.readFileSync(path.join(fp.dir, 'reflex.json'), 'utf8'));
      const bothEnabled = reflexDoc.arcs.map(a => ({
        id: a.id,
        enabled: true,
        parameters: Object.fromEntries(a.parameters.map(p => [p.id, p.default])),
      }));
      const conflictPlan = planReflexSelection(
        reflexDoc,
        {
          identity: fp.inspected.identity,
          manifest: fp.inspected.manifest,
          files: fp.inspected.files,
          entry: fp.inspected.pack.entry,
        },
        bothEnabled
      );
      assert.equal(conflictPlan.ok, false, 'Enabling both mutually conflicting reflex arcs MUST fail');
    }

    // D. Live synchronous createExtension + open + all 15 nativeCapabilities + close on extracted directories
    const ctxStub = { emit: async () => ({ ok: true }) };
    const scopeOwner = { isOwner: true, channel: 'dm-test', actor: 'owner-1' };

    // D1. agentsoul-dejavu
    {
      const mod = await import(pathToFileURL(path.join(extractedDirs['agentsoul-dejavu'].dir, 'adapter', 'index.mjs')).href);
      const dataDir = path.join(tmpRoot, 'data-dejavu');
      fs.mkdirSync(dataDir, { recursive: true });
      const ext = mod.createExtension({ authority: {}, manifestDigest: 'd1', dataDir });
      assert.ok(!(ext instanceof Promise), 'dejavu createExtension MUST be synchronous');
      await ext.pack.open(ctxStub);

      const ex1 = await ext.nativeCapabilities['dejavu.extract']({
        subject: 'release-branch',
        claim: 'use pre-release branch for v0.8.11',
        topic: 'surfcore',
      }, { scope: scopeOwner, requestId: 'req-1' });
      assert.equal(ex1.ok, true);

      const rec = await ext.nativeCapabilities['dejavu.recall']({ query: 'pre-release', limit: 5 }, { scope: scopeOwner, requestId: 'req-2' });
      assert.ok(rec.cards.length >= 1);

      const armed = await ext.nativeCapabilities['dejavu.arm']({ channel: 'dm-test', cardIds: [ex1.card.id], ttlMs: 60000 }, { scope: scopeOwner, requestId: 'req-3' });
      assert.equal(armed.ok, true);

      const c1 = await ext.nativeCapabilities['dejavu.consume']({ tokenId: armed.tokenId }, { scope: scopeOwner, requestId: 'req-4' });
      assert.equal(c1.ok, true);
      const c2 = await ext.nativeCapabilities['dejavu.consume']({ tokenId: armed.tokenId }, { scope: scopeOwner, requestId: 'req-5' });
      assert.equal(c2.ok, false, 'Second consume of armed token MUST fail (Arm-and-Fire)');

      const closed = await ext.pack.close();
      assert.equal(closed.ok, true);
    }

    // D2. agentsoul-mo-ledger
    {
      const mod = await import(pathToFileURL(path.join(extractedDirs['agentsoul-mo-ledger'].dir, 'adapter', 'index.mjs')).href);
      const dataDir = path.join(tmpRoot, 'data-mo');
      fs.mkdirSync(dataDir, { recursive: true });
      const ext = mod.createExtension({ authority: {}, manifestDigest: 'd2', dataDir });
      assert.ok(!(ext instanceof Promise), 'mo-ledger createExtension MUST be synchronous');
      await ext.pack.open(ctxStub);

      const badRef = await ext.nativeCapabilities['mo.append']({
        kind: 'fact', summary: 'test', ref: 'invalid:123',
      }, { scope: scopeOwner, requestId: 'mo-1' });
      assert.equal(badRef.ok, false, 'Invalid ref prefix MUST be rejected');

      const blockedPromise = await ext.nativeCapabilities['mo.append']({
        kind: 'promise', summary: 'sneak promise', ref: 'session:1',
      }, { scope: scopeOwner, requestId: 'mo-2' });
      assert.equal(blockedPromise.ok, false, 'mo.append MUST refuse promise kind');

      const appended = await ext.nativeCapabilities['mo.append']({
        kind: 'fact',
        summary: 'API token sk-1234567890abcdefghijklmno redacted',
        ref: 'session:test-1',
      }, { scope: scopeOwner, requestId: 'mo-3' });
      assert.equal(appended.ok, true);
      assert.ok(appended.redactedCount >= 1);
      assert.ok(!appended.entry.summary.includes('sk-1234567890'));

      const promised = await ext.nativeCapabilities['mo.promise']({
        summary: 'Deliver MIT packs after QA gate',
        ref: `墨:${appended.entry.seq}`,
        humanSigned: true,
        signerId: 'owner-1',
        butlerReceipt: 'receipt-ed25519-001',
        commitmentLevel: 'binding',
      }, { scope: scopeOwner, requestId: 'mo-4' });
      assert.equal(promised.ok, true);

      const listed = await ext.nativeCapabilities['mo.list']({ limit: 10 }, { scope: scopeOwner, requestId: 'mo-5' });
      assert.equal(listed.entries.length, 2);

      const traced = await ext.nativeCapabilities['mo.trace']({ seq: promised.entry.seq }, { scope: scopeOwner, requestId: 'mo-6' });
      assert.equal(traced.ok, true);

      const closed = await ext.pack.close();
      assert.equal(closed.ok, true);
    }

    // D3. agentsoul-charter-guard-ark
    {
      const mod = await import(pathToFileURL(path.join(extractedDirs['agentsoul-charter-guard-ark'].dir, 'adapter', 'index.mjs')).href);
      const dataDir = path.join(tmpRoot, 'data-cga');
      fs.mkdirSync(dataDir, { recursive: true });
      const ext = mod.createExtension({ authority: {}, manifestDigest: 'd3', dataDir });
      assert.ok(!(ext instanceof Promise), 'charter-guard-ark createExtension MUST be synchronous');
      await ext.pack.open(ctxStub);

      const auditNested = await ext.nativeCapabilities['guard.audit']({
        payload: JSON.stringify({ inner: JSON.stringify({ secret: 'sk-abcdefghijklmnopqrstuvwxyz123456' }) }),
      }, { scope: scopeOwner, requestId: 'cg-1' });
      assert.equal(auditNested.verdict, 'block');

      const budget = await ext.nativeCapabilities['persona.budget']({
        anchor: 'TestAgent',
        sections: [
          { id: 'identity', layer: 'CORE', text: 'Identity Anchor: TestAgent' },
          { id: 'task', layer: 'WORK', text: 'Current task: verify packs' },
          { id: 'bg', layer: 'CONTEXT', text: 'x'.repeat(500) },
        ],
        budgetChars: 120,
      }, { scope: scopeOwner, requestId: 'cg-2' });
      assert.ok(budget.rendered.includes('Identity Anchor: TestAgent'), 'CORE section MUST NOT be dropped');
      assert.equal(budget.checkSelf.ok, true, 'checkSelf should pass for clean anchored persona');

      // Fail-closed secret scan on ark.export
      const secretExport = await ext.nativeCapabilities['ark.export']({
        bundleName: 'bad-bundle',
        includeSecrets: false,
        maxFiles: 10,
        files: [{ path: 'notes.md', content: 'ghp_1234567890abcdefghijklmnopqrstuvwx' }],
      }, { scope: scopeOwner, requestId: 'cg-3' });
      assert.equal(secretExport.ok, false, 'ark.export MUST fail-closed on secret');

      // Clean export + verify
      const cleanExport = await ext.nativeCapabilities['ark.export']({
        bundleName: 'clean-bundle',
        includeSecrets: false,
        maxFiles: 10,
        files: [{ path: 'notes.md', content: 'Clean portable persona memory.' }],
      }, { scope: scopeOwner, requestId: 'cg-4' });
      assert.equal(cleanExport.ok, true);

      const verified = await ext.nativeCapabilities['ark.verify']({
        bundleId: cleanExport.bundleId,
      }, { scope: scopeOwner, requestId: 'cg-5' });
      assert.equal(verified.ok, true, `ark.verify failed: ${JSON.stringify(verified)}`);
      assert.equal(verified.verifiedFiles, 1);

      const verifiedByDir = await ext.nativeCapabilities['ark.verify']({
        arkDir: cleanExport.outputDir,
      }, { scope: scopeOwner, requestId: 'cg-6' });
      assert.equal(verifiedByDir.ok, true);

      const closed = await ext.pack.close();
      assert.equal(closed.ok, true);
    }

    // D4. agentsoul-fishpond-guard
    {
      const mod = await import(pathToFileURL(path.join(extractedDirs['agentsoul-fishpond-guard'].dir, 'adapter', 'index.mjs')).href);
      const dataDir = path.join(tmpRoot, 'data-fp');
      fs.mkdirSync(dataDir, { recursive: true });
      const ext = mod.createExtension({ authority: {}, manifestDigest: 'd4', dataDir });
      assert.ok(!(ext instanceof Promise), 'fishpond-guard createExtension MUST be synchronous');
      await ext.pack.open(ctxStub);

      const fishDecision = await ext.nativeCapabilities['fishpond.decide']({
        groupId: 'grp-1',
        senderId: 'bot-9',
        senderTitle: '鱼',
        mentioned: false,
        isOwner: false,
        topicRelevance: 0.9,
      }, { scope: scopeOwner, requestId: 'fp-1' });
      assert.equal(fishDecision.allow, false);
      assert.equal(fishDecision.reason, 'fish_title_ignored');

      const ob1 = await ext.nativeCapabilities['fishpond.outbox.begin']({
        idempotencyKey: 'msg-unique-1',
        channel: 'grp-1',
        payloadSummary: 'hello',
      }, { scope: scopeOwner, requestId: 'fp-2' });
      assert.equal(ob1.action, 'send');

      const settled = await ext.nativeCapabilities['fishpond.outbox.settle']({
        idempotencyKey: 'msg-unique-1',
        status: 'unconfirmed',
        errorCode: 'ECONNRESET',
      }, { scope: scopeOwner, requestId: 'fp-3' });
      assert.equal(settled.ok, true, `settle failed: ${JSON.stringify(settled)}`);

      const obRetry = await ext.nativeCapabilities['fishpond.outbox.begin']({
        idempotencyKey: 'msg-unique-1',
        channel: 'grp-1',
        payloadSummary: 'hello',
      }, { scope: scopeOwner, requestId: 'fp-4' });
      assert.equal(obRetry.action, 'hold_unconfirmed', 'unconfirmed message MUST NEVER auto-resend');

      const closed = await ext.pack.close();
      assert.equal(closed.ok, true);
    }
  } finally {
    safeRm(tmpRoot);
  }
});

test('4. Security regression suite (fail-closed scope, no-dataDir ark.verify, SQLite promise immutability, circular guard, ZIP drive letter)', async () => {
  const { createStrictZipBuffer } = await import(pathToFileURL(path.join(REPO_ROOT, 'cli', 'surfcore-pack-dev.mjs')).href);
  assert.throws(() => createStrictZipBuffer([{ name: 'C:/evil.txt', data: Buffer.from('x') }]), /Invalid ZIP entry path/);

  const cgaMod = await import(pathToFileURL(path.join(REPO_ROOT, 'packages', 'charter-guard-ark', 'adapter', 'index.mjs')).href);
  const noDirExt = cgaMod.createExtension({});
  // HIGH-1: omitted scope must fail-closed
  const noScopeExport = await noDirExt.nativeCapabilities['ark.export']({
    bundleName: 'x', includeSecrets: false, maxFiles: 1, files: [{ path: 'a.txt', content: 'hi' }],
  });
  assert.equal(noScopeExport.ok, false);
  assert.equal(noScopeExport.reason, 'owner_required');

  // HIGH-2: ark.verify without dataDir must reject disk paths
  const diskNoDataDir = await noDirExt.nativeCapabilities['ark.verify']({ arkDir: REPO_ROOT });
  assert.equal(diskNoDataDir.ok, false);

  // MEDIUM-6: maxUnpackDepth=0 honored & circular object does not stack overflow
  const depthZero = await noDirExt.nativeCapabilities['guard.audit']({
    payload: JSON.stringify({ note: 'harmless' }),
    maxUnpackDepth: 0,
  });
  assert.equal(depthZero.unpackedDepth, 0);
  const circular = { name: 'loop' };
  circular.self = circular;
  const circRes = await noDirExt.nativeCapabilities['guard.audit']({ payload: circular });
  assert.equal(circRes.verdict, 'pass');

  // HIGH-3: SQLite promise trigger blocks \t/\n whitespace & UPDATE/DELETE immutability
  const { DatabaseSync } = await import('node:sqlite');
  const { initMoLedgerSchema } = await import(pathToFileURL(path.join(REPO_ROOT, 'packages', 'mo-ledger', 'module', 'schema.mjs')).href);
  const db = new DatabaseSync(':memory:');
  try {
    initMoLedgerSchema(db);
    assert.throws(() => {
      db.prepare(`INSERT INTO mo_entries (kind, summary, ref, human_signed, signer_id, butler_receipt, created_at)
                  VALUES ('promise', 'sneak', 'session:1', 1, '\t', '\n', 1)`).run();
    }, /mo_ledger_promise_gate/);
    db.prepare(`INSERT INTO mo_entries (kind, summary, ref, human_signed, signer_id, butler_receipt, created_at)
                VALUES ('promise', 'real', 'session:1', 1, 'owner-1', 'rcpt-1', 1)`).run();
    assert.throws(() => {
      db.prepare(`UPDATE mo_entries SET summary = 'tampered' WHERE seq = 1`).run();
    }, /immutable/);
    assert.throws(() => {
      db.prepare(`UPDATE mo_entries SET kind = 'fact' WHERE seq = 1`).run();
    }, /immutable/);
    assert.throws(() => {
      db.prepare(`DELETE FROM mo_entries WHERE seq = 1`).run();
    }, /cannot be deleted/);
  } finally {
    db.close();
  }

  // MEDIUM-4: fishpond.decide accepts mentioned: true alias
  const fpMod = await import(pathToFileURL(path.join(REPO_ROOT, 'packages', 'fishpond-guard', 'adapter', 'index.mjs')).href);
  const fpExt = fpMod.createExtension({});
  const dec = await fpExt.nativeCapabilities['fishpond.decide']({
    groupId: 'g1', senderId: 'bot-1', senderTitle: '鱼', mentioned: true, isOwner: false, topicRelevance: 0.9,
  });
  assert.equal(dec.allow, true);
  await fpExt.pack.close();
});
