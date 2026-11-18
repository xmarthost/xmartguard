// End-to-end: the real Go agent binary enrolls, connects over WebSocket,
// reports inventory/metrics, answers commands and stops when revoked.
import { spawn, execFile, execFileSync, type ChildProcess } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, startHarness, waitFor, type Harness } from './helpers.js';

/**
 * Website files belong to a hosting account, not root (the agent never
 * scans root's files): give test files to "nobody" when running as root.
 */
function asAccount(p: string) {
  if (process.getuid?.() !== 0) return;
  execFileSync('chown', ['-R', '65534:65534', p]);
}

const repo = path.resolve(import.meta.dirname, '..', '..');
const agentBin = path.join(os.tmpdir(), 'xg-agent-e2e');

let h: Harness;
let c: Client;
let confDir: string;
let stateDir: string;
let webDir: string;
let proc: ChildProcess | null = null;
let serverId = '';

beforeAll(async () => {
  execFileSync('go', ['build', '-o', agentBin, './cmd/xpguard-agent'], { cwd: path.join(repo, 'agent'), stdio: 'inherit' });
  h = await startHarness({ metricsIntervalSeconds: 5 });
  c = new Client(h.url);
  await c.login();
  confDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xg-conf-'));
  stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xg-state-'));
  webDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xg-web-'));
}, 120_000);

afterAll(async () => {
  proc?.kill('SIGTERM');
  await h.close();
  for (const d of [confDir, stateDir, webDir]) fs.rmSync(d, { recursive: true, force: true });
});

// Async: the portal runs in this same process, so a sync exec would deadlock.
const run = async (args: string[], e: NodeJS.ProcessEnv) => (await promisify(execFile)(agentBin, args, { env: e })).stdout;

const env = () => ({ ...process.env, XG_CONFIG_DIR: confDir, XG_STATE_DIR: stateDir, XG_SOCKET: path.join(stateDir, 'agent.sock') });

const cmd = (action: string, body: unknown = {}) => c.req('POST', `/api/servers/${serverId}/agent/${action}`, body);

describe('agent end-to-end', () => {
  it('enrolls with a one-time token', async () => {
    const { body } = await c.req('POST', '/api/enrollment-tokens', {});
    const out = await run(['enroll', '--server', h.url, '--token', body.token], env());
    expect(out).toMatch(/Enrolled\. Server ID: /);
    const cfg = JSON.parse(fs.readFileSync(path.join(confDir, 'agent.json'), 'utf8'));
    serverId = cfg.server_id;
    // Keep the dev/CI host's firewall untouched by the test agent.
    fs.writeFileSync(path.join(confDir, 'settings.json'), JSON.stringify({ firewall: { enabled: false }, scanner: { realtime: false, daily_scan: false, weekly_scan: false }, waf: { enabled: false }, cms: { enabled: false }, domain_reputation: { enabled: false }, osm: { enabled: false } }));
    expect(fs.statSync(path.join(confDir, 'identity.key')).mode & 0o777).toBe(0o600);
    // Token is single-use: a second enroll must fail.
    await expect(run(['enroll', '--force', '--server', h.url, '--token', body.token], env())).rejects.toThrow(/already used/);
  });

  it('connects and reports inventory and metrics', async () => {
    proc = spawn(agentBin, ['run'], { env: env(), stdio: ['ignore', 'ignore', 'pipe'] });
    const srv = await waitFor(async () => {
      const r = await c.req('GET', `/api/servers/${serverId}`);
      return r.body.server?.online && r.body.server.last_metrics ? r.body.server : null;
    }, 15_000);
    expect(srv.hostname).toBe(os.hostname());
    expect(srv.inventory.cpu_cores).toBeGreaterThan(0);
    expect(srv.last_metrics.mem_total).toBeGreaterThan(0);
    expect(Array.isArray(srv.last_metrics.top_processes)).toBe(true);
    const ov = await c.req('GET', '/api/overview');
    expect(ov.body.servers_online).toBe(1);
  });

  it('persists metrics history', async () => {
    const r = await waitFor(async () => {
      const m = await c.req('GET', `/api/servers/${serverId}/metrics?range=1h`);
      return m.body.points?.length ? m : null;
    });
    expect(r.body.points[0]).toHaveProperty('cpu');
  });

  it('answers ping and live-mode commands', async () => {
    const ping = await c.req('POST', `/api/servers/${serverId}/ping`, {});
    expect(ping.status).toBe(200);
    expect(ping.body.data.pong).toBe(true);
    const live = await c.req('POST', `/api/servers/${serverId}/live`, {});
    expect(live.body.live_seconds).toBe(120);
  });

  it('runs a path scan and manages findings through the portal', async () => {
    const shell = ['<?php sys', 'tem($_GET["c"]); ?>'].join('');
    fs.mkdirSync(path.join(webDir, 'up'), { recursive: true });
    fs.writeFileSync(path.join(webDir, 'up', 'x.php'), shell);
    fs.writeFileSync(path.join(webDir, 'index.php'), '<?php echo "hello";');
    asAccount(webDir);
    const start = await cmd('scan.start', { kind: 'path', path: webDir });
    expect(start.status).toBe(200);
    const scan = await waitFor(async () => {
      const r = await cmd('scan.list');
      const s = r.body.scans.find((x: any) => x.id === start.body.id);
      return s && s.status === 'completed' ? s : null;
    }, 15_000);
    expect(scan).toMatchObject({ files: 2, infected: 1, initiator: 'owner@example.com' });
    const f = await cmd('findings.list', { scan_id: scan.id });
    expect(f.body.total).toBe(1);
    const finding = f.body.findings[0];
    expect(finding.signature).toMatch(/^PHP\.Backdoor\./);
    // Viruses are quarantined at once by default.
    expect(finding.status).toBe('quarantined');
    expect(fs.existsSync(path.join(webDir, 'up', 'x.php'))).toBe(false);
    const r = await cmd('finding.action', { ids: [finding.id], action: 'restore' });
    expect(r.body.done).toBe(1);
    expect(fs.readFileSync(path.join(webDir, 'up', 'x.php'), 'utf8')).toBe(shell);
    const q = await cmd('finding.action', { ids: [finding.id], action: 'quarantine' });
    expect(q.body.done).toBe(1);
    expect(fs.existsSync(path.join(webDir, 'up', 'x.php'))).toBe(false);
    await cmd('finding.action', { ids: [finding.id], action: 'restore' });
    expect((await cmd('scan.start', { kind: 'path', path: '/etc' })).status).toBe(409);
    const stats = await cmd('stats.get');
    expect(stats.body.summary.scanner.threats_total).toBe(1);
  });

  it('exports the xPGuard Learning files from the agents', async () => {
    const r = await fetch(`${h.url}/api/learning/export?kind=detections&hours=1`, { headers: { cookie: c.cookie } });
    expect(r.status).toBe(200);
    expect(r.headers.get('content-disposition')).toContain('xpguard-learning-detections-1h-');
    const text = await r.text();
    const lines = text.trim().split('\n');
    expect(lines[0]).toMatch(/^row_type,server,/);
    expect(lines.some((l) => l.startsWith('server,'))).toBe(true);
    expect(lines.some((l) => l.startsWith('group,') && l.includes('PHP.Backdoor.'))).toBe(true);
    expect(lines.some((l) => l.startsWith('example,') && l.includes('x.php'))).toBe(true);
    const w = await fetch(`${h.url}/api/learning/export?kind=waf&hours=12`, { headers: { cookie: c.cookie } });
    expect(w.status).toBe(200);
    expect((await w.text()).split('\n')[0]).toMatch(/^row_type,server,.*rule_id/);
  });

  it('reads and updates settings with validation', async () => {
    const g = await cmd('settings.get');
    expect(g.body.settings.scanner.virus_action).toBe('quarantine');
    expect(g.body.settings.firewall.provider).toBe('iptables');
    const bad = await cmd('settings.set', { scanner: { virus_action: 'explode' } });
    expect(bad.status).toBe(409);
    const ok = await cmd('settings.set', { scanner: { virus_action: 'quarantine', whitelist_users: ['bob'] } });
    expect(ok.body.settings.scanner.virus_action).toBe('quarantine');
    expect((await cmd('settings.get')).body.settings.scanner.whitelist_users).toEqual(['bob']);
  });

  it('manages firewall lists and IP checks', async () => {
    expect((await cmd('fw.add', { kind: 'deny', addr: '198.51.100.0/24', comment: 'test' })).status).toBe(200);
    expect((await cmd('fw.add', { kind: 'deny', addr: 'not-an-ip' })).status).toBe(409);
    const chk = await cmd('fw.check', { ip: '198.51.100.9' });
    expect(chk.body.status).toBe('blocked');
    const list = await cmd('fw.list', { kind: 'deny' });
    expect(list.body.rules.map((r: any) => r.cidr)).toEqual(['198.51.100.0/24']);
    const ev = await cmd('fw.events');
    expect(ev.body.total).toBe(1);
    expect((await cmd('fw.unblock', { addr: '198.51.100.0/24' })).status).toBe(200);
    expect((await cmd('fw.check', { ip: '198.51.100.9' })).body.status).toBe('none');
  });

  it('asks the portal AI, trims injected code and serves xgcli', async () => {
    // A fake OpenAI-compatible API: marks lines with eval( as injected.
    const calls: any[] = [];
    const api = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (d) => (raw += d));
      req.on('end', () => {
        const body = JSON.parse(raw || '{}');
        calls.push(body);
        const user: string = body.messages?.[1]?.content ?? '';
        const results = [...user.matchAll(/<file id=(\d+)[^>]*>\n([\s\S]*?)\n<\/file[^>]*>/g)].map(([, id, text]) => {
          const bad = text.split('\n').filter((l) => l.includes('eval(')).map((l) => Number(l.split('|')[0]));
          return bad.length
            ? { id, verdict: 'malicious', confidence: 96, reason: 'eval of POST data added to a plugin', injected: true, cut: bad.map((n) => ({ from: n, to: n })) }
            : { id, verdict: 'clean', confidence: 90, reason: 'ordinary code', injected: false, cut: [] };
        });
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ results }) } }], usage: { prompt_tokens: 50, completion_tokens: 10 } }));
      });
    });
    await new Promise<void>((r) => api.listen(0, '127.0.0.1', r));
    try {
      const url = `http://127.0.0.1:${(api.address() as any).port}/v1`;
      expect((await c.req('POST', '/api/ai/providers', { kind: 'custom', name: 'Fake Gemini', base_url: url, api_key: 'k', model: 'm', priority: 1 })).status).toBe(200);
      const set = await cmd('settings.set', { ai: { enabled: true, provider: 'portal', learn: true }, scanner: { trim: true, virus_action: 'notify' } });
      expect(set.status).toBe(200);

      const legit = ['function my_plugin_init() {', "  add_action('init', 'my_plugin_setup');", '}', ...Array.from({ length: 40 }, (_, i) => `// plugin line ${i}`)].join('\n');
      const injected = ['<?php @ev', "al($_POST['x']); ?>"].join('') + '\n<?php\n' + legit + '\n';
      const dir = path.join(webDir, 'plugin');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'plugin.php'), injected);
      asAccount(dir);
      const start = await cmd('scan.start', { kind: 'path', path: dir });
      const trimmed = await waitFor(async () => {
        const r = await cmd('findings.list', { scan_id: start.body.id });
        const f = r.body.findings?.[0];
        return f && f.status === 'trimmed' ? f : null;
      }, 30_000);
      expect(trimmed.ai_verdict).toBe('malicious');
      expect(trimmed.ai_injected).toBe(true);
      // The site keeps running with only the injected line removed.
      expect(fs.readFileSync(path.join(dir, 'plugin.php'), 'utf8')).toBe('<?php\n' + legit + '\n');
      // The original is viewable from the logs, with the AI's cut marked.
      const content = await cmd('finding.content', { id: trimmed.id });
      expect(content.body.content).toBe(injected);
      expect(content.body.ai.cut).toEqual([{ from: 1, to: 1 }]);
      // The request carried an excerpt with line numbers, not the raw file.
      expect(calls[0].messages[1].content).toContain("1|<?php @ev");
      // The verdict joined the fleet's knowledge base.
      const kb = await c.req('GET', '/api/ai/kb?verdict=malicious');
      expect(kb.body.entries[0]).toMatchObject({ name: 'plugin.php', injected: true });

      // xgcli talks to the same agent over the local socket.
      const status = await run(['cli', 'status'], env());
      expect(status).toContain('AI scanner');
      expect(status).toMatch(/portal/);
      const logs = await run(['cli', 'logs', '--status', 'trimmed'], env());
      expect(logs).toContain('plugin.php');
      const view = await run(['cli', 'view', String(trimmed.id)], env());
      expect(view).toMatch(/^>\s+1 \| <\?php @eval/m);
      await run(['cli', 'whitelist', '--user', '--add', 'carol'], env());
      expect((await cmd('settings.get')).body.settings.scanner.whitelist_users).toContain('carol');
    } finally {
      api.close();
    }
  }, 60_000);

  it('rejects unknown actions and enforces roles on agent commands', async () => {
    expect((await cmd('shell.exec', { cmd: 'id' })).status).toBe(404);
    await c.req('POST', '/api/users', { email: 'v2@example.com', password: 'viewer-password-2', role: 'viewer' });
    const viewer = new Client(h.url);
    await viewer.login('v2@example.com', 'viewer-password-2');
    expect((await viewer.req('POST', `/api/servers/${serverId}/agent/findings.list`, {})).status).toBe(200);
    expect((await viewer.req('POST', `/api/servers/${serverId}/agent/scan.start`, { kind: 'full' })).status).toBe(403);
    expect((await viewer.req('POST', `/api/servers/${serverId}/agent/settings.set`, {})).status).toBe(403);
  });

  it('rejects a WebSocket session signed with the wrong key', async () => {
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'xg-conf2-'));
    const { body } = await c.req('POST', '/api/enrollment-tokens', {});
    await run(['enroll', '--server', h.url, '--token', body.token], { ...process.env, XG_CONFIG_DIR: other, XG_STATE_DIR: path.join(other, 'state'), XG_SOCKET: path.join(other, 'agent.sock') });
    // Point the second identity at the first server's id: auth must fail.
    const cfgPath = path.join(other, 'agent.json');
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
    cfg.server_id = serverId;
    fs.writeFileSync(cfgPath, JSON.stringify(cfg));
    fs.writeFileSync(path.join(other, 'settings.json'), JSON.stringify({ firewall: { enabled: false }, scanner: { realtime: false, daily_scan: false, weekly_scan: false }, waf: { enabled: false }, cms: { enabled: false }, domain_reputation: { enabled: false }, osm: { enabled: false } }));
    const imposter = spawn(agentBin, ['run'], { env: { ...process.env, XG_CONFIG_DIR: other, XG_STATE_DIR: path.join(other, 'state'), XG_SOCKET: path.join(other, 'agent.sock') }, stdio: ['ignore', 'ignore', 'pipe'] });
    let log = '';
    imposter.stderr!.on('data', (d) => (log += d));
    await waitFor(async () => log.includes('authentication failed'), 10_000);
    imposter.kill('SIGTERM');
    fs.rmSync(other, { recursive: true, force: true });
    // Real agent is still the one online.
    expect((await c.req('GET', `/api/servers/${serverId}`)).body.server.online).toBe(true);
  });

  it('limits unauthenticated sockets per server and oversized messages (audit A7 F12, F17)', async () => {
    const { default: WebSocket } = await import('ws');
    const wsURL = `${h.url.replace(/^http/, 'ws')}/api/agent/ws?server_id=${serverId}`;
    const open = () =>
      new Promise<{ ws: InstanceType<typeof WebSocket> | null; status: number }>((resolve) => {
        const ws = new WebSocket(wsURL);
        ws.once('message', () => resolve({ ws, status: 101 }));
        ws.once('unexpected-response', (_req, res) => resolve({ ws: null, status: res.statusCode ?? 0 }));
        ws.once('error', () => resolve({ ws: null, status: 0 }));
      });
    const socks = [await open(), await open(), await open()];
    expect(socks.map((x) => x.status)).toEqual([101, 101, 101]);
    expect((await open()).status).toBe(429);
    // A large message before auth closes the socket.
    const closed = new Promise<number>((resolve) => socks[0].ws!.once('close', (code) => resolve(code)));
    socks[0].ws!.send(JSON.stringify({ type: 'auth', pad: 'x'.repeat(20_000) }));
    expect(await closed).toBe(4008);
    for (const x of socks) x.ws?.close();
    // The real agent stays connected.
    expect((await c.req('GET', `/api/servers/${serverId}`)).body.server.online).toBe(true);
  });

  it('shares automatic bans through the IPDB and distributes the list', async () => {
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(path.join(stateDir, 'agent.db'));
    db.exec('PRAGMA busy_timeout = 5000');
    const now = Math.floor(Date.now() / 1000);
    const ins = db.prepare('INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?,?,?,?,?,?)');
    for (let i = 0; i < 3; i++) ins.run('203.0.113.50', '5 failed SSH logins', 'bruteforce', now, now + 3600, 'blocked');
    ins.run('10.0.0.5', 'private', 'bruteforce', now, now + 3600, 'blocked');
    ins.run('198.51.100.3', 'manual block', 'manual', now, 0, 'blocked');
    db.prepare('INSERT INTO ipdb_hits (entry, country, hits, pending, first_seen, last_seen) VALUES (?,?,?,?,?,?)')
      .run('192.0.2.77', 'NL', 9, 9, now, now);
    // Scanners the WAF refused are shared too (at most 3 reports per IP), not CRS scores.
    const waf = db.prepare('INSERT INTO waf_events (at, ip, rule_id, msg, action) VALUES (?,?,?,?,?)');
    for (let i = 0; i < 5; i++) waf.run(now, '203.0.113.61', 7700201, 'xPGuard - Access to sensitive file blocked', 'Access denied with code 403 (phase 1)');
    waf.run(now, '203.0.113.62', 949110, 'Inbound Anomaly Score Exceeded', 'Access denied with code 403 (phase 2)');
    db.close();

    await h.ipdb.syncServer(serverId);
    const rep = await h.pool.query('SELECT host(ip) AS ip, source FROM ipdb_reports WHERE server_id = $1', [serverId]);
    expect(rep.rows.filter((r) => r.source !== 'waf-probe').map((r) => r.ip)).toEqual(['203.0.113.50', '203.0.113.50', '203.0.113.50']);
    expect(rep.rows.filter((r) => r.source === 'waf-probe').map((r) => r.ip)).toEqual(['203.0.113.61', '203.0.113.61', '203.0.113.61']);
    expect(Number((await h.pool.query('SELECT ipdb_probe_cursor FROM servers WHERE id = $1', [serverId])).rows[0].ipdb_probe_cursor)).toBeGreaterThan(0);
    // One server is one witness: the fleet lists an address a second
    // server reported too (2026-11-18).
    await h.ipdb.rebuild();
    expect(h.ipdb.entries).not.toContain('203.0.113.50');
    const { rows: other } = await h.pool.query(
      "INSERT INTO servers (account_id, hostname, public_key) SELECT account_id, 'second-witness', 'x' FROM servers WHERE id = $1 RETURNING id, account_id",
      [serverId],
    );
    await h.pool.query(
      "INSERT INTO ipdb_reports (ip, server_id, account_id, source, reason) VALUES ('203.0.113.50', $1, $2, 'bruteforce', 'test'), ('203.0.113.61', $1, $2, 'waf-probe', 'test')",
      [other[0].id, other[0].account_id],
    );
    await h.ipdb.rebuild();
    expect(h.ipdb.entries).toContain('203.0.113.50');
    expect(h.ipdb.entries).toContain('203.0.113.61');

    // A person behind 203.0.113.61 solved the CAPTCHA: off the shared list,
    // until a server reports the address again.
    const db2 = new DatabaseSync(path.join(stateDir, 'agent.db'));
    db2.exec('PRAGMA busy_timeout = 5000');
    db2.prepare('INSERT INTO ipdb_solved (ip, at) VALUES (?, ?)').run('203.0.113.61', now + 1);
    db2.close();
    await h.ipdb.syncServer(serverId);
    await h.ipdb.rebuild();
    expect(h.ipdb.entries).not.toContain('203.0.113.61');
    expect(h.ipdb.entries).toContain('203.0.113.50');
    expect((await h.pool.query("SELECT count(*)::int AS n FROM ipdb_cleared WHERE ip = '203.0.113.61'")).rows[0].n).toBe(1);
    const db3 = new DatabaseSync(path.join(stateDir, 'agent.db'));
    db3.exec('PRAGMA busy_timeout = 5000');
    for (let i = 0; i < 3; i++) db3.prepare('INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?,?,?,?,?,?)').run('203.0.113.61', 'brute force again', 'bruteforce', now + 10, now + 3600, 'blocked');
    db3.close();
    await h.ipdb.syncServer(serverId);
    await h.ipdb.rebuild();
    expect(h.ipdb.entries).toContain('203.0.113.61');

    // Second round: the agent's list is stale, so the portal pushes it.
    await h.ipdb.syncServer(serverId);
    expect(fs.readFileSync(path.join(stateDir, 'ipdb.txt'), 'utf8')).toContain('203.0.113.50');
    const st = await cmd('ipdb.status');
    expect(st.body.version).toBe(h.ipdb.version);
    expect(st.body.entries).toBeGreaterThanOrEqual(1);

    // A list larger than one agent message (4 MB) arrives in parts.
    await h.pool.query(
      `INSERT INTO ipdb_entries (cidr, source, reason, note)
       SELECT ('45.' || (i >> 16) || '.' || ((i >> 8) & 255) || '.' || (i & 255))::cidr, 'feed', 'test', 'big-test'
         FROM generate_series(1, 320000) AS i`,
    );
    await h.ipdb.rebuild();
    expect(h.ipdb.entries.length).toBeGreaterThan(320000);
    expect(JSON.stringify(h.ipdb.entries).length).toBeGreaterThan(4 << 20);
    await h.ipdb.syncServer(serverId);
    const big = await cmd('ipdb.status');
    expect(big.body.version).toBe(h.ipdb.version);
    expect(big.body.entries).toBe(h.ipdb.entries.length);
    await h.pool.query("DELETE FROM ipdb_entries WHERE note = 'big-test'");
    await h.ipdb.rebuild();
    await h.ipdb.syncServer(serverId);

    const sum = await c.req('GET', '/api/ipdb/summary');
    expect(sum.body.listed).toBe(h.ipdb.entries.length);
    expect(sum.body.servers.find((x: { id: string }) => x.id === serverId).synced).toBe(true);
    expect(sum.body.can_manage).toBe(true);
    const live = await c.req('GET', '/api/ipdb/live');
    expect(live.body.events[0]).toMatchObject({ entry: '192.0.2.77', country: 'NL', hits: 9 });
    expect(sum.body.countries).toEqual([{ country: 'NL', hits: 9, ips: 1 }]);

    const chk = await c.req('GET', '/api/ipdb/check?ip=203.0.113.50');
    expect(chk.body).toMatchObject({ listed: true, reporters: 2 });

    // Operator management: manual entries, whitelist, protection of own servers.
    expect((await c.req('POST', '/api/ipdb/entries', { cidr: '198.51.100.0/24', note: 'bad net' })).status).toBe(200);
    expect(h.ipdb.entries).toContain('198.51.100.0/24');
    const srv = await c.req('GET', `/api/servers/${serverId}`);
    const own = srv.body.server.inventory.ips?.[0] ?? srv.body.server.primary_ip;
    if (own) expect((await c.req('POST', '/api/ipdb/entries', { cidr: own })).status).toBe(400);
    expect((await c.req('POST', '/api/ipdb/entries', { cidr: '1.2.3.4/4' })).status).toBe(400);
    expect((await c.req('POST', '/api/ipdb/whitelist', { cidr: '203.0.113.50' })).status).toBe(200);
    expect(h.ipdb.entries).not.toContain('203.0.113.50');
    expect((await c.req('GET', '/api/ipdb/check?ip=203.0.113.50')).body.listed).toBe(false);
    await c.req('DELETE', '/api/ipdb/whitelist?cidr=203.0.113.50');
    expect(h.ipdb.entries).toContain('203.0.113.50');
    const list = await c.req('GET', '/api/ipdb/entries?source=manual');
    expect(list.body.entries.map((e: { cidr: string }) => e.cidr)).toEqual(['198.51.100.0/24']);
    expect((await c.req('DELETE', '/api/ipdb/entries?cidr=198.51.100.0/24')).status).toBe(200);
    expect(h.ipdb.entries).not.toContain('198.51.100.0/24');
  });

  it('keeps protecting when the server is removed in the portal', async () => {
    // A removed server (or a proxy that answers for the portal) never stops
    // the agent: the scanner, WAF and firewall keep running, and it asks
    // the portal again later.
    expect((await c.req('DELETE', `/api/servers/${serverId}`)).status).toBe(200);
    await new Promise((r) => setTimeout(r, 4000));
    expect(proc!.exitCode).toBeNull();
    // It is not taken back: its connection attempts are refused.
    const ws = await fetch(`${h.url}/api/agent/ws?server_id=${serverId}`);
    expect(ws.status).toBe(404);
    proc!.kill('SIGTERM');
    await new Promise((r) => proc!.once('exit', r));
    proc = null;
  });
});
