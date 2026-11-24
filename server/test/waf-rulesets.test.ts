import crypto from 'node:crypto';
import http from 'node:http';
import zlib from 'node:zlib';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, startHarness, type Harness } from './helpers.js';
import { envelopeMessage } from '../src/agent-sign.js';
import { validateCustomRules } from '../src/waf/rulesets.js';

function makeTgz(files: Record<string, string>): Buffer {
  const parts: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const body = Buffer.from(text);
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write('0000644\0', 100);
    h.write(body.length.toString(8).padStart(11, '0') + '\0', 124);
    h.write('0', 156);
    h.write('        ', 148);
    let sum = 0;
    for (const b of h) sum += b;
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    parts.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  parts.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(parts));
}

const tgz = makeTgz({
  'coreruleset-4.29.0/crs-setup.conf.example': 'SecDefaultAction "phase:1,log,auditlog,pass"\n',
  'coreruleset-4.29.0/rules/REQUEST-901-INITIALIZATION.conf': 'SecAction "id:901001,phase:1,pass,nolog"\n',
  'coreruleset-4.29.0/rules/scanners-user-agents.data': 'sqlmap\n',
  'coreruleset-4.29.0/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.example': '# example\n',
  'coreruleset-4.29.0/tests/regression/x.yaml': 'not a rule',
});
const sha = crypto.createHash('sha256').update(tgz).digest('hex');

let gh: http.Server;
let base = '';
let h: Harness;
let admin: Client;
let serverId = '';
const keys = crypto.generateKeyPairSync('ed25519');
const pub = keys.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');

beforeAll(async () => {
  gh = http.createServer((req, res) => {
    const u = req.url ?? '';
    if (u === '/repos/coreruleset/coreruleset/releases/latest') {
      res.setHeader('content-type', 'application/json');
      return res.end(
        JSON.stringify({
          tag_name: 'v4.29.0',
          published_at: '2026-08-17T10:00:00Z',
          assets: [
            { name: 'coreruleset-4.29.0-minimal.tar.gz', browser_download_url: `${base}/dl/min.tgz` },
            { name: 'coreruleset-4.29.0-minimal.tar.gz.sha256', browser_download_url: `${base}/dl/min.sha256` },
          ],
        }),
      );
    }
    if (u === '/dl/min.tgz') return res.end(tgz);
    if (u === '/dl/min.sha256') return res.end(`${sha}  coreruleset-4.29.0-minimal.tar.gz\n`);
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise<void>((r) => gh.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(gh.address() as AddressInfo).port}`;
  h = await startHarness({ crsApi: base });
  const { rows: acc } = await h.pool.query('SELECT id FROM accounts LIMIT 1');
  const { rows } = await h.pool.query("INSERT INTO servers (account_id, hostname, public_key) VALUES ($1, 'web1', $2) RETURNING id", [acc[0].id, pub]);
  serverId = rows[0].id;
  admin = new Client(h.url);
  await admin.login();
});

afterAll(async () => {
  await h.close();
  gh.close();
});

async function agent(path: string, payload: unknown) {
  const raw = JSON.stringify(payload);
  const ts = String(Math.floor(Date.now() / 1000));
  const signature = crypto.sign(null, Buffer.from(envelopeMessage(serverId, ts, raw)), keys.privateKey).toString('base64');
  const r = await fetch(h.url + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ server_id: serverId, ts, signature, payload: raw }) });
  return { status: r.status, body: await r.json() };
}

const config = (over: Record<string, unknown> = {}) => ({
  xmartguard: { enabled: true },
  crs: { enabled: true, version: 'latest', paranoia: 1, inbound_threshold: 5, outbound_threshold: 4 },
  vendors: [{ id: 'comodo', name: 'Comodo WAF', url: 'https://waf.example/meta_licensed.yaml', enabled: true }],
  custom: { enabled: true, rules: 'SecRule REQUEST_URI "@beginsWith /old-admin" "id:1000001,phase:1,deny,status:403,log"' },
  ...over,
});

describe('WAF rule sets', () => {
  it('starts with defaults and leaves servers alone until saved', async () => {
    const r = await admin.req('GET', '/api/waf/rulesets');
    expect(r.body.version).toBe(0);
    expect(r.body.config.crs.enabled).toBe(true); // OWASP CRS is on by default
    expect(r.body.presets.map((p: any) => p.id)).not.toContain('malware_expert');
    expect(r.body.remote_presets).toEqual([]);
    const a = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(a.body.unchanged).toBe(true);
  });

  it('rejects dangerous custom rules', async () => {
    expect(validateCustomRules('CustomLog "|/bin/sh" common')).toMatch(/only SecRule/);
    expect(validateCustomRules('SecRule ARGS "@rx x" "id:1,phase:2,pass,exec:/tmp/x"')).toMatch(/exec/);
    // Apache joins a backslash continuation without a space: the split word is caught too.
    expect(validateCustomRules('SecAction "id:1,phase:1,pass,nolog,ex\\\nec:/nonexistent/x"')).toMatch(/exec/);
    expect(validateCustomRules('SecAction "id:1,phase:1,pass,nolog,set\\\nenv:X=1"')).toMatch(/setenv/);
    // An ordinary continued rule is still fine.
    expect(validateCustomRules('SecRule REQUEST_URI "@beginsWith /old" \\\n    "id:1000002,phase:1,deny,status:403,log"')).toBeNull();
    const bad = await admin.req('PUT', '/api/waf/rulesets', config({ custom: { enabled: true, rules: 'LoadModule x /tmp/x.so' } }));
    expect(bad.status).toBe(400);
    const badUrl = await admin.req('PUT', '/api/waf/rulesets', config({ vendors: [{ id: 'x', name: 'x', url: 'http://plain.example/v.yaml', enabled: true }] }));
    expect(badUrl.status).toBe(400);
  });

  it('saves, downloads the latest CRS and gives agents the config and files', async () => {
    const r = await admin.req('PUT', '/api/waf/rulesets', config());
    expect(r.status).toBe(200);
    expect(r.body.version).toBe(1);
    const g = await admin.req('GET', '/api/waf/rulesets');
    expect(g.body.crs.resolved).toBe('4.29.0');
    expect(g.body.crs.releases[0].files).toBe(3);

    const a = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(a.body.config.version).toBe(1);
    expect(a.body.config.crs.version).toBe('4.29.0');
    expect(a.body.config.vendors[0].url).toContain('meta_licensed.yaml');
    expect(Object.keys(a.body.crs.files).sort()).toEqual(['crs-setup.conf.example', 'rules/REQUEST-901-INITIALIZATION.conf', 'rules/scanners-user-agents.data']);

    // Up to date: nothing to send.
    expect((await agent('/api/agent/waf/config', { version: 1, crs_version: '4.29.0' })).body.unchanged).toBe(true);
    // Config current but CRS missing on the server: files again.
    const again = await agent('/api/agent/waf/config', { version: 1, crs_version: '' });
    expect(again.body.crs.version).toBe('4.29.0');
  });

  it('stores what servers report', async () => {
    const st = { version: 1, rule_sets: [{ id: 'owasp_crs', name: 'OWASP Core Rule Set', state: 'active', version: '4.29.0' }], status: { logs: ['/etc/apache2/logs/error_log'] } };
    expect((await agent('/api/agent/waf/status', st)).status).toBe(200);
    const g = await admin.req('GET', '/api/waf/rulesets');
    expect(g.body.servers[0]).toMatchObject({ hostname: 'web1', version: 1 });
    expect(g.body.servers[0].status.rule_sets[0].state).toBe('active');
    const { rows } = await h.pool.query("SELECT detail FROM audit_events WHERE action = 'waf.rulesets_saved'");
    expect(rows[0].detail.crs).toBe('latest PL1');
  });

  it('lets only the owner add a custom vendor', async () => {
    await admin.req('POST', '/api/users', { email: 'ops@example.com', name: 'Ops', role: 'admin', password: 'correct-horse-battery-2' });
    const ops = new Client(h.url);
    await ops.login('ops@example.com', 'correct-horse-battery-2');
    const custom = config({ vendors: [...config().vendors, { id: 'other', name: 'Other', url: 'https://rules.example/meta_other.yaml', enabled: true }] });
    expect((await ops.req('PUT', '/api/waf/rulesets', custom)).status).toBe(403);
    expect((await admin.req('PUT', '/api/waf/rulesets', custom)).status).toBe(200);
    // Already added by the owner: an admin may keep it or switch it off.
    expect((await ops.req('PUT', '/api/waf/rulesets', custom)).status).toBe(200);
  });
});

describe('remote rule feeds', () => {
  it('stores the license key, masks it in the portal and keeps it on save', async () => {
    const remote = [{ id: 'feed', name: 'Licensed feed', key: 'LICENSE-KEY-9876', url: 'https://rules.example/modsec.conf', enabled: true }];
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ remote }))).status).toBe(200);
    const g = await admin.req('GET', '/api/waf/rulesets');
    expect(g.body.config.remote[0].key).toBe('********9876');
    // Saving the masked value keeps the real key.
    expect((await admin.req('PUT', '/api/waf/rulesets', { ...g.body.config })).status).toBe(200);
    const a = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(a.body.config.remote[0].key).toBe('LICENSE-KEY-9876');
    const bad = await admin.req('PUT', '/api/waf/rulesets', config({ remote: [{ ...remote[0], key: 'x" exec' }] }));
    expect(bad.status).toBe(400);
  });

  it("keeps licence keys off customers' servers unless the operator links them", async () => {
    const ck = crypto.generateKeyPairSync('ed25519');
    const cpub = ck.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
    const { rows: acc } = await h.pool.query("INSERT INTO accounts (name) VALUES ('WAF Customer') RETURNING id");
    const { rows: srv } = await h.pool.query("INSERT INTO servers (account_id, hostname, public_key) VALUES ($1, 'cust-waf', $2) RETURNING id", [acc[0].id, cpub]);
    const asCustomer = async () => {
      const raw = JSON.stringify({ version: 0, crs_version: '' });
      const ts = String(Math.floor(Date.now() / 1000));
      const signature = crypto.sign(null, Buffer.from(envelopeMessage(srv[0].id, ts, raw)), ck.privateKey).toString('base64');
      const r = await fetch(h.url + '/api/agent/waf/config', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ server_id: srv[0].id, ts, signature, payload: raw }) });
      return (await r.json()).config;
    };
    const remote = [{ id: 'feed', name: 'Licensed feed', key: 'LICENSE-KEY-9876', url: 'https://rules.example/modsec.conf', enabled: true }];
    const vendors = [
      { id: 'plain', name: 'Plain vendor', url: 'https://waf.example/meta.yaml', enabled: true },
      { id: 'keyed', name: 'Keyed vendor', url: 'https://waf.example/meta.yaml?license=VENDOR-LICENSE', enabled: true },
    ];
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ remote, vendors }))).status).toBe(200);
    let c = await asCustomer();
    expect(JSON.stringify(c)).not.toContain('LICENSE-KEY-9876');
    expect(JSON.stringify(c)).not.toContain('VENDOR-LICENSE');
    expect(c.vendors.map((v: { id: string }) => v.id)).toEqual(['plain']);
    // The platform's own server still gets everything.
    const own = (await agent('/api/agent/waf/config', { version: 0, crs_version: '' })).body.config;
    expect(own.remote[0].key).toBe('LICENSE-KEY-9876');
    expect(own.vendors).toHaveLength(2);
    // Linked by the operator: sent.
    const g = await admin.req('GET', '/api/waf/rulesets');
    expect((await admin.req('PUT', '/api/waf/rulesets', { ...g.body.config, remote: g.body.config.remote.map((r: object) => ({ ...r, servers: [srv[0].id] })) })).status).toBe(200);
    c = await asCustomer();
    expect(c.remote[0].key).toBe('LICENSE-KEY-9876');
  });
});

describe('linking feeds to servers', () => {
  it('sends a licensed feed only to the servers it is linked to', async () => {
    const other = '00000000-0000-4000-8000-000000000001';
    const remote = [
      { id: 'me', name: 'Licensed feed', key: 'SERIAL.12345', url: 'https://rules.example/generic', enabled: true, servers: [serverId], rbl: 'RBL.Example.net' },
      { id: 'all', name: 'Everyone', key: 'KEY-ALL', url: 'https://rules.example/all', enabled: true },
    ];
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ remote }))).status).toBe(200);
    const a = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(a.body.config.remote.map((r: { id: string }) => r.id)).toEqual(['me', 'all']);
    expect(a.body.config.remote[0].rbl).toBe('rbl.example.net');
    expect(a.body.config.remote[0].servers).toBeUndefined();

    // Servers of another account (or unknown ids) are refused.
    const bad = await admin.req('PUT', '/api/waf/rulesets', config({ remote: [{ ...remote[0], servers: [other] }] }));
    expect(bad.status).toBe(400);
    const g = await admin.req('GET', '/api/waf/rulesets');
    const cfg = g.body.config;
    cfg.remote[0].servers = [];
    cfg.remote = [cfg.remote[1], { ...cfg.remote[0], id: 'me2', key: 'KEY-TWO', servers: [serverId] }];
    expect((await admin.req('PUT', '/api/waf/rulesets', cfg)).status).toBe(200);
    const b = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(b.body.config.remote.map((r: { id: string }) => r.id)).toEqual(['all', 'me2']);
    const badRbl = await admin.req('PUT', '/api/waf/rulesets', config({ remote: [{ ...remote[1], rbl: 'x" exec' }] }));
    expect(badRbl.status).toBe(400);
  });
});

describe('Malware.Expert is no longer used', () => {
  const me = { id: 'malware_expert', name: 'Malware.Expert', key: 'INERT.1', url: 'https://rules.malware.expert/download.php?rules=generic', enabled: true };

  it('refuses new Malware.Expert feeds and vendors', async () => {
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ remote: [me] }))).status).toBe(400);
    const renamed = { ...me, id: 'feed2', name: 'Other name' };
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ remote: [renamed] }))).status).toBe(400);
    const vendor = { id: 'x1', name: 'X', url: 'https://vendor.malware.expert/meta_me.yaml', enabled: true };
    expect((await admin.req('PUT', '/api/waf/rulesets', config({ vendors: [vendor], remote: [] }))).status).toBe(400);
  });

  it('drops a stored Malware.Expert feed and turns CRS and our rules back on', async () => {
    const put = await admin.req('PUT', '/api/waf/rulesets', config({ remote: [] }));
    expect(put.status).toBe(200);
    // A configuration saved before Malware.Expert was removed.
    await h.pool.query(
      `UPDATE waf_rulesets SET config = jsonb_set(config::jsonb, '{remote}', $1::jsonb) WHERE version = $2`,
      [JSON.stringify([{ ...me, servers: [serverId], rbl: 'rbl.malware.expert' }]), put.body.version],
    );
    const g = await admin.req('GET', '/api/waf/rulesets');
    expect(g.body.config.remote).toEqual([]);
    const a = await agent('/api/agent/waf/config', { version: 0, crs_version: '' });
    expect(a.body.config.remote).toEqual([]);
    expect(a.body.config.crs.enabled).toBe(true);
    expect(a.body.config.crs.replaced_by).toBeUndefined();
    expect(a.body.config.xmartguard).toEqual({ enabled: true });
    // An older agent that still runs Malware.Expert instead of our rules is resynced.
    const v = put.body.version;
    const b = await agent('/api/agent/waf/config', { version: v, crs_version: '4.29.0', crs_enabled: true, own_replaced_by: 'Malware.Expert' });
    expect(b.body.unchanged).toBeUndefined();
    const c = await agent('/api/agent/waf/config', { version: v, crs_version: '4.29.0', crs_enabled: true, own_replaced_by: '' });
    expect(c.body.unchanged).toBe(true);
  });
});

describe('method override', () => {
  it('accepts PUT sent as POST with X-HTTP-Method-Override (firewalls block PUT)', async () => {
    const r = await admin.req('POST', '/api/waf/rulesets', config({ remote: [] }), { 'x-http-method-override': 'PUT' });
    expect(r.status).toBe(200);
    expect(typeof r.body.version).toBe('number');
    // Without the header a POST is not a save.
    expect((await admin.req('POST', '/api/waf/rulesets', config({ remote: [] }))).status).toBe(404);
    // Only PUT/PATCH/DELETE can be requested.
    expect((await admin.req('POST', '/api/waf/rulesets', config({ remote: [] }), { 'x-http-method-override': 'GET' })).status).toBe(404);
  });
});

// 2026-11-24: CRS 4.31 reached every server the hour it came out and its
// new method-list format refused every request until the agents were
// updated. "latest" now moves to a release only after it has been out for
// CRS_SETTLE_DAYS; a version chosen by name is used at once.
describe('CRS releases settle before "latest" uses them', () => {
  it('keeps the settled release while a new one is days old', async () => {
    const { CRSService, CRS_SETTLE_DAYS } = await import('../src/waf/rulesets.js');
    const svc = new CRSService(h.pool, h.cfg, h.app.log);
    await h.pool.query("DELETE FROM waf_crs WHERE version IN ('9.0.0', '9.1.0')");
    await h.pool.query(
      `INSERT INTO waf_crs (version, files, size, source, published) VALUES
       ('9.0.0', '{}', 0, 'test', now() - interval '60 days'), ('9.1.0', '{}', 0, 'test', now() - interval '1 day')`,
    );
    expect(await svc.resolve('latest')).toBe('9.0.0');
    expect(await svc.resolve('9.1.0')).toBe('9.1.0');
    await h.pool.query(`UPDATE waf_crs SET published = now() - make_interval(days => $1 + 1) WHERE version = '9.1.0'`, [CRS_SETTLE_DAYS]);
    expect(await svc.resolve('latest')).toBe('9.1.0');
    await h.pool.query("DELETE FROM waf_crs WHERE version IN ('9.0.0', '9.1.0')");
  });
});
