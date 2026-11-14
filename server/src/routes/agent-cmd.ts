import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Pool } from '../db.js';
import type { Config } from '../config.js';
import { CommandError, type AgentHub } from '../agents/hub.js';
import { audit, hasRole, type Role } from '../auth.js';
import { currentRelease, updateParams } from '../agents/release.js';
import { isMaster, serverInScope } from '../tenancy.js';

/**
 * Agent actions the portal may proxy, with the minimum role and whether the
 * call changes state (audited). Anything not listed is rejected.
 */
export const ACTIONS: Record<string, { role: Role; mutates: boolean; timeoutMs?: number }> = {
  'stats.get': { role: 'viewer', mutates: false },
  'scan.list': { role: 'viewer', mutates: false },
  'scan.report': { role: 'viewer', mutates: false },
  'scanner.paths': { role: 'viewer', mutates: false },
  'findings.list': { role: 'viewer', mutates: false },
  // Accounts whose malware keeps coming back (reinfected.go).
  'findings.reinfected': { role: 'viewer', mutates: false, timeoutMs: 60_000 },
  'settings.get': { role: 'viewer', mutates: false },
  'settings.apply_status': { role: 'viewer', mutates: false },
  'fw.list': { role: 'viewer', mutates: false },
  // Sets up the CAPTCHA page on the server hostname and tests it.
  'captcha.hostcheck': { role: 'operator', mutates: true, timeoutMs: 60_000 },
  'fw.check': { role: 'viewer', mutates: false },
  'fw.events': { role: 'viewer', mutates: false },
  'fw.meta': { role: 'viewer', mutates: false },
  'monitor.events': { role: 'viewer', mutates: false },
  'reputation.get': { role: 'viewer', mutates: false },
  'ipdb.status': { role: 'viewer', mutates: false },
  'ipdb.live': { role: 'viewer', mutates: false },
  'fw.connections': { role: 'viewer', mutates: false },
  'waf.status': { role: 'viewer', mutates: false },
  'waf.events': { role: 'viewer', mutates: false },
  'cms.status': { role: 'viewer', mutates: false },
  'cms.sites': { role: 'viewer', mutates: false },
  'cms.vuln_report': { role: 'viewer', mutates: false, timeoutMs: 60_000 },
  'db.findings': { role: 'viewer', mutates: false },
  'osm.events': { role: 'viewer', mutates: false },
  'osm.stats': { role: 'viewer', mutates: false },
  'osm.transaction': { role: 'viewer', mutates: false },
  'domainrep.get': { role: 'viewer', mutates: false },
  'suspend.list': { role: 'viewer', mutates: false },
  'dashboard.get': { role: 'viewer', mutates: false },
  'alerts.get': { role: 'viewer', mutates: false },
  'audit.get': { role: 'viewer', mutates: false },
  'scanner.paused': { role: 'viewer', mutates: false },
  'settings.history': { role: 'viewer', mutates: false },
  'sites.scores': { role: 'viewer', mutates: false },
  'report.monthly': { role: 'viewer', mutates: false, timeoutMs: 60_000 },
  'finding.content': { role: 'operator', mutates: false },

  'scan.start': { role: 'operator', mutates: true },
  'audit.run': { role: 'operator', mutates: true },
  'scan.stop': { role: 'operator', mutates: true },
  'scan.delete': { role: 'operator', mutates: true },
  'finding.action': { role: 'operator', mutates: true, timeoutMs: 120_000 },
  'findings.bulk': { role: 'operator', mutates: true, timeoutMs: 600_000 },
  'findings.recheck': { role: 'viewer', mutates: false, timeoutMs: 300_000 },
  'findings.recheck_apply': { role: 'operator', mutates: true, timeoutMs: 600_000 },
  'scanner.unpause': { role: 'operator', mutates: true },
  'settings.rollback': { role: 'admin', mutates: true, timeoutMs: 120_000 },
  'fw.add': { role: 'operator', mutates: true },
  'fw.remove': { role: 'operator', mutates: true },
  'fw.unblock': { role: 'operator', mutates: true },
  'fw.add_many': { role: 'operator', mutates: true, timeoutMs: 120_000 },
  'fw.remove_many': { role: 'operator', mutates: true, timeoutMs: 120_000 },
  'fw.event_delete': { role: 'operator', mutates: true },
  'waf.event_delete': { role: 'operator', mutates: true },
  'ai.check': { role: 'operator', mutates: true, timeoutMs: 300_000 },
  'ai.sync': { role: 'operator', mutates: true, timeoutMs: 120_000 },
  'monitor.rootkit': { role: 'admin', mutates: true, timeoutMs: 3_600_000 },
  'notify.test': { role: 'admin', mutates: false, timeoutMs: 60_000 },
  'monitor.cron_enable': { role: 'admin', mutates: true },
  'reputation.check': { role: 'operator', mutates: true, timeoutMs: 120_000 },
  'cms.scan': { role: 'operator', mutates: true },
  'db.archive': { role: 'operator', mutates: true },
  'db.clean': { role: 'operator', mutates: true, timeoutMs: 600_000 },
  'db.restore': { role: 'operator', mutates: true, timeoutMs: 300_000 },
  'osm.delete': { role: 'operator', mutates: true },
  'domainrep.check': { role: 'operator', mutates: true, timeoutMs: 600_000 },

  'settings.set': { role: 'admin', mutates: true, timeoutMs: 120_000 },
  'fw.apply': { role: 'admin', mutates: true, timeoutMs: 120_000 },
  'fw.host_sync': { role: 'admin', mutates: true, timeoutMs: 180_000 },
  'exim.rbls': { role: 'viewer', mutates: false },
  'exim.guard': { role: 'admin', mutates: true, timeoutMs: 300_000 },
  'agent.profile': { role: 'admin', mutates: false, timeoutMs: 150_000 },
  'domains.list': { role: 'viewer', mutates: false },
  'trusted.status': { role: 'viewer', mutates: false },
  'trusted.refresh': { role: 'admin', mutates: true, timeoutMs: 360_000 },
  'clamav.status': { role: 'viewer', mutates: false },
  'clamav.reload': { role: 'admin', mutates: true, timeoutMs: 1_500_000 },
  'waf.apply': { role: 'admin', mutates: true, timeoutMs: 180_000 },
  'waf.rule': { role: 'admin', mutates: true, timeoutMs: 180_000 },
  // Learned exclusions: an administrator accepts, rejects or forgets one (re-applies the WAF).
  'waf.auto_exclusion': { role: 'admin', mutates: true, timeoutMs: 180_000 },
  'waf.sync': { role: 'admin', mutates: true, timeoutMs: 300_000 },
  'cms.update': { role: 'admin', mutates: true, timeoutMs: 660_000 },
  'cms.bulk_update': { role: 'admin', mutates: true },
  'osm.release': { role: 'admin', mutates: true, timeoutMs: 120_000 },
  'suspend.lift': { role: 'admin', mutates: true, timeoutMs: 360_000 },
};

const Params = z.object({ id: z.string().uuid(), action: z.string().max(40) });

export function agentCommandRoutes(app: FastifyInstance, pool: Pool, cfg: Config, hub: AgentHub): void {
  app.post('/api/servers/:id/agent/:action', async (req, reply) => {
    const user = req.user;
    if (!user) return reply.code(401).send({ error: 'authentication required' });
    const p = Params.safeParse(req.params);
    if (!p.success) return reply.code(404).send({ error: 'not found' });
    const spec = ACTIONS[p.data.action];
    if (!spec) return reply.code(404).send({ error: 'unknown action' });
    if (!hasRole(user, spec.role)) return reply.code(403).send({ error: 'insufficient permissions' });
    if (!(await serverInScope(pool, user.accountId, p.data.id))) return reply.code(404).send({ error: 'server not found' });

    let params: Record<string, unknown> = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    if (p.data.action === 'scan.start') params = { ...params, initiator: user.email };
    try {
      const data = await hub.command(p.data.id, p.data.action, params, spec.timeoutMs ?? 30_000);
      if (spec.mutates) {
        await audit(pool, {
          accountId: user.accountId,
          userId: user.id,
          serverId: p.data.id,
          action: `agent.${p.data.action}`,
          detail: summarize(params),
          ip: req.ip,
        });
      }
      return data ?? {};
    } catch (err) {
      if (err instanceof CommandError) {
        const msg = err.message.startsWith('unsupported action')
          ? 'This server runs an older agent. Update the agent to use this feature.'
          : err.message;
        return reply.code(409).send({ error: msg });
      }
      throw err;
    }
  });

  /** Pushes the portal's bundled agent release to a server. */
  app.post('/api/servers/:id/update-agent', async (req, reply) => {
    const user = req.user;
    if (!user) return reply.code(401).send({ error: 'authentication required' });
    if (!hasRole(user, 'admin')) return reply.code(403).send({ error: 'insufficient permissions' });
    const id = (req.params as { id: string }).id;
    if (!z.string().uuid().safeParse(id).success) return reply.code(404).send({ error: 'server not found' });
    const { rows } = await pool.query(
      "SELECT inventory FROM servers WHERE id = $1 AND (account_id = $2 OR $3) AND status = 'active'",
      [id, user.accountId, await isMaster(pool, user.accountId)],
    );
    if (!rows[0]) return reply.code(404).send({ error: 'server not found' });
    const rel = currentRelease(cfg.downloadsDir);
    if (!rel) return reply.code(409).send({ error: 'no agent release is bundled with this portal' });
    try {
      const data = await hub.command(id, 'agent.update', updateParams(rel, rows[0].inventory?.arch), 180_000);
      await audit(pool, { accountId: user.accountId, userId: user.id, serverId: id, action: 'agent.update', detail: { to: rel.version }, ip: req.ip });
      return data;
    } catch (err) {
      if (err instanceof CommandError) {
        const msg = err.message.startsWith('unsupported action')
          ? 'This agent is too old to update itself. Re-install it once with a new token from Add Server.'
          : err.message;
        return reply.code(409).send({ error: msg });
      }
      throw err;
    }
  });
}

/** Setting names that hold secrets (smtp_password, telegram_token, secret_key, safe_browsing_key …). */
const SECRET = /password|secret|token|_key$/i;

/** A copy with every secret value (at any depth) replaced by "***". */
export function redactSecrets(v: unknown, depth = 0): unknown {
  if (depth > 20 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => redactSecrets(x, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) {
    out[k] = SECRET.test(k) && x !== '' && x !== null && typeof x !== 'object' ? '***' : redactSecrets(x, depth + 1);
  }
  return out;
}

/**
 * Keeps audit entries small and free of large payloads and of secrets: the
 * audit log is shown to every admin of the account (and the master's to
 * the master), while settings.get masks the same fields.
 */
export function summarize(params: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(redactSecrets(params) as Record<string, unknown>)) {
    const s = typeof v === 'string' ? v : JSON.stringify(v);
    out[k] = s && s.length > 300 ? s.slice(0, 300) + '…' : v;
  }
  return out;
}
