import { Fragment, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';
import { useApi } from '../hooks';
import { Breadcrumb, Empty, ErrorBox, SectionLoader } from '../components/ui';
import { fmtTime, useAgent } from '../components/controls';
import { useServerName } from './Scanner';

/** One account whose malware keeps coming back (agent findings.reinfected). */
export interface ReinfAccount {
  owner: string;
  score: number;
  returns: number;
  returned_files: number;
  new_files: number;
  folders?: { dir: string; files: number; first_at: number; last_at: number }[];
  detections: number;
  archives: number;
  first_at: number;
  last_at: number;
  signatures: Record<string, number>;
  samples: { id: number; path: string; signature: string; status: string; repeats: number; at: number }[];
  hints?: string;
  server_id?: string;
  hostname?: string;
}

const PERIODS = [
  { v: 7, l: '7 days' },
  { v: 30, l: '30 days' },
  { v: 90, l: '90 days' },
];

const EXPLAIN =
  'Accounts whose malware is quarantined and then written again: the same file back in the same place, or new infected files (new names, zips) appearing again and again in one folder. Quarantine alone does not stop this: a cron job, a running process, a malicious plugin or a database entry of the account re-creates them. Clean the account (cron jobs, processes, plugins, users, passwords).';

function topSigs(s: Record<string, number>, n = 3) {
  return Object.entries(s)
    .sort((a, b) => b[1] - a[1])
    .slice(0, n);
}

function level(a: ReinfAccount) {
  if (a.score >= 500) return 'bg-red-100 text-red-700';
  if (a.score >= 50) return 'bg-amber-100 text-amber-800';
  return 'bg-slate-100 text-slate-700';
}

/** The accounts table, shared by the server page and the all-servers page. */
function AccountsTable({ rows, showServer }: { rows: ReinfAccount[]; showServer: boolean }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!rows.length) return <Empty text="No account keeps getting malware back in this period." />;
  return (
    <div className="card overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500">
            <th className="px-4 py-3" />
            {showServer && <th className="px-4 py-3">Server</th>}
            <th className="px-4 py-3">Account</th>
            <th className="px-4 py-3 text-right" title="Times quarantined files were written back in the same place">
              Written back
            </th>
            <th className="px-4 py-3 text-right" title="New infected files in folders hit again and again">
              New files again
            </th>
            <th className="px-4 py-3 text-right">Detections</th>
            <th className="px-4 py-3">Malware</th>
            <th className="px-4 py-3">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => {
            const key = `${a.server_id ?? ''}:${a.owner}`;
            const isOpen = open === key;
            const logs = `/servers/${a.server_id ?? ''}/scanner-logs?q=${encodeURIComponent('/' + a.owner + '/')}`;
            return (
              <Fragment key={key}>
                <tr className="cursor-pointer border-b border-slate-100 hover:bg-slate-50" onClick={() => setOpen(isOpen ? null : key)}>
                  <td className="px-4 py-3 text-slate-400">{isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}</td>
                  {showServer && <td className="px-4 py-3 text-slate-600">{a.hostname}</td>}
                  <td className="px-4 py-3">
                    <span className={`rounded-full px-2 py-0.5 font-medium ${level(a)}`}>{a.owner}</span>
                  </td>
                  <td className="px-4 py-3 text-right font-medium tabular-nums">
                    {a.returns.toLocaleString()}
                    {a.returned_files > 0 && <span className="ml-1 text-xs font-normal text-slate-500">({a.returned_files} files)</span>}
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">
                    {a.new_files.toLocaleString()}
                    {(a.folders?.length ?? 0) > 0 && <span className="ml-1 text-xs text-slate-500">({a.folders!.length} folders)</span>}
                  </td>
                  <td className="px-4 py-3 text-right tabular-nums">
                    {a.detections.toLocaleString()}
                    {a.archives > 0 && <span className="ml-1 text-xs text-slate-500">({a.archives} zip)</span>}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-600">
                    {topSigs(a.signatures).map(([s, n]) => (
                      <div key={s} className="truncate" title={s}>
                        {s} <span className="text-slate-400">×{n}</span>
                      </div>
                    ))}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-slate-600">{fmtTime(a.last_at)}</td>
                </tr>
                {isOpen && (
                  <tr className="border-b border-slate-100 bg-slate-50">
                    <td />
                    <td colSpan={showServer ? 7 : 6} className="space-y-3 px-4 py-4">
                      {a.samples.length > 0 && (
                        <div>
                          <div className="mb-1 text-xs font-semibold uppercase text-slate-500">Files</div>
                          <ul className="space-y-1 font-mono text-xs">
                            {a.samples.map((s) => (
                              <li key={s.id} className="break-all">
                                {s.path}{' '}
                                <span className="font-sans text-slate-500">
                                  — {s.signature}, {s.status}
                                  {s.repeats > 0 && <b className="text-red-700">, written back {s.repeats.toLocaleString()}×</b>}, {fmtTime(s.at)}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {(a.folders?.length ?? 0) > 0 && (
                        <div>
                          <div className="mb-1 text-xs font-semibold uppercase text-slate-500">Folders where new infected files keep appearing</div>
                          <ul className="space-y-1 text-xs">
                            {a.folders!.map((f) => (
                              <li key={f.dir} className="break-all">
                                <span className="font-mono">{f.dir}</span>{' '}
                                <span className="text-slate-500">
                                  — {f.files} files, {fmtTime(f.first_at)} to {fmtTime(f.last_at)}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {a.hints && (
                        <div>
                          <div className="mb-1 text-xs font-semibold uppercase text-slate-500">Where it likely comes from</div>
                          <pre className="whitespace-pre-wrap rounded-lg bg-white p-3 text-xs text-slate-700">{a.hints}</pre>
                        </div>
                      )}
                      {a.server_id && (
                        <Link to={logs} className="inline-block text-sm font-medium text-blue-700 hover:underline">
                          Open this account in Scanner Logs →
                        </Link>
                      )}
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function PeriodSelect({ days, setDays }: { days: number; setDays: (d: number) => void }) {
  return (
    <select className="input w-32" value={days} onChange={(e) => setDays(Number(e.target.value))}>
      {PERIODS.map((p) => (
        <option key={p.v} value={p.v}>
          {p.l}
        </option>
      ))}
    </select>
  );
}

/** One server: its accounts whose malware keeps coming back. */
export function ServerReinfections() {
  const { id } = useParams();
  const host = useServerName(id);
  const [days, setDays] = useState(30);
  const [q, setQ] = useState('');
  const res = useAgent<{ accounts: ReinfAccount[]; at: number }>(id, 'findings.reinfected', { days, hints: true }, 60_000);
  const rows = (res.data?.accounts ?? []).filter((a) => !q || a.owner.includes(q.trim().toLowerCase())).map((a) => ({ ...a, server_id: id }));
  return (
    <div className="space-y-5">
      <Breadcrumb items={[host, 'Repeat Infections']} />
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="max-w-3xl">
          <h1 className="h-title">Repeat Infections</h1>
          <p className="text-sm text-slate-500">{EXPLAIN}</p>
        </div>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input className="input w-48 pl-9" placeholder="Account" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <PeriodSelect days={days} setDays={setDays} />
        </div>
      </div>
      {res.error ? (
        <ErrorBox message={/unsupported action/i.test(res.error) ? 'This server runs an older agent: update it to see this page.' : res.error} />
      ) : !res.data ? (
        <SectionLoader />
      ) : (
        <AccountsTable rows={rows} showServer={false} />
      )}
    </div>
  );
}

interface FleetReply {
  days: number;
  accounts: ReinfAccount[];
  servers: { id: string; hostname: string; state: 'ok' | 'offline' | 'old_agent' | 'error'; error?: string; count: number }[];
}

/** All servers: which account on which server keeps getting malware back. */
export function FleetReinfections() {
  const [days, setDays] = useState(30);
  const [server, setServer] = useState('');
  const [q, setQ] = useState('');
  const [kind, setKind] = useState<'' | 'returns' | 'new'>('');
  const [minScore, setMinScore] = useState(0);
  const res = useApi<FleetReply>(`/api/fleet/reinfections?days=${days}`, 120_000);
  const servers = res.data?.servers ?? [];
  const rows = useMemo(
    () =>
      (res.data?.accounts ?? []).filter(
        (a) =>
          (!server || a.server_id === server) &&
          (!q || a.owner.includes(q.trim().toLowerCase())) &&
          (kind !== 'returns' || a.returns > 0) &&
          (kind !== 'new' || a.new_files > 0) &&
          a.score >= minScore,
      ),
    [res.data, server, q, kind, minScore],
  );
  const notOk = servers.filter((s) => s.state !== 'ok');
  const affected = new Set(rows.map((r) => r.server_id)).size;
  return (
    <div className="space-y-5">
      <Breadcrumb items={['All servers', 'Repeat Infections']} />
      <div className="max-w-3xl">
        <h1 className="h-title">Repeat Infections — all servers</h1>
        <p className="text-sm text-slate-500">{EXPLAIN}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <select className="input w-64" value={server} onChange={(e) => setServer(e.target.value)}>
          <option value="">All servers</option>
          {servers.map((s) => (
            <option key={s.id} value={s.id}>
              {s.hostname} {s.state === 'ok' ? `(${s.count})` : `(${s.state.replace('_', ' ')})`}
            </option>
          ))}
        </select>
        <div className="relative">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input className="input w-48 pl-9" placeholder="Account" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select className="input w-56" value={kind} onChange={(e) => setKind(e.target.value as typeof kind)}>
          <option value="">Both kinds</option>
          <option value="returns">Same file written back</option>
          <option value="new">New files again in one folder</option>
        </select>
        <select className="input w-44" value={minScore} onChange={(e) => setMinScore(Number(e.target.value))}>
          <option value={0}>Any amount</option>
          <option value={50}>50+ times</option>
          <option value={500}>500+ times</option>
          <option value={1000}>1,000+ times</option>
        </select>
        <PeriodSelect days={days} setDays={setDays} />
      </div>
      {res.error ? (
        <ErrorBox message={res.error} />
      ) : !res.data ? (
        <SectionLoader />
      ) : (
        <>
          <p className="text-sm text-slate-600">
            {rows.length} accounts on {affected} servers.
            {notOk.length > 0 && (
              <span className="ml-2 text-slate-500">
                Not included: {notOk.map((s) => `${s.hostname} (${s.state === 'old_agent' ? 'agent too old' : s.state})`).join(', ')}.
              </span>
            )}
          </p>
          <AccountsTable rows={rows} showServer />
        </>
      )}
    </div>
  );
}
