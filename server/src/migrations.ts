/**
 * Ordered schema migrations. Never edit an applied migration; append a new one.
 */
export const migrations: { version: string; sql: string }[] = [
  {
    version: '001_init',
    sql: `
CREATE TABLE accounts (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  email          text NOT NULL,
  name           text NOT NULL DEFAULT '',
  password_hash  text NOT NULL,
  role           text NOT NULL CHECK (role IN ('owner','admin','operator','viewer')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));

CREATE TABLE sessions (
  id          text PRIMARY KEY,               -- sha256 of the cookie token
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  ip          text,
  user_agent  text
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

CREATE TABLE servers (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  hostname       text NOT NULL DEFAULT '',
  public_key     text NOT NULL UNIQUE,
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  agent_version  text NOT NULL DEFAULT '',
  inventory      jsonb NOT NULL DEFAULT '{}'::jsonb,
  primary_ip     text NOT NULL DEFAULT '',
  os_name        text NOT NULL DEFAULT '',
  control_panel  text NOT NULL DEFAULT '',
  web_server     text NOT NULL DEFAULT '',
  tags           text[] NOT NULL DEFAULT '{}',
  connected      boolean NOT NULL DEFAULT false,
  last_seen_at   timestamptz,
  last_metrics   jsonb,
  created_at     timestamptz NOT NULL DEFAULT now(),
  revoked_at     timestamptz
);
CREATE INDEX servers_account_idx ON servers (account_id) WHERE status = 'active';

CREATE TABLE enrollment_tokens (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  label       text NOT NULL DEFAULT '',
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  server_id   uuid REFERENCES servers(id) ON DELETE SET NULL
);

CREATE TABLE server_metrics (
  server_id    uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ts           timestamptz NOT NULL,
  cpu          real NOT NULL,
  load1        real NOT NULL,
  load5        real NOT NULL,
  load15       real NOT NULL,
  mem_used     bigint NOT NULL,
  mem_total    bigint NOT NULL,
  swap_used    bigint NOT NULL,
  swap_total   bigint NOT NULL,
  disk_used    bigint NOT NULL,
  disk_total   bigint NOT NULL,
  connections  integer NOT NULL,
  PRIMARY KEY (server_id, ts)
);

CREATE TABLE audit_events (
  id          bigserial PRIMARY KEY,
  account_id  uuid REFERENCES accounts(id) ON DELETE CASCADE,
  user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  server_id   uuid REFERENCES servers(id) ON DELETE SET NULL,
  action      text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
  ip          text,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_account_idx ON audit_events (account_id, created_at DESC);
`,
  },
  {
    version: '002_ipdb',
    sql: `
-- Automatic bans reported by agents (brute force, DoS, ...).
CREATE TABLE ipdb_reports (
  id          bigserial PRIMARY KEY,
  ip          inet NOT NULL,
  server_id   uuid REFERENCES servers(id) ON DELETE CASCADE,
  account_id  uuid REFERENCES accounts(id) ON DELETE CASCADE,
  source      text NOT NULL DEFAULT '',
  reason      text NOT NULL DEFAULT '',
  reported_at timestamptz NOT NULL DEFAULT now(),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ipdb_reports_ip_idx ON ipdb_reports (ip, created_at);
CREATE INDEX ipdb_reports_created_idx ON ipdb_reports (created_at);

-- The distributed list every agent drops.
CREATE TABLE ipdb_entries (
  cidr        cidr PRIMARY KEY,
  source      text NOT NULL CHECK (source IN ('community','manual','feed')),
  country     text NOT NULL DEFAULT '',
  reporters   integer NOT NULL DEFAULT 0,
  reports     integer NOT NULL DEFAULT 0,
  reason      text NOT NULL DEFAULT '',
  note        text NOT NULL DEFAULT '',
  first_seen  timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz,
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX ipdb_entries_source_idx ON ipdb_entries (source);

-- Never listed, whatever is reported.
CREATE TABLE ipdb_whitelist (
  cidr        cidr PRIMARY KEY,
  note        text NOT NULL DEFAULT '',
  created_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Traffic dropped by IPDB entries, per server and day (live monitor + map).
CREATE TABLE ipdb_hits (
  server_id   uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  entry       text NOT NULL,
  day         date NOT NULL,
  country     text NOT NULL DEFAULT '',
  hits        bigint NOT NULL DEFAULT 0,
  last_seen   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (server_id, entry, day)
);
CREATE INDEX ipdb_hits_last_idx ON ipdb_hits (last_seen DESC);
CREATE INDEX ipdb_hits_day_idx ON ipdb_hits (day);

ALTER TABLE servers
  ADD COLUMN ipdb_cursor  bigint NOT NULL DEFAULT 0,
  ADD COLUMN ipdb_version text NOT NULL DEFAULT '',
  ADD COLUMN ipdb_synced_at timestamptz;
`,
  },
  {
    version: '003_ai',
    sql: `
-- Free AI API keys the AI scanner uses (Gemini, Groq, OpenRouter, ...).
-- Several keys per provider are allowed; the gateway fails over between them.
CREATE TABLE ai_providers (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id     uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  kind           text NOT NULL,
  name           text NOT NULL DEFAULT '',
  base_url       text NOT NULL,
  api_key        text NOT NULL DEFAULT '',
  model          text NOT NULL,
  priority       integer NOT NULL DEFAULT 100,
  enabled        boolean NOT NULL DEFAULT true,
  cooldown_until timestamptz,
  last_error     text NOT NULL DEFAULT '',
  last_error_at  timestamptz,
  last_ok_at     timestamptz,
  requests       bigint NOT NULL DEFAULT 0,
  failures       bigint NOT NULL DEFAULT 0,
  files          bigint NOT NULL DEFAULT 0,
  tokens_in      bigint NOT NULL DEFAULT 0,
  tokens_out     bigint NOT NULL DEFAULT 0,
  day            date NOT NULL DEFAULT current_date,
  requests_today integer NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_providers_account_idx ON ai_providers (account_id, priority);

-- The fleet's knowledge: one verdict per distinct file, shared by all servers.
CREATE TABLE ai_kb (
  seq         bigserial UNIQUE,
  sha256      text PRIMARY KEY,
  size        bigint NOT NULL DEFAULT 0,
  verdict     text NOT NULL CHECK (verdict IN ('malicious','suspicious','clean')),
  confidence  integer NOT NULL DEFAULT 0,
  reason      text NOT NULL DEFAULT '',
  injected    boolean NOT NULL DEFAULT false,
  cut         jsonb NOT NULL DEFAULT '[]'::jsonb,
  model       text NOT NULL DEFAULT '',
  name        text NOT NULL DEFAULT '',
  match       text NOT NULL DEFAULT '',
  server_id   uuid REFERENCES servers(id) ON DELETE SET NULL,
  hits        integer NOT NULL DEFAULT 1,
  overridden  boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ai_kb_created_idx ON ai_kb (created_at DESC);

-- Training samples for the fleet model: the built-in model's features and
-- logit for a file, labelled by the AI.
CREATE TABLE ai_samples (
  sha256        text NOT NULL,
  base_version  text NOT NULL,
  z             real NOT NULL,
  features      integer[] NOT NULL,
  label         smallint NOT NULL,
  weight        real NOT NULL DEFAULT 1,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (sha256, base_version)
);

-- The trained update each agent applies on top of its built-in model.
CREATE TABLE ai_models (
  base_version  text PRIMARY KEY,
  version       bigint NOT NULL,
  bias          real NOT NULL DEFAULT 0,
  entries       jsonb NOT NULL DEFAULT '[]'::jsonb,
  samples       integer NOT NULL DEFAULT 0,
  accuracy      real NOT NULL DEFAULT 0,
  trained_at    timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '004_wpcore_signatures',
    sql: `
-- Official WordPress core checksums per version (releases, betas, RCs).
CREATE TABLE wp_core_versions (
  version     text PRIMARY KEY,
  channel     text NOT NULL DEFAULT 'stable',
  files       integer NOT NULL DEFAULT 0,
  checksums   jsonb NOT NULL,
  source      text NOT NULL DEFAULT 'api',
  fetched_at  timestamptz NOT NULL DEFAULT now()
);

-- Downloaded malware signature feeds (latest good copy of each).
CREATE TABLE sig_feeds (
  url         text PRIMARY KEY,
  kind        text NOT NULL,
  etag        text NOT NULL DEFAULT '',
  bundle      jsonb NOT NULL DEFAULT '{}'::jsonb,
  counts      jsonb NOT NULL DEFAULT '{}'::jsonb,
  error       text NOT NULL DEFAULT '',
  fetched_at  timestamptz
);
`,
  },
  {
    version: '005_mcp_tokens',
    sql: `
-- Tokens for AI assistants connecting over MCP (Model Context Protocol).
CREATE TABLE mcp_tokens (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  created_by    uuid REFERENCES users(id) ON DELETE SET NULL,
  label         text NOT NULL DEFAULT '',
  token_hash    text NOT NULL UNIQUE,
  prefix        text NOT NULL,
  scope         text NOT NULL CHECK (scope IN ('read','write')),
  last_used_at  timestamptz,
  calls         bigint NOT NULL DEFAULT 0,
  revoked_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX mcp_tokens_account_idx ON mcp_tokens (account_id, created_at DESC);
`,
  },
  {
    version: '006_waf_rulesets',
    sql: `
-- WAF Rule Sets: one ModSecurity configuration per account, rolled out to
-- every server (xPGuard rules, OWASP CRS, cPanel vendors, custom rules).
CREATE TABLE waf_rulesets (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  config      jsonb NOT NULL DEFAULT '{}'::jsonb,
  version     bigint NOT NULL DEFAULT 1,
  updated_by  uuid REFERENCES users(id) ON DELETE SET NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- OWASP CRS releases downloaded from the official GitHub repository.
CREATE TABLE waf_crs (
  version     text PRIMARY KEY,
  files       jsonb NOT NULL,
  size        integer NOT NULL DEFAULT 0,
  source      text NOT NULL DEFAULT '',
  published   timestamptz,
  fetched_at  timestamptz NOT NULL DEFAULT now()
);

-- What each server reported after applying the rule sets.
CREATE TABLE waf_server_status (
  server_id   uuid PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  version     bigint NOT NULL DEFAULT 0,
  status      jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '007_appearance',
    sql: `
-- Portal look chosen by an administrator, the same for every user.
CREATE TABLE account_appearance (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  appearance  jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '008_trusted_services',
    sql: `
-- Trusted services for all servers (Overview » Trusted Services).
CREATE TABLE trusted_services (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  config      jsonb NOT NULL,
  version     bigint NOT NULL DEFAULT 1,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '009_central_captcha',
    sql: `
-- CAPTCHA page for suspicious visitors of the login pages (Overview » CAPTCHA page).
CREATE TABLE captcha_config (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  config      jsonb NOT NULL,
  version     bigint NOT NULL DEFAULT 1,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
-- Solved / failed checks, for the statistics on that page (kept 30 days).
CREATE TABLE captcha_events (
  id          bigserial PRIMARY KEY,
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  server_id   uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  at          timestamptz NOT NULL DEFAULT now(),
  ip          text NOT NULL,
  host        text NOT NULL,
  result      text NOT NULL CHECK (result IN ('passed','failed','rejected','offline'))
);
CREATE INDEX captcha_events_account_at ON captcha_events (account_id, at DESC);
`,
  },
  {
    version: '010_waf_intel',
    sql: `
-- WAF fleet intelligence: web shell file names the agents' scanners found
-- (clean = a finding restored as a false positive), the administrator's
-- decisions on names, and the account's settings (Overview » WAF Intelligence).
CREATE TABLE waf_name_reports (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  server_id   uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  name        text NOT NULL,
  clean       boolean NOT NULL DEFAULT false,
  tail        text NOT NULL DEFAULT '',
  signature   text NOT NULL DEFAULT '',
  reports     integer NOT NULL DEFAULT 1,
  first_seen  timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, server_id, name, clean)
);
CREATE TABLE waf_name_overrides (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name        text NOT NULL,
  status      text NOT NULL CHECK (status IN ('approved','ignored','added')),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, name)
);
CREATE TABLE waf_intel_config (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  config      jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '011_account_mail',
    sql: `
-- Mail protection for all servers (Overview » Mail Protection): the
-- Spamhaus DQS key every server's Exim uses unless it has its own.
CREATE TABLE account_mail (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  dqs_key     text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '012_global_safe_browsing',
    sql: `
-- Overview » Domain Reputation: the Google Safe Browsing key every server
-- uses unless it has its own.
ALTER TABLE account_mail ADD COLUMN safe_browsing_key text NOT NULL DEFAULT '';
`,
  },
  {
    version: '013_billing',
    sql: `
-- The platform account runs the portal (master settings, every customer's
-- servers on its rollout pages); customer accounts are created by the
-- website's billing and use the platform's master settings.
ALTER TABLE accounts ADD COLUMN platform boolean NOT NULL DEFAULT false;
UPDATE accounts SET platform = true WHERE id = (SELECT id FROM accounts ORDER BY created_at LIMIT 1);
-- What a customer bought: how many servers, until when.
CREATE TABLE account_licenses (
  account_id    uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  plan          text NOT NULL,
  plan_name     text NOT NULL DEFAULT '',
  max_servers   integer NOT NULL CHECK (max_servers >= 0),
  period_end    timestamptz,
  status        text NOT NULL CHECK (status IN ('active','expired','suspended','cancelled')),
  customer_ref  text NOT NULL DEFAULT '',
  updated_at    timestamptz NOT NULL DEFAULT now()
);
-- One-time links: set a password (new customers), sign in from the website.
CREATE TABLE user_tokens (
  token_hash  text PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose     text NOT NULL CHECK (purpose IN ('set_password','login')),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);
-- Signed billing requests seen (replay protection).
CREATE TABLE billing_nonces (
  sig  text PRIMARY KEY,
  at   timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '014_trials_tokens',
    sql: `
-- Free-trial licences, and the server addresses that already used one: a
-- server gets one free trial, whichever account installs it.
ALTER TABLE account_licenses ADD COLUMN trial boolean NOT NULL DEFAULT false;
CREATE TABLE trial_hosts (
  ip          text PRIMARY KEY,
  account_id  uuid REFERENCES accounts(id) ON DELETE SET NULL,
  server_id   uuid,
  hostname    text NOT NULL DEFAULT '',
  -- End of the trial that used it: only that same trial may reinstall there.
  trial_until timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
-- An install token stays readable until a server uses it (or it expires),
-- so the Add Server page can show the command again after a reload.
ALTER TABLE enrollment_tokens ADD COLUMN token text;
`,
  },
  {
    version: '015_ai_learning',
    sql: `
-- AI Learning: every file the scanner flagged and the AI then found clean
-- (a false positive): where, which signature, the code it matched and why
-- the AI restored it. One row per file content, server and path.
CREATE TABLE ai_fp (
  id          bigserial PRIMARY KEY,
  sha256      text NOT NULL,
  server_id   uuid REFERENCES servers(id) ON DELETE CASCADE,
  signature   text NOT NULL,
  path        text NOT NULL DEFAULT '',
  name        text NOT NULL DEFAULT '',
  size        bigint NOT NULL DEFAULT 0,
  line        integer NOT NULL DEFAULT 0,
  snippet     text NOT NULL DEFAULT '',
  reason      text NOT NULL DEFAULT '',
  confidence  integer NOT NULL DEFAULT 0,
  model       text NOT NULL DEFAULT '',
  source      text NOT NULL DEFAULT 'ai',
  count       integer NOT NULL DEFAULT 1,
  first_at    timestamptz NOT NULL DEFAULT now(),
  last_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ai_fp_key ON ai_fp (sha256, coalesce(server_id, '00000000-0000-0000-0000-000000000000'::uuid), path);
CREATE INDEX ai_fp_sig_idx ON ai_fp (signature, last_at DESC);
-- Signature decisions for every server: 'review' (the AI checks matches
-- before anything is quarantined), 'off' (the signature is not used),
-- 'keep' (stays as is; never relaxed automatically).
CREATE TABLE sig_overrides (
  signature   text PRIMARY KEY,
  action      text NOT NULL CHECK (action IN ('review','off','keep')),
  note        text NOT NULL DEFAULT '',
  auto        boolean NOT NULL DEFAULT false,
  created_by  text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '016_distrust_risky_clean',
    sql: `
-- The AI cleared files of malware families it had found malicious many
-- times (obfuscated mu-plugins, PHP and archives in uploads). Those "clean"
-- verdicts no longer clear the files on any server: they become
-- "suspicious" (an administrator decides), and leave the AI Learning list.
WITH fam AS (
  SELECT match FROM ai_kb
   WHERE match ~* '(backdoor|dropper|webshell|web_shell|uploader|ai\\.learned|globalsdispatch)'
   GROUP BY match
  HAVING count(*) FILTER (WHERE verdict = 'malicious') >= 20
     AND count(*) FILTER (WHERE verdict = 'clean') * 4 <= count(*) FILTER (WHERE verdict = 'malicious')
), risky AS (
  SELECT DISTINCT sha256 FROM ai_fp
   WHERE signature ~* '(backdoor|dropper|webshell|web_shell|uploader|ai\\.learned|globalsdispatch)'
     AND path ~* '(^|/)wp-content/(mu-plugins/[^/]+\\.php$|uploads/.*\\.(php[0-9]?|phtml|phar|pht|inc|zip)$)'
), bad AS (
  SELECT sha256 FROM ai_kb WHERE verdict = 'clean' AND NOT overridden AND (match IN (SELECT match FROM fam) OR sha256 IN (SELECT sha256 FROM risky))
), upd AS (
  UPDATE ai_kb SET verdict = 'suspicious', confidence = LEAST(confidence, 60),
         reason = left('Not restored: the AI found it clean, but this malware family is mostly malicious; an administrator decides. AI: ' || reason, 600),
         updated_at = now(), seq = nextval(pg_get_serial_sequence('ai_kb', 'seq'))
   WHERE sha256 IN (SELECT sha256 FROM bad)
  RETURNING sha256
)
DELETE FROM ai_fp WHERE sha256 IN (SELECT sha256 FROM upd);
`,
  },
  {
    version: '017_ipdb_probes',
    sql: `
-- Scanners the agents' WAF refused are reported to the IPDB too, with
-- their own cursor (waf_events ids on the agent).
ALTER TABLE servers ADD COLUMN ipdb_probe_cursor bigint NOT NULL DEFAULT 0;
`,
  },
  {
    version: '018_ipdb_cleared',
    sql: `
-- Visitors behind an IPDB-listed address who solved the CAPTCHA: the
-- address leaves the shared list until it is reported again (feeds: until
-- 'until').
CREATE TABLE ipdb_cleared (
  ip          inet PRIMARY KEY,
  server_id   uuid REFERENCES servers(id) ON DELETE SET NULL,
  cleared_at  timestamptz NOT NULL DEFAULT now(),
  until       timestamptz NOT NULL
);
`,
  },
  {
    version: '019_abuseipdb',
    sql: `
-- The operator's AbuseIPDB key (Master » IPDB): its blacklist joins the
-- shared IPDB of every server. One row.
CREATE TABLE ipdb_abuseipdb (
  id             int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  api_key        text NOT NULL DEFAULT '',
  enabled        boolean NOT NULL DEFAULT true,
  confidence     int NOT NULL DEFAULT 100,
  max_ips        int NOT NULL DEFAULT 10000,
  last_fetch_at  timestamptz,
  last_count     int NOT NULL DEFAULT 0,
  last_error     text NOT NULL DEFAULT '',
  updated_at     timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '020_abuseipdb_checks',
    sql: `
-- AbuseIPDB by plan: daily blacklist downloads and checks as AbuseIPDB
-- reports them, and checks of new attackers our servers report.
ALTER TABLE ipdb_abuseipdb
  ADD COLUMN blacklist_limit int NOT NULL DEFAULT 5,
  ADD COLUMN check_limit int NOT NULL DEFAULT 1000,
  ADD COLUMN check_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN check_min int NOT NULL DEFAULT 75,
  ADD COLUMN checks_day date,
  ADD COLUMN checks_today int NOT NULL DEFAULT 0;
-- Addresses already checked (not checked again for a few days).
CREATE TABLE ipdb_abuse_checks (
  ip          inet PRIMARY KEY,
  score       int NOT NULL,
  checked_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ipdb_abuse_checks_at ON ipdb_abuse_checks (checked_at);
`,
  },
  {
    version: '021_distrust_hidden_and_families',
    sql: `
-- 016 again, with the places malware hides that it missed (hidden folders in
-- a website, wp-content drop-ins, files WordPress does not ship in
-- wp-admin/user and wp-admin/network): the AI cleared fake plugins of the
-- GlobalsDispatch family and a file manager in wp-admin/user. Their "clean"
-- becomes "suspicious" (an administrator decides) on every server.
WITH fam AS (
  SELECT match FROM ai_kb
   WHERE match ~* '(backdoor|dropper|webshell|web_shell|uploader|ai\\.learned|globalsdispatch|compressedpayload)'
   GROUP BY match
  HAVING count(*) FILTER (WHERE verdict = 'malicious') >= 20
     AND count(*) FILTER (WHERE verdict = 'clean') * 4 <= count(*) FILTER (WHERE verdict = 'malicious')
), risky AS (
  SELECT DISTINCT sha256 FROM ai_fp
   WHERE path ~* '(/(wp-content|public_html)/([^/]+/)*\\.(?!well-known/)[^/]+/|wp-content/(db|object-cache|advanced-cache)\\.php$|wp-content/uploads/.*\\.(php[0-9]?|phtml|phar|pht|inc|zip)$|wp-content/mu-plugins/[^/]+\\.php$)'
      OR (path ~* '/wp-admin/(user|network)/[^/]+\\.php$' AND path !~* '/wp-admin/(user|network)/(about|admin|credits|freedoms|index|menu|privacy|profile|user-edit|contribute|edit|settings|setup|site-info|site-new|site-settings|site-themes|site-users|sites|theme-editor|theme-install|themes|update-core|update|upgrade|user-new|users|plugin-editor|plugin-install|plugins)\\.php$')
), bad AS (
  SELECT sha256 FROM ai_kb WHERE verdict = 'clean' AND NOT overridden
     AND (match IN (SELECT match FROM fam) OR sha256 IN (SELECT sha256 FROM risky))
), upd AS (
  UPDATE ai_kb SET verdict = 'suspicious', confidence = LEAST(confidence, 60),
         reason = left('Not restored: the AI found it clean, but it is a malware family or sits where malware hides; an administrator decides. AI: ' || reason, 600),
         updated_at = now(), seq = nextval(pg_get_serial_sequence('ai_kb', 'seq'))
   WHERE sha256 IN (SELECT sha256 FROM bad)
  RETURNING sha256
)
DELETE FROM ai_fp WHERE sha256 IN (SELECT sha256 FROM upd);
`,
  },
  {
    version: '022_next_level',
    sql: `
-- New WAF rules only watch until an administrator approves them.
CREATE TABLE waf_rule_decisions (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  rule_id     int NOT NULL,
  status      text NOT NULL CHECK (status IN ('enforce', 'watch')),
  decided_by  uuid,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, rule_id)
);

-- "Why am I blocked?": visitors ask to be unblocked from the portal's page.
CREATE TABLE unblock_requests (
  id          bigserial PRIMARY KEY,
  ip          inet NOT NULL,
  site        text NOT NULL,
  email       text NOT NULL DEFAULT '',
  message     text NOT NULL DEFAULT '',
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done', 'rejected')),
  handled_by  uuid,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX unblock_requests_open ON unblock_requests (status, created_at DESC);
CREATE INDEX unblock_requests_ip ON unblock_requests (ip, created_at DESC);
`,
  },
  {
    version: '023_mcp_oauth',
    sql: `
-- MCP connectors that sign in with OAuth (Claude Code in the cloud and other
-- clients that do not take a token in the URL). A grant is one approved
-- connection; its access tokens are rows of mcp_tokens.
CREATE TABLE oauth_clients (
  client_id      text PRIMARY KEY,
  client_name    text NOT NULL DEFAULT '',
  redirect_uris  text[] NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE oauth_codes (
  code_hash       text PRIMARY KEY,
  client_id       text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  user_id         uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  redirect_uri    text NOT NULL,
  code_challenge  text NOT NULL,
  scope           text NOT NULL CHECK (scope IN ('read','write')),
  expires_at      timestamptz NOT NULL,
  used_at         timestamptz
);
CREATE TABLE oauth_grants (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id     text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  user_id       uuid REFERENCES users(id) ON DELETE CASCADE,
  scope         text NOT NULL CHECK (scope IN ('read','write')),
  refresh_hash  text NOT NULL UNIQUE,
  created_at    timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz
);
-- An access token replaced by a refresh keeps working for a day (revoked_at
-- in the future), so a second client session using it is not cut off.
ALTER TABLE mcp_tokens ADD COLUMN grant_id uuid REFERENCES oauth_grants(id) ON DELETE CASCADE;
`,
  },
  {
    version: '024_captcha_method',
    sql: `
-- CAPTCHA page log: which check was solved (turnstile / altcha) and, when
-- the page was solved from another address than the website saw, that one
-- (one address passing many others is someone passing bots through).
ALTER TABLE captcha_events ADD COLUMN method text NOT NULL DEFAULT '';
ALTER TABLE captcha_events ADD COLUMN solver_ip text NOT NULL DEFAULT '';
CREATE INDEX captcha_events_account_solver ON captcha_events (account_id, solver_ip) WHERE solver_ip <> '';
`,
  },
  {
    version: '025_billing_email',
    sql: `
-- The website's purchases are bound to the account billing created, by the
-- email it was created for: never to any portal user who happens to use
-- that address (an owner could add a user with a buyer's email and take
-- over the licence and the servers installed from it). Existing customer
-- accounts (those with a licence) get their first owner's email.
ALTER TABLE accounts ADD COLUMN billing_email text;
UPDATE accounts a SET billing_email = lower(o.email)
  FROM (SELECT DISTINCT ON (account_id) account_id, email FROM users WHERE role = 'owner' ORDER BY account_id, created_at) o
 WHERE o.account_id = a.id AND NOT a.platform AND EXISTS (SELECT 1 FROM account_licenses l WHERE l.account_id = a.id);
CREATE UNIQUE INDEX accounts_billing_email_uq ON accounts (billing_email) WHERE billing_email IS NOT NULL;
`,
  },
  {
    version: '026_ai_kb_account',
    sql: `
-- AI verdicts on files from customer accounts' servers. A customer has root
-- on their server and can sign any judge request (a harmless excerpt under
-- a web shell's hash), so these verdicts serve only that account's servers;
-- the fleet knowledge base (ai_kb, sent to every server) takes verdicts from
-- the platform's servers and administrators only.
CREATE TABLE ai_kb_account (
  account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  sha256      text NOT NULL,
  verdict     text NOT NULL CHECK (verdict IN ('malicious','suspicious','clean')),
  confidence  integer NOT NULL DEFAULT 0,
  reason      text NOT NULL DEFAULT '',
  injected    boolean NOT NULL DEFAULT false,
  cut         jsonb NOT NULL DEFAULT '[]'::jsonb,
  model       text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, sha256)
);
`,
  },
  {
    version: '027_mcp_token_expiry',
    sql: `
-- OAuth access tokens expire (clients refresh them); tokens made on the AI
-- Connector page keep no expiry.
ALTER TABLE mcp_tokens ADD COLUMN expires_at timestamptz;
`,
  },
  {
    version: '028_prune_and_login_indexes',
    sql: `
-- The hourly prunes and lookups by time or signature scanned whole tables
-- (server_metrics' key starts with server_id; captcha_events' index with
-- account_id; ai_kb had none on match). Failed sign-ins are counted per
-- email to slow down password guessing against one account.
CREATE INDEX server_metrics_ts_idx ON server_metrics USING brin (ts);
CREATE INDEX captcha_events_at_idx ON captcha_events (at);
CREATE INDEX ai_kb_match_idx ON ai_kb (match) WHERE match <> '';
CREATE INDEX audit_login_failed_idx ON audit_events (lower(detail->>'email'), created_at) WHERE action = 'auth.login_failed';
`,
  },
  {
    version: '029_captcha_event_reason',
    sql: `
-- Why a check was refused or failed: "rejected" had five causes that the
-- reports could not tell apart.
ALTER TABLE captcha_events ADD COLUMN reason text NOT NULL DEFAULT '';
`,
  },
  {
    version: '030_captcha_event_source',
    sql: `
-- Who was sent to the check: '' a login page's suspect, 'firewall' a
-- visitor the server's firewall redirected (IPDB, ban).
ALTER TABLE captcha_events ADD COLUMN source text NOT NULL DEFAULT '';
`,
  },
  {
    version: '031_captcha_event_via',
    sql: `
-- Site mode: where the check was solved. 'site' on the website's own
-- address, 'port-timeout' / 'port-refused' on the portal because the
-- browser did not reach the website's CAPTCHA port; '' portal mode.
ALTER TABLE captcha_events ADD COLUMN via text NOT NULL DEFAULT '';
`,
  },
  {
    version: '032_ipdb_relay',
    sql: `
-- Apple's iCloud Private Relay egress ranges (ipdb/shared.ts): kept off
-- the fleet's list. Downloaded daily, kept here across restarts.
CREATE TABLE ipdb_relay (cidr cidr NOT NULL);
`,
  },
  {
    version: '033_vuln_feed',
    sql: `
-- New plugin/theme/core vulnerabilities (vulnfeed/service.ts): one row per
-- affected component; seq numbers new and changed rows for the agents.
CREATE SEQUENCE vuln_feed_seq;
CREATE TABLE vuln_feed (
  id text PRIMARY KEY,
  kind text NOT NULL,
  slug text NOT NULL,
  title text NOT NULL DEFAULT '',
  cvss real NOT NULL DEFAULT 0,
  ranges jsonb NOT NULL,
  patched jsonb NOT NULL DEFAULT '[]',
  published timestamptz,
  updated text,
  seq bigint NOT NULL DEFAULT 0
);
CREATE INDEX vuln_feed_seq_idx ON vuln_feed (seq);
`,
  },
  {
    version: '034_vuln_feed_config',
    sql: `
-- The operator's Wordfence Intelligence API key and webhook secret (Master »
-- Plugin Vulnerabilities); they never leave the portal.
CREATE TABLE vuln_feed_config (
  id int PRIMARY KEY CHECK (id = 1),
  api_key text NOT NULL DEFAULT '',
  webhook_secret text NOT NULL DEFAULT '',
  last_sync_at timestamptz,
  last_changed int NOT NULL DEFAULT 0,
  last_error text NOT NULL DEFAULT '',
  last_webhook_at timestamptz,
  last_webhook_ok boolean,
  updated_at timestamptz NOT NULL DEFAULT now()
);
`,
  },
  {
    version: '035_vuln_feed_retry',
    sql: `
-- Wordfence's usage limit and the last download attempt survive a restart
-- (a portal restarting every minute downloaded the feed every minute).
ALTER TABLE vuln_feed_config ADD COLUMN retry_at timestamptz;
ALTER TABLE vuln_feed_config ADD COLUMN last_attempt_at timestamptz;
`,
  },
  {
    version: '036_vuln_dispatch',
    sql: `
-- What was sent to the servers and when (each feed download, webhook
-- delivery or resend that numbered advisories), which servers received it,
-- and what each server did on each site (Master » Plugin Vulnerabilities).
CREATE TABLE vuln_dispatch (
  id bigserial PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  source text NOT NULL,
  note text NOT NULL DEFAULT '',
  seq_from bigint NOT NULL,
  seq_to bigint NOT NULL,
  count int NOT NULL
);
CREATE INDEX vuln_dispatch_seq_idx ON vuln_dispatch (seq_from, seq_to);
-- The advisories numbered before dispatches were kept (the first resend).
INSERT INTO vuln_dispatch (source, note, seq_from, seq_to, count)
  SELECT 'resend', 'sent before this report existed', min(seq), max(seq), count(*)::int FROM vuln_feed WHERE seq > 0 HAVING count(*) > 0;
CREATE TABLE vuln_receipts (
  server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  dispatch_id bigint NOT NULL REFERENCES vuln_dispatch(id) ON DELETE CASCADE,
  received_at timestamptz NOT NULL DEFAULT now(),
  advisories int NOT NULL DEFAULT 0,
  sites int NOT NULL DEFAULT 0,
  PRIMARY KEY (server_id, dispatch_id)
);
CREATE TABLE vuln_results (
  id bigserial PRIMARY KEY,
  dispatch_id bigint REFERENCES vuln_dispatch(id) ON DELETE SET NULL,
  server_id uuid NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  advisory_id text NOT NULL,
  kind text NOT NULL,
  slug text NOT NULL,
  title text NOT NULL DEFAULT '',
  cvss real NOT NULL DEFAULT 0,
  site_path text NOT NULL,
  domain text NOT NULL DEFAULT '',
  account text NOT NULL DEFAULT '',
  version text NOT NULL,
  action text NOT NULL,
  to_version text NOT NULL DEFAULT '',
  detail text NOT NULL DEFAULT '',
  at timestamptz NOT NULL,
  UNIQUE (server_id, advisory_id, site_path, version)
);
CREATE INDEX vuln_results_dispatch_idx ON vuln_results (dispatch_id, server_id, action);
`,
  },
  {
    version: '037_captcha_used',
    sql: `
-- Signed check links that were passed (sha256 of the signature): never
-- accepted again (owner, 2026-11-13).
CREATE TABLE captcha_used (
  link text PRIMARY KEY,
  until timestamptz NOT NULL
);
`,
  },
  {
    version: '038_ai_kb_no_blank',
    sql: `
-- A blank file runs no code: no verdict is kept for empty content
-- (2026-11-14: "malicious" for the empty hash flagged every empty
-- index.html of the fleet). Agents from 0.24.70 drop their copy themselves.
DELETE FROM ai_kb WHERE sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
DELETE FROM ai_kb_account WHERE sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
`,
  },
  {
    version: '039_ipdb_two_servers',
    sql: `
-- The fleet lists an address only when two different servers reported it,
-- and DoS bans are no evidence (2026-11-18: customers' own addresses in
-- Qatar listed by one server's mail-password and DoS bans). Entries one
-- server put there go; the next rebuild lists again what still qualifies.
DELETE FROM ipdb_reports WHERE source = 'dos';
DELETE FROM ipdb_entries WHERE source = 'community' AND reporters < 2;
-- The two customers' own addresses (owner: remove them from the list),
-- whatever listed them; an operator's manual entry stays.
DELETE FROM ipdb_reports WHERE ip IN ('78.101.151.120', '89.211.224.34');
DELETE FROM ipdb_entries WHERE cidr IN ('78.101.151.120/32', '89.211.224.34/32') AND source <> 'manual';
`,
  },
  {
    version: '040_crs431_false_bans',
    sql: `
-- OWASP CRS 4.31 (2026-11-24) refused every request while agents still
-- wrote the old method list (rule 911100): real visitors were banned for
-- "15 WAF blocked" and those bans reported. The WAF ban reports of those
-- days go, and what they listed is built again from the rest.
DELETE FROM ipdb_reports WHERE source = 'waf' AND created_at >= '2026-11-23 00:00:00+00' AND created_at < '2026-11-26 00:00:00+00';
DELETE FROM ipdb_entries WHERE source = 'community' AND first_seen >= '2026-11-23 00:00:00+00';
`,
  },
];
