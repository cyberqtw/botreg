# botreg

English | [繁體中文](README.zh-TW.md)

Log-driven bot registry, identity verifier and policy generator.
**Observe first, enforce later.**

botreg is not a WAF and not a blocklist. It answers three questions from your own access logs:

1. **Who claims to be a bot?** Matches User-Agents against a merged registry
   ([crawler-user-agents](https://github.com/monperrus/crawler-user-agents),
   [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt), optionally
   [Cloudflare Radar](https://radar.cloudflare.com/bots)).
2. **Is the claim true?** Checks the client IP against operator-published ranges (Google, Bing,
   OpenAI, Anthropic, Perplexity, Apple, Common Crawl, DuckDuckGo, Automattic/WordPress.com) or
   forward-confirmed reverse DNS (Google, Bing, Apple, Yandex, Baidu, Naver, Shareaholic).
3. **What is new?** Bot-like User-Agents nobody has catalogued yet go to a review queue.
4. **What does an address do?** Scanners that send a normal browser User-Agent claim nothing, so
   botreg also flags addresses by behaviour: probing for `.env` or `.git`, password guessing,
   mostly-404 answers, very high volume.

Your decisions go into one policy file, which compiles to nginx, Apache, Cloudflare WAF and
robots.txt rules. Generated rules start in observe mode, which labels and logs without rejecting.

## Why "claimed vs verified" matters

A User-Agent is free text. Blocking by UA alone fails both ways: scrapers copy `Googlebot`, and a
leaked blocklist can lock out the crawlers you need. botreg sorts every request into one of these
verdicts:

| verdict        | meaning                                                                   | typical action |
|----------------|---------------------------------------------------------------------------|----------------|
| `verified`     | UA claims a verifiable bot and the IP proves it                           | per policy     |
| `impersonator` | UA claims a verifiable bot and the IP disproves it                        | **block**      |
| `unverified`   | claim is verifiable but no data to decide (not synced, DNS timeout)       | per policy     |
| `declared`     | known bot that *cannot* be verified (see below)                           | per policy     |
| `unknown-bot`  | bot-like UA not in any registry; goes to the review queue                 | rate limit     |
| `browser` / `other` | not a bot by its UA                                                  | -              |
| `ignored`      | UA marked "ignore" in review, or the address is on the ignore list        | -              |

`impersonator` is the most reliable signal, and the safest one to block automatically.

### Not every bot can be verified

The registry records an **operator type** for each bot:

- `company`: one operator on its own infrastructure (Googlebot, GPTBot). Verifiable.
- `distributed`: many independent operators run the same software. **yacybot** is the textbook
  case. YaCy is a peer-to-peer search engine where every peer crawls from its own address, so
  there is no IP list and no rDNS to check, and there is no single operator to trust or block.
  Treat it per IP (rate limit) instead.
- `tool`: a library anyone can use (`curl`, `python-requests`, Scrapy, headless browsers).

`distributed` and `tool` bots are always `declared`, never `verified` or `impersonator`.

## IP behaviour

For requests whose User-Agent looks like a normal browser, `analyze` counts per address and day:

| signal     | default threshold (per day)                          | verdict |
|------------|------------------------------------------------------|---------|
| `probe`    | 2 requests for paths no visitor asks for (`.env`, `.git`, `phpinfo.php`, backup archives, user enumeration ...) | `scanner` |
| `login`    | 20 requests for `wp-login.php` or `xmlrpc.php`       | `scanner` |
| `notfound` | at least 20 requests and half of them 404            | `scanner` only together with another signal |
| `many-uas` | 5 different browser UAs                              | supporting signal only (mobile carriers share addresses) |
| `heavy`    | 1000 requests                                        | `heavy` |

The report lists flagged addresses under "Browser-UA addresses flagged by behaviour", and
`botreg behaviour` lists what `generate` will use. The defaults come from 14 days of logs of three
WordPress sites (1.8 million requests). Paths and thresholds live in
[`botreg/data/behaviour.toml`](botreg/data/behaviour.toml): copy it and pass `--behaviour FILE` to
both `analyze` and `generate`.

Generated rules use the addresses flagged in the last 7 days that have data
(`[behaviour] window_days`), because residential addresses change hands. They never block a whole
address:

- `scanner` addresses are denied on the sensitive paths only (`behaviour.scanner = "block"`).
  A real visitor who inherits the address can still read the site.
- `heavy` addresses get their own generous rate limit, 2 r/s with a burst of 100
  (`behaviour.heavy = "ratelimit"`). Apache has no core limiter and only logs them.

As with every rule, nothing is rejected until you generate with `--enforce`. Addresses you put on
the ignore list are left out.

## Install

Python 3.11+, no dependencies.

```sh
pip install .            # or: python -m botreg ...
```

## Quick start

```sh
botreg sync                                   # fetch sources and IP ranges
botreg analyze /var/log/nginx/access.log*     # classify, record history, queue unknowns
botreg review                                 # decide on unknown UAs (b/h/i/s)
botreg init policy.toml                       # example policy, edit to taste
botreg generate --policy policy.toml -o out/  # observe-mode rules for every target
# ... deploy, watch botreg.log for a week, then:
botreg generate --policy policy.toml -o out/ --enforce
```

Other commands: `botreg show NAME`, `botreg check --ua ... --ip ...`, `botreg stats --days 30`,
`botreg behaviour --days 7`, `botreg sources`, `botreg review --list` / `--mark ID --as bot|human|ignore`.

Your own uptime monitors and office networks can dwarf real traffic. Put them on the ignore list
and `analyze` leaves them out of every count, the review queue and the IP behaviour rules (history
already recorded is not changed):

```sh
botreg ignore-ip add 203.0.113.7 2001:db8:10::/48 --note "uptime monitor"
botreg ignore-ip list
botreg ignore-ip remove 203.0.113.7
```

Run `sync` daily and `analyze` on rotated logs, for example with a systemd timer:

```ini
# /etc/systemd/system/botreg.service
[Service]
Type=oneshot
Environment=BOTREG_DB=/var/lib/botreg/registry.sqlite
ExecStart=/usr/local/bin/botreg sync
ExecStart=/usr/local/bin/botreg analyze /var/log/nginx/access.log.1

# /etc/systemd/system/botreg.timer
[Timer]
OnCalendar=daily
Persistent=true
[Install]
WantedBy=timers.target
```

`analyze` remembers each file it has ingested (path, inode, size and mtime), so running it twice on
the same file does not double-count.

## Policy

```toml
mode = "observe"

[defaults]
impersonator = "block"
unknown_bot  = "ratelimit"
declared     = "allow"

[categories]
search-engine = "allow"
ai-training   = "block"
seo           = "ratelimit"
scanner       = "block"

[bots]
yacybot = "ratelimit"

[ratelimit]
rate  = "30r/m"
burst = 20

[behaviour]
window_days = 7
scanner     = "block"      # sensitive paths only; "allow" logs only
heavy       = "ratelimit"  # "allow" logs only
heavy_rate  = "2r/s"
heavy_burst = 100
```

Actions are `allow`, `ratelimit`, `challenge` and `block`. Precedence is a `[bots]` entry, then a
`[categories]` entry, then `defaults.declared`. Run `botreg init` for the full annotated example.

## Targets

| target     | files                                   | notes |
|------------|-----------------------------------------|-------|
| nginx      | `botreg-http.conf`, `botreg-server.conf` | Impersonator detection by `geo` on published ranges. Observe mode runs `limit_req` in dry run. `challenge` degrades to rate limiting. IP behaviour rules included. |
| Apache 2.4 | `botreg-apache.conf`                    | `SetEnvIf` / `SetEnvIfExpr -R`. No core rate limiter: `ratelimit` is labelled and logged only (feed `botreg.log` to fail2ban, mod_qos or mod_evasive). IP behaviour rules included; `heavy` is logged only. |
| Cloudflare | `botreg-cloudflare.json`                | Rulesets API JSON for custom rules plus one rate limiting rule. Uses `cf.client.bot` and `cf.verified_bot_category`. Impersonator rule needs Radar data. |
| robots.txt | `robots-botreg.txt`                     | Blocked AI-category bots only. A request, not enforcement. Kept apart from the server rules. |

Deployment caveats, all verified in the end-to-end tests:

- **nginx**: include `botreg-server.conf` in a `server {}` that already has its own `access_log`.
  An `access_log` in that block replaces the ones inherited from `http {}`. `limit_req` does not
  apply to locations that end with `return`, because `return` finishes the request before the
  preaccess phase. Behind a proxy or CDN, set up `realip` first.
- **Apache**: behind a proxy or CDN, set up `mod_remoteip` first. `-R` tests the address that
  module provides. Rules generated before 0.2.0 could be bypassed with a request header named
  like one of botreg's variables; regenerate them.
- **Cloudflare**: IP behaviour rules are not generated for this target. The `log` action used in observe mode is Enterprise-only. On other plans, use the
  expressions as Security Analytics filters. Free plans allow one rate limiting rule (10 s period).
  `contains` cannot respect word boundaries, so tokens shorter than 5 characters are left out.
- nginx and Apache only detect impersonators for bots with published IP ranges. rDNS-only bots
  (Yandex, Baidu, Shareaholic) are verified offline by `botreg analyze`.

`--scope actionable` drops allowed bots that no stricter rule could catch, which gives smaller
nginx and Apache configs.

## Data sources and licences

| source | licence | how botreg uses it |
|--------|---------|--------------------|
| crawler-user-agents | MIT | UA patterns, tags, Web Bot Auth directories |
| ai.robots.txt | MIT | AI crawler names, robots.txt tokens, purpose |
| Operator IP lists | published for verification | fetched at sync time |
| Cloudflare Radar | **CC BY-NC 4.0** | optional; fetched with your own token (`CLOUDFLARE_API_TOKEN`), stored only in your local database, never redistributed |

Commercial users must decide for themselves whether the Radar licence fits their use. Without a
token, botreg works with the MIT sources only.

## Privacy

Access logs contain IP addresses, which are personal data in many jurisdictions. botreg keeps
everything in a local SQLite file and sends nothing anywhere, apart from DNS lookups for
verification. `--truncate-ips` stores /24 and /48 prefixes instead of full addresses in the review
queue. The PTR cache (7 days) and the IP behaviour table hold full addresses (the rules need
them). Never commit real logs; the test fixtures use
documentation ranges (RFC 5737, RFC 3849) and public crawler addresses only.

## Limits

- Scrapers that use real browser User-Agents behind residential proxies and spread requests thin
  (one or two per address) are out of reach of per-address signals.
- Web Bot Auth signatures live in request headers that access logs do not record. Bots that use it
  are recorded as `declared`.
- botreg never fetches URLs found inside User-Agents. They are attacker-controlled, and fetching
  them would let any client steer your server.

## Development

```sh
python3 -m unittest discover -s tests -t .      # unit + golden-file tests, offline
UPDATE_GOLDEN=1 python3 -m unittest tests.test_policy   # after intended output changes
scripts/fixture-db.py /tmp/fx.sqlite                    # offline registry for end-to-end runs
botreg --db /tmp/fx.sqlite generate --target nginx apache --enforce -o /tmp/out
scripts/e2e-nginx.sh /tmp/out enforce                   # real nginx in Docker
scripts/e2e-apache.sh /tmp/out enforce                  # real httpd in Docker
```

Curated verification data lives in `botreg/data/verifiers.toml`. Contributions there need a public
source from the operator. Do not add shared cloud rDNS suffixes such as `googleusercontent.com`:
any customer VM gets those names.

## Licence

MIT
