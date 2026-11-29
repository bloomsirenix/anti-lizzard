# OH-botraiders

Spam-registration bot swarm observed flooding **obsidianhost.net** (PNLCS billing panel)
with fake client accounts, 2026-11-21 → 2026-11-29.

## Campaign stats

| metric | value |
|---|---|
| fake accounts created | 2,877 |
| window | 2026-11-21 → 2026-11-29 |
| peak day | 2026-11-27 (697 signups) |
| unique spam URLs | 2,877 (one tracking URL per account) |
| spam infrastructure domains | 49 |
| real accounts on the host | 3 |

## Signature

Every fake account has its `first_name` / `last_name` field stuffed with an ad
payload — a 100% signature:

```
* * * 🔥 <casino/scam ad text with URL> * * * <random token>
```

- `* * *` marker present in **2877/2877** payloads
- URL present in **2877/2877** payloads
- `go-bv.php` redirector script in ~68% of payloads
- emoji dressing (🔥⚡🚀🔑) in 2876/2877

Detection rule: reject/drop any registration POST whose name fields contain
`* * *` or `https?://`. Zero false-positive risk — no human puts either in
a name field. A ready-to-deploy Cloudflare Worker that returns **444** is in
`cloudflare-worker-444.js`.

## Attribution — the operator

Every redirector funnels to one affiliate landing:

```
bot signup → * * * payload → go-bv.php redirector (cookie-gated, JS reload)
          → fake "slots strategy" article → CTA → new2026.pro?promo=sucesso
```

| | |
|---|---|
| operator domain | `new2026.pro` |
| registrar | Dynadot Inc |
| registered | 2026-10-27 (one month before the flood — throwaway) |
| nameservers | Cloudflare (riy a/hayes.ns.cloudflare.com) |
| affiliate tag | `?promo=sucesso` |
| vertical | casino / slots affiliate scam |
| status | DNS dead as of 2026-11-29 — already burned |

The go-bv.php redirectors are a two-stage filter: first hit sets `check=1`
and reloads (kills dumb scrapers), second hit serves a fake gambling-advice
article whose CTA links to `new2026.pro?promo=sucesso`. Four independent
redirector hosts were verified to funnel to the same destination.

## Infrastructure

Two layers in `spam_domains.csv` / `spam_domains.txt`:

1. **Likely actor-owned throwaway domains** — high volume, gibberish or
   newly-registered: `tryibs.com` (192), `cesihm.com` (176), `3338999.xyz` (161),
   `fretigo.com` (151), `darejeans.com` (148), `localrecgr.info` (137),
   `eccwe.com`, `yttrium.global`, `domcoffee.site`, `myxa.cc`…
2. **Compromised legitimate sites** hosting the `go-bv.php` redirector —
   small businesses/orgs with hacked CMS installs: `plazahairsalon.com`,
   `autodis.lu`, `peroa.com.br`, `rrmkaryacollege.org`, `sanei-seisaku.co.jp`,
   `uedakankouji.co.jp`, `drive-piscines-37.fr`, `millathomes.com`…
   (Site owners were likely never notified — worth an abuse heads-up.)

## Bot emails

Registration emails by domain — mostly freemail + typo-squats:

- `gmail.com` 2,072 · `1win.xyz` 256 · `mail.ru` 122 · `1win.com` 81 ·
  `hotmail.com` 61 · `icloud.com` 39 · `yandex.ru` 27 · `yahoo.com` 26
- Mail.ru family (`mail.ru`, `bk.ru`, `list.ru`, `inbox.ru`, `rambler.ru`,
  `myrambler.ru`, `qip.ru`) and gmail typo domains (`gamil.com`, `gmil.com`,
  `gmai.com`, `gnail.com`, `gimal.com`, `gimail.com`, `gmail.ru`, `ivloud.com`,
  `ynadex.ru`) — consistent with RU-aligned freemail botnets.
- `1win.xyz`/`1win.com` cluster (337 accounts) — 1win is a casino brand,
  matching the casino-ad payloads.

## IPs — masked

Signup IPs recorded by the panel were all **Cloudflare edge addresses**
(104.23.x.x, 162.158.x.x, 172.64–71.x.x, 141.101.x.x — `CLOUDFLARENET`).
Either the panel logged the proxy peer instead of `CF-Connecting-IP`, or the
swarm egresses through Cloudflare WARP. No usable client IPs are published
here; the real ones live only in the target's Cloudflare Security-events log.

## Files

| file | contents |
|---|---|
| `spam_public.json` | per-account records: SHA-256 of email, timestamp, spam domain, spam URL, payload excerpt |
| `spam_domains.csv` | the 49 infrastructure domains ranked by account count |
| `spam_domains.txt` | same, one per line — drop into blocklists / Pi-hole / RPZ |
| `cloudflare-worker-444.js` | edge rule killing the `* * *` signature with a connection reset |

Emails are SHA-256-hashed only: many looked like real people's harvested
addresses, not actor-owned mailboxes.
