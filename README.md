# 🛰️ ASM — Passive External Attack Surface Monitor

**Live demo → [morariuandreiraul.com/asm](https://morariuandreiraul.com/asm)**

ASM maps the *external attack surface* of any public domain: it discovers
subdomains from public Certificate Transparency logs, probes the live ones, and
reports email/DNS posture plus per-host HTTP security headers — a single 0–100
score with an A–F grade and a full subdomain table.

Think of it as "Scut on steroids": instead of grading one domain, it finds the
hosts an organisation exposes and grades the whole footprint.

It runs entirely at the edge on one Cloudflare Worker and is **100% passive and
legal**: subdomains come from public CT logs, DNS from DoH, and each host is
checked with a single browser-level HTTPS GET. No port scanning, no payloads, no
intrusion.

---

## What it does

1. **Subdomain discovery** — queries public Certificate Transparency logs
   (certSpotter, with crt.sh as fallback) to enumerate names that have ever been
   issued a TLS certificate under the domain.
2. **Liveness + fingerprint** — issues one HTTPS GET per host (up to 14 in
   parallel) to see which are live, what server they run, and how many of 6
   security headers they set.
3. **Apex posture** — SPF / DMARC / DNSSEC / CAA / MX on the root domain.
4. **Scoring** — weighted across email security, apex headers, and the HSTS
   hygiene of the live subdomains.

## Example

`tryhackme.com` → **86 subdomains discovered**, 14 probed, graded on apex headers
and subdomain HSTS coverage — rendered as a table (host · state · server ·
headers · HSTS).

## How it works

```
Browser ──► Cloudflare Worker ──► Certificate Transparency logs (certSpotter / crt.sh)
                              ├──► DNS-over-HTTPS (Cloudflare 1.1.1.1)
                              └──► one HTTPS GET per host (headers only)
```

Discovery, DNS and per-host checks run concurrently; results are cached at the
edge for 10 minutes per domain. Entirely stateless — nothing about the target is
stored.

## Run it yourself

```bash
npm i -g wrangler
git clone https://github.com/morariuraulandrei-commits/asm.git && cd asm
wrangler deploy
```

The Worker serves the UI (`/`) and the JSON API
(`/api/asm?domain=example.com`). No build step, no dependencies.

### API

```
GET /api/asm?domain=example.com
```

```json
{
  "ok": true,
  "domain": "example.com",
  "score": 61,
  "grade": "C",
  "summary": { "subsFound": 42, "subsShown": 14, "subsLive": 9, "headersPass": 4 },
  "sections": [ { "title": "Email & DNS security", "items": [] } ],
  "subdomains": [ { "host": "api.example.com", "alive": true, "server": "cloudflare", "headers": 5, "hsts": true } ]
}
```

## Legal & ethics

ASM uses only **public** data: Certificate Transparency logs (a public,
append-only system every CA is required to publish to), public DNS, and the HTTP
response of each host's own homepage. It performs **no** active scanning — no
port scanning, service probing, payloads, brute force or exploitation. This is
reconnaissance from open sources (OSINT), not a computer-intrusion technique
under Romanian Criminal Code art. 360–366 or EU Directive 2013/40/EU. No personal
data is collected or stored (GDPR-clean). Private / internal / IP targets are
rejected.

## Tech

Cloudflare Workers · Certificate Transparency · DNS-over-HTTPS · zero dependencies · vanilla JS UI

## License

MIT © Morariu Andrei Raul
