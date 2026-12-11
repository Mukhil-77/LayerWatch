# LayerWatch on Vercel

This folder is a ready-to-deploy Vercel project: the LayerWatch dashboard (static) plus a serverless function that runs the
**same detection engine** on a capture you upload.

## What works on Vercel, and what cannot

| Works | Cannot run on Vercel (needs the full backend) |
|---|---|
| Upload a `.pcap` / `.pcapng` (up to 4 MB) and get real analysis: alerts with MITRE tags and scores, flows, hosts, hunt, analytics, packet tree/hex, follow-stream, CSV export | Live packet capture, WebSocket live feed, Suricata/Zeek tailing, rolling PCAPs, scheduled PDF reports, e-mail/Slack alerts, users and roles, saved state |
| Tune thresholds, trusted sources and HOME_NET; the capture is re-analysed | Anything that needs a process that keeps running |

Why: Vercel runs short-lived serverless functions (no raw sockets, no background tasks, no persistent disk, no WebSockets). The upload
is analysed in memory and deleted; **nothing is stored**. For a live sensor, run the full backend (Docker/VPS/Security Onion box)
and either use its own dashboard or point this Vercel dashboard at it (see "Use your own sensor" below).

## Deploy (5 minutes)

**Option A: Vercel CLI**
```bash
npm i -g vercel
cd vercel            # this folder
vercel --prod        # accept the defaults; Framework Preset: Other
```
**Option B: Git**: push this folder to a repository, then Vercel -> Add New -> Project -> import it (Framework Preset: Other,
no build command, no output directory).

### Environment variables (Project -> Settings -> Environment Variables)
| Name | Purpose |
|---|---|
| `LW_ANALYZE_TOKEN` | **Recommended.** If set, the analyzer requires this token (the dashboard asks for it). Without it, anyone who finds your URL can use your function's compute. |
| `LW_TIME_BUDGET` | Seconds before analysis stops and returns a partial result (default 40; keep it below the function limit). |
| `LW_MAX_PACKETS` | Packet cap per upload (default 80,000). |

Also consider Vercel's Deployment Protection (password / SSO) for the whole site.

### Limits to know
- Request body limit on Vercel functions is 4.5 MB; the analyzer accepts 4 MB. Trim bigger captures: `editcap -c 50000 in.pcap out.pcap`.
- `vercel.json` sets `maxDuration` to 60 s. Your plan may cap it lower (Hobby commonly 10-60 s depending on settings); lower `LW_TIME_BUDGET` to fit.
  Typical speed is about 10,000 packets/s, so a 4 MB capture takes a few seconds.
- Cold starts add about a second on the first request.

## Use your own sensor (live data) from this Vercel dashboard
1. Run the full LayerWatch backend somewhere with HTTPS, with `LW_CORS_ORIGINS=https://your-project.vercel.app` (comma-separate several).
2. Rebuild this project pointing at it: `python deploy/make_vercel.py --api https://sensor.example.com` and redeploy.
   The dashboard then logs in to your backend (JWT, roles, WebSocket live feed) instead of using the analyzer. The API origin is added
   to the page's Content-Security-Policy `connect-src` and nothing else.

## Security notes
- The page is served with a strict Content-Security-Policy: the single inline script is pinned by SHA-256, no third-party scripts,
  no framing, connections only to this site (and your sensor if configured). Every string from the analyzer is sanitised on the server and
  neutralised and escaped again in the browser.
- Uploaded captures are untrusted input: parsing never raises on malformed data (fuzz-tested), size/packet/time limits apply, tuning overrides
  are whitelisted and validated. Credentials in FTP/POP3/IMAP/HTTP Basic/password fields are masked before analysis.
- Do not upload captures you are not authorised to inspect or that contain data you may not send to a third-party host (Vercel).

## What was tested, and what was not
Tested here: the packaged function in a clean virtualenv containing only `requirements.txt` (4 packages), 22 automated tests of the function,
and a Playwright run of the dashboard against a local emulation of this exact layout (static files, `/api/*` rewrite, headers from
`vercel.json`): upload, every page, tuning with re-analysis, export, oversize rejection, XSS payloads, zero CSP violations.
**Not tested: an actual deployment on Vercel** (no account/network access from the build environment). Vercel-specific behaviour
(routing of `/api/*`, plan limits, cold starts) is per Vercel's documentation, so do a first deploy and check the Function logs.
