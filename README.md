# Reverse Proxy Dashboard

Put many web apps behind one domain of yours. Enter a target URL, pick a public address, and the proxy for it runs right away, with HTTPS.

```
https://coco.proxy.mydomain.com  →  https://app.coco.com      (subdomain, recommended)
https://proxy.mydomain.com/wiki/ →  http://10.0.0.5:3000      (path)
https://admin.proxy.mydomain.com →  the dashboard
```

## Try it on your computer

You need Docker. No domain is required.

1. Copy `.env.example` to `.env` and set `ADMIN_PASSWORD` (at least 12 characters).
2. Start it:

   ```
   docker compose -f docker-compose.local.yml up --build
   ```

3. Open <http://admin.localhost:8080> and log in.

Browsers send every `*.localhost` name to your own machine. If one does not, use Chrome or Firefox.

## Run it on a server

### 1. DNS

Create two A records that point to your server:

| Name | Type | Value |
|---|---|---|
| `proxy.mydomain.com` | A | your server's IP |
| `*.proxy.mydomain.com` | A | your server's IP |

Add matching AAAA records if the server has IPv6. The wildcard means you never touch DNS again when you add an app. If you use Cloudflare, set both records to "DNS only" at first: its free certificate does not cover names this deep.

### 2. Settings

Copy `.env.example` to `.env` and fill in `BASE_DOMAIN`, `ADMIN_PASSWORD` and `ACME_EMAIL`. Put the password in single quotes if it contains `$` or `#`.

### 3. Start

Ports 80 and 443 must be reachable from the internet.

```
docker compose up -d --build
```

Open `https://admin.proxy.mydomain.com`. The first visit to each address takes a few seconds while Caddy gets its certificate.

## Run it on Railway

Railway handles HTTPS itself, so Caddy is not used there. [railway.json](railway.json) holds the build and health check settings.

1. Create a project from this GitHub repository.
2. Attach a volume to the service with the mount path `/data`. Without it, every deploy deletes your apps.
3. Under **Settings → Networking**, generate two Railway domains for port `8080`: one for the dashboard, one for the apps.
4. Set these variables and deploy:

   | Variable | Value |
   |---|---|
   | `ADMIN_HOST` | the first domain, for the dashboard |
   | `BASE_DOMAIN` | the second domain, for the apps |
   | `SUBDOMAINS` | `false` |
   | `PORT` | `8080` |
   | `TRUST_PROXY` | `true` |
   | `CLIENT_IP_HEADER` | `X-Real-IP` |
   | `RAILWAY_RUN_UID` | `0` (Railway volumes belong to root) |
   | `ADMIN_PASSWORD` | your password, at least 12 characters |

Until `ADMIN_PASSWORD` is set, every address shows a setup notice and nothing is proxied.

Railway's own domains have no wildcard, so apps use paths: `https://<apps domain>/coco/`. Most SaaS tools need subdomains, which take a domain of your own:

1. Add `proxy.mydomain.com` and `*.proxy.mydomain.com` as custom domains for port `8080`, and create the DNS records Railway shows you.
2. Set `BASE_DOMAIN` to `proxy.mydomain.com`, set `SUBDOMAINS` to `true`, and delete `ADMIN_HOST`. The dashboard moves to `https://admin.proxy.mydomain.com`.

## Add your first app

1. Click **Add app**.
2. Enter a name and the target URL, for example `https://app.coco.com`.
3. Keep **Subdomain** and check the suggested address.
4. Click **Add app**, then open the link in the list.

**Only let me in** is on by default: visitors must log in to the dashboard before they reach the app. Turn it off for apps that other people, webhooks or mobile clients need to reach.

To reach something on the Docker host itself, use `http://host.docker.internal:PORT` as the target.

## App settings

| Setting | Default | What it does |
|---|---|---|
| Only let me in | on | Requires a dashboard login |
| WebSockets | on | Allows WebSocket connections |
| Fix cookies | on | Moves cookies to the public address (Domain, Path, Secure) |
| Fix links in pages | on | Replaces the target's address in HTML, CSS and JavaScript up to 16 MB |
| Remove the path before forwarding | on | Path mode only: `/wiki/a` reaches the app as `/a` |
| Tell the app about the proxy | off | Sends `X-Forwarded-*` and keeps the public `Origin`. For your own apps |
| Look like a real browser | on | Sends requests with a browser TLS/HTTP2 fingerprint and browser header order, so bot checks do not reject the proxy |
| Page title | none | Replaces the browser tab, history and bookmark title with your own text. A small script keeps it in place when the app changes it |
| Use a generic favicon | on | Replaces the app's own icon with a neutral generic icon in the tab, history and bookmarks |
| Stealth mode | on | Renames telling cookies, strips identifying response headers, serves Claude/Anthropic assets through the proxy, hides manifests/meta names and cleans download filenames |
| Accept any certificate | off | For internal targets with self-signed certificates |
| Custom request headers | none | Sent with every request, for example `Authorization` or `Host` |
| Header filters | pass all | Block-list or allow-list, for requests and for responses |
| Timeout | 60 s | Time until the target starts to answer. Open streams are not cut |
| Largest upload | 100 MB | Larger requests get a 413 |
| Requests per minute | no limit | Per visitor IP |
| Access log | on | Time, IP, method, path, status and a short reason when the target refuses the request. Query strings are never stored |

`Host`, `Origin`, `Referer`, redirects and CSP are always adapted. Server-Sent Events and streamed responses pass through without buffering.

## Environment variables

| Variable | Default | |
|---|---|---|
| `BASE_DOMAIN` | `localhost` | Domain everything is served below |
| `ADMIN_PASSWORD` | required | At least 12 characters. Changing it logs everyone out |
| `ACME_EMAIL` | required by `docker-compose.yml` | Contact address for Let's Encrypt |
| `ADMIN_SUBDOMAIN` | `admin` | Where the dashboard lives |
| `ADMIN_HOST` | `<ADMIN_SUBDOMAIN>.<BASE_DOMAIN>` | Full host name of the dashboard, if it is on another domain |
| `SUBDOMAINS` | `true` | Set to `false` if `*.BASE_DOMAIN` does not reach this server |
| `JWT_SECRET` | generated | Signs sessions, at least 32 characters. Generated into the data folder if empty |
| `PORT` | `8080` | Port of the app. In `docker-compose.local.yml`, the port on your machine |
| `HEALTH_INTERVAL` | `60s` | Time between target checks |
| `LOG_KEEP` | `5000` | Access log lines kept per app |

When you run the binary without Docker Compose, these matter too: `PUBLIC_SCHEME` (`https`), `PUBLIC_PORT` (empty), `TRUST_PROXY` (`false`; only turn it on behind a proxy that sets `CLIENT_IP_HEADER`), `CLIENT_IP_HEADER` (`X-Forwarded-For`), `INTERNAL_PORT` (`8081`; keep it private) and `DATA_DIR` (`./data`).

## Backup

**Export** in the dashboard downloads all apps as one JSON file, and **Import** reads it back. The file contains custom header values, so treat it like a password if you store API tokens there.

For a full copy with logs and sessions, stop the app and copy the `app-data` volume. It holds one SQLite database and the signing secret.

## Known limitations with SaaS apps

A proxy can change addresses in traffic. It cannot change what an app believes about its own domain. Expect trouble with:

- **"Sign in with Google", Microsoft, SAML and similar.** The provider returns visitors to the app's original domain, outside the proxy. Use email and password login where the app has it. For your own apps, register the public address with the provider.
- **Passkeys and security keys.** Browsers tie them to the original domain. They cannot work here.
- **Apps spread over several domains.** Calls to `api.example.com` from `app.example.com` go there directly, and often fail because that API only accepts its own site. Each app entry covers one host.
- **Bot protection.** Cloudflare challenges, reCAPTCHA and similar may still reject your server's IP address. The proxy sends requests with a real browser TLS/HTTP2 fingerprint and header order, which fixes most automatic 403s, and the dashboard shows a note when a target answers 403. Every proxied request is also written to the server log (`docker compose logs -f`) with the upstream status, Cloudflare headers and a body snippet on failures; check that log when a page is refused.
- **JavaScript that checks or builds its own address**, for example from `location.hostname`.
- **Path mode with large single-page apps.** Scripts that load `/api/...` are sent back to the right app by their Referer, but WebSockets to `/ws` and client-side routing are not. Use a subdomain.
- **Files with integrity hashes added by scripts.** The proxy removes hashes in HTML only. If scripts are refused for this reason, turn off **Fix links in pages**.

Large products such as Notion, Linear or Slack combine several of these. Their pages load, but full use through any reverse proxy is not guaranteed. Simple SaaS tools, self-hosted tools and internal apps work best. Check that the terms of a service allow access through a proxy, and only proxy apps you are allowed to use.

Other limits: there is one admin account, and Let's Encrypt issues about 50 new certificates per week for each registered domain. If you add more apps than that, switch Caddy to a wildcard certificate with a DNS plugin.

## Security notes

- The dashboard has its own host name, so scripts of a proxied app cannot act as you in the dashboard. It also refuses changes sent from any other origin.
- Apps in subdomain mode are separated from each other by the browser. Apps in path mode share one origin, so only use path mode for apps you trust equally.
- Logging out also ends access to every app that requires login.
- Caddy only requests certificates for the dashboard and for configured apps.
- Anyone with the admin password can point an app at any address this server can reach, including your internal network.

## How it works

```
Browser ─► Caddy :443 ─► app :8080 ─┬─ admin.BASE_DOMAIN    dashboard and API
             │                      ├─ <slug>.BASE_DOMAIN   proxy
             │                      └─ BASE_DOMAIN/<slug>/  proxy
             └─► app :8081  "may I get a certificate for this name?"
```

- **Go**: the standard library's reverse proxy handles streaming, WebSockets and HTTP/2 well, and the result is one small binary with the dashboard inside.
- **Caddy**: gets and renews certificates by itself. It knows nothing about the apps, so changes never need a Caddy reload.
- **SQLite**: one file for apps, sessions and logs.

| Folder | Contents |
|---|---|
| `cmd/rpd` | Start-up and shutdown |
| `internal/config` | Environment variables |
| `internal/model` | App settings and validation |
| `internal/store` | SQLite |
| `internal/auth` | Password, sessions, signed tokens |
| `internal/proxy` | Proxy engine: headers, cookies, bodies, limits, health checks |
| `internal/server` | Host routing, login gate, API, end-to-end tests |
| `internal/web/static` | Dashboard: plain HTML, CSS and JavaScript, no build step |
| `deploy` | Caddyfile |

## Development

With Go 1.27 or newer:

```
go test ./...
```

Without Go installed:

```
docker run --rm -v "${PWD}:/src" -w /src golang:1.27 go test ./...
```
