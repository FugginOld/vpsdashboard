# vpsdashboard

A live, single-page dashboard for a self-hosted Docker VPS. It's a stdlib-only Python backend in a
read-only `python:3.13-alpine` container (uid 65534, no published ports), plus a few root
systemd timers that collect host facts the container isn't allowed to read itself.

Tabs: **Status**, **Security**, **Traffic & network**, **System**, under 6 pinned summary tiles.
You can drag cards between tabs (the layout is saved per browser). It works on phones and can be
installed as an app (PWA, needs HTTPS).

## What it shows and where the data comes from

| Card(s) | Source | Required setup |
|---|---|---|
| CPU / memory / disk, 7- and 30-day history, monthly bandwidth | [Beszel](https://beszel.dev) hub (PocketBase API) | verified **read-only** Beszel user in `.env`. The system whose name matches `SITE_NAME` is used |
| Monitors | [Uptime Kuma](https://uptime.kuma.pet) `/metrics` | API key |
| Requests by host, internet clients, scanners | Nginx Proxy Manager access logs (mounted read-only) | NPM data dir |
| Bans, alerts | CrowdSec LAPI | `cscli bouncers add vps-dashboard` |
| Tailnet map, peers, per-service traffic, latency | Tailscale LocalAPI socket (read-only GET) + `tsacct` nft counters | Tailscale |
| Now playing | Plex `/status/sessions`, Jellyfin `/Sessions` | token / API key |
| Maintenance, reboot-required, apt, unattended-upgrades, SSH logins, public exposure check, Dockwatch, post-quantum check | `vpsdash-hoststatus` (root, every minute) → `/var/lib/vpsdash-hoststatus/status.json` | installed by `install.sh` |
| Where traffic comes from (world map) | same collector, every 10 min → `geo.json` | `python3-maxminddb` + CrowdSec's GeoLite2 DBs |
| Tailnet grant audit | `vpsdash-netaudit` (root, nmap over `tailscale0`, every 6 h) | `--netaudit` |
| Backups | `/var/lib/vpsdash-backup/status.json` | `--backup` (restic), or any job that writes that file |
| Update button (Maintenance card) | `vpsdash-upgrade` (root, on request) | `--update-button` |

Every source is optional. When a source isn't configured, its card says so.

## Assumed stack

Debian/Ubuntu, Docker Engine + Compose v2, stacks in `/opt/stacks/<name>` (works with Dockge),
Nginx Proxy Manager, Beszel hub + agent, Uptime Kuma v2, CrowdSec + firewall bouncer, Tailscale.
Admin UIs bind to `127.0.0.1` and are published on the tailnet with `tailscale serve`.

## Install

```bash
apt install python3 nftables python3-maxminddb      # do NOT enable nftables.service
git clone https://github.com/FugginOld/vpsdashboard && cd vpsdashboard
./install.sh                    # add --netaudit, --backup and/or --update-button if wanted
```

`install.sh` copies the stack to `/opt/stacks/vps-dashboard` (override with `STACK_DIR=`). It
installs the host scripts and units and starts everything. It never overwrites existing config.
Then:

1. **`/opt/stacks/vps-dashboard/.env`**: site name, Beszel/Kuma/CrowdSec/Plex/Jellyfin credentials,
   home IP and bandwidth cap. Keep it `chmod 600`. Apply with `docker compose up -d`.
2. **`/opt/stacks/vps-dashboard/services.json`**: the services table on the System tab (container
   name, image, exposure, URL, stack dir). Start from `dashboard/services.example.json`.
3. **`/etc/vpsdash/vpsdash.env`**: collector settings: home IP, home map marker (`lat,lon`),
   expected public ports, extra post-quantum targets.
4. Publish on the tailnet only:
   ```bash
   tailscale serve --bg --http=8095 http://127.0.0.1:8095
   tailscale serve --bg --https=8443 http://127.0.0.1:8095   # HTTPS, for installing as a phone app
   ```
5. Optional, with `--netaudit`: put the ports this server's tag may reach on each peer in
   `/etc/vpsdash-netaudit/expected.json`, and update it whenever a grant changes.
6. Optional, with `--backup`: fill in `/etc/vpsdash-backup/env` (restic repo + password).

### Update button (optional)

With `--update-button`, the Maintenance card shows **Install N updates** whenever apt has pending
updates. A click (after a confirm dialog) runs `apt-get update` and
`apt-get -y --with-new-pkgs upgrade` as root (noninteractive, keeps your config files) and never
reboots; the Reboot row tells you when one is needed. Docker, CrowdSec and Tailscale upgrades
restart those services, so the page and tailnet connections may drop for a minute.

How it stays unprivileged: the container's only writable mount is `/var/lib/vpsdash-actions`
(uid 65534). `POST /api/update` (needs the `X-Dashboard-Action: upgrade` header and same-origin
`Origin`/`Sec-Fetch-Site`, so other sites can't trigger it) creates `upgrade.request` there. The root
unit `vpsdash-upgrade.path` sees it and starts the fixed job `vpsdash-upgrade`, which ignores the file's
contents apart from the `Tailscale-User-Login` of whoever clicked. Status: `/var/lib/vpsdash-hoststatus/upgrade.json`,
full output: `/var/log/vpsdash-upgrade.log` (root only).

The dashboard has no login of its own: **anyone who can open it can press the button**, so limit who
reaches it with your tailnet policy. Without `--update-button` the button stays hidden.

### Host firewall (optional, careful)

The **Public exposure** card reads the `inet hostfw` table. `host/etc/nftables-hostfw.nft` +
`host/systemd/hostfw.service` are the firewall this was built with. Its input policy is drop and
it allows 22/80/443 and UDP 41641 from the internet and everything from `tailscale0`, `lo` and
Docker bridges. It is **not** installed automatically. Before loading it on a remote box, arm a
rollback:

```bash
systemd-run --on-active=180 nft delete table inet hostfw
install -m 644 host/etc/nftables-hostfw.nft /etc/ && install -m 644 host/systemd/hostfw.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now hostfw
```

Never enable `nftables.service`: the stock `/etc/nftables.conf` starts with `flush ruleset` and
would wipe the Docker, Tailscale and CrowdSec rules.

### Post-quantum check (optional)

The collector runs `/usr/local/lib/pqcheck/pqcheck`
([serversathome/pqcheck](https://github.com/serversathome/pqcheck), built from reviewed source)
as uid 65534. It checks sshd, every NPM `server_name` and `PQ_EXTRA_TARGETS`. It runs weekly, and
again when NPM's image, `openssh-server` or `tailscale` changes. Without the binary the card just
reports that it is missing.

## Layout

```
dashboard/            -> /opt/stacks/vps-dashboard
  compose.yaml, .env.example, services.example.json
  app/server.py       backend (stdlib only)
  app/static/         index.html (whole UI), PWA manifest + icons, world map
host/
  sbin/               vpsdash-hoststatus, vpsdash-netaudit, vpsdash-backup
  systemd/            their units/timers, tsacct.service, hostfw.service
  etc/                nftables-tsacct.nft (counters only), nftables-hostfw.nft, config examples
install.sh
```

## Notes

- Adding a card: give it a `data-card` id and add it to `DEFAULT_LAYOUT`/`SPAN` in `index.html`.
- The container's static files come from a fixed allow-list in `server.py`, so new static files
  need an entry there.
- Uptime Kuma checks (UA `Uptime-Kuma/`) are left out of the traffic counts.
- Proxied Plex sessions report the proxy's tailnet address, so the internet clients card matches
  public clients to sessions by device ID in request URLs, or by timing.
- Headless test: run a throwaway `louislam/uptime-kuma:2` container, which ships Chromium and
  `playwright-core`.
