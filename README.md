<p align="center">
  <img src="opnsensetechnitiumdnssync.png" alt="OPNsense Technitium DNS Sync" width="300">
</p>

<h1 align="center">OPNsense Technitium DNS Sync</h1>

<p align="center">
  <a href="https://github.com/RiDDiX/opnsense-technitium-sync/actions"><img src="https://github.com/RiDDiX/opnsense-technitium-sync/actions/workflows/docker-publish.yml/badge.svg" alt="Docker Build"></a>
  <a href="https://github.com/RiDDiX/opnsense-technitium-sync/pkgs/container/opnsense-technitium-sync"><img src="https://img.shields.io/badge/ghcr.io-latest-blue" alt="GHCR"></a>
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
</p>

Syncs DHCP hostnames from OPNsense to Technitium DNS so your local devices are resolvable (e.g. `printer.home.arpa`). Runs as a Docker container, polls OPNsense every few minutes, and keeps Technitium's A-records in sync.

Works with **KEA DHCP**, **Dnsmasq**, **ISC DHCP** (legacy), **Unbound Host Overrides**, and **KEA Static Reservations**. Auto-detects which DHCP backend is active.

## Quick Start

Pull the image from GHCR:

```yaml
# docker-compose.yml
services:
  dns-sync:
    image: ghcr.io/riddix/opnsense-technitium-sync:latest
    container_name: opnsense-technitium-sync
    ports:
      - "${DASHBOARD_PORT:-8099}:${DASHBOARD_PORT:-8099}"
    env_file:
      - .env
    restart: unless-stopped
```

Or build locally:

```bash
git clone https://github.com/RiDDiX/opnsense-technitium-sync.git
cd opnsense-technitium-sync
cp .env.example .env
# edit .env
docker compose up -d
```

## Configuration

All config is done via environment variables. Copy `.env.example` to `.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `OPNSENSE_URL` | `https://opnsense.home.arpa` | Your OPNsense URL |
| `OPNSENSE_API_KEY` | - | API key (see below) |
| `OPNSENSE_API_SECRET` | - | API secret (see below) |
| `OPNSENSE_VERIFY_SSL` | `false` | Set `true` if you have a proper cert |
| `TECHNITIUM_URL` | `http://technitium.home.arpa:5380` | Technitium admin URL |
| `TECHNITIUM_TOKEN` | - | API token from Technitium |
| `DNS_ZONE` | `home.arpa` | Target DNS zone |
| `SYNC_INTERVAL_MINUTES` | `5` | How often to sync |
| `LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` |
| `STATIC_ENTRIES` | - | Manual entries, e.g. `printer=192.168.1.50,nas=192.168.1.10`. Names are used as typed, so `*`, `@` (the zone itself) and `grafana.apps` work too |
| `DASHBOARD_ENABLED` | `true` | Built-in status dashboard |
| `DASHBOARD_PORT` | `8099` | Dashboard port |

If the container uses Technitium as its DNS server, put IP addresses in both URLs. Technitium answers for the whole `DNS_ZONE`, so names like `opnsense.home.arpa` only resolve there once you add records for them.

## API Permissions

### OPNsense

You need OPNsense 25.1 or newer and an API key that can read the DHCP data.

**Create a dedicated user:**

1. **System > Access > Users** — create a user (e.g. `api-dns-sync`)
2. **System > Access > Groups** — create a group, add the user
3. Assign these privileges to the group:

| Privilege | Purpose |
|-----------|---------|
| `Services: DHCP: Kea(v4)` | Read KEA leases + reservations |
| `Services: Dnsmasq DNS/DHCP: Settings` | Read Dnsmasq leases |
| `Services: Unbound` | Read host overrides (`Services: Unbound (MVC)` before 26.1.8) |
| `Status: DHCP leases` | Read ISC leases, up to 25.7 |
| `Services: ISC DHCPv4: Leases` | Read ISC leases, 26.1 and newer with the ISC plugin |
| `System: Deny config write` | Blocks almost all changes to the settings. The key can still stop these services, so keep it secret |

Grant every one that your OPNsense lists, even for services you don't use. The tool asks all of them, and a missing privilege (403) stops the sync, so that missing data never deletes records.

**Generate the key:**

1. **System > Access > Users** → click **Create and download API key for this user** in the user's row
2. The downloaded file contains the key and secret for your `.env`

### Technitium DNS

You need Technitium 11 or newer and an API token with read/write access to manage zones and records.

1. Open Technitium admin panel (`http://<ip>:5380`)
2. Go to **Administration** → **Sessions**
3. Click **Create Token**, name it something like `opnsense-sync`
4. Copy the token into your `.env`

The token needs access to these endpoints:

| Endpoint | Used for |
|----------|----------|
| `/api/zones/list` | Check if zone exists |
| `/api/zones/create` | Create zone on first run |
| `/api/zones/records/get` | Read existing records |
| `/api/zones/records/add` | Add new A-records |
| `/api/zones/records/update` | Update changed A-records |
| `/api/zones/records/delete` | Clean up stale records |

The default admin token covers all of this. The zone (`home.arpa`) gets created automatically if it doesn't exist yet.

## Dashboard

There's a built-in web dashboard at `http://<host>:8099` that shows:

- Current sync status and last/next sync time
- Record counts (total, added, updated, deleted)
- Searchable table of all synced DNS records
- Live log viewer with level filter

It's read-only and refreshes every 15 seconds. Disable with `DASHBOARD_ENABLED=false`. This also turns off `/health`, so the container then always reports healthy.

The dashboard has no authentication and binds to all interfaces, so only expose it on a trusted network.

`/health` returns `503` if the last sync failed or no sync has succeeded for 3 sync intervals, otherwise `200`. The Docker healthcheck uses it.

Note: The dashboard loads Tailwind CSS from CDN, so the browser needs internet access.

## Usage

```bash
# view logs
docker compose logs -f

# manual one-time sync
docker compose exec dns-sync python sync.py --once

# debug: check which OPNsense API endpoints are available
docker compose exec dns-sync python sync.py --discover
```

The `--discover` flag is useful when no leases show up — it tests all known DHCP endpoints and shows which ones respond.

## How It Works

```
OPNsense (KEA/Dnsmasq/ISC)  →  sync.py  →  Technitium DNS
         DHCP leases              diff         A-records
         reservations             apply        in home.arpa
```

Every `SYNC_INTERVAL_MINUTES` the script:
1. Fetches leases + reservations from OPNsense
2. Merges with any `STATIC_ENTRIES`
3. Diffs against existing Technitium records
4. Adds/updates/deletes as needed

**Safe deletion:** Only records tagged with the `managed-by:opnsense-sync` comment are eligible for deletion. Manually created records in Technitium are never updated or deleted. If OPNsense returns no DHCP leases (e.g. API down or the DHCP server is restarting), all deletions are skipped as a fail-safe. Without any DHCP leases, old records stay until you delete them yourself.

## Upgrading

Updating an install from 2026? Check these points once:

- **OPNsense privileges:** the [list](#opnsense) has changed. Remove `XMLRPC Library`, it lets the key change the firewall config.
- **`TECHNITIUM_URL`:** use the final address. The token is now sent as POST data, which gets lost if a proxy redirects (301/302).
- **`OPNSENSE_VERIFY_SSL`:** `1`, `yes` and `on` now work like `true`. Set `false` if your cert is self-signed.
- **`STATIC_ENTRIES`:** names are used as typed now: `printer.lan` makes `printer.lan.home.arpa` (was `printer.home.arpa`), `my_nas` makes `my_nas.home.arpa` (was `my-nas.home.arpa`). The old names are deleted. Names with spaces, umlauts or quotes are skipped with a warning.
- **Names that disappear:** host overrides from another domain or with a dot in the host name (`grafana.apps`) are no longer copied, nor are KEA reservations without a hostname or of a switched-off KEA. Put the ones you still need into `STATIC_ENTRIES`.
- **`command:` or `entrypoint:` in your compose file:** arguments now reach `sync.py`, so `python sync.py` has to go. `entrypoint.sh` no longer exists.
- **User:** the container runs as `nobody`. With host networking, `DASHBOARD_PORT` has to be 1024 or higher.
- **`www`, `mail`, `ns`, `@`:** records the tool created for these names are now deleted too once the host is gone.

## Tests

```bash
pip install -r requirements.txt
python -m unittest test_sync
```

## Troubleshooting

**No leases found** — Run `--discover` to see which endpoints respond. Check that your API user has the right privileges.

**401 Unauthorized** — Double-check key/secret in `.env`.

**403 Forbidden** — The API user lacks a privilege. The log names the endpoint, see [API Permissions](#opnsense).

**404 on DHCP endpoints** — Normal for services your OPNsense doesn't have.

**"... does not belong to the zone"** — Technitium has a separate zone for this name, e.g. `apps.home.arpa` for the static entry `grafana.apps`. Add the record there by hand.

**SSL errors** — Set `OPNSENSE_VERIFY_SSL=false` for self-signed certs.

## Support

> [!NOTE]
> Completely optional! This project will continue regardless of donations.
> I maintain this in my free time because I believe in open source.

If you find this useful, you can buy me a coffee:

[![PayPal](https://img.shields.io/badge/PayPal-Donate-blue?logo=paypal&style=for-the-badge)](https://www.paypal.me/RiDDiX93)

## License

MIT
