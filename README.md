# wan-port-scanner

Scans your home network's public address from the outside and lists the open
ports it finds. It runs as a Docker container on a machine outside your home
network, so it sees exactly what the internet sees.

- Scheduled scans of a common port list, plus a periodic full 1-65535 scan
- Follows a DDNS hostname, so a changed home IP is picked up and reported
- Compares every run with the previous one: new ports, closed ports, address changes
- Optional allowlist of ports you opened on purpose; anything else is flagged
- Optional notification on changes (plain text POST, works with ntfy)
- Web page listing the findings, plus a JSON API
- Python standard library only, no dependencies

## Why it runs outside your network

Scanning your own WAN IP from inside the LAN gives a misleading result. The
router answers on the LAN side, so its own admin ports look open even though
the WAN firewall blocks them, and port forwards only show up through hairpin
NAT. Running the scan from another network avoids that.

## Setup

1. Make sure your home address can be found from the outside. Use a static IP,
   or a DDNS hostname (the EdgeRouter X has a DDNS client built in).
2. On the remote machine, clone the repository and edit `docker-compose.yml`:

   ```sh
   git clone https://github.com/<you>/wan-port-scanner.git
   cd wan-port-scanner
   ```

   - `TARGETS`: for example `home=myhome.example.net`
   - `EXPECTED_PORTS`: the ports you forward on purpose, for example `443,51820`
   - `ports:` by default the web page is only reachable from the machine
     itself. To reach it from elsewhere, bind it to the machine's VPN or LAN
     address. Do not expose it to the internet: the page and API have no login.
3. Start it:

   ```sh
   docker compose up -d --build
   docker compose logs -f
   ```

4. Open `http://<address you bound>:8925`.

The first scan runs immediately at start. Because `FULL_SCAN_INTERVAL_HOURS`
is set, the very first run is a full scan, which takes a few minutes.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `TARGETS` | (required) | `label=host` pairs, comma separated. Host is a DDNS name or an IP. |
| `FAMILIES` | `4` | `4`, `6` or `both` |
| `PORTS` | `common` | `common`, `all`, or a list like `22,80,8000-8100` |
| `INTERVAL_MINUTES` | `360` | Time between scheduled scans |
| `FULL_SCAN_INTERVAL_HOURS` | `168` | Run a full 1-65535 scan when the last one is older than this. `0` disables. |
| `TIMEOUT` | `1.0` | Seconds to wait for each connection |
| `WORKERS` | `200` | Parallel connections |
| `BANNERS` | `yes` | Read the first line a service sends (or its HTTP Server header) |
| `EXPECTED_PORTS` | (empty) | Ports you opened on purpose. Empty means nothing is flagged. |
| `NOTIFY_URL` | (empty) | Plain text POST on changes, for example `https://ntfy.sh/your-topic` |
| `HISTORY_KEEP` | `500` | Number of past scans kept in `/data/history` |
| `WEB_PORT` | `8080` | Port of the web page inside the container. The compose file publishes it on host port `8925`. |
| `LOG_LEVEL` | `info` | `debug` also logs every open/closed port, unusual connect errors and HTTP requests |
| `PROGRESS_SECONDS` | `30` | Seconds between progress lines (done/total, rate, ETA, error reasons) during a scan. `0` disables. |

## Web page and API

- `GET /` lists open ports per target, with first seen time, banner and flags
- `GET /api/latest` latest results as JSON
- `GET /api/latest.csv` and `GET /api/latest.txt` the same in CSV and text form
- `GET /api/history.csv` every open port seen in every scan
- `GET /api/events` the last 100 changes
- `GET /api/status` running state, last and next run, active settings
- `POST /api/scan` start a scan now, `POST /api/scan?full=1` for a full scan

## Stored files

Everything is written to `/data` inside the container, after every scan.

| File | Contents |
|---|---|
| `latest.json` | Full result of the latest scan, including errors and counts |
| `latest.csv` | One row per open port, with a header row. Rewritten every scan. |
| `latest.txt` | One line per open port, tab separated, no header. Rewritten every scan. |
| `history.csv` | One row per open port per scan, appended. Never pruned. |
| `events.jsonl` | One JSON object per detected change |
| `history/scan-*.json` | Copy of `latest.json` for each run, the newest `HISTORY_KEEP` are kept |

CSV columns:

```
scanned_at,label,family,host,address,port,protocol,service,state,new,unexpected,first_seen,last_seen,banner
```

- `state` is `open` when the latest scan saw the port, or `stale` when an
  earlier full scan found it and regular scans do not cover that port.
- `new` and `unexpected` are `yes` or `no`.
- Times are UTC in ISO 8601.

`latest.txt` columns are `label family address port service state`, with `-`
when the service name is unknown. For example:

```
home	IPv4	203.0.113.10	443	https	open
home	IPv4	203.0.113.10	8443	-	open
```

An empty `latest.txt` (or a `latest.csv` with only the header) means nothing
is open. If a scan failed, the error is in `latest.json` and the files keep
the last good result.

### Getting the files out

The files are on the remote machine, so the simplest way to use them from
elsewhere is over HTTP:

```sh
curl -s http://<address you bound>:8925/api/latest.txt
```

To read them directly from the host, use a bind mount instead of the named
volume. The container runs as UID 10001, so give it write access first:

```sh
mkdir -p ./data && sudo chown 10001 ./data
```

and in `docker-compose.yml` replace `wan-port-scanner-data:/data` with `./data:/data`.

## Things to know

- **TCP only.** UDP services such as WireGuard (51820), OpenVPN over UDP or DNS
  cannot be detected by a connect scan.
- **"No reply" vs "closed".** Closed means something actively refused. No reply
  usually means a firewall dropped the packet, which is what you want from a
  home router. The remote machine's own ISP may also block some outbound ports
  (port 25 is common), which also shows up as no reply.
- **IPv6.** Docker's default bridge network has no IPv6. To scan IPv6 targets,
  set `FAMILIES` to `6` or `both` and use `network_mode: host` instead of the
  `ports:` section. With IPv6 every device at home can have its own public
  address, so add each one you care about to `TARGETS`.
- **VPN between the sites.** If the remote machine reaches your home network
  over a tunnel, make sure traffic to your public IP goes over the internet and
  not through the tunnel, otherwise you are scanning from the inside again.
- **No authentication.** Anyone who can reach the web port can see the results
  and start scans of your configured targets. Keep it on a private address or
  put it behind a reverse proxy with a login.
- Only scan addresses you own.

## License

Copyright (C) 2026 Anders Homm

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU Affero General Public License, version 3 only, as
published by the Free Software Foundation.

This program is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full text.

In short: anyone who distributes this program, or a modified version, or runs
a modified version as a network service for others, must release their
source code under the same license.
