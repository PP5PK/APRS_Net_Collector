# APRS Net Collector

A small, **standalone, receive-only** tool that connects to APRS-IS and
passively records the base callsigns of operators who check into busy public
APRS nets, so you can reach out to them individually later.

It is deliberately **read-only and silent**: it never transmits, ACKs, replies,
or sends anything to anyone. It only listens on APRS-IS and writes callsigns to
a local SQLite database. The only thing it ever sends to the server is a
`#`-comment keepalive to hold the connection open — which is not an APRS packet
and is never gated to RF.

This is intentionally a separate project from the net bot: capturing callsigns
is a passive convenience for **manual, individual, respectful outreach** — not
for automated messaging. Please do not use the resulting list for bulk or
unsolicited APRS traffic; that adds load to RF networks you don't control and is
poor etiquette. Reach out one operator at a time, personally, at your discretion.

## What it watches

By default it recognises three nets by their check-in message:

| Net | Addressee | Message starts with |
|-----|-----------|---------------------|
| #APRSThursday | `ANSRVR` | `CQ HOTG` |
| Hamfinity | `ANSRVR` | `CQ HAMFINITY` |
| MYANET | `MYANET` | `CQ MASUK` |

You can change this list in the config (`[collector] nets`).

## Requirements

- Python 3.9+ (standard library only — no external packages).

## Install

```bash
sudo git clone https://github.com/PP5PK/aprs_net_collector.git /opt/aprs_net_collector
sudo useradd --system --no-create-home --shell /usr/sbin/nologin aprscollector
sudo mkdir -p /etc/aprs_net_collector /var/lib/aprs_net_collector
sudo chown aprscollector:aprscollector /var/lib/aprs_net_collector

sudo cp /opt/aprs_net_collector/collector.conf.example /etc/aprs_net_collector/collector.conf
sudo nano /etc/aprs_net_collector/collector.conf     # set your login_call

sudo cp /opt/aprs_net_collector/aprs_net_collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aprs_net_collector
sudo journalctl -u aprs_net_collector -f
```

## Usage

```bash
# Run in the foreground (or use the systemd service above):
net_collector.py run -c /etc/aprs_net_collector/collector.conf

# Review what has been collected:
net_collector.py list -c /etc/aprs_net_collector/collector.conf
net_collector.py list -c ... --net Hamfinity
net_collector.py list -c ... --csv > callsigns.csv
```

## Configuration

```ini
[aprsis]
server = rotate.aprs2.net
port = 14580
login_call = PP5PK-5        # your callsign + SSID
passcode = -1               # -1 is fine for receive-only

[db]
path = /var/lib/aprs_net_collector/collector.db

[collector]
# nets = APRSThursday|ANSRVR|CQ HOTG, Hamfinity|ANSRVR|CQ HAMFINITY, MYANET|MYANET|CQ MASUK
```

## Database

A single table `collected(callsign, net, first_utc, last_utc, count)`, one row
per (callsign, net), with a first/last-seen timestamp and a check-in count.

---

## License

Released under the **The Unlicense** License. See [`LICENSE`](LICENSE) for details.
