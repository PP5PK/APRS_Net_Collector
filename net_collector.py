#!/usr/bin/env python3
"""
APRS Net Collector - a small, standalone, READ-ONLY logger.

It connects to APRS-IS and passively records the base callsigns of operators
who check into busy public APRS nets (by default #APRSThursday, Hamfinity and
MYANET), so you can reach out to them individually later.

It is strictly passive: it NEVER transmits, ACKs, replies, or sends anything to
anyone. It only listens and writes callsigns to a local SQLite database.

Usage:
    net_collector.py run     -c collector.conf     # start collecting
    net_collector.py list    -c collector.conf     # show what was collected
    net_collector.py list -c collector.conf --net Hamfinity
    net_collector.py list -c collector.conf --csv > callsigns.csv

Requires: Python 3.9+ standard library only.
"""

import argparse
import configparser
import logging
import os
import re
import select
import signal
import socket
import sqlite3
import sys
import time
from datetime import datetime, timezone

SOFTWARE_NAME = "APRSNetCollector"
SOFTWARE_VERS = "1.0"
DEFAULT_CONFIG_PATH = "/etc/aprs-net-collector/collector.conf"

LOG = logging.getLogger("collector")

# Default public nets to watch: (display name, message addressee, body prefix).
# A check-in is a message addressed to ADDRESSEE whose text starts with PREFIX.
DEFAULT_NETS = [
    ("APRSThursday", "ANSRVR", "CQ HOTG"),
    ("Hamfinity", "ANSRVR", "CQ HAMFINITY"),
    ("MYANET", "MYANET", "CQ MASUK"),
]

# Servers we should never record as if they were participants.
SERVER_CALLS = {"ANSRVR", "MYANET", "CQSRVR"}


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #

def parse_nets(raw):
    """Parse the 'nets' option: Name|ADDRESSEE|CQ PREFIX, comma separated.
    Falls back to the built-in list when empty or malformed."""
    if not raw or not raw.strip():
        return list(DEFAULT_NETS)
    nets = []
    for part in raw.split(","):
        bits = [b.strip() for b in part.split("|")]
        if len(bits) == 3 and all(bits):
            nets.append((bits[0], bits[1].upper(), bits[2].upper()))
    return nets or list(DEFAULT_NETS)


def load_config(path):
    cfg = configparser.ConfigParser()
    if not cfg.read(path):
        LOG.warning("Config file not found (%s); using defaults where possible",
                    path)
    return {
        "server": cfg.get("aprsis", "server", fallback="rotate.aprs2.net"),
        "port": cfg.getint("aprsis", "port", fallback=14580),
        # A receive-only login needs no verified passcode: -1 works for RX.
        "login_call": cfg.get("aprsis", "login_call", fallback="N0CALL"),
        "passcode": cfg.get("aprsis", "passcode", fallback="-1"),
        "db_path": cfg.get("db", "path",
                           fallback="/var/lib/aprs-net-collector/collector.db"),
        "nets": parse_nets(cfg.get("collector", "nets", fallback="")),
        "keepalive_interval": cfg.getint("aprsis", "keepalive_interval",
                                         fallback=20),
        "rx_timeout": cfg.getint("aprsis", "rx_timeout", fallback=120),
    }


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #

def init_db(path):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS collected (
            callsign   TEXT NOT NULL,
            net        TEXT NOT NULL,
            first_utc  TEXT NOT NULL,
            last_utc   TEXT NOT NULL,
            count      INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (callsign, net)
        )
        """
    )
    conn.commit()
    return conn


def record(conn, callsign, net, now_iso):
    conn.execute(
        "INSERT INTO collected (callsign, net, first_utc, last_utc, count) "
        "VALUES (?, ?, ?, ?, 1) ON CONFLICT(callsign, net) DO UPDATE SET "
        "last_utc=excluded.last_utc, count=count+1",
        (callsign, net, now_iso, now_iso))
    conn.commit()


# --------------------------------------------------------------------------- #
# APRS parsing
# --------------------------------------------------------------------------- #

def base_call(callsign):
    return callsign.split("-")[0].upper().strip()


def parse_packet_line(line):
    """Return (source, info) from a raw APRS-IS line, or None."""
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return None
    try:
        header, info = line.split(":", 1)
    except ValueError:
        return None
    source = header.split(">", 1)[0].strip().upper()
    return (source, info) if source else None


def parse_message_addressee(info):
    """If `info` is an APRS message (':ADDRESSEE :text'), return
    (addressee, text); otherwise None."""
    if not info.startswith(":") or len(info) < 11 or info[10] != ":":
        return None
    addressee = info[1:10].strip().upper()
    text = info[11:]
    # Drop a trailing '{msgno' if present.
    if "{" in text:
        text = text.rsplit("{", 1)[0]
    return addressee, text


# --------------------------------------------------------------------------- #
# Collector daemon (receive-only)
# --------------------------------------------------------------------------- #

class Collector:
    def __init__(self, cfg, conn):
        self.cfg = cfg
        self.conn = conn
        self.sock = None
        self.rxbuf = ""
        self.running = True
        self.last_rx = 0.0
        self.last_keepalive = 0.0
        # Distinct addressees to build the server-side filter.
        self.addressees = sorted({a for _n, a, _p in cfg["nets"]})

    def stop(self, *_):
        self.running = False

    def run(self):
        signal.signal(signal.SIGINT, self.stop)
        signal.signal(signal.SIGTERM, self.stop)
        backoff = 2
        while self.running:
            try:
                self._connect()
                backoff = 2
                self._loop()
            except (socket.error, OSError) as exc:
                if not self.running:
                    break
                LOG.warning("Connection problem: %s; reconnecting in %ss",
                            exc, backoff)
                self._close()
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)
        self._close()
        LOG.info("Collector stopped.")

    def _connect(self):
        cfg = self.cfg
        LOG.info("Connecting to %s:%s", cfg["server"], cfg["port"])
        self.sock = socket.create_connection((cfg["server"], cfg["port"]),
                                              timeout=15)
        self.sock.settimeout(1.0)
        gfilter = "g/" + "/".join(self.addressees)
        login = ("user {call} pass {pc} vers {name} {ver} filter {flt}\r\n"
                 .format(call=cfg["login_call"], pc=cfg["passcode"],
                         name=SOFTWARE_NAME, ver=SOFTWARE_VERS, flt=gfilter))
        self.sock.sendall(login.encode("ascii", "replace"))
        now = time.time()
        self.last_rx = now
        self.last_keepalive = now
        self.rxbuf = ""
        LOG.info("Logged in as %s (receive-only), watching %s",
                 cfg["login_call"], ", ".join(self.addressees))

    def _close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _loop(self):
        while self.running:
            ready, _, _ = select.select([self.sock], [], [], 1.0)
            now = time.time()
            if ready:
                data = self.sock.recv(4096)
                if not data:
                    raise socket.error("server closed the connection")
                self.last_rx = now
                self.rxbuf += data.decode("utf-8", "replace")
                while "\n" in self.rxbuf:
                    line, self.rxbuf = self.rxbuf.split("\n", 1)
                    self._handle(line)
            if now - self.last_rx > self.cfg["rx_timeout"]:
                raise socket.error("no data within rx_timeout")
            # A comment keepalive holds the link/NAT open. It is NOT a packet
            # and is never gated to RF - the collector still transmits nothing.
            if now - self.last_keepalive >= self.cfg["keepalive_interval"]:
                try:
                    self.sock.sendall(
                        ("# {} keepalive\r\n".format(SOFTWARE_NAME))
                        .encode("ascii", "replace"))
                except OSError:
                    raise
                self.last_keepalive = now

    def _handle(self, line):
        parsed = parse_packet_line(line)
        if not parsed:
            return
        source, info = parsed
        msg = parse_message_addressee(info)
        if not msg:
            return
        addressee, text = msg
        up = text.strip().upper()
        src = base_call(source)
        if src in SERVER_CALLS:
            return
        for name, addr, prefix in self.cfg["nets"]:
            if addressee == addr and up.startswith(prefix):
                record(self.conn, src, name,
                       datetime.now(timezone.utc).isoformat())
                LOG.info("Logged %s (checked into %s)", src, name)
                return


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def cmd_run(args, cfg):
    if cfg["login_call"] in ("", "N0CALL"):
        LOG.warning("login_call is not set - set your callsign with an SSID "
                    "(e.g. PP5PK-5) in the config for a proper APRS-IS login.")
    conn = init_db(cfg["db_path"])
    Collector(cfg, conn).run()


def cmd_list(args, cfg):
    conn = init_db(cfg["db_path"])
    if args.net:
        rows = conn.execute(
            "SELECT callsign, net, first_utc, last_utc, count FROM collected "
            "WHERE net = ? ORDER BY net, callsign", (args.net,)).fetchall()
    else:
        rows = conn.execute(
            "SELECT callsign, net, first_utc, last_utc, count FROM collected "
            "ORDER BY net, callsign").fetchall()
    if args.csv:
        print("callsign,net,first_utc,last_utc,count")
        for r in rows:
            print("{},{},{},{},{}".format(r["callsign"], r["net"],
                  r["first_utc"], r["last_utc"], r["count"]))
    else:
        print("{} collected callsign(s)".format(len(rows)))
        for r in rows:
            print("  {:<10} {:<14} seen {}x  last {}".format(
                r["callsign"], r["net"], r["count"], r["last_utc"][:10]))
    conn.close()


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", default=DEFAULT_CONFIG_PATH,
                        help="config file (default: %s)" % DEFAULT_CONFIG_PATH)
    common.add_argument("-v", "--verbose", action="store_true",
                        help="enable debug logging")

    parser = argparse.ArgumentParser(
        description="Passive, read-only APRS net callsign collector",
        parents=[common])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", parents=[common], help="start collecting (daemon)")
    p_list = sub.add_parser("list", parents=[common],
                            help="show collected callsigns")
    p_list.add_argument("--net", help="filter by net name (e.g. Hamfinity)")
    p_list.add_argument("--csv", action="store_true",
                        help="output as CSV")

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S")
    cfg = load_config(args.config)
    {"run": cmd_run, "list": cmd_list}[args.command](args, cfg)


if __name__ == "__main__":
    main()
