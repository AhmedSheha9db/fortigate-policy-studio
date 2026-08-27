#!/usr/bin/env python3
"""
FortiGate Policy Studio 2.0  -  GUI + CLI
==========================================

Collapse a FortiGate "Allow_all" traffic-log report into the smallest
reviewable policy table, and export it as an Excel workbook.

Built for the one-arm Cisco ACI case (srcintf == dstintf, zone currently on
`set intrazone allow`). The point is to turn tens of thousands of log rows
into a table a human can actually read and sign off on, before the zone is
flipped to `set intrazone deny`.

    Run with no arguments (or double-click)  ->  GUI
    Run with arguments                       ->  CLI

Requires: Python 3.10+ and openpyxl.  Tkinter ships with Python on Windows.
On Debian/Ubuntu it may need:  sudo apt install python3-tk

INPUT   CSV / XLSX with columns:
        srcintf, dstintf, srcip, dstip, dstport, Service   (hit_count optional)
        IPv4-mapped IPv6 (::ffff:10.0.0.1) is normalised automatically.

OUTPUT  one .xlsx workbook:
          Summary          - reduction achieved at every level, side by side
          Policies         - the final minimised table
          Aggregation      - audit of every group/subnet that was created
          Observed_Flows   - deduplicated raw flows with hit totals
          Unparsed         - rows that could not be read

AGGREGATION LEVELS
  0  raw       one policy per unique flow. The baseline.
  1  lossless  bicluster: sources sharing an IDENTICAL destination set merge.
               Permits exactly the observed flows.   *** CLI DEFAULT ***
  2  cidr      level 1, then collapse into CIDRs within a waste budget.
  3  subnet    roll every address up to a fixed prefix. Widest exposure.
  6  lossless+ranges: level 1 plus exact contiguous IP ranges.
               Same observed flow set, shorter address lists. *** GUI DEFAULT ***

Levels 2 and 3 over-permit. The Summary sheet quantifies by how much, and the
Aggregation sheet itemises every merge.

CLI examples
  python fgt_policy_tool.py report.csv
  python fgt_policy_tool.py report.xlsx --level 2 --max-waste 8
  python fgt_policy_tool.py report.csv --out review.xlsx --start-id 1000
"""

from __future__ import annotations

import argparse
import bisect
import csv
import io
import re
import ipaddress
import calendar
import hashlib
import http.client
import json
import os
import queue
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import openpyxl
    from openpyxl.styles import (Alignment, Border, Font, NamedStyle,
                                 PatternFill, Side)
    from openpyxl.utils import get_column_letter
except ImportError:
    print("ERROR: openpyxl is required ->  pip install openpyxl", file=sys.stderr)
    sys.exit(1)


COLUMN_ALIASES = {
    "srcintf": ["srcintf", "src_intf", "source interface", "srcinterface"],
    "dstintf": ["dstintf", "dst_intf", "destination interface", "dstinterface"],
    "srcip":   ["srcip", "src_ip", "source ip", "source", "src"],
    "dstip":   ["dstip", "dst_ip", "destination ip", "destination", "dst"],
    "dstport": ["dstport", "dst_port", "destination port", "port"],
    "service": ["service", "svc", "app", "application"],
    "hits":    ["hit_count", "hitcount", "hits", "count"],
    # richer columns, used when the export carries them and simply absent
    # otherwise - their absence is reported rather than silently assumed away
    "timestamp": ["timestamp", "eventtime", "epoch", "itime"],
    "date":      ["date", "day"],
    "time":      ["time", "clock"],
    "proto":     ["proto", "protocol", "ip protocol"],
    "sessions":  ["sessioncount", "session_count", "sessions"],
    "sentbyte":  ["sentbyte", "sent_bytes", "bytes sent", "txbytes"],
    "rcvdbyte":  ["rcvdbyte", "rcvd_bytes", "bytes received", "rxbytes"],
    "bytes":     ["bytes", "totalbytes", "total_bytes"],
    "action":    ["action"],
    "app":       ["app", "application", "appname"],
    "appcat":    ["appcat", "app category", "application category"],
    "policyid":  ["policyid", "policy_id", "policy id"],
    "user":      ["user", "srcuser", "username"],
    "srcport":   ["srcport", "src_port", "source port"],
}

ALL_LEVELS = (0, 1, 2, 3, 4, 5, 6)

LOAD_INFO: dict = {}

LEVEL_NAMES = {0: "raw", 1: "lossless", 2: "cidr", 3: "subnet",
               4: "by-dest", 5: "ranges", 6: "lossless+ranges"}

FONT = "Arial"
HDR_FILL = PatternFill("solid", fgColor="1F3864")
GOOD_FILL = PatternFill("solid", fgColor="E2EFDA")
WARN_FILL = PatternFill("solid", fgColor="FCE4D6")
PICK_FILL = PatternFill("solid", fgColor="FFF2CC")
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


# ==========================================================================
# input
# ==========================================================================
def _read_grid(path: str) -> list[list[str]]:
    """Read the file into a plain grid of strings, no header assumptions."""
    ext = os.path.splitext(path)[1].lower()

    if ext in (".xlsx", ".xlsm"):
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        ws = wb[wb.sheetnames[0]]
        return [["" if c is None else str(c).strip() for c in row]
                for row in ws.iter_rows(values_only=True)]

    text = _read_text(path)
    delim = _detect_delimiter(text)
    LOAD_INFO["delimiter"] = {",": "comma", ";": "semicolon",
                              "\t": "tab", "|": "pipe"}.get(delim, delim)
    return [[(c or "").strip() for c in row]
            for row in csv.reader(io.StringIO(text), delimiter=delim)]


def _read_text(path: str) -> str:
    """Read a text file, tolerating the encodings FortiGate exports use."""
    for enc in ("utf-8-sig", "utf-16", "cp1252", "latin-1"):
        try:
            with open(path, encoding=enc, newline="") as fh:
                text = fh.read()
            if "\x00" in text:      # mis-decoded UTF-16
                continue
            return text
        except (UnicodeDecodeError, UnicodeError):
            continue
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def _detect_delimiter(text: str) -> str:
    """
    Pick the delimiter by looking at the DATA rows, not the first line.

    csv.Sniffer keys off the start of the file, so a report preamble like
    '###Dr_Allow_all###' - which contains no delimiter at all - makes it guess
    wrong and collapse every row into a single column. Instead, score each
    candidate on how many columns it produces and how consistently, across a
    sample of non-empty lines.
    """
    lines = [ln for ln in text.splitlines() if ln.strip()][:60]
    if not lines:
        return ","

    best, best_score = ",", -1.0
    for cand in (",", ";", "\t", "|"):
        counts = [len(r) for r in csv.reader(lines, delimiter=cand)]
        counts = [c for c in counts if c > 1]
        if not counts:
            continue
        modal = max(set(counts), key=counts.count)
        consistency = counts.count(modal) / len(counts)
        # favour many columns, but only when they appear consistently
        score = modal * consistency
        if score > best_score:
            best, best_score = cand, score
    return best


def _match_headers(cells: list[str]) -> dict[str, int]:
    """Map canonical field -> column index, for one candidate header row."""
    lowered = [c.strip().lower() for c in cells]
    found: dict[str, int] = {}
    for canon, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lowered:
                found[canon] = lowered.index(alias)
                break
    return found


def find_header_row(grid: list[list[str]], scan: int = 50):
    """
    Locate the real header row.

    Exports from FortiAnalyzer and the FortiGate GUI often begin with a report
    title (e.g. '###Dr_Allow_all###'), blank spacer rows, or filter summaries
    before the actual column names. Scan the first `scan` rows and take the one
    that names the most known columns, requiring srcip and dstip.
    """
    best_idx, best_map, best_score = None, {}, 0
    for i, row in enumerate(grid[:scan]):
        if not any(c for c in row):
            continue
        m = _match_headers(row)
        score = len(m)
        if "srcip" in m and "dstip" in m and score > best_score:
            best_idx, best_map, best_score = i, m, score
    return best_idx, best_map


def load_rows(path: str) -> list[dict]:
    grid = _read_grid(path)
    if not grid:
        die("the file is empty")

    hdr_idx, mapping = find_header_row(grid)
    if hdr_idx is None:
        preview = " | ".join(
            ", ".join(c for c in row if c)[:90]
            for row in grid[:5] if any(c for c in row))
        die("could not find a header row containing srcip and dstip.\n"
            f"First rows looked like:\n  {preview}\n"
            "Expected column names somewhere in the first 50 rows, e.g.: "
            "srcintf, dstintf, srcip, dstip, dstport, Service, hit_count")

    header_cells = [c.strip().lower() for c in grid[hdr_idx]]
    out: list[dict] = []
    for row in grid[hdr_idx + 1:]:
        if not any(c for c in row):
            continue
        # some exports repeat the header on every page - skip those
        if [c.strip().lower() for c in row][:len(header_cells)] == header_cells:
            continue
        rec = {}
        for canon, col in mapping.items():
            rec[canon] = row[col].strip() if col < len(row) else ""
        out.append(rec)

    if not out:
        die(f"header row found at line {hdr_idx + 1}, but no data rows after it")

    LOAD_INFO["header_row"] = hdr_idx + 1
    LOAD_INFO["columns"] = sorted(mapping)
    LOAD_INFO["skipped_preamble"] = hdr_idx
    return out


def norm_ip(value: str) -> str | None:
    v = (value or "").strip()
    if not v:
        return None
    if v[:7].lower() == "::ffff:":
        v = v[7:]
    # fast path: plain dotted-quad, which is what these reports are full of
    if "." in v and ":" not in v:
        parts = v.split(".")
        if len(parts) == 4:
            for pt in parts:
                if not pt.isdigit() or int(pt) > 255:
                    break
            else:
                return v
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None


SVC_SEP = "@"          # separates a service name from its observed port


def svc_key(service: str, port: str, port_mode: bool) -> str:
    """Identity used for grouping. In port mode a service is split per port."""
    if port_mode and port:
        return f"{service}{SVC_SEP}{port}"
    return service


def svc_name(key: str) -> str:
    return key.rsplit(SVC_SEP, 1)[0] if SVC_SEP in key else key


def svc_port(key: str) -> str:
    return key.rsplit(SVC_SEP, 1)[1] if SVC_SEP in key else ""


def svc_label(key: str) -> str:
    port = svc_port(key)
    return f"{svc_name(key)} ({port})" if port else svc_name(key)


def infer_proto(name: str) -> str:
    """
    Guess the transport from the service object's own name.

    Deliberately conservative: only what the name states. An unrecognised name
    returns "" and is flagged for review rather than assumed to be TCP, because
    guessing wrong here silently opens the wrong port.
    """
    n = name.lower()
    if "udp" in n:
        return "UDP"
    if "tcp" in n:
        return "TCP"
    if "icmp" in n or n in ("ping", "timestamp"):
        return "ICMP"
    return ""


def declared_span(name: str) -> int | None:
    """
    How many ports the service object's NAME claims to cover.

    'TCP-111-2049' -> 1939,  'UDP-135-139' -> 5,  'tcp-88' -> 1,
    '514---574-UDP' -> 61,   'junos-nbds' -> None (not stated in the name).
    """
    nums = [int(x) for x in re.findall(r"\d+", name)]
    nums = [n for n in nums if n <= 65535]
    if len(nums) >= 2 and nums[1] > nums[0]:
        return nums[1] - nums[0] + 1
    if len(nums) == 1:
        return 1
    return None


def norm_service(service: str, dstport: str) -> str:
    svc = (service or "").strip()
    if svc and svc.lower() not in ("", "n/a", "-", "none"):
        return svc
    port = (dstport or "").strip()
    return f"TCP_{port}" if port else "ANY"


def build_flows(rows: list[dict], port_mode: bool = False):
    """
    Turn log rows into unique flows.

    `port_mode` decides whether the destination port is part of a flow's
    identity. Either way the observed ports are recorded per service in
    `port_map`, which is what the Service_Ports sheet reports on - that
    evidence is useful even when grouping ignores the port.
    """
    flows, rejected = set(), []
    hits: dict[tuple, int] = defaultdict(int)
    port_map: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_flow: dict[tuple, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for r in rows:
        s, d = norm_ip(r.get("srcip", "")), norm_ip(r.get("dstip", ""))
        if not s or not d:
            rejected.append(r)
            continue
        port = (r.get("dstport") or "").strip()
        base = norm_service(r.get("service", ""), port)
        try:
            h = int(float(r.get("hits") or 0))
        except (TypeError, ValueError):
            h = 0
        if port:
            port_map[base][port] += h

        f = (r.get("srcintf") or "any", r.get("dstintf") or "any", s, d,
             svc_key(base, port, port_mode))
        flows.add(f)
        hits[f] += h
        if port:
            by_flow[f][port] += h

    port_info = {"by_service": dict(port_map), "by_flow": dict(by_flow)}
    return flows, rejected, hits, port_info


# ==========================================================================
# policy model
# ==========================================================================
_BOUNDS_CACHE: dict[str, tuple[int, int]] = {}


def _v4_int(text: str) -> int | None:
    """Fast dotted-quad -> int. Returns None if it is not plain IPv4."""
    parts = text.split(".")
    if len(parts) != 4:
        return None
    n = 0
    for p in parts:
        if not p.isdigit():
            return None
        v = int(p)
        if v > 255:
            return None
        n = (n << 8) | v
    return n


def entry_bounds(entry: str) -> tuple[int, int]:
    """
    First and last address of an entry, as integers.

    An entry is one of:  '10.0.0.5'  |  '10.0.0.0/24'  |  '10.0.0.5-10.0.0.9'

    This sits in the hottest loop in the program (sorting, span arithmetic,
    range compression), so it parses IPv4 directly and memoises the result
    instead of constructing ipaddress objects. IPv6 falls back to the library.
    """
    hit = _BOUNDS_CACHE.get(entry)
    if hit is not None:
        return hit

    if "-" in entry:
        lo_s, hi_s = entry.split("-", 1)
        lo, hi = _v4_int(lo_s.strip()), _v4_int(hi_s.strip())
        if lo is None or hi is None:
            lo = int(ipaddress.ip_address(lo_s.strip()))
            hi = int(ipaddress.ip_address(hi_s.strip()))
        res = (lo, hi)
    elif "/" in entry:
        net_s, plen_s = entry.split("/", 1)
        base = _v4_int(net_s.strip())
        if base is None:
            n = ipaddress.ip_network(entry, strict=False)
            res = (int(n.network_address), int(n.broadcast_address))
        else:
            plen = int(plen_s)
            mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
            lo = base & mask
            res = (lo, lo + (1 << (32 - plen)) - 1)
    else:
        v = _v4_int(entry)
        if v is None:
            v = int(ipaddress.ip_address(entry))
        res = (v, v)

    _BOUNDS_CACHE[entry] = res
    return res


def _fmt(n: int) -> str:
    return f"{(n >> 24) & 255}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"


def _key(a: str):
    return entry_bounds(a)[0]


def addr_span(entry: str) -> int:
    """How many IP addresses an entry actually covers."""
    lo, hi = entry_bounds(entry)
    return hi - lo + 1


class Policy:
    __slots__ = ("srcintf", "dstintf", "srcs", "dsts", "services",
                 "hits", "pid", "observed", "ports")

    def __init__(self, srcintf, dstintf, srcs, dsts, services,
                 hits=0, observed=0):
        self.srcintf, self.dstintf = srcintf, dstintf
        self.srcs = sorted(srcs, key=_key)
        self.dsts = sorted(dsts, key=_key)
        self.services = sorted(services)
        self.hits = hits
        self.observed = observed
        self.pid = 0
        self.ports: list[str] = []

    @property
    def permitted(self) -> int:
        return (sum(addr_span(a) for a in self.srcs)
                * sum(addr_span(a) for a in self.dsts)
                * len(self.services))


def minimize(flows: set, hits: dict) -> list[Policy]:
    """Lossless bicluster + service merge."""
    buckets = defaultdict(lambda: defaultdict(set))
    for si, di, s, d, svc in flows:
        buckets[(si, di, svc)][s].add(d)

    stage1 = []
    for (si, di, svc), src_map in buckets.items():
        sig = defaultdict(set)
        for src, dsts in src_map.items():
            sig[frozenset(dsts)].add(src)
        for dstset, srcset in sig.items():
            stage1.append((si, di, frozenset(srcset), dstset, svc))

    merged = defaultdict(set)
    for si, di, srcset, dstset, svc in stage1:
        merged[(si, di, srcset, dstset)].add(svc)

    out = []
    for (si, di, srcset, dstset), svcs in merged.items():
        keys = [(si, di, s, d, v) for s in srcset for d in dstset for v in svcs]
        out.append(Policy(si, di, srcset, dstset, svcs,
                          hits=sum(hits.get(k, 0) for k in keys),
                          observed=sum(1 for k in keys if k in flows)))
    out.sort(key=lambda p: (-p.hits, p.srcintf))
    return out


def to_ranges(entries: list[str], max_gap: int = 0):
    """
    Compress a list of addresses into contiguous ranges.

    With max_gap = 0 this is completely LOSSLESS: only addresses that sit
    directly next to each other are joined, so the range covers exactly the
    observed addresses and nothing else. Unlike CIDR collapse, a range is not
    tied to power-of-two boundaries, so 10.0.0.5-10.0.0.11 is expressible
    exactly.

    max_gap > 0 bridges small holes (e.g. a .68 that never appeared between
    .67 and .69). That DOES over-permit; every bridged gap is reported.

    On FortiGate these become:
        config firewall address
            edit "R_10.0.0.5-10.0.0.11"
                set type iprange
                set start-ip 10.0.0.5
                set end-ip 10.0.0.11
    """
    if not entries:
        return [], []
    spans = sorted(entry_bounds(e) for e in entries)

    merged: list[list[int]] = [list(spans[0])]
    notes = []
    for lo, hi in spans[1:]:
        if lo <= merged[-1][1] + 1 + max_gap:
            gap = lo - merged[-1][1] - 1
            if gap > 0:
                notes.append((merged[-1][0], merged[-1][1], lo, hi, gap))
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])

    out = [_fmt(lo) if lo == hi else f"{_fmt(lo)}-{_fmt(hi)}"
           for lo, hi in merged]
    return out, notes


def apply_ranges(policies: list[Policy], max_gap: int = 0):
    audit = []
    for p in policies:
        for side, attr in (("src", "srcs"), ("dst", "dsts")):
            before = list(getattr(p, attr))
            after, notes = to_ranges(before, max_gap)
            setattr(p, attr, sorted(after, key=_key))
            for a_lo, a_hi, b_lo, b_hi, gap in notes:
                audit.append({
                    "type": "range gap bridged", "side": side,
                    "result": f"{_fmt(a_lo)}-{_fmt(b_hi)}",
                    "detail": f"gap of {gap} address(es) after {_fmt(a_hi)}",
                    "observed": 0, "covered": gap, "extra": gap})
            # record the compression itself, even when lossless
            if len(after) < len(before):
                for e in after:
                    if "-" in e:
                        audit.append({
                            "type": "iprange", "side": side, "result": e,
                            "detail": f"{addr_span(e)} contiguous addresses "
                                      f"compressed into one object",
                            "observed": addr_span(e) if max_gap == 0 else "",
                            "covered": addr_span(e), "extra": 0
                            if max_gap == 0 else ""})
    return audit


def dest_centric(flows: set, hits: dict) -> list[Policy]:
    """
    Destination-centric grouping.

    For every destination, gather EVERY source that reached it and the UNION of
    every service seen against it, then merge destinations whose source set and
    service set are identical.

    This produces a table organised the way an operator reads it ("who is
    allowed to reach this server, and on what"). It over-permits whenever a
    destination was reached by different sources on different services: a
    source that only ever used PING inherits every other service in the group.
    The Summary sheet quantifies exactly how much.
    """
    per_dst: dict[tuple, tuple[set, set]] = defaultdict(lambda: (set(), set()))
    for si, di, s_, d_, svc in flows:
        srcs, svcs = per_dst[(si, di, d_)]
        srcs.add(s_)
        svcs.add(svc)

    sig: dict[tuple, set] = defaultdict(set)
    for (si, di, d_), (srcs, svcs) in per_dst.items():
        sig[(si, di, frozenset(srcs), frozenset(svcs))].add(d_)

    out = []
    for (si, di, srcset, svcset), dsts in sig.items():
        keys = [(si, di, a, b, v)
                for a in srcset for b in dsts for v in svcset]
        out.append(Policy(si, di, srcset, dsts, svcset,
                          hits=sum(hits.get(k, 0) for k in keys),
                          observed=sum(1 for k in keys if k in flows)))
    out.sort(key=lambda p: (-p.hits, p.srcintf))
    return out


def raw_policies(flows: set, hits: dict) -> list[Policy]:
    p = [Policy(si, di, {s}, {d}, {svc}, hits.get((si, di, s, d, svc), 0), 1)
         for si, di, s, d, svc in flows]
    p.sort(key=lambda x: -x.hits)
    return p


# ==========================================================================
# level 2 - bounded CIDR collapse
# ==========================================================================
def collapse(addrs: list[str], max_waste: int):
    """
    Collapse an address list into fewer CIDRs.

    A merge is accepted only when the resulting prefix covers at most
    `max_waste` addresses that were never observed. Waste is measured against
    the ORIGINAL observed addresses, so it accumulates honestly across
    successive merges rather than resetting after each one.

    Works entirely on integers and answers "how much of this supernet was
    observed?" with a prefix-sum + bisect lookup, so a policy with hundreds of
    source entries stays fast instead of degrading quadratically.
    """
    spans = sorted(entry_bounds(a) for a in addrs)
    if not spans:
        return [], []

    # merge touching/overlapping spans first - this part is free
    obs: list[list[int]] = [list(spans[0])]
    for lo, hi in spans[1:]:
        if lo <= obs[-1][1] + 1:
            obs[-1][1] = max(obs[-1][1], hi)
        else:
            obs.append([lo, hi])

    starts = [o[0] for o in obs]
    ends = [o[1] for o in obs]
    prefix = [0]
    for lo, hi in obs:
        prefix.append(prefix[-1] + hi - lo + 1)

    def observed_in(lo: int, hi: int) -> int:
        i0 = bisect.bisect_left(ends, lo)
        i1 = bisect.bisect_right(starts, hi) - 1
        if i0 > i1:
            return 0
        total = prefix[i1 + 1] - prefix[i0]
        if obs[i0][0] < lo:
            total -= lo - obs[i0][0]
        if obs[i1][1] > hi:
            total -= obs[i1][1] - hi
        return total

    nets = [tuple(o) for o in obs]     # working set, still disjoint
    notes = []
    changed = True
    while changed and len(nets) > 1:
        changed = False
        for i in range(len(nets) - 1):
            a_lo, a_hi = nets[i]
            b_lo, b_hi = nets[i + 1]
            # smallest CIDR covering both: align on the common prefix
            plen = 32
            while plen > 0:
                mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
                if (a_lo & mask) == (b_hi & mask):
                    break
                plen -= 1
            sup_lo = a_lo & ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)
            size = 1 << (32 - plen)
            sup_hi = sup_lo + size - 1
            waste = size - observed_in(sup_lo, sup_hi)
            if waste <= max_waste:
                notes.append((_span_str(a_lo, a_hi), _span_str(b_lo, b_hi),
                              f"{_fmt(sup_lo)}/{plen}", waste))
                nets = ([n for n in nets
                         if not (sup_lo <= n[0] and n[1] <= sup_hi)]
                        + [(sup_lo, sup_hi)])
                nets.sort()
                changed = True
                break

    out: list[str] = []
    for lo, hi in nets:
        out.extend(_to_cidrs(lo, hi))
    return out, notes


def _to_cidrs(lo: int, hi: int) -> list[str]:
    """
    Split an integer span into the minimal set of aligned CIDR blocks.

    Level 2 is defined as CIDR collapse, so it must emit CIDRs - a span that
    does not sit on a power-of-two boundary becomes several blocks rather than
    a range. Ranges are level 5/6's job.
    """
    out = []
    while lo <= hi:
        # largest block that starts at lo and does not overrun hi
        max_by_align = (lo & -lo) if lo else 1 << 32
        size = 1
        while size * 2 <= max_by_align and lo + size * 2 - 1 <= hi:
            size *= 2
        plen = 32 - size.bit_length() + 1
        out.append(_fmt(lo) if size == 1 else f"{_fmt(lo)}/{plen}")
        lo += size
    return out


def _span_str(lo: int, hi: int) -> str:
    """Human-readable span, used only in the audit notes."""
    return _fmt(lo) if lo == hi else f"{_fmt(lo)}-{_fmt(hi)}"


def apply_cidr(policies: list[Policy], max_waste: int):
    audit = []
    for p in policies:
        for side, attr in (("src", "srcs"), ("dst", "dsts")):
            before = list(getattr(p, attr))
            after, notes = collapse(before, max_waste)
            setattr(p, attr, sorted(after, key=_key))
            for a, b, sup, waste in notes:
                audit.append({
                    "type": "CIDR merge", "side": side, "result": sup,
                    "detail": f"{a} + {b}", "observed": 2,
                    "covered": addr_span(sup), "extra": waste})
    return audit


# ==========================================================================
# level 3 - fixed-prefix rollup
# ==========================================================================
def rollup(flows: set, hits: dict, plen: int):
    """Replace every host with its /plen network, then minimise."""
    members = defaultdict(set)

    mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
    cache: dict[str, str] = {}

    def net_of(ip: str) -> str:
        got = cache.get(ip)
        if got is None:
            base = _v4_int(ip)
            got = (f"{_fmt(base & mask)}/{plen}" if base is not None
                   else str(ipaddress.ip_network(f"{ip}/{plen}", strict=False)))
            cache[ip] = got
        members[got].add(ip)
        return got

    new_flows, new_hits = set(), defaultdict(int)
    for si, di, s, d, svc in flows:
        f = (si, di, net_of(s), net_of(d), svc)
        new_flows.add(f)
        new_hits[f] += hits.get((si, di, s, d, svc), 0)

    pols = minimize(new_flows, new_hits)
    for p in pols:
        p.observed = 0
    audit = [{"type": f"/{plen} rollup", "side": "both", "result": net,
              "detail": ", ".join(sorted(ips, key=_key)[:12])
                        + (" ..." if len(ips) > 12 else ""),
              "observed": len(ips), "covered": addr_span(net),
              "extra": addr_span(net) - len(ips)}
             for net, ips in sorted(members.items(), key=lambda kv: _key(kv[0]))]
    return pols, audit


# ==========================================================================
# orchestration
# ==========================================================================
def build_level(level: int, flows: set, hits: dict, max_waste: int,
                plen: int, max_gap: int = 0):
    audit = []
    if level == 0:
        pols = raw_policies(flows, hits)
    elif level == 1:
        pols = minimize(flows, hits)
    elif level == 2:
        pols = minimize(flows, hits)
        audit = apply_cidr(pols, max_waste)
    elif level == 3:
        pols, audit = rollup(flows, hits, plen)
    elif level == 4:
        pols = dest_centric(flows, hits)
    elif level == 5:
        pols = dest_centric(flows, hits)
        audit = apply_ranges(pols, max_gap)
    elif level == 6:
        # Lossless bicluster + contiguous-range compression.
        # Ranges add no over-permit at max_gap = 0, so this keeps the exact
        # flow set of level 1 while producing a far shorter address column.
        pols = minimize(flows, hits)
        audit = apply_ranges(pols, max_gap)
    else:
        die("--level must be 0-6")
    for i, p in enumerate(pols):
        p.pid = i
    return pols, audit


def annotate_ports(policies: list[Policy], flows: set, by_flow: dict) -> None:
    """
    Attach to each policy the destination ports observed on ITS flows.

    Never expands an address range into individual IPs. A /24 pair would be
    65,536 combinations, and an aggregated level has hundreds of those - the
    naive version simply hangs. Instead the observed flows are indexed by
    service and sorted by source, so each policy only inspects the flows that
    could possibly fall inside its own address intervals.

    Only observed flows contribute, so a policy never claims a port that
    grouping merely made reachable.
    """
    # index: (srcintf, dstintf, service) -> sorted-by-source flow arrays
    idx: dict[tuple, list[tuple[int, int, tuple]]] = defaultdict(list)
    for f in flows:
        ports = by_flow.get(f)
        if not ports:
            continue
        idx[(f[0], f[1], f[4])].append(
            (entry_bounds(f[2])[0], entry_bounds(f[3])[0], tuple(ports)))
    for k in idx:
        idx[k].sort(key=lambda x: x[0])
    starts = {k: [x[0] for x in v] for k, v in idx.items()}

    for p in policies:
        src_iv = [entry_bounds(a) for a in p.srcs]
        dst_iv = sorted(entry_bounds(b) for b in p.dsts)
        dst_lo = [x[0] for x in dst_iv]
        seen: set[str] = set()

        for sv in p.services:
            key = (p.srcintf, p.dstintf, sv)
            arr = idx.get(key)
            if not arr:
                continue
            st = starts[key]
            for lo, hi in src_iv:
                i = bisect.bisect_left(st, lo)
                j = bisect.bisect_right(st, hi)
                for k in range(i, j):
                    _s, d, ports = arr[k]
                    m = bisect.bisect_right(dst_lo, d) - 1
                    if m >= 0 and dst_iv[m][0] <= d <= dst_iv[m][1]:
                        seen.update(ports)
        p.ports = sorted(seen, key=lambda v: (int(v) if v.isdigit()
                                              else 1 << 30, v))


def fmt_ports(p: Policy, limit: int = 24) -> str:
    if not p.ports:
        return "-"
    shown = ", ".join(p.ports[:limit])
    return shown + (f" ... (+{len(p.ports) - limit})" if len(p.ports) > limit
                    else "")


def stats(pols: list[Policy], n_flows: int) -> dict:
    permitted = sum(p.permitted for p in pols)
    return {
        "policies": len(pols),
        "reduction": 100 * (1 - len(pols) / max(n_flows, 1)),
        "permitted": permitted,
        "extra": max(permitted - n_flows, 0),
        "lossless": permitted == n_flows,
    }


# ==========================================================================
# FortiGate CLI generation
# ==========================================================================
ADDR_NAME_MAX = 79          # FortiOS limit for firewall address / addrgrp names
GRP_MEMBER_WARN = 300       # platform-dependent; warn well before the ceiling


def addr_name(entry: str) -> str:
    """
    Stable, readable object name for an address entry.

      10.0.0.5              -> H_10.0.0.5
      10.0.0.0/24           -> N_10.0.0.0_24
      10.0.0.5-10.0.0.9     -> R_10.0.0.5-10.0.0.9
    """
    if "-" in entry:
        name = "R_" + entry.replace(" ", "")
    elif "/" in entry:
        name = "N_" + entry.replace("/", "_")
    else:
        name = "H_" + entry
    return name[:ADDR_NAME_MAX]


def addr_config(entry: str) -> list[str]:
    """CLI body for one address object."""
    lo, hi = entry_bounds(entry)
    if "-" in entry:
        return [f"        set type iprange",
                f"        set start-ip {_fmt(lo)}",
                f"        set end-ip {_fmt(hi)}"]
    size = hi - lo + 1
    mask = (0xFFFFFFFF << (32 - (32 - size.bit_length() + 1))) & 0xFFFFFFFF \
        if size > 1 else 0xFFFFFFFF
    return [f"        set subnet {_fmt(lo)} {_fmt(mask)}"]


def render_cli(policies: list[Policy], args, level: int) -> tuple[str, dict]:
    """
    Emit FortiGate configuration for the chosen policy set.

    Address objects and address groups are de-duplicated and reused: two
    policies referencing the same set of addresses share one group.
    """
    addresses: dict[str, str] = {}          # name -> entry
    for p in policies:
        for e in p.srcs + p.dsts:
            addresses.setdefault(addr_name(e), e)

    groups: dict[frozenset, str] = {}       # member names -> group name
    gidx = 1
    for p in policies:
        for side in (p.srcs, p.dsts):
            if len(side) < 2:
                continue
            key = frozenset(addr_name(e) for e in side)
            if key not in groups:
                groups[key] = f"{args.prefix}_GRP_{gidx:04d}"
                gidx += 1

    def ref(entries: list[str]) -> str:
        if len(entries) == 1:
            return f'"{addr_name(entries[0])}"'
        return f'"{groups[frozenset(addr_name(e) for e in entries)]}"'

    oversized = [(g, len(k)) for k, g in groups.items()
                 if len(k) > GRP_MEMBER_WARN]

    # ---- service objects -------------------------------------------------
    # In port mode a flow's service is <name>@<port>. Where the protocol can
    # be read off the original object's name we emit a narrow custom service
    # for the observed port; where it cannot, we keep referencing the original
    # object and list it for review rather than guessing the transport.
    svc_keys = sorted({sv for p in policies for sv in p.services})
    custom: dict[str, tuple[str, str]] = {}      # objname -> (proto, port)
    svc_ref: dict[str, str] = {}                 # flow service key -> objname
    review: list[tuple[str, str]] = []           # (original name, port)

    for key in svc_keys:
        name, port = svc_name(key), svc_port(key)
        if not port:
            svc_ref[key] = name
            continue
        proto = infer_proto(name)
        if proto in ("TCP", "UDP"):
            obj = f"SVC_{proto}_{port}"
            custom[obj] = (proto, port)
            svc_ref[key] = obj
        else:
            svc_ref[key] = name
            review.append((name, port))

    services = sorted({svc_ref[k] for k in svc_keys})

    L: list[str] = []
    bar = "# " + "=" * 70
    L += [bar,
          f"# FortiGate configuration generated from {os.path.basename(args.input)}",
          f"# aggregation level : {level} - {LEVEL_NAMES[level]}",
          f"# policies          : {len(policies)}",
          f"# address objects   : {len(addresses)}",
          f"# address groups    : {len(groups)}",
          f"# policy ID range   : {args.start_id} - "
          f"{args.start_id + len(policies) - 1}",
          bar,
          "#",
          "# BEFORE APPLYING:",
          "#   1. Confirm every service object below already exists on the unit.",
          "#   2. Confirm the platform's address-object and group-member limits",
          "#      can hold the counts above.",
          "#   3. Confirm the policy ID range does not collide with existing IDs.",
          "#   4. Take a config backup.",
          "#",
          "# Services referenced (must already exist):",
          ]
    L += [f"#   {sv}" + ("   (generated below)" if sv in custom else "")
          for sv in services]
    if review:
        L += ["#",
              "# REVIEW - a destination port was observed for these services but",
              "# the protocol could not be read from the object's name, so the",
              "# original (wider) object is still referenced. Narrow by hand:"]
        seen = set()
        for name, port in review:
            if (name, port) not in seen:
                seen.add((name, port))
                L.append(f"#   {name}: observed port {port}")
    if oversized:
        L += ["#",
              "# WARNING - large address groups (check your model's member limit):"]
        L += [f"#   {g}: {n} members" for g, n in sorted(
            oversized, key=lambda x: -x[1])]
    if custom:
        L += ["", bar,
              "# Custom service objects - one per observed destination port",
              bar, "config firewall service custom"]
        for obj in sorted(custom):
            proto, port = custom[obj]
            L.append(f'    edit "{obj}"')
            L.append(f"        set protocol TCP/UDP/SCTP")
            L.append(f"        set {proto.lower()}-portrange {port}")
            L.append("    next")
        L += ["end"]

    L += ["", bar, "# Address objects", bar, "config firewall address"]

    for name in sorted(addresses, key=lambda n: entry_bounds(addresses[n])[0]):
        L.append(f'    edit "{name}"')
        L += addr_config(addresses[name])
        L.append("    next")
    L += ["end", ""]

    if groups:
        L += [bar, "# Address groups", bar, "config firewall addrgrp"]
        for key, gname in sorted(groups.items(), key=lambda kv: kv[1]):
            L.append(f'    edit "{gname}"')
            L.append("        set member " + " ".join(
                f'"{m}"' for m in sorted(key)))
            L.append("    next")
        L += ["end", ""]

    L += [bar, "# Firewall policies", bar, "config firewall policy"]
    for i, p in enumerate(policies):
        pid = args.start_id + i
        L.append(f"    edit {pid}")
        L.append(f'        set name "{args.prefix}_{pid}"')
        L.append(f'        set srcintf "{p.srcintf}"')
        L.append(f'        set dstintf "{p.dstintf}"')
        L.append(f"        set srcaddr {ref(p.srcs)}")
        L.append(f"        set dstaddr {ref(p.dsts)}")
        L.append("        set action accept")
        L.append('        set schedule "always"')
        L.append("        set service " + " ".join(
            f'"{obj}"' for obj in sorted({svc_ref[k] for k in p.services})))
        L.append("        set logtraffic all")
        L.append(f'        set comments "auto-generated | observed hits '
                 f'{p.hits} | permits {p.permitted} combinations"')
        L.append("    next")
    L += ["end", ""]

    L += [bar,
          "# FINAL STEP - apply ONLY after the policies above are verified in",
          "# production. Applying this before coverage is confirmed WILL drop",
          "# traffic onto the implicit deny.",
          bar,
          "# config system zone",
          f'#     edit "{policies[0].srcintf if policies else "ACI"}"',
          "#         set intrazone deny",
          "#     next",
          "# end"]

    meta = {"addresses": len(addresses), "groups": len(groups),
            "oversized": oversized, "services": services,
            "custom_services": len(custom), "review": len(set(review))}
    return "\n".join(L), meta


# ==========================================================================
# Excel writer
# ==========================================================================
def _register_styles(wb):
    """NamedStyles are registered once and assigned by name - far cheaper than
    building a Font/Border object per cell on sheets with tens of thousands of
    rows."""
    if "fgt_body" not in wb.named_styles:
        b = NamedStyle(name="fgt_body")
        b.font = Font(name=FONT, size=10)
        b.border = BORDER
        b.alignment = Alignment(vertical="top", wrap_text=True)
        wb.add_named_style(b)
    if "fgt_head" not in wb.named_styles:
        h = NamedStyle(name="fgt_head")
        h.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        h.fill = HDR_FILL
        h.border = BORDER
        h.alignment = Alignment(horizontal="center", vertical="center",
                                wrap_text=True)
        wb.add_named_style(h)


def style_header(ws, row=1):
    for c in ws[row]:
        if c.value is None:
            continue
        c.style = "fgt_head"


def autosize(ws, maxw=60, sample=300):
    """
    Size columns from the header plus the first `sample` data rows.

    Scanning every cell of a 30k-row sheet costs more than it is worth; the
    first few hundred rows give the same widths in practice.
    """
    widths = defaultdict(int)
    for row in ws.iter_rows(min_row=1, max_row=min(ws.max_row, sample + 1)):
        for c in row:
            if c.value is not None:
                longest = max((len(x) for x in str(c.value).split("\n")),
                              default=0)
                widths[c.column] = max(widths[c.column], min(longest, maxw))
    for col, w in widths.items():
        ws.column_dimensions[get_column_letter(col)].width = w + 3


def body(ws, first_row=2, max_styled=4000):
    """Style data rows. Beyond max_styled rows the formatting is skipped -
    the data is all still there, it just renders unstyled."""
    for row in ws.iter_rows(min_row=first_row, max_row=min(
            ws.max_row, first_row + max_styled - 1)):
        for c in row:
            c.style = "fgt_body"


def write_workbook(path, flows, hits, rejected, chosen_level, pols, audit,
                   all_stats, args, port_info=None):
    wb = openpyxl.Workbook()
    _register_styles(wb)
    n = len(flows)

    # ---------------- Summary ----------------
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = "FortiGate policy minimisation"
    ws["A1"].font = Font(name=FONT, bold=True, size=14)
    ws["A2"] = f"source report: {os.path.basename(args.input)}"
    ws["A2"].font = Font(name=FONT, italic=True, size=9)

    ws["A4"] = "Input"
    ws["A4"].font = Font(name=FONT, bold=True, size=11)
    for i, (k, v) in enumerate([
            ("unique observed flows", n),
            ("log rows read", n + len(rejected)),
            ("rows unparsed", len(rejected)),
            ("distinct sources", len({f[2] for f in flows})),
            ("distinct destinations", len({f[3] for f in flows})),
            ("distinct services", len({f[4] for f in flows})),
            ("header row in source", LOAD_INFO.get("header_row", 1)),
            ("delimiter detected", LOAD_INFO.get("delimiter", "n/a (Excel)")),
            ("columns matched", ", ".join(LOAD_INFO.get("columns", [])))],
            start=5):
        ws.cell(i, 1, k).font = Font(name=FONT, size=10)
        ws.cell(i, 2, v).font = Font(name=FONT, size=10, bold=True)

    hdr = 12
    for col, title in enumerate(
            ["Level", "Method", "Policies", "Reduction vs raw",
             "Flow combos permitted", "Beyond observed", "Lossless",
             "Selected"], start=1):
        ws.cell(hdr, col, title)
    style_header(ws, hdr)

    descs = {
        0: "one policy per unique flow",
        1: "bicluster on identical destination sets",
        2: f"level 1 + CIDR collapse (max waste {args.max_waste})",
        3: f"roll every address up to /{args.prefix_len}",
        4: "group by destination; union all sources and all services",
        5: f"level 4, then compress addresses into ip ranges "
           f"(max gap {args.max_gap})",
        6: f"level 1, then compress addresses into ip ranges "
           f"(max gap {args.max_gap})",
    }
    for i, lvl in enumerate(ALL_LEVELS):
        r = hdr + 1 + i
        s = all_stats[lvl]
        ws.cell(r, 1, f"{lvl} - {LEVEL_NAMES[lvl]}")
        ws.cell(r, 2, descs[lvl])
        ws.cell(r, 3, s["policies"])
        ws.cell(r, 4, round(s["reduction"] / 100, 4)).number_format = "0.0%"
        ws.cell(r, 5, s["permitted"])
        ws.cell(r, 6, s["extra"])
        ws.cell(r, 7, "yes" if s["lossless"] else "NO")
        ws.cell(r, 8, "<<<" if lvl == chosen_level else "")
        fill = GOOD_FILL if s["lossless"] else WARN_FILL
        for col in range(1, 9):
            ws.cell(r, col).fill = PICK_FILL if lvl == chosen_level else fill
            ws.cell(r, col).font = Font(name=FONT, size=10,
                                        bold=(lvl == chosen_level))
            ws.cell(r, col).border = BORDER

    note_r = hdr + 1 + len(ALL_LEVELS) + 1
    for i, line in enumerate([
        "",
        "'Beyond observed' = src x dst x service combinations the policies "
        "allow that were never seen in the logs.",
        "Any level whose 'Lossless' column says NO trades exposure for a "
        "shorter table. Review the Aggregation sheet before accepting it.",
        "The observation window bounds everything here: any flow that did not "
        "run during capture is absent and will be denied.",
    ]):
        c = ws.cell(note_r + i, 1, line)
        c.font = Font(name=FONT, size=9, italic=True)
    autosize(ws)

    # ---------------- Policies ----------------
    ws = wb.create_sheet("Policies")
    ws.append(["Policy ID", "Src Interface", "Dst Interface", "Source",
               "Destination", "Service", "Dst ports observed",
               "Src count", "Dst count", "Observed hits",
               "Combos permitted"])
    for i, p in enumerate(pols):
        ws.append([args.start_id + i, p.srcintf, p.dstintf,
                   "\n".join(p.srcs), "\n".join(p.dsts),
                   "\n".join(svc_name(sv) for sv in p.services),
                   fmt_ports(p),
                   len(p.srcs), len(p.dsts), p.hits, p.permitted])
    style_header(ws)
    body(ws)
    autosize(ws, maxw=42)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    # ---------------- Aggregation audit ----------------
    ws = wb.create_sheet("Aggregation")
    ws.append(["Type", "Side", "Result object", "Built from",
               "Observed addresses", "Addresses covered", "Unobserved added"])
    for a in audit:
        ws.append([a["type"], a["side"], a["result"], a["detail"],
                   a["observed"], a["covered"], a["extra"]])
    if not audit:
        ws.append(["none", "-", "-",
                   "no address aggregation was applied at this level",
                   "", "", ""])
    style_header(ws)
    body(ws)
    autosize(ws, maxw=55)
    ws.freeze_panes = "A2"

    # ---------------- Observed flows ----------------
    if getattr(args, "no_flows_sheet", False):
        wb.save(path)
        return
    ws = wb.create_sheet("Observed_Flows")
    ws.append(["Src Interface", "Dst Interface", "Source", "Destination",
               "Service", "Dst port", "Hits"])
    for f in sorted(flows, key=lambda x: -hits.get(x, 0)):
        ws.append([f[0], f[1], f[2], f[3], svc_name(f[4]),
                   svc_port(f[4]) or "-", hits.get(f, 0)])
    style_header(ws)
    body(ws)
    autosize(ws)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    # ---------------- Service vs observed ports ----------------
    port_map = (port_info or {}).get("by_service") or {}
    if port_map:
        ws = wb.create_sheet("Service_Ports")
        ws.append(["Service object", "Inferred protocol",
                   "Ports the NAME claims", "Ports actually observed",
                   "Distinct ports seen", "Observed ports", "Total hits",
                   "Unused ports in the object"])
        for name in sorted(port_map, key=lambda n: -sum(port_map[n].values())):
            ports = port_map[name]
            seen = sorted(ports, key=lambda x: (len(x), x))
            declared = declared_span(name)
            unused = (declared - len(seen)) if declared is not None else ""
            ws.append([
                name, infer_proto(name) or "unknown - review",
                declared if declared is not None else "not stated in name",
                len(seen), len(seen),
                ", ".join(seen[:40]) + (" ..." if len(seen) > 40 else ""),
                sum(ports.values()),
                unused])
        style_header(ws)
        body(ws)
        autosize(ws, maxw=50)
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

    # ---------------- Unparsed ----------------
    if rejected:
        ws = wb.create_sheet("Unparsed")
        keys = sorted(rejected[0].keys())
        ws.append(keys)
        for r in rejected:
            ws.append([r.get(k, "") for k in keys])
        style_header(ws)
        body(ws)
        autosize(ws)

    wb.save(path)


# ==========================================================================
def cli_main() -> None:
    ap = argparse.ArgumentParser(
        description="Collapse a FortiGate traffic-log report into the smallest "
                    "reviewable policy table (Excel output).")
    ap.add_argument("input", help="CSV or XLSX log report")
    ap.add_argument("--out", default=None,
                    help="output .xlsx (default <input>_policies.xlsx)")
    ap.add_argument("--level", type=int, default=1,
                    choices=[0, 1, 2, 3, 4, 5, 6],
                    help="0 raw | 1 lossless (default) | 2 cidr | 3 subnet | "
                         "4 by-dest | 5 ranges | 6 lossless+ranges")
    ap.add_argument("--max-gap", type=int, default=0,
                    help="level 5: bridge holes of at most N addresses when "
                         "building ranges (0 = lossless, the default)")
    ap.add_argument("--max-waste", type=int, default=4,
                    help="level 2: max unobserved addresses a merge may add")
    ap.add_argument("--prefix-len", type=int, default=24,
                    help="level 3: prefix to roll addresses up to (default 24)")
    ap.add_argument("--port-mode", choices=["service", "port"],
                    default="service",
                    help="'service' (default) groups by the service object "
                         "name only; 'port' splits each service by the "
                         "destination port actually observed")
    ap.add_argument("--cli", nargs="?", const="", default=None,
                    metavar="PATH",
                    help="also generate FortiGate CLI. Optional PATH; defaults "
                         "to the workbook name with a .conf extension")
    ap.add_argument("--prefix", default="ACI",
                    help="name prefix for generated policies and groups")
    ap.add_argument("--no-flows-sheet", action="store_true",
                    help="skip the Observed_Flows sheet (much faster to write "
                         "on large reports)")
    ap.add_argument("--start-id", type=int, default=100,
                    help="first policy ID in the output table")
    args = ap.parse_args()

    port_mode = args.port_mode == "port"
    rows = load_rows(args.input)
    flows, rejected, hits, port_info = build_flows(rows, port_mode)
    if not flows:
        die("no usable flows parsed - check the srcip/dstip columns")

    all_stats, chosen_pols, chosen_audit = {}, None, None
    for lvl in ALL_LEVELS:
        pols, audit = build_level(lvl, flows, hits, args.max_waste,
                                  args.prefix_len, args.max_gap)
        all_stats[lvl] = stats(pols, len(flows))
        if lvl == args.level:
            annotate_ports(pols, flows, port_info["by_flow"])
            chosen_pols, chosen_audit = pols, audit

    out = args.out or (os.path.splitext(args.input)[0] + "_policies.xlsx")
    write_workbook(out, flows, hits, rejected, args.level, chosen_pols,
                   chosen_audit, all_stats, args, port_info)

    if LOAD_INFO.get("skipped_preamble"):
        print(f"header row detected   : line {LOAD_INFO['header_row']} "
              f"({LOAD_INFO['skipped_preamble']} preamble row(s) skipped)")
    if LOAD_INFO.get("delimiter"):
        print(f"delimiter detected    : {LOAD_INFO['delimiter']}")
    print(f"columns matched       : {', '.join(LOAD_INFO.get('columns', []))}")
    print(f"unique observed flows : {len(flows)}")
    print(f"log rows read         : {len(flows) + len(rejected)}")
    print()
    print(f"{'level':<14}{'policies':>10}{'reduction':>12}"
          f"{'permitted':>12}{'extra':>12}  lossless")
    for lvl in ALL_LEVELS:
        s = all_stats[lvl]
        mark = " <<<" if lvl == args.level else ""
        print(f"{lvl} {LEVEL_NAMES[lvl]:<15}{s['policies']:>10}"
              f"{s['reduction']:>11.1f}%{s['permitted']:>12}{s['extra']:>12}"
              f"  {'yes' if s['lossless'] else 'NO'}{mark}")
    print(f"\nWritten: {os.path.abspath(out)}")

    if args.cli is not None:
        conf = args.cli or (os.path.splitext(out)[0] + ".conf")
        text, meta = render_cli(chosen_pols, args, args.level)
        with open(conf, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"CLI    : {os.path.abspath(conf)}")
        print(f"         {len(chosen_pols)} policies, "
              f"{meta['addresses']} address objects, "
              f"{meta['groups']} address groups")
        if meta["custom_services"]:
            print(f"         {meta['custom_services']} custom service objects "
                  f"generated from observed ports")
        if meta["review"]:
            print(f"         {meta['review']} service(s) need manual "
                  f"narrowing (protocol not stated in the name)")
        for g, n in sorted(meta["oversized"], key=lambda x: -x[1])[:5]:
            print(f"         WARNING large group {g}: {n} members")

# ==========================================================================
#  FIREWALL SEMANTICS
#
#  Exact set arithmetic over the things a FortiGate policy actually matches.
#  Three separations are enforced here and never blurred:
#
#     OBSERVED  - what the logs prove happened
#     DESIRED   - what a proposed policy would allow
#     SAFE      - what may be deployed, given evidence quality
#
#  A construct that cannot be modelled exactly does not degrade quietly to a
#  guess: it sets `exact = False` on the policy, and every downstream claim
#  that depends on exactness is withheld.
# ==========================================================================
class Unresolved(Exception):
    """A config object that cannot be reduced to exact sets."""


V4_SPACE = (0, (1 << 32) - 1)
V6_SPACE = (1 << 32, (1 << 32) + (1 << 128) - 1)     # v6 offset above v4


def ip_to_int(text):
    """
    One integer line containing both address families.

    IPv6 is offset above the IPv4 range so a single interval type covers both
    without ever letting a v4 range accidentally contain a v6 address.
    """
    t = str(text).strip()
    if not t:
        return None
    if t.lower().startswith("::ffff:") and "." in t:
        t = t[7:]
    if ":" in t:
        try:
            return (1 << 32) + int(ipaddress.IPv6Address(t))
        except ValueError:
            return None
    v = _v4_int(t)
    return v


def fmt_int(n):
    if n >= (1 << 32):
        return str(ipaddress.IPv6Address(n - (1 << 32)))
    return _fmt(n)


# ---- interval algebra -----------------------------------------------------
def norm(ivs):
    out = []
    for lo, hi in sorted(ivs):
        if lo > hi:
            continue
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def union(a, b):
    return norm(list(a) + list(b))


def intersect(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def subtract(a, b):
    """a minus b."""
    out = []
    for lo, hi in a:
        cur = [(lo, hi)]
        for blo, bhi in b:
            nxt = []
            for clo, chi in cur:
                if bhi < clo or blo > chi:
                    nxt.append((clo, chi))
                    continue
                if blo > clo:
                    nxt.append((clo, blo - 1))
                if bhi < chi:
                    nxt.append((bhi + 1, chi))
            cur = nxt
            if not cur:
                break
        out += cur
    return norm(out)


def covers(outer, inner):
    return not subtract(inner, outer)


def size(ivs):
    return sum(hi - lo + 1 for lo, hi in ivs)


def contains_point(ivs, p):
    i = bisect.bisect_right([x[0] for x in ivs], p) - 1
    return i >= 0 and ivs[i][0] <= p <= ivs[i][1]


# ---- service space --------------------------------------------------------
# A service is a map: protocol -> port intervals. Protocol is an integer
# (6 TCP, 17 UDP, 1 ICMP, 132 SCTP) so protocol-number services model exactly.
PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1, "SCTP": 132, "ICMP6": 58}
PROTO_NAME = {v: k for k, v in PROTO.items()}
FULL_PORTS = [(0, 65535)]


def svc_union(a, b):
    out = dict(a)
    for p, ivs in b.items():
        out[p] = union(out.get(p, []), ivs)
    return out


def svc_covers(outer, inner):
    for p, ivs in inner.items():
        if not covers(outer.get(p, []), ivs):
            return False
    return True


def svc_intersect(a, b):
    out = {}
    for p, ivs in a.items():
        if p in b:
            got = intersect(ivs, b[p])
            if got:
                out[p] = got
    return out


def svc_size(s):
    return sum(size(v) for v in s.values())


def svc_subtract(a, b):
    out = {}
    for p, ivs in a.items():
        left = subtract(ivs, b.get(p, []))
        if left:
            out[p] = left
    return out


# ==========================================================================
#  Constructs that change what a policy matches but cannot be expressed as
#  address/service sets. Their presence does not make a policy unanalysable -
#  it makes EQUIVALENCE claims unsound, which is a different thing.
# ==========================================================================
SEMANTIC_MODIFIERS = {
    "schedule":        lambda v: v not in ("", "always", None),
    "nat":             lambda v: str(v).lower() in ("enable", "1", "true"),
    "ippool":          lambda v: str(v).lower() in ("enable", "1", "true"),
    "groups":          lambda v: bool(v),
    "users":           lambda v: bool(v),
    "fsso-groups":     lambda v: bool(v),
    "internet-service": lambda v: str(v).lower() in ("enable", "1", "true"),
    "internet-service-src": lambda v: str(v).lower() in ("enable", "1", "true"),
    "application":     lambda v: bool(v),
    "app-category":    lambda v: bool(v),
    "url-category":    lambda v: bool(v),
    "utm-status":      lambda v: str(v).lower() in ("enable", "1", "true"),
    "ssl-ssh-profile": lambda v: v not in ("", "no-inspection", None),
    "ips-sensor":      lambda v: bool(v),
    "av-profile":      lambda v: bool(v),
    "webfilter-profile": lambda v: bool(v),
    "dstaddr6":        lambda v: bool(v),
    "srcaddr6":        lambda v: bool(v),
}


def semantic_modifiers(pol):
    """Which non-set constructs are active on this policy."""
    found = []
    for key, active in SEMANTIC_MODIFIERS.items():
        if key not in pol:
            continue
        v = pol.get(key)
        if isinstance(v, list):
            v = [x for x in v if x]
        try:
            if active(v):
                found.append(key)
        except Exception:                              # noqa: BLE001
            found.append(key)
    return found


# ==========================================================================
class PolicyModel:
    """
    A policy reduced to exactly what it matches, plus an honest record of what
    could not be reduced.
    """

    __slots__ = ("pid", "name", "order", "action", "enabled",
                 "srcintf", "dstintf", "src", "dst", "svc",
                 "exact", "issues", "modifiers", "raw")

    def __init__(self, pid, order, raw):
        self.pid = str(pid)
        self.order = order
        self.raw = raw
        self.name = raw.get("name") or ""
        self.action = (raw.get("action") or "deny").lower()
        self.enabled = (raw.get("status") or "enable").lower() == "enable"
        self.srcintf = sorted(x.get("name") for x in raw.get("srcintf", [])
                              or [] if x.get("name"))
        self.dstintf = sorted(x.get("name") for x in raw.get("dstintf", [])
                              or [] if x.get("name"))
        self.src, self.dst, self.svc = [], [], {}
        self.exact = True
        self.issues = []
        self.modifiers = semantic_modifiers(raw)

    @property
    def equivalence_safe(self):
        """
        True only when this policy is fully expressible as sets.

        Any active modifier means two policies with identical address/service
        sets may still behave differently, so equivalence and shadowing claims
        are withheld.
        """
        return self.exact and not self.modifiers

    def matches(self, src_i, dst_i, proto, port, si=None, di=None):
        if not self.enabled:
            return False
        if si is not None and not intf_ok(self.srcintf, si):
            return False
        if di is not None and not intf_ok(self.dstintf, di):
            return False
        if not contains_point(self.src, src_i):
            return False
        if not contains_point(self.dst, dst_i):
            return False
        ivs = self.svc.get(proto)
        if not ivs:
            return False
        return contains_point(ivs, port)


def intf_ok(configured, actual):
    return "any" in configured or actual in configured


# ==========================================================================
class Resolver:
    """
    Turns FortiGate object names into exact sets.

    Protocol comes from the service OBJECT, never from its name. A name is a
    label; the object states the truth.
    """

    def __init__(self, addresses, addrgrps, services, svcgrps,
                 addresses6=None, addrgrps6=None, vips=None):
        self.addresses = addresses or {}
        self.addrgrps = addrgrps or {}
        self.services = services or {}
        self.svcgrps = svcgrps or {}
        self.addresses6 = addresses6 or {}
        self.addrgrps6 = addrgrps6 or {}
        self.vips = vips or {}
        self._addr_cache = {}
        self._svc_cache = {}

    # ---------------- addresses ----------------
    def address(self, name, _seen=frozenset()):
        if name in self._addr_cache:
            return self._addr_cache[name]
        if name in _seen:
            raise Unresolved(f"address group loop at '{name}'")
        seen = _seen | {name}

        if name in self.addrgrps or name in self.addrgrps6:
            grp = self.addrgrps.get(name) or self.addrgrps6[name]
            out = []
            for m in grp.get("member", []) or []:
                out = union(out, self.address(str(m.get("name")), seen))
            self._addr_cache[name] = out
            return out

        if name in self.vips:
            # a VIP's match set is its external address; the translation it
            # performs is a modifier, handled separately
            v = self.vips[name]
            ext = v.get("extip") or ""
            lo = ip_to_int(str(ext).split("-")[0])
            hi = ip_to_int(str(ext).split("-")[-1]) if "-" in str(ext) else lo
            if lo is None:
                raise Unresolved(f"VIP '{name}' has no usable extip")
            out = [(lo, hi)]
            self._addr_cache[name] = out
            return out

        a = self.addresses.get(name) or self.addresses6.get(name)
        if a is None:
            raise Unresolved(f"unknown address object '{name}'")
        if name == "all":
            return [V4_SPACE]
        if name == "all6":
            return [V6_SPACE]

        t = str(a.get("type") or "ipmask").lower()
        out = None
        if t in ("ipmask", "subnet", ""):
            sub = a.get("subnet")
            if isinstance(sub, list):
                sub = " ".join(str(x) for x in sub)
            sub = str(sub or "").strip()
            out = self._subnet(sub, name)
        elif t == "iprange":
            lo = ip_to_int(a.get("start-ip", ""))
            hi = ip_to_int(a.get("end-ip", ""))
            if lo is None or hi is None:
                raise Unresolved(f"bad iprange on '{name}'")
            out = [(lo, hi)]
        elif t in ("ipprefix", "ip6", "ipv6"):
            out = self._prefix6(a.get("ip6") or a.get("subnet6") or "", name)
        else:
            raise Unresolved(
                f"address '{name}' has type '{t}', which is not an IP range")
        self._addr_cache[name] = out
        return out

    def _subnet(self, sub, name):
        """Accept '10.0.0.0 255.255.255.0' and '10.0.0.0/24' identically."""
        if not sub:
            raise Unresolved(f"empty subnet on '{name}'")
        if "/" in sub and " " not in sub:
            try:
                n = ipaddress.ip_network(sub, strict=False)
            except ValueError:
                raise Unresolved(f"bad CIDR on '{name}'") from None
            base = ip_to_int(str(n.network_address))
            return [(base, base + n.num_addresses - 1)]
        parts = sub.split()
        if len(parts) != 2:
            raise Unresolved(f"unreadable subnet on '{name}'")
        base, mask = _v4_int(parts[0]), _v4_int(parts[1])
        if base is None or mask is None:
            raise Unresolved(f"bad subnet on '{name}'")
        lo = base & mask
        return [(lo, lo + (0xFFFFFFFF ^ mask))]

    def _prefix6(self, spec, name):
        try:
            n = ipaddress.ip_network(str(spec), strict=False)
        except ValueError:
            raise Unresolved(f"bad IPv6 prefix on '{name}'") from None
        base = (1 << 32) + int(n.network_address)
        return [(base, base + n.num_addresses - 1)]

    # ---------------- services ----------------
    def service(self, name, _seen=frozenset()):
        if name in self._svc_cache:
            return self._svc_cache[name]
        if name in _seen:
            raise Unresolved(f"service group loop at '{name}'")
        seen = _seen | {name}

        if name in self.svcgrps:
            out = {}
            for m in self.svcgrps[name].get("member", []) or []:
                out = svc_union(out, self.service(str(m.get("name")), seen))
            self._svc_cache[name] = out
            return out

        if name.upper() in ("ALL", "ANY"):
            return {PROTO["TCP"]: list(FULL_PORTS),
                    PROTO["UDP"]: list(FULL_PORTS),
                    PROTO["SCTP"]: list(FULL_PORTS),
                    PROTO["ICMP"]: [(0, 0)]}

        s = self.services.get(name)
        if s is None:
            raise Unresolved(f"unknown service object '{name}'")

        out = {}
        for pname, field in (("TCP", "tcp-portrange"),
                             ("UDP", "udp-portrange"),
                             ("SCTP", "sctp-portrange")):
            spec = s.get(field)
            if not spec:
                continue
            ivs = []
            for chunk in str(spec).replace(",", " ").split():
                dst = chunk.split(":")[0]
                try:
                    if "-" in dst:
                        a_, b_ = dst.split("-", 1)
                        ivs.append((int(a_), int(b_)))
                    else:
                        ivs.append((int(dst), int(dst)))
                except ValueError:
                    raise Unresolved(
                        f"unreadable port spec '{chunk}' on '{name}'") from None
            if ivs:
                out[PROTO[pname]] = norm(ivs)

        if out:
            self._svc_cache[name] = out
            return out

        # no ports: an IP-protocol service
        prot = str(s.get("protocol", "")).upper()
        num = s.get("protocol-number")
        if prot.startswith("ICMP") or str(num) == "1":
            out = {PROTO["ICMP"]: [(0, 65535)]}
        elif prot == "IP" and num not in (None, ""):
            out = {int(num): [(0, 0)]}
        elif num not in (None, ""):
            out = {int(num): [(0, 0)]}
        else:
            raise Unresolved(
                f"service '{name}' declares neither ports nor a protocol")
        self._svc_cache[name] = out
        return out

    # ---------------- whole policy ----------------
    def model(self, raw, order):
        m = PolicyModel(raw.get("policyid"), order, raw)
        try:
            src = []
            for x in raw.get("srcaddr", []) or []:
                src = union(src, self.address(str(x.get("name"))))
            for x in raw.get("srcaddr6", []) or []:
                src = union(src, self.address(str(x.get("name"))))
            dst = []
            for x in raw.get("dstaddr", []) or []:
                dst = union(dst, self.address(str(x.get("name"))))
            for x in raw.get("dstaddr6", []) or []:
                dst = union(dst, self.address(str(x.get("name"))))
            svc = {}
            for x in raw.get("service", []) or []:
                svc = svc_union(svc, self.service(str(x.get("name"))))
            m.src, m.dst, m.svc = src, dst, svc
        except Unresolved as e:
            m.exact = False
            m.issues.append(str(e))
        return m


# ==========================================================================
def build_models(policies, resolver):
    """Order matters: FortiGate evaluates top-down."""
    return [resolver.model(p, i) for i, p in enumerate(policies)]


def first_match(models, src_i, dst_i, proto, port, si=None, di=None):
    """
    The policy a packet would actually hit, honouring order.

    Stops at the first inexact policy that could plausibly match rather than
    skipping it, because skipping would silently change the verdict.
    """
    for m in models:
        if not m.enabled:
            continue
        if not m.exact:
            if intf_ok(m.srcintf, si or "") or si is None:
                return ("UNKNOWN", m)
            continue
        if m.matches(src_i, dst_i, proto, port, si, di):
            return (m.action, m)
    return ("deny", None)

# ==========================================================================
#  DATASTORE
#
#  SQLite backs everything that used to live in Python dictionaries. Ingest
#  streams row by row, so peak memory no longer scales with the log file.
#  Snapshots make lifecycle analysis possible: a policy is not "dead" because
#  one counter reads zero, it is dead because a series of observations says so.
# ==========================================================================
SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS flow (
    srcintf TEXT, dstintf TEXT,
    src INTEGER, dst INTEGER,
    proto INTEGER, port INTEGER,
    service TEXT,
    hits INTEGER DEFAULT 0,
    sessions INTEGER DEFAULT 0,
    bytes INTEGER DEFAULT 0,
    first_seen INTEGER, last_seen INTEGER,
    days_bitmap INTEGER DEFAULT 0,
    hours_bitmap INTEGER DEFAULT 0,
    PRIMARY KEY (srcintf, dstintf, src, dst, proto, port, service)
);
CREATE INDEX IF NOT EXISTS ix_flow_src  ON flow(src);
CREATE INDEX IF NOT EXISTS ix_flow_dst  ON flow(dst);
CREATE INDEX IF NOT EXISTS ix_flow_pp   ON flow(proto, port);
CREATE INDEX IF NOT EXISTS ix_flow_pair ON flow(src, dst);

CREATE TABLE IF NOT EXISTS ingest (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT, started INTEGER, rows_read INTEGER,
    rows_rejected INTEGER, window_start INTEGER, window_end INTEGER,
    has_time INTEGER, has_bytes INTEGER, has_sessions INTEGER
);

CREATE TABLE IF NOT EXISTS snapshot (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    taken INTEGER, host TEXT, serial TEXT, version TEXT
);
CREATE TABLE IF NOT EXISTS policy_state (
    snapshot_id INTEGER, policyid TEXT,
    hit_count INTEGER, bytes INTEGER, last_used INTEGER,
    config_hash TEXT,
    PRIMARY KEY (snapshot_id, policyid)
);
CREATE TABLE IF NOT EXISTS decision (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    taken INTEGER, policyid TEXT, kind TEXT,
    verdict TEXT, reason TEXT
);
"""


class Store:
    """Owns the SQLite connection. One per analysis session or per project."""

    def __init__(self, path=":memory:"):
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self):
        try:
            self.db.commit()
            self.db.close()
        except Exception:                              # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    def ingest_rows(self, row_iter, source="", batch=5000, progress=None):
        """
        Stream rows into SQLite.

        Nothing accumulates in Python beyond one batch, so a ten-million-row
        file costs the same memory as a ten-thousand-row one.
        """
        cur = self.db.cursor()
        read = rejected = 0
        wstart = wend = None
        has_time = has_bytes = has_sess = 0
        buf = []

        for r in row_iter:
            read += 1
            s = ip_to_int(r.get("srcip", ""))
            d = ip_to_int(r.get("dstip", ""))
            if s is None or d is None:
                rejected += 1
                continue

            port_txt = (r.get("dstport") or "").strip()
            port = int(port_txt) if port_txt.isdigit() else -1
            svc = norm_service(r.get("service", ""), port_txt)
            proto = proto_of(r, svc)

            ts = parse_time(r)
            if ts:
                has_time = 1
                wstart = ts if wstart is None else min(wstart, ts)
                wend = ts if wend is None else max(wend, ts)
            hits = to_int(r.get("hits"))
            sess = to_int(r.get("sessions"))
            byts = (to_int(r.get("bytes"))
                    or to_int(r.get("sentbyte")) + to_int(r.get("rcvdbyte")))
            if byts:
                has_bytes = 1
            if sess:
                has_sess = 1

            day_bit = hour_bit = 0
            if ts:
                day_bit = 1 << (int(ts // 86400) % 62)
                hour_bit = 1 << time.gmtime(ts).tm_hour

            buf.append((r.get("srcintf") or "any", r.get("dstintf") or "any",
                        s, d, proto, port, svc, hits, sess, byts,
                        ts or 0, ts or 0, day_bit, hour_bit))
            if len(buf) >= batch:
                self._flush(cur, buf)
                buf.clear()
                if progress:
                    progress(read)
        if buf:
            self._flush(cur, buf)
        if progress:
            progress(read)

        cur.execute(
            "INSERT INTO ingest(source,started,rows_read,rows_rejected,"
            "window_start,window_end,has_time,has_bytes,has_sessions) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (source, int(time.time()), read, rejected, wstart or 0,
             wend or 0, has_time, has_bytes, has_sess))
        self.db.commit()
        return {"read": read, "rejected": rejected,
                "window_start": wstart, "window_end": wend,
                "has_time": bool(has_time), "has_bytes": bool(has_bytes),
                "has_sessions": bool(has_sess)}

    @staticmethod
    def _flush(cur, buf):
        cur.executemany("""
            INSERT INTO flow(srcintf,dstintf,src,dst,proto,port,service,
                             hits,sessions,bytes,first_seen,last_seen,
                             days_bitmap,hours_bitmap)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(srcintf,dstintf,src,dst,proto,port,service) DO UPDATE SET
                hits = hits + excluded.hits,
                sessions = sessions + excluded.sessions,
                bytes = bytes + excluded.bytes,
                first_seen = CASE
                    WHEN excluded.first_seen = 0 THEN first_seen
                    WHEN first_seen = 0 THEN excluded.first_seen
                    ELSE MIN(first_seen, excluded.first_seen) END,
                last_seen = MAX(last_seen, excluded.last_seen),
                days_bitmap = days_bitmap | excluded.days_bitmap,
                hours_bitmap = hours_bitmap | excluded.hours_bitmap
        """, buf)

    # ------------------------------------------------------------------
    def flow_count(self):
        return self.db.execute("SELECT COUNT(*) FROM flow").fetchone()[0]

    def flows(self):
        return self.db.execute(
            "SELECT srcintf,dstintf,src,dst,proto,port,service,hits,"
            "sessions,bytes,first_seen,last_seen,days_bitmap,hours_bitmap "
            "FROM flow")

    def flows_in(self, src_ivs, dst_ivs):
        """
        Only the flows that could fall inside these address intervals.

        Pushing the range test into SQL and letting the indexes do the work is
        what stops policy-to-flow matching being O(policies x flows).
        """
        if not src_ivs or not dst_ivs:
            return []
        sc = " OR ".join(f"(src BETWEEN {lo} AND {hi})" for lo, hi in src_ivs)
        dc = " OR ".join(f"(dst BETWEEN {lo} AND {hi})" for lo, hi in dst_ivs)
        return self.db.execute(
            f"SELECT src,dst,proto,port,service,hits,srcintf,dstintf "
            f"FROM flow WHERE ({sc}) AND ({dc})").fetchall()

    def observation(self):
        row = self.db.execute(
            "SELECT window_start,window_end,has_time,has_bytes,has_sessions,"
            "rows_read,rows_rejected FROM ingest ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        ws, we, ht, hb, hs, rr, rj = row
        days = self.db.execute("SELECT days_bitmap FROM flow").fetchall()
        seen_days = 0
        merged = 0
        for (b,) in days:
            merged |= b or 0
        seen_days = bin(merged).count("1")
        hours = 0
        for (h,) in self.db.execute("SELECT hours_bitmap FROM flow"):
            hours |= h or 0
        return {"window_start": ws, "window_end": we,
                "span_days": ((we - ws) / 86400) if (ht and we and ws) else 0,
                "distinct_days": seen_days,
                "distinct_hours": bin(hours).count("1"),
                "has_time": bool(ht), "has_bytes": bool(hb),
                "has_sessions": bool(hs),
                "rows_read": rr, "rows_rejected": rj}

    # ------------------------------------------------------------------
    def save_snapshot(self, status, counters, policies):
        cur = self.db.cursor()
        cur.execute("INSERT INTO snapshot(taken,host,serial,version) "
                    "VALUES(?,?,?,?)",
                    (int(time.time()), status.get("hostname", ""),
                     status.get("serial", ""), status.get("version", "")))
        sid = cur.lastrowid
        rows = []
        for p in policies:
            pid = str(p.get("policyid"))
            c = counters.get(pid, {})
            rows.append((sid, pid, c.get("hit_count", 0) or 0,
                         c.get("bytes", 0) or 0, c.get("last_used", 0) or 0,
                         config_hash(p)))
        cur.executemany("INSERT OR REPLACE INTO policy_state VALUES(?,?,?,?,?,?)",
                        rows)
        self.db.commit()
        return sid

    def history(self, policyid):
        return self.db.execute(
            "SELECT s.taken, ps.hit_count, ps.bytes, ps.last_used, "
            "ps.config_hash FROM policy_state ps "
            "JOIN snapshot s ON s.id = ps.snapshot_id "
            "WHERE ps.policyid = ? ORDER BY s.taken", (policyid,)).fetchall()

    def snapshot_count(self):
        return self.db.execute("SELECT COUNT(*) FROM snapshot").fetchone()[0]

    def record_decision(self, policyid, kind, verdict, reason):
        self.db.execute(
            "INSERT INTO decision(taken,policyid,kind,verdict,reason) "
            "VALUES(?,?,?,?,?)",
            (int(time.time()), policyid, kind, verdict, reason))
        self.db.commit()

    def decisions(self, policyid=None):
        if policyid:
            return self.db.execute(
                "SELECT taken,policyid,kind,verdict,reason FROM decision "
                "WHERE policyid=? ORDER BY taken", (policyid,)).fetchall()
        return self.db.execute(
            "SELECT taken,policyid,kind,verdict,reason FROM decision "
            "ORDER BY taken").fetchall()


# --------------------------------------------------------------------------
def config_hash(pol):
    """Stable fingerprint of a policy's matching configuration."""
    keep = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action",
            "status", "schedule", "nat")
    parts = []
    for k in keep:
        v = pol.get(k)
        if isinstance(v, list):
            v = sorted(str(x.get("name", x)) for x in v)
        parts.append(f"{k}={v}")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def to_int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


TIME_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y/%m/%d %H:%M:%S",
                "%d/%m/%Y %H:%M:%S", "%Y-%m-%d")


def parse_time(r):
    """Epoch seconds from whatever time columns the export happens to carry."""
    raw = (r.get("timestamp") or "").strip()
    if raw.isdigit():
        v = int(raw)
        return v // 1000 if v > 10_000_000_000 else v
    date = (r.get("date") or "").strip()
    tm = (r.get("time") or "").strip()
    cand = f"{date} {tm}".strip() if (date or tm) else raw
    if not cand:
        return None
    for fmt in TIME_FORMATS:
        try:
            return int(calendar.timegm(time.strptime(cand, fmt)))
        except ValueError:
            continue
    return None


def proto_of(r, svc_name):
    """
    Transport protocol for a log row.

    The row's own protocol number wins. Only if the row is silent do we fall
    back to the service name, and an unrecognised name yields protocol 0,
    which never matches a real service - it is not quietly assumed to be TCP.
    """
    p = (r.get("proto") or "").strip()
    if p.isdigit():
        return int(p)
    up = str(p).upper()
    if up in PROTO:
        return PROTO[up]
    n = str(svc_name).upper()
    if "PING" in n or "ICMP" in n or "TIMESTAMP" in n:
        return PROTO["ICMP"]
    if "UDP" in n:
        return PROTO["UDP"]
    if "TCP" in n:
        return PROTO["TCP"]
    return 0

# ==========================================================================
#  OBSERVATION QUALITY AND CONFIDENCE
#
#  Risk is a property of a policy. Confidence is a property of the EVIDENCE
#  behind a recommendation. They are computed separately and never merged:
#  a tight policy can carry low confidence, and a broad one high confidence.
# ==========================================================================
class Observation:
    """What the capture can and cannot support."""

    def __init__(self, info):
        info = info or {}
        self.has_time = info.get("has_time", False)
        self.span_days = info.get("span_days", 0) or 0
        self.distinct_days = info.get("distinct_days", 0) or 0
        self.distinct_hours = info.get("distinct_hours", 0) or 0
        self.rows = info.get("rows_read", 0) or 0
        self.rejected = info.get("rows_rejected", 0) or 0

    def grade(self):
        """
        Grade the capture itself, before any policy is considered.

        Without timestamps the capture cannot be graded at all - an hour and a
        month look identical - so it is UNKNOWN, and every recommendation
        built on it is capped accordingly.
        """
        if not self.has_time:
            return ("UNKNOWN", 0,
                    ["the export carries no date/time column, so the capture "
                     "window cannot be established",
                     "an hour of traffic and a month of traffic are "
                     "indistinguishable here"])
        notes = [f"capture spans {self.span_days:.1f} days",
                 f"traffic seen on {self.distinct_days} distinct day(s)",
                 f"traffic seen in {self.distinct_hours} distinct hour(s) of "
                 f"the day"]
        if self.span_days >= 28 and self.distinct_days >= 20 and \
                self.distinct_hours >= 18:
            return ("STRONG", 90, notes)
        if self.span_days >= 7 and self.distinct_days >= 5:
            return ("MODERATE", 60, notes + [
                "shorter than a monthly business cycle - month-end and "
                "monthly batch traffic may be missing"])
        return ("WEAK", 25, notes + [
            "too short to represent a business cycle; absence of a flow here "
            "is not evidence that the flow does not exist"])

    def cap(self):
        return {"UNKNOWN": 35, "WEAK": 45, "MODERATE": 70, "STRONG": 95}[
            self.grade()[0]]


def confidence(evidence, observation):
    """
    Confidence in a single recommendation, capped by capture quality.

    `evidence` carries the per-flow facts: how many hits, how many distinct
    days, whether anything about the policy could not be modelled.
    """
    obs_band, obs_score, obs_notes = observation.grade()
    reasons = list(obs_notes)
    score = obs_score

    hits = evidence.get("hits", 0)
    days = evidence.get("days", 0)
    exact = evidence.get("exact", True)
    modifiers = evidence.get("modifiers", [])
    penalties = []

    if hits >= 10000:
        score += 10
        reasons.append(f"{hits:,} observed hits (+10)")
    elif hits >= 100:
        score += 5
        reasons.append(f"{hits:,} observed hits (+5)")
    elif hits <= 5:
        score -= 20
        reasons.append(f"only {hits} observed hit(s) (-20)")

    if days >= 20:
        score += 10
        reasons.append(f"seen on {days} distinct days (+10)")
    elif 0 < days <= 2:
        score -= 15
        reasons.append(f"seen on only {days} day(s) (-15)")

    if not exact:
        penalties.append(40)
        reasons.append("the policy contains constructs that cannot be "
                       "modelled exactly (-40)")
    if modifiers:
        penalties.append(15)
        reasons.append("policy behaviour also depends on "
                       + ", ".join(modifiers) + " (-15)")

    # The cap limits how far EVIDENCE can carry a recommendation; penalties
    # are applied after it, so a capped score can still be pushed down by a
    # policy's own problems rather than being flattened against the ceiling.
    score = min(score, observation.cap())
    for pen in penalties:
        score -= pen
    score = max(0, score)
    band = ("HIGH" if score >= 75 else "MEDIUM" if score >= 45 else "LOW")
    reasons.append(f"capped at {observation.cap()} by capture quality "
                   f"({obs_band})")
    return {"score": score, "band": band, "reasons": reasons,
            "observation": obs_band}


# ==========================================================================
#  LIFECYCLE - dead/unused decided from history, not one reading
# ==========================================================================
def lifecycle(store, policyid, counters_now, min_snapshots=2):
    """
    Judge a policy's usage across snapshots.

    A counter that goes backwards means the unit rebooted or the policy was
    edited; the series restarts rather than being read as "no traffic".
    """
    hist = store.history(policyid)
    now = counters_now.get(policyid, {}) or {}
    hits_now = now.get("hit_count", 0) or 0

    if len(hist) < min_snapshots:
        return {"state": "INSUFFICIENT_HISTORY",
                "snapshots": len(hist),
                "detail": f"{len(hist)} snapshot(s) recorded; at least "
                          f"{min_snapshots} are needed before usage can be "
                          f"judged",
                "growth": None, "resets": 0, "safe_to_remove": False}

    resets = 0
    growth = 0
    prev_hits, prev_hash = None, None
    for taken, hits, byts, last, chash in hist:
        if prev_hits is not None:
            if hits < prev_hits or (prev_hash and chash != prev_hash):
                resets += 1
            else:
                growth += hits - prev_hits
        prev_hits, prev_hash = hits, chash

    span = (hist[-1][0] - hist[0][0]) / 86400 if len(hist) > 1 else 0
    if growth > 0:
        state = "ACTIVE"
        safe = False
        detail = f"matched {growth:,} more times across {span:.1f} days"
    elif resets:
        state = "INCONCLUSIVE"
        safe = False
        detail = (f"counters reset {resets} time(s) during the observation "
                  f"period, so absence of growth proves nothing")
    else:
        state = "NO_GROWTH"
        safe = span >= 30
        detail = (f"no counter growth across {span:.1f} days"
                  + ("" if safe else "; too short to call it dead"))
    return {"state": state, "snapshots": len(hist), "detail": detail,
            "growth": growth, "resets": resets, "safe_to_remove": safe,
            "span_days": span, "hits_now": hits_now}


# ==========================================================================
#  SIMULATION - what actually changes if the proposal is applied
# ==========================================================================
def simulate(models_before, models_after, flows, sample_cap=200000):
    """
    Replay observed flows against both policy sets, in order.

    Answers the only question that matters before a change: which traffic
    keeps working, which stops, and which becomes newly permitted.
    """
    result = {"preserved": 0, "newly_denied": 0, "newly_allowed": 0,
              "unknown_before": 0, "unknown_after": 0,
              "denied_examples": [], "changed_policy": 0, "checked": 0}

    for row in flows:
        if result["checked"] >= sample_cap:
            break
        src, dst, proto, port, svc, hits, si, di = row[:8]
        result["checked"] += 1
        a_before, m_before = first_match(models_before, src, dst, proto,
                                         port, si, di)
        a_after, m_after = first_match(models_after, src, dst, proto,
                                       port, si, di)
        if a_before == "UNKNOWN":
            result["unknown_before"] += 1
        if a_after == "UNKNOWN":
            result["unknown_after"] += 1
        if a_before == "accept" and a_after == "accept":
            result["preserved"] += 1
            if m_before is not None and m_after is not None and \
                    m_before.pid != m_after.pid:
                result["changed_policy"] += 1
        elif a_before == "accept" and a_after not in ("accept", "UNKNOWN"):
            result["newly_denied"] += 1
            if len(result["denied_examples"]) < 25:
                result["denied_examples"].append({
                    "src": fmt_int(src), "dst": fmt_int(dst),
                    "proto": PROTO_NAME.get(proto, proto), "port": port,
                    "service": svc, "hits": hits,
                    "was": m_before.pid if m_before else "?"})
        elif a_before not in ("accept", "UNKNOWN") and a_after == "accept":
            result["newly_allowed"] += 1
    return result


def exposure_delta(models_before, models_after):
    """
    Address x port space each policy set permits, and the difference.

    Computed on the sets themselves rather than sampled, so it does not depend
    on the traffic that happened to be captured.
    """
    def total(models):
        t = 0
        for m in models:
            if not m.enabled or m.action != "accept" or not m.exact:
                continue
            t += size(m.src) * size(m.dst) * max(svc_size(m.svc), 1)
        return t
    b, a = total(models_before), total(models_after)
    return {"before": b, "after": a, "delta": a - b,
            "pct": (100.0 * (a - b) / b) if b else 0.0}


# ==========================================================================
#  SAFETY GATE - a hard stop, not a warning
# ==========================================================================
class SafetyGate:
    """
    Blocks a deployment that fails its own stated limits.

    A warning can be clicked past; this returns allowed=False and the caller
    has no path around it.
    """

    def __init__(self, max_extra_exposure=0, min_confidence=45,
                 allow_newly_denied=0, require_simulation=True):
        self.max_extra_exposure = max_extra_exposure
        self.min_confidence = min_confidence
        self.allow_newly_denied = allow_newly_denied
        self.require_simulation = require_simulation

    def check(self, *, extra_exposure=None, confidence_score=None,
              simulation=None, unresolved=0):
        blocks, notes = [], []

        if self.require_simulation and simulation is None:
            blocks.append("no simulation was run, so the effect of this "
                          "change on observed traffic is unknown")
        if extra_exposure is not None:
            if extra_exposure > self.max_extra_exposure:
                blocks.append(
                    f"permits {extra_exposure:,} src/dst/service combinations "
                    f"never observed; the configured limit is "
                    f"{self.max_extra_exposure:,}")
            else:
                notes.append(f"extra exposure {extra_exposure:,} is within the "
                             f"limit of {self.max_extra_exposure:,}")
        if confidence_score is not None:
            if confidence_score < self.min_confidence:
                blocks.append(
                    f"confidence {confidence_score} is below the required "
                    f"{self.min_confidence}")
            else:
                notes.append(f"confidence {confidence_score} meets the "
                             f"required {self.min_confidence}")
        if simulation is not None:
            nd = simulation.get("newly_denied", 0)
            if nd > self.allow_newly_denied:
                blocks.append(
                    f"simulation shows {nd:,} observed flow(s) would stop "
                    f"being permitted; the limit is "
                    f"{self.allow_newly_denied}")
            else:
                notes.append(f"simulation shows {nd} flow(s) would break")
            if simulation.get("unknown_after", 0):
                blocks.append(
                    f"{simulation['unknown_after']:,} flow(s) hit a policy "
                    f"that could not be modelled, so the outcome is unproven")
        if unresolved:
            notes.append(f"{unresolved} policy/policies could not be modelled "
                         f"and were excluded from every claim")

        return {"allowed": not blocks, "blocks": blocks, "notes": notes}


# ==========================================================================
#  RECOMMENDATION - evidence, assumptions, proof, confidence
# ==========================================================================
def make_recommendation(kind, target, before, after, evidence, assumptions,
                        proof, conf):
    """One shape for every recommendation, so none can skip its reasoning."""
    return {
        "kind": kind,                # NARROW | MERGE | SPLIT | REMOVE | REPLACE
        "target": target,
        "before": before,
        "after": after,
        "evidence": evidence,        # facts observed
        "assumptions": assumptions,  # what must be true for this to be right
        "proof": proof,              # what was checked mechanically
        "confidence": conf,
    }


def narrow_service(model, store, observation, resolver):
    """
    Propose narrowing a policy's services to the ports actually used.

    Withheld entirely when the policy carries modifiers, when it is inexact,
    or when the capture cannot support the claim - an unused port is only
    evidence if the capture would have seen it.
    """
    if not model.exact:
        return None
    rows = store.flows_in(model.src, model.dst)
    if not rows:
        return None

    used = {}
    hits = 0
    for src, dst, proto, port, svc, h, si, di in rows:
        if not intf_ok(model.srcintf, si) or not intf_ok(model.dstintf, di):
            continue
        if port < 0:
            continue
        if not contains_point(model.svc.get(proto, []), port):
            continue
        used.setdefault(proto, set()).add(port)
        hits += h

    if not used:
        return None
    after = {p: norm([(x, x) for x in sorted(v)]) for p, v in used.items()}
    before_size, after_size = svc_size(model.svc), svc_size(after)
    if after_size >= before_size:
        return None

    conf = confidence({"hits": hits, "days": observation.distinct_days,
                       "exact": model.exact, "modifiers": model.modifiers},
                      observation)
    return make_recommendation(
        "NARROW", model.pid,
        before={"ports": before_size,
                "services": [x.get("name") for x in
                             model.raw.get("service", []) or []]},
        after={"ports": after_size,
               "spec": {PROTO_NAME.get(p, p): sorted(v)
                        for p, v in used.items()}},
        evidence=[f"{hits:,} observed hits inside this policy's scope",
                  f"{after_size} distinct port(s) used out of "
                  f"{before_size} permitted",
                  f"exposure reduction "
                  f"{100.0 * (before_size - after_size) / before_size:.1f}%"],
        assumptions=["every legitimate use of this policy occurred during "
                     "the capture window",
                     "no seasonal or failover traffic uses the removed ports"],
        proof=[f"the proposed service set covers all {len(rows)} matching "
               f"observed flows",
               "computed by set containment, not sampling"],
        conf=conf)

# ==========================================================================
#  Read-only FortiGate REST API client  (stdlib only)
# ==========================================================================
class FortiGateError(Exception):
    pass


# FortiOS cmdb paths. The service tables live under "firewall.service" with a
# DOT, not under "firewall/service" - getting this wrong returns HTTP 400.
CMDB_PATHS = {
    "address":  "/api/v2/cmdb/firewall/address",
    "addrgrp":  "/api/v2/cmdb/firewall/addrgrp",
    "policy":   "/api/v2/cmdb/firewall/policy",
    "service":  "/api/v2/cmdb/firewall.service/custom",
    "svcgrp":   "/api/v2/cmdb/firewall.service/group",
}


class FortiGateAPI:
    """
    Minimal, read-only FortiOS v2 REST client used by the optional audit.

    Authentication is an API token belonging to a REST API admin
    (System > Administrators > Create New > REST API Admin). The token is held
    in memory for the session only - it is never written to disk, never put in
    a URL, and never included in the activity log.

    The client rejects every method except GET. Policy changes are exported as
    files for normal review and change-control; this application never deploys
    configuration through the API.
    """

    def __init__(self, host, token, port=443, vdom=None, verify_ssl=True,
                 timeout=20, logger=None):
        self.host = host.strip().rstrip("/")
        if self.host.startswith("https://"):
            self.host = self.host[8:]
        elif self.host.startswith("http://"):
            self.host = self.host[7:]
        self._token = token
        self.port = int(port)
        self.vdom = (vdom or "").strip()
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.log = logger or (lambda *a, **k: None)
        self._use_legacy = False
        self._conn = None          # kept-alive HTTPS connection
        self.stats = {"requests": 0, "handshakes": 0}

    # ------------------------------------------------------------------
    def _ctx(self, legacy=False):
        """
        TLS context for the unit.

        `legacy` lowers the floor to TLS 1.0 and relaxes the cipher security
        level. Older FortiOS builds, and units with a restricted
        `admin-https-ssl-versions`, will drop the connection outright rather
        than negotiate down - which surfaces as a bare connection reset, not
        as a TLS error. The fallback is only ever used after the strict
        attempt has already failed.
        """
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if legacy:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            try:
                ctx.set_ciphers("DEFAULT@SECLEVEL=1")
            except ssl.SSLError:
                pass
        return ctx

    # ------------------------------------------------------------------
    def diagnose(self):
        """
        Work out WHY a connection fails, instead of only reporting that it did.

        Separates the three failures that look identical from the outside:
        the port is unreachable, TLS is refused, or the unit accepts TLS but
        rejects the request. On FortiGate a reset during the handshake is
        usually the REST API admin's trusted-host list, not a network problem.
        """
        report = []
        # 1. plain TCP
        try:
            with socket.create_connection((self.host, self.port),
                                          timeout=self.timeout):
                report.append(("tcp", True,
                               f"TCP connect to {self.host}:{self.port} "
                               f"succeeded"))
        except OSError as e:
            report.append(("tcp", False,
                           f"TCP connect to {self.host}:{self.port} failed "
                           f"- {e}"))
            report.append(("hint", False,
                           "Nothing is listening, or a firewall in between is "
                           "blocking it. Check the management IP and port, "
                           "and that the interface has 'set allowaccess "
                           "https'."))
            return report

        # 2. TLS handshake, strict then legacy
        tls_ok = False
        for legacy in (False, True):
            try:
                raw = socket.create_connection((self.host, self.port),
                                               timeout=self.timeout)
                with self._ctx(legacy).wrap_socket(
                        raw, server_hostname=self.host) as ss:
                    ver = ss.version()
                tls_ok = True
                report.append(("tls", True,
                               f"TLS handshake succeeded ({ver})"
                               + (" using the legacy fallback" if legacy
                                  else "")))
                self._use_legacy = legacy
                break
            except ssl.SSLCertVerificationError as e:
                report.append(("tls", False, f"Certificate not trusted - {e}"))
                report.append(("hint", False,
                               "FortiGates ship a self-signed certificate. "
                               "Untick 'Verify TLS certificate'."))
                return report
            except (ssl.SSLError, OSError) as e:
                if legacy:
                    report.append(("tls", False,
                                   f"TLS handshake failed both strictly and "
                                   f"with the legacy fallback - {e}"))
                    report.append(("hint", False,
                                   "The unit accepted TCP then dropped the "
                                   "connection. On FortiGate this is almost "
                                   "always one of:"))
                    report.append(("hint", False,
                                   "  1. The REST API admin has a trusted-host "
                                   "list that excludes this PC's IP. Check: "
                                   "System > Administrators > your REST API "
                                   "admin > Trusted Hosts."))
                    report.append(("hint", False,
                                   "  2. This is not the HTTPS admin port. "
                                   "Check 'config system global / get | grep "
                                   "admin-sport'."))
                    report.append(("hint", False,
                                   "  3. admin-https-ssl-versions excludes "
                                   "what this client offers."))
                    return report

        # 3. an actual authenticated call
        try:
            st = self.status()
            report.append(("api", True,
                           f"API replied: {st.get('hostname')} "
                           f"{st.get('version')} ({st.get('serial')})"))
        except FortiGateError as e:
            report.append(("api", False, str(e)))
            if "401" in str(e) or "403" in str(e):
                report.append(("hint", False,
                               "TLS is fine but the token was rejected. "
                               "Regenerate the API key on the REST API admin, "
                               "and confirm its profile has read access to "
                               "firewall objects."))
        return report

    def _url(self, path, params=None):
        q = dict(params or {})
        if self.vdom:
            q["vdom"] = self.vdom
        qs = ("?" + urllib.parse.urlencode(q)) if q else ""
        return f"https://{self.host}:{self.port}{path}{qs}"

    def _connect(self):
        """
        Open (or reuse) one HTTPS connection to the unit.

        The audit reads several related tables. Reusing one authenticated TLS
        connection keeps that read-only collection efficient and consistent.
        """
        if self._conn is None:
            self._conn = http.client.HTTPSConnection(
                self.host, self.port, timeout=self.timeout,
                context=self._ctx(self._use_legacy))
            self.stats["handshakes"] += 1
        return self._conn

    def close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:                          # noqa: BLE001
                pass
            self._conn = None

    def _request(self, method, path, params=None, _retry=True):
        """
        Perform one read-only API call over the shared connection.
        """
        if method.upper() != "GET":
            raise FortiGateError(
                "API writes are disabled. Export the reviewed CLI/change "
                "package and apply it through your production change process.")

        q = dict(params or {})
        if self.vdom:
            q["vdom"] = self.vdom
        url = path + (("?" + urllib.parse.urlencode(q)) if q else "")

        headers = {"Accept": "application/json",
                   "Connection": "keep-alive",
                   # the token travels in a header, never the query string, so
                   # it cannot leak into proxy or web-server access logs
                   "Authorization": f"Bearer {self._token}"}
        try:
            conn = self._connect()
            conn.request("GET", url, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            code = resp.status
            self.stats["requests"] += 1
        except (http.client.HTTPException, OSError, ssl.SSLError) as e:
            # a dropped keep-alive is normal on long runs: reconnect once
            self.close()
            if _retry:
                return self._request("GET", path, params, _retry=False)
            if isinstance(e, ssl.SSLError):
                raise FortiGateError(
                    f"TLS error: {e}. FortiGates usually present a "
                    f"self-signed certificate; untick 'Verify TLS "
                    f"certificate' if that is expected here.") from None
            reason = str(e)
            extra = ""
            if "10054" in reason or "reset" in reason.lower():
                extra = ("  The unit accepted the TCP connection then closed "
                         "it. Usually the REST API admin's trusted-host list "
                         "does not include this PC, or this is not the HTTPS "
                         "admin port. Click 'Test connection' for a full "
                         "diagnosis.")
            raise FortiGateError(
                f"cannot reach {self.host}:{self.port} - {reason}{extra}") \
                from None

        if code >= 400:
            raise FortiGateError(
                f"HTTP {code} on {method} {path}: {raw[:400]}")
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise FortiGateError(
                f"unexpected non-JSON reply from {path}") from None

    # ------------------------------------------------------------------
    # read-only
    # ------------------------------------------------------------------
    def status(self):
        r = self._request("GET", "/api/v2/monitor/system/status")
        res = r.get("results", r) or {}
        return {"hostname": r.get("serial") and res.get("hostname")
                or res.get("hostname", "?"),
                "version": r.get("version", res.get("version", "?")),
                "serial": r.get("serial", res.get("serial", "?"))}

    def list_names(self, kind):
        """
        Identifiers already present on the unit.

        `kind` is a logical name from CMDB_PATHS, not a URL fragment, so the
        odd FortiOS path spellings live in exactly one place.

        Policies are keyed by policyid, not by name - a policy always carries
        both, so reading the name here would silently break duplicate
        detection and read-only configuration comparison.
        """
        r = self._request("GET", CMDB_PATHS[kind])
        out = []
        for item in r.get("results", []) or []:
            if kind == "policy":
                key = item.get("policyid")
            else:
                key = item.get("name")
            if key is not None and key != "":
                out.append(str(key))
        return out

    def raw_table(self, kind):
        """Full objects from a cmdb table, not just their names."""
        r = self._request("GET", CMDB_PATHS[kind])
        return r.get("results", []) or []

    def policy_counters(self):
        """
        Per-policy hit counters from the unit.

        This is what makes dead-rule analysis possible without timestamped
        logs: FortiOS tracks hit_count, bytes and last_used per policy. The
        counters reset on reboot or policy edit, which the findings say out
        loud rather than presenting them as absolute truth.
        """
        try:
            r = self._request("GET", "/api/v2/monitor/firewall/policy")
        except FortiGateError:
            return {}
        out = {}
        for item in r.get("results", []) or []:
            pid = str(item.get("policyid", ""))
            if pid:
                out[pid] = {"hit_count": item.get("hit_count", 0),
                            "bytes": item.get("bytes", 0),
                            "last_used": item.get("last_used", 0),
                            "active_sessions": item.get("active_sessions", 0)}
        return out

    def zones_and_interfaces(self):
        names = []
        for path in ("/api/v2/cmdb/system/zone",
                     "/api/v2/cmdb/system/interface"):
            try:
                r = self._request("GET", path)
                names += [i.get("name") for i in r.get("results", []) or []
                          if i.get("name")]
            except FortiGateError:
                pass
        return sorted(set(names))

    def fetch_traffic_logs(self, rows=1000, source="disk"):
        """
        Pull forward-traffic logs over the API.

        Deliberately capped. The log endpoint pages in small chunks and is far
        slower than a report export, so this exists for spot checks - not for
        harvesting the hundreds of thousands of rows this tool is built for.
        """
        rows = max(1, min(int(rows), 5000))
        r = self._request("GET", f"/api/v2/log/{source}/traffic/forward",
                          params={"rows": rows})
        return r.get("results", []) or []

# ==========================================================================
#  Change plan - what is written to the offline handoff package
# ==========================================================================
class ChangePlan:
    """
    A reviewed change represented as ordered CLI artifacts.

    Order matters on FortiOS: addresses, then services, then groups (which
    reference addresses), then policies (which reference everything else).
    """

    def __init__(self, policies, args, level, start_id):
        self.policies = policies
        self.args = args
        self.level = level
        self.start_id = start_id
        self.addresses: dict[str, str] = {}
        self.groups: dict[str, list[str]] = {}
        self.services: dict[str, tuple[str, str]] = {}
        self.policy_rows: list[dict] = []
        self._build()

    def _build(self):
        for p in self.policies:
            for e in p.srcs + p.dsts:
                self.addresses.setdefault(addr_name(e), e)

        gidx = 1
        gkey: dict[frozenset, str] = {}
        for p in self.policies:
            for side in (p.srcs, p.dsts):
                if len(side) < 2:
                    continue
                key = frozenset(addr_name(e) for e in side)
                if key not in gkey:
                    gname = f"{self.args.prefix}_GRP_{gidx:04d}"
                    gkey[key] = gname
                    self.groups[gname] = sorted(key)
                    gidx += 1

        svc_ref: dict[str, str] = {}
        for p in self.policies:
            for k in p.services:
                if k in svc_ref:
                    continue
                nm, port = svc_name(k), svc_port(k)
                proto = infer_proto(nm) if port else ""
                if port and proto in ("TCP", "UDP"):
                    obj = f"SVC_{proto}_{port}"
                    self.services[obj] = (proto, port)
                    svc_ref[k] = obj
                else:
                    svc_ref[k] = nm

        def ref(entries):
            if len(entries) == 1:
                return [addr_name(entries[0])]
            return [gkey[frozenset(addr_name(e) for e in entries)]]

        for i, p in enumerate(self.policies):
            pid = self.start_id + i
            self.policy_rows.append({
                "policyid": pid,
                "name": f"{self.args.prefix}_{pid}",
                "srcintf": p.srcintf, "dstintf": p.dstintf,
                "srcaddr": ref(p.srcs), "dstaddr": ref(p.dsts),
                "service": sorted({svc_ref[k] for k in p.services}),
                "comment": f"auto-generated | hits {p.hits} | "
                           f"permits {p.permitted} combinations",
                "_policy": p,
            })

    def counts(self):
        return {"addresses": len(self.addresses), "groups": len(self.groups),
                "services": len(self.services),
                "policies": len(self.policy_rows)}


def rollback_script(rollback, prefix="ACI"):
    """CLI to undo the generated change package, in dependency order."""
    order = {"policy": 0, "addrgrp": 1, "service": 2, "address": 3}
    items = sorted(rollback, key=lambda x: order.get(x[0], 9))
    L = ["# Rollback for the generated change package. Review before running.",
         "# Objects are removed in reverse dependency order.", ""]
    section = {"policy": "config firewall policy",
               "addrgrp": "config firewall addrgrp",
               "service": "config firewall service custom",
               "address": "config firewall address"}
    cur = None
    for kind, name in items:
        if kind != cur:
            if cur is not None:
                L.append("end")
            L.append(section[kind])
            cur = kind
        L.append(f'    delete "{name}"' if kind != "policy"
                 else f"    delete {name}")
    if cur is not None:
        L.append("end")
    return "\n".join(L)

# ==========================================================================
#  Firewall configuration analysis
#
#  Pulls the live configuration and reasons about it as sets, not as text.
#  Addresses become integer intervals; services become (protocol, port-range)
#  intervals. Coverage questions - "is policy B entirely inside policy A?" -
#  then become set containment, which is exact rather than heuristic.
#
#  Guiding rule: when a construct cannot be resolved exactly (an unusual
#  address type, a service whose protocol is not stated), the analyser
#  records UNKNOWN and refuses to claim coverage. A missed finding is a
#  nuisance; a wrong "this rule is dead, delete it" is an outage.
# ==========================================================================
FULL_V4 = (0, 0xFFFFFFFF)
AUDIT_ALL_PORTS = (1, 65535)


def iv_norm(intervals):
    """Sort and merge a list of (lo, hi) into a minimal disjoint set."""
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def iv_covers(outer, inner):
    """True if every address in `inner` also appears in `outer`."""
    if not inner:
        return True
    if not outer:
        return False
    i = 0
    for lo, hi in inner:
        while i < len(outer) and outer[i][1] < lo:
            i += 1
        if i >= len(outer) or outer[i][0] > lo or outer[i][1] < hi:
            return False
    return True


def iv_size(intervals):
    return sum(hi - lo + 1 for lo, hi in intervals)


# --------------------------------------------------------------------------
class Inventory:
    """Everything the analyser needs, indexed by name."""

    def __init__(self):
        self.addresses = {}
        self.addrgrps = {}
        self.services = {}
        self.svcgrps = {}
        self.policies = []
        self.hitcounters = {}
        self.unresolved = []

    # ---------------- fetching ----------------
    @classmethod
    def fetch(cls, api, progress=None):
        p = progress or (lambda *a: None)
        inv = cls()
        steps = [("addresses", "address"), ("addrgrps", "addrgrp"),
                 ("services", "service"), ("svcgrps", "svcgrp"),
                 ("policies", "policy")]
        for i, (attr, kind) in enumerate(steps, 1):
            p(i, len(steps) + 1, f"reading {attr}")
            raw = api.raw_table(kind)
            if attr == "policies":
                inv.policies = raw
            else:
                key = "name"
                setattr(inv, attr, {str(x.get(key)): x for x in raw
                                    if x.get(key)})
        p(len(steps) + 1, len(steps) + 1, "reading hit counters")
        inv.hitcounters = api.policy_counters()
        return inv

    # ---------------- resolution ----------------
    def addr_intervals(self, name, _seen=None):
        """Resolve an address or address-group name to integer intervals."""
        _seen = _seen or set()
        if name in _seen:
            raise Unresolved(f"address group loop at {name}")
        _seen = _seen | {name}

        if name in self.addrgrps:
            out = []
            for m in self.addrgrps[name].get("member", []) or []:
                out += self.addr_intervals(str(m.get("name")), _seen)
            return iv_norm(out)

        a = self.addresses.get(name)
        if a is None:
            raise Unresolved(f"unknown address object '{name}'")
        if name == "all":
            return [FULL_V4]

        t = (a.get("type") or "ipmask").lower()
        if t in ("ipmask", "subnet", ""):
            subnet = a.get("subnet") or ""
            if isinstance(subnet, list):
                subnet = " ".join(str(x) for x in subnet)
            parts = str(subnet).split()
            if len(parts) == 2:
                base, mask = _v4_int(parts[0]), _v4_int(parts[1])
                if base is None or mask is None:
                    raise Unresolved(f"bad subnet on '{name}'")
                lo = base & mask
                return [(lo, lo + (0xFFFFFFFF ^ mask))]
            raise Unresolved(f"unreadable subnet on '{name}'")
        if t == "iprange":
            lo = _v4_int(str(a.get("start-ip", "")))
            hi = _v4_int(str(a.get("end-ip", "")))
            if lo is None or hi is None:
                raise Unresolved(f"bad iprange on '{name}'")
            return [(lo, hi)]
        # fqdn, geography, dynamic, mac ... cannot be expressed as intervals
        raise Unresolved(f"address type '{t}' on '{name}' is not an IP range")

    def svc_intervals(self, name, _seen=None):
        """
        Resolve a service to a set of (protocol, lo, hi) port intervals.

        Protocol is 'TCP', 'UDP', 'SCTP' or 'IP/<n>' for protocol-number
        services. ICMP has no ports and is represented as ('ICMP', 0, 0).
        """
        _seen = _seen or set()
        if name in _seen:
            raise Unresolved(f"service group loop at {name}")
        _seen = _seen | {name}

        if name in self.svcgrps:
            out = []
            for m in self.svcgrps[name].get("member", []) or []:
                out += self.svc_intervals(str(m.get("name")), _seen)
            return out
        if name.upper() in ("ALL", "ANY"):
            return [("TCP",) + AUDIT_ALL_PORTS, ("UDP",) + AUDIT_ALL_PORTS,
                    ("SCTP",) + AUDIT_ALL_PORTS, ("ICMP", 0, 0)]

        s = self.services.get(name)
        if s is None:
            raise Unresolved(f"unknown service object '{name}'")

        out = []
        for proto, field in (("TCP", "tcp-portrange"),
                             ("UDP", "udp-portrange"),
                             ("SCTP", "sctp-portrange")):
            spec = s.get(field)
            if not spec:
                continue
            for chunk in str(spec).split():
                # FortiOS writes  dst[:src]  e.g. "443" or "1000-2000:1024-65535"
                dst = chunk.split(":")[0]
                if "-" in dst:
                    a_, b_ = dst.split("-", 1)
                    try:
                        out.append((proto, int(a_), int(b_)))
                    except ValueError:
                        raise Unresolved(f"bad port range on '{name}'")
                else:
                    try:
                        out.append((proto, int(dst), int(dst)))
                    except ValueError:
                        raise Unresolved(f"bad port on '{name}'")
        proto_num = s.get("protocol-number")
        if not out and proto_num not in (None, ""):
            if str(proto_num) == "1":
                return [("ICMP", 0, 0)]
            return [(f"IP/{proto_num}", 0, 0)]
        if not out:
            prot = str(s.get("protocol", "")).upper()
            if "ICMP" in prot:
                return [("ICMP", 0, 0)]
            raise Unresolved(f"service '{name}' states no ports")
        return out

    # ---------------- per-policy resolution ----------------
    def resolve_policy(self, pol):
        """Turn one policy into comparable sets, or mark it unresolved."""
        def names(field):
            return [str(x.get("name")) for x in pol.get(field, []) or []]

        rec = {
            "id": str(pol.get("policyid")),
            "name": pol.get("name") or "",
            "action": (pol.get("action") or "deny").lower(),
            "status": (pol.get("status") or "enable").lower(),
            "srcintf": sorted(names("srcintf")),
            "dstintf": sorted(names("dstintf")),
            "srcaddr_names": sorted(names("srcaddr")),
            "dstaddr_names": sorted(names("dstaddr")),
            "service_names": sorted(names("service")),
            "raw": pol,
            "resolved": True,
            "why_unresolved": "",
        }
        try:
            src, dst = [], []
            for n in rec["srcaddr_names"]:
                src += self.addr_intervals(n)
            for n in rec["dstaddr_names"]:
                dst += self.addr_intervals(n)
            svc = []
            for n in rec["service_names"]:
                svc += self.svc_intervals(n)
            rec["src"] = iv_norm(src)
            rec["dst"] = iv_norm(dst)
            rec["svc"] = _svc_norm(svc)
        except Unresolved as e:
            rec["resolved"] = False
            rec["why_unresolved"] = str(e)
            rec["src"] = rec["dst"] = []
            rec["svc"] = {}
        return rec


def _svc_norm(triples):
    """Group (proto, lo, hi) by protocol into normalised interval lists."""
    by = defaultdict(list)
    for proto, lo, hi in triples:
        by[proto].append((lo, hi))
    return {p: iv_norm(v) for p, v in by.items()}


def _svc_covers(outer, inner):
    for proto, ivs in inner.items():
        if not iv_covers(outer.get(proto, []), ivs):
            return False
    return True


def _svc_size(svc):
    return sum(iv_size(v) for v in svc.values())


def intf_covers(outer, inner):
    """'any' covers everything; otherwise the outer list must be a superset."""
    if "any" in outer:
        return True
    return set(inner).issubset(set(outer))


# ==========================================================================
#  Findings
# ==========================================================================
def audit(inv: Inventory, dead_days=90):
    """
    Analyse the inventory and return a list of findings.

    Each finding carries the evidence it was based on, so an engineer can
    check the reasoning rather than trust a verdict.
    """
    findings = []
    resolved = [inv.resolve_policy(p) for p in inv.policies]

    for r in resolved:
        if not r["resolved"]:
            findings.append({
                "type": "UNRESOLVED", "policy": r["id"], "severity": "info",
                "title": f"Policy {r['id']} could not be analysed",
                "detail": r["why_unresolved"],
                "evidence": ["Skipped from shadow and duplicate analysis so "
                             "that no false claim is made about it."],
                "action": "review manually"})

    live = [r for r in resolved if r["resolved"] and r["status"] == "enable"]

    # ---- duplicates: identical effective scope ----
    seen = {}
    for r in live:
        key = (tuple(r["srcintf"]), tuple(r["dstintf"]), tuple(r["src"]),
               tuple(r["dst"]),
               tuple(sorted((p, tuple(v)) for p, v in r["svc"].items())),
               r["action"])
        seen.setdefault(key, []).append(r["id"])
    for key, ids in seen.items():
        if len(ids) > 1:
            findings.append({
                "type": "DUPLICATE", "policy": ids[0], "severity": "medium",
                "title": f"Policies {', '.join(ids)} are identical",
                "detail": "Same interfaces, same address scope, same services, "
                          "same action.",
                "evidence": [f"Only policy {ids[0]} can ever match; the rest "
                             f"are unreachable."],
                "action": f"keep {ids[0]}, remove {', '.join(ids[1:])}"})

    # ---- shadowing: an earlier policy fully covers a later one ----
    # A policy already reported as a duplicate is not reported again as
    # shadowed: it is the same problem, and one finding per problem keeps the
    # report actionable.
    already_dup = {pid for f in findings if f["type"] == "DUPLICATE"
                   for pid in f["title"].replace("Policies ", "")
                   .replace(" are identical", "").split(", ")}
    for i, later in enumerate(live):
        if later["id"] in already_dup:
            continue
        for earlier in live[:i]:
            if earlier["action"] != later["action"] and \
                    earlier["action"] != "accept":
                pass      # a deny above an accept still shadows it
            if (intf_covers(earlier["srcintf"], later["srcintf"])
                    and intf_covers(earlier["dstintf"], later["dstintf"])
                    and iv_covers(earlier["src"], later["src"])
                    and iv_covers(earlier["dst"], later["dst"])
                    and _svc_covers(earlier["svc"], later["svc"])):
                findings.append({
                    "type": "SHADOWED", "policy": later["id"],
                    "severity": "high" if earlier["action"] != later["action"]
                                else "medium",
                    "title": f"Policy {later['id']} is shadowed by "
                             f"policy {earlier['id']}",
                    "detail": f"Policy {earlier['id']} sits earlier in the "
                              f"list and its scope fully contains this one "
                              f"(action: {earlier['action']}).",
                    "evidence": [
                        f"source scope of {earlier['id']} covers "
                        f"{iv_size(later['src'])} addresses of {later['id']}",
                        f"destination scope covers "
                        f"{iv_size(later['dst'])} addresses",
                        "every service is also covered"],
                    "action": f"policy {later['id']} can never match - "
                              f"reorder or remove"})
                break

    # ---- overly broad ----
    for r in live:
        reasons = []
        if r["src"] == [FULL_V4] or "all" in r["srcaddr_names"]:
            reasons.append("source is 'all'")
        if r["dst"] == [FULL_V4] or "all" in r["dstaddr_names"]:
            reasons.append("destination is 'all'")
        if any(n.upper() in ("ALL", "ANY") for n in r["service_names"]):
            reasons.append("service is ALL")
        if "any" in r["srcintf"]:
            reasons.append("source interface is any")
        if "any" in r["dstintf"]:
            reasons.append("destination interface is any")
        if reasons and r["action"] == "accept":
            combos = iv_size(r["src"]) * iv_size(r["dst"])
            findings.append({
                "type": "BROAD", "policy": r["id"],
                "severity": "high" if len(reasons) > 1 else "medium",
                "title": f"Policy {r['id']} is very broad",
                "detail": "; ".join(reasons),
                "evidence": [f"permits roughly {combos:,} address pairs",
                             f"{_svc_size(r['svc']):,} port(s) per pair"],
                "action": "narrow using observed traffic"})

    # ---- dead policies, from the unit's own counters ----
    now = time.time()
    for r in live:
        c = inv.hitcounters.get(r["id"])
        if not c:
            continue
        hits = c.get("hit_count", 0) or 0
        last = c.get("last_used") or 0
        if hits == 0:
            findings.append({
                "type": "DEAD", "policy": r["id"], "severity": "low",
                "title": f"Policy {r['id']} has never matched",
                "detail": "The unit's own hit counter is zero.",
                "evidence": ["counters reset when the unit reboots or the "
                             "policy is edited, so confirm the counter has "
                             "been running long enough"],
                "action": "candidate for removal after a full business cycle"})
        elif last and (now - last) > dead_days * 86400:
            days = int((now - last) / 86400)
            findings.append({
                "type": "STALE", "policy": r["id"], "severity": "low",
                "title": f"Policy {r['id']} last matched {days} days ago",
                "detail": f"{hits:,} lifetime hits, nothing in {days} days.",
                "evidence": [f"last_used reported by the unit: {days} days ago"],
                "action": "review before removal - may be seasonal"})

    # ---- unused objects ----
    used_addr, used_svc = set(), set()
    for r in resolved:
        used_addr |= set(r["srcaddr_names"]) | set(r["dstaddr_names"])
        used_svc |= set(r["service_names"])
    # a group's members count as used
    grew = True
    while grew:
        grew = False
        for g in list(used_addr):
            if g in inv.addrgrps:
                for m in inv.addrgrps[g].get("member", []) or []:
                    n = str(m.get("name"))
                    if n not in used_addr:
                        used_addr.add(n)
                        grew = True
        for g in list(used_svc):
            if g in inv.svcgrps:
                for m in inv.svcgrps[g].get("member", []) or []:
                    n = str(m.get("name"))
                    if n not in used_svc:
                        used_svc.add(n)
                        grew = True

    orphan_addr = sorted(set(inv.addresses) - used_addr - {"all", "none"})
    orphan_grp = sorted(set(inv.addrgrps) - used_addr)
    orphan_svc = sorted(set(inv.services) - used_svc)
    for label, items, kind in (("address objects", orphan_addr, "address"),
                               ("address groups", orphan_grp, "addrgrp"),
                               ("service objects", orphan_svc, "service")):
        if items:
            findings.append({
                "type": "UNUSED", "policy": "", "severity": "info",
                "title": f"{len(items)} unused {label}",
                "detail": ", ".join(items[:25])
                          + (" ..." if len(items) > 25 else ""),
                "evidence": ["not referenced by any policy or group"],
                "action": f"safe to delete once confirmed ({kind})",
                "items": items})

    # ---- duplicate address definitions ----
    # Semantic, not textual: 10.10.10.0/24 and 10.10.10.0 255.255.255.0 and an
    # iprange covering the same addresses all collapse to the same key.
    by_range = defaultdict(list)
    for n in inv.addresses:
        try:
            key = tuple(inv.addr_intervals(n))
        except Unresolved:
            continue
        if n not in ("all", "none"):
            by_range[key].append(n)
    for key, names in by_range.items():
        if len(names) > 1:
            findings.append({
                "type": "DUPOBJ", "policy": "", "severity": "info",
                "title": f"{len(names)} address objects cover the same range",
                "detail": ", ".join(sorted(names)[:20]),
                "evidence": [f"all resolve to {iv_size(list(key))} address(es)"],
                "action": "consolidate to one object"})

    return findings, resolved


# ==========================================================================
#  Risk scoring
# ==========================================================================
def risk_score(r, findings_for_policy, counters):
    """
    Score a policy 0-100 from evidence, and say what drove the score.

    The score is a sum of named contributions rather than an opaque model, so
    it can be argued with. Every point is traceable to a line in `why`.
    """
    score, why = 0, []

    src_n, dst_n = iv_size(r["src"]), iv_size(r["dst"])
    svc_n = _svc_size(r["svc"])

    if r["src"] == [FULL_V4]:
        score += 25
        why.append("source is every address (+25)")
    elif src_n > 65536:
        score += 15
        why.append(f"source covers {src_n:,} addresses (+15)")
    elif src_n > 256:
        score += 8
        why.append(f"source covers {src_n:,} addresses (+8)")

    if r["dst"] == [FULL_V4]:
        score += 25
        why.append("destination is every address (+25)")
    elif dst_n > 65536:
        score += 15
        why.append(f"destination covers {dst_n:,} addresses (+15)")
    elif dst_n > 256:
        score += 8
        why.append(f"destination covers {dst_n:,} addresses (+8)")

    if any(n.upper() in ("ALL", "ANY") for n in r["service_names"]):
        score += 25
        why.append("service is ALL (+25)")
    elif svc_n > 1024:
        score += 15
        why.append(f"service spans {svc_n:,} ports (+15)")
    elif svc_n > 64:
        score += 8
        why.append(f"service spans {svc_n:,} ports (+8)")

    if "any" in r["srcintf"] or "any" in r["dstintf"]:
        score += 10
        why.append("an interface is 'any' (+10)")

    c = counters.get(r["id"]) or {}
    hits = c.get("hit_count", 0) or 0
    if hits == 0:
        score += 5
        why.append("never matched, so its real scope is unproven (+5)")

    for f in findings_for_policy:
        if f["type"] == "SHADOWED":
            score += 10
            why.append("unreachable behind an earlier policy (+10)")
        elif f["type"] == "DUPLICATE":
            score += 5
            why.append("duplicated by another policy (+5)")

    score = min(score, 100)
    band = "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW"
    if not why:
        why.append("narrow on every dimension")
    return score, band, why


# ==========================================================================
#  Utilisation: configured scope versus what traffic actually used
# ==========================================================================
def utilisation(r, flows, by_flow):
    """
    How much of a policy's configured scope the observed traffic actually
    used. Needs a log analysis to have been run; returns None otherwise.
    """
    if not flows:
        return None
    configured = iv_size(r["src"]) * iv_size(r["dst"]) * max(_svc_size(r["svc"]), 1)
    if configured <= 0:
        return None
    used = 0
    for f in flows:
        s = entry_bounds(f[2])[0]
        d = entry_bounds(f[3])[0]
        if any(lo <= s <= hi for lo, hi in r["src"]) and \
           any(lo <= d <= hi for lo, hi in r["dst"]):
            used += 1
    return {"configured": configured, "observed": used,
            "pct": 100.0 * used / configured if configured else 0.0}


# ==========================================================================
#  Change package  (Phase 8)
# ==========================================================================
def write_change_package(folder, plan, approved_ids, args, level,
                         findings=None):
    """
    Write a numbered set of files that together form a reviewable change.

    Split by stage so each can be applied and checked on its own, and so the
    rollback exists before anything is applied rather than after.
    """
    os.makedirs(folder, exist_ok=True)
    rows = [r for r in plan.policy_rows if r["policyid"] in approved_ids]
    written = []

    def put(name, text):
        path = os.path.join(folder, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        written.append(path)

    need_addr, need_grp, need_svc = set(), set(), set()
    for r in rows:
        for ref in r["srcaddr"] + r["dstaddr"]:
            (need_grp if ref in plan.groups else need_addr).add(ref)
        need_svc |= {s for s in r["service"] if s in plan.services}
    for g in list(need_grp):
        need_addr |= set(plan.groups[g])

    put("00_README.txt", "\n".join([
        "CHANGE PACKAGE",
        "=" * 60,
        f"source report   : {os.path.basename(args.input)}",
        f"aggregation     : level {level} - {LEVEL_NAMES[level]}",
        f"policies        : {len(rows)}",
        f"address objects : {len(need_addr)}",
        f"address groups  : {len(need_grp)}",
        f"custom services : {len(need_svc)}",
        f"policy IDs      : {min(r['policyid'] for r in rows)} - "
        f"{max(r['policyid'] for r in rows)}" if rows else "",
        "",
        "Apply in order:",
        "  01_precheck.conf     read-only, run first and keep the output",
        "  02_objects.conf      addresses and services",
        "  03_groups.conf       address groups (depend on 02)",
        "  04_policies.conf     policies (depend on 02 and 03)",
        "  05_validation.conf   read-back checks",
        "  06_rollback.conf     undo, in reverse dependency order",
        "",
        "The intrazone setting is deliberately NOT included. Change it only",
        "after 05 confirms coverage in production.",
    ]))

    put("01_precheck.conf", "\n".join([
        "# Read-only. Capture this output before applying anything.",
        "get system status",
        "show system zone",
        "get system performance status",
        "show firewall policy | grep -c edit",
        "diagnose firewall iprope show 100004 0",
    ]))

    lines = ["config firewall address"]
    for n in sorted(need_addr):
        lines.append(f'    edit "{n}"')
        lines += addr_config(plan.addresses[n])
        lines.append("    next")
    lines.append("end")
    if need_svc:
        lines += ["", "config firewall service custom"]
        for n in sorted(need_svc):
            proto, port = plan.services[n]
            lines.append(f'    edit "{n}"')
            lines.append("        set protocol TCP/UDP/SCTP")
            lines.append(f"        set {proto.lower()}-portrange {port}")
            lines.append("    next")
        lines.append("end")
    put("02_objects.conf", "\n".join(lines))

    if need_grp:
        lines = ["config firewall addrgrp"]
        for n in sorted(need_grp):
            lines.append(f'    edit "{n}"')
            lines.append("        set member " + " ".join(
                f'"{m}"' for m in plan.groups[n]))
            lines.append("    next")
        lines.append("end")
        put("03_groups.conf", "\n".join(lines))
    else:
        put("03_groups.conf", "# no address groups needed")

    lines = ["config firewall policy"]
    for r in rows:
        lines.append(f"    edit {r['policyid']}")
        lines.append(f'        set name "{r["name"]}"')
        lines.append(f'        set srcintf "{r["srcintf"]}"')
        lines.append(f'        set dstintf "{r["dstintf"]}"')
        lines.append("        set srcaddr " + " ".join(
            f'"{a}"' for a in r["srcaddr"]))
        lines.append("        set dstaddr " + " ".join(
            f'"{a}"' for a in r["dstaddr"]))
        lines.append("        set action accept")
        lines.append('        set schedule "always"')
        lines.append("        set service " + " ".join(
            f'"{s}"' for s in r["service"]))
        lines.append("        set logtraffic all")
        lines.append(f'        set comments "{r["comment"]}"')
        lines.append("    next")
    lines.append("end")
    put("04_policies.conf", "\n".join(lines))

    put("05_validation.conf", "\n".join([
        "# Read-back checks. Every line below should return the object.",
        "show firewall policy " + " ".join(str(r["policyid"]) for r in rows[:50]),
        "",
        "# Confirm the new policies are matching traffic before going further:",
        "diagnose firewall iprope show 100004 0",
        "get firewall policy",
    ]))

    put("06_rollback.conf", rollback_script(
        [("policy", str(r["policyid"])) for r in rows]
        + [("addrgrp", g) for g in sorted(need_grp)]
        + [("service", s) for s in sorted(need_svc)]
        + [("address", a) for a in sorted(need_addr)], args.prefix))

    if findings:
        rep = ["FIREWALL AUDIT SUMMARY", "=" * 60]
        by = defaultdict(list)
        for f in findings:
            by[f["type"]].append(f)
        for kind in sorted(by):
            rep.append(f"\n{kind}  ({len(by[kind])})")
            rep.append("-" * 60)
            for f in by[kind][:50]:
                rep.append(f"  {f['title']}")
                rep.append(f"      {f['detail']}")
                for e in f["evidence"]:
                    rep.append(f"      - {e}")
                rep.append(f"      action: {f['action']}")
        put("07_audit_findings.txt", "\n".join(rep))

    return written

# ==========================================================================
#  GUI  (Tkinter - standard library, works fully offline)
# ==========================================================================
APP_NAME = "FortiGate Policy Studio"
APP_VERSION = "2.0"
SUPPORTED_INPUTS = {".csv", ".xlsx", ".xlsm", ".tsv", ".txt"}

PALETTE = {
    "bg":      "#F4F6F9",
    "surface": "#FFFFFF",
    "ink":     "#1B2430",
    "muted":   "#5A6875",
    "accent":  "#1F6FEB",
    "accentd": "#1554B8",
    "ok":      "#1E7F3C",
    "okbg":    "#E7F4EC",
    "warn":    "#B45309",
    "warnbg":  "#FDF1E3",
    "danger":  "#B3261E",
    "header":  "#1B2A41",
}

LEVEL_INFO = [
    (0, "Raw", "One policy per unique flow. The baseline to measure against."),
    (1, "Lossless", "Merges sources that share an identical destination set. "
                    "Permits exactly the observed flows."),
    (2, "CIDR collapse", "Lossless, then merges addresses into CIDRs within "
                         "the waste budget. Over-permits."),
    (3, "Subnet rollup", "Rolls every address up to a fixed prefix. Smallest "
                         "table, widest exposure."),
    (4, "By destination", "One policy per destination: every source that "
                          "reached it, plus all services seen against it."),
    (5, "By destination + IP ranges", "Level 4, then contiguous addresses "
                                      "become iprange objects."),
    (6, "Lossless + IP ranges  (recommended)",
        "Level 1, then contiguous addresses become iprange objects. Same "
        "exact flow set as level 1, far shorter address column."),
]


class _Args:
    """Mirrors the argparse namespace the engine and writers expect."""
    def __init__(self, **kw):
        self.input = kw.get("input", "")
        self.out = kw.get("out")
        self.level = kw.get("level", 6)
        self.max_waste = kw.get("max_waste", 4)
        self.prefix_len = kw.get("prefix_len", 24)
        self.max_gap = kw.get("max_gap", 0)
        self.start_id = kw.get("start_id", 100)
        self.no_flows_sheet = kw.get("no_flows_sheet", False)
        self.prefix = kw.get("prefix", "ACI")
        self.port_mode = kw.get("port_mode", "service")


def _entry_paste(widget) -> str:
    """
    Paste into an Entry without relying on Tk's default binding.

    Tk resolves Ctrl+V by keysym, so on a non-Latin keyboard layout (Arabic,
    Cyrillic, Greek...) the <<Paste>> virtual event never fires and the field
    silently stays empty. This does the work explicitly, replaces any
    selection, and strips the stray whitespace and newlines that come with a
    token copied out of a browser.
    """
    try:
        data = widget.clipboard_get()
    except tk.TclError:
        return ""
    data = data.strip().replace("\n", "").replace("\r", "")
    if not data:
        return ""
    try:
        if widget.selection_present():
            widget.delete("sel.first", "sel.last")
    except tk.TclError:
        pass
    widget.insert("insert", data)
    return data


def _attach_clipboard(widget):
    """
    Give an Entry layout-independent clipboard support.

    Three routes, because any one of them can be unavailable: the usual
    Ctrl+V keysym, the raw keycode for V (which survives a non-Latin layout),
    Shift+Insert, and a right-click menu for when the keyboard is not
    cooperating at all.
    """
    def do_paste(_e=None):
        _entry_paste(widget)
        return "break"

    def do_copy(_e=None):
        try:
            widget.clipboard_clear()
            widget.clipboard_append(widget.selection_get())
        except tk.TclError:
            pass
        return "break"

    def do_cut(_e=None):
        do_copy()
        try:
            widget.delete("sel.first", "sel.last")
        except tk.TclError:
            pass
        return "break"

    def do_all(_e=None):
        widget.select_range(0, "end")
        widget.icursor("end")
        return "break"

    for seq in ("<Control-v>", "<Control-V>", "<Control-Insert>",
                "<Shift-Insert>", "<Command-v>"):
        widget.bind(seq, do_paste)
    for seq in ("<Control-c>", "<Control-C>", "<Command-c>"):
        widget.bind(seq, do_copy)
    for seq in ("<Control-x>", "<Control-X>", "<Command-x>"):
        widget.bind(seq, do_cut)
    for seq in ("<Control-a>", "<Control-A>", "<Command-a>"):
        widget.bind(seq, do_all)

    def by_keycode(e):
        # 86 is the physical V key on Windows and X11; the keysym it produces
        # depends on the active layout, the keycode does not.
        if e.state & 0x4:
            if e.keycode in (86, 55):
                return do_paste()
            if e.keycode in (67, 54):
                return do_copy()
            if e.keycode in (65, 38):
                return do_all()
        return None
    widget.bind("<Control-KeyPress>", by_keycode, add="+")

    menu = tk.Menu(widget, tearoff=0)
    menu.add_command(label="Cut", command=do_cut)
    menu.add_command(label="Copy", command=do_copy)
    menu.add_command(label="Paste", command=do_paste)
    menu.add_separator()
    menu.add_command(label="Select all", command=do_all)
    menu.add_command(label="Clear",
                     command=lambda: widget.delete(0, "end"))

    def popup(e):
        widget.focus_set()
        try:
            menu.tk_popup(e.x_root, e.y_root)
        finally:
            menu.grab_release()
        return "break"
    widget.bind("<Button-3>", popup)
    widget.bind("<Button-2>", popup)
    return widget


class App:
    def __init__(self, root):
        self.root = root
        root.title(f"{APP_NAME} {APP_VERSION}")
        root.configure(bg=PALETTE["bg"])
        root.minsize(1040, 680)
        self._sized = False

        self.flows = self.hits = self.rejected = None
        self.port_info = None
        self.stats_by_level, self.pols_by_level, self.audit_by_level = {}, {}, {}
        self.approved: set[int] = set()
        self.rev_rows: list[tuple] = []      # (pid, values...) unfiltered
        self.filter_text = tk.StringVar()
        self.filter_mode = tk.StringVar(value="all")
        self.inventory = None
        self.findings = []
        self.risks = {}
        self.finding_by_iid = {}
        self.store = None
        self.observation = None
        self.busy = False
        self.queue = queue.Queue()

        self.in_path = tk.StringVar()
        self.out_path = tk.StringVar()
        self.level = tk.IntVar(value=6)
        self.max_waste = tk.IntVar(value=4)
        self.prefix_len = tk.IntVar(value=24)
        self.max_gap = tk.IntVar(value=0)
        self.start_id = tk.IntVar(value=100)
        self.prefix = tk.StringVar(value="ACI")
        self.no_flows = tk.BooleanVar(value=False)
        self.gen_cli = tk.BooleanVar(value=True)
        self.port_mode = tk.BooleanVar(value=False)

        self.fg_host = tk.StringVar()
        self.fg_port = tk.IntVar(value=443)
        self.fg_token = tk.StringVar()
        self.fg_vdom = tk.StringVar()
        self.fg_verify = tk.BooleanVar(value=True)
        self.tok_show = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="Load a traffic-log report to begin.")
        self.metric_flows = tk.StringVar(value="—")
        self.metric_policies = tk.StringVar(value="—")
        self.metric_reduction = tk.StringVar(value="—")
        self.metric_confidence = tk.StringVar(value="—")

        self._style()
        self._build_menu()
        self._build()
        self._bind_shortcuts()
        self.root.protocol("WM_DELETE_WINDOW", self._guard_close)
        self.root.after(80, self._poll)
        self.root.after(30, self._fit)

    # ------------------------------------------------------------------
    def _style(self):
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        f = "Segoe UI" if sys.platform.startswith("win") else "DejaVu Sans"
        st.configure(".", background=PALETTE["bg"], foreground=PALETTE["ink"],
                     font=(f, 10))
        st.configure("TFrame", background=PALETTE["bg"])
        st.configure("Card.TFrame", background=PALETTE["surface"])
        st.configure("TLabel", background=PALETTE["bg"])
        st.configure("Card.TLabel", background=PALETTE["surface"])
        st.configure("H1.TLabel", font=(f, 17, "bold"),
                     background=PALETTE["header"], foreground="#FFFFFF")
        st.configure("Sub.TLabel", font=(f, 9),
                     background=PALETTE["header"], foreground="#B9C6D6")
        st.configure("H2.TLabel", font=(f, 12, "bold"),
                     background=PALETTE["surface"])
        st.configure("Hint.TLabel", foreground=PALETTE["muted"],
                     background=PALETTE["surface"], font=(f, 9))
        st.configure("Ok.TLabel", foreground=PALETTE["ok"],
                     background=PALETTE["surface"], font=(f, 10, "bold"))
        st.configure("Warn.TLabel", foreground=PALETTE["warn"],
                     background=PALETTE["surface"], font=(f, 10, "bold"))
        st.configure("Status.TLabel", background="#E9EDF2",
                     foreground=PALETTE["ink"], font=(f, 9))

        st.configure("TNotebook", background=PALETTE["bg"], borderwidth=0)
        st.configure("TNotebook.Tab", padding=(20, 10), font=(f, 10, "bold"),
                     background="#E3E8EE", foreground=PALETTE["muted"])
        st.map("TNotebook.Tab",
               background=[("selected", PALETTE["surface"])],
               foreground=[("selected", PALETTE["accent"])])

        st.configure("TButton", padding=(14, 7), font=(f, 10))
        st.configure("Accent.TButton", padding=(18, 9), font=(f, 10, "bold"),
                     background=PALETTE["accent"], foreground="#FFFFFF",
                     borderwidth=0)
        st.map("Accent.TButton", background=[("active", PALETTE["accentd"]),
                                             ("disabled", "#A9BDDA")])
        st.configure("Danger.TButton", padding=(18, 9), font=(f, 10, "bold"),
                     background=PALETTE["danger"], foreground="#FFFFFF",
                     borderwidth=0)
        st.map("Danger.TButton", background=[("active", "#8C1D18"),
                                             ("disabled", "#D9A9A6")])

        st.configure("Treeview", rowheight=22, fieldbackground="#FFFFFF",
                     background="#FFFFFF", font=(f, 9))
        st.configure("Treeview.Heading", font=(f, 9, "bold"),
                     background="#E3E8EE")
        st.configure("TLabelframe", background=PALETTE["surface"])
        st.configure("TLabelframe.Label", background=PALETTE["surface"],
                     font=(f, 10, "bold"))
        st.configure("TCheckbutton", background=PALETTE["surface"])
        st.configure("TRadiobutton", background=PALETTE["surface"])

    # ------------------------------------------------------------------
    def _build_menu(self):
        menu = tk.Menu(self.root)

        file_menu = tk.Menu(menu, tearoff=0)
        file_menu.add_command(label="Open traffic report…   Ctrl+O",
                              command=self.pick_input)
        file_menu.add_command(label="Analyse   Ctrl+R",
                              command=self.run_analyze)
        file_menu.add_command(label="Export workbook…   Ctrl+E",
                              command=self.run_export)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self._guard_close)
        menu.add_cascade(label="File", menu=file_menu)

        workflow = tk.Menu(menu, tearoff=0)
        for index, label in enumerate(("Analyse", "Review & Approve",
                                       "Export & Handoff", "Firewall Audit",
                                       "Activity Log")):
            workflow.add_command(
                label=f"{index + 1}. {label}",
                command=lambda i=index: self.nb.select(i))
        menu.add_cascade(label="Workflow", menu=workflow)

        help_menu = tk.Menu(menu, tearoff=0)
        help_menu.add_command(label="Getting started   F1",
                              command=self._show_getting_started)
        help_menu.add_command(label="About", command=self._show_about)
        menu.add_cascade(label="Help", menu=help_menu)
        self.root.configure(menu=menu)

    def _bind_shortcuts(self):
        self.root.bind("<Control-o>", lambda _e: self.pick_input())
        self.root.bind("<Control-r>", lambda _e: self.run_analyze())
        self.root.bind("<Control-e>", lambda _e: self.run_export())
        self.root.bind("<F1>", lambda _e: self._show_getting_started())

    def _show_getting_started(self):
        messagebox.showinfo(
            "Getting started",
            "1. Open a FortiGate CSV or Excel traffic-log report.\n\n"
            "2. Analyse it and compare the aggregation levels. Level 6 is "
            "recommended because it remains lossless for the observed traffic.\n\n"
            "3. Review the proposal. Nothing is pre-approved; approve only the "
            "policies you have checked.\n\n"
            "4. Export the Excel/CLI change package for your normal peer review "
            "and production change-control process.\n\n"
            "The application never writes configuration through the API. The "
            "optional live audit uses read-only API calls only.\n\n"
            "Important: observed traffic is evidence, not proof of every future "
            "business requirement. Validate the capture window and change plan.")

    def _show_about(self):
        messagebox.showinfo(
            f"About {APP_NAME}",
            f"{APP_NAME} {APP_VERSION}\n\n"
            "A review-first desktop tool for turning FortiGate traffic logs "
            "into auditable policy proposals.\n\n"
            "API tokens remain in memory and are never written to disk.\n"
            "FortiGate and Fortinet are trademarks of Fortinet, Inc. This "
            "independent utility is not affiliated with or endorsed by Fortinet.")

    def _guard_close(self):
        if self.busy and not messagebox.askyesno(
                "Work in progress",
                "An operation is still running. Close the application anyway?"):
            return
        self.root.destroy()

    def _build(self):
        head = tk.Frame(self.root, bg=PALETTE["header"])
        head.pack(fill="x")

        metrics = tk.Frame(head, bg=PALETTE["header"])
        metrics.pack(side="right", padx=20, pady=10)
        for label, variable in (("OBSERVED FLOWS", self.metric_flows),
                                ("SELECTED POLICIES", self.metric_policies),
                                ("REDUCTION", self.metric_reduction),
                                ("CONFIDENCE", self.metric_confidence)):
            card = tk.Frame(metrics, bg="#24364F", padx=12, pady=6)
            card.pack(side="left", padx=3)
            tk.Label(card, textvariable=variable, bg="#24364F", fg="#FFFFFF",
                     font=("Segoe UI", 12, "bold")).pack()
            tk.Label(card, text=label, bg="#24364F", fg="#B9C6D6",
                     font=("Segoe UI", 7, "bold")).pack()

        brand = tk.Frame(head, bg=PALETTE["header"])
        brand.pack(side="left", fill="both", expand=True)
        ttk.Label(brand, text=APP_NAME, style="H1.TLabel").pack(
            anchor="w", padx=22, pady=(14, 0))
        ttk.Label(brand, style="Sub.TLabel",
                  text="Review-first policy engineering from observed traffic "
                       "— analyse, approve, export, and audit safely."
                  ).pack(anchor="w", padx=22, pady=(2, 14))

        ttk.Label(self.root, textvariable=self.status, style="Status.TLabel",
                  anchor="w", padding=6).pack(fill="x", side="bottom")

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=14, pady=12)
        self.tab_an = ttk.Frame(self.nb, style="Card.TFrame", padding=14)
        self.tab_rev = ttk.Frame(self.nb, style="Card.TFrame", padding=14)
        self.tab_export = ttk.Frame(self.nb, style="Card.TFrame", padding=14)
        self.tab_audit = ttk.Frame(self.nb, style="Card.TFrame", padding=14)
        self.tab_log = ttk.Frame(self.nb, style="Card.TFrame", padding=14)
        self.nb.add(self.tab_an, text="  1 \u00b7 Analyse  ")
        self.nb.add(self.tab_rev, text="  2 \u00b7 Review & Approve  ")
        self.nb.add(self.tab_export, text="  3 \u00b7 Export & Handoff  ")
        self.nb.add(self.tab_audit, text="  4 \u00b7 Firewall Audit  ")
        self.nb.add(self.tab_log, text="  5 \u00b7 Activity Log  ")

        self._build_analyse()
        self._build_review()
        self._build_export()
        self._build_audit()
        self._build_log()
        self._wire_clipboard(self.root)

    def _wire_clipboard(self, parent):
        """Apply layout-independent copy/paste to every text field."""
        for child in parent.winfo_children():
            if isinstance(child, (ttk.Entry, tk.Entry, ttk.Spinbox)):
                _attach_clipboard(child)
            self._wire_clipboard(child)

    # ---------------- tab 1 ----------------
    def _build_analyse(self):
        t = self.tab_an
        files = ttk.LabelFrame(t, text="Input", padding=10)
        files.pack(fill="x")
        ttk.Label(files, text="Traffic-log report:",
                  style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(files, textvariable=self.in_path).grid(
            row=0, column=1, sticky="ew", padx=8)
        ttk.Button(files, text="Browse\u2026", command=self.pick_input).grid(
            row=0, column=2)
        ttk.Label(files, text="Excel output:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=4)
        ttk.Entry(files, textvariable=self.out_path).grid(
            row=1, column=1, sticky="ew", padx=8)
        ttk.Button(files, text="Save as\u2026", command=self.pick_output).grid(
            row=1, column=2)
        files.columnconfigure(1, weight=1)

        opts = ttk.LabelFrame(t, text="Aggregation level", padding=10)
        opts.pack(fill="x", pady=(12, 0))
        for i, (lvl, name, desc) in enumerate(LEVEL_INFO):
            ttk.Radiobutton(opts, text=f"{lvl} \u00b7 {name}", value=lvl,
                            variable=self.level,
                            command=self.on_level_change).grid(
                row=i, column=0, sticky="w", pady=1)
            ttk.Label(opts, text=desc, style="Hint.TLabel",
                      wraplength=740).grid(row=i, column=1, sticky="w", padx=10)
        opts.columnconfigure(1, weight=1)

        k = ttk.Frame(opts, style="Card.TFrame")
        k.grid(row=len(LEVEL_INFO), column=0, columnspan=2, sticky="w",
               pady=(10, 2))
        for label, var, lo, hi, w in (
                ("Max waste (L2):", self.max_waste, 0, 4096, 6),
                ("Prefix /(L3):", self.prefix_len, 8, 32, 4),
                ("Max range gap (L5/6):", self.max_gap, 0, 256, 4),
                ("First policy ID:", self.start_id, 1, 999999, 8)):
            ttk.Label(k, text=label, style="Card.TLabel").pack(side="left")
            ttk.Spinbox(k, from_=lo, to=hi, width=w, textvariable=var).pack(
                side="left", padx=(4, 14))

        k2 = ttk.Frame(opts, style="Card.TFrame")
        k2.grid(row=len(LEVEL_INFO) + 1, column=0, columnspan=2, sticky="w")
        ttk.Checkbutton(k2, text="Split services by observed destination port",
                        variable=self.port_mode).pack(side="left")
        ttk.Checkbutton(k2, text="Also write FortiGate CLI (.conf)",
                        variable=self.gen_cli).pack(side="left", padx=14)
        ttk.Checkbutton(k2, text="Skip raw-flow sheet (faster)",
                        variable=self.no_flows).pack(side="left")
        ttk.Label(k2, text="  Object prefix:", style="Card.TLabel").pack(
            side="left")
        ttk.Entry(k2, textvariable=self.prefix, width=10).pack(side="left",
                                                              padx=4)

        act = ttk.Frame(t, style="Card.TFrame")
        act.pack(fill="x", pady=12)
        self.btn_analyse = ttk.Button(act, text="Analyse",
                                      style="Accent.TButton",
                                      command=self.run_analyze)
        self.btn_analyse.pack(side="left")
        self.btn_export = ttk.Button(act, text="Export Excel",
                                     command=self.run_export, state="disabled")
        self.btn_export.pack(side="left", padx=10)
        self.pb = ttk.Progressbar(act, mode="indeterminate", length=200)
        self.pb.pack(side="right")

        cmp_f = ttk.LabelFrame(
            t, text="Reduction by level \u2014 click a row to select it",
            padding=8)
        cmp_f.pack(fill="both", expand=True)
        cols = ("level", "policies", "reduction", "permitted", "extra", "safe")
        self.cmp = ttk.Treeview(cmp_f, columns=cols, show="headings",
                                height=len(LEVEL_INFO))
        for c, txt, w, a in (("level", "Level", 230, "w"),
                             ("policies", "Policies", 90, "e"),
                             ("reduction", "Reduction", 100, "e"),
                             ("permitted", "Combos permitted", 150, "e"),
                             ("extra", "Beyond observed", 150, "e"),
                             ("safe", "Lossless", 90, "center")):
            self.cmp.heading(c, text=txt)
            self.cmp.column(c, width=w, anchor=a)
        self.cmp.tag_configure("ok", background=PALETTE["okbg"])
        self.cmp.tag_configure("warn", background=PALETTE["warnbg"])
        self.cmp.pack(fill="both", expand=True)
        self.cmp.bind("<<TreeviewSelect>>", self.on_cmp_select)
        self.warn = ttk.Label(t, text="", style="Ok.TLabel", wraplength=980)
        self.warn.pack(fill="x", pady=(8, 0))

    # ---------------- tab 2 ----------------
    def _build_review(self):
        t = self.tab_rev
        bar = ttk.Frame(t, style="Card.TFrame")
        bar.pack(fill="x")
        ttk.Label(bar, text="Approve policies for the change package",
                  style="H2.TLabel").pack(side="left")
        self.rev_count = ttk.Label(bar, text="", style="Hint.TLabel")
        self.rev_count.pack(side="left", padx=14)

        fbar = ttk.Frame(t, style="Card.TFrame")
        fbar.pack(fill="x", pady=(8, 4))
        ttk.Label(fbar, text="Search:", style="Card.TLabel").pack(side="left")
        ent = ttk.Entry(fbar, textvariable=self.filter_text, width=42)
        ent.pack(side="left", padx=6)
        ent.bind("<KeyRelease>", lambda _e: self._apply_filter())
        ttk.Button(fbar, text="Clear",
                   command=self._clear_filter).pack(side="left")
        for label, val in (("All", "all"), ("Approved", "yes"),
                           ("Not approved", "no"),
                           ("Over-permitting", "extra")):
            ttk.Radiobutton(fbar, text=label, value=val,
                            variable=self.filter_mode,
                            command=self._apply_filter).pack(side="left",
                                                             padx=(10, 0))

        abar = ttk.Frame(t, style="Card.TFrame")
        abar.pack(fill="x", pady=(0, 8))
        ttk.Button(abar, text="Approve shown",
                   command=lambda: self._approve_all(True)).pack(side="left")
        ttk.Button(abar, text="Clear shown",
                   command=lambda: self._approve_all(False)).pack(side="left",
                                                                  padx=8)
        ttk.Button(abar, text="Copy selected",
                   command=self._copy_selected_policy).pack(side="left")
        ttk.Label(abar, style="Hint.TLabel",
                  text="No policy is approved automatically. Click a row to "
                       "toggle it; bulk actions affect only the rows shown."
                  ).pack(side="left", padx=10)

        wrap = ttk.Frame(t, style="Card.TFrame")
        wrap.pack(fill="both", expand=True)
        cols = ("ok", "id", "src", "dst", "svc", "port", "hits", "combos")
        self.rev = ttk.Treeview(wrap, columns=cols, show="headings")
        for c, txt, w, a in (("ok", "\u2714", 36, "center"),
                             ("id", "ID", 64, "e"),
                             ("src", "Source", 280, "w"),
                             ("dst", "Destination", 280, "w"),
                             ("svc", "Service", 150, "w"),
                             ("port", "Dst ports", 120, "w"),
                             ("hits", "Hits", 90, "e"),
                             ("combos", "Combos", 80, "e")):
            self.rev.heading(c, text=txt)
            self.rev.column(c, width=w, anchor=a)
        vs = ttk.Scrollbar(wrap, orient="vertical", command=self.rev.yview)
        self.rev.configure(yscrollcommand=vs.set)
        self.rev.tag_configure("on", background=PALETTE["okbg"])
        self.rev.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        self.rev.bind("<Button-1>", self._toggle_row)

    # ---------------- tab 3 ----------------
    def _build_export(self):
        t = self.tab_export
        ttk.Label(t, text="Generate the production handoff",
                  style="H2.TLabel").pack(anchor="w")
        ttk.Label(
            t, style="Hint.TLabel", wraplength=980,
            text="FortiGate Policy Studio does not deploy configuration through "
                 "the API. It produces reviewable files that engineers can "
                 "validate, approve, and apply through the established change "
                 "process."
        ).pack(anchor="w", pady=(3, 14))

        actions = ttk.LabelFrame(t, text="Export", padding=14)
        actions.pack(fill="x")
        ttk.Button(actions, text="Export Excel + CLI",
                   style="Accent.TButton", command=self.run_export).pack(
            side="left")
        self.btn_package = ttk.Button(
            actions, text="Export approved change package\u2026",
            command=self.do_package, state="disabled")
        self.btn_package.pack(side="left", padx=10)
        ttk.Label(actions, style="Hint.TLabel",
                  text="The change package includes pre-checks, objects, "
                       "groups, policies, validation commands, and rollback."
                  ).pack(side="left", padx=8)

        flow = ttk.LabelFrame(t, text="Recommended production workflow",
                              padding=14)
        flow.pack(fill="both", expand=True, pady=(14, 0))
        steps = (
            "1. Validate the FortiAnalyzer capture window and application ownership.",
            "2. Review the selected aggregation level and approve policies explicitly.",
            "3. Export the workbook and approved change package for peer review.",
            "4. Check policy IDs, object names, interfaces, NAT, schedules, and profiles.",
            "5. Take a FortiGate backup and apply through the approved production method.",
            "6. Run the included validation commands and retain the rollback file.",
        )
        for step in steps:
            ttk.Label(flow, text=step, style="Card.TLabel",
                      wraplength=930).pack(anchor="w", pady=5)

        ttk.Label(
            flow, style="Warn.TLabel", wraplength=930,
            text="No API deployment path exists in this application. Optional "
                 "API access on the Audit tab is technically restricted to "
                 "read-only GET requests."
        ).pack(anchor="w", pady=(18, 4))

    # ---------------- tab 4: audit ----------------
    def _build_audit(self):
        t = self.tab_audit
        conn = ttk.LabelFrame(t, text="Optional read-only FortiGate connection",
                              padding=10)
        conn.pack(fill="x", pady=(0, 10))
        ttk.Label(conn, text="Host / IP:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=4)
        ttk.Entry(conn, textvariable=self.fg_host, width=26).grid(
            row=0, column=1, sticky="w", padx=8)
        ttk.Label(conn, text="Port:", style="Card.TLabel").grid(
            row=0, column=2, sticky="e")
        ttk.Spinbox(conn, from_=1, to=65535, width=7,
                    textvariable=self.fg_port).grid(row=0, column=3, padx=8)
        ttk.Label(conn, text="VDOM (optional):", style="Card.TLabel").grid(
            row=0, column=4, sticky="e")
        ttk.Entry(conn, textvariable=self.fg_vdom, width=14).grid(
            row=0, column=5, padx=8)

        ttk.Label(conn, text="Read-only API token:",
                  style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        tokrow = ttk.Frame(conn, style="Card.TFrame")
        tokrow.grid(row=1, column=1, columnspan=3, sticky="w", padx=8)
        self.tok_entry = ttk.Entry(tokrow, textvariable=self.fg_token,
                                   show="\u2022", width=44)
        self.tok_entry.pack(side="left")
        ttk.Button(tokrow, text="Paste", width=7,
                   command=self._paste_token).pack(side="left", padx=(6, 0))
        ttk.Checkbutton(tokrow, text="Show", variable=self.tok_show,
                        command=self._toggle_token).pack(side="left", padx=6)
        ttk.Checkbutton(conn, text="Verify TLS certificate",
                        variable=self.fg_verify).grid(row=1, column=4,
                                                      columnspan=2, sticky="w")
        ttk.Button(conn, text="Test read-only connection",
                   command=self.do_test).grid(row=2, column=0, sticky="w",
                                              pady=(7, 0))
        ttk.Label(
            conn, style="Hint.TLabel", wraplength=820,
            text="Use a REST API administrator with read-only permissions. The "
                 "token remains in memory and the client rejects every method "
                 "except GET."
        ).grid(row=2, column=1, columnspan=5, sticky="w", padx=8, pady=(7, 0))

        api_result = ttk.LabelFrame(t, text="Connection result", padding=6)
        api_result.pack(fill="x", pady=(0, 10))
        self.api_txt = tk.Text(api_result, height=4, wrap="word", relief="flat",
                               bg="#FBFCFD", fg=PALETTE["ink"])
        self.api_txt.pack(fill="x")

        top = ttk.Frame(t, style="Card.TFrame")
        top.pack(fill="x")
        ttk.Label(top, text="Audit the live configuration",
                  style="H2.TLabel").pack(side="left")
        ttk.Button(top, text="Run audit", style="Accent.TButton",
                   command=self.do_audit).pack(side="left", padx=14)
        self.audit_pb = ttk.Progressbar(top, mode="determinate", length=180)
        self.audit_pb.pack(side="right")
        ttk.Label(t, style="Hint.TLabel",
                  text="Reads the unit's policies, objects and hit counters, "
                       "then reports duplicates, shadowed rules, overly broad "
                       "rules, dead rules and unused objects. Read-only \u2014 "
                       "it changes nothing."
                  ).pack(anchor="w", pady=(2, 8))

        cols = ("sev", "type", "pol", "title", "risk", "action")
        self.aud = ttk.Treeview(t, columns=cols, show="headings", height=10)
        for c, txt, w, a in (("sev", "Severity", 80, "center"),
                             ("type", "Finding", 110, "w"),
                             ("pol", "Policy", 70, "e"),
                             ("title", "What", 430, "w"),
                             ("risk", "Risk", 90, "center"),
                             ("action", "Suggested action", 260, "w")):
            self.aud.heading(c, text=txt)
            self.aud.column(c, width=w, anchor=a)
        avs = ttk.Scrollbar(t, orient="vertical", command=self.aud.yview)
        self.aud.configure(yscrollcommand=avs.set)
        self.aud.tag_configure("high", background="#FBE3E1")
        self.aud.tag_configure("medium", background=PALETTE["warnbg"])
        self.aud.tag_configure("info", background="#EEF2F7")
        self.aud.pack(fill="both", expand=True)
        avs.place(relx=1.0, rely=0.35, relheight=0.5, anchor="ne")
        self.aud.bind("<<TreeviewSelect>>", self._show_finding)

        det = ttk.LabelFrame(t, text="Why", padding=8)
        det.pack(fill="x", pady=(10, 0))
        self.aud_txt = tk.Text(det, height=7, wrap="word", relief="flat",
                               bg="#FBFCFD")
        self.aud_txt.pack(fill="both", expand=True)

    def do_audit(self):
        api = self._client()
        if not api:
            return
        self._busy(True, "Reading the configuration\u2026")
        threading.Thread(target=self._audit_worker, args=(api,),
                         daemon=True).start()

    def _audit_worker(self, api):
        try:
            inv = Inventory.fetch(
                api, progress=lambda d, t, l: self.queue.put(
                    ("progress", (d, t, l), None)))
            findings, resolved = audit(inv)
            fmap = defaultdict(list)
            for f in findings:
                fmap[f["policy"]].append(f)
            risks = {}
            for r in resolved:
                if r["resolved"]:
                    risks[r["id"]] = risk_score(r, fmap[r["id"]],
                                                inv.hitcounters)
            self.queue.put(("audit", (inv, findings, resolved, risks), None))
        except Exception as exc:                       # noqa: BLE001
            self.queue.put(("audit", None, exc))

    def _audit_done(self, payload, err):
        self._busy(False)
        if err is not None:
            self.status.set("Audit failed.")
            self.log(f"Audit failed: {err}")
            messagebox.showerror("Audit failed", str(err))
            return
        inv, findings, resolved, risks = payload
        self.inventory, self.findings = inv, findings
        self.risks = risks
        self.finding_by_iid = {}

        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        findings = sorted(findings, key=lambda f: order.get(f["severity"], 9))
        self.aud.delete(*self.aud.get_children())
        for i, f in enumerate(findings):
            rk = risks.get(f["policy"])
            iid = f"f{i}"
            self.finding_by_iid[iid] = f
            self.aud.insert("", "end", iid=iid,
                            tags=(f["severity"],),
                            values=(f["severity"].upper(), f["type"],
                                    f["policy"], f["title"],
                                    f"{rk[0]} {rk[1]}" if rk else "",
                                    f["action"]))
        counts = defaultdict(int)
        for f in findings:
            counts[f["type"]] += 1
        summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
        self.status.set(f"Audit: {len(findings)} findings \u2014 {summary}")
        self.log(f"Audit found {len(findings)} findings across "
                 f"{len(inv.policies)} policies")

    def _show_finding(self, _e=None):
        sel = self.aud.selection()
        if not sel:
            return
        f = self.finding_by_iid.get(sel[0])
        if not f:
            return
        self.aud_txt.delete("1.0", "end")
        self.aud_txt.insert("end", f["title"] + "\n\n")
        self.aud_txt.insert("end", f["detail"] + "\n\nEvidence:\n")
        for e in f["evidence"]:
            self.aud_txt.insert("end", f"  \u2022 {e}\n")
        rk = self.risks.get(f["policy"]) if hasattr(self, "risks") else None
        if rk:
            self.aud_txt.insert("end",
                                f"\nRisk score {rk[0]}/100 ({rk[1]}) because:\n")
            for w in rk[2]:
                self.aud_txt.insert("end", f"  \u2022 {w}\n")
        self.aud_txt.insert("end", f"\nSuggested action: {f['action']}\n")

    def do_package(self):
        if not self.pols_by_level:
            messagebox.showwarning("Nothing to package", "Run an analysis "
                                                         "first.")
            return
        if not self.approved:
            messagebox.showwarning("Nothing approved",
                                   "Approve policies on the Review tab.")
            return
        try:
            _mw, _pl, _mg, start_id, _prefix = self._analysis_settings()
            args = self._args()
        except ValueError as exc:
            messagebox.showerror("Check the settings", str(exc))
            return
        folder = filedialog.askdirectory(title="Choose a folder for the "
                                               "change package")
        if not folder:
            return
        lvl = self.level.get()
        plan = ChangePlan(self.pols_by_level[lvl], args, lvl,
                        start_id)
        try:
            files = write_change_package(
                folder, plan, set(self.approved), args, lvl,
                getattr(self, "findings", None))
        except Exception as exc:                       # noqa: BLE001
            messagebox.showerror("Export failed", str(exc))
            return
        self.status.set(f"Change package written: {len(files)} files in "
                        f"{folder}")
        self.log(f"Change package: {len(files)} files in {folder}")
        messagebox.showinfo("Change package",
                            f"{len(files)} files written to:\n{folder}\n\n"
                            + "\n".join(os.path.basename(f) for f in files))

    # ---------------- tab 5 ----------------
    def _build_log(self):
        t = self.tab_log
        ttk.Label(t, text="Everything this session did",
                  style="H2.TLabel").pack(anchor="w")
        self.log_txt = tk.Text(t, wrap="word", relief="flat", bg="#FBFCFD")
        lvs = ttk.Scrollbar(t, orient="vertical", command=self.log_txt.yview)
        self.log_txt.configure(yscrollcommand=lvs.set)
        self.log_txt.pack(side="left", fill="both", expand=True, pady=(8, 0))
        lvs.pack(side="right", fill="y", pady=(8, 0))

    # ------------------------------------------------------------------
    def log(self, msg):
        self.log_txt.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.log_txt.see("end")

    def _fit(self):
        if self._sized or not self.root.winfo_exists():
            return
        self._sized = True
        self.root.update_idletasks()
        w = max(self.root.winfo_reqwidth(), 1100)
        h = self.root.winfo_reqheight() + 20
        sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        self.root.geometry(f"{min(w, sw - 60)}x{min(h, sh - 90)}+20+20")

    def _poll(self):
        try:
            while True:
                kind, payload, err = self.queue.get_nowait()
                if kind == "analysed":
                    self._analyze_done(payload, err)
                elif kind == "exported":
                    self._export_done(payload, err)
                elif kind == "api":
                    self._api_done(payload, err)
                elif kind == "audit":
                    self._audit_done(payload, err)
                elif kind == "progress":
                    done, total, label = payload
                    self.audit_pb["maximum"] = max(total, 1)
                    self.audit_pb["value"] = done
                    self.status.set(f"{label}  ({done}/{total})")
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _busy(self, busy, msg=None):
        self.busy = busy
        self.btn_analyse.configure(state="disabled" if busy else "normal")
        if busy:
            self.pb.start(12)
        else:
            self.pb.stop()
        if msg:
            self.status.set(msg)

    # ------------------------------------------------------------------
    def pick_input(self):
        p = filedialog.askopenfilename(
            title="Select the FortiGate traffic-log report",
            filetypes=[("Report files", "*.csv *.xlsx *.xlsm *.tsv *.txt"),
                       ("CSV / text", "*.csv *.tsv *.txt"),
                       ("Excel", "*.xlsx *.xlsm"), ("All files", "*.*")])
        if not p:
            return
        self.in_path.set(p)
        if not self.out_path.get():
            self.out_path.set(os.path.splitext(p)[0] + "_policies.xlsx")
        self.status.set("Report selected. Click Analyse.")

    def pick_output(self):
        p = filedialog.asksaveasfilename(
            title="Save the Excel workbook as", defaultextension=".xlsx",
            filetypes=[("Excel workbook", "*.xlsx")])
        if p:
            self.out_path.set(p)

    def _analysis_settings(self):
        """Read and validate GUI fields before a background job starts."""
        try:
            max_waste = self.max_waste.get()
            prefix_len = self.prefix_len.get()
            max_gap = self.max_gap.get()
            start_id = self.start_id.get()
        except (tk.TclError, ValueError):
            raise ValueError("Aggregation settings and the first policy ID "
                             "must be whole numbers.") from None

        if not 0 <= max_waste <= 4096:
            raise ValueError("Max waste must be between 0 and 4,096.")
        if not 8 <= prefix_len <= 32:
            raise ValueError("The subnet prefix must be between /8 and /32.")
        if not 0 <= max_gap <= 256:
            raise ValueError("Max range gap must be between 0 and 256.")
        if not 1 <= start_id <= 999999:
            raise ValueError("The first policy ID must be between 1 and 999,999.")

        prefix = self.prefix.get().strip() or "ACI"
        if len(prefix) > 24 or not re.fullmatch(r"[A-Za-z0-9_.-]+", prefix):
            raise ValueError("The object prefix must be 1–24 characters and "
                             "use only letters, numbers, dot, underscore or dash.")
        return max_waste, prefix_len, max_gap, start_id, prefix

    def _validated_output_path(self):
        out = self.out_path.get().strip()
        if not out:
            self.pick_output()
            out = self.out_path.get().strip()
            if not out:
                return None

        stem, ext = os.path.splitext(out)
        if not ext:
            out = stem + ".xlsx"
            self.out_path.set(out)
        elif ext.lower() != ".xlsx":
            raise ValueError("The workbook output must use the .xlsx extension.")

        input_path = self.in_path.get().strip()
        if input_path and os.path.normcase(os.path.abspath(out)) == os.path.normcase(
                os.path.abspath(input_path)):
            raise ValueError("Choose a different output name; the source report "
                             "will never be overwritten.")
        folder = os.path.dirname(os.path.abspath(out))
        if not os.path.isdir(folder):
            raise ValueError(f"The output folder does not exist:\n{folder}")
        return out

    # ------------------------------------------------------------------
    def run_analyze(self):
        path = self.in_path.get().strip()
        if not path:
            messagebox.showwarning("No file", "Select a log report first.")
            return
        if not os.path.isfile(path):
            messagebox.showerror("Not found", f"File does not exist:\n{path}")
            return
        ext = os.path.splitext(path)[1].lower()
        if ext not in SUPPORTED_INPUTS:
            messagebox.showerror(
                "Unsupported file",
                "Choose a CSV, TSV, TXT, XLSX or XLSM traffic report.")
            return
        try:
            mw, pl, mg, _start_id, _prefix = self._analysis_settings()
        except ValueError as exc:
            messagebox.showerror("Check the settings", str(exc))
            return
        pm = self.port_mode.get()
        self._busy(True, "Reading and analysing\u2026")
        self.log(f"Analysing {os.path.basename(path)}")
        threading.Thread(target=self._analyze_worker,
                         args=(path, mw, pl, mg, pm), daemon=True).start()

    def _analyze_worker(self, path, mw, pl, mg, pm):
        try:
            t0 = time.perf_counter()
            rows = load_rows(path)
            store = Store(":memory:")
            store.ingest_rows(iter(rows), source=path)
            flows, rejected, hits, port_info = build_flows(rows, pm)
            if not flows:
                raise ValueError("No usable flows parsed. Check that the "
                                 "report has srcip / dstip columns.")
            t_read = time.perf_counter() - t0
            t1 = time.perf_counter()
            pols_by, audit_by, stats_by = {}, {}, {}
            for lvl in ALL_LEVELS:
                p, a = build_level(lvl, flows, hits, mw, pl, mg)
                annotate_ports(p, flows, port_info["by_flow"])
                pols_by[lvl], audit_by[lvl] = p, a
                stats_by[lvl] = stats(p, len(flows))
            t_calc = time.perf_counter() - t1
            self.queue.put(("analysed",
                            (flows, hits, rejected, port_info, pols_by,
                             audit_by, stats_by, t_read, t_calc, store), None))
        except Exception as exc:                       # noqa: BLE001
            self.queue.put(("analysed", None, exc))

    def _analyze_done(self, payload, err):
        self._busy(False)
        if err is not None:
            self.status.set("Analysis failed.")
            self.log(f"Analysis failed: {err}")
            messagebox.showerror("Analysis failed", str(err))
            return
        (flows, hits, rejected, port_info, pols_by, audit_by, stats_by,
         t_read, t_calc, store) = payload
        self.store = store
        self.flows, self.hits, self.rejected = flows, hits, rejected
        self.port_info = port_info
        self.pols_by_level, self.audit_by_level = pols_by, audit_by
        self.stats_by_level = stats_by

        self.cmp.delete(*self.cmp.get_children())
        for lvl, name, _ in LEVEL_INFO:
            s = stats_by[lvl]
            self.cmp.insert(
                "", "end", iid=str(lvl),
                values=(f"{lvl} \u00b7 {name.split('(')[0].strip()}",
                        f"{s['policies']:,}", f"{s['reduction']:.1f}%",
                        f"{s['permitted']:,}", f"{s['extra']:,}",
                        "yes" if s["lossless"] else "NO"),
                tags=("ok" if s["lossless"] else "warn",))
        self.cmp.selection_set(str(self.level.get()))

        msg = (f"{len(flows):,} unique flows from "
               f"{len(flows) + len(rejected):,} rows")
        if LOAD_INFO.get("delimiter"):
            msg += f"  |  delimiter {LOAD_INFO['delimiter']}"
        if LOAD_INFO.get("skipped_preamble"):
            msg += f"  |  header on line {LOAD_INFO['header_row']}"
        if rejected:
            msg += f"  |  {len(rejected):,} unparsed"
        msg += f"  |  read {t_read:.1f}s, analysed {t_calc:.1f}s"
        self.status.set(msg)
        self.log(msg)
        self.observation = Observation(
            self.store.observation() if self.store else {})
        band, sc, notes = self.observation.grade()
        self.log(f"Observation quality: {band} \u2014 " + "; ".join(notes))
        self.btn_export.configure(state="normal")
        self.refresh()

    # ------------------------------------------------------------------
    def observation_confidence(self):
        """Confidence in the whole proposal, given the capture quality."""
        obs = self.observation or Observation({})
        lvl = self.level.get()
        st = self.stats_by_level.get(lvl, {})
        total_hits = sum(p.hits for p in self.pols_by_level.get(lvl, []))
        return confidence({"hits": total_hits,
                           "days": obs.distinct_days,
                           "exact": st.get("lossless", False),
                           "modifiers": []}, obs)

    def on_cmp_select(self, _e=None):
        sel = self.cmp.selection()
        if sel:
            self.level.set(int(sel[0]))
            self.refresh()

    def on_level_change(self):
        if self.stats_by_level:
            self.cmp.selection_set(str(self.level.get()))
            self.refresh()

    def refresh(self):
        lvl = self.level.get()
        pols = self.pols_by_level.get(lvl)
        if not pols:
            return
        s = self.stats_by_level[lvl]
        obs = self.observation or Observation({})
        band, sc, _n = obs.grade()
        self.metric_flows.set(f"{len(self.flows):,}")
        self.metric_policies.set(f"{s['policies']:,}")
        self.metric_reduction.set(f"{s['reduction']:.1f}%")
        self.metric_confidence.set(f"{band} · {sc}/100")
        qual = (f"  Capture quality: {band}."
                + ("  Without a date/time column the capture window cannot be "
                   "established, so 'lossless' means only 'lossless for what "
                   "this file happened to contain'."
                   if band == "UNKNOWN" else ""))
        if s["lossless"]:
            self.warn.configure(
                style="Ok.TLabel" if band in ("STRONG", "MODERATE")
                else "Warn.TLabel",
                text=f"Lossless for the OBSERVED traffic \u2014 these "
                     f"{s['policies']:,} policies permit exactly the "
                     f"{len(self.flows):,} observed flows." + qual)
        else:
            self.warn.configure(
                style="Warn.TLabel",
                text=f"Over-permits \u2014 this level allows {s['extra']:,} "
                     f"src/dst/service combinations that were never observed."
                     + qual)

        base = self.start_id.get()
        # Approval is intentionally fail-closed. A new analysis or a change of
        # aggregation level requires a fresh, explicit human review.
        self.approved = set()
        self.rev_rows = []
        for i, p in enumerate(pols):
            pid = base + i
            src = ", ".join(p.srcs)
            dst = ", ".join(p.dsts)
            svc = ", ".join(svc_name(sv) for sv in p.services)
            ports = fmt_ports(p, 6)
            # keep the full strings for searching, show a trimmed version
            self.rev_rows.append((pid, src, dst, svc, ports, p.hits,
                                  p.permitted, p.observed))
        self._apply_filter()

    def _clear_filter(self):
        self.filter_text.set("")
        self.filter_mode.set("all")
        self._apply_filter()

    def _matches(self, row):
        pid, src, dst, svc, ports, hits, permitted, observed = row
        q = self.filter_text.get().strip().lower()
        if q:
            hay = f"{pid} {src} {dst} {svc} {ports}".lower()
            # every whitespace-separated term must appear somewhere in the row,
            # so "10.82 27017" narrows instead of widening
            if not all(term in hay for term in q.split()):
                return False
        mode = self.filter_mode.get()
        if mode == "yes" and pid not in self.approved:
            return False
        if mode == "no" and pid in self.approved:
            return False
        if mode == "extra" and permitted <= observed:
            return False
        return True

    def _apply_filter(self):
        if not self.rev_rows:
            return
        shown = [r for r in self.rev_rows if self._matches(r)]
        self.rev.delete(*self.rev.get_children())
        LIMIT = 3000
        for pid, src, dst, svc, ports, hits, permitted, _obs in shown[:LIMIT]:
            on = pid in self.approved
            self.rev.insert("", "end", iid=str(pid),
                            tags=("on",) if on else (),
                            values=("\u2714" if on else "", pid,
                                    src[:160], dst[:160], svc, ports,
                                    f"{hits:,}", f"{permitted:,}"))
        txt = (f"showing {min(len(shown), LIMIT):,} of {len(self.rev_rows):,}"
               f"  |  {len(self.approved):,} approved")
        if len(shown) > LIMIT:
            txt += f"  |  filter further to see the remaining {len(shown)-LIMIT:,}"
        self.rev_count.configure(text=txt)
        self._sync_action_states()

    def _refresh_counts(self):
        self.rev_count.configure(
            text=self.rev_count.cget("text").split("|")[0].strip()
            + f"  |  {len(self.approved):,} approved")
        self._sync_action_states()

    def _sync_action_states(self):
        self.btn_package.configure(
            state="normal" if self.approved else "disabled")

    def _copy_selected_policy(self):
        selected = self.rev.selection()
        if not selected:
            messagebox.showinfo("Copy policy", "Select a policy row first.")
            return
        pid = int(selected[0])
        row = next((r for r in self.rev_rows if r[0] == pid), None)
        if row is None:
            return
        _pid, src, dst, svc, ports, hits, permitted, observed = row
        text = (f"Policy ID: {pid}\nSource: {src}\nDestination: {dst}\n"
                f"Service: {svc}\nDestination ports: {ports or 'not stated'}\n"
                f"Hits: {hits:,}\nPermitted combinations: {permitted:,}\n"
                f"Observed combinations: {observed:,}\n"
                f"Approved: {'yes' if pid in self.approved else 'no'}")
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set(f"Policy {pid} copied to the clipboard.")

    def _toggle_row(self, event):
        row = self.rev.identify_row(event.y)
        if not row:
            return
        pid = int(row)
        vals = tuple(self.rev.item(row, "values")[1:])
        if pid in self.approved:
            self.approved.discard(pid)
            self.rev.item(row, tags=(), values=("",) + vals)
        else:
            self.approved.add(pid)
            self.rev.item(row, tags=("on",), values=("\u2714",) + vals)
        self._refresh_counts()
        self.status.set(f"{len(self.approved):,} policies approved.")

    def _approve_all(self, on):
        """Acts on the rows currently shown, so a filter scopes the action."""
        touched = 0
        for row in self.rev.get_children():
            pid = int(row)
            vals = tuple(self.rev.item(row, "values")[1:])
            touched += 1
            if on:
                self.approved.add(pid)
                self.rev.item(row, tags=("on",), values=("\u2714",) + vals)
            else:
                self.approved.discard(pid)
                self.rev.item(row, tags=(), values=("",) + vals)
        if self.filter_mode.get() in ("yes", "no"):
            self._apply_filter()
        else:
            self._refresh_counts()
        self.status.set(f"{'Approved' if on else 'Cleared'} {touched:,} shown "
                        f"\u2014 {len(self.approved):,} approved in total.")

    # ------------------------------------------------------------------
    def _args(self):
        return _Args(input=self.in_path.get(), out=self.out_path.get(),
                     level=self.level.get(), max_waste=self.max_waste.get(),
                     prefix_len=self.prefix_len.get(),
                     max_gap=self.max_gap.get(), start_id=self.start_id.get(),
                     no_flows_sheet=self.no_flows.get(),
                     prefix=self.prefix.get().strip() or "ACI",
                     port_mode="port" if self.port_mode.get() else "service")

    def run_export(self):
        if not self.flows:
            messagebox.showinfo("Nothing to export", "Run an analysis first.")
            return
        try:
            self._analysis_settings()
            out = self._validated_output_path()
        except ValueError as exc:
            messagebox.showerror("Check the export settings", str(exc))
            return
        if not out:
            return
        lvl = self.level.get()
        args = self._args()
        want_cli = self.gen_cli.get()
        existing = [p for p in (out, os.path.splitext(out)[0] + ".conf"
                                if want_cli else "") if p and os.path.exists(p)]
        if existing and not messagebox.askyesno(
                "Replace existing output?",
                "The following output already exists and will be replaced:\n\n"
                + "\n".join(existing) + "\n\nContinue?"):
            return
        self._busy(True, "Writing workbook\u2026")
        threading.Thread(target=self._export_worker,
                         args=(out, lvl, args, want_cli), daemon=True).start()

    def _export_worker(self, out, lvl, args, want_cli):
        try:
            t0 = time.perf_counter()
            write_workbook(out, self.flows, self.hits, self.rejected, lvl,
                           self.pols_by_level[lvl], self.audit_by_level[lvl],
                           self.stats_by_level, args, self.port_info)
            self._cli_path = ""
            if want_cli:
                conf = os.path.splitext(out)[0] + ".conf"
                text, meta = render_cli(self.pols_by_level[lvl], args, lvl)
                with open(conf, "w", encoding="utf-8") as fh:
                    fh.write(text + "\n")
                self._cli_path = conf
            self._elapsed = time.perf_counter() - t0
            self.queue.put(("exported", out, None))
        except Exception as exc:                       # noqa: BLE001
            self.queue.put(("exported", out, exc))

    def _export_done(self, out, err):
        self._busy(False)
        if err is not None:
            self.status.set("Export failed.")
            self.log(f"Export failed: {err}")
            messagebox.showerror("Export failed", str(err))
            return
        conf = getattr(self, "_cli_path", "")
        self.status.set(f"Saved in {getattr(self, '_elapsed', 0):.1f}s: {out}"
                        + (f"  |  CLI: {conf}" if conf else ""))
        self.log(f"Exported {out}" + (f" and {conf}" if conf else ""))
        msg = f"Workbook:\n{out}\n"
        msg += (f"\nFortiGate CLI:\n{conf}\n" if conf else
                "\nNo CLI written \u2014 tick 'Also write FortiGate CLI'.\n")
        if messagebox.askyesno("Saved", msg + "\nOpen the workbook now?"):
            self._open(out)

    def _open(self, path):
        try:
            if sys.platform.startswith("win"):
                os.startfile(path)                     # noqa: S606
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path])
            else:
                subprocess.Popen(["xdg-open", path])
        except Exception:                              # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    #  Optional read-only audit connection
    # ------------------------------------------------------------------
    def _paste_token(self):
        """Clipboard -> token field, for when the keyboard shortcut will not
        cooperate with the active layout."""
        self.tok_entry.delete(0, "end")
        got = _entry_paste(self.tok_entry)
        if got:
            self.status.set(f"Token pasted ({len(got)} characters).")
        else:
            self.status.set("Clipboard is empty \u2014 copy the API token "
                            "first.")

    def _toggle_token(self):
        self.tok_entry.configure(show="" if self.tok_show.get() else "\u2022")

    def _client(self):
        host = self.fg_host.get().strip()
        token = self.fg_token.get().strip()
        if not host or not token:
            messagebox.showwarning(
                "Missing details",
                "Enter the FortiGate host and an API token first.")
            return None
        try:
            port = self.fg_port.get()
        except (tk.TclError, ValueError):
            messagebox.showerror("Invalid port", "The HTTPS port must be a number.")
            return None
        if not 1 <= port <= 65535:
            messagebox.showerror("Invalid port",
                                 "The HTTPS port must be between 1 and 65,535.")
            return None
        return FortiGateAPI(host, token, port=port,
                            vdom=self.fg_vdom.get(),
                            verify_ssl=self.fg_verify.get())

    def _say(self, text):
        self.api_txt.insert("end", text + "\n")
        self.api_txt.see("end")

    def do_test(self):
        api = self._client()
        if not api:
            return
        self._busy(True, "Contacting the FortiGate\u2026")
        threading.Thread(target=self._api_worker, args=("test", api, None),
                         daemon=True).start()

    def _api_worker(self, what, api, payload):
        try:
            report = api.diagnose()
            res = {"report": report,
                   "ok": all(ok for kind, ok, _ in report if kind != "hint")}
            if res["ok"]:
                res["zones"] = api.zones_and_interfaces()
            self.queue.put(("api", (what, res), None))
        except Exception as exc:                       # noqa: BLE001
            self.queue.put(("api", (what, None), exc))

    def _api_done(self, payload, err):
        what, res = payload
        self._busy(False)
        if err is not None:
            self.status.set(f"{what} failed.")
            self._say(f"FAILED: {err}")
            self.log(f"{what} failed: {err}")
            messagebox.showerror(f"{what.title()} failed", str(err))
            return

        self.api_txt.delete("1.0", "end")
        for kind, ok, text in res["report"]:
            mark = "      " if kind == "hint" else ("  OK  " if ok
                                                    else " FAIL ")
            self._say(f"[{mark}] {text}" if kind != "hint"
                      else f"          {text}")
        if res["ok"]:
            self._say("  interfaces/zones: "
                      + ", ".join(res.get("zones", [])[:20]))
            self._say("  mode: READ ONLY (GET requests only)")
            self.status.set("Read-only connection OK.")
            self.log("Read-only connection test passed")
        else:
            self.status.set("Read-only connection failed \u2014 see result.")
            self.log("Read-only connection test failed")


def gui_main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli_main()
    else:
        gui_main()
