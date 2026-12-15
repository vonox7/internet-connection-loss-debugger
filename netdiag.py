#!/usr/bin/env python3
"""netdiag - find out where packet loss / latency spikes on a macOS connection come from.

Usage:
  ./netdiag.py run                          # live dashboard, Ctrl+C to stop and get the report
  ./netdiag.py run -i 0.02                  # probe every 20 ms (default 50 ms)
  ./netdiag.py run --link ethernet          # skip connection auto-detection
  ./netdiag.py run --ont 192.168.100.1      # setup with a separate ONT that has an IP
  ./netdiag.py summarize                    # compare saved runs side by side
  ./netdiag.py analyze ping-log.txt         # analyze saved `ping` output

Works on any macOS machine; everything is detected automatically. The default
assumes the ISP's box is modem and router in one (fiber box with built-in router,
cable or DSL modem-router): hop 1 is that box, hop 2 the ISP's first router, so
the segment between them is your internet line. With a separate ONT/modem that
has its own IP, pass it via --ont.

`run` traces the first hops towards 1.1.1.1, then sends one probe to the home
router, each traced hop and the internet hosts at the same moment: ping (ICMP), a
TCP handshake and a UDP request (DNS query, STUN like video calls) to the hosts.
Every 23 s a public iperf3 server and this Mac exchange a UDP stream for 10 s (10 or 30
Mbit/s; down, up or both, in turn), like a call or a game stream; the probes in between run
on a quiet line, so loss and latency can be compared quiet vs loaded (needs iperf3: brew
install iperf3; --no-stream turns it off). Where the
loss rate steps up and stays up for everything behind it is where packets get
lost:

  home-router lost                     -> your Wi-Fi / LAN
  home-router ok, hop 2 + rest lost    -> your internet line (box ↔ ISP)
  hop N ok, hop N+1 + rest lost        -> inside the ISP's network
  only an intermediate hop lost        -> that hop rate-limits ICMP (not real loss)
"""
import argparse
import atexit
import bisect
import concurrent.futures
import contextlib
import errno
import glob
import itertools
import json
import math
import os
import random
import re
import select
import signal
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import tty as ttymode
import urllib.error
import urllib.request
import webbrowser
from collections import Counter, deque

REPLY_RE = re.compile(r"icmp_seq=(\d+).*?time=([\d.]+) ms")
TIMEOUT_RE = re.compile(r"Request timeout for icmp_seq (\d+)")
# kernel receive timestamps (macOS values; Python doesn't export them)
SO_TIMESTAMP, SCM_TIMESTAMP = getattr(socket, "SO_TIMESTAMP", 0x400), getattr(socket, "SCM_TIMESTAMP", 2)
IPV6_HOPLIMIT, IPV6_TCLASS = getattr(socket, "IPV6_HOPLIMIT", 47), getattr(socket, "IPV6_TCLASS", 36)

# Path order of targets. Traced hop N gets rank RANK_HOP + N.
RANK_ROUTER, RANK_ONT, RANK_HOP, RANK_DEST = 0, 1, 10, 100
# the format of a run's folder; `view` and `report` read runs of this version only.
# Version 3 (since 2026-12-13): the raw data is append-only JSON Lines, written about every
# second during the run, so a crash, a kill or a dead battery loses at most the last second:
#   run.json      what the run is (targets in probe order, setup, interval), written at the start
#   probes.jsonl  one line per probe round: {"n": round, "t": wall send time,
#                 "rtt": [per target in run.json order: ms | null (lost) | {"resent": ms}]}
#   log.jsonl     everything else, one record per line with a "type" (see RunLog)
#   live.json     rewritten every second while the run goes: {"pid", "updated", "rounds",
#                 "state": "running" | "finished"}
# Readers skip a cut-off last line, ignore record types and fields they don't know, and
# give missing fields a default: new data is added as new fields or types, never by
# changing what an existing one means. Analysis output (summary.json, events.json,
# events.txt, report.txt) is derived: `report` writes it again.
RUN_VERSION = 3
# A TCP probe answered only after a resend (by the server or by macOS): a packet was lost,
# but TCP recovered it. Stored in Target.rtt next to float (answered) and None (lost).
RESENT = "resent"
# well-known destinations, named in the dashboard
KNOWN_HOSTS = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "208.67.222.222": "OpenDNS",
               "185.15.58.224": "Wikipedia", "9.9.9.9": "Quad9"}


def is_icmp(t):
    """An ICMP echo (ping) target, not a TCP or UDP one."""
    return not t.port and not t.udp


def probe_bytes(t):
    """IP packet size of one probe and its answer: ICMP request and reply (IP + ICMP header +
    payload, or the big size); TCP SYN / RST out, SYN-ACK in; a UDP query and its answer."""
    return 60 if t.port or t.udp else (t.size or (48 if t.v6 else 20) + 8 + 25)


def is_lost(v):
    """A lost packet: no answer, or one that TCP had to resend."""
    return v is None or v is RESENT


# ---------------------------------------------------------------- parsing

def parse_ping_lines(lines):
    """Return {seq: rtt_ms or None} from macOS/Linux ping output."""
    samples = {}
    for line in lines:
        m = REPLY_RE.search(line)
        if m:
            samples[int(m.group(1))] = float(m.group(2))
            continue
        m = TIMEOUT_RE.search(line)
        if m:
            samples.setdefault(int(m.group(1)), None)
    if samples:
        # Linux ping doesn't print timeouts; treat missing seqs as lost.
        for s in range(min(samples), max(samples) + 1):
            samples.setdefault(s, None)
    return dict(sorted(samples.items()))


# ---------------------------------------------------------------- statistics

def pct(sorted_vals, p):
    if not sorted_vals:
        return float("nan")
    k = (len(sorted_vals) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def find_modes(rtts, bin_ms=0.5):
    """Find latency clusters in a histogram. Returns [(center_ms, share)]."""
    if len(rtts) < 30:
        return []
    bins = Counter(int(r / bin_ms) for r in rtts)
    lo, hi = min(bins), max(bins)
    hist = [bins.get(b, 0) for b in range(lo, hi + 1)]
    # light smoothing so a single noisy bin doesn't create a fake peak
    sm = [sum(hist[max(0, i - 1):i + 2]) / len(hist[max(0, i - 1):i + 2]) for i in range(len(hist))]
    peaks = [i for i in range(len(sm))
             if sm[i] >= max(sm[max(0, i - 2):i + 3]) and hist[i] >= 0.05 * len(rtts)]
    # merge peaks closer than 2 ms
    merged = []
    for p in peaks:
        if merged and (p - merged[-1]) * bin_ms < 2:
            if sm[p] > sm[merged[-1]]:
                merged[-1] = p
        else:
            merged.append(p)
    if len(merged) < 2:
        return [(statistics.median(rtts), 1.0)]
    centers = [(lo + p + 0.5) * bin_ms for p in merged]
    counts = Counter(min(range(len(centers)), key=lambda c: abs(r - centers[c])) for r in rtts)
    return [(centers[i], counts[i] / len(rtts)) for i in range(len(centers))]


def analyze_series(samples, interval_s=1.0):
    resent = sum(1 for v in samples.values() if v is RESENT)
    if resent:      # a TCP resend means a lost packet: count it as one, and say so apart
        samples = {s: None if v is RESENT else v for s, v in samples.items()}
    seqs = list(samples)
    rtts = [v for v in samples.values() if v is not None]
    lost = [s for s, v in samples.items() if v is None]
    n = len(seqs)
    r = {"sent": n, "recv": len(rtts), "lost": len(lost),
         "loss_pct": 100 * len(lost) / n if n else 0.0, "lost_seqs": lost, "resent": resent}
    if not rtts:
        return r
    srt = sorted(rtts)
    med = statistics.median(rtts)
    mad = statistics.median(abs(x - med) for x in rtts) or 0.1
    r.update(min=srt[0], p50=med, p90=pct(srt, 90), p99=pct(srt, 99), max=srt[-1],
             mean=statistics.mean(rtts), stdev=statistics.pstdev(rtts))
    vals = list(samples.values())
    diffs = [abs(b - a) for a, b in zip(vals, vals[1:]) if a is not None and b is not None]
    r["jitter"] = statistics.mean(diffs) if diffs else 0.0

    # burst structure of losses
    bursts, cur = [], 0
    for v in vals:
        if v is None:
            cur += 1
        elif cur:
            bursts.append(cur)
            cur = 0
    if cur:
        bursts.append(cur)
    r["bursts"] = bursts

    # spikes: way above the typical spread
    thresh = max(med + 6 * mad, med * 1.8)
    r["spike_thresh"] = thresh
    r["spikes"] = [s for s, v in samples.items() if v is not None and v > thresh]

    # does latency get worse right before a loss? (sign of airtime congestion / retries)
    pre = [samples[s - k] for s in lost for k in (1, 2, 3) if samples.get(s - k) is not None]
    r["pre_loss_median"] = statistics.median(pre) if pre else None

    # periodicity of loss events (count a burst once)
    starts = [s for s in lost if samples.get(s - 1) is not None]
    if len(starts) >= 4:
        gaps = [(b - a) * interval_s for a, b in zip(starts, starts[1:])]
        r["loss_gap_median_s"] = statistics.median(gaps)
        r["loss_gap_cv"] = statistics.pstdev(gaps) / statistics.mean(gaps)

    r["modes"] = find_modes(rtts)
    r["interval"] = interval_s
    return r


# ---------------------------------------------------------------- reporting

def bar(share, width=30):
    """Filled part plus a light track up to 100%, framed so the full width is visible."""
    n = max(1, round(share * width))
    return "▕" + "█" * n + "░" * (width - n) + "▏"


def fmt_dur(s):
    return f"{s * 1000:.0f} ms" if s < 1 else f"{s:.1f} s"


def print_series(name, r):
    print(f"\n── {name} " + "─" * max(0, 60 - len(name)))
    if not r["sent"]:
        print("  no data")
        return
    print(f"  packets   {r['sent']} sent, {r['recv']} received, "
          f"{r['lost']} lost ({r['loss_pct']:.2f}%)")
    if r.get("tcp"):
        n = r["sent"]
        print(f"  TCP       of the lost: {r['resent']} answered after a resend ({100 * r['resent'] / n:.2f}%), "
              f"{r['lost'] - r['resent']} never ({100 * (r['lost'] - r['resent']) / n:.2f}%)")
    if "p50" not in r:
        return
    print(f"  latency   min {r['min']:.1f} / p50 {r['p50']:.1f} / p90 {r['p90']:.1f} / "
          f"p99 {r['p99']:.1f} / max {r['max']:.1f} ms")
    print(f"  jitter    {r['jitter']:.2f} ms (mean change between consecutive replies)")
    if r["bursts"]:
        c = Counter(r["bursts"])
        iv = r["interval"]
        desc = ", ".join(f"{c[k]}× {k} in a row" + (f" ({fmt_dur(k * iv)})" if iv < 1 else "")
                         for k in sorted(c)[:6])
        if len(c) > 6:
            desc += f", … up to {max(c)}"
        print(f"  loss      {desc}")
        if r.get("pre_loss_median"):
            print(f"            median RTT in the 3 probes before a loss: {r['pre_loss_median']:.1f} ms "
                  f"(overall median {r['p50']:.1f} ms)")
        if "loss_gap_median_s" in r:
            print(f"            time between losses: median {r['loss_gap_median_s']:.0f}s, "
                  f"variation {r['loss_gap_cv']:.2f} (low = periodic)")
    print(f"  spikes    {len(r['spikes'])} replies above {r['spike_thresh']:.1f} ms")
    if len(r["modes"]) > 1:
        print("  latency clusters:")
        for c, share in r["modes"]:
            print(f"            ~{c:5.1f} ms  {share * 100:4.0f}%  {bar(share)}")


def loss_causes(link):
    if link == "wifi":
        return ("radio interference/contention, the Mac going off-channel (AWDL/AirDrop, "
                "background Wi-Fi scans), or loss further along the path")
    return "a congested or faulty link along the path (the hop table shows where it starts)"


def findings_for(r, label, link="wifi", loss=True, modes=True):
    """Heuristic interpretation of one series. Returns list of (severity, text)."""
    out = []
    if not r["sent"] or "p50" not in r:
        return out
    if loss and r["loss_pct"] >= 0.5:
        bursts = r["bursts"]
        # at sub-second intervals a "single" frame loss can span a few probes
        short = max(1, int(0.3 / r["interval"]))
        singles = sum(1 for b in bursts if b <= short) / len(bursts)
        if singles >= 0.8:
            out.append(("!", f"{label}: {r['loss_pct']:.1f}% loss, almost all short isolated losses. "
                        "Outages (disconnects, roaming, DHCP) cause long bursts; "
                        f"isolated losses point to individual packets getting lost: {loss_causes(link)}."))
        else:
            longest = max(bursts) * r["interval"]
            out.append(("!", f"{label}: {r['loss_pct']:.1f}% loss including outages up to "
                        f"{fmt_dur(longest)}: short outages (roaming, deauth, AP/modem "
                        "resets, DFS channel switch, fiber link flaps)."))
        if r.get("loss_gap_cv") is not None and r["loss_gap_cv"] < 0.35:
            out.append(("!", f"{label}: losses come at a fairly regular interval "
                        f"(~{r['loss_gap_median_s']:.0f}s). A regular pattern usually means a "
                        "scheduled job: background scans (Location Services, Wi-Fi menu open), "
                        "AWDL, or the router doing something on a timer."))
    if modes and len(r["modes"]) > 1:
        lo, hi = r["modes"][0][0], r["modes"][-1][0]
        out.append(("i", f"{label}: latency jumps between ~{lo:.0f} ms and ~{hi:.0f} ms "
                    f"(+{hi - lo:.1f} ms) instead of varying smoothly. A fixed step like that "
                    "usually comes from scheduling, not distance: Wi-Fi power-save wake-ups, "
                    "AWDL channel switching, or the access network (GPON/DOCSIS upstream "
                    "grant slots, two load-balanced paths). The hop where the step first "
                    "appears is where it comes from."))
    if modes and r["jitter"] > 5:   # TCP handshake timing is too uneven to judge jitter
        out.append(("!", f"{label}: high jitter ({r['jitter']:.1f} ms), bad for calls and gaming."))
    return out


def wifi_findings(samples):
    out = []
    if not samples:
        return out
    last = samples[-1]
    # rssi/noise of 0 means "not associated" (e.g. Wi-Fi off), not a reading
    samples = [s for s in samples if s.get("rssi", -1) != 0] or [samples[-1]]
    rssis = [s["rssi"] for s in samples if s.get("rssi")]
    snrs = [s["rssi"] - s["noise"] for s in samples if s.get("rssi") and s.get("noise")]
    rates = [s["rate"] for s in samples if s.get("rate")]
    chans = Counter(s.get("channel") for s in samples)

    print("\n── Wi-Fi " + "─" * 52)
    skipped = last.get("scan_skipped")
    if skipped:
        print(f"  channel   {last.get('channel', '?')}")
    else:
        print(f"  channel   {last.get('channel_raw')}  PHY {last.get('phy')}  MCS {last.get('mcs')}")
    if rssis:
        print(f"  signal    {min(rssis)} … {max(rssis)} dBm (median {statistics.median(rssis):.0f})"
              + (f", SNR median {statistics.median(snrs):.0f} dB" if snrs else ""))
    if rates:
        print(f"  tx rate   {min(rates):.0f} … {max(rates):.0f} Mbps")
    if skipped:
        print(f"  neighbor networks: not scanned ({skipped} lost no relevant packets)")
        out.append(("i", f"{skipped} lost no relevant packets, so Wi-Fi is ruled out as the cause "
                    "and the neighbor scan was skipped."))
    else:
        print(f"  same-channel networks nearby: {last.get('cochannel', '?')}  "
              f"(overlapping 5 GHz: {last.get('overlap', '?')})")
    print(f"  AWDL (AirDrop/Continuity interface): {'UP' if last.get('awdl_up') else 'down'}")

    if snrs:
        snr = statistics.median(snrs)
        if snr >= 30:
            out.append(("i", f"Wi-Fi signal is strong (SNR ~{snr:.0f} dB). Range or "
                        "distance is not your problem."))
        elif snr >= 20:
            out.append(("i", f"Wi-Fi SNR is OK (~{snr:.0f} dB) but not great; check for walls, "
                        "metal or a closed laptop lid in the way."))
        else:
            out.append(("!", f"Wi-Fi SNR is poor (~{snr:.0f} dB). Move closer or reposition the AP."))
    if rssis and max(rssis) - min(rssis) >= 12:
        out.append(("!", f"Signal swings by {max(rssis) - min(rssis)} dB during the test: "
                    "something moves through the path, or the AP's band steering moves you around."))
    if len(chans) > 1:
        out.append(("!", f"Channel changed during the test ({', '.join(map(str, chans))}): "
                    "the AP switched channel (DFS radar event or auto-channel) or you roamed."))
    ch = last.get("channel")
    if ch and 52 <= ch <= 144:
        out.append(("!", f"Channel {ch} is a DFS channel. The AP has to leave it whenever it "
                    "detects radar, which disconnects every client for a moment. Use 36-48 if bursts show up."))
    if last.get("cochannel"):
        out.append(("!", f"{last['cochannel']} other network(s) on your exact channel "
                    f"({last.get('channel_raw')}) and {last.get('overlap', 0)} more overlapping "
                    "your 80 MHz block. They share airtime with you, and their traffic causes "
                    "collisions and retries, which show up as single lost pings and latency steps. "
                    "If one of them is your own second AP/mesh node, that's expected; "
                    "otherwise move your AP to a free 80 MHz block."))
    if last.get("awdl_up") and skipped:
        out.append(("i", "AWDL (AirDrop/Handoff) is active. It didn't cause the loss here (the "
                    "home router lost nothing), but it can add periodic latency spikes: "
                    "`sudo ifconfig awdl0 down` turns it off until reboot."))
    elif last.get("awdl_up"):
        out.append(("!", "AWDL is active. macOS periodically switches the radio to the AWDL "
                    "channel for AirDrop/AirPlay/Handoff/Sidecar, which is a well-known cause of "
                    "periodic latency spikes and loss. Test: `sudo ifconfig awdl0 down` "
                    "(revert: `sudo ifconfig awdl0 up`, also reverts on reboot), then run again."))
    return out


def ethernet_findings(iface, before, after):
    out = []
    media = subprocess.run(["ifconfig", iface], capture_output=True, text=True).stdout
    m = re.search(r"media: (.*)", media)
    media = m.group(1) if m else "?"
    print("\n── Ethernet " + "─" * 49)
    print(f"  media     {media}")
    if before and after:
        d = {k: after[k] - before[k] for k in after}
        print(f"  counters  in-errors {d['ierrs']}, out-errors {d['oerrs']}, collisions {d['coll']} "
              f"(during the test)")
        if d["ierrs"] or d["oerrs"] or d["coll"]:
            out.append(("i", f"Interface errors on {iface} during the test (in {d['ierrs']}, out "
                        f"{d['oerrs']}, collisions {d['coll']}). Either a bad cable / connector / "
                        "adapter, or frames the adapter discards anyway (e.g. other VLANs). "
                        "Whether they line up with the losses is checked below."))
    if "half-duplex" in media:
        out.append(("!", "Link is half-duplex: a duplex mismatch causes loss under load. "
                    "Replace the cable or force full-duplex on the switch/router port."))
    if re.search(r"\b10+baseT\b", media) and "1000" not in media and "2500" not in media:
        out.append(("!", f"Link negotiated only {media}: usually a damaged cable (gigabit needs "
                    "all 4 wire pairs) or a cheap adapter/switch."))
    return out


def print_findings(findings):
    if not findings:
        print("\nNo obvious problems found.")
        return
    print("\n══ Findings " + "═" * 50)
    for sev, text in findings:
        mark = "⚠" if sev == "!" else "•"
        print(f"\n {mark} " + wrap(text, 74, "   "))


def wrap(text, width, indent):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = f"{cur} {w}" if cur else w
    lines.append(cur)
    return ("\n" + indent).join(lines)


# ---------------------------------------------------------------- environment

def default_route():
    out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True).stdout
    m = re.search(r"gateway:\s*(\S+)", out)
    i = re.search(r"interface:\s*(\S+)", out)
    return (m.group(1) if m else None), (i.group(1) if i else None)


def hardware_ports():
    out = subprocess.run(["networksetup", "-listallhardwareports"], capture_output=True, text=True).stdout
    return dict((dev, port) for port, dev in re.findall(r"Hardware Port: (.+)\nDevice: (\S+)", out))


def detect_link(iface, forced):
    """Return 'wifi' or 'ethernet' for the interface carrying the default route."""
    if forced:
        return forced
    port = hardware_ports().get(iface, "")
    if "Wi-Fi" in port or "AirPort" in port:
        return "wifi"
    if port:
        # Wi-Fi is the only wireless port type; anything else listed (often named after
        # the adapter's chip, e.g. "AX88179B") is wired
        return "ethernet"
    if sys.stdin.isatty():
        print(f"Couldn't tell what kind of link {iface} ({port or 'unknown port'}) is.")
        while True:
            a = input("Are you on [w]i-fi or [e]thernet? ").strip().lower()
            if a[:1] in ("w", "e"):
                return "wifi" if a[0] == "w" else "ethernet"
    return "wifi"


def clock_offset():
    """How far this Mac's clock is off (seconds, + = ahead), from time.apple.com; None if
    it can't be reached. The timer moments and their drift are measured on this clock."""
    try:
        out = subprocess.run(["sntp", "-t", "3", "time.apple.com"], capture_output=True,
                             text=True, timeout=10).stdout
        m = re.search(r"^([+-]\d+\.\d+) \+/- (\d+\.\d+)", out, re.M)
        # sntp prints how much to correct the clock by: the clock is off by the opposite
        return (-float(m.group(1)), float(m.group(2))) if m else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def on_battery():
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        return "'Battery Power'" in subprocess.run(["pmset", "-g", "batt"], capture_output=True,
                                                   text=True, timeout=5).stdout
    return False


def iface_counters(iface):
    out = subprocess.run(["netstat", "-b", "-I", iface], capture_output=True, text=True).stdout.splitlines()
    if len(out) < 2:
        return None
    hdr = out[0].split()
    row = out[1].split()
    try:
        # rows may lack the Address column; count from the end
        get = lambda name: int(row[len(row) - (len(hdr) - hdr.index(name))])
        return {"ierrs": get("Ierrs"), "oerrs": get("Oerrs"), "coll": get("Coll"),
                "ibytes": get("Ibytes"), "obytes": get("Obytes")}
    except (ValueError, IndexError):
        return None


def trace_hops(dest, max_hops):
    """traceroute to dest. Returns (raw output, [(hop number, ip)]). Many servers don't
    answer traceroute's UDP packets at the end of the path: then it's redone with pings."""
    for proto in ("udp", "icmp"):
        out = subprocess.run(["traceroute", "-n", "-q", "1", "-w", "1", "-m", str(max_hops),
                              "-P", proto, dest], capture_output=True, text=True, timeout=90).stdout
        hops = []
        for line in out.splitlines():
            m = re.match(r"\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                hops.append((int(m.group(1)), m.group(2)))
        if hops and hops[-1][1] == dest:
            break
    return out, hops


# priority markings (DSCP, in the TOS byte) of the extra probes: what each one asks for
MARKINGS = (("EF", 0xB8, "voice, top priority"), ("AF41", 0x88, "video, high priority"),
            ("CS1", 0x20, "background, lowest priority"))
V6_HOSTS = {"2606:4700:4700::1111": "Cloudflare", "2001:4860:4860::8888": "Google"}
# UDP probes: the protocol of video calls, game streaming and VoIP, which don't resend lost
# packets. A DNS query (for a name the resolver has cached) to each destination that runs a
# public resolver, and a STUN binding request (what video calls and WebRTC send to find their
# public address) to Google's (Meet) and Cloudflare's STUN servers: (host, port, label).
STUN_HOSTS = (("stun.l.google.com", 19302, "Google STUN"),
              ("stun.cloudflare.com", 3478, "Cloudflare STUN"))
DNS_PORT, DNS_NAME = 53, "google.com"
STUN_COOKIE = 0x2112A442


def udp_request(t, seq):
    """The UDP probe for round `seq` (16 bits): a DNS query with seq as its id, or a STUN
    binding request with seq in its transaction id."""
    if t.udp == DNS_PORT:
        qname = b"".join(bytes([len(p)]) + p.encode() for p in DNS_NAME.split(".")) + b"\0"
        return struct.pack("!HHHHHH", seq, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    return struct.pack("!HHI", 1, 0, STUN_COOKIE) + b"netdiag-" + struct.pack("!I", seq)


def udp_reply_seq(t, data):
    """The seq a UDP reply answers, or None if it isn't an answer to a probe."""
    if t.udp == DNS_PORT:
        if len(data) >= 12 and data[2] & 0x80:                  # QR bit: a response
            return struct.unpack("!H", data[:2])[0]
    elif len(data) >= 20 and data[0] & 0x01 and data[8:16] == b"netdiag-":   # success / error
        return struct.unpack("!I", data[16:20])[0]
    return None


# The UDP stream test: a public iperf3 server sends UDP at a game stream's rate (GeForce Now:
# 15-75 Mbit/s) for a few seconds. The probes are too small to fill a queue; a stream does.
# (host, ports, place), from https://iperf.fr/iperf-servers.php: Scaleway first (100 Gbit/s,
# ten ports), then the other European ones that take UDP (not: TCP-only, out of service,
# Ukraine, the "-90ms" ones with added delay, IPv6-only names: the test takes IPv4 like the
# probes). Public servers run one test at a
# time: a busy one is tried on another port, one that doesn't answer is skipped.
STREAM_SERVERS = (("ping.online.net", range(5200, 5210), "Scaleway Paris"),
                  ("iperf3.moji.fr", range(5200, 5241), "Moji Paris"),
                  ("speedtest.milkywan.fr", range(9200, 9241), "MilkyWan Paris"),
                  ("speedtest1.serverius.net", (5002,), "Serverius NL"),
                  ("speedtest2.serverius.net", (5002,), "Serverius NL"),
                  ("speedtest3.serverius.net", (5002,), "Serverius NL"))
# per test: down* = server → you (packets, lost, ... are that direction, None if the test was
# upload only), up_* = you → server; "dir" is down, up or both (missing in older runs: down)
STREAM_FIELDS = ("start", "end", "server", "addr", "rate_mbps", "secs", "packets", "lost",
                 "loss_pct", "jitter_ms", "worst_100ms_pct", "glitches", "error", "dir", "got_mbps",
                 "up_packets", "up_lost", "up_loss_pct", "up_jitter_ms", "up_got_mbps")
STREAM_DIRS = {"down": ["-R"], "up": [], "both": ["--bidir"]}
DIR_ARROW = {"down": "↓", "up": "↑", "both": "↕"}
# this Mac's own traffic (Mbit/s, down + up): the levels quiet vs load is also told by
TRAFFIC_LEVELS = (("traffic < 1 Mbit/s", 1), ("traffic 1–10 Mbit/s", 10),
                  ("traffic 10–50 Mbit/s", 50), ("traffic ≥ 50 Mbit/s", math.inf))
# a 100 ms slice of the stream that lost this share of its packets shows as a glitch
GLITCH_PCT = 5


def rate_mbps(rate):
    """'30M' / '500K' / '1G' / '30' (Mbit/s) -> Mbit/s."""
    m = re.fullmatch(r"\s*([\d.]+)\s*([kKmMgG]?)", str(rate))
    if not m:
        raise ValueError(f"not a rate: {rate}")
    return float(m.group(1)) * {"k": 0.001, "m": 1, "g": 1000, "": 1}[m.group(2).lower()]


def stream_servers(choice=None):
    """[(host, ports, place)]: the one given as HOST[:PORT], or the public list."""
    if not choice:
        return list(STREAM_SERVERS)
    host, _, port = choice.rpartition(":") if choice.count(":") == 1 else (choice, "", "")
    return [(host, (int(port),) if port else range(5201, 5202), host)]


def ipv4_of(host):
    """The host's IPv4 address (the probes' path, through the carrier-grade NAT), else host."""
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
    except OSError:
        return host


def stream_test(servers, mbps, secs, prefer=0, direction="down"):
    """One UDP stream test: `mbps` Mbit/s of 1200-byte UDP packets for `secs` seconds, from
    the server to this Mac (down), the other way (up) or both at once. Tries the servers
    from `prefer` on, other ports when busy. Returns a dict with STREAM_FIELDS (error set and
    no loss if no server ran it) and the index of the server that ran it."""
    start = time.time()
    order = servers[prefer:] + servers[:prefer]
    error = "no server"
    tries = 0
    for k, (host, ports, place) in enumerate(order):
        ports = list(ports)
        random.shuffle(ports)
        addr = ipv4_of(host)
        for port in ports[:10]:
            tries += 1
            if tries > 25:
                break
            try:
                out = subprocess.run(
                    ["iperf3", "-c", addr, "-p", str(port), "-u", *STREAM_DIRS[direction], "-b",
                     f"{mbps}M", "-l", "1200", "-t", str(secs), "-i", "0.1", "-J",
                     "--connect-timeout", "3000"],
                    capture_output=True, text=True, timeout=secs + 20).stdout
                d = json.loads(out)
            except (subprocess.TimeoutExpired, ValueError, OSError) as e:
                error = f"{place}: {type(e).__name__}"
                break           # this server doesn't answer: the next one
            if "error" in d:
                error = f"{place}: {d['error'][:60]}"
                if "busy" in d["error"]:
                    continue    # another port of the same server
                break
            r = {k2: None for k2 in STREAM_FIELDS}
            r.update(start=start, end=time.time(), server=place, addr=f"{addr}:{port}",
                     rate_mbps=mbps, secs=secs, error="", dir=direction)
            e = d["end"]
            # what this Mac received: the normal sum (down), the reverse one (both)
            down = {"down": e.get("sum"), "both": e.get("sum_received_bidir_reverse")}.get(direction)
            if down:
                key = "sum_bidir_reverse" if direction == "both" else "sum"
                slices = [i[key] for i in d.get("intervals", []) if i.get(key, {}).get("packets")]
                share = [100 * x["lost_packets"] / x["packets"] for x in slices
                         if x.get("lost_packets") is not None]
                r.update(packets=down["packets"], lost=down["lost_packets"],
                         loss_pct=down["lost_percent"], jitter_ms=down["jitter_ms"],
                         got_mbps=down["bits_per_second"] / 1e6,
                         worst_100ms_pct=max(share, default=0.0),
                         glitches=sum(1 for x in share if x >= GLITCH_PCT))
            up = e.get("sum_received") if direction != "down" else None
            if up:      # the server's count of what it received (totals only)
                r.update(up_packets=up["packets"], up_lost=up["lost_packets"],
                         up_loss_pct=up["lost_percent"], up_jitter_ms=up["jitter_ms"],
                         up_got_mbps=up["bits_per_second"] / 1e6)
            return r, (prefer + k) % len(servers)
        if tries > 25:
            break
    r = {k2: None for k2 in STREAM_FIELDS}
    r.update(start=start, end=time.time(), server="", addr="", rate_mbps=mbps, secs=secs,
             error=error, dir=direction)
    return r, prefer


def test_loss(r):
    """A stream test's loss in %, both directions together; None if it didn't run."""
    if r.get("error"):
        return None
    lost = (r.get("lost") or 0) + (r.get("up_lost") or 0)
    sent = (r.get("packets") or 0) + (r.get("up_packets") or 0)
    return 100 * lost / sent if sent else None


def stream_key(r):
    """The load of a test, e.g. 'down 30 Mbit/s'."""
    return f"{r.get('dir') or 'down'} {r['rate_mbps']:g} Mbit/s"


def stream_window(r):
    """(start, end, load) of a stream test: the probe rounds sent in between feel its load
    (from the moment iperf3 starts to just after it ended: the queues empty in milliseconds).
    A test that found no server put no load on the line: an empty window."""
    if r["error"]:
        return (r["start"], r["start"], stream_key(r))
    return (r["start"], r["end"] + 0.3, stream_key(r))


def stream_record(r):
    """A stream test as saved in log.jsonl."""
    return {k: round(r[k], 4) if isinstance(r[k], float) else r[k] for k in STREAM_FIELDS}


def udp_answers(addr, port, tries=3, timeout=1.0):
    """Does addr answer the UDP probe on port (DNS or STUN)?"""
    t = Target("check", addr, RANK_DEST, udp=port)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((addr, port))
            s.settimeout(timeout)
            for i in range(tries):
                s.send(udp_request(t, 0xFFF0 + i))
                with contextlib.suppress(socket.timeout):
                    deadline = time.time() + timeout
                    while time.time() < deadline:
                        if udp_reply_seq(t, s.recv(2048)) is not None:
                            return True
    except OSError:
        pass
    return False


def has_ipv6():
    """Is there an IPv6 route to the internet? (connecting a UDP socket sends nothing)"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect((next(iter(V6_HOSTS)), 53))
            return not s.getsockname()[0].startswith(("fe80", "fd", "fc"))
    except OSError:
        return False


def trace6_hops(dest, max_hops=6):
    out = subprocess.run(["traceroute6", "-n", "-q", "1", "-w", "1", "-m", str(max_hops), dest],
                         capture_output=True, text=True, timeout=60).stdout
    return [(int(m.group(1)), m.group(2)) for m in
            (re.match(r"\s*(\d+)\s+([0-9a-f:]+:[0-9a-f:]*)\s", line) for line in out.splitlines()) if m]


def extra_probes(targets, first_isp):
    """Probes that answer side questions, next to the normal ones (see Target.extra):
    big packets (bit errors on a line hit big packets more often than small ones; an
    overloaded queue drops both alike), priority markings (does the ISP's traffic management
    treat them differently?) and IPv6 (a different path through the ISP: no carrier-grade NAT)."""
    out = []
    hop = next((t for t in targets if RANK_HOP <= t.rank < RANK_DEST and is_icmp(t)), None)
    dest = next((t for t in targets if t.rank == RANK_DEST and is_icmp(t)), None)
    for base in (hop, dest):
        if base:
            out.append(Target(f"{base.name}·1400B", base.addr, base.rank, base.hop, size=1400,
                              extra=True, label="big: 1400 bytes"))
    if hop:
        for mark, tos, what in MARKINGS:
            out.append(Target(f"{hop.name}·{mark}", hop.addr, hop.rank, hop.hop, tos=tos, extra=True,
                              label=f"{mark}: {what}"))
    if has_ipv6():
        hops = trace6_hops(next(iter(V6_HOSTS)))
        isp = next((ip for n, ip in hops if n == first_isp), None)
        if isp:
            out.append(Target("v6-isp", isp, RANK_HOP + first_isp, first_isp, v6=True, extra=True,
                              label="IPv6 ISP hop"))
        for addr, name in V6_HOSTS.items():
            out.append(Target(f"v6-{name.lower()}", addr, RANK_DEST, None, v6=True, extra=True,
                              label=f"IPv6 {name}"))
    return out


def answers_echo(addrs):
    """Subset of addrs that answer normal pings (some routers only send TTL-exceeded)."""
    ok = set()

    def check(a):
        r = subprocess.run(["ping", "-n", "-c", "3", "-i", "0.2", "-t", "2", a],
                           capture_output=True, text=True)
        if " 0.0% packet loss" in r.stdout or re.search(r"[12] packets received", r.stdout):
            ok.add(a)

    threads = [threading.Thread(target=check, args=(a,)) for a in addrs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return ok


def open_tcp_port(addr, ports=(80, 443)):
    """First port that completes a TCP handshake (or refuses it), else None."""
    for port in ports:
        try:
            socket.create_connection((addr, port), timeout=1.5).close()
            return port
        except ConnectionRefusedError:
            return port
        except OSError:
            continue
    return None


def python_reaches(addr, timeout=1.0):
    """One ICMP echo from this process. Returns (ok, error text)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.settimeout(timeout)
        ident, payload = (os.getpid() + 77) & 0xFFFF, b"netdiag-preflight"
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        s.sendto(struct.pack("!BBHHH", 8, 0, icmp_checksum(hdr + payload), ident, 1) + payload,
                 (addr, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            data, _ = s.recvfrom(2048)
            ihl = (data[0] & 0x0F) * 4
            if struct.unpack("!BBHHH", data[ihl:ihl + 8])[3] == ident:
                return True, ""
        return False, "no reply"
    except OSError as e:
        return False, e.strerror or str(e)


def check_local_network_access(targets):
    """macOS 15+ blocks apps without the Local Network permission from reaching devices on
    directly attached networks, while /sbin/ping still works. Detect that and say so."""
    local = [t for t in targets if is_icmp(t) and t.rank < RANK_DEST and on_link(t.addr)]
    if not local:
        return None
    ping_ok = answers_echo([t.addr for t in local])
    blocked = [(t, err) for t in local if t.addr in ping_ok
               for ok, err in [python_reaches(t.addr)] if not ok]
    if not blocked:
        return None
    app = os.environ.get("TERM_PROGRAM", "your terminal app").replace("Apple_Terminal", "Terminal")
    return (f"ping reaches {', '.join(t.addr for t, _ in blocked)}, but this program can't "
            f"({blocked[0][1]}): macOS is blocking local-network access for {app}. Allow it in "
            f"System Settings → Privacy & Security → Local Network, restart {app} and run again "
            "(until then those hops show 100% loss and are left out of the analysis)")


def physical_iface(iface):
    """The physical adapter under a VLAN interface (vlan0 → en9); others unchanged."""
    out = subprocess.run(["ifconfig", iface], capture_output=True, text=True).stdout
    m = re.search(r"parent interface: (\S+)", out)
    return m.group(1) if m else iface


def on_link(addr):
    """True if addr is reached directly (same cable/subnet), not via a gateway."""
    out = subprocess.run(["route", "-n", "get", addr], capture_output=True, text=True).stdout
    return "gateway:" not in out and "interface:" in out


def is_router_itself(addr):
    """True if addr answers at hop 1, i.e. it's an address of the router, not a device behind it."""
    out = subprocess.run(["traceroute", "-n", "-q", "1", "-w", "1", "-m", "1", addr],
                         capture_output=True, text=True, timeout=10).stdout
    return bool(re.search(rf"^\s*1\s+{re.escape(addr)}\s", out, re.M))


def wifi_snapshot(iface):
    snap = {"t": time.time()}
    try:
        raw = subprocess.run(["system_profiler", "SPAirPortDataType", "-json"],
                             capture_output=True, text=True, timeout=30).stdout
        ifs = json.loads(raw)["SPAirPortDataType"][0]["spairport_airport_interfaces"]
    except Exception as e:
        snap["error"] = str(e)
        return snap
    for i in ifs:
        if i.get("_name") != iface:
            continue
        cur = i.get("spairport_current_network_information", {})
        chan_raw = cur.get("spairport_network_channel", "")
        m = re.match(r"(\d+)\s*\((\w+),\s*(\d+)MHz\)", chan_raw)
        ch, band, width = (int(m.group(1)), m.group(2), int(m.group(3))) if m else (None, None, 20)
        sn = re.findall(r"-?\d+", cur.get("spairport_signal_noise", ""))
        snap.update(channel=ch, band=band, width=width, channel_raw=chan_raw,
                    phy=cur.get("spairport_network_phymode"), mcs=cur.get("spairport_network_mcs"),
                    rate=cur.get("spairport_network_rate"),
                    rssi=int(sn[0]) if sn else None, noise=int(sn[1]) if len(sn) > 1 else None)
        co = ov = 0
        my_block = block_of(ch, width) if ch and band == "5GHz" else None
        for n in i.get("spairport_airport_other_local_wireless_networks", []):
            m2 = re.match(r"(\d+)\s*\((\w+),\s*(\d+)MHz\)", n.get("spairport_network_channel", ""))
            if not m2 or m2.group(2) != band:
                continue
            nch, nw = int(m2.group(1)), int(m2.group(3))
            if nch == ch:
                co += 1
            elif my_block and block_of(nch, nw) & my_block:
                ov += 1
        snap.update(cochannel=co, overlap=ov)
    snap["awdl_up"] = awdl_up()
    return snap


# system_profiler triggers a Wi-Fi scan, which takes the radio off-channel and
# itself causes 50-150 ms spikes. During a run we sample through CoreWLAN instead,
# which only reads the current link state.
SAMPLER_SWIFT = r"""
import CoreWLAN
import Foundation
let every = Double(CommandLine.arguments[1])!
guard let i = CWWiFiClient.shared().interface() else { exit(1) }
while true {
  print("\(Date().timeIntervalSince1970) \(i.rssiValue()) \(i.noiseMeasurement()) \(i.transmitRate()) \(i.wlanChannel()?.channelNumber ?? -1)")
  fflush(stdout)
  Thread.sleep(forTimeInterval: every)
}
"""


def start_link_sampler(every, samples):
    """Stream scan-free link stats into `samples`. Returns the Popen or None."""
    path = os.path.join(tempfile.gettempdir(), f"netdiag-sampler-{os.getpid()}.swift")
    with open(path, "w") as f:
        f.write(SAMPLER_SWIFT)
    try:
        proc = subprocess.Popen(["swift", path, str(every)], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, bufsize=1)
    except FileNotFoundError:
        return None

    def reader():
        for line in proc.stdout:
            p = line.split()
            if len(p) == 5:
                samples.append({"t": float(p[0]), "rssi": int(p[1]), "noise": int(p[2]),
                                "rate": float(p[3]), "channel": int(p[4])})

    threading.Thread(target=reader, daemon=True).start()
    return proc


def block_of(ch, width):
    """Set of 20 MHz 5 GHz channels covered by a channel of a given width."""
    span = max(1, width // 20)
    base = 36 if ch < 149 else 149
    start = base + ((ch - base) // (4 * span)) * 4 * span
    return set(range(start, start + 4 * span, 4))


def awdl_up():
    out = subprocess.run(["ifconfig", "awdl0"], capture_output=True, text=True).stdout
    return "status: active" in out or ("<UP" in out and "RUNNING" in out)


# ---------------------------------------------------------------- prober

def icmp_checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


class Target:
    def __init__(self, name, addr, rank, hop=None, port=None, size=None, tos=0, v6=False,
                 extra=False, label=None, udp=None):
        self.name, self.addr, self.rank, self.hop = name, addr, rank, hop
        self.port = port       # None = ICMP echo, otherwise TCP connect to this port
        self.udp = udp         # UDP probe to this port instead: 53 = DNS query, else STUN
        self.size = size       # ICMP: IP packet size in bytes (default: small)
        self.tos = tos         # IP TOS byte (priority marking) of the probes
        self.v6 = v6           # ICMPv6 instead of ICMP
        # extra probes (packet size, marking, IPv6) are compared in the analysis, but stay
        # out of the loss localization, the events and the interval scan
        self.extra = extra
        self.label = label     # name shown in the dashboard
        self.ttl = None        # TTL / hop limit of the last reply; changes = route changes
        self.ttl_changes = []  # (wall time, new TTL)
        self.reply_tos = Counter()   # TOS byte of the replies -> count
        self.resend_ms = {}    # TCP: round -> handshake time of a resent one (direction)
        self.rtt = []          # index = round; float ms, None = lost, RESENT, ... = pending
        self.late = 0          # replies that came after the timeout
        self.lost_at = 0       # wall time the last probe was declared lost (dashboard flash)
        self.fastest = None    # fastest TCP handshake so far, ms


class Prober:
    """Probes every target once per round: ICMP echo over an unprivileged ICMP socket,
    a TCP handshake for targets with a port (measures what real traffic sees, even
    where ICMP is deprioritized), or a UDP request (DNS / STUN) that the server answers."""

    def __init__(self, targets, interval, timeout=1.0, tcp_timeout=1.9):
        self.targets, self.interval, self.timeout = targets, interval, timeout
        # a TCP probe waits for one resend (macOS resends the SYN after 1 s)
        self.tcp_timeout = tcp_timeout if any(t.port for t in targets) else timeout
        # Each ICMP target gets its own identifier, so replies are matched by
        # (identifier, seq) and still count when a device answers from another address.
        base = os.getpid() & 0xFF00
        self.idents = {t.name: (base + i) & 0xFFFF for i, t in enumerate(targets)}
        self.by_ident = {self.idents[t.name]: t for t in targets}
        # UDP: one connected socket per target; its probes are pending as (name, seq)
        self.udp_socks = {}
        for t in targets:
            if t.udp:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.setblocking(False)
                s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 18)
                with contextlib.suppress(OSError):     # no route now: the sends will fail
                    s.connect((t.addr, t.udp))
                self.udp_socks[s] = t
                self.by_ident[t.name] = t
        self.udp_sock_of = {t.name: s for s, t in self.udp_socks.items()}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        self.sock.settimeout(0.2)
        # the kernel stamps each reply on arrival, so the RTT stays exact even when this
        # process reads it late; a big buffer holds replies while it's busy
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.sock6 = None
        if any(t.v6 for t in targets):
            self.sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6)
            self.sock6.settimeout(0.2)
            self.sock6.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
            self.sock6.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            for opt in (socket.IPV6_RECVHOPLIMIT, getattr(socket, "IPV6_RECVTCLASS", 35)):
                with contextlib.suppress(OSError):
                    self.sock6.setsockopt(socket.IPPROTO_IPV6, opt, 1)
        self.tos = 0           # TOS currently set on the ICMP socket
        # the probes' own traffic in kbit/s, each direction
        per_round = sum(map(probe_bytes, targets))
        self.probe_kbps = per_round * 8 / 1000 / interval
        # measurement quality per minute: [minute start, worst send delay ms, worst read
        # delay ms, replies read too late]
        self.quality = []
        self.expired = {}      # (ident, wire_seq) -> wall send time, of probes declared lost
        self.misread = []      # wall times of replies that came in time but were read too late
        self.send_t = []       # wall-clock send time per round
        self.pending = {}      # (ident, wire_seq) -> (round, perf_counter at send)
        self.tcp_pending = {}  # socket -> (target, round, perf_counter at send)
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.start_t = None
        self.slept = None      # (wall time asleep, wall time awake) if the Mac slept
        self.traffic = []      # (time, bytes in, bytes out, input errors) of this Mac, per second
        self.status_runs = 0
        self.clock_checks = []     # (time, offset s, uncertainty s) of this Mac's clock
        self.keep = None       # rounds still valid after a sleep
        self.stream = []       # UDP stream tests: dicts with STREAM_FIELDS
        self.stream_windows = []   # (start, end) wall times around them, in order
        self.stream_now = None     # start of the stream test running now

    def _quality(self, now):
        """This minute's row of the measurement quality log."""
        m = now // 60 * 60
        if not self.quality or self.quality[-1][0] != m:
            self.quality.append([m, 0.0, 0.0, 0])
        return self.quality[-1]

    def run(self):
        threading.Thread(target=self._recv_loop, daemon=True).start()
        if self.sock6:
            threading.Thread(target=self._recv_loop, args=(True,), daemon=True).start()
        threading.Thread(target=self._tcp_loop, daemon=True).start()
        if self.udp_socks:
            threading.Thread(target=self._udp_loop, daemon=True).start()
        threading.Thread(target=self._send_loop, daemon=True).start()

    def _send_loop(self):
        t0 = time.perf_counter()
        self.start_t = time.time()
        n = 0
        while not self.stop.is_set():
            wait = t0 + n * self.interval - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
            elif wait < -self.interval:
                t0 -= wait     # fell behind: resume from now instead of bursting to catch up
            if wait < 0:
                q = self._quality(time.time())
                q[1] = max(q[1], -wait * 1000)
            if self.send_t and (time.time() - self.send_t[-1]) - (time.perf_counter() - last) > 5:
                # The Mac slept (lid closed, empty battery): the wall clock jumped while
                # perf_counter stood still. Rounds around the sleep would count as lost,
                # so keep only those that finished well before it, and stop the test.
                with self.lock:
                    asleep = self.send_t[-1]
                    self.slept = (asleep, time.time())
                    self.keep = bisect.bisect_left(self.send_t, asleep - self.tcp_timeout - 2)
                self.stop.set()
                break
            last = time.perf_counter()
            seq = n & 0xFFFF
            wall = time.time()
            payload = struct.pack("!d", wall) + b"netdiag-probe-pad"
            with self.lock:
                self.send_t.append(time.time())
                for t in self.targets:
                    t.rtt.append(...)  # Ellipsis = in flight
                    if t.port:
                        self._send_tcp(t, n)
                        continue
                    if t.udp:
                        self._send_udp(t, n, seq)
                        continue
                    ident = self.idents[t.name]
                    # a big probe: pad to the IP packet size (20 bytes IP + 8 ICMP header)
                    data = payload.ljust(t.size - 28, b"\0") if t.size else payload
                    if t.v6:     # the kernel fills in the ICMPv6 checksum
                        pkt, sock, dest = (struct.pack("!BBHHH", 128, 0, 0, ident, seq) + data,
                                           self.sock6, (t.addr, 0, 0, 0))
                    else:
                        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
                        pkt, sock, dest = (struct.pack("!BBHHH", 8, 0, icmp_checksum(hdr + data),
                                                       ident, seq) + data, self.sock, (t.addr, 0))
                        if t.tos != self.tos:
                            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, t.tos)
                            self.tos = t.tos
                    self.pending[(ident, seq)] = (n, time.time())    # right before sending
                    try:
                        sock.sendto(pkt, dest)
                    except OSError:
                        t.rtt[n] = None   # no route / network down
                        self.pending.pop((ident, seq), None)
                self._expire(n)
            n += 1

    def _send_tcp(self, t, n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setblocking(False)
        # close with RST instead of FIN: no TIME_WAIT pile-up at 20 connections/s
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        if t.tos:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, t.tos)
        t0 = time.perf_counter()
        err = s.connect_ex((t.addr, t.port))
        if err not in (0, errno.EINPROGRESS):
            t.rtt[n] = None
            s.close()
            return
        self.tcp_pending[s] = (t, n, t0)

    def _send_udp(self, t, n, seq):
        sock = self.udp_sock_of[t.name]
        self.pending[(t.name, seq)] = (n, time.time())
        try:
            sock.send(udp_request(t, seq))
        except OSError:
            t.rtt[n] = None       # no route / network down
            self.pending.pop((t.name, seq), None)
            with contextlib.suppress(OSError):    # the route may be back by the next round
                sock.connect((t.addr, t.udp))

    def _udp_loop(self):
        socks = list(self.udp_socks)
        while not self.stop.is_set():
            try:
                ready, _, _ = select.select(socks, [], [], 0.2)
            except (OSError, ValueError):
                time.sleep(0.05)
                continue
            for sock in ready:
                t = self.udp_socks[sock]
                try:
                    data, anc, _, _ = sock.recvmsg(2048, 256)
                except OSError:       # e.g. "port unreachable" from an earlier probe
                    continue
                read = now = time.time()
                for lvl, typ, d in anc:
                    if lvl == socket.SOL_SOCKET and typ == SCM_TIMESTAMP and len(d) >= 12:
                        sec, usec = struct.unpack("qi", d[:12])
                        now = sec + usec / 1e6
                seq = udp_reply_seq(t, data)
                if seq is not None:
                    self._answered(t, (t.name, seq), now, read)

    def _tcp_loop(self):
        while not self.stop.is_set():
            with self.lock:
                socks = list(self.tcp_pending)
            if not socks:
                time.sleep(0.01)
                continue
            try:
                _, writable, _ = select.select([], socks, [], 0.002)
            except (OSError, ValueError):
                continue
            now = time.perf_counter()
            with self.lock:
                for s in writable:
                    p = self.tcp_pending.pop(s, None)
                    if p is None:
                        continue
                    t, n, t0 = p
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    # "connection refused" is an answer too: the packet made it there and back.
                    # A handshake that took >= 0.9 s only completed because the OS resent the
                    # SYN after its 1 s timeout, i.e. the first SYN or SYN-ACK was lost. Some
                    # servers (Google) resend a lost SYN-ACK after only ~300 ms: an answer
                    # 250 ms slower than this target's fastest one is such a resend, too.
                    # Both count as RESENT; no answer even after that is lost.
                    ms = (now - t0) * 1000
                    if err not in (0, errno.ECONNREFUSED):
                        t.rtt[n], t.lost_at = None, time.time()
                    elif ms < 900 and ms < (t.fastest or ms) + 250:
                        t.fastest = min(t.fastest or ms, ms)
                        t.rtt[n] = ms
                    else:
                        t.rtt[n], t.lost_at = RESENT, time.time()
                        t.resend_ms[n] = ms      # when: tells whose resend it was
                    s.close()

    def _expire(self, n):
        cutoff = n - int(self.timeout / self.interval) - 1
        for key, (rnd, sent) in list(self.pending.items()):
            if rnd <= cutoff:
                del self.pending[key]
                self.expired[key] = sent
                t = self.by_ident[key[0]]
                t.rtt[rnd], t.lost_at = None, time.time()
        if n % 100 == 0:       # forget expired probes after 10 s (wire seqs wrap around)
            old = time.time() - 10
            self.expired = {k: v for k, v in self.expired.items() if v > old}
        cutoff = n - int(self.tcp_timeout / self.interval) - 1
        for s, (t, rnd, _) in list(self.tcp_pending.items()):
            if rnd <= cutoff:
                del self.tcp_pending[s]
                t.rtt[rnd], t.lost_at = None, time.time()
                s.close()

    def _recv_loop(self, v6=False):
        sock = self.sock6 if v6 else self.sock
        while not self.stop.is_set():
            try:
                data, anc, _, _ = sock.recvmsg(4096, 256)
            except socket.timeout:
                continue
            except OSError:
                continue
            now = read = time.time()
            ttl = tos = None
            for lvl, typ, d in anc:
                if lvl == socket.SOL_SOCKET and typ == SCM_TIMESTAMP and len(d) >= 12:
                    sec, usec = struct.unpack("qi", d[:12])
                    now = sec + usec / 1e6
                elif lvl == socket.IPPROTO_IPV6 and typ == IPV6_HOPLIMIT and d:
                    ttl = d[0]
                elif lvl == socket.IPPROTO_IPV6 and typ == IPV6_TCLASS and d:
                    tos = d[0]
            # IPv4 replies come with their IP header: TOS and TTL are in there
            ihl = (data[0] & 0x0F) * 4 if not v6 and data and data[0] >> 4 == 4 else 0
            if ihl:
                tos, ttl = data[1], data[8]
            if len(data) < ihl + 8:
                continue
            typ, _, _, ident, seq = struct.unpack("!BBHHH", data[ihl:ihl + 8])
            t = self.by_ident.get(ident)
            if typ != (129 if v6 else 0) or t is None:
                continue
            if ttl is not None and ttl != t.ttl:
                if t.ttl is not None:
                    t.ttl_changes.append((now, ttl))
                t.ttl = ttl
            if tos is not None:
                t.reply_tos[tos] += 1
            self._answered(t, (ident, seq), now, read)

    def _answered(self, t, key, now, read):
        """A reply to the pending probe `key` arrived at `now` (kernel time), read at `read`."""
        q = self._quality(read)
        q[2] = max(q[2], (read - now) * 1000)
        with self.lock:
            p = self.pending.pop(key, None)
            if p is None:
                sent = self.expired.pop(key, None)
                if sent is not None and now - sent < self.timeout:
                    # answered in time, but this Mac was too busy to read it before the
                    # timeout: the tool's fault, not the network's
                    self.misread.append(sent)
                    self._quality(read)[3] += 1
                else:
                    t.late += 1
                return
            t.rtt[p[0]] = (now - p[1]) * 1000

    def done_rounds(self):
        """Number of leading rounds whose result is final for every target."""
        with self.lock:
            n = len(self.send_t)
            if not n:
                return 0
            done = max(0, n - int(max(self.timeout, self.tcp_timeout) / self.interval) - 1)
            return done if self.keep is None else min(done, self.keep)


# ---------------------------------------------------------------- event classification

def classify(bad, targets, link_label):
    """Which segment does a set of failing targets in one round point at?"""
    hops = sorted((t for t in targets if t.rank < RANK_DEST), key=lambda t: t.rank)
    dests = [t for t in targets if t.rank == RANK_DEST]
    names = {t.name for t in bad}
    router = next((t for t in hops if t.rank == RANK_ROUTER), None)
    if router and router.name in names:
        return "local", f"{link_label} ({router.name} affected)"
    bad_dests = [d for d in dests if d.name in names]
    if dests and len(bad_dests) == len(dests):
        prev = router
        for i, h in enumerate(hops):
            if h.rank == RANK_ROUTER:
                continue
            if all(x.name in names for x in hops[i:]):
                return (segment_for(prev.rank if prev else -1, h.rank),
                        f"between {prev.name if prev else 'you'} and {h.name}")
            prev = h
        return (segment_for(prev.rank if prev else -1, RANK_DEST),
                f"beyond {prev.name if prev else 'you'}")
    bad_hops = [h for h in hops if h.name in names]
    if bad_hops and bad_dests or len({d.addr for d in bad_dests}) >= 2:
        # A drop shorter than a round hits only the probes in flight at that moment,
        # so a real outage can miss some targets; list everything that was hit.
        hit = sorted(bad, key=lambda t: (t.rank, t.port or 0))
        return "partial", f"{len(hit)} of {len(targets)} lost: {', '.join(t.name for t in hit)}"
    if bad_dests:
        return "onedest", f"only {', '.join(d.name for d in bad_dests)}"
    return "ratelimit", f"only {', '.join(sorted(names))} (ICMP rate-limit, harmless)"


def segment_for(prev_rank, next_rank):
    """Segment key for the link between two targets on the path (-1 = this Mac)."""
    if prev_rank < 0:
        return "local"
    if next_rank >= RANK_DEST:
        return "upstream"
    if prev_rank == RANK_ONT:
        return "fiber"
    if prev_rank == RANK_ROUTER:
        return "wan"
    return "isp"


# Texts for the default setup: the ISP's box is modem + router in one.
SEGMENT_TEXT = {
    "local": "your Wi-Fi / LAN link to the home router",
    "wan": "your internet line between the home router and the ISP's first router "
           "(fiber: the box's optical side, splice / fiber cable, OLT; "
           "cable/DSL: modem, line, CMTS/DSLAM; if your ISP rents the line from another "
           "operator, also that operator's access network and the hand-over to your ISP)",
    "fiber": "between the ONT and the ISP (fiber line / ISP's OLT)",
    "isp": "inside the ISP's network, between two of its routers",
    "upstream": "beyond the traced hops (ISP core / internet)",
    "onedest": "a single internet destination only",
    "partial": "a short loss that hit several hops / destinations at once, but not all of them",
    "ratelimit": "an intermediate hop rate-limiting ICMP (harmless)",
    "unclear": "somewhere before the first hop that answered: the devices in between "
               "didn't answer any probe, so it can't be narrowed down",
}

# Short labels for the dashboard and the per-segment table.
SEGMENT_SHORT = {
    "local": "Wi-Fi / LAN",
    "wan": "internet line (router ↔ ISP)",
    "fiber": "fiber (ONT ↔ ISP)",
    "isp": "ISP network",
    "upstream": "beyond traced hops",
    "onedest": "single destination",
    "partial": "short loss, several targets",
    "ratelimit": "hop rate-limit (harmless)",
    "unclear": "before first answering hop",
}

ADVICE = {
    "local": "Fix the local link first: on Wi-Fi see the Wi-Fi findings below (AWDL, "
             "scans, co-channel networks); on Ethernet swap cable/port/adapter.",
    "wan": "Your Wi-Fi/LAN is clean; the loss starts where the line leaves your box. On "
           "fiber: check that the fiber patch cable is firmly plugged in and not kinked or "
           "bent tightly (keep bends wider than a few cm, don't pinch it under furniture or "
           "doors). On cable/DSL: check the coax/phone cable and splitters. Look at the box's "
           "status page / LEDs for line errors or signal levels, and restart the box. If the "
           "loss stays, report it to the ISP's fault hotline with this data. The line and "
           "the ISP's box are theirs to measure and fix.",
    "fiber": "The ONT answers but the ISP's side doesn't: optical line or ISP OLT problem. "
             "Report it to the ISP with this data.",
    "isp": "Your line is clean; packets get lost between two of the ISP's own routers "
           "(congestion or a faulty link in their network). Report it to the ISP with this data "
           "and the hop addresses.",
    "upstream": "Your line and the traced ISP hops are clean; the loss happens deeper in "
                "the ISP network or beyond. Report it to the ISP with this data.",
    "onedest": "Only one internet host loses packets: most likely that host rate-limits "
               "ICMP. Not a problem with your connection.",
    "partial": "Real loss on a shared part of the path; the loss rates per hop show where it "
               "starts. Keep it running for a clearer verdict.",
    "unclear": "Make the devices before that hop answer and run again. On macOS, give your "
               "terminal app access in System Settings → Privacy & Security → Local Network.",
}

# Overrides when a separate ONT/modem with its own IP sits between router and fiber.
SEPARATE_ONT_TEXT = {
    "local": "your Wi-Fi / LAN link to the router",
    "wan": "between the router and the ONT (router WAN port, Ethernet cable, ONT)",
}
SEPARATE_ONT_SHORT = {"local": "Wi-Fi / LAN", "wan": "router ↔ ONT"}
# Overrides when this machine is plugged directly into the ONT (no home router).
DIRECT_ONT_TEXT = {
    "local": "the cable / Ethernet adapter between this computer and the ONT",
    "wan": "the fiber line: ONT optics, fiber / splice, the access network and the "
           "hand-over to the ISP's first router",
}
DIRECT_ONT_SHORT = {"local": "cable Mac ↔ ONT", "wan": "fiber line (ONT ↔ ISP)"}
DIRECT_ONT_ADVICE = {
    "local": "Loss already happens between this computer and the ONT: swap the cable and "
             "the Ethernet adapter, and check the ONT's LAN port.",
    "wan": "This computer is plugged straight into the ONT and the cable to it is clean, "
           "so the loss is on the fiber side: ONT, fiber / splice, the access network or the "
           "hand-over to the ISP. Your home network and router are ruled out. Report it to the "
           "ISP with this data, ideally with the ONT's optical values and error counters.",
}

SEPARATE_ONT_ADVICE = {
    "wan": "Your own link is clean. Check the cable between router and ONT and the router's "
           "WAN port/logs, then restart the ONT.",
}


class EventTracker:
    """Turns finalized probe rounds into merged loss / spike events."""

    def __init__(self, prober, link_label):
        self.p, self.link = prober, link_label
        self.done = 0
        self.events = []            # dicts
        self.open = {}              # kind -> event dict being extended
        self.windows = {t.name: deque(maxlen=2000) for t in prober.targets}
        self.base = {}              # target name -> rolling p50
        self.dead = set()           # targets that don't answer at all (ignored)
        self.loss_t = []            # send times of rounds where something was lost
        self.lost = Counter()       # target name -> lost probes so far
        self.resent = Counter()     # target name -> TCP probes answered only after a resend
        self.hist = {t.name: {} for t in prober.targets}    # see update()
        # real-time view: probes standing in for a call / game stream (STUN, else the other
        # UDP probes, else ping to the destinations): per target [rounds, lost, > 40 ms late,
        # > 80 ms late], and the gaps (lost or > 80 ms late in a row) by length in rounds
        main = [t for t in prober.targets if not t.extra and t.rank == RANK_DEST]
        self.rt_targets = ([t for t in main if t.udp and t.udp != DNS_PORT]
                           or [t for t in main if t.udp] or [t for t in main if is_icmp(t)])
        self.rt = {t.name: [0, 0, 0, 0] for t in self.rt_targets}
        self.gaps, self.gap_run = Counter(), Counter()
        self.stream_rounds = 0      # rounds during a stream test (left out of the analysis)
        # quiet vs load: {"quiet" / a stream test's load / a traffic level: {probe group:
        # [probes, lost, {ms slower than quiet: count}]}}, see _tally_load
        self.load, self.load_rounds = {}, Counter()
        self._level_wait = deque()  # rounds waiting for this Mac's traffic of their second
        hops = [t for t in prober.targets if not t.extra and RANK_HOP <= t.rank < RANK_DEST
                and is_icmp(t)]
        groups = [("home network", [t for t in prober.targets if not t.extra and t.rank <= RANK_ONT
                                    and is_icmp(t)]),
                  ("ISP first hop", [min(hops, key=lambda t: t.rank)] if hops else []),
                  ("internet", [t for t in main if not t.udp or t.udp == DNS_PORT]),
                  ("calls (STUN)", [t for t in main if t.udp and t.udp != DNS_PORT])]
        self.load_groups = [(g, m) for g, m in groups if m]
        self.tz = time.localtime().tm_gmtoff      # buckets start on the local minute
        # per round with a loss on the ISP side (after the home router / ONT): (send time,
        # share of those targets) for ICMP lost, TCP lost, TCP resent and UDP lost
        self.isp_loss = {"icmp": [], "tcp_lost": [], "tcp_resent": [], "udp": []}
        self.periodic, self._period_at = None, 0
        self.scroll, self.seen, self.page = 0, 0, 1    # dashboard: events list position
        self.show_help = False      # dashboard: the explanation of the interval table (h key)
        self.view = 0               # dashboard: index into VIEWS (1-7, ←/→, Tab)
        self.trend_sel = None       # dashboard: highlighted line in a trend tab (↑/↓)
        self.view_scroll = 0        # dashboard: lines scrolled down on a page taller than the screen
        self.out_dir = ""

    def update(self, progress=None):
        upto = self.p.done_rounds()
        # the extra probes (packet size, marking, IPv6) only get counted, they stay out of
        # the events and the loss analysis
        targets = [t for t in self.p.targets if not t.extra]
        for n in range(self.done, upto):
            if progress and n % 5000 == 0:
                progress(n / upto, "finding the loss events")
            if n in (40, 200) or (n and n % 1000 == 0):
                # a device that ignores this probe type would look like a permanent outage
                w = min(n, 200)
                silent = {t.name for t in targets
                          if sum(1 for v in t.rtt[n - w:n] if v is None) >= 0.9 * w}
                # if nothing answered, that's an outage, not devices ignoring the probe type
                if len(silent) < len(targets):
                    self.dead = silent
            # per minute and target: [rounds, lost, resent, resent quickly (by the server),
            # RTTs in 0.5 ms bins], for the Trends views
            b = int((self.p.send_t[n] + self.tz) // TREND_S)
            # during a stream test the probes feel its load: they're compared in the Tests
            # tab (quiet vs load), but stay out of events, the loss over time, the timers, the
            # trends and the real-time view, which all describe the quiet line
            ts = self.p.send_t[n]
            w = self.p.stream_windows
            i = bisect.bisect_right(w, (ts, math.inf)) - 1
            loaded = i >= 0 and ts < w[i][1]
            self.stream_rounds += loaded
            for t in self.p.targets:
                v = t.rtt[n]
                if v is None:
                    self.lost[t.name] += 1
                elif v is RESENT:
                    self.resent[t.name] += 1
                if loaded:
                    continue
                h = self.hist[t.name].get(b)
                if h is None:
                    # [rounds, lost, resent, resent quickly, RTT bins, > 40 ms late, > 80 ms late]
                    h = self.hist[t.name][b] = [0, 0, 0, 0, Counter(), 0, 0]
                h[0] += 1
                if v is None:
                    h[1] += 1
                elif v is RESENT:
                    h[2] += 1
                    h[3] += t.resend_ms.get(n, 1000) < 900
                elif isinstance(v, float):
                    h[4][int(v * 2)] += 1          # 0.5 ms bins
            # quiet vs load: by the stream test running, and by this Mac's measured traffic
            self._tally_load(w[i][2] if loaded else "quiet", n)
            self._level_wait.append(n)
            alive = [t for t in targets if t.name not in self.dead]
            if loaded:      # a gap doesn't run on across a stream test
                for name in list(self.gap_run):
                    self.gaps[self.gap_run.pop(name)] += 1
            else:
                for t in self.rt_targets:
                    if t.name in self.dead:
                        continue
                    v, base, c = t.rtt[n], self.base.get(t.name), self.rt[t.name]
                    late = isinstance(v, float) and base is not None and v - base
                    c[0] += 1
                    c[1] += v is None
                    c[2] += bool(late and late > 40) or v is None
                    c[3] += bool(late and late > 80) or v is None
                    h = self.hist[t.name][b]
                    h[5] += bool(late and late > 40)
                    h[6] += bool(late and late > 80)
                    if v is None or (late and late > 80):
                        self.gap_run[t.name] += 1
                    elif self.gap_run[t.name]:
                        self.gaps[self.gap_run.pop(t.name)] += 1
            lost = [] if loaded else [t for t in alive if is_lost(t.rtt[n])]
            spiky = []
            for t in alive:
                v = t.rtt[n]
                if isinstance(v, float):
                    b = self.base.get(t.name)
                    # same rule as the yellow bars in the dashboard
                    if b and is_icmp(t) and v > b + SPIKE_MS and not loaded:
                        spiky.append(t)
                    if not loaded:     # the baseline is the unloaded line
                        self.windows[t.name].append(v)
            if lost:
                self.loss_t.append(self.p.send_t[n])
                # ISP side = everything after the home router / ONT
                icmp = [t for t in alive if t.rank > RANK_ONT and is_icmp(t)]
                tcp = [t for t in alive if t.rank > RANK_ONT and t.port]
                udp = [t for t in alive if t.rank > RANK_ONT and t.udp]
                for key, group, test in (("icmp", icmp, lambda v: v is None),
                                         ("tcp_lost", tcp, lambda v: v is None),
                                         ("tcp_resent", tcp, lambda v: v is RESENT),
                                         ("udp", udp, lambda v: v is None)):
                    bad = sum(1 for t in group if test(t.rtt[n]))
                    if bad:
                        self.isp_loss[key].append((self.p.send_t[n], bad / len(group)))
            self._feed("loss", n, lost, alive)
            self._feed("spike", n, spiky, alive)
            for name, w in self.windows.items():
                if len(w) >= 20 and (n % 200 == 0 or name not in self.base):
                    self.base[name] = statistics.median(w)
        # this Mac's traffic is sampled every second: a round counts once its second is in
        while self._level_wait:
            n = self._level_wait[0]
            level = self._traffic_level(self.p.send_t[n])
            if level is None and self.p.traffic and self.p.traffic[-1][0] <= self.p.send_t[n] \
                    and not getattr(self.p, "replay", False):
                break           # not measured yet
            self._level_wait.popleft()
            if level:
                self._tally_load(level, n)
        self.done = max(self.done, upto)

    def _tally_load(self, key, n):
        """Count round n for a load state (or traffic level): per probe group [probes,
        lost, {ms slower than the quiet median: count}, rounds, rounds with a loss]. Rounds
        with a loss decide whether loss differs: one short outage hits all probes of a round."""
        st = self.load.setdefault(key, {})
        self.load_rounds[key] += 1
        for group, members in self.load_groups:
            g = st.get(group)
            if g is None:
                g = st[group] = [0, 0, Counter(), 0, 0]
            lost0 = g[1]
            for t in members:
                if t.name in self.dead:
                    continue
                v = t.rtt[n]
                g[0] += 1
                if is_lost(v):
                    g[1] += 1
                elif isinstance(v, float) and t.name in self.base:
                    g[2][round(v - self.base[t.name])] += 1
            g[3] += 1
            g[4] += g[1] > lost0

    def _traffic_level(self, ts):
        """This Mac's traffic (down + up, without the probes) in the second around ts, as a
        level from TRAFFIC_LEVELS; None if not measured."""
        tr = self.p.traffic
        j = bisect.bisect_left(tr, (ts,))
        if not 0 < j < len(tr):
            return None
        a, b = tr[j - 1], tr[j]
        mbps = (b[1] - a[1] + b[2] - a[2]) * 8 / 1e6 / max(0.1, b[0] - a[0]) - 2 * self.p.probe_kbps / 1000
        return next(label for label, top in TRAFFIC_LEVELS if mbps < top)

    def _feed(self, kind, n, bad, alive):
        ev = self.open.get(kind)
        gap = max(1, int(0.25 / self.p.interval))   # merge rounds closer than 250 ms
        if bad:
            seg, _ = classify(bad, alive, self.link)
            if ev and ev["seg"] == seg and n - ev["last"] <= gap:
                ev["last"] = n
                ev["rounds"] += 1
                ev["targets"] |= {t.name for t in bad}
                if kind == "spike":
                    ev["peak"] = max(ev["peak"], max(t.rtt[n] for t in bad))
            else:
                ev = {"kind": kind, "seg": seg, "first": n, "last": n, "rounds": 1,
                      "t": self.p.send_t[n], "targets": {t.name for t in bad},
                      "peak": max(t.rtt[n] for t in bad) if kind == "spike" else None}
                self.open[kind] = ev
                self.events.append(ev)
            # just what failed, in path order (targets are sorted by hop)
            ev["desc"] = ", ".join(t.name for t in self.p.targets if t.name in ev["targets"])

    def period(self, force=False):
        """Recurring-loss check (see find_period), redone at most every 10 s while live."""
        if self.done and (force or time.time() - self._period_at > 10):
            self._period_at = time.time()
            self.periodic = find_period(self.loss_t, self.p.send_t[0],
                                        self.p.send_t[self.done - 1], self.p.interval,
                                        windows=[w[:2] for w in self.p.stream_windows])
        return self.periodic

    def tally(self, kind="loss"):
        c = Counter()
        for e in self.events:
            if e["kind"] == kind:
                c[e["seg"]] += 1
        return c


# ---------------------------------------------------------------- live dashboard

SPARK = " ▁▂▃▄▅▆▇█"
SPIKE_MS = 20       # extra delay over a target's median that counts as a latency spike
# dark yellow (256-color): still readable on light backgrounds, unlike plain yellow
WARN = "38;5;178"
GREY = "38;5;243"
HELP = "38;5;249"   # explanations: softer than normal text, brighter than GREY   # darker than the terminal's "bright black", readable on light backgrounds


def color(s, code, enabled):
    return f"\x1b[{code}m{s}\x1b[0m" if enabled else s


def probe_label(t):
    kind = (f"tcp:{t.port}" if t.port else f"udp:{t.udp}" if t.udp else "icmpv6" if t.v6
            else "icmp")
    return kind + (f", {t.size} bytes" if t.size else "") + (f", TOS 0x{t.tos:02x}" if t.tos else "")


ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def fit(line, width):
    """Cut a line to `width` visible characters; color codes don't count."""
    out, vis, pos = [], 0, 0
    for m in ANSI_RE.finditer(line):
        chunk = line[pos:m.start()][:max(0, width - vis)]
        out.append(chunk)
        vis += len(chunk)
        out.append(m.group())
        pos = m.end()
    out.append(line[pos:][:max(0, width - vis)])
    return "".join(out) + "\x1b[0m"


def spark_cells(t, end, n_cols, per_col, base):
    """One column per second: (ping cells, loss cells). Ping = how far the highest RTT of
    that second is above the target's median; loss = how many probes got lost (1-9, # for 10+),
    yellow if TCP resent all of them."""
    ping, loss = [], []
    for c in range(n_cols):
        a = end - (n_cols - c) * per_col
        b = a + per_col
        if b <= 0:
            ping.append((" ", None))
            loss.append((" ", None))
            continue
        vals = t.rtt[max(0, a):b]
        lost = sum(1 for v in vals if is_lost(v))
        hard = any(v is None for v in vals)
        loss.append((str(lost) if lost < 10 else "#", "1;31" if hard else WARN) if lost else (" ", None))
        nums = [v for v in vals if isinstance(v, float)]
        if not nums:
            ping.append((" ", None))
            continue
        # height = extra delay over the target's median in ms; normal jitter (< 5 ms) stays
        # a flat line so the losses stand out. Yellow = a spike, the same rule as the events
        # (TCP handshake timing is too uneven to call spikes, like there).
        if base and max(nums) - base > SPIKE_MS:
            ping.append((SPARK[8], WARN if is_icmp(t) else None))
            continue
        # otherwise a typical reply of that second (3rd quartile), not the single slowest of
        # up to 20, which would turn every bit of jitter into a bump
        extra = sorted(nums)[len(nums) * 3 // 4] - base if base else 0
        ping.append((SPARK[1 if extra < 5 else 2 if extra < 10 else 4], None))
    return ping, loss


def vis_len(s):
    return len(ANSI_RE.sub("", s))


INTERVAL_HELP = (
    "A device on the path may run a job every few seconds that briefly loses packets. Every "
    "interval in the range shown and every moment within it is tried. \"when\" = at which "
    "moment of the cycle the losses happen, as seconds of the clock: \"at :24.19 and :54.19 of "
    "every minute\" = 12:00:24.19, 12:00:54.19, 12:01:24.19, …; intervals that don't fit evenly "
    "into a minute show the clock time of their first loss. \"spread\" = how tightly the losses "
    "cluster around that moment; \"drift\" = how fast that moment moves (a device clock running "
    "slightly fast or slow; measured from 30 min); \"seen\" = in how many cycles there was a "
    "loss at that moment, \"expected\" = how many cycles would have a loss at that moment "
    "anyway, if the same number of losses happened at random times. \"Chance it's just luck\" "
    "says how rarely random loss alone would produce the best pattern found (taking into "
    "account that all intervals were searched): 1 in 10 000 or rarer is statistically "
    "significant, 1 in 1 000 possibly significant (a longer run will tell). The whole run lists "
    "those plus the best guesses up to 4 rows; the last minutes only those, or the best guess.")


def odds(p):
    """A probability as "1 in N" with a readable N."""
    if p >= 0.5:
        return "likely luck"
    if p < 1e-12:      # also catches p == 0 (underflow on very long runs)
        return "1 in over a trillion"
    n = 1 / p
    for limit, word in ((1e12, "trillion"), (1e9, "billion"), (1e6, "million")):
        if n >= limit:
            return "1 in over a trillion" if limit == 1e12 else f"1 in {n / limit:.0f} {word}"
    step = 10 ** max(0, int(math.log10(n)) - 1)     # two significant digits
    return f"1 in {round(n / step) * step:,.0f}".replace(",", " ")


def significance(c):
    """2 = statistically significant, 1 = possibly (a longer run would tell), 0 = not."""
    return 2 if c["p_adj"] <= 1e-4 and c["hits"] >= 4 else 1 if c["p_adj"] <= 1e-3 else 0


SIGNIFICANCE = [("statistically not significant", GREY), ("possibly significant", WARN),
                ("statistically significant", "1;31")]


def phase_drift(c, times):
    """How fast the moment of a timer moves, in seconds per hour (a device clock that runs
    a bit fast or slow), from a line fit through the hits. 0.0 = no measurable drift,
    None = too few hits or too short to tell (needs 30 min)."""
    P, ph, w = c["period"], c["phase"], c["window"]
    pts = [(t, (t - ph + P / 2) % P - P / 2) for t in times
           if abs((t - ph + P / 2) % P - P / 2) <= w / 2]
    if len(pts) < 8 or pts[-1][0] - pts[0][0] < 1800:
        return None
    mt = statistics.mean(t for t, _ in pts)
    md = statistics.mean(d for _, d in pts)
    var = sum((t - mt) ** 2 for t, _ in pts)
    slope = sum((t - mt) * (d - md) for t, d in pts) / var
    resid = sum((d - md - slope * (t - mt)) ** 2 for t, d in pts) / (len(pts) - 2)
    se = math.sqrt(resid / var)
    c["drift_fit"] = (mt, md, slope)       # where the moment is at any time (see at_timer)
    # only a trend clearly larger than its uncertainty counts
    return slope * 3600 if abs(slope) > 3 * se else 0.0


def interval_blocks(prober, tracker, use_color, window_s=300):
    """Regular loss intervals for the whole run and, once it's long enough, the last
    `window_s` seconds (where a drifting timer is now): blocks of lines (see period_scan)."""
    now = time.time()
    cache = getattr(tracker, "_intervals", None)
    busy = getattr(tracker, "_intervals_busy", None)
    # rescan every 5 s, less often on long runs (the scan grows with the run, the pattern
    # changes slowly): 1 min after 30 min
    every = max(5, (now - prober.send_t[0]) / 30) if prober.send_t else 5
    tracker._intervals_every = every
    if busy and busy.done():
        try:
            tracker._views = busy.result()
            tracker._intervals = (tracker._intervals_at, _interval_blocks(tracker._views, use_color))
        except Exception:
            tracker._intervals_at = now     # keep showing the previous result
        busy = tracker._intervals_busy = None
        cache = tracker._intervals
    if cache and (now - cache[0] < every or busy):
        return cache[1]
    done = tracker.done
    end = prober.send_t[done - 1] if done else now
    job = (list(tracker.loss_t), prober.send_t[0] if done else now, end, prober.interval, window_s,
           5, [w[:2] for w in prober.stream_windows])
    if cache is not None:
        # long runs take seconds to scan: do it in another process, so it neither holds up
        # the drawing nor takes CPU time (the interpreter lock) from the probe threads
        global _POOL
        if _POOL is None:
            _POOL = concurrent.futures.ProcessPoolExecutor(1, initializer=_ignore_sigint)
        tracker._intervals_busy, tracker._intervals_at = _POOL.submit(scan_views, *job), now
        return cache[1]
    tracker._views = scan_views(*job)
    tracker._intervals = (now, _interval_blocks(tracker._views, use_color))
    return tracker._intervals[1]


_POOL = None


def _ignore_sigint():
    signal.signal(signal.SIGINT, signal.SIG_IGN)     # Ctrl+C is the main process's business


def stream_grid(windows):
    """The stream tests' interval in whole seconds (None if fewer than 3 tests)."""
    starts = [w[0] for w in windows if w[1] > w[0]]
    if len(starts) < 3:
        return None
    return max(1, round(statistics.median(b - a for a, b in zip(starts, starts[1:]))))


def loaded_share(windows, start, end):
    """Share of [start, end] under a stream test's load."""
    busy = sum(max(0.0, min(b, end) - max(a, start)) for a, b, *_ in windows)
    return min(0.9, busy / max(1e-9, end - start))


def scan_views(loss_t, first, end, interval, window_s, guesses=5, windows=()):
    """Loss intervals for the whole run and, once it's long enough, the last `window_s`
    seconds (None: whole run only): [(label, start, end, interval, losses, candidates)].
    Candidates: all (possibly) significant ones, filled up to `guesses` with the best others."""
    views = [("whole run", first)]
    if window_s and end - first > 2 * window_s:   # the moment of a timer can drift
        views.append((f"last {window_s // 60} min", end - window_s))
    # stream tests: their rounds' losses aren't in loss_t, so only the quiet time counts. On
    # their own grid (every 23 s) the quiet part is always at the same moment of the cycle:
    # that interval and its multiples can't be told from the tests' rhythm, so skip them
    grid = stream_grid(windows)
    out = []
    for label, start in views:
        loaded = loaded_share(windows, start, end)
        times = [t for t in loss_t if t >= start]
        n = len([t for i, t in enumerate(times) if not i or t - times[i - 1] > 0.3])
        found, masked = [], 0.0
        while len(found) < 8:
            cands = period_scan(times, start, end, interval, masked=masked, loaded=loaded,
                                skip=grid)
            if not cands or (len(found) >= guesses and not significance(cands[0])):
                break       # the best guesses, plus any further (possibly) significant ones
            cands[0]["drift"] = phase_drift(cands[0], times)
            found.append(cands[0])
            # losses this interval explains don't count for the next candidate (a 30 s timer
            # would otherwise also show up as 20 s, 45 s, ... sharing some of its losses)
            c = cands[0]
            P, ph = c["period"], c["phase"]
            times = [t for t in times if abs((t - ph + P / 2) % P - P / 2) > c["window"]]
            # those losses' time is gone too, or the gaps left behind would make multiples
            # of this interval look regular
            masked = min(0.9, masked + 2 * c["window"] / P)
        out.append((label, start, end, interval, n, found))
    return out


def _interval_blocks(views, use_color):
    blocks = []
    for label, start, end, interval, n, found in views:
        sig = sum(1 for c in found if significance(c) == 2)
        maybe = sum(1 for c in found if significance(c) == 1)
        if not found:
            summary = "not enough losses to test yet"
        elif sig or maybe:
            summary = ", ".join(x for x in (
                sig and f"{sig} statistically significant interval{'s' * (sig != 1)}",
                maybe and f"{maybe} possibly significant") if x)
        else:
            summary = ("nothing statistically significant (best guesses below)"
                       if label == "whole run" else "nothing statistically significant (best guess below)")
        lo, hi = 1 if interval <= 0.2 else 5, int(min(300, (end - start) / 3))
        checked = f"intervals {lo}–{hi} s checked" if hi >= lo and n >= 4 else "nothing checked yet"
        out = [color(f"{label}: {n} losses in {(end - start) / 60:.1f} min", "1", use_color)
               + color(f" · {checked} · ", GREY, use_color) + summary]
        # the (possibly) significant ones; the whole run fills up to 4 rows with the best
        # guesses, the last minutes show just the best guess without any
        if label == "whole run":
            keep = []
            for c in found:
                if significance(c) or len(keep) < 4:
                    keep.append(c)
            found = keep
        else:
            found = [c for c in found if significance(c)] or found[:1]
        ats = [moment_text(c["period"], c["phase"], start) for c in found]
        aw = max([len(a) for a in ats] + [4])
        if found:
            out.append(color(f"  every  {'when':<{aw}} spread  drift       seen        "
                             "expected    chance it's just luck  result", GREY, use_color))
        for c, at in zip(found, ats):
            label, code = SIGNIFICANCE[significance(c)]
            exp = c["expected"]
            hit = f"{c['hits']:>3} of {c['cycles']:<4}  ~{exp:.0f}" if exp >= 1 else \
                f"{c['hits']:>3} of {c['cycles']:<4}  <1"
            d = c.get("drift")
            drift = f"{'-' if d is None else 'none' if d == 0 else f'{d * 1000:+.0f} ms/h':<10}"
            out.append(f"  {c['period']:>3} s  {at:<{aw}} {c['spread'] * 1000:>4.0f} ms  {drift}  {hit:<21}   "
                       f"{odds(c['p_adj']):<21}  "
                       + color(label, code, use_color))
        blocks.append(out)
    return blocks


# blue: loss at a regular timer, in the loss-over-time chart (the terminal's own blue).
TIMER_COLOR = "34"
# green: loss at any further timer
OTHER_TIMER_COLOR = "38;5;35"


def timer_color(k):
    """The color of the k-th timer: the first has its own, all others share one."""
    return OTHER_TIMER_COLOR if k else TIMER_COLOR


def as_bg(code):
    """A text color as a background (bold red: terminals show it as bright red)."""
    return {"1;31": "101", "34": "44"}.get(code) or code.replace("38;5;", "48;5;")


def at_timer(c, t):
    """Is a loss at time `t` one of timer candidate `c`'s (within its window around its
    moment, the same one the interval table uses, following the drift if there is one)?"""
    P = c["period"]
    d = (t - c["phase"] + P / 2) % P - P / 2
    if c.get("drift") and c.get("drift_fit"):
        mt, md, slope = c["drift_fit"]
        d -= md + slope * (t - mt)
    return abs(d) <= c["window"]


def loss_by_time(losses, start, end, interval, timers, size, windows=()):
    """Loss per wall-clock bucket of `size` seconds: [bucket start, probe rounds, lost probes
    (in rounds), of those per timer], from (time, share of the ISP-side probes lost) per round.
    A round at several timers' moments counts for the first."""
    off = time.localtime(start).tm_gmtoff        # buckets start on the local full hour
    first = (start + off) // size * size - off
    buckets = []
    b = first
    while b < end:
        buckets.append([b, max(1.0, (min(b + size, end) - max(b, start)) / interval), 0,
                        [0] * len(timers)])
        b += size
    for a, b, *_ in windows:      # rounds under a stream test's load don't count
        a, b = max(a, start), min(b, end)
        while a < b:
            i = int((a - first) // size)
            if not 0 <= i < len(buckets):
                break
            e = min(b, first + (i + 1) * size)
            buckets[i][1] -= (e - a) / interval
            a = e
    for row in buckets:
        row[1] = max(1.0, row[1])
    for t, share in losses:
        i = int((t - first) // size)
        if t < start or not 0 <= i < len(buckets):
            continue
        row = buckets[i]
        row[2] += share
        k = next((k for k, c in enumerate(timers) if at_timer(c, t)), None)
        if k is not None:
            row[3][k] += share
    return buckets


def bucket_size(start, end, width):
    """Seconds per chart column: 1 min on runs under an hour, else 10 min, coarser if that
    many columns don't fit `width`."""
    for size in ((60,) if end - start < 3600 else ()) + (600, 1200, 1800, 3600):
        if (end - start) / size + 2 <= width - 9:
            return size
    return 3600


def bar_chart(cols, start, use_color, height, axis, colors):
    """Stacked bars, one per time bucket: cols = [(bucket start, [% per part, bottom up])],
    `colors` the parts' colors. Where two parts meet inside a cell, the lower one is drawn
    on the upper one's color as background. The top cell of a bar can only have one color
    (above it is empty): the part with most of it."""
    peak = max(sum(c[1]) for c in cols) or 0.01
    rows = []
    for r in range(height - 1, -1, -1):
        row = ""
        for _, parts in cols:
            # where each part ends in this cell, in eighths (0 = below it, 8 = above it)
            ends, acc = [], 0
            for v in parts:
                acc += v
                ends.append(min(8, max(0, round(acc / peak * height * 8) - 8 * r)))
            if acc and not r:
                ends[-1] = max(1, ends[-1])       # any loss shows
            fill = ends[-1]
            share = [e - (ends[i - 1] if i else 0) for i, e in enumerate(ends)]
            inside = sorted(sorted(range(len(parts)), key=lambda i: -share[i])[:2])
            if not fill:
                row += " "
            elif fill == 8 and use_color and len(inside) == 2 and share[inside[0]] and share[inside[1]]:
                row += color(SPARK[ends[inside[0]]], f"{colors[inside[0]]};{as_bg(colors[inside[1]])}", True)
            else:
                row += color(SPARK[fill], colors[max(range(len(parts)), key=lambda i: share[i])],
                             use_color)
        # as wide as the axis below it at any size (100%: a full outage)
        top = f"{peak:.2f}" if peak < 10 else f"{peak:.1f}" if peak < 100 else f"{peak:.0f}"
        label = f"{top:>5}% ┤" if r == height - 1 else "       │"
        rows.append(color(label, GREY, use_color) + row)
    if axis:
        rows.append(color("       └" + "─" * len(cols), GREY, use_color))
    # clock times under the columns that start a full hour, and the start if there's room
    marks, free = [" "] * (len(cols) + 8), 0
    # labels on the full hours; with 1-minute columns every 10 minutes
    every = 10 if len(cols) > 1 and cols[1][0] - cols[0][0] < 600 else 60
    hours = [i for i, c in enumerate(cols) if c[0] >= start and time.localtime(c[0]).tm_min % every == 0]
    if not hours or hours[0] >= 6:
        hours.insert(0, 0)
    for i in hours:
        if i >= free:
            marks[8 + i:8 + i + 5] = time.strftime("%H:%M", time.localtime(max(cols[i][0], start)))
            free = i + 6
    rows.append(color("".join(marks).rstrip(), GREY, use_color))
    return rows


def loss_blocks(isp, start, end, interval, timers, size, use_color, live, windows=()):
    """ICMP, TCP and UDP loss of the ISP-side targets: [(title, chart columns, chart colors,
    legend, [(row label, legend color, label color, [% per hour])], hour starts)].
    Each is split into the regular timers and the rest; TCP's rest into resent and lost."""
    sig = [c for c in timers if significance(c) == 2]
    # live also shows the possibly significant timers (a longer run will tell)
    timers = [c for c in timers if significance(c) >= (1 if live else 2)]
    pct = lambda n, rounds: 100 * n / rounds
    by = lambda losses, ts, sz: loss_by_time(losses, start, end, interval, ts, sz, windows)

    def timer_rows(h):
        """per shown timer: its share per hour (h: loss_by_time with `timers`)"""
        rows = []
        for k, c in enumerate(timers):
            ok = significance(c) == 2
            rows.append((f"every {c['period']} s" + ("" if ok or not live else " (maybe)"),
                         timer_color(sig.index(c)) if ok else "", "" if ok else WARN,
                         [pct(x[3][k], x[1]) for x in h]))
        return rows

    def timer_legend(rest):
        return rest + (
            color("█", TIMER_COLOR, use_color) + f" at the timer every {sig[0]['period']} s" + (
                "   " + color("█", OTHER_TIMER_COLOR, use_color) + " at the other timers (every "
                + ", ".join(str(c["period"]) for c in sig[1:]) + " s)" if sig[1:] else "")
            if sig else color("no statistically significant timer found", GREY, use_color))

    def at(x, k=None):
        """a bucket's loss at the first timer (k=0), at the others (k=1), at any (None)"""
        return sum(x[3]) if k is None else x[3][0] if not k else sum(x[3][1:])

    out = []
    if isp["icmp"] or not (isp["tcp_lost"] or isp["tcp_resent"] or isp.get("udp")):
        b = by(isp["icmp"], sig, size)
        h = by(isp["icmp"], timers, 3600)
        rows = [("loss", "", "1", [pct(x[2], x[1]) for x in h]),
                ("random", "1;31", "", [pct(x[2] - at(x), x[1]) for x in h])] + timer_rows(h)
        legend = timer_legend(color("█", "1;31", use_color) + " random loss   ")
        # bottom up: the first timer, the other timers, the random rest
        out.append(("ICMP (ping)", [(x[0], [pct(at(x, 0), x[1]) if sig else 0, pct(at(x, 1), x[1]),
                                            pct(x[2] - at(x), x[1])]) for x in b],
                    (TIMER_COLOR, OTHER_TIMER_COLOR, "1;31"), legend, rows, [x[0] for x in h]))
    if isp["tcp_lost"] or isp["tcp_resent"]:
        lb, rb = by(isp["tcp_lost"], sig, size), by(isp["tcp_resent"], sig, size)
        lh, rh = by(isp["tcp_lost"], timers, 3600), by(isp["tcp_resent"], timers, 3600)
        # a timer's part: the probes lost or resent at its moments; resent and lost: the rest
        rest = ", random" if timers else ""
        rows = [("loss", "", "1", [pct(l[2] + r[2], l[1]) for l, r in zip(lh, rh)]),
                ("resent" + rest, WARN, "", [pct(r[2] - at(r), r[1]) for r in rh]),
                ("lost" + rest, "1;31", "", [pct(l[2] - at(l), l[1]) for l in lh])]
        rows += timer_rows([(l[0], l[1], l[2] + r[2], [a + c for a, c in zip(l[3], r[3])])
                            for l, r in zip(lh, rh)])
        legend = timer_legend(color("█", WARN, use_color) + " resent (answered after a resend)   "
                              + color("█", "1;31", use_color) + " lost (no answer even after a resend)"
                              + ("   " if sig else ""))
        if not sig:
            legend = legend.replace(color("no statistically significant timer found", GREY, use_color), "")
        # bottom up: the first timer, the other timers, lost, resent
        out.append(("TCP (handshakes)", [(l[0], [pct(at(l, 0) + at(r, 0), l[1]) if sig else 0,
                                                 pct(at(l, 1) + at(r, 1), l[1]),
                                                 pct(l[2] - at(l), l[1]), pct(r[2] - at(r), r[1])])
                                         for l, r in zip(lb, rb)],
                    (TIMER_COLOR, OTHER_TIMER_COLOR, "1;31", WARN), legend.rstrip(), rows,
                    [x[0] for x in lh]))
    if isp.get("udp"):
        b = by(isp["udp"], sig, size)
        h = by(isp["udp"], timers, 3600)
        rows = ([("loss", "", "1", [pct(x[2], x[1]) for x in h]),
                 ("random", "1;31", "", [pct(x[2] - at(x), x[1]) for x in h])] + timer_rows(h)
                if timers else [("loss", "1;31", "1", [pct(x[2], x[1]) for x in h])])
        legend = timer_legend(color("█", "1;31", use_color) + " random loss (UDP isn't resent: a "
                              "video call or game stream just misses it)   ")
        if not sig:
            legend = legend.replace(color("no statistically significant timer found", GREY, use_color), "").rstrip()
        out.append(("UDP (DNS, STUN: like calls, games)",
                    [(x[0], [pct(at(x, 0), x[1]) if sig else 0, pct(at(x, 1), x[1]),
                             pct(x[2] - at(x), x[1])]) for x in b],
                    (TIMER_COLOR, OTHER_TIMER_COLOR, "1;31"), legend, rows, [x[0] for x in h]))
    return out


def loss_over_time(isp, start, end, interval, timers, cols, use_color, live, height=5, windows=()):
    """The loss-over-time section: per protocol a chart and the loss per hour (live: next
    to each other, hours as columns; report: below each other, hours as rows)."""
    what = ("average loss of the targets after your router / ONT (the ISP side)"
            + (", quiet line only" if windows else ""))
    if live:
        # the protocols side by side if they fit, else fewer per row
        n = len(loss_blocks(isp, start, end, interval, [], 3600, False, True, windows))
        for per_row in range(n, 0, -1):
            width = (cols - 1) // per_row - (2 if per_row > 1 else 0)
            size = bucket_size(start, end, width)
            blocks = [_live_block(b, start, width, use_color, height)
                      for b in loss_blocks(isp, start, end, interval, timers, size, use_color, True,
                                           windows)]
            if per_row == 1 or all(max(map(vis_len, b)) <= width for b in blocks):
                break
        out = [headline(f"Loss over time · {what}, {size // 60} min per column", cols, use_color)]
        w = width + 4
        for i in range(0, len(blocks), per_row):
            out += ([""] if i else []) + [
                "".join(x + " " * (w - vis_len(x)) for x in row[:-1]) + row[-1]
                for row in itertools.zip_longest(*blocks[i:i + per_row], fillvalue="")]
        return out
    size = bucket_size(start, end, cols)
    out = [color(f"  {what}, {size // 60} min per column", HELP, use_color)]
    for title, chart, colors, legend, rows, hours in loss_blocks(
            isp, start, end, interval, timers, size, use_color, False, windows):
        out += ["", "  " + title] + bar_chart(chart, start, use_color, 5, True, colors)
        out += ["        " + legend, ""]
        out.append(color("  hour " + "".join(f"{r[0]:>{max(8, len(r[0]) + 2)}}" for r in rows),
                         GREY, use_color))
        for k, h in enumerate(hours):
            out.append(f"  {time.strftime('%H:%M', time.localtime(max(h, start)))}" + "".join(
                f"{r[3][k]:>{max(8, len(r[0]) + 2) - 1}.2f}%" for r in rows))
    return out


def _live_block(block, start, width, use_color, height=5):
    """One protocol: title, chart and loss per hour (hours as columns) side by side, or
    stacked if both don't fit `width`. The row labels double as the chart's legend."""
    title, chart, colors, _, rows, hours = block
    chart = bar_chart(chart, start, use_color, height, False, colors)
    lw = max(len(r[0]) for r in rows) + 4

    def table(n):
        out = [color(" " * lw + "".join(f"{time.strftime('%H:%M', time.localtime(max(h, start))):>7}"
                                        for h in hours[-n:]), GREY, use_color)]
        for label, block, code, vals in rows:
            head = (color("█ ", block, use_color) if block else "  ") + label
            out.append(color(head + " " * (lw - len(label) - 2), code, use_color and bool(code))
                       + "".join(f"{v:6.2f}%" for v in vals[-n:]))
        return out

    cw = max(map(vis_len, chart)) + 4
    head = [color(title, "1", use_color)]
    if cw + lw + 7 * len(hours) <= width:     # everything fits next to the chart
        right = table(len(hours))
        return head + [a + " " * (cw - vis_len(a)) + b for a, b in itertools.zip_longest(
            chart, right, fillvalue="")]
    return head + chart + table(max(1, (width - lw) // 7))


def differs(a, n, b, m):
    """Are a of n and b of m clearly different shares (two-proportion z-test, |z| > 3)?"""
    if not n or not m:
        return False
    p = (a + b) / (n + m)
    if p in (0, 1):
        return False
    return abs(a / n - b / m) / math.sqrt(p * (1 - p) * (1 / n + 1 / m)) > 3


def gap_buckets(interval):
    """Gap lengths in rounds for the real-time view: [(label, fewest, most rounds)]: a single
    probe, up to ~150 ms, up to ~450 ms, longer."""
    ms = interval * 1000
    a, b = max(1, int(160 // ms)), max(1, int(460 // ms))
    span = lambda lo, hi: f"{lo * ms:.0f} ms" if lo == hi else f"{lo * ms:.0f}–{hi * ms:.0f} ms"
    return [(span(1, 1), 1, 1), (span(2, a), 2, a), (span(a + 1, b), a + 1, b),
            (f"≥ {(b + 1) * ms:.0f} ms", b + 1, math.inf)]


def realtime_text(prober, tracker):
    """The real-time view: how much of a call / game stream would be lost or come too late,
    and how often it would freeze (gaps)."""
    c = [tracker.rt[t.name] for t in tracker.rt_targets if t.name not in tracker.dead]
    n = sum(x[0] for x in c)
    if not n:
        return None
    pc = lambda i: f"{100 * sum(x[i] for x in c) / n:.2f}%"
    iv = prober.interval
    gaps = tracker.gaps + Counter(v for v in tracker.gap_run.values() if v)
    parts = [f"{sum(v for k, v in gaps.items() if lo <= k <= hi)}× {label}"
             for label, lo, hi in gap_buckets(iv)]
    hours = n / len(c) * iv / 3600
    freezes = sum(v for k, v in gaps.items() if k * iv >= 0.1)
    names = ", ".join(t.label or KNOWN_HOSTS.get(t.addr, t.name) for t in tracker.rt_targets
                      if t.name not in tracker.dead)
    return (f"{names}: lost {pc(1)} · lost or > 40 ms late {pc(2)} (game streaming) · lost or "
            f"> 80 ms late {pc(3)} (video call) · gaps (lost or > 80 ms late in a row): "
            + ", ".join(parts) + (f", longest {max(gaps) * iv * 1000:.0f} ms" if gaps else "")
            + (f" · gaps of 100 ms or more (a visible freeze): {freezes / hours:.1f} per hour"
               if hours >= 0.1 else ""))


def stream_text(prober, tracker):
    """The stream tests so far: per load, how much of the stream got lost."""
    tests = prober.stream
    if not tests:
        return "running the first test" if prober.stream_now else None
    ok = [r for r in tests if not r["error"]]
    failed = len(tests) - len(ok)
    if not ok:
        return f"no server ran a test ({failed} tried; last: {tests[-1]['error']})"
    by = {}
    for r in ok:
        by.setdefault(stream_key(r), []).append(r)
    parts = []
    for key, rs in by.items():
        loss = [test_loss(r) for r in rs]
        worst = max(rs, key=test_loss)
        down = [r for r in rs if r["packets"]]
        glitches = sum(r["glitches"] or 0 for r in down)
        secs = sum(r["secs"] for r in down)
        slow = [r for r in rs if any(g is not None and g < 0.9 * r["rate_mbps"]
                                     for g in (r["got_mbps"], r["up_got_mbps"]))]
        parts.append(f"{DIR_ARROW[rs[0]['dir']]} {key}: {len(rs)}× lost median "
                     f"{statistics.median(loss):.2f}%, worst {test_loss(worst):.2f}% at "
                     f"{time.strftime('%H:%M', time.localtime(worst['start']))}"
                     + (f", glitches {3600 * glitches / secs:.0f} per hour" if secs else "")
                     + (f", {len(slow)}× didn't reach the rate (the line or the server is slower)"
                        if slow else ""))
    return (" · ".join(parts) + f" (glitch: 100 ms of the downstream that lost ≥ {GLITCH_PCT}%)"
            + (f" · {failed} found no free server" if failed else ""))


def more_loss(g, q, tests):
    """Did a probe group lose clearly more under a load (g) than quiet (q)? Rounds with a loss
    against the quiet rate: binomial tail under 1% after correcting for `tests` comparisons."""
    if not g or not q or not g[3] or not q[3]:
        return False
    p = (q[4] + 1) / (q[3] + 2)
    return g[4] / g[3] > p and binom_tail(g[3], g[4], p) * tests < 0.01


def load_tests(tracker):
    """Number of load × probe group comparisons (for the correction in more_loss)."""
    return max(1, (len(tracker.load) - 1) * len(tracker.load_groups))


def load_rows(tracker, use_color):
    """Quiet vs load: per load state (the stream tests, this Mac's own traffic) the probe
    groups' loss and how much slower they answered than on the quiet line."""
    groups = [g for g, _ in tracker.load_groups]
    if not tracker.load or len(tracker.load) < 2:
        return []
    def cell(g):
        if not g or not g[0]:
            return f"{'-':>8}{'':>12}"
        lat = ""
        c = g[2]
        if c:
            k, acc, n = sorted(c), 0, sum(c.values())
            p50 = p95 = None
            for v in k:
                acc += c[v]
                if p50 is None and acc >= n / 2:
                    p50 = v
                if acc >= 0.95 * n:
                    p95 = v
                    break
            lat = f"{p50:+d}/{p95:+d}"
        return f"{100 * g[1] / g[0]:7.2f}%{lat:>12}"
    head = f"  {'':<22}{'rounds':>8}" + "".join(f"{g[:19]:>21}" for g in groups)
    out = [color(head, GREY, use_color),
           color(f"  {'':<22}{'':>8}" + "".join(f"{'loss':>9}{'+ms p50/p95':>12}" for _ in groups),
                 GREY, use_color)]
    quiet = tracker.load.get("quiet")
    order = (["quiet"] + sorted((k for k in tracker.load if k != "quiet" and not k.startswith("traffic")),
                                key=lambda k: (k.split()[0] != "down", k.split()[0] != "up",
                                               float(k.split()[1])))
             + [label for label, _ in TRAFFIC_LEVELS if label in tracker.load])
    for key in order:
        st = tracker.load[key]
        n = tracker.load_rounds[key]
        row = f"  {(DIR_ARROW.get(key.split()[0], '') + ' ' + key).strip():<22}{n:>8}"
        for gname in groups:
            g = st.get(gname)
            text = cell(g)
            q = quiet.get(gname) if quiet else None
            if key != "quiet" and more_loss(g, q, load_tests(tracker)):
                text = color(text, "1;31", use_color)     # clearly more loss than quiet
            row += " " * (21 - vis_len(text)) + text
        out.append(row)
    return out


def load_text(tracker):
    """The verdict of quiet vs load: does loss or latency go up with the traffic?"""
    quiet = tracker.load.get("quiet")
    if not quiet:
        return None
    loads = {k: v for k, v in tracker.load.items() if k != "quiet" and not k.startswith("traffic")}
    if not loads:
        return None
    out = []
    for gname, _ in tracker.load_groups:
        q = quiet.get(gname)
        if not q or not q[0]:
            continue
        worse = [k for k, st in loads.items() if more_loss(st.get(gname), q, load_tests(tracker))]
        lat = []
        for k, st in loads.items():
            c = st.get(gname, [0, 0, Counter()])[2]
            n = sum(c.values())
            if n:
                acc = 0
                for v in sorted(c):
                    acc += c[v]
                    if acc >= n / 2:
                        if v >= 10:
                            lat.append(f"{k} +{v} ms")
                        break
        text = f"{gname}: " + (f"clearly more loss under {', '.join(worse)}" if worse
                               else "no clear difference in loss")
        if lat:
            text += f"; answers slower under load (bufferbloat): {', '.join(lat)}"
        out.append(text)
    return " · ".join(out)


def stream_rows(prober, use_color, last=None):
    """One line per stream test (the last `last` of them)."""
    out = []
    for r in prober.stream[-last if last else 0:]:
        head = f"  {time.strftime('%H:%M:%S', time.localtime(r['start']))}  "
        if r["error"]:
            out.append(color(head + f"no test: {r['error']}", GREY, use_color))
            continue
        parts = []
        if r["packets"]:
            loss = f"↓ lost {r['loss_pct']:5.2f}%"
            parts.append((color(loss, "1;31", use_color) if r["loss_pct"] >= 0.5 else loss)
                         + f" worst 100 ms {r['worst_100ms_pct']:5.1f}% jitter {r['jitter_ms']:.2f} ms"
                         + (f" got {r['got_mbps']:.1f}" if r["got_mbps"] is not None else ""))
        if r["up_packets"]:
            loss = f"↑ lost {r['up_loss_pct']:5.2f}%"
            parts.append((color(loss, "1;31", use_color) if r["up_loss_pct"] >= 0.5 else loss)
                         + f" jitter {r['up_jitter_ms']:.2f} ms"
                         + (f" got {r['up_got_mbps']:.1f}" if r["up_got_mbps"] is not None else ""))
        out.append(head + f"{r['server']:<15} {DIR_ARROW[r['dir']]} {r['rate_mbps']:g} Mbit/s "
                   f"{r['secs']:g} s   " + "   ".join(parts))
    return out


def comparisons(prober, tracker):
    """Side questions, answered from the extra probes and logs: [(topic, text)]."""
    done = tracker.done
    if not done:
        return []
    by = {t.name: t for t in prober.targets}
    lost = lambda t: tracker.lost[t.name] + tracker.resent[t.name]
    pc = lambda t: f"{100 * lost(t) / done:.2f}%"
    out = []

    # direction: a server that resends its SYN-ACK faster than macOS resends the SYN tells
    # which one got lost
    for t in prober.targets:
        if not t.port or t.extra:
            continue
        fast = sum(1 for ms in t.resend_ms.values() if ms < 900)
        slow = len(t.resend_ms) - fast
        if fast >= 3:
            out.append(("Direction", f"{t.name}: ISP → you {100 * fast / done:.2f}%, you → ISP "
                        f"{100 * slow / done:.2f}% (the server resends its lost reply after "
                        f"~0.3 s, macOS a lost request after ~1 s)"))
    if not any(o[0] == "Direction" for o in out) and any(t.port for t in prober.targets):
        out.append(("Direction", "unknown: no server here resent faster than macOS yet"))

    def pairs(topic, base, variants, same, diff):
        if not base or not variants:
            return
        rows = [(name, t) for name, t in variants if t]
        verdict = [name for name, t in rows if differs(lost(base), done, lost(t), done)]
        text = f"{base.name}: " + " · ".join(f"{name} {pc(t)}" for name, t in rows)
        out.append((topic, text + f"  → {diff + ': ' + ', '.join(verdict) if verdict else 'no clear difference so far: ' + same}"))

    for t in prober.targets:
        big = by.get(f"{t.name}·1400B")
        if big:
            pairs("Packet size", t, [("small", t), ("1400 B", big)],
                  "points to a queue (overload), not to bit errors",
                  "big packets differ (bit errors on a line hit big packets more)")
        marks = [(m, by.get(f"{t.name}·{m}")) for m in ("EF", "AF41", "CS1")]
        if any(v for _, v in marks):
            pairs("Priority marking", t, [("none", t)] + marks,
                  "all markings treated alike", "treated differently")
    for t in prober.targets:
        if is_icmp(t) and not t.extra and t.rank == RANK_DEST:
            tcp = next((x for x in prober.targets if x.port and x.addr == t.addr and not x.extra), None)
            udp = next((x for x in prober.targets if x.udp and x.addr == t.addr and not x.extra), None)
            if udp:
                pairs("Protocol", t, [("ICMP", t)] + ([("TCP", tcp)] if tcp else []) + [("UDP", udp)],
                      "UDP is treated like the rest", "the protocols are treated differently")
    rt = realtime_text(prober, tracker)
    if rt:
        out.append(("Real-time", rt))
    st = stream_text(prober, tracker)
    if st:
        out.append(("Stream test", st))
    lt = load_text(tracker)
    if lt:
        out.append(("Quiet vs load", lt))
    v6 = [(by.get(a), by.get(b)) for a, b in (
        (next((t.name for t in prober.targets if RANK_HOP <= t.rank < RANK_DEST and is_icmp(t)
               and not t.extra), None), "v6-isp"), ("1.1.1.1", "v6-cloudflare"), ("8.8.8.8", "v6-google"))]
    for t4, t6 in v6:
        if t4 and t6:
            pairs("IPv4 vs IPv6", t4, [("IPv4", t4), ("IPv6", t6)],
                  "not caused by the IPv4 NAT", "IPv4 and IPv6 differ")

    # this Mac's own traffic: was the line idle when packets got lost?
    tr = prober.traffic
    if len(tr) > 2:
        rates = [(b[0], (b[1] - a[1] + b[2] - a[2]) * 8 / 1000 / max(0.1, b[0] - a[0]))
                 for a, b in zip(tr, tr[1:])]
        # minus the probes' own traffic
        own = prober.probe_kbps
        rates = [(t, max(0.0, r - 2 * own)) for t, r in rates]
        down = max(0.0, (tr[-1][1] - tr[0][1]) * 8 / 1000 / max(1, tr[-1][0] - tr[0][0]) - own)
        up = max(0.0, (tr[-1][2] - tr[0][2]) * 8 / 1000 / max(1, tr[-1][0] - tr[0][0]) - own)
        busy_s = idle_s = busy_l = idle_l = 0
        lt, j = tracker.loss_t, 0
        for (t0, _), (t1, rate) in zip([(tr[0][0], 0)] + rates, rates):
            while j < len(lt) and lt[j] < t0:
                j += 1
            k = j
            while k < len(lt) and lt[k] < t1:
                k += 1
            if rate > 1000:
                busy_s, busy_l = busy_s + t1 - t0, busy_l + k - j
            else:
                idle_s, idle_l = idle_s + t1 - t0, idle_l + k - j
            j = k
        iv = prober.interval
        part = lambda l, sec: f"{100 * l * iv / sec:.2f}%" if sec >= 60 else "- (under 1 min)"
        out.append(("Your own traffic", f"average {down:.0f} kbit/s down, {up:.0f} kbit/s up "
                    f"(without the probes' {own:.0f}) · "
                    f"rounds with a loss while it was quiet {part(idle_l, idle_s)}, while busy "
                    f"(> 1 Mbit/s, {busy_s / 60:.0f} min) {part(busy_l, busy_s)}"))

    changes = [(t, w) for t in prober.targets for w, _ in t.ttl_changes]
    routes = f"{len(changes)} TTL changes" + (
        f" (last: {max(changes, key=lambda c: c[1])[0].name} at {clock(max(c[1] for c in changes))})"
        if changes else "") + " (the reply's TTL counts the routers on the way: a change = a new route)"
    out.append(("Routes", routes))
    order = ["Real-time", "Quiet vs load", "Stream test", "Direction", "Protocol", "Packet size", "Priority marking",
             "IPv4 vs IPv6"]
    out.sort(key=lambda o: order.index(o[0]) if o[0] in order else len(order))
    if prober.clock_checks:
        cc = list(prober.clock_checks)
        offs = [f"{o * 1000:+.0f} ms (±{u * 1000:.0f})" for _, o, u in (cc[0], cc[-1])]
        worst = max(abs(o) for _, o, _ in cc)
        out.append(("Mac clock", f"off from time.apple.com by {offs[0]} at the start"
                    + (f", {offs[1]} at the end" if len(cc) > 1 else "")
                    + (f", between {min(o for _, o, _ in cc) * 1000:+.0f} and "
                       f"{max(o for _, o, _ in cc) * 1000:+.0f} ms in all {len(cc)} checks"
                       if len(cc) > 2 else "") + (
                        ": timer moments and their drift are measured right" if worst < 0.05 else
                        ": off by more than 50 ms, timer moments are shifted by that much")))
    q = prober.quality
    if q:
        out.append(("Measurement", f"worst send delay {max(r[1] for r in q):.0f} ms, worst read "
                    f"delay {max(r[2] for r in q):.0f} ms, {sum(r[3] for r in q)} replies read "
                    "too late (the Mac kept up if these stay small)"))
    return out


TREND_S = 60       # seconds per trend bucket: merged into 10-minute slots on runs of an hour+


def trends(prober, tracker, link_samples=()):
    """What changed over the run: [(group title, unit, [(label, {bucket: (value, num, den)})])].
    Buckets are 10 local minutes; num/den (counts) let start and end be tested against each
    other where the value is a share."""
    by = {t.name: t for t in prober.targets}
    hist = tracker.hist
    keys = sorted(set().union(*(h.keys() for h in hist.values()))) if hist else []
    if not keys:
        return []
    share = lambda num, den: {b: (100 * num(b) / den(b) if den(b) else 0.0, num(b), den(b)) for b in keys}
    h = lambda t, b, i: hist[t.name].get(b, [0, 0, 0, 0, None, 0, 0])[i]
    lost = lambda t: share(lambda b: h(t, b, 1) + h(t, b, 2), lambda b: h(t, b, 0))

    def p50(t):
        out = {}
        for b in keys:
            c = hist[t.name].get(b, [0, 0, 0, 0, Counter()])[4]
            n, acc = sum(c.values()), 0
            for half in sorted(c):
                acc += c[half]
                if acc >= n / 2:
                    out[b] = (half / 2 + 0.25, None, None)
                    break
        return out

    main = [t for t in prober.targets if not t.extra and is_icmp(t) and t.rank > RANK_ONT]
    hop = next((t for t in main if t.rank < RANK_DEST), None)
    dests = [t for t in main if t.rank == RANK_DEST]
    name = lambda t: KNOWN_HOSTS.get(t.addr, t.name) if t.rank == RANK_DEST else f"ISP first hop ({t.name})"
    groups = []
    groups.append(("Loss per destination (each leaves the ISP through another exit)", "%",
                   [(name(t), lost(t)) for t in ([hop] if hop else []) + dests]))
    tcp = [t for t in prober.targets if t.port and not t.extra and t.rank == RANK_DEST]
    if tcp:
        tot = lambda i: (lambda b: sum(h(t, b, i) for t in tcp))
        groups.append(("TCP to the destinations", "%", [
            ("resent (TCP recovered it)", share(tot(2), tot(0))),
            ("lost (even after a resend)", share(tot(1), tot(0)))]))
    udp = [t for t in prober.targets if t.udp and not t.extra and t.rank == RANK_DEST]
    if udp:
        groups.append(("UDP per destination (video calls, games)", "%", [
            (t.label or KNOWN_HOSTS.get(t.addr, t.name) + (" DNS" if t.udp == DNS_PORT else ""), lost(t))
            for t in udp]))
    groups.append(("Latency, median", "ms", [(name(t), p50(t)) for t in ([hop] if hop else []) + dests]))
    quick = [t for t in tcp if sum(x[3] for x in hist[t.name].values()) >= 3]
    if quick:
        n = lambda b: sum(h(t, b, 0) for t in quick)
        groups.append((f"Direction ({', '.join(KNOWN_HOSTS.get(t.addr, t.name) for t in quick)}: "
                       "server resends quickly)", "%", [
            ("ISP → you", share(lambda b: sum(h(t, b, 3) for t in quick), n)),
            ("you → ISP", share(lambda b: sum(h(t, b, 2) - h(t, b, 3) for t in quick), n))]))
    rows = []
    for t in main:
        if f"{t.name}·1400B" in by:
            rows += [(f"{name(t)}, small", lost(t)), (f"{name(t)}, 1400 bytes", lost(by[f"{t.name}·1400B"]))]
    if rows:
        groups.append(("Packet size", "%", rows))
    if hop and f"{hop.name}·EF" in by:
        groups.append(("Priority marking (ISP first hop)", "%", [("unmarked", lost(hop))] + [
            (f"{m}: {what}", lost(by[f"{hop.name}·{m}"])) for m, _, what in MARKINGS
            if f"{hop.name}·{m}" in by]))
    rows = []
    for t4, t6 in ((hop, by.get("v6-isp")), (by.get("1.1.1.1"), by.get("v6-cloudflare")),
                   (by.get("8.8.8.8"), by.get("v6-google"))):
        if t4 and t6:
            rows += [(f"{name(t4)}, IPv4", lost(t4)), (f"{name(t4)}, IPv6", lost(t6))]
    if rows:
        groups.append(("IPv4 vs IPv6", "%", rows))

    def per_bucket(samples, value):
        """{bucket: value of the samples in it}, from (time, ...) samples."""
        out = {}
        for x in samples:
            out.setdefault(int((x[0] + tracker.tz) // TREND_S), []).append(x)
        return {b: (value(v), None, None) for b, v in out.items() if v}

    rt = [t for t in tracker.rt_targets if t.name not in tracker.dead]
    if rt:
        tot = lambda *i: (lambda b: sum(h(t, b, k) for t in rt for k in i))
        groups.append(("Real-time view (calls, games)", "%", [
            ("lost or > 40 ms late", share(tot(1, 5), tot(0))),
            ("lost or > 80 ms late", share(tot(1, 6), tot(0)))]))
    ok = [r for r in prober.stream if not r["error"]]
    if ok:
        loads = sorted({stream_key(r) for r in ok}, key=lambda k: (k.split()[0] != "down",
                                                                   k.split()[0] != "up", float(k.split()[1])))
        groups.append(("UDP stream tests, lost", "%", [
            (f"{DIR_ARROW[k.split()[0]]} {k}", per_bucket(
                [(r["start"], test_loss(r)) for r in ok if stream_key(r) == k],
                lambda v: statistics.mean(x[1] for x in v))) for k in loads]))
    tr = prober.traffic
    if len(tr) > 2:
        own = prober.probe_kbps
        rate = lambda i: per_bucket(
            [(b[0], b[i] - a[i], b[0] - a[0]) for a, b in zip(tr, tr[1:])],
            lambda v: max(0.0, sum(x[1] for x in v) * 8 / 1000 / max(1, sum(x[2] for x in v)) - own))
        groups.append(("Your own traffic (without the probes')", "kbit/s",
                       [("down", rate(1)), ("up", rate(2))]))
    changes = [(w,) for t in prober.targets for w, _ in t.ttl_changes]
    groups.append(("Routes", "", [("TTL changes", {**{b: (0, None, None) for b in keys},
                                                   **per_bucket(changes, len)})]))
    if prober.quality:
        groups.append(("Measurement", "ms", [("worst read delay", per_bucket(
            [(m + 30, b) for m, _, b, _ in prober.quality if m], lambda v: max(x[1] for x in v)))]))
    if prober.clock_checks:
        groups.append(("Mac clock", "ms", [("off from time.apple.com", per_bucket(
            list(prober.clock_checks), lambda v: statistics.mean(x[1] for x in v) * 1000))]))
    loss = ("Loss per destination", "TCP to the destinations", "UDP per destination", "Latency",
            "Direction", "Real-time view", "UDP stream tests")
    out = []
    for title, unit, rows in groups:
        rows = [(label, vals) for label, vals in rows if vals]
        if rows:        # a topic without any data yet is left out
            out.append((title, unit, rows, "loss" if title.startswith(loss) else
                        "raw" if title in ("Routes", "Measurement", "Mac clock") else "tests"))
    return out


# the series of a trend chart: after the Okabe–Ito palette (tellable apart with color
# blindness too), in the stronger variants that read on light and dark backgrounds, bold so
# the thin lines show: blue, vermillion, green, pink, orange, teal
SERIES_COLORS = ("1;38;5;26", "1;38;5;166", "1;38;5;35", "1;38;5;169", "1;38;5;172", "1;38;5;31")
# Lines drawn like graf (github.com/baioc/graf): every cell gets arms to its edges (left,
# up, right, down) and shows the box-drawing character for the arms set, with rounded
# corners. Arms of several lines in one cell add up (┼, ├, ...).
LEFT, UP, RIGHT, DOWN = 1, 2, 4, 8
# heavy strokes, so the lines show clearly; indexed by the arms set (LEFT | UP | RIGHT | DOWN)
LINE_GLYPHS = " ━┃┛━━┗┻┃┓┃┫┏┳┣╋"


def line_chart(series, width, height, lo, hi, use_color, colors=SERIES_COLORS):
    """Lines through the points of each series (lists of values or None, one per time slot),
    in `width` × `height` characters, each in its color. The slots
    share the width (some get a column more than others), the line steps at a slot's start
    and runs flat in between; a value is rounded to a row. Where lines share a cell, the
    arms add up and the cells take turns column by column with the lines' colors, so lines
    running together look striped and all stay visible. Returns the rows, top first."""
    slots = max(len(v) for v in series)
    cols = max(width, slots)
    slot_of = [c * slots // cols for c in range(cols)]
    arms = [[{} for _ in range(cols)] for _ in range(height)]     # per cell: series -> arms
    row = lambda v: round((v - lo) / ((hi - lo) or 1) * (height - 1))
    for si, vals in enumerate(series):
        prev = None
        for c in range(cols):
            v = vals[slot_of[c]] if slot_of[c] < len(vals) else None
            if v is None:          # a gap breaks the line
                prev = None
                continue
            h = row(v)
            if prev is None:       # the line starts here
                arms[h][c][si] = arms[h][c].get(si, 0) | RIGHT | (LEFT if c else 0)
                prev = h
                continue
            low, high = min(prev, h), max(prev, h)
            for r in range(low, high + 1):
                a = (RIGHT if r == h else 0) | (LEFT if r == prev else 0)
                a |= (UP if r < high else 0) | (DOWN if r > low else 0)
                arms[r][c][si] = arms[r][c].get(si, 0) | a
            prev = h
    out = []
    for r in range(height - 1, -1, -1):
        line = ""
        for c in range(cols):
            cell = arms[r][c]
            if not cell:
                line += " "
                continue
            union = 0
            for a in cell.values():
                union |= a
            si = sorted(cell)[c % len(cell)]        # shared: the lines take turns
            line += color(LINE_GLYPHS[union], colors[si % len(colors)], use_color)
        out.append(line)
    return out


def trend_lines(prober, tracker, cols, use_color, link_samples=(), part=None, sel=None, rows_free=None):
    """The Trends views / report section: per group one chart over the run in the style of
    the loss-over-time chart, its series as grouped bars (one column each per time slot,
    same scale), and below it per series the first and the last hour, the lowest and the
    highest hour, and whether start and end differ. Two groups side by side if they fit.
    `part`: only the "loss", "tests" or "raw" groups. `sel`: the line to highlight (counted
    over all lines shown, in order): drawn on top in its color, the other lines grey.
    `rows_free`: the screen lines available; all charts get the same height that fills them,
    and if they don't fit even at a small height, they're split into pages: the one with the
    highlighted line is shown. Returns the lines; the number of lines (all pages) is in
    trend_lines.count, the page shown and the number of pages in trend_lines.pages."""
    groups = [g[:3] for g in trends(prober, tracker, link_samples) if part in (None, g[3])]
    trend_lines.count, trend_lines.pages = 0, (0, 1)
    if not groups:
        return []
    keys = sorted({b for _, _, rows in groups for _, vals in rows for b in vals})
    hours = {}
    for b in keys:
        hours.setdefault(b * TREND_S // 3600, []).append(b)
    # start / end: the first and the last hour, or quarter of a shorter run
    span = 60 if len(keys) >= 120 else max(1, len(keys) // 4)
    first, last = keys[:span], keys[-span:]
    short = len(keys) < 8          # too short to compare a start with an end

    def agg(vals, bs):
        """Value of a set of buckets: counts summed if there are any, else the mean."""
        got = [vals[b] for b in bs if b in vals]
        if not got:
            return None, 0, 0
        if got[0][2] is not None:
            num, den = sum(g[1] for g in got), sum(g[2] for g in got)
            return (100 * num / den if den else 0.0), num, den
        return statistics.mean(g[0] for g in got), None, None

    # two charts side by side if each still gets a useful width
    bw = (cols - 4) // 2 if (cols - 4) // 2 >= 90 else cols - 1
    # chart height: fixed, or what fills the screen. A row of charts takes, besides the
    # charts: title, time axis, legend header and its longest legend, and 2 blank lines
    # before the next row
    fixed_height = None
    before = total = 0
    if rows_free:
        per_row = 2 if bw < cols - 1 else 1

        def layout(gs):
            """(rows of charts, lines besides the charts' plots) for these groups."""
            pairs = [gs[i:i + per_row] for i in range(0, len(gs), per_row)]
            return len(pairs), sum(3 + max(len(g[2]) for g in pair) for pair in pairs) + 2 * (len(pairs) - 1)

        # pages: as many groups as fit with charts at least 5 lines high
        pages, cur = [], []
        for g in groups:
            n, other = layout(cur + [g])
            if cur and len(cur) % per_row == 0 and other + 5 * n > rows_free:
                pages.append(cur)
                cur = []
            cur.append(g)
        pages.append(cur)
        # the page with the highlighted line (lines are counted over all pages, in order)
        page, before = 0, 0
        if sel is not None:
            for page, pg in enumerate(pages):
                lines_here = sum(len(g[2]) for g in pg)
                if sel < before + lines_here:
                    break
                before += lines_here
        total = sum(len(g[2]) for g in groups)
        groups = pages[page]
        trend_lines.pages = (page, len(pages))
        n, other = layout(groups)
        fixed_height = max(4, (rows_free - other) // n)
    blocks = []
    seen = before if rows_free else 0     # lines before this group, for `sel`
    for title, unit, rows in groups:
        n = len(rows)
        fmt = lambda v: ("-" if v is None else f"{v:.2f}" if unit == "%" else
                         f"{v:.1f}" if unit == "ms" else f"{v:.0f}")
        # highest mean first: the order of the legend and the colors
        rows = sorted(rows, key=lambda r: -(agg(r[1], keys)[0] or 0))
        # time slots of 10 min, merged until there are at most two per character (braille
        # has two dot columns), on the clock so hours start a slot
        cw = bw - 9
        # minutes per slot: 1 on runs under an hour, at least 10 after that; one column each
        k = next((k for k in (1, 2, 5, 10, 20, 30, 60, 120, 180, 360)
                  if (k >= 10 or len(keys) < 60) and len(keys) // k + 2 <= cw), 720)
        slots = [list(g) for _, g in itertools.groupby(keys, key=lambda b: b // k)]
        vals = [[agg(v, sl)[0] for sl in slots] for _, v in rows]
        flat = [v for row in vals for v in row if v is not None] or [0]
        if unit in ("dBm", "ms"):
            # around the values, not from 0 (or every latency line lies flat at the top),
            # but at least ±5 %, so a little noise doesn't look dramatic
            lo, hi = min(flat), max(flat)
            pad = max(0.0, (0.1 * abs(hi) - (hi - lo)) / 2)
            lo, hi = lo - pad, hi + pad
        else:
            lo, hi = 0, max(flat) or 1e-9
        height = fixed_height or (12 if n > 1 else 6)   # a single line needs less room
        width = max(cw, len(slots))      # the chart uses the whole width
        top = f"{fmt(hi)}{unit if unit == '%' else ''}"
        bottom = f"{fmt(lo)}{unit if unit == '%' else ''}"
        mid = f"{fmt((hi + lo) / 2)}{unit if unit == '%' else ''}"

        def framed(plot):
            """The y axis: top, middle and bottom value."""
            h = len(plot)
            return [color(f"{top:>6} ┤" if r == 0 else f"{bottom:>6} ┤" if r == h - 1 else
                          f"{mid:>6} ┤" if r == h // 2 and h >= 5 else "       │", GREY, use_color) + p
                    for r, p in enumerate(plot)]
        # the most important line (highest mean, first in the legend) is drawn last, on top;
        # a highlighted line instead, with the others grey
        mine = sel - seen if sel is not None and seen <= sel < seen + n else None
        order = list(range(n))[::-1]
        if mine is not None:
            order = [i for i in order if i != mine] + [mine]
        if use_color or n == 1:
            colors = [(SERIES_COLORS[i % 6] if i == mine else GREY) if mine is not None
                      else SERIES_COLORS[i % 6] for i in order]
            chart = framed(line_chart([vals[i] for i in order], width, height, lo, hi, use_color,
                                      colors))
        else:      # no colors to tell lines apart: one small chart per series
            chart = []
            for ri, (label, _) in enumerate(rows):
                chart += [f"  {label}"] + framed(line_chart([vals[ri]], width, 6, lo, hi, False))
        # clock times under the slots that start an hour (and the first one)
        col = lambda si: -(-si * width // len(slots))      # first column of slot si
        marks, free = [" "] * (width + 8), 0
        every = 600 if k < 10 else 3600     # label 10-minute marks when slots are minutes
        for si, sl in enumerate(slots):
            hour = next((b for b in sl if b * TREND_S % every == 0), None)
            if col(si) >= free and (si == 0 or hour is not None):
                lt = time.gmtime((hour if hour is not None else sl[0]) * TREND_S)  # local, see tz
                marks[8 + col(si):8 + col(si) + 5] = time.strftime("%H:%M", lt)
                free = col(si) + 6
        chart.append(color("".join(marks).rstrip(), GREY, use_color))
        # the series: legend, mean, the typical range of its 10-minute values, first / last hour
        lw = min(max(len(label) for label, _ in rows) + 2, max(12, bw - 54))
        table = [color(f"   {'':<{lw}}{'mean':>8}{'range (10–90 %)':>18}{'start':>9}{'end':>8}",
                       GREY, use_color)]
        for ri, (label, v) in enumerate(rows):
            mean = agg(v, keys)[0]
            spread = sorted(x for x in vals[ri] if x is not None)    # the chart's time slots
            rng = (f"{fmt(spread[len(spread) // 10])} – {fmt(spread[(len(spread) - 1) * 9 // 10])}"
                   if len(spread) >= 3 else "-")
            first_v = agg(v, first)[0] if not short else None
            last_v = agg(v, last)[0] if not short else None
            key = color("━━", SERIES_COLORS[ri % 6], True) if use_color else "  "
            row = f"{label[:lw]:<{lw}}{fmt(mean):>8}{rng:>18}{fmt(first_v):>9}{fmt(last_v):>8}"
            table.append(f"{key} " + (color(row, "1", use_color) + color(" ◀", "1", use_color)
                                      if ri == mine else row))
        seen += n
        head = color(title, "1", use_color) + color((f" · {unit}" if unit else "")
                                                    + f" · range: the middle 80 % of the {k}-min values",
                                                    GREY, use_color)
        blocks.append([head] + chart + table)

    trend_lines.count = total if rows_free else seen
    out = []
    if bw < cols - 1:          # two per row
        for a, b in itertools.zip_longest(blocks[0::2], blocks[1::2], fillvalue=[]):
            out += ["", ""] + [fit(x, bw) + " " * max(3, bw + 3 - vis_len(x)) + y
                               for x, y in itertools.zip_longest(a, b, fillvalue="")]
    else:
        for b in blocks:
            out += ["", ""] + b
    return out[2:]


def clock(t, decimals=1):
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t * 10 ** decimals) % 10 ** decimals:0{decimals}d}"


def headline(title, cols, use_color):
    return color(f"── {title} " + "─" * max(0, cols - len(title) - 5), "1", use_color)


def event_line(e, interval, use_color, timers=()):
    """One event; a loss at the moment of a (statistically significant) timer says so."""
    ts = clock(e["t"])
    dur = fmt_dur(e["rounds"] * interval)
    if e["kind"] == "loss":
        k = next((k for k, c in enumerate(timers) if at_timer(c, e["t"])), None)
        tag = (color(f"  ({timers[k]['period']} s timer)", timer_color(k), use_color)
               if k is not None else "")
        return f"{ts}  {color('LOSS ', '1;31', use_color)}  {dur:>7}  {e['desc']}{tag}"
    return (f"{ts}  {color('SPIKE', WARN, use_color)}  {dur:>7}  {e['desc']} "
            f"(up to {e['peak']:.0f} ms)")


def events_view(tracker, interval, cols, space, use_color):
    """The events section in `space` lines: newest at the bottom, or scrolled back with
    the arrow / page keys (tracker.scroll = events hidden below the view)."""
    events, total = tracker.events, len(tracker.events)
    rows = max(0, space - 2)            # headline (with the scroll hint), column header
    if tracker.scroll:                  # scrolled back: keep the view still as events arrive
        tracker.scroll += total - tracker.seen
    tracker.seen, tracker.page = total, max(1, rows)
    tracker.scroll = max(0, min(tracker.scroll, total - rows))
    end = total - tracker.scroll
    shown = events[max(0, end - rows):end] if rows else []
    title = (f"Events {end - len(shown) + 1}–{end} of {total}" if total > len(shown) and shown
             else f"Events ({total})")
    head = headline(title, cols, use_color)
    if total > len(shown):
        older, newer = end - len(shown), tracker.scroll
        hint = (f" ▲ {older} older · ▼ {newer} newer   ↑/↓ scroll · "
                "Home/End oldest/newest" + ("" if newer else " · following newest") + " ")
        line = f"── {title} "
        line += "─" * max(1, cols - 1 - len(line) - len(hint) - 2)
        head = color(line, "1", use_color) + color(hint, GREY, use_color) + color("──", "1", use_color)
    out = [head, color("time        type    lasted  targets", GREY, use_color)]
    views = getattr(tracker, "_views", None)
    timers = [c for c in views[0][5] if significance(c) == 2] if views else []
    out += [event_line(e, interval, use_color, timers) for e in shown]
    return out


def read_keys(tracker, stop):
    """Arrow / page keys scroll the events list (terminal in cbreak mode; Ctrl+C still works)."""
    fd = sys.stdin.fileno()
    keys = {b"\x1b[A": 1, b"k": 1, b"\x1b[B": -1, b"j": -1,
            b"\x1b[H": "home", b"\x1b[1~": "home", b"g": "home",
            b"\x1b[F": "end", b"\x1b[4~": "end", b"G": "end", b"h": "help", b"?": "help",
            b"1": "v0", b"2": "v1", b"3": "v2", b"4": "v3", b"5": "v4", b"6": "v5", b"7": "v6",
            b"\t": "tab",
            b"\x1b[C": "tab", b"\x1b[D": "back", b"\x1b": "esc", b"q": "quit", b"Q": "quit"}
    while not stop.is_set():
        if not select.select([fd], [], [], 0.2)[0]:
            continue
        k = keys.get(os.read(fd, 16))
        if k == "quit" or k == "esc" and tracker.trend_sel is None and getattr(tracker, "viewer", False):
            tracker.quit = True        # leaves a viewer (a live run stops with Ctrl+C)
            continue
        if tracker.view in (V["Trends"], V["Test trends"]) and k in (1, -1, "esc"):
            # the trend tabs: ↑/↓ walk through the lines (highlighting one), Esc: none
            n = max(1, getattr(tracker, "trend_count", 1))
            sel = tracker.trend_sel
            tracker.trend_sel = (None if k == "esc" else (0 if k == -1 else n - 1) if sel is None
                                 else (sel - k) % n)
            continue
        if tracker.view not in (V["Live"], V["Trends"], V["Test trends"]) and k in (1, -1):
            tracker.view_scroll = max(0, tracker.view_scroll - k)   # a page taller than the screen
            continue
        if k == "help":
            tracker.show_help = not tracker.show_help
        elif k in ("v0", "v1", "v2", "v3", "v4", "v5", "v6"):
            tracker.view = int(k[1])
            tracker.trend_sel, tracker.view_scroll = None, 0
        elif k == "tab":
            tracker.view, tracker.trend_sel, tracker.view_scroll = (tracker.view + 1) % len(VIEWS), None, 0
        elif k == "back":
            tracker.view, tracker.trend_sel, tracker.view_scroll = (tracker.view - 1) % len(VIEWS), None, 0
        elif k == "home":
            tracker.scroll = len(tracker.events)
        elif k == "end":
            tracker.scroll = 0
        elif k:
            tracker.scroll = max(0, tracker.scroll + k)


# what each view answers: now · when · what kind of loss · can the measurement be trusted
VIEWS = ("Live", "Timeline", "Tests", "Load", "Trends", "Test trends", "Raw")
V = {name: i for i, name in enumerate(VIEWS)}

GROUPS = (
    ("Real-time", "a call or game stream can't wait for a late packet: later than its buffer "
     "(~40 ms game streaming, ~80 ms video call) is as good as lost, and several in a row are a "
     "visible freeze. Measured on the STUN probes (else the other UDP probes, else ping): DNS "
     "servers add delays of their own. Rounds during a stream test are left out"),
    ("Quiet vs load", "do the probes lose more, or answer slower, while the line carries a "
     "stream (the stream tests) or this Mac's own traffic is high? More loss only under load = "
     "the line or a queue can't carry it; the same loss either way = it's not about traffic. "
     "+ms = slower than the quiet median (p50/p95); a lot = bufferbloat. Red = clearly more loss "
     "than quiet"),
    ("Stream test", "the probes are too small to fill a queue; a stream does. Regularly a "
     "public server and this Mac exchange UDP at a call's or game stream's rate (GeForce Now: "
     "15–75 Mbit/s): down, up or both, a few seconds each, quiet in between. Loss here but not "
     "in the probes = the line can't carry that rate cleanly"),
    ("Direction", "a lost TCP reply is resent by the server, a lost request by macOS (after "
     "~1 s). Servers that resend sooner (Google: ~0.3 s) show which way packets get lost"),
    ("Protocol", "video calls and game streaming use UDP and don't resend lost packets. The "
     "same destination with ping (ICMP), a TCP handshake and a UDP request (DNS; STUN, what video "
     "calls use to set up their connection). Different loss = the ISP treats the protocols "
     "differently"),
    ("Packet size", "bit errors on a line hit big packets more often than small ones; an "
     "overloaded queue drops both alike"),
    ("Priority marking", "packets can ask for priority with a marking; the ISP's first hop copies "
     "it into its reply, so it counts both ways. Different loss = the ISP's traffic management "
     "treats them differently"),
    ("IPv4 vs IPv6", "IPv6 takes another path through the ISP (no carrier-grade NAT)"),
    ("Your own traffic", "was this Mac busy when packets got lost? (the probes' own traffic "
     "doesn't count)"),
)


# the topics of the Tests tab; Real-time, Quiet vs load and Stream test are on the Load tab
TEST_TOPICS = ("Direction", "Protocol", "Packet size", "Priority marking", "IPv4 vs IPv6",
               "Your own traffic")


def topic_lines(prober, tracker, topics, cols, use_color, extra=None):
    """Per topic: its title (with the explanation if h is on) and the verdicts, wrapped.
    `extra`: {topic: lines shown under its verdicts}."""
    why = dict(GROUPS)
    verdicts = cached_comparisons(prober, tracker)
    out = []
    for title in topics:
        texts = [text for topic, text in verdicts if topic == title]
        more = (extra or {}).get(title, [])
        if not texts and not more:
            continue
        out.append("")
        if tracker.show_help and title in why:
            head = wrap(f"{title} · {why[title]}", cols - 2, "  ").split("\n")
            out.append(color(title, "1", use_color) + color(head[0][len(title):], HELP, use_color))
            out += [color(l, HELP, use_color) for l in head[1:]]
        else:
            out.append(color(title, "1", use_color))
        for text in texts:
            # in normal weight; a "nothing found" conclusion grey, so findings stand out
            head, sep, tail = text.partition(" → no clear difference")
            plain = ["  " + l for l in wrap("→ " + head, cols - 4, "  ").split("\n")]
            if not sep:
                out += plain
                continue
            # the grey conclusion continues on the last line, wrapped after it
            rest = sep + tail
            room = cols - 2 - len(plain[-1])
            cut = rest.rfind(" ", 0, room) if len(rest) > room else len(rest)
            cut = max(cut, 0)
            out += plain[:-1] + [plain[-1] + color(rest[:cut], GREY, use_color)]
            if rest[cut:].strip():
                out += [color(l, GREY, use_color)
                        for l in wrap("    " + rest[cut:].strip(), cols - 2, "    ").split("\n")]
        out += more
    return out


def load_page(prober, tracker, cols, free, use_color):
    """The Load tab: the real-time view, quiet vs load and the stream tests, as many of the
    latest tests as fit in `free` lines."""
    table = load_rows(tracker, use_color)
    out = topic_lines(prober, tracker, ("Real-time", "Quiet vs load"), cols, use_color,
                      {"Quiet vs load": table})
    if not prober.stream and not prober.stream_now:
        out += ["", color("Stream test", "1", use_color),
                color("  off: no iperf3 (brew install iperf3), no server answered, or --no-stream",
                      GREY, use_color)]
        return out
    head = topic_lines(prober, tracker, ("Stream test",), cols, use_color)
    room = free - len(out) - len(head) - 2
    rows = stream_rows(prober, use_color)
    if rows and room > 0:
        shown = rows[-room:]
        head += [color(f"  latest {len(shown)} of {len(rows)} tests:", GREY, use_color)] + shown
    return out + head


def cached_comparisons(prober, tracker):
    """comparisons(), redone at most every 10 s."""
    c = getattr(tracker, "_comp", None)
    if not c or time.time() - c[0] >= 10:
        c = tracker._comp = (time.time(), comparisons(prober, tracker))
    return c[1]


def probe_table(prober, tracker, title, cols, use_color):
    """The Live probes: one row per probe (ping, TCP and UDP to the same host are separate
    tests and can be treated differently): loss, TCP's resent, median and p95 latency, and
    the last seconds, one column each: a digit = probes lost in that second (yellow if TCP
    resent all of them), else a bar for how much slower than usual it answered."""
    done = tracker.done
    rows = [t for t in prober.targets if not t.extra]
    def where(t):
        return (f"{t.addr}:{t.port}" if t.port else f"{t.addr} udp/{t.udp}" if t.udp else t.addr)
    def name(t):
        return (t.label or KNOWN_HOSTS.get(t.addr, t.name)) if t.rank == RANK_DEST else t.name
    proto = lambda t: "TCP" if t.port else "UDP" if t.udp else "ping"
    nw = max(len(name(t)) for t in rows) + 2
    aw = max(len(where(t)) for t in rows) + 2
    left_w = nw + aw + 5 + 8 + 8 + 7 + 7
    spark_w = max(10, cols - left_w - 3)
    per_col = max(1, round(1 / prober.interval))
    spark_end = done // per_col * per_col
    pcts = tracker._pcts[1]
    lines = [headline(title, cols, use_color),
             color(f"{'':<{nw}}{'address':<{aw}}{'':<5}{'loss':>8}{'resent':>8}{'p50':>7}{'p95':>7}"
                   f"   last {spark_w}s: ", GREY, use_color)
             + color("digit", "1;31", use_color) + color(" = lost/s, ", GREY, use_color)
             + color("yellow", WARN, use_color) + color(" = TCP resent all, bar = slower than usual (",
                                                        GREY, use_color)
             + color(f"█ +{SPIKE_MS} ms", WARN, use_color) + color(")", GREY, use_color)]
    prev = None
    for t in rows:
        if prev is not None and proto(t) != prev:
            lines.append("")            # a gap between the ping, TCP and UDP probes
        prev = proto(t)
        loss = 100 * tracker.lost[t.name] / done if done else 0
        resent = f"{100 * tracker.resent[t.name] / done:7.2f}%" if t.port and done else " " * 8
        p50, p95 = pcts.get(t.name, (None, None))
        ls = f"{loss:7.2f}%"
        ls = color(ls, "1;31", use_color) if loss >= 0.5 else ls
        ping, lost = spark_cells(t, spark_end, spark_w, per_col, p50)
        spark = "".join(color(c, code, use_color) if code else c
                        for c, code in ((l if l[0] != " " else p) for p, l in zip(ping, lost)))
        left = f"{name(t):<{nw}}" + color(f"{where(t):<{aw}}{proto(t):<5}", GREY, use_color)
        if time.time() - t.lost_at < 0.15:   # the moment a probe is declared lost (redrawn 10×/s)
            left = color(f"{name(t):<{nw}}{where(t):<{aw}}{proto(t):<5}", "1;97;41", use_color)
        lines.append(left + ls + resent + (f"{p50:7.1f}" if p50 is not None else "      -")
                     + (f"{p95:7.1f}" if p95 is not None else "      -") + "   " + spark)
    return lines


def render(prober, tracker, link_desc, wifi_now, started, use_color):
    """Draw the dashboard, full screen (on the alternate screen, from its top left)."""
    cols, term_rows = shutil.get_terminal_size((100, 30))
    done = tracker.done
    targets = prober.targets
    el = time.time() - started
    lines = []
    if getattr(prober, "replay", False):    # a saved run: when it was, how long, how to leave
        top = (color("netdiag", "1", use_color) + f"  {link_desc}  ·  "
               + color(time.strftime("%a %d.%m. %H:%M", time.localtime(prober.send_t[0])), "1", use_color)
               + f"  ·  {fmt_span(prober.send_t[-1] - prober.send_t[0])}  ·  {done} rounds @ "
               f"{prober.interval * 1000:.0f} ms  ·  q back")
    else:
        top = (color("netdiag", "1", use_color) +
               f"  {link_desc}  ·  {f'{int(el // 60)}m{int(el % 60):02d}s':>7}  ·  "
               f"{done:>7} rounds @ {prober.interval * 1000:.0f} ms  ·  Ctrl+C stops"
               + (color("  ·  stream test running", WARN, use_color) if prober.stream_now else ""))
    wifi = ""
    if wifi_now:       # Wi-Fi link state, right-aligned on the same line
        w = wifi_now[-1]
        wifi = (f"Wi-Fi ch {w['channel']} · {w['rssi']} dBm · SNR {w['rssi'] - w['noise']} dB · "
                f"{w['rate']:.0f} Mbps")
    # the views as tabs, centered in the top line if there's room, else on a line of their own
    tabs = (" ".join(color(f" {i + 1} {name} ", "1;7" if tracker.view == i else HELP, use_color)
                     for i, name in enumerate(VIEWS))
            + color(f"  ← → or 1–{len(VIEWS)}", GREY, use_color))
    pos = max((cols - vis_len(tabs)) // 2, vis_len(top) + 3)   # centered, or right of the text
    if pos + vis_len(tabs) + 2 + len(wifi) <= cols - 1:
        top += " " * (pos - vis_len(top)) + tabs
        lines.append(top + " " * max(2, cols - 1 - vis_len(top) - len(wifi)) + wifi)
    else:
        lines.append(top + " " * max(2, cols - 1 - vis_len(top) - len(wifi)) + wifi)
        lines.append(tabs)
    # percentiles of the recent replies, refreshed every 5 s: sorting them on every frame
    # would eat the CPU time the probe threads need on long runs
    per_col = max(1, round(1 / prober.interval))
    cache = getattr(tracker, "_pcts", None)
    if not cache or done - cache[0] >= 5 * per_col or done < cache[0]:
        tracker._pcts = (done, {})
        for t in targets:
            nums = sorted(v for v in t.rtt[max(0, done - 20000):done] if isinstance(v, float))
            tracker._pcts[1][t.name] = (pct(nums, 50), pct(nums, 95)) if nums else (None, None)
    # the interval scan keeps running in the background whatever view is shown
    blocks = interval_blocks(prober, tracker, use_color)

    help_hint = "h = " + ("hide explanations" if tracker.show_help else "explanations")
    if tracker.view == V["Live"]:
        lines += probe_table(prober, tracker, "Probes", cols, use_color)
        # newest events at the bottom, as many as fit
        lines.append("")
        lines += events_view(tracker, prober.interval, cols, term_rows - 1 - len(lines), use_color)
    elif tracker.view == V["Timeline"]:
        if getattr(tracker, "_intervals_busy", None):
            status = "recalculating…"
        else:
            age = time.time() - tracker._intervals[0]
            status = (f"updated {age:.0f} s ago, next in "
                      f"{max(0, tracker._intervals_every - age):.0f} s")
        tail = [headline(f"Regular loss intervals · {status} · h = "
                         + ("hide help" if tracker.show_help else "help"), cols, use_color)]
        if tracker.show_help:
            tail += [color(l, HELP, use_color) for l in wrap(INTERVAL_HELP, cols - 2, "").split("\n")]
        w = max(map(vis_len, blocks[0])) + 6
        if len(blocks) == 2 and cols - 1 >= w + max(map(vis_len, blocks[1])):  # side by side
            for a, b in itertools.zip_longest(*blocks, fillvalue=""):
                tail.append(a + " " * (w - vis_len(a)) + b)
        else:
            for i, b in enumerate(blocks):
                tail += ([""] if i else []) + b
        views = getattr(tracker, "_views", None)
        cache = getattr(tracker, "_over_time", None)
        room = term_rows - len(lines) - len(tail) - 1     # lines for the loss-over-time part
        if done and (not cache or time.time() - cache[0] >= 10 or cache[1] is not views
                     or cache[2] != (cols, room)):
            timers = views[0][5] if views else []
            chart = lambda h: loss_over_time(
                tracker.isp_loss, prober.send_t[0], prober.send_t[done - 1], prober.interval,
                timers, cols, use_color, True, h, list(prober.stream_windows))
            # taller bars if the screen has the room (up to 16 lines): small parts of a
            # stack only show once the bar is higher than one line
            out = chart(5)
            for extra in (room - len(out), (room - len(out)) // 2):
                taller = chart(5 + min(11, extra)) if extra > 0 else out
                if len(taller) <= room:
                    out = taller
                    break
            cache = tracker._over_time = (time.time(), views, (cols, room), out)
        if cache:
            lines += cache[3] + [""]
        lines += tail
    elif tracker.view == V["Tests"]:
        lines.append(headline("Tests: what kind of loss is it?" + ("" if any(t.extra for t in targets)
                                                                    else " (extra probes off: --no-extra)")
                              + f" · {help_hint}", cols, use_color))
        lines += topic_lines(prober, tracker, TEST_TOPICS, cols, use_color)
    elif tracker.view == V["Load"]:
        lines.append(headline(f"Load: what do calls and games see, and does traffic make it worse? · "
                              f"{help_hint}", cols, use_color))
        lines += load_page(prober, tracker, cols, term_rows - len(lines), use_color)
    elif tracker.view in (V["Trends"], V["Test trends"]):
        part = "loss" if tracker.view == V["Trends"] else "tests"
        cache = getattr(tracker, "_trends", None)
        free = term_rows - len(lines) - 1      # below the headline: the charts fill it
        state = ((cols, free), part, tracker.trend_sel)
        if not cache or time.time() - cache[0] >= 10 or cache[1:4] != state:
            out = trend_lines(prober, tracker, cols, use_color, wifi_now, part, tracker.trend_sel, free)
            cache = tracker._trends = (time.time(), *state, out, trend_lines.pages)
            tracker.trend_count = getattr(trend_lines, "count", 0)
        hint = ("↑/↓ highlight a line · Esc: all" if tracker.trend_sel is not None
                else "↑/↓ highlight a line")
        pg, pages = cache[5]
        if pages > 1:
            hint += f" · charts {pg + 1}/{pages} (↑/↓ moves on to the next)"
        lines.append(headline(("Trends: what changed over the run, and what didn't" if part == "loss"
                               else "Test trends: how the tests changed over the run") + f" · {hint}",
                              cols, use_color))
        lines += cache[4] or ["  (after the first probe rounds)"]
    else:
        verdicts = dict(cached_comparisons(prober, tracker))
        lines.append(headline("Routes and markings of the replies", cols, use_color))
        if "Routes" in verdicts:
            lines.append(color("  → " + verdicts["Routes"], "1", use_color))
        # several targets per line: name, reply TTL (and its changes), reply markings
        cells = []
        for t in targets:
            if not is_icmp(t):
                continue
            tos = " ".join(f"0x{k:02x}" + (f" {100 * v / max(1, sum(t.reply_tos.values())):.0f}%"
                                           if len(t.reply_tos) > 1 else "")
                           for k, v in t.reply_tos.most_common(2))
            change = (f" {len(t.ttl_changes)}× changed, last {clock(t.ttl_changes[-1][0], 0)[:5]}"
                      if t.ttl_changes else "")
            cells.append((f"{t.name:<16}TTL {t.ttl if t.ttl is not None else '-':>3}", change,
                          f" · {tos or '-'}"))
        cw = max(len(a) + len(b) + len(c) for a, b, c in cells) + 3 if cells else 1
        per = max(1, (cols - 3) // cw)
        lines.append(color("  name            reply TTL (a change = a new route) · reply marking (TOS)",
                           GREY, use_color))
        for i in range(0, len(cells), per):
            lines.append("  " + "".join(
                (a + (color(b, WARN, use_color) if b else "") + color(c, GREY, use_color)
                 + " " * (cw - len(a) - len(b) - len(c))) for a, b, c in cells[i:i + per]).rstrip())
        lines += ["", headline("This Mac", cols, use_color)]
        tr = prober.traffic
        if len(tr) > 2:
            a, b = tr[max(0, len(tr) - 11)], tr[-1]
            sec = max(1, b[0] - a[0])
            own = prober.probe_kbps
            lines.append(f"  own traffic, last 10 s: {max(0, (b[1] - a[1]) * 8 / 1000 / sec - own):.0f} kbit/s "
                         f"down, {max(0, (b[2] - a[2]) * 8 / 1000 / sec - own):.0f} kbit/s up (without "
                         f"the probes' {own:.0f}) · interface input errors during the test: {b[3] - tr[0][3]}")
        if "Measurement" in verdicts:
            lines.append(color("  → whole run: " + verdicts["Measurement"], "1", use_color))
        if "Mac clock" in verdicts:
            lines.append(color("  → clock " + verdicts["Mac clock"], "1", use_color))
        q = prober.quality[-5:]
        if q:
            lines.append(f"  measurement, last 5 min: worst send delay {max(r[1] for r in q):.0f} ms, "
                         f"worst read delay {max(r[2] for r in q):.0f} ms, "
                         f"{sum(r[3] for r in q)} replies read too late")
        if prober.status_runs:
            lines.append(f"  --status-cmd ran {prober.status_runs}× (log.jsonl)")
        lines.append(f"  everything is logged to {tracker.out_dir}/ during the run")
        cache = getattr(tracker, "_raw", None)
        if not cache or time.time() - cache[0] >= 10 or cache[1] != cols:
            cache = tracker._raw = (time.time(), cols, trend_lines(prober, tracker, cols, use_color,
                                                                   part="raw"))
        if cache[2]:
            lines += [""] + cache[2]
    # exactly the screen: one line less would leave the old frame's last line, one more scrolls.
    # A taller page scrolls with ↑/↓ below the top bar (the Live view scrolls its events)
    if len(lines) > term_rows:
        top = 1 if pos + vis_len(tabs) + 2 + len(wifi) <= cols - 1 else 2
        body, room = lines[top:], term_rows - top - 1
        tracker.view_scroll = min(tracker.view_scroll, len(body) - room)
        above, below = tracker.view_scroll, len(body) - room - tracker.view_scroll
        lines = lines[:top] + body[above:above + room] + [color(
            (f"▲ {above} lines above · " if above else "") + (f"▼ {below} more below · " if below else "")
            + "↑/↓ scroll (or make the window taller)", GREY, use_color)]
    else:
        tracker.view_scroll = 0
    sys.stdout.write("\x1b[H" + "\x1b[K\r\n".join(fit(l, cols - 1) for l in lines) + "\x1b[K\x1b[J")
    sys.stdout.flush()


# ---------------------------------------------------------------- run

class Startup:
    """The startup screen: each step with … while it runs and ✓ (or ⚠) with its result. On a
    terminal it's drawn full screen, on the alternate screen the dashboard then takes over
    (like top or less); the finished list is printed again afterwards, so it stays in the
    scrollback. Without a terminal, finished steps are just printed."""

    def __init__(self, tty):
        self.tty, self.rows, self.full = tty, [], False
        if tty:
            self.full = True
            sys.stdout.write("\x1b[?1049h\x1b[?25l")    # alternate screen, cursor hidden
            atexit.register(self.leave)         # also on Ctrl+C or a crash during startup
        self.draw()

    def leave(self):
        """Back to the normal screen, as it was before the run."""
        if self.full:
            self.full = False
            sys.stdout.write("\x1b[?25h\x1b[?1049l")
            sys.stdout.flush()

    def step(self, text):
        self.rows.append(["…", text, ""])
        self.draw()

    def done(self, result="", mark="✓"):
        self.rows[-1][0], self.rows[-1][2] = mark, result
        self.draw()
        if not self.tty:
            print(self.line(self.rows[-1], False))

    def note(self, text, mark=""):
        """An extra line under the current step (a skipped hop, a warning)."""
        self.rows.append([mark, "  " + text, ""])
        self.draw()
        if not self.tty:
            print(self.line(self.rows[-1], False))

    def line(self, r, use_color):
        mark, text, result = r
        code = {"✓": "1;32", "⚠": WARN, "…": GREY}.get(mark)
        return (f"  {color(mark, code, use_color and bool(code)) if mark else ' '} {text}"
                + (color(f" · {result}", GREY if mark == "✓" else "", use_color and mark == "✓")
                   if result else ""))

    def text(self):
        return [self.line(r, False) for r in self.rows]

    def draw(self):
        if not self.full:
            return
        cols, rows = shutil.get_terminal_size((100, 30))
        out = ["", color("  netdiag", "1", True) + color("  getting ready…", GREY, True), ""]
        out += [self.line(r, True) for r in self.rows]
        out = out[-(rows - 1):]
        sys.stdout.write("\x1b[H" + "\x1b[K\r\n".join(fit(l, cols - 1) for l in out) + "\x1b[K\x1b[J")
        sys.stdout.flush()


def cmd_run(args):
    gw, iface = default_route()
    if not iface:
        sys.exit("No default route. Are you connected?")
    iface = physical_iface(iface)
    link = detect_link(iface, args.link)
    tty = sys.stdout.isatty()
    su = Startup(tty)
    su.step("Detecting the connection")
    port = hardware_ports().get(iface, iface)
    link_label = "Wi-Fi" if link == "wifi" else "Ethernet/LAN"
    su.done(f"{link_label} on {iface} ({port}), router {gw}")

    ont = args.ont
    # Direct mode: this machine is plugged straight into the ONT (no home router), so
    # the ONT is on-link and the default gateway is already the ISP's first router.
    direct = bool(ont) and on_link(ont)
    if ont and not direct and is_router_itself(ont):
        su.note(f"{ont} answers as hop 1, so it's an address of the router itself, not an ONT: "
                "ignoring --ont", "⚠")
        ont = None
    targets = []
    if direct:
        SEGMENT_TEXT.update(DIRECT_ONT_TEXT)
        SEGMENT_SHORT.update(DIRECT_ONT_SHORT)
        ADVICE.update(DIRECT_ONT_ADVICE)
        targets.append(Target("ont", ont, RANK_ROUTER))
        su.note(f"setup: this Mac → ONT {ont} (directly attached) → fiber → ISP gateway {gw}")
    elif gw:
        targets.append(Target("home-router", gw, RANK_ROUTER, hop=1))
    if direct:
        pass
    elif ont:
        SEGMENT_TEXT.update(SEPARATE_ONT_TEXT)
        SEGMENT_SHORT.update(SEPARATE_ONT_SHORT)
        ADVICE.update(SEPARATE_ONT_ADVICE)
        targets.append(Target("ont", ont, RANK_ONT))
        su.note(f"setup: router {gw} → ONT {ont} → fiber")
    else:
        su.note(f"setup: home router {gw} is also the modem (fiber box / modem-router); "
                "use --ont IP if you have a separate ONT/modem")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_dir = os.path.join(args.out, stamp)
    os.makedirs(out_dir, exist_ok=True)
    log = RunLog(out_dir)

    # one traceroute finds the routers on the way (the ISP's first hops) to probe
    su.step(f"Tracing the route to {args.hosts[0]}, to find the ISP's routers")
    raw, hops = trace_hops(args.hosts[0], 20)
    log.rec("traceroute", t=time.time(), dest=args.hosts[0], text=raw)
    # in direct mode the gateway is hop 1 and is the ISP's first router, so probe it too
    skip = (ont, *args.hosts) if direct else (gw, ont, *args.hosts)
    first_isp = 1 if direct else 2
    hops = [(n, ip) for n, ip in hops if n <= args.hops and ip not in skip]
    pingable = answers_echo([ip for _, ip in hops])
    found = []
    for n, ip in hops:
        if ip in pingable:
            isp = n == first_isp and (direct or not ont)
            targets.append(Target(f"hop{n}" + ("-isp" if isp else ""), ip, RANK_HOP + n, hop=n))
            found.append(f"hop{n} {ip}")
    if direct and gw and gw not in [ip for _, ip in hops] and gw in answers_echo([gw]):
        targets.append(Target("isp-gw", gw, RANK_HOP, hop=1))
        found.insert(0, f"isp-gw {gw}")
    su.done(f"{len(found)} routers to probe: {', '.join(found)}" if found else "no router on the way answers pings")
    skipped = [f"hop{n} {ip}" for n, ip in hops if ip not in pingable]
    if skipped:
        su.note(f"skipped, they don't answer pings: {', '.join(skipped)}")
    for h in args.hosts:
        targets.append(Target(h, h, RANK_DEST))
    su.step("Destinations")
    su.done(", ".join(f"{KNOWN_HOSTS.get(h, 'internet')} {h}" for h in args.hosts))
    if args.tcp:
        su.step("Finding a TCP port on each (handshake timing, like real traffic)")
        tcp = ([("ont", ont, RANK_ROUTER, None)] if ont else []) + \
              [(t.name, t.addr, RANK_DEST, t.hop) for t in targets if t.rank == RANK_DEST]
        ok, none = [], []
        for name, addr, rank, hop in tcp:
            port = open_tcp_port(addr)
            if port:
                targets.append(Target(f"{name}:{port}", addr, rank, hop=hop, port=port))
                ok.append(f"{addr}:{port}")
            else:
                none.append(addr)
        su.done(", ".join(ok) or "none answers on port 80/443", "✓" if ok else "⚠")
        if none:
            su.note(f"no open port 80/443, skipped: {', '.join(none)}")
    if args.udp:
        su.step("UDP probes, like video calls and games: DNS queries and STUN requests")
        cand = [(f"{t.name}:dns", t.addr, DNS_PORT, None) for t in targets
                if t.rank == RANK_DEST and is_icmp(t)]
        for host, port, label in STUN_HOSTS:
            with contextlib.suppress(OSError):
                cand.append((f"stun-{label.split()[0].lower()}", socket.gethostbyname(host), port, label))
        found = [None] * len(cand)

        def check(i):
            if udp_answers(cand[i][1], cand[i][2]):
                found[i] = cand[i]

        threads = [threading.Thread(target=check, args=(i,)) for i in range(len(cand))]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        for name, addr, port, label in filter(None, found):
            targets.append(Target(name, addr, RANK_DEST, udp=port, label=label))
        ok = [f"{label or KNOWN_HOSTS.get(addr, addr)} {addr}:{port}" for _, addr, port, label in filter(None, found)]
        su.done(", ".join(ok) or "none answers", "✓" if ok else "⚠")
        none = [f"{c[1]}:{c[2]}" for c, f in zip(cand, found) if not f]
        if none:
            su.note(f"no answer, skipped: {', '.join(none)}")
    stream = None       # (servers, [(direction, Mbit/s)] to cycle through, server that answered)
    if args.stream:
        su.step("UDP stream tests (load like a game stream or call, then quiet): finding a free server")
        rates = [rate_mbps(x) for x in args.stream_rate.split(",") if x.strip()]
        dirs = [x.strip() for x in args.stream_dirs.split(",") if x.strip()]
        bad = [x for x in dirs if x not in STREAM_DIRS]
        if bad:
            sys.exit(f"--stream-dirs: unknown {', '.join(bad)} (down, up, both)")
        if not shutil.which("iperf3"):
            su.done("iperf3 not installed (brew install iperf3), skipped", "⚠")
        else:
            servers = stream_servers(args.stream_server)
            r, k = stream_test(servers, min(rates[0], 5), 2)
            if r["error"]:
                su.done(f"no server answered ({r['error']}), skipped", "⚠")
            else:
                cycle = [(d, m) for m in rates for d in dirs]
                stream = (servers, cycle, k)
                # Mbit/s on the line, averaged over the cycle (both = twice the rate)
                avg = statistics.mean(m * (2 if d == "both" else 1) for d, m in cycle)
                gb = avg * min(1.0, args.stream_secs / args.stream_every) / 8 * 3600 / 1000
                su.done(f"{r['server']} {r['addr']}: {args.stream_secs} s of "
                        + ", ".join(f"{DIR_ARROW[d]}{m:g}" for d, m in cycle)
                        + f" Mbit/s in turn, one every {args.stream_every} s (~{gb:.1f} GB per hour)")
    if args.extra:
        su.step("Extra probes for the Tests tab (big packets, priority markings, IPv6)")
        extra = extra_probes(targets, first_isp)
        targets += extra
        v6 = any(t.v6 for t in extra)
        su.done(f"{len(extra)} probes" + ("" if v6 else ", no IPv6 on this connection"))
    targets.sort(key=lambda t: t.rank)
    su.step("Checking that macOS lets this program reach the local network")
    blocked = check_local_network_access(targets)
    su.done(*((blocked, "⚠") if blocked else ("ok",)))
    su.step("Checking the Mac's clock (the timer moments are measured on it)")
    c = clock_offset()
    clock_start = (time.time(), *c) if c else None
    su.done(f"{c[0] * 1000:+.0f} ms off time.apple.com" if c else "time.apple.com not reachable",
            "✓" if c else "⚠")
    su.step("Keeping this Mac awake during the test")
    # no idle sleep while this process lives (and none at all on the charger); closing the
    # lid on battery still sleeps
    awake = None
    with contextlib.suppress(OSError):
        awake = subprocess.Popen(["caffeinate", "-i", "-s", "-w", str(os.getpid())],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    su.done("ok" if awake else "caffeinate not found", "✓" if awake else "⚠")
    if on_battery():
        su.note("on battery: connect the charger for a long run (the test stops when the Mac "
                "sleeps), and keep the lid open", "⚠")
    setup = "direct" if direct else "router+ont" if ont else "router"
    write_run_json(out_dir, targets, {
        "start": time.time(), "argv": sys.argv[1:], "interval": args.interval, "link": link,
        "link_label": link_label, "iface": iface, "setup": setup,
        "clock": [clock_start] if clock_start else []})
    if args.web:
        su.step("Starting the web viewer")
        try:
            url, _ = web_viewer(args.out, f"/runs/{stamp}")
            su.done(f"{url} (stops by itself {WEB_IDLE // 60} min after its last page is closed)")
        except WebError as e:
            su.done(f"not started: {e}", "⚠")
    su.step("Starting the probes")

    full, link_samples, sampler = None, [], None
    counters_before = iface_counters(iface)
    err_samples = []    # (time, input errors) to correlate with loss events

    def sample_errors():
        # this Mac's own traffic and the interface errors, every second
        while not prober.stop.is_set():
            c = iface_counters(iface)
            if c:
                now = time.time()
                err_samples.append((now, c["ierrs"]))
                prober.traffic.append((now, c["ibytes"], c["obytes"], c["ierrs"]))
            prober.stop.wait(1)

    def run_status():
        # a command of the user's (e.g. reading the ONT's optical values), logged regularly
        while True:
            now = time.time()
            try:
                out = subprocess.run(args.status_cmd, shell=True, capture_output=True, text=True,
                                     timeout=60)
                text = out.stdout + out.stderr
            except subprocess.TimeoutExpired:
                text = "(timed out after 60 s)\n"
            log.rec("status", t=now, text=text)
            prober.status_runs += 1
            if prober.stop.wait(args.status_every):
                break
    if link == "wifi":
        sampler = start_link_sampler(2.0, link_samples)

    # hand the interpreter lock over every 1 ms (default 5 ms), so the analysis threads
    # don't delay the probe threads' timestamps
    sys.setswitchinterval(0.001)
    prober = Prober(targets, args.interval)
    prober.log, prober.link_samples = log, link_samples
    tracker = EventTracker(prober, link_label)
    tracker.out_dir = out_dir
    started = time.time()
    prober.run()
    threading.Thread(target=sample_errors, daemon=True).start()

    def check_clock():
        c = clock_offset()
        if c:
            prober.clock_checks.append((time.time(), *c))

    def watch_clock():
        # every 10 min: a timer's drift only counts if the Mac's own clock stayed put
        while not prober.stop.wait(600):
            check_clock()
    if clock_start:
        prober.clock_checks.append(clock_start)
    threading.Thread(target=watch_clock, daemon=True).start()
    if args.status_cmd:
        threading.Thread(target=run_status, daemon=True).start()

    def run_streams():
        # a test every --stream-every s on a fixed grid, the loads in turn, quiet in between:
        # a prime interval (23 s) can't line up with a timer on the path (30 s, 40 s, 2 min),
        # so the load falls on every moment of their cycles alike
        servers, cycle, k = stream
        t0, i = time.time() + args.stream_every, 0
        while not prober.stop.wait(max(0.0, t0 + i * args.stream_every - time.time())):
            direction, mbps = cycle[i % len(cycle)]
            prober.stream_now = now = time.time()
            with prober.lock:      # before the load starts: these rounds are marked, until
                # the test ends, however long it takes (a slow server: a minute and more).
                # A window that ended earlier would count rounds under load as quiet line:
                # their losses then sit in a minute whose rounds the real window takes out
                prober.stream_windows.append((now, math.inf, f"{direction} {mbps:g} Mbit/s"))
            # on disk right away: if the run stops during the test, these rounds still count
            # as loaded (up to a guess of its end)
            log.rec("stream_start", t=now, until=now + args.stream_secs + 25,
                    load=f"{direction} {mbps:g} Mbit/s")
            r, k = stream_test(servers, mbps, args.stream_secs, k, direction)
            with prober.lock:      # the window as it really was
                prober.stream_windows[-1] = stream_window(r)
            prober.stream.append(r)
            prober.stream_now = None
            log.rec("stream", **stream_record(r))
            # the next free slot of the grid (a slow test skips one)
            i = max(i + 1, math.ceil((time.time() - t0) / args.stream_every))
    if stream:
        threading.Thread(target=run_streams, daemon=True).start()
    tty = sys.stdout.isatty()
    term = None
    su.done()
    if tty:
        if sys.stdin.isatty():
            # keys without Enter and without echo, for scrolling the events list
            term = termios.tcgetattr(sys.stdin)
            ttymode.setcbreak(sys.stdin)
            threading.Thread(target=read_keys, args=(tracker, prober.stop), daemon=True).start()
    last_plain = last_save = last_slow = 0
    reason = "user"
    try:
        while True:
            time.sleep(0.1 if tty else 0.5)
            tracker.update()
            if tty:
                render(prober, tracker, f"{link_label} {iface}", link_samples, started, True)
            elif time.time() - last_plain >= 5:
                last_plain = time.time()
                d = tracker.done
                print(f"{time.time() - started:6.0f}s  " + "  ".join(
                    f"{t.name}={sum(1 for v in t.rtt[:d] if v is None)}/{d}" for t in targets),
                    flush=True)
            if time.time() - last_save >= 1:
                last_save = time.time()
                slow = last_save - last_slow >= 10
                if slow:
                    last_slow = last_save
                save_probes(prober, tracker.done, out_dir)
                save_logs(prober, slow=slow)
                write_live(out_dir, prober, tracker.done, "running")
            if args.duration and time.time() - started >= args.duration:
                reason = "duration"
                break
            if prober.slept:
                reason = "sleep"
                break
    except KeyboardInterrupt:
        if tty:     # right away: the dashboard makes way for what happens now
            sys.stdout.write("\x1b[H\x1b[2J\r\n  " + color("netdiag", "1", True)
                             + "  stopping, then writing the report…\x1b[K")
            sys.stdout.flush()
    finally:
        if term:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, term)
        su.leave()
    if tty:     # the startup steps, for the scrollback (the screen showing them is gone)
        print("netdiag\n" + "\n".join(su.text()) + "\n")
    el = time.time() - started
    took = (f"{el:.0f} s" if el < 60 else f"{el / 60:.0f} min" if el < 3600 else
            f"{int(el // 3600)} h {int(el % 3600 // 60)} min")
    print(f"Stopped after {took}. Analyzing {tracker.done:,} probe rounds and writing the report "
          "(a few seconds, up to a minute after a long run)…\n".replace(",", " ", 1)
          if tracker.done >= 1000 else
          f"Stopped after {took}. Analyzing {tracker.done} probe rounds and writing the report…\n",
          flush=True)
    prober.stop.set()
    if _POOL:
        for proc in list(_POOL._processes.values()):    # don't wait for a running scan
            proc.terminate()
        _POOL.shutdown(wait=False, cancel_futures=True)
    if sampler:
        sampler.terminate()
    tracker.update()
    if prober.slept:
        log.rec("sleep", asleep=prober.slept[0], awake=prober.slept[1], keep=prober.keep)
    if prober.slept:
        asleep, awake = prober.slept
        print(f"\nThe Mac was asleep from {time.strftime('%H:%M:%S', time.localtime(asleep))} "
              f"to {time.strftime('%H:%M:%S', time.localtime(awake))}, so the test stopped "
              "there. The report covers the time before the sleep.")
    if link == "wifi":
        # A neighbor scan takes the radio off-channel, so it only runs after the test, and
        # only when the Wi-Fi hop itself lost packets (otherwise Wi-Fi is ruled out anyway).
        router = next((t for t in targets if t.rank == RANK_ROUTER
                       and t.name not in tracker.dead), None)
        lost = sum(1 for v in router.rtt[:tracker.done] if v is None) if router else 0
        if router and lost >= 3 and lost >= 0.001 * tracker.done:
            print(f"\n{router.name} lost {lost} packets, so scanning Wi-Fi neighbors...")
            full = wifi_snapshot(iface)
        else:
            full = {"awdl_up": awdl_up(), "scan_skipped": router.name if router else "router"}
    if full:
        log.rec("wifi_scan", scan=full)
    check_clock()       # again at the end: did the Mac's clock stay right?
    # the raw data is complete from here on; the report is derived from it
    save_probes(prober, tracker.done, out_dir)
    save_logs(prober, final=True)
    log.rec("end", t=time.time(), reason=reason)
    log.flush()
    write_live(out_dir, prober, tracker.done, "finished")
    report(prober, tracker, link, iface, full, link_samples, counters_before, out_dir, err_samples,
           setup)


class Tee:
    def __init__(self, *streams):
        self.streams = streams

    def write(self, s):
        for st in self.streams:
            st.write(s)
        return len(s)

    def flush(self):
        for st in self.streams:
            st.flush()


def report(prober, tracker, link, iface, full, link_samples, counters_before, out_dir, err_samples,
           setup="router"):
    """Print the report, keep a copy in report.txt and write summary.json."""
    info = {}
    path = os.path.join(out_dir, "report.txt")
    with open(path + ".tmp", "w") as f, contextlib.redirect_stdout(Tee(sys.stdout, f)):
        stats = _report(prober, tracker, link, iface, full, link_samples, counters_before,
                        out_dir, err_samples, info)
        if stats:
            write_summaries(prober, tracker, stats, info, link, setup, out_dir)
    os.replace(path + ".tmp", path)


def atomic_write(path, text):
    """Replace a file in one step: a reader sees the old or the new one, never half of it."""
    with open(path + ".tmp", "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def jsonl(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n"


def jsonl_lines(path):
    """The complete lines of a JSON Lines file (without one cut off by a crash)."""
    with open(path) as f:
        lines = f.readlines()
    if lines and not lines[-1].endswith("\n"):
        lines.pop()
    return [l for l in lines if l.strip()]


def read_jsonl(path, lines=None):
    """The records of a JSON Lines file; a line cut off by a crash (the last one) is skipped."""
    if lines is None:
        lines = jsonl_lines(path)
    try:       # all at once: much faster than line by line
        return json.loads("[" + ",".join(lines) + "]")
    except ValueError:
        out = []
        for l in lines:
            with contextlib.suppress(ValueError):
                out.append(json.loads(l))
        return out


class RunLog:
    """log.jsonl: everything of a run besides the probes, one record per line, appended as it
    happens (from several threads). Record types:
      traceroute  {t, dest, text}                 the route found at the start
      traffic     {t, bytes_in, bytes_out, input_errors}   this Mac's counters, every second
      quality     {minute, send_ms, read_ms, misread}      worst delays per minute (last wins)
      clock       {t, offset_s, uncertainty_s}    the Mac's clock against time.apple.com
      misread     {t}                             a reply in time but read too late (send time)
      ttl         {target, t, ttl}                reply TTL: t null = the first, else a change
      tos         {target, counts}                reply TOS byte -> count (last wins)
      wifi        {t, rssi, noise, rate, channel} Wi-Fi link sample
      wifi_scan   {scan}                          the scan after the run
      stream_start {t, until, load}               a stream test starts (until = latest end)
      stream      {STREAM_FIELDS}                 the stream test's result
      status      {t, text}                       output of --status-cmd
      sleep       {asleep, awake, keep}           the Mac slept: rounds from `keep` on are void
      end         {t, reason}                     the run stopped (user, duration, sleep)"""

    def __init__(self, out_dir):
        self.f = open(os.path.join(out_dir, "log.jsonl"), "a")
        self.lock = threading.Lock()

    def rec(self, kind, **fields):
        line = jsonl({"type": kind, **fields})
        with self.lock:
            self.f.write(line)

    def flush(self):
        with self.lock:
            self.f.flush()


def write_live(out_dir, prober, rounds, state):
    """live.json: is the run still going (rewritten every second)."""
    atomic_write(os.path.join(out_dir, "live.json"), json.dumps(
        {"pid": os.getpid(), "updated": round(time.time(), 3), "rounds": rounds, "state": state}))


def probe_line(prober, n):
    def val(t):
        v = t.rtt[n]
        if isinstance(v, float):
            return f"{v:.3f}"
        if v is RESENT:
            return f'{{"resent":{t.resend_ms.get(n, 0):.0f}}}'
        return "null"
    return f'{{"n":{n},"t":{prober.send_t[n]:.4f},"rtt":[' + ",".join(map(val, prober.targets)) + "]}\n"


def save_probes(prober, upto, out_dir):
    """Append the finished rounds to probes.jsonl (every second during the run, so a crash, a
    kill or a dead battery doesn't lose the night's data)."""
    start = getattr(prober, "saved", 0)
    if upto <= start:
        return
    with open(os.path.join(out_dir, "probes.jsonl"), "a") as f:
        f.write("".join(probe_line(prober, n) for n in range(start, upto)))
    prober.saved = upto


TARGET_FIELDS = ("name", "addr", "rank", "hop", "port", "size", "tos", "v6", "extra", "label", "udp")


def write_run_json(out_dir, targets, info):
    """run.json, written at the start: what the run is, so it can be read back (`view`,
    `report`) even if it never got to write its report."""
    atomic_write(os.path.join(out_dir, "run.json"), json.dumps(
        {"version": RUN_VERSION, **info,
         "targets": [{k: getattr(t, k) for k in TARGET_FIELDS} for t in targets]}, indent=1))


def read_run_json(folder):
    """A run's run.json, or None if it's missing or from another version."""
    try:
        run = json.load(open(os.path.join(folder, "run.json")))
    except (OSError, ValueError):
        return None
    return run if run.get("version") == RUN_VERSION else None


class Replay:
    """A saved run read back from its folder, standing in for the Prober, so `view` and
    `report` show it with the current version."""
    replay = True
    timeout, tcp_timeout, keep, status_runs = 1.0, 1.9, None, 0

    def __init__(self, folder, progress=None):
        run = read_run_json(folder)
        if not run:
            sys.exit(f"{folder}: not a run of this version of netdiag (no run.json version "
                     f"{RUN_VERSION}), it can't be read")
        self.run = run
        path = os.path.join(folder, "summary.json")
        self.summary = json.load(open(path)) if os.path.exists(path) else {}
        self.targets = [Target(**{k: d[k] for k in TARGET_FIELDS if k in d}) for d in run["targets"]]
        by = {t.name: t for t in self.targets}
        if progress:
            progress(0.0, "reading the probes")
        lines = jsonl_lines(os.path.join(folder, "probes.jsonl"))
        # rows with a TCP probe answered only after a resend ({"resent": ms}); the rest
        # holds numbers and nulls only
        resent = [n for n, l in enumerate(lines) if "{" in l[1:]]
        rows = read_jsonl(None, lines)
        del lines
        if progress:
            progress(0.6, "reading the probes")
        log = []
        with contextlib.suppress(OSError):
            log = read_jsonl(os.path.join(folder, "log.jsonl"))
        sleep = next((r for r in log if r.get("type") == "sleep"), None)
        if sleep and sleep.get("keep") is not None:
            rows = rows[:sleep["keep"]]     # rounds around the sleep are void
        if len(rows) < 2:
            sys.exit(f"{folder}: not enough probe rounds to analyze")
        self.send_t = [r["t"] for r in rows]
        cols = list(zip(*(r["rtt"] for r in rows)))
        if len(cols) != len(self.targets):
            sys.exit(f"{folder}: probes.jsonl has {len(cols)} targets, run.json {len(self.targets)}")
        for t, col in zip(self.targets, cols):
            t.rtt = list(col)
        del cols
        for n in resent:
            if n >= len(rows):
                break
            for t in self.targets:
                v = t.rtt[n]
                if type(v) is dict:
                    t.rtt[n] = RESENT
                    t.resend_ms[n] = float(v.get("resent", 0))
        self.interval = run["interval"]
        self.slept = (sleep["asleep"], sleep["awake"]) if sleep else None
        self.argv = run.get("argv")
        self.clock_checks, self.traffic, self.misread, self.stream = [], [], [], []
        self.stream_windows, self.wifi_samples, self.wifi_scan, self.status_runs = [], [], None, 0
        quality, starting = {}, None
        for r in log:
            kind = r.get("type")
            if kind == "traffic":
                self.traffic.append((r["t"], r["bytes_in"], r["bytes_out"], r["input_errors"]))
            elif kind == "clock":
                self.clock_checks.append((r["t"], r["offset_s"], r["uncertainty_s"]))
            elif kind == "quality":
                quality[r["minute"]] = [r["minute"], r["send_ms"], r["read_ms"], r["misread"]]
            elif kind == "misread":
                self.misread.append(r["t"])
            elif kind == "ttl" and r["target"] in by:
                t = by[r["target"]]
                if r["t"] is not None:
                    t.ttl_changes.append((r["t"], r["ttl"]))
                if r["ttl"] is not None:
                    t.ttl = r["ttl"]
            elif kind == "tos" and r["target"] in by:
                by[r["target"]].reply_tos = Counter({int(k): v for k, v in r["counts"].items()})
            elif kind == "wifi":
                self.wifi_samples.append({k: v for k, v in r.items() if k != "type"})
            elif kind == "wifi_scan":
                self.wifi_scan = r["scan"]
            elif kind == "stream_start":
                starting = r
            elif kind == "stream":
                st = {k: r.get(k) for k in STREAM_FIELDS}
                st["dir"] = st["dir"] or "down"
                self.stream.append(st)
                self.stream_windows.append(stream_window(st))
                starting = None
            elif kind == "status":
                self.status_runs += 1
        if starting:      # the run stopped during a stream test: its rounds felt the load
            self.stream_windows.append((starting["t"], starting["until"], starting["load"]))
        self.quality = [quality[m] for m in sorted(quality)]
        self.stream_now = None
        per_round = sum(map(probe_bytes, self.targets))
        self.probe_kbps = per_round * 8 / 1000 / self.interval

    def done_rounds(self):
        return len(self.send_t)


BASE_TEXTS = [(d, dict(d)) for d in (SEGMENT_TEXT, SEGMENT_SHORT, ADVICE)]


def apply_setup(setup):
    """The texts for how this Mac was connected (router / ONT directly / router + ONT)."""
    for d, base in BASE_TEXTS:
        d.clear()
        d.update(base)
    extra = {"direct": (DIRECT_ONT_TEXT, DIRECT_ONT_SHORT, DIRECT_ONT_ADVICE),
             "router+ont": (SEPARATE_ONT_TEXT, SEPARATE_ONT_SHORT, SEPARATE_ONT_ADVICE)}.get(setup)
    for (d, _), more in zip(BASE_TEXTS, extra or ()):
        d.update(more)


def fmt_span(sec):
    return (f"{sec:.0f} s" if sec < 60 else f"{sec / 60:.0f} min" if sec < 3600 else
            f"{int(sec // 3600)} h {int(sec % 3600 // 60):02d} min")


def load_run(folder, draw):
    """Read a saved run and go through its rounds, showing the progress: draw(text) shows
    one line. Returns (Replay, EventTracker)."""
    last = [0.0]

    def progress(part, what, lo=0.0, hi=1.0):
        if time.time() - last[0] >= 0.1 or part >= 1:
            last[0] = time.time()
            share = lo + (hi - lo) * part
            draw(f"{bar(share, 30)} {100 * share:3.0f}%  {what}…")
    # roughly the time each step takes: reading 13%, the rounds 52%, the interval scan
    # (done with the first drawing, in one go) the rest
    rp = Replay(folder, lambda part, what: progress(part, what, 0.0, 0.13))
    apply_setup(rp.run["setup"])
    tracker = EventTracker(rp, rp.run["link_label"])
    tracker.out_dir = folder
    tracker.update(lambda part, what: progress(part, what, 0.13, 0.65))
    progress(1, "looking for regular loss intervals", 0.65, 0.65)
    return rp, tracker


def view_run(folder):
    """Show a saved run in the dashboard (on the alternate screen, keys in cbreak mode,
    both set up by the caller) until q. Returns False if it can't be read."""
    if not read_run_json(folder):
        return False
    def draw(text):
        sys.stdout.write("\x1b[H\r\n  " + color("netdiag", "1", True)
                         + f"  reading {os.path.basename(folder)}\x1b[K\r\n\r\n  {text}\x1b[K\x1b[J")
        sys.stdout.flush()
    rp, tracker = load_run(folder, draw)
    tracker.viewer, tracker.quit = True, False
    stop = threading.Event()
    keys = threading.Thread(target=read_keys, args=(tracker, stop), daemon=True)
    keys.start()
    desc = f"{rp.run['link_label']} {rp.run['iface']}"
    try:
        while not tracker.quit:
            render(rp, tracker, desc, rp.wifi_samples, rp.send_t[0], True)
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    stop.set()
    keys.join()
    return True


def fullscreen(fn, *a):
    """Run fn on the alternate screen with keys read one by one (cbreak), and restore both."""
    term = termios.tcgetattr(sys.stdin)
    sys.stdout.write("\x1b[?1049h\x1b[?25l")
    try:
        ttymode.setcbreak(sys.stdin)
        return fn(*a)
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, term)
        sys.stdout.write("\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()


# --- the web viewer (web/, served by Bun) ------------------------------------------------

WEB_PORTS = range(8417, 8427)
WEB_IDLE = 600      # one started in the background stops this long after its last page closed


class WebError(Exception):
    pass


def web_info(port):
    """What listens on 127.0.0.1:port: a netdiag web viewer ({"app", "logs"}), nothing
    ("free"), or something else (None)."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/info", timeout=1) as r:
            info = json.load(r)
        return info if isinstance(info, dict) and info.get("app") == "netdiag-web" else None
    except urllib.error.URLError as e:
        return "free" if isinstance(e.reason, ConnectionRefusedError) else None
    except (OSError, ValueError):
        return None


def web_command():
    """How to start the viewer: (argv, cwd). The netdiag-web executable next to this script
    or on the PATH; else Bun with web/ (its packages installed first if missing)."""
    here = os.path.dirname(os.path.realpath(__file__))
    exe = os.path.join(here, "netdiag-web")
    exe = exe if os.access(exe, os.X_OK) else shutil.which("netdiag-web")
    if exe:
        return [exe], None
    web = os.path.join(here, "web")
    if not os.path.exists(os.path.join(web, "package.json")):
        raise WebError("no netdiag-web executable next to netdiag.py or on the PATH "
                       "(README: Web viewer)")
    home_bun = os.path.expanduser("~/.bun/bin/bun")
    bun = shutil.which("bun") or (home_bun if os.access(home_bun, os.X_OK) else None)
    if not bun:
        raise WebError("needs the netdiag-web executable or Bun (https://bun.sh) "
                       "(README: Web viewer)")
    if not os.path.isdir(os.path.join(web, "node_modules")):
        r = subprocess.run([bun, "install", "--frozen-lockfile"], cwd=web,
                           capture_output=True, text=True)
        if r.returncode:
            raise WebError(f"bun install failed in {web}: "
                           + (r.stderr.strip().splitlines() or ["?"])[-1])
    return [bun, "server/index.ts"], web


def web_viewer(logs, path="/", background=True, open_browser=True):
    """Show the run folders in `logs` in the browser: reuse a viewer that serves them, else
    start one on the first free port. In the background it stops by itself once no page
    has had it open for WEB_IDLE s. Returns (url, the started process or None)."""
    logs = os.path.realpath(logs)
    free = None
    for port in WEB_PORTS:
        info = web_info(port)
        if isinstance(info, dict) and os.path.realpath(info.get("logs", "")) == logs:
            url = f"http://127.0.0.1:{port}{path}"
            if open_browser:
                webbrowser.open(url)
            return url, None
        if info == "free" and free is None:
            free = port
    if free is None:
        raise WebError(f"ports {WEB_PORTS[0]}–{WEB_PORTS[-1]} are all taken")
    argv, cwd = web_command()
    env = dict(os.environ, NETDIAG_LOGS=logs, PORT=str(free), NODE_ENV="production")
    if background:
        env["NETDIAG_WEB_IDLE"] = str(WEB_IDLE)
    err = tempfile.TemporaryFile()
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL if background else None,
                            stderr=err if background else None,
                            start_new_session=background)
    deadline = time.time() + 15
    while not isinstance(web_info(free), dict):
        if proc.poll() is not None:
            err.seek(0)
            lines = err.read().decode(errors="replace").strip().splitlines()
            raise WebError(lines[-1] if lines else f"stopped right away ({proc.returncode})")
        if time.time() > deadline:
            proc.terminate()
            raise WebError("didn't answer within 15 s")
        time.sleep(0.2)
    url = f"http://127.0.0.1:{free}{path}"
    if open_browser:
        webbrowser.open(url)
    return url, proc


def cmd_web(args):
    """The web viewer over the saved runs, until Ctrl+C."""
    try:
        url, proc = web_viewer(args.dir, background=False, open_browser=args.open)
    except WebError as e:
        sys.exit(f"web viewer: {e}")
    if not proc:
        print(f"The web viewer already runs: {url}")
        return
    print("Ctrl+C stops it.")
    try:
        proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        proc.wait()


def cmd_view(args):
    """Show a saved run in the dashboard, like a live run."""
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        sys.exit("view needs a terminal")
    if not fullscreen(view_run, args.dir):
        sys.exit(f"{args.dir}: not a run of this version of netdiag")


USAGE = """\
Find where packet loss and latency spikes on your connection come from: probes your
router, the ISP's routers and four internet destinations at the same moment.

  ./netdiag.py run              start a test (Ctrl+C stops it and writes the report)
  ./netdiag.py run -d 3600      … for one hour         -i 0.2   probe every 200 ms
  ./netdiag.py run --ont IP     with a separate ONT/modem in front of the router
  ./netdiag.py run --web        … and watch it in the browser too
  ./netdiag.py view DIR         look at a saved run in the same screens
  ./netdiag.py web              look at the saved runs in the browser
  ./netdiag.py report DIR       write a saved run's report again
  ./netdiag.py summarize        compare all saved runs in one table
  ./netdiag.py run -h           all options"""


def run_state(folder):
    """"running" (live.json fresh and its process alive), "finished", or "cut off"."""
    try:
        live = json.load(open(os.path.join(folder, "live.json")))
    except (OSError, ValueError):
        return "cut off"
    if live.get("state") == "finished":
        return "finished"
    alive = False
    with contextlib.suppress(OSError, TypeError):
        os.kill(live["pid"], 0)
        alive = True
    return "running" if alive and time.time() - live.get("updated", 0) < 5 else "cut off"


def run_rows(out):
    """The saved runs of this version, newest first: (folder, start, seconds, run, summary)."""
    rows = []
    for folder in sorted(glob.glob(os.path.join(out, "2*")), reverse=True):
        run = read_run_json(folder)
        if not run:
            continue
        path = os.path.join(folder, "summary.json")
        summary = json.load(open(path)) if os.path.exists(path) else None
        state = run_state(folder)
        if summary and state != "running":
            span = summary["end"] - summary["start"]
        else:          # running, or stopped without a report (a crash, the Mac's battery)
            span = 0
            with contextlib.suppress(OSError, ValueError, IndexError, KeyError):
                with open(os.path.join(folder, "probes.jsonl"), "rb") as f:
                    f.seek(max(0, os.path.getsize(f.name) - 8192))
                    lines = f.read().decode(errors="replace").split("\n")
                last = next(json.loads(l) for l in reversed(lines[1:-1]) if l.strip())
                span = last["t"] - run["start"]
        if state == "running":
            summary = None      # from a `report` while it runs: not this run's end
        rows.append((folder, run["start"], span, {**run, "state": state}, summary))
    return rows


def home_lines(rows, sel, cols, term_rows):
    """The start screen: how to use it, and the saved runs to pick from."""
    out = ["", color("  netdiag", "1", True)]
    out += ["  " + l for l in USAGE.splitlines()] + [""]
    if not rows:
        return out + [color("  No saved runs yet: start one with n (or ./netdiag.py run).", GREY, True)]
    out.append(color("  Saved runs", "1", True) + color("   ↑/↓ choose · Enter view · n new run · q quit",
                                                        GREY, True))
    out.append(color(f"    {'started':<20}{'length':>12}   {'connection':<26}{'probes':>8}   "
                     f"{'ISP-side loss':>14}   status", GREY, True))
    room = max(3, term_rows - len(out) - 1)
    top = min(max(0, sel - room // 2), max(0, len(rows) - room))
    for i, (folder, start, span, run, summary) in enumerate(rows[top:top + room], top):
        loss = "-"
        if summary:
            isp = [t["loss_pct"] for t in summary["targets"]
                   if t["rank"] > RANK_ONT and not t.get("extra") and t["probe"] == "icmp" and not t["silent"]]
            loss = f"{statistics.median(isp):.2f}%" if isp else "-"
        status = ("running" if run["state"] == "running" else "stopped by sleep"
                  if summary and summary.get("slept") else "report written"
                  if summary else "no report (cut off)")
        line = (f"{time.strftime('%a %d.%m. %H:%M', time.localtime(start)):<20}{fmt_span(span):>12}   "
                f"{run['link_label'] + ' · ' + run['setup']:<26}{run['interval'] * 1000:>6.0f} ms"
                f"{loss:>17}   {status}")
        out.append(color(f"  ▶ {line}", "1;7", True) if i == sel else f"    {line}")
    return out


def home(out_dir):
    """The start screen; returns "run" to start a new run, None to quit."""
    rows, sel = run_rows(out_dir), 0
    fd = sys.stdin.fileno()
    while True:
        cols, term_rows = shutil.get_terminal_size((100, 30))
        lines = home_lines(rows, sel, cols, term_rows)[:term_rows]
        sys.stdout.write("\x1b[H" + "\x1b[K\r\n".join(fit(l, cols - 1) for l in lines) + "\x1b[K\x1b[J")
        sys.stdout.flush()
        if not select.select([fd], [], [], 1)[0]:
            continue           # redraw now and then (window size, runs being written)
        k = os.read(fd, 16)
        if k in (b"q", b"Q", b"\x1b"):
            return None
        if k in (b"n", b"N"):
            return "run"
        if k in (b"\x1b[A", b"k") and rows:
            sel = (sel - 1) % len(rows)
        elif k in (b"\x1b[B", b"j") and rows:
            sel = (sel + 1) % len(rows)
        elif k in (b"\r", b"\n", b"\x1b[C") and rows:
            view_run(rows[sel][0])
            rows = run_rows(out_dir)
            sel = min(sel, max(0, len(rows) - 1))


def cmd_home(args):
    """No command: how to use it, and the saved runs to look at."""
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        print(USAGE)
        return
    if fullscreen(home, "netdiag-logs") == "run":
        ap = build_parser()
        run = ap.parse_args(["run"])
        run.func(run)


def cmd_report(args):
    """Analyze a saved run again, with this version of the analysis."""
    tty = sys.stdout.isatty()
    print(f"Analyzing {args.dir} again...")
    rp, tracker = load_run(args.dir, lambda text: tty and print(f"\r  {text}\x1b[K", end="", flush=True))
    if tty:
        print("\r\x1b[K", end="")
    old, kept = os.path.join(args.dir, "report.txt"), os.path.join(args.dir, "report.before.txt")
    if os.path.exists(old) and not os.path.exists(kept):
        shutil.copy(old, kept)      # the first report stays around for comparison
    setup, link = rp.run["setup"], rp.run["link"]
    print(f"{len(rp.send_t)} probe rounds.")
    errs = [(t, e) for t, _, _, e in rp.traffic]
    report(rp, tracker, link, rp.run["iface"], rp.wifi_scan, rp.wifi_samples, None, args.dir, errs,
           setup)


def save_logs(prober, slow=False, final=False):
    """Append what's new of the side logs to log.jsonl: this Mac's traffic, the clock checks,
    misread replies, Wi-Fi samples, route (TTL) changes; the measurement quality of finished
    minutes (with slow / final: also the running one) and the reply markings (final, or
    every minute)."""
    log = prober.log
    saved = prober.__dict__.setdefault("log_saved", {"traffic": 0, "clock": 0, "misread": 0,
                                                     "wifi": 0, "quality": {}, "ttl": {},
                                                     "tos": {}, "tos_at": 0})
    for key, rows, make in (
            ("traffic", prober.traffic, lambda r: dict(t=round(r[0], 1), bytes_in=r[1],
                                                         bytes_out=r[2], input_errors=r[3])),
            ("clock", prober.clock_checks, lambda r: dict(t=round(r[0], 1), offset_s=round(r[1], 6),
                                                          uncertainty_s=round(r[2], 6))),
            ("misread", prober.misread, lambda r: dict(t=round(r, 4))),
            ("wifi", getattr(prober, "link_samples", []), lambda r: r)):
        n = len(rows)
        for r in rows[saved[key]:n]:
            log.rec(key, **make(r))
        saved[key] = n
    now_minute = time.time() // 60 * 60
    for m, a, b, c in [tuple(q) for q in list(prober.quality)]:
        if (m < now_minute or slow or final) and saved["quality"].get(m) != (a, b, c):
            saved["quality"][m] = (a, b, c)
            log.rec("quality", minute=m, send_ms=round(a, 1), read_ms=round(b, 1), misread=c)
    for t in prober.targets:
        if not is_icmp(t):
            continue
        first, n = saved["ttl"].get(t.name, (False, 0))
        changes = list(t.ttl_changes)
        if not first and t.ttl is not None:
            # the first TTL seen; unknown if it already changed since
            log.rec("ttl", target=t.name, t=None, ttl=None if changes else t.ttl)
            first = True
        for w, ttl in changes[n:]:
            log.rec("ttl", target=t.name, t=round(w, 4), ttl=ttl)
        saved["ttl"][t.name] = (first, len(changes))
    if final or time.time() - saved["tos_at"] >= 60:
        saved["tos_at"] = time.time()
        for t in prober.targets:
            counts = {str(k): v for k, v in dict(t.reply_tos).items()}
            if is_icmp(t) and counts and saved["tos"].get(t.name) != counts:
                saved["tos"][t.name] = counts
                log.rec("tos", target=t.name, counts=counts)
    log.flush()


def _report(prober, tracker, link, iface, full, link_samples, counters_before, out_dir, err_samples,
            info):
    done = tracker.done
    # the extra probes get their statistics, but stay out of the loss analysis
    targets = [t for t in prober.targets if not t.extra]
    if not done:
        print("Stopped before any probe round completed.")
        return None

    replay = getattr(prober, "replay", False)
    atomic_write(os.path.join(out_dir, "events.json"), json.dumps(
        [{**e, "targets": sorted(e["targets"])} for e in tracker.events], indent=1))

    dur = prober.send_t[done - 1] - prober.send_t[0]
    print(f"\nRan {dur / 60:.1f} min, {done} probe rounds every {prober.interval * 1000:.0f} ms. "
          f"Raw data: {out_dir}/")
    print(f"Command: {' '.join(['netdiag.py'] + (getattr(prober, 'argv', None) or sys.argv[1:]))}"
          + ("  (analyzed again with this version)" if replay else ""))
    if prober.slept:
        print(f"Stopped early: the Mac went to sleep at "
              f"{time.strftime('%H:%M:%S', time.localtime(prober.slept[0]))}.")
    if prober.misread:
        print(f"⚠ This Mac was too busy to read {len(prober.misread)} replies in time (first at "
              f"{time.strftime('%H:%M:%S', time.localtime(prober.misread[0]))}): they arrived "
              "within the timeout but count as lost, so ICMP loss is overstated. Close other "
              "heavy apps and run again.")
    kinds = Counter(e["kind"] for e in tracker.events)
    print(f"Events: {kinds['loss']} loss, {kinds['spike']} latency spike, all listed in events.txt")

    findings = []
    stats = {}
    for t in prober.targets:
        series = analyze_series({n: t.rtt[n] for n in range(done)}, prober.interval)
        series["tcp"] = bool(t.port)
        stats[t.name] = series
        print_series(f"{t.name} ({t.addr}, {probe_label(t)})", series)
        if t.late:
            print(f"  late      {t.late} replies arrived after the {prober.timeout:.0f}s timeout")
        if t.extra:
            continue
        if t.rank == RANK_ROUTER:
            findings += findings_for(series, t.name, link, modes=is_icmp(t))
        elif t.rank == RANK_DEST:
            findings += findings_for(series, t.name, link, loss=False, modes=is_icmp(t))
    # with a clean first hop, Wi-Fi can't be what loses the internet packets
    router = next((stats[t.name] for t in targets if t.rank == RANK_ROUTER
                   and t.name not in tracker.dead), None)
    local_clean = bool(router) and router["loss_pct"] < 0.1
    findings += loss_pattern([t for t in targets if t.rank == RANK_DEST], stats,
                             "ethernet" if local_clean else link)

    # loss over time: only the timers that are statistically significant over the whole run
    first, last = prober.send_t[0], prober.send_t[done - 1]
    timers = scan_views(tracker.loss_t, first, last, prober.interval, None, guesses=0,
                        windows=[w[:2] for w in prober.stream_windows])[0][5]
    info["timers"] = [{"period": c["period"], "phase": round(c["phase"], 3), "hits": c["hits"],
                       "cycles": c["cycles"]} for c in timers if significance(c) == 2]
    tracker.timers = [c for c in timers if significance(c) == 2]
    atomic_write(os.path.join(out_dir, "events.txt"),      # losses at a timer tagged
                 "time        type    lasted  targets\n" + "".join(
                     event_line(e, prober.interval, False, tracker.timers) + "\n"
                     for e in tracker.events))
    print("\n── Loss over time " + "─" * 44)
    for line in loss_over_time(tracker.isp_loss, first, last, prober.interval, timers, 80, False,
                               False, windows=prober.stream_windows):
        print(line)
    if prober.stream:
        print("\n── UDP stream tests " + "─" * 42)
        rows = stream_rows(prober, False)
        for line in rows if len(rows) <= 60 else rows[:20] + [f"  … {len(rows) - 40} more …"] + rows[-20:]:
            print(line)
        if tracker.stream_rounds:
            print(f"  ({tracker.stream_rounds} probe rounds during the tests are left out of the "
                  "events, the loss over time, the timer search, the trends and the real-time view)")
    rows = load_rows(tracker, False)
    if rows:
        print("\n── Quiet vs load " + "─" * 45)
        print("  loss of each probe group, and how much slower it answered than on the quiet line")
        for line in rows:
            print(line)
    comp = comparisons(prober, tracker)
    info["comparisons"] = comp
    if comp:
        print("\n── Comparisons " + "─" * 47)
        for topic, text in comp:
            print(f"  {topic:<18}" + wrap(text, 58, " " * 20))
    trend = trend_lines(prober, tracker, 120, False, link_samples)
    if trend:
        print("\n── Trends: what changed over the run " + "─" * 25)
        for line in trend:
            print(line)

    findings = localize(tracker, targets, stats, prober.interval, info) + findings
    per = tracker.period(force=True)
    info["periodic"] = per
    if per:
        P, w = per["period"], per["window"] / 2
        in_win = [n for n in range(done)
                  if abs((prober.send_t[n] - per["phase"] + P / 2) % P - P / 2) <= w]
        alive = sorted((t for t in targets if t.name not in tracker.dead),
                       key=lambda t: (t.rank, t.port or 0))
        hit = [t for t in alive if any(is_lost(t.rtt[n]) for n in in_win)]
        where = ""
        if hit and hit[0] is not alive[0]:
            ok = [t.name for t in alive[:alive.index(hit[0])]]
            where = (f" {', '.join(ok)} never lost a packet at those moments, "
                     f"{hit[0].name} and later targets did, so it's from {hit[0].name} on.")
        per["first_hit"] = hit[0].name if hit else None
        findings.insert(1, ("!", f"The losses recur on a fixed timer: {period_text(per)}; "
                            f"{per['share'] * 100:.0f}% of all loss rounds fall in that window. "
                            "Random loss doesn't do that: a device on the path runs a periodic "
                            f"job that briefly stops forwarding.{where}"))
    if all(s["loss_pct"] >= 90 for s in stats.values()):
        findings = [("!", "Nothing answered at all: the connection was down during this run "
                     "(cable unplugged, no address from the ISP, or VPN/firewall blocking).")]
    for name in sorted(tracker.dead):
        findings.append(("i", f"{name} never answered this kind of probe, so it was left out of "
                         "the analysis (the device ignores it, not a connection problem)."))
    if link == "wifi":
        wifi = [{**(full or {}), **s} for s in link_samples] or ([full] if full else [])
        findings += wifi_findings(wifi)
    elif not replay:       # today's interface counters say nothing about an old run
        findings += ethernet_findings(iface, counters_before, iface_counters(iface))
    findings += error_correlation(tracker, err_samples, iface)
    print_findings(findings)
    return stats


def write_summaries(prober, tracker, stats, info, link, setup, out_dir):
    """summary.json, read by `summarize` to compare runs."""
    done = tracker.done
    rows = []
    for t in prober.targets:
        r = stats[t.name]
        rows.append({"name": t.name, "addr": t.addr, "hop": t.hop, "probe": probe_label(t),
                     "rank": t.rank, "sent": r["sent"], "lost": r["lost"],
                     "loss_pct": round(r["loss_pct"], 3),
                     "resent": r.get("resent", 0),
                     "p50": round(r["p50"], 2) if "p50" in r else None,
                     "silent": t.name in tracker.dead, "extra": t.extra})
    summary = {"start": prober.send_t[0], "end": prober.send_t[done - 1], "rounds": done,
               "interval": prober.interval, "link": link, "setup": setup, "targets": rows,
               "verdict": info.get("verdict"), "shared": info.get("shared"),
               "periodic": info.get("periodic"), "comparisons": info.get("comparisons"),
               "version": RUN_VERSION, "slept": prober.slept, "misread": len(prober.misread),
               "timers": info.get("timers"), "clock": prober.clock_checks,
               "stream": prober.stream,
               "load": {k: {g: [v[0], v[1], v[3], v[4]] for g, v in st.items()}
                        for k, st in tracker.load.items()},
               "realtime": {"targets": [t.name for t in tracker.rt_targets],
                            "rounds": sum(c[0] for c in tracker.rt.values()),
                            "lost": sum(c[1] for c in tracker.rt.values()),
                            "late40": sum(c[2] for c in tracker.rt.values()),
                            "late80": sum(c[3] for c in tracker.rt.values()),
                            "gaps": {str(k): v for k, v in sorted(tracker.gaps.items())}},
               "argv": getattr(prober, "argv", None) or sys.argv[1:]}
    atomic_write(os.path.join(out_dir, "summary.json"), json.dumps(summary, indent=1))


def cmd_summarize(args):
    """Compare several runs (e.g. different times of day) side by side."""
    paths = sorted(p for d in args.dirs for p in glob.glob(os.path.join(d, "**", "summary.json"),
                                                           recursive=True)
                   if read_run_json(os.path.dirname(p)))      # runs of this version only
    if not paths:
        sys.exit("No summary.json found (runs made with this version of netdiag write one).")
    head = ("| start | min | setup | probe | first device | ISP first hop | internet ICMP "
            "| internet TCP: resent / lost | internet UDP | real-time: late or lost / freezes per h "
            "| stream test: lost median / worst | internet loss quiet / under load "
            "| loss starts | timers | tests |")
    lines = [head, "|" + "---|" * 15]
    for p in paths:
        s = json.load(open(p))
        live = [t for t in s["targets"] if not t["silent"] and not t.get("extra")]
        icmp = [t for t in live if t["probe"] == "icmp"]
        first = next((t for t in icmp if t["rank"] == RANK_ROUTER), None)
        hops = [t for t in icmp if RANK_HOP <= t["rank"] < RANK_DEST]
        isp = min(hops, key=lambda t: t["rank"]) if hops else None
        med = lambda ts: f"{statistics.median(t['loss_pct'] for t in ts):.2f}%" if ts else "-"
        dest_icmp = [t for t in icmp if t["rank"] == RANK_DEST]
        dest_tcp = [t for t in live if t["probe"].startswith("tcp") and t["rank"] == RANK_DEST]
        dest_udp = [t for t in live if t["probe"].startswith("udp") and t["rank"] == RANK_DEST]
        # TCP: loss_pct counts resends too; "resent" (newer runs) says how many of them
        tcp = "-"
        if dest_tcp:
            res = statistics.median(100 * (t.get("resent") or 0) / max(1, t["sent"]) for t in dest_tcp)
            tcp = f"{res:.2f}% / {statistics.median(t['loss_pct'] for t in dest_tcp) - res:.2f}%" \
                if all(t.get("resent") is not None for t in dest_tcp) else med(dest_tcp) + " (not split)"
        rt = s.get("realtime") or {}
        realtime = "-"
        if rt.get("rounds"):
            hours = rt["rounds"] / max(1, len(rt["targets"])) * s["interval"] / 3600
            freezes = sum(v for k, v in rt["gaps"].items() if int(k) * s["interval"] >= 0.1)
            realtime = f"{100 * rt['late80'] / rt['rounds']:.2f}% / {freezes / max(hours, 1e-9):.1f}"
        ok = [test_loss(r) for r in s.get("stream") or [] if test_loss(r) is not None]
        stream = (f"{statistics.median(ok):.2f}% / {max(ok):.2f}% ({len(ok)} tests)" if ok else "-")
        # internet loss on the quiet line vs under the stream tests' load
        load = s.get("load") or {}
        share = lambda sts: (100 * sum(st.get("internet", [0, 0])[1] for st in sts)
                             / max(1, sum(st.get("internet", [0, 0])[0] for st in sts)))
        busy = [st for k, st in load.items() if k != "quiet" and not k.startswith("traffic")]
        quiet_load = (f"{share([load['quiet']]):.2f}% / {share(busy):.2f}%"
                      if "quiet" in load and busy else "-")
        timers = ", ".join(f"{c['period']} s ({100 * c['hits'] / c['cycles']:.0f}%)"
                           for c in s.get("timers") or []) or (
            f"{s['periodic']['period']} s" if s.get("periodic") else "-")
        # tests in short: = no clear difference, ≠ a clear one; direction as down / up
        short = {"Packet size": "size", "Priority marking": "marking", "IPv4 vs IPv6": "IPv6",
                 "Protocol": "UDP"}
        tests = []
        for topic, text in s.get("comparisons") or []:
            if topic in short:
                tests.append(f"{short[topic]} {'=' if 'no clear difference' in text else '≠'}")
            elif topic == "Direction" and "→ you" in text:
                m = re.search(r"ISP → you ([\d.]+%), you → ISP ([\d.]+%)", text)
                if m:
                    tests.append(f"down {m.group(1)} / up {m.group(2)}")
        tests = ", ".join(dict.fromkeys(tests)) or "-"
        v = s.get("verdict")
        fmt = lambda t: f"{t['name']} {t['loss_pct']:.2f}%" if t else "-"
        lines.append(
            f"| {time.strftime('%a %Y-%m-%d %H:%M', time.localtime(s['start']))} "
            f"| {(s['end'] - s['start']) / 60:.0f} | {s['setup']}/{s['link']} "
            f"| {s['interval'] * 1000:.0f} ms | {fmt(first)} | {fmt(isp)} | {med(dest_icmp)} "
            f"| {tcp} | {med(dest_udp)} | {realtime} | {stream} | {quiet_load} | {(v['from'] + ' → ' + v['to']) if v else 'unclear'} "
            f"| {timers} | {tests} |")
    out = "\n".join(lines)
    print(out)
    if args.out:
        with open(args.out, "w") as f:
            f.write(out + "\n")
        print(f"\nSaved to {args.out}")


def loss_pattern(dests, stats, link):
    """One finding describing how the internet targets lose packets (bursts vs isolated)."""
    lossy = [t for t in dests if stats[t.name]["loss_pct"] >= 0.5 and stats[t.name]["bursts"]]
    if not lossy:
        return []
    bursts = [b for t in lossy for b in stats[t.name]["bursts"]]
    iv = stats[lossy[0].name]["interval"]
    short = max(1, int(0.3 / iv))
    pcts = [stats[t.name]["loss_pct"] for t in lossy]
    names = ", ".join(t.name for t in lossy)
    if sum(1 for b in bursts if b <= short) / len(bursts) >= 0.8:
        return [("!", f"{names} lose {min(pcts):.1f}–{max(pcts):.1f}% of packets, almost all as "
                 f"isolated losses ({fmt_dur(iv)}–{fmt_dur(short * iv)}), not outages: individual "
                 f"packets getting lost, from {loss_causes(link)}.")]
    return [("!", f"{names} lose {min(pcts):.1f}–{max(pcts):.1f}% of packets, including outages "
             f"up to {fmt_dur(max(bursts) * iv)}: short outages (link flaps, resets).")]


def error_correlation(tracker, samples, iface):
    """Do the interface's input-error increments line up with loss events?"""
    jumps = [t for (t0, a), (t, b) in zip(samples, samples[1:]) if b > a]
    if not jumps:
        return []
    losses = [e for e in tracker.events if e["kind"] == "loss" and e["seg"] != "ratelimit"]
    near = lambda t: any(-0.6 <= j - t <= 1.6 for j in jumps)
    hit = sum(1 for e in losses if near(e["t"]))
    # how often would a random moment "coincide" with an error just by chance?
    chance = sum(1 for t, _ in samples if near(t)) / len(samples)
    out = [("i", f"{iface} counted input errors in {len(jumps)} of {len(samples)} half-second "
            f"samples; {hit} of {len(losses)} loss events happened at the same time "
            f"(by chance alone: ~{chance * len(losses):.0f}).")]
    if not losses:
        return out
    rate = hit / len(losses)
    if chance >= 0.7:
        out.append(("i", f"Input errors on {iface} happen so often that they can't be matched to "
                    "individual losses. To rule out the adapter, compare with a run over another "
                    "adapter or Wi-Fi: if the loss stays the same, the adapter isn't the cause."))
    elif rate >= 0.5 and rate > chance + 0.25:
        out.append(("!", f"Most loss events coincide with input errors on {iface}: frames are "
                    "damaged or lost on the way into this computer. Swap the cable and the "
                    "Ethernet adapter before blaming the line."))
    elif losses:
        out.append(("i", f"Input errors on {iface} mostly don't coincide with the losses, so they "
                    "are probably frames this adapter discards anyway (e.g. other VLANs / "
                    "multicast) and not the cause."))
    return out


def binom_tail(n, k, p):
    """P(X >= k) for X ~ Binomial(n, p), in log space so large n doesn't overflow."""
    if k <= 0:
        return 1.0
    if p <= 0:
        return 0.0
    if p >= 1:
        return 1.0
    if k <= n * p:
        return 1.0      # at or below the expected count: not unusual at all
    lp, lq = math.log(p), math.log1p(-p)
    # above the mean the terms only shrink, so stop once they no longer matter
    first = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * lp + (n - k) * lq
    total = 0.0
    for i in range(k, n + 1):
        x = math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
        total += math.exp(x - first)
        if x - first < -40:
            break
    return min(1.0, math.exp(first) * total)


def period_scan(times, start, end, interval=0.05, max_period=300, masked=0.0, loaded=0.0, skip=None):
    """Candidate loss intervals, most convincing first.

    `times` are the send times of rounds with a loss. For each whole-second period, find
    the phase window that the most cycles have a loss in, and how unlikely that many hits
    would be with random loss (`p`). Phases come from the epoch, so they match the wall clock.
    `masked`: share of the time whose losses were taken out (already explained by another
    interval), so the remaining ones happened in the rest of the time. `loaded`: share of the
    time under a stream test's load, whose losses aren't in `times`: spread over every moment
    of a cycle alike (the tests' own interval, `skip`, and its multiples are left out), so a
    cycle counts for its quiet share."""
    dur = end - start
    bursts = []
    for t in sorted(times):        # a drop spanning a few rounds counts once
        if not bursts or t - bursts[-1] > 0.3:
            bursts.append(t)
    if len(bursts) < 4 or dur < 60:
        return []
    # intervals under 5 s need fine sampling to see where in the cycle a loss falls
    periods = [P for P in range(1 if interval <= 0.2 else 5, int(min(max_period, dur / 3)) + 1)
               if not skip or P % skip]
    quiet = dur * (1 - loaded)
    rate = len(bursts) / (quiet * (1 - masked))
    found = []
    tests = 0
    for P in periods:
        w = min(0.5, P / 8)         # the matching window shrinks for short intervals
        # chance a cycle has a loss in the window. Probes go out on a fixed grid, so a loss
        # can only fall on a probe moment, and a window placed on one covers up to w /
        # interval + 1 of them: count it as one probe interval wider (or a 100 ms grid
        # turns random loss into a "significant" 1 s pattern).
        p_cycle = 1 - math.exp(-rate * (w + interval))
        tests += min(P / w, len(bursts))   # windows tried: one per loss, at most P / w distinct
        # (phase in the cycle, cycle number); the copy shifted by one cycle lets a window
        # wrap around the end of the cycle
        ph = sorted((t % P, int(t // P)) for t in bursts)
        ext = ph + [(q + P, k - 1) for q, k in ph]
        # slide a window of width w over the phases, counting distinct cycles inside it
        inside, top, j = Counter(), None, 0
        for i, (p0, _) in enumerate(ph):
            while j < i + len(ph) and ext[j][0] - p0 <= w:
                inside[ext[j][1]] += 1
                j += 1
            if top is None or len(inside) > top[0]:
                qs = [q for q, _ in ext[i:j]]
                # spread of the hits: 10th to 90th percentile, so one stray loss doesn't count;
                # each lost probe stands for up to one probe interval of outage
                spread = qs[(len(qs) - 1) * 9 // 10] - qs[(len(qs) - 1) // 10] + interval
                top = (len(inside), statistics.median(qs) % P, spread)
            k = ext[i][1]
            inside[k] -= 1
            if not inside[k]:
                del inside[k]
        cycles = math.ceil(quiet / P)
        hits = min(top[0], cycles)
        # binomial tail P(X >= hits): how likely is this many by chance?
        tail = binom_tail(cycles, hits, p_cycle)
        found.append({"period": P, "phase": top[1], "spread": top[2], "hits": hits, "cycles": cycles,
                      "expected": round(cycles * p_cycle, 1), "p": tail, "window": w})
    # Many intervals and positions in the cycle were tried and only the best is shown, so
    # correct for that (Bonferroni) by the number of windows tried.
    for c in found:
        c["p_adj"] = min(1.0, c["p"] * tests)
    found.sort(key=lambda c: c["p"])
    # A timer every 30 s makes every 6 s (10 s, 15 s) look regular too: one of the 6 s moments
    # always hits, and the shorter interval has more cycles, so it can win on odds. Then
    # most of the 6 s hits sit in one of the five 6 s slots of a 30 s cycle, while a real
    # 6 s timer spreads them evenly (1/k each): take the multiple if its slot holds clearly
    # more than that, halfway to all of them.
    changed = True
    while found and changed:
        changed, best = False, found[0]
        P = best["period"]
        for m in sorted(found, key=lambda c: c["period"]):
            k = m["period"] // P
            if (m["period"] > P and m["period"] % P == 0 and significance(m)
                    and m["hits"] >= (1 + 1 / k) / 2 * best["hits"]
                    and abs((m["phase"] - best["phase"] + P / 2) % P - P / 2)
                    <= best["window"] + m["window"]):
                found.remove(m)
                found.insert(0, m)
                changed = True
                break
    return found


def find_period(times, start, end, interval, max_period=300, windows=()):
    """Do the losses recur at the same point of a fixed cycle (a timer somewhere)?"""
    found = period_scan(times, start, end, interval, max_period,
                        loaded=loaded_share(windows, start, end), skip=stream_grid(windows))
    best = found[0] if found else None
    if not best or significance(best) < 2:
        return None
    P, ph0, w = best["period"], best["phase"], best["window"]
    best["share"] = sum(1 for t in times
                        if abs((t - ph0 + P / 2) % P - P / 2) <= w / 2) / len(times)
    # wall-clock seconds (time zones are whole minutes, so epoch seconds mod 60 match)
    best["seconds"] = wall_seconds(best)
    best["start"] = start
    best["drift"] = phase_drift(best, sorted(times))
    return best


def wall_seconds(c):
    """Second(s) of the minute a candidate hits, if its period divides a minute."""
    P = c["period"]
    return sorted((c["phase"] + k * P) % 60 for k in range(60 // P)) if 60 % P == 0 else None


def moment_text(P, phase, start):
    """When in its cycle a timer hits, in words. Phases count from the epoch, so cycles that
    fit into a minute start on the full minute."""
    if P == 1:
        frac = f"{phase % 1:.2f}"[1:]       # ".27"
        return f"at :00{frac}, :01{frac}, :02{frac}, …"
    if 60 % P == 0 and P >= 30:
        return "at " + " and ".join(f":{(phase + k * P) % 60:05.2f}" for k in range(60 // P)) + " of every minute"
    if 60 % P == 0:
        return f"at :{phase % P:05.2f}, :{phase % P + P:05.2f}, :{phase % P + 2 * P:05.2f}, …"
    # doesn't fit evenly into a minute: name the first one by the clock
    if start is None:      # summary.json from an older version
        return f"at phase {phase:.2f} s"
    return f"first at {clock(start + (phase - start) % P, 2)}, then every {P} s"


def period_text(per):
    when = f", {moment_text(per['period'], per['phase'], per.get('start'))}"
    spread = f", losses within {per['spread'] * 1000:.0f} ms" if "spread" in per else ""
    if per.get("drift"):
        spread += f", the moment drifts {per['drift'] * 1000:+.0f} ms per hour"
    return (f"every {per['period']} s{when}{spread}: {per['hits']} of "
            f"{per['cycles']} cycles (expected by chance: ~{per['expected']:.0f})")


def segment_by_rate(targets, loss_pct, rounds, min_step=0.2, min_packets=8):
    """Find where the loss rate steps up and stays up for every target behind it (like mtr).

    Random per-packet loss on a shared segment rarely hits two destinations in the
    same round, so this is more reliable than counting per-round events. The step
    must be at least `min_packets` lost packets so a few random drops in a short
    run don't produce a confident answer.
    Returns (hop_before, hop_after, loss_before, loss_after, segment) or None.
    """
    min_step = max(min_step, 100 * min_packets / rounds) if rounds else 100
    silent = [t.rank for t in targets if loss_pct[t.name] >= 90]   # ignores this probe type
    targets = [t for t in targets if loss_pct[t.name] < 90]
    hops = sorted((t for t in targets if t.rank < RANK_DEST), key=lambda t: (t.rank, not t.port))
    dests = [t for t in targets if t.rank == RANK_DEST]
    chain = [(t.name, t.rank, loss_pct[t.name]) for t in hops]
    if dests:
        # median, not min: one destination (or protocol) with less loss shouldn't hide the step
        chain.append(("internet", RANK_DEST, statistics.median(loss_pct[t.name] for t in dests)))
    prev_name, prev_rank, prev_loss = "you", -1, 0.0
    for i, (name, rank, l) in enumerate(chain):
        if l - prev_loss >= min_step and all(x >= 0.5 * l for _, _, x in chain[i:]):
            # silent devices in between hide where exactly the segment starts
            if any(prev_rank < r < rank for r in silent):
                return prev_name, name, prev_loss, l, "unclear"
            return prev_name, name, prev_loss, l, segment_for(prev_rank, rank)
        prev_name, prev_rank, prev_loss = name, rank, l
    return None


def localize(tracker, targets, stats, interval, info=None):
    out = []
    info = {} if info is None else info
    loss = tracker.tally("loss")
    spikes = tracker.tally("spike")

    print("\n── Where it happens " + "─" * 42)
    for kind, tally, label in (("loss", loss, "loss events"), ("spike", spikes, "latency spikes")):
        if not tally:
            print(f"  {label}: none")
            continue
        print(f"  {label}:")
        for seg, cnt in tally.most_common():
            evs = [e for e in tracker.events if e["kind"] == kind and e["seg"] == seg]
            longest = max(e["rounds"] for e in evs) * interval
            print(f"    {cnt:5d}×  {SEGMENT_SHORT[seg]:<28}  longest {fmt_dur(longest)}")
    if loss:
        print("  (counted per probe round: random loss mostly hits one target per round, so a"
              "\n   lost packet often looks like \"single destination\" or \"several targets\""
              "\n   here; the loss rates per hop above and the verdict below are what count)")

    # Random per-packet loss on a shared segment rarely hits two destinations in the
    # same round, so per-round events alone undercount it. Primary verdict: where
    # does the loss rate step up and persist for every target behind it (like mtr)?
    dests = [t for t in targets if t.rank == RANK_DEST]
    seg_rate = segment_by_rate(targets, {k: v["loss_pct"] for k, v in stats.items()},
                               max(v["sent"] for v in stats.values()))
    shared = False
    if len(dests) >= 2:
        n = stats[dests[0].name]["sent"]
        a, b = (set(stats[t.name]["lost_seqs"]) for t in dests[:2])
        both = len(a & b)
        expected = len(a) * len(b) / n if n else 0
        shared = both >= 3 and both > 5 * expected
        info["shared"] = {"a": dests[0].name, "b": dests[1].name, "both": both,
                          "expected": round(expected, 2)}
        if shared:
            out.append(("!", f"{dests[0].name} and {dests[1].name} lost a packet in the same "
                        f"round {both}× (≈{expected:.1f}× expected by chance): the losses are real "
                        "and come from a shared part of the path, not from those hosts."))

    real = {k: v for k, v in loss.items() if k != "ratelimit"}
    total = sum(real.values())
    info["verdict"] = None
    if seg_rate:
        a, b, la, lb, top = seg_rate
        info["verdict"] = {"from": a, "to": b, "loss_before": round(la, 3),
                           "loss_after": round(lb, 3), "segment": top}
        out.append(("!", f"VERDICT: loss is {la:.2f}% up to {a} and {lb:.2f}% from {b} on, "
                    f"and stays that high for everything behind it, so packets are lost "
                    f"between {a} and {b}: {SEGMENT_TEXT[top]}."))
    elif shared and max(real, key=real.get, default=None) in ("onedest", "partial"):
        top = None
        out.append(("!", "VERDICT: the losses are real and shared by all destinations (see above), "
                    "but this run is too short to say at which hop they start. Keep it running."))
    elif total < 3:
        top = None
        out.append(("i", f"VERDICT: only {total} real loss event(s), too few to blame a segment. "
                    "Keep it running longer, ideally while the connection feels bad."))
    else:
        top = max(real, key=real.get)
        share = real[top] / total
        dest_loss = [stats[t.name]["loss_pct"] for t in dests]
        if top in ("onedest", "partial") and len(dest_loss) >= 2 and min(dest_loss) >= 0.2:
            # every destination loses packets, just rarely in the same round: that's
            # random loss on a shared path, not one misbehaving host
            top = None
            out.append(("i", "VERDICT: all internet destinations lose packets "
                        f"({min(dest_loss):.1f}–{max(dest_loss):.1f}%), but this run is too short "
                        "to say at which hop it starts. Keep it running longer."))
        else:
            out.append(("!", f"VERDICT: {real[top]} of {total} loss events ({share * 100:.0f}%) "
                        f"point to {SEGMENT_TEXT[top]}."))
    if top:
        out.append(("i", ADVICE[top]))
    if loss.get("ratelimit"):
        out.append(("i", f"{loss['ratelimit']} losses happened only on an intermediate hop while "
                    "everything behind it still answered. That hop just deprioritizes ICMP "
                    "aimed at itself, so ignore them. If it's a lot, try a bigger -i."))

    # where does a latency step first appear?
    order = sorted(targets, key=lambda t: t.rank)
    for t in order:
        if not is_icmp(t):
            continue
        m = stats[t.name].get("modes", [])
        if len(m) > 1:
            out.append(("i", f"The two-level latency first shows up at {t.name} ({t.addr}), "
                        "so it's introduced on the segment just before that hop."))
            break

    r = next((stats[t.name] for t in targets if t.rank == RANK_ROUTER), {})
    if r.get("p50") is not None and (r["p50"] > 5 or r.get("p99", 0) > 30):
        out.append(("!", f"Router replies are slow for a local link (p50 {r['p50']:.1f} ms, p99 "
                    f"{r['p99']:.1f} ms; expect ~1-4 ms on a good link). Busy radio "
                    "(contention, power save, scans) or an overloaded router."))
    if spikes.get("local", 0) >= 3:
        loc = [e for e in tracker.events if e["kind"] == "spike" and e["seg"] == "local"]
        long_ = [e for e in loc if e["rounds"] * interval >= 1]
        if len(long_) >= 0.4 * len(loc):
            out.append(("!", "Local latency spikes often last a second or more (RTT climbing to "
                        "50-150 ms, then recovering). That's the Mac's radio going off-channel, "
                        "usually a Wi-Fi scan: Location Services, an open Wi-Fi menu, apps that "
                        "list networks, or AWDL."))
    return out


def cmd_analyze(args):
    findings = []
    for path in args.files:
        with open(path, errors="replace") as f:
            series = analyze_series(parse_ping_lines(f), args.interval)
        print_series(path, series)
        findings += findings_for(series, os.path.basename(path))
    if args.wifi:
        _, iface = default_route()
        if iface and detect_link(iface, None) == "wifi":
            findings += wifi_findings([wifi_snapshot(iface)])
    findings.append(("i", "A single-target log can't tell where the loss happens. "
                     "Run `./netdiag.py run` to probe every hop at once."))
    print_findings(findings)


def build_parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.set_defaults(func=cmd_home)      # no command: the start screen
    sub = ap.add_subparsers(dest="cmd")
    a = sub.add_parser("analyze", help="analyze saved ping output")
    a.add_argument("files", nargs="+")
    a.add_argument("-i", "--interval", type=float, default=1.0, help="ping interval used (s)")
    a.add_argument("--no-wifi", dest="wifi", action="store_false", help="skip current Wi-Fi snapshot")
    a.set_defaults(func=cmd_analyze)
    r = sub.add_parser("run", help="live multi-hop test until Ctrl+C")
    r.add_argument("-i", "--interval", type=float, default=0.05,
                   help="seconds between probe rounds (default 0.05 = 20/s per target)")
    r.add_argument("-d", "--duration", type=int, default=0, help="stop after N seconds (default: run until Ctrl+C)")
    r.add_argument("--link", choices=["wifi", "ethernet"], help="skip auto-detection of the connection type")
    r.add_argument("--ont", help="IP of a separate ONT/modem between router and fiber "
                                 "(default: the home router is also the modem, e.g. a fiber box with built-in router)")
    r.add_argument("--hops", type=int, default=5,
                   help="trace this many hops towards the first host and probe them (default 5)")
    # four destinations behind different exits of a typical ISP (an internet exchange,
    # direct links to big networks, transit carriers), so a problem on one path shows up
    r.add_argument("--hosts", nargs="+",
                   default=["1.1.1.1", "8.8.8.8", "208.67.222.222", "185.15.58.224"])
    r.add_argument("--no-tcp", dest="tcp", action="store_false",
                   help="don't add TCP handshake probes (port 80/443) to the ONT and internet hosts")
    r.add_argument("--no-udp", dest="udp", action="store_false",
                   help="don't add UDP probes (DNS queries to the internet hosts, STUN requests to "
                        "Google's and Cloudflare's STUN servers)")
    r.add_argument("--no-stream", dest="stream", action="store_false",
                   help="don't run the UDP stream test (needs iperf3: brew install iperf3)")
    r.add_argument("--stream-rate", default="10M,30M",
                   help="rates of the UDP stream tests, used in turn (default 10M,30M: a video "
                        "call in HD, GeForce Now in 1080p)")
    r.add_argument("--stream-dirs", default="down,up,both",
                   help="directions used in turn: down (server → you), up, both (default all)")
    r.add_argument("--stream-secs", type=int, default=10, help="length of a stream test (default 10 s)")
    r.add_argument("--stream-every", type=int, default=23,
                   help="seconds from one stream test's start to the next (default 23: a prime, "
                        "so the tests can't line up with a timer on the path)")
    r.add_argument("--stream-server", help="iperf3 server HOST[:PORT] for the stream test "
                   "(default: a list of public ones)")
    r.add_argument("--no-extra", dest="extra", action="store_false",
                   help="don't add the extra probes (big packets, priority markings, IPv6)")
    r.add_argument("--status-cmd", help="shell command whose output is logged to log.jsonl "
                   "regularly, e.g. one that reads the ONT's optical values")
    r.add_argument("--status-every", type=int, default=300, help="seconds between --status-cmd runs")
    r.add_argument("--out", default="netdiag-logs")
    r.add_argument("--web", action="store_true",
                   help="also show the run in the browser (the web viewer: netdiag-web, or Bun "
                        "with web/)")
    r.set_defaults(func=cmd_run)
    wb = sub.add_parser("web", help="look at the saved runs in the browser, until Ctrl+C")
    wb.add_argument("dir", nargs="?", default="netdiag-logs", help="the folder of the runs")
    wb.add_argument("--no-open", dest="open", action="store_false", help="don't open the browser")
    wb.set_defaults(func=cmd_web)
    rp = sub.add_parser("report", help="analyze a saved run again with this version")
    rp.add_argument("dir", help="the run's folder, e.g. netdiag-logs/20261109-231641")
    rp.set_defaults(func=cmd_report)
    vw = sub.add_parser("view", help="look at a saved run in the dashboard, like a live run")
    vw.add_argument("dir", help="the run's folder, e.g. netdiag-logs/20261109-231641")
    vw.set_defaults(func=cmd_view)
    sm = sub.add_parser("summarize", help="compare saved runs side by side")
    sm.add_argument("dirs", nargs="*", default=["netdiag-logs"])
    sm.add_argument("--out", default="netdiag-logs/summary.md", help="also save the table here")
    sm.set_defaults(func=cmd_summarize)
    return ap


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
