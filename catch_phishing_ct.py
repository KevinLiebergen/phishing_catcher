#!/usr/bin/env python3
"""
catch_phishing_ct.py — phishing_catcher without the certstream firehose.

The public CertStream server (wss://certstream.calidog.io) no longer streams certificate events, so the original
catch_phishing.py receives nothing. This script keeps the scoring of phishing_catcher (score_domain() and
suspicious.yaml) but reads the domains directly from a Certificate Transparency log over its RFC 6962 HTTP API
(get-sth + get-entries). It is self-contained (no external firehose server) and cron-friendly: it stores the log
position it reached in a state file, and each run scores the new certificates from there.

Each run:
  1. get-sth -> the log's current tree_size.
  2. start = the saved position (or tree_size - --max-entries on the first run, to sample the most recent certs).
     end = min(start + --max-entries, tree_size) - 1.
  3. get-entries in batches, extract the DNS names (SAN + subject CN) of each certificate, score each with
     score_domain(), and append the domains scoring >= --min-score to a dated CSV.
  4. save end + 1 as the next position.

A single large log grows by millions of certificates a day, so --max-entries bounds the work per run: the script
samples a window of that many recent certificates rather than trying to keep up with the whole firehose.

    python catch_phishing_ct.py --min-score 90 --max-entries 20000
    python catch_phishing_ct.py --log https://ct.cloudflare.com/logs/nimbus2026 --report-only
"""
import argparse
import base64
import collections
import json
import os
import socket
import struct
import sys
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.backends import default_backend

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scoring  # score_domain() + load_suspicious(), without the certstream dependency

# Some hosts have broken IPv6; force IPv4 so urllib does not stall on an AAAA address.
_orig_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: [r for r in _orig_getaddrinfo(host, *a, **k) if r[0] == socket.AF_INET]


def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "ct-phishing-catcher"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def cert_names(entry):
    """The DNS names (SAN DNSName entries + subject CN) of one get-entries item.

    entry_type 0 (x509): the certificate DER is in leaf_input, after timestamp(8) + entry_type(2), as a 3-byte
    length + DER. entry_type 1 (precert): leaf_input holds only the TBS, so the certificate with the names is the
    pre-certificate in extra_data (3-byte length + DER)."""
    leaf = base64.b64decode(entry["leaf_input"])
    entry_type = struct.unpack(">H", leaf[10:12])[0]
    if entry_type == 0:
        ln = int.from_bytes(leaf[12:15], "big")
        der = leaf[15:15 + ln]
    else:
        extra = base64.b64decode(entry["extra_data"])
        ln = int.from_bytes(extra[0:3], "big")
        der = extra[3:3 + ln]
    cert = x509.load_der_x509_certificate(der, default_backend())
    names = set()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names.update(san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME):
        if isinstance(attr.value, str):
            names.add(attr.value)
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default="https://ct.cloudflare.com/logs/nimbus2026",
                    help="base URL of the CT log (RFC 6962), without /ct/v1")
    ap.add_argument("--min-score", type=int, default=90)
    ap.add_argument("--max-entries", type=int, default=20000, help="certificates to score this run (bounds runtime)")
    ap.add_argument("--batch", type=int, default=256, help="entries per get-entries request")
    ap.add_argument("--state", default=os.path.join(HERE, "ct_state.json"))
    ap.add_argument("--out", default=os.path.join(HERE, "ct_hits"))
    ap.add_argument("--report-only", action="store_true", help="do not write hits or advance the state")
    a = ap.parse_args()
    scoring.load_suspicious()
    base = a.log.rstrip("/") + "/ct/v1"
    os.makedirs(a.out, exist_ok=True)

    tree_size = get_json(base + "/get-sth")["tree_size"]
    state = {}
    if os.path.exists(a.state):
        with open(a.state) as f:
            state = json.load(f)
    start = state.get(a.log, max(0, tree_size - a.max_entries))
    if start >= tree_size:
        print(f"[=] nothing new: position {start:,} >= tree_size {tree_size:,}")
        return
    end = min(start + a.max_entries, tree_size) - 1
    print(f"[*] {a.log}: tree_size {tree_size:,}; scoring entries {start:,}..{end:,} "
          f"({end - start + 1:,}) at score>={a.min_score}")

    out_path = os.path.join(a.out, f"score_ge_{a.min_score}_{time.strftime('%Y-%m-%d')}.csv")
    new_file = not os.path.exists(out_path)
    out_fh = None if a.report_only else open(out_path, "a", buffering=1)
    if out_fh and new_file:
        out_fh.write("ts,domain,score,log\n")

    seen_domains = 0
    hits = 0
    buckets = collections.Counter()
    errors = 0
    pos = start
    while pos <= end:
        hi = min(pos + a.batch - 1, end)
        try:
            entries = get_json(f"{base}/get-entries?start={pos}&end={hi}")["entries"]
        except Exception as e:
            print(f"[!] get-entries {pos}..{hi}: {e}")
            errors += 1
            if errors > 20:
                print("[!] too many errors, stopping")
                break
            time.sleep(2)
            continue
        if not entries:
            break
        for i, entry in enumerate(entries):
            try:
                names = cert_names(entry)
            except Exception:
                errors += 1
                continue
            for domain in {n.lower().lstrip("*.") for n in names}:
                seen_domains += 1
                score = scoring.score_domain(domain)
                if score >= a.min_score:
                    hits += 1
                    buckets[(score // 10) * 10] += 1
                    if out_fh:
                        out_fh.write(f"{int(time.time())},{domain},{score},{a.log}\n")
        pos += len(entries)
    processed = pos - start

    if out_fh:
        out_fh.close()
    if not a.report_only:
        state[a.log] = pos
        with open(a.state, "w") as f:
            json.dump(state, f, indent=2)

    frac = hits / seen_domains if seen_domains else 0
    print(f"[+] processed {processed:,} entries, {seen_domains:,} domains; "
          f"score>={a.min_score}: {hits:,} ({frac * 100:.3f}%)")
    print(f"    score buckets: {dict(sorted(buckets.items()))}")
    if not a.report_only:
        print(f"    hits -> {out_path}; next position {pos:,} saved to {os.path.basename(a.state)}")


if __name__ == "__main__":
    main()
