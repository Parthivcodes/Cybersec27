"""Read classic PCAP in memory. No sockets, lookups, payload retention or decryption."""
from collections import Counter, defaultdict
from dataclasses import asdict
from ipaddress import ip_address
from struct import unpack_from

from fixtures import Flow

MAGIC = {"d4c3b2a1": ("<", 1000000), "a1b2c3d4": (">", 1000000),
         "4d3cb2a1": ("<", 1000000000), "a1b23c4d": (">", 1000000000)}


def question(data):
    if len(data) < 17 or data[2] & 128 or not data[4:6].hex() == "0001":
        return "", False
    labels, offset = [], 12
    while offset < min(267, len(data)):
        size = data[offset]
        offset += 1
        if not size:
            if offset + 4 > len(data):
                break
            return ".".join(labels), int.from_bytes(data[offset:offset+2], "big") in (10, 16, 255)
        if size > 63 or offset + size > min(266, len(data)):
            break
        labels.append(data[offset:offset+size].decode("ascii", "replace"))
        offset += size
    return "", False


def packet(raw, link, number):
    if link == 1:
        if len(raw) < 14:
            return
        kind = raw[12:14].hex()
        raw = raw[14:]
        if kind in ("8100", "88a8"):
            kind = raw[2:4].hex()
            raw = raw[4:]
        if kind not in ("0800", "86dd"):
            return
    if len(raw) < 20:
        return
    version = raw[0] >> 4
    if version == 4:
        offset = (raw[0] & 15) * 4
        size = int.from_bytes(raw[2:4], "big")
        if offset < 20 or int.from_bytes(raw[6:8], "big") & 0x3fff:
            return
        src, dst, proto = raw[12:16], raw[16:20], raw[9]
    elif version == 6 and len(raw) >= 40:
        offset = 40
        size = 40 + int.from_bytes(raw[4:6], "big")
        src, dst, proto = raw[8:24], raw[24:40], raw[6]
    else:
        return
    segment = raw[offset:size]
    if len(segment) < 8 or proto not in (6, 17):
        return
    sport, port = unpack_from("!HH", segment)
    tcp = proto == 6
    if tcp and len(segment) < 20:
        return
    head = (segment[12] >> 4) * 4 if tcp else 8
    if head < (20 if tcp else 8) or head > len(segment):
        return
    data = segment[head:]
    syn = int(tcp and segment[13] & 0x12 == 2)
    service = "tcp" if tcp else "udp"
    name, rare = "", False
    profile = "unknown"
    if not tcp and port == 53:
        service = "dns"
        name, rare = question(data)
    elif tcp and len(data) >= 5 and data[0] in (20, 21, 22, 23) and data[1] == 3:
        service = "tls"
        profile = "TLS-record-" + data[:3].hex()
    elif not tcp and port == 443 and len(data) >= 6 and data[0] & 192 == 192:
        service = "quic"
        profile = "QUIC-candidate-" + data[1:5].hex()
    row = asdict(Flow(f"packet-{number}", str(ip_address(src)), str(ip_address(dst)),
                      endpoint=service, bytes_out=size, bytes_in=0, rare_dns_type=rare,
                      protocol="tcp" if tcp else "udp", destination_port=port, syn_count=syn,
                      tls_profile=profile))
    row["dns_name"] = name
    return row, sport


def capture_rows(body):
    magic = MAGIC.get(body[:4].hex())
    if len(body) < 24 or not magic:
        raise ValueError("Use classic PCAP with Ethernet or raw IP framing.")
    endian, unit = magic
    major, minor, _, _, snap, link = unpack_from(endian + "HHIIII", body, 4)
    if (major, minor) != (2, 4) or link not in (1, 101):
        raise ValueError("Only classic PCAP 2.4 Ethernet or raw IP is supported.")
    offset, count = 24, 0
    records, totals = [], Counter()
    groups = defaultdict(list)
    while offset < len(body):
        if offset + 16 > len(body) or count >= 50000:
            raise ValueError("Incomplete PCAP header or more than 50,000 packets.")
        sec, sub, length, wire = unpack_from(endian + "IIII", body, offset)
        offset += 16
        if sub >= unit or not 0 < length <= min(snap, wire, len(body)-offset):
            raise ValueError("Invalid PCAP packet length or timestamp")
        count += 1
        result = packet(body[offset:offset+length], link, count)
        offset += length
        if result is None:
            continue
        row, sport = result
        stamp = sec * 1000 + sub * 1000 // unit
        key = (row["source"], row["destination"], row["protocol"], sport, row["destination_port"])
        records.append((stamp, key, row))
        totals[sec, key] += row["bytes_out"]
        if row["tls_profile"] != "unknown":
            groups[key].append((stamp, row))
    if not records:
        raise ValueError("No supported TCP or UDP records found.")
    prevalence = Counter(group[0][1]["tls_profile"] for group in groups.values())
    for group in groups.values():
        group.sort(key=lambda pair: pair[0])
        sizes = [row["bytes_out"] for _, row in group]
        repeated = len(sizes) >= 4 and Counter(sizes).most_common(1)[0][1] >= .75 * len(sizes)
        spread = max(sizes) - min(sizes)
        last = group[0][0]
        for stamp, row in group:
            rare = len(groups) >= 20 and prevalence[row["tls_profile"]] / len(groups) <= .05
            row.update(packet_size_spread=spread, rare_tls_fingerprint=rare,
                       repeated_tls_sizes=repeated, gap_ms=stamp-last)
            last = stamp

    rows = []
    accounted = set()
    records.sort(key=lambda item: item[0])
    origin = records[0][0] // 1000
    for stamp, (src, dst, proto, sport, port), row in records:
        sec = stamp // 1000
        reverse = sec, (dst, src, proto, port, sport)
        row.update(second=sec-origin, bytes_in=0 if reverse in accounted else totals[reverse])
        accounted.add(reverse)
        rows.append(row)
    return rows, count-len(rows)
