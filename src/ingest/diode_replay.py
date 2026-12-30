import argparse
import csv
import json
import random
import socket
import time
from pathlib import Path
from typing import Dict, Iterator, Any

from src.features.schema import WindowFeatureVector

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9999


def _safe_float(row: Dict[str, Any], *keys: str, default: float = 0.0) -> float:
    for k in keys:
        if k in row and str(row[k]).strip() not in ("", "Infinity", "NaN", "inf", "nan"):
            try:
                return float(row[k])
            except ValueError:
                continue
    return default


def _safe_int(row: Dict[str, Any], *keys: str, default: int = 0) -> int:
    return int(_safe_float(row, *keys, default=float(default)))


def iter_csv_vectors(csv_path: Path) -> Iterator[Dict[str, Any]]:
    """Reads a UNB CIC-IDS2017 / CIC-DDoS2019 CSV and yields WindowFeatureVector dicts."""
    with csv_path.open("r", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        # Strip leading/trailing spaces common in UNB CSV headers
        if reader.fieldnames:
            reader.fieldnames = [h.strip() for h in reader.fieldnames]

        for row in reader:
            now = time.time()
            src_ip = str(row.get("Source IP", row.get("Src IP", "10.0.0.1"))).strip()
            dst_ip = str(row.get("Destination IP", row.get("Dst IP", "10.0.0.2"))).strip()
            dst_port = _safe_int(row, "Destination Port", "Dst Port", default=80)
            proto_raw = str(row.get("Protocol", "6")).strip()
            protocol = {"6": "TCP", "17": "UDP", "1": "ICMP"}.get(proto_raw, proto_raw or "TCP")

            flow_id = f"{src_ip}->{dst_ip}:{dst_port}/{protocol}"
            pkt_rate = _safe_float(row, "Flow Packets/s", default=0.0)
            byte_rate = _safe_float(row, "Flow Bytes/s", default=0.0)
            syn_count = _safe_float(row, "SYN Flag Count", default=0.0)
            ack_count = _safe_float(row, "ACK Flag Count", default=0.0)
            iat_mean = _safe_float(row, "Flow IAT Mean", default=0.0)
            iat_std = _safe_float(row, "Flow IAT Std", default=0.0)
            iat_cv = (iat_std / iat_mean) if iat_mean > 0 else 0.0

            is_dns = dst_port == 53
            vec = WindowFeatureVector(
                window_start_ts=now - 5.0,
                ingest_ts=now,
                flow_id=flow_id,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol="DNS" if is_dns else protocol,
                packet_rate_pps=round(pkt_rate, 2),
                byte_rate_bps=round(byte_rate * 8.0, 2),
                syn_ack_ratio=round(syn_count / max(ack_count, 1.0), 4),
                src_ip_entropy=0.0,
                dst_port_fanout=1,
                dst_ip_fanout=1,
                incomplete_tcp_ratio=1.0 if (syn_count > 0 and ack_count == 0) else 0.0,
                iat_mean_ms=round(iat_mean / 1000.0, 3),
                iat_std_ms=round(iat_std / 1000.0, 3),
                iat_cv=round(iat_cv, 4),
                is_dns=is_dns,
            )
            payload = vec.to_dict()
            # Carry through ground-truth label ONLY for offline evaluation if present
            if "Label" in row:
                payload["_label"] = str(row["Label"]).strip()
            yield payload


def iter_synthetic_vectors() -> Iterator[Dict[str, Any]]:
    """Generates realistic WindowFeatureVector dicts for smoke-testing the diode pipe."""
    templates = [
        dict(flow_id="185.220.101.4:44120->10.0.1.15:80/TCP", src_ip="185.220.101.4", dst_ip="10.0.1.15", dst_port=80, protocol="TCP",
             packet_rate_pps=48200.0, byte_rate_bps=30848000.0, syn_ack_ratio=19.4, src_ip_entropy=0.41,
             dst_port_fanout=1, dst_ip_fanout=1, incomplete_tcp_ratio=0.92, iat_mean_ms=0.02, iat_std_ms=0.01, iat_cv=0.50),
        dict(flow_id="172.16.4.88:59102->10.0.2.10:22/TCP", src_ip="172.16.4.88", dst_ip="10.0.2.10", dst_port=22, protocol="TCP",
             packet_rate_pps=140.0, byte_rate_bps=8960.0, syn_ack_ratio=12.0, src_ip_entropy=0.05,
             dst_port_fanout=64, dst_ip_fanout=1, incomplete_tcp_ratio=0.94, iat_mean_ms=7.1, iat_std_ms=3.2, iat_cv=0.45),
        dict(flow_id="10.0.5.42:50311->91.214.124.77:443/TCP", src_ip="10.0.5.42", dst_ip="91.214.124.77", dst_port=443, protocol="TCP",
             packet_rate_pps=2.0, byte_rate_bps=1024.0, syn_ack_ratio=1.0, src_ip_entropy=0.0,
             dst_port_fanout=1, dst_ip_fanout=1, incomplete_tcp_ratio=0.0, iat_mean_ms=5002.1, iat_std_ms=11.4, iat_cv=0.0023),
        dict(flow_id="10.0.3.19:61204->8.8.8.8:53/DNS", src_ip="10.0.3.19", dst_ip="8.8.8.8", dst_port=53, protocol="DNS",
             packet_rate_pps=18.0, byte_rate_bps=4608.0, syn_ack_ratio=0.0, src_ip_entropy=0.0,
             dst_port_fanout=1, dst_ip_fanout=1, incomplete_tcp_ratio=0.0, iat_mean_ms=55.0, iat_std_ms=20.0, iat_cv=0.36,
             is_dns=True, dns_query_name="xk9q2m8v1z0p.bad-c2.net", dns_domain_entropy=4.28, dns_query_length=46, dns_subdomain_count=3, dns_txt_null_ratio=0.75),
        dict(flow_id="10.0.1.24:54310->142.250.193.78:443/TCP", src_ip="10.0.1.24", dst_ip="142.250.193.78", dst_port=443, protocol="TCP",
             packet_rate_pps=32.0, byte_rate_bps=24576.0, syn_ack_ratio=1.0, src_ip_entropy=0.1,
             dst_port_fanout=2, dst_ip_fanout=2, incomplete_tcp_ratio=0.0, iat_mean_ms=31.0, iat_std_ms=27.0, iat_cv=0.87),
    ]
    while True:
        now = time.time()
        base = random.choice(templates)
        vec = WindowFeatureVector(window_start_ts=now - 5.0, ingest_ts=now, **base)
        yield vec.to_dict()


def stream_one_way_udp(
    vectors: Iterator[Dict[str, Any]],
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    rate_per_sec: float = 5.0,
) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    interval = 1.0 / max(rate_per_sec, 0.1)
    start_ts = time.time()
    last_log_ts = start_ts
    sent_flows = 0
    sent_bytes = 0

    print(f"[DiodeReplay] Streaming one-way UDP -> udp://{host}:{port} at ~{rate_per_sec:.1f} flows/s (Ctrl+C to stop)")
    try:
        for vec in vectors:
            payload = json.dumps(vec).encode("utf-8")
            sock.sendto(payload, (host, port))
            sent_flows += 1
            sent_bytes += len(payload)

            now = time.time()
            if now - last_log_ts >= 2.0:
                elapsed = max(now - start_ts, 1e-6)
                fps = sent_flows / elapsed
                mbps = (sent_bytes * 8.0) / (elapsed * 1_000_000.0)
                print(f"[DiodeReplay] Sent={sent_flows} flows | Sustained={fps:.2f} flows/s | Bandwidth={mbps:.4f} Mbps")
                last_log_ts = now

            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n[DiodeReplay] Stopped. Total sent: {sent_flows} flows ({sent_bytes} bytes).")
    finally:
        sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DiodeGuard One-Way UDP Diode Replayer")
    parser.add_argument("--csv", type=str, default=None, help="Path to UNB CSV file in data/")
    parser.add_argument("--synthetic", action="store_true", help="Stream synthetic WindowFeatureVector JSONs")
    parser.add_argument("--host", type=str, default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--rate", type=float, default=5.0, help="Target flows per second")
    args = parser.parse_args()

    if args.csv:
        csv_file = Path(args.csv)
        if not csv_file.exists():
            raise FileNotFoundError(f"CSV not found: {csv_file}")
        stream_one_way_udp(iter_csv_vectors(csv_file), args.host, args.port, args.rate)
    else:
        stream_one_way_udp(iter_synthetic_vectors(), args.host, args.port, args.rate)