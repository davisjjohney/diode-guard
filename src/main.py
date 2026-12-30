import argparse
import json
import random
import socket
import time
import os
from pathlib import Path

from src.alerts.alert_schema import ThreatAlert

ALERTS_FILE = Path("alerts_stream.jsonl")
STATS_FILE = Path("pipeline_stats.json")


def write_stats(flows_processed: int, start_time: float, last_latency_ms: float) -> None:
    elapsed = max(time.time() - start_time, 1e-6)
    tmp_file = STATS_FILE.with_suffix(".tmp")
    payload = json.dumps(
        {
            "flows_processed": flows_processed,
            "sustained_flows_per_sec": round(flows_processed / elapsed, 2),
            "last_latency_ms": round(last_latency_ms, 2),
            "uptime_sec": round(elapsed, 1),
        }
    )
    tmp_file.write_text(payload, encoding="utf-8")

    # On Windows, os.replace can raise WinError 5 if Streamlit is reading the file at the exact same ms.
    for _ in range(5):
        try:
            os.replace(tmp_file, STATS_FILE)
            return
        except PermissionError:
            time.sleep(0.01)


def emit_alert(alert: ThreatAlert) -> None:
    with ALERTS_FILE.open("a", encoding="utf-8") as f:
        f.write(alert.to_json() + "\n")


def run_demo_stream(rate_per_sec: float = 2.0) -> None:
    scenarios = [
        (
            "VOLUMETRIC_DDOS",
            0.96,
            "185.220.101.4:44120->10.0.1.15:80/TCP",
            "185.220.101.4",
            "10.0.1.15",
            {"packet_rate_pps": 48200, "syn_ack_ratio": 19.4, "src_ip_entropy": 0.41},
        ),
        (
            "PORT_SCAN",
            0.91,
            "172.16.4.88:59102->10.0.2.10:22/TCP",
            "172.16.4.88",
            "10.0.2.10",
            {"dst_port_fanout": 64, "incomplete_tcp_ratio": 0.94, "window_sec": 5},
        ),
        (
            "BOTNET_C2_BEACON",
            0.84,
            "10.0.5.42:50311->91.214.124.77:443/TCP",
            "10.0.5.42",
            "91.214.124.77",
            {"iat_mean_ms": 5002.1, "iat_std_ms": 11.4, "iat_cv": 0.0023},
        ),
        (
            "DGA_DNS_TUNNEL",
            0.89,
            "10.0.3.19:61204->8.8.8.8:53/DNS",
            "10.0.3.19",
            "8.8.8.8",
            {"dns_query_name": "xk9q2m8v1z0p.bad-c2.net", "dns_domain_entropy": 4.28, "dns_query_length": 46},
        ),
        (
            "BENIGN",
            0.98,
            "10.0.1.24:54310->142.250.193.78:443/TCP",
            "10.0.1.24",
            "142.250.193.78",
            {"packet_rate_pps": 32, "iat_cv": 0.87},
        ),
    ]

    print(f"[DiodeGuard] Running DEMO unidirectional stream -> {ALERTS_FILE}")
    start_time = time.time()
    count = 0

    try:
        while True:
            t0 = time.perf_counter()
            threat, conf, flow_id, src, dst, evidence = random.choice(scenarios)
            latency_ms = (time.perf_counter() - t0) * 1000 + random.uniform(1.2, 4.5)

            alert = ThreatAlert.create(
                flow_id=flow_id,
                src_ip=src,
                dst_ip=dst,
                threat_class=threat,
                confidence_score=conf,
                evidence=evidence,
                latency_ms=latency_ms,
            )
            emit_alert(alert)
            count += 1
            write_stats(count, start_time, latency_ms)
            print(f"[{alert.severity}] {alert.threat_class} | {alert.flow_id} | conf={alert.confidence_score}")
            time.sleep(1.0 / rate_per_sec)
    except KeyboardInterrupt:
        print("\n[DiodeGuard] Demo stream stopped.")


def run_udp_diode_listener(host: str = "127.0.0.1", port: int = 9999) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[DiodeGuard] Listening read-only on udp://{host}:{port}")
    start_time = time.time()
    count = 0

    try:
        while True:
            data, _ = sock.recvfrom(65535)
            t0 = time.perf_counter()
            p = json.loads(data.decode("utf-8"))
            latency_ms = (time.perf_counter() - t0) * 1000
            alert = ThreatAlert.create(
                flow_id=p.get("flow_id", "unknown"),
                src_ip=p.get("src_ip", "0.0.0.0"),
                dst_ip=p.get("dst_ip", "0.0.0.0"),
                threat_class=p.get("threat_class", "BENIGN"),
                confidence_score=float(p.get("confidence_score", 0.8)),
                evidence=p.get("evidence", {}),
                latency_ms=latency_ms,
            )
            emit_alert(alert)
            count += 1
            write_stats(count, start_time, latency_ms)
    except KeyboardInterrupt:
        print("\n[DiodeGuard] Listener stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--rate", type=float, default=2.0)
    parser.add_argument("--port", type=int, default=9999)
    args = parser.parse_args()

    if args.demo:
        run_demo_stream(args.rate)
    else:
        run_udp_diode_listener(port=args.port)