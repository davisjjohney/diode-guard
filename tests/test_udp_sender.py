import json
import random
import socket
import time

TARGET_HOST = "127.0.0.1"
TARGET_PORT = 9999

SAMPLE_WINDOWS = [
    {
        "flow_id": "185.220.101.4:44120->10.0.1.15:80/TCP",
        "src_ip": "185.220.101.4",
        "dst_ip": "10.0.1.15",
        "threat_class": "VOLUMETRIC_DDOS",
        "confidence_score": 0.96,
        "evidence": {"packet_rate_pps": 48200, "syn_ack_ratio": 19.4, "src_ip_entropy": 0.41},
    },
    {
        "flow_id": "172.16.4.88:59102->10.0.2.10:22/TCP",
        "src_ip": "172.16.4.88",
        "dst_ip": "10.0.2.10",
        "threat_class": "PORT_SCAN",
        "confidence_score": 0.91,
        "evidence": {"dst_port_fanout": 64, "incomplete_tcp_ratio": 0.94, "window_sec": 5},
    },
    {
        "flow_id": "10.0.5.42:50311->91.214.124.77:443/TCP",
        "src_ip": "10.0.5.42",
        "dst_ip": "91.214.124.77",
        "threat_class": "BOTNET_C2_BEACON",
        "confidence_score": 0.84,
        "evidence": {"iat_mean_ms": 5002.1, "iat_std_ms": 11.4, "iat_cv": 0.0023},
    },
    {
        "flow_id": "10.0.3.19:61204->8.8.8.8:53/DNS",
        "src_ip": "10.0.3.19",
        "dst_ip": "8.8.8.8",
        "threat_class": "DGA_DNS_TUNNEL",
        "confidence_score": 0.89,
        "evidence": {"dns_query_name": "xk9q2m8v1z0p.bad-c2.net", "dns_domain_entropy": 4.28},
    },
]


def main() -> None:
    # Strictly one-way UDP socket (no connection, no return path)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"[MockDiode] Sending one-way UDP packets to {TARGET_HOST}:{TARGET_PORT} (Ctrl+C to stop)")
    try:
        while True:
            payload = json.dumps(random.choice(SAMPLE_WINDOWS)).encode("utf-8")
            sock.sendto(payload, (TARGET_HOST, TARGET_PORT))
            print(f"[MockDiode] Sent {len(payload)} bytes")
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[MockDiode] Stopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()