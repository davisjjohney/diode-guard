from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

import numpy as np

from src.features.schema import WindowFeatureVector


@dataclass
class PacketEvent:
    """Normalized packet-level representation ingested from UDP stream or PCAP."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    byte_len: int
    tcp_flags: str = ""          # e.g., "S", "SA", "A", "FA", "R"
    is_dns: bool = False
    dns_query_name: Optional[str] = None
    dns_qtype: Optional[str] = None  # e.g., "A", "AAAA", "TXT", "NULL", "CNAME"

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "PacketEvent":
        proto = str(raw.get("protocol", "TCP")).upper()
        dst_port = int(raw.get("dst_port", 0))
        src_port = int(raw.get("src_port", 0))
        dns_name = raw.get("dns_query_name") or raw.get("qname")
        is_dns = bool(raw.get("is_dns", False) or proto == "DNS" or dst_port == 53 or src_port == 53 or dns_name)

        return cls(
            timestamp=float(raw.get("timestamp", raw.get("ts", 0.0))),
            src_ip=str(raw.get("src_ip", "0.0.0.0")),
            dst_ip=str(raw.get("dst_ip", "0.0.0.0")),
            src_port=src_port,
            dst_port=dst_port,
            protocol="DNS" if is_dns and proto == "UDP" else proto,
            byte_len=int(raw.get("byte_len", raw.get("length", 64))),
            tcp_flags=str(raw.get("tcp_flags", raw.get("flags", ""))).upper(),
            is_dns=is_dns,
            dns_query_name=str(dns_name).strip().rstrip(".") if dns_name else None,
            dns_qtype=str(raw.get("dns_qtype", raw.get("qtype", ""))).upper() or None,
        )


def shannon_entropy(items: Iterable[Any]) -> float:
    """Compute base-2 Shannon entropy over an iterable of discrete symbols."""
    counts = Counter(items)
    total = sum(counts.values())
    if total <= 1:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return float(entropy)


def domain_shannon_entropy(domain: Optional[str]) -> float:
    """Compute Shannon entropy of the leftmost/registrable subdomain label(s) of a DNS query."""
    if not domain:
        return 0.0
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return 0.0
    # Strip common TLD suffix so entropy reflects algorithmic subdomain randomness
    parts = cleaned.split(".")
    target = ".".join(parts[:-1]) if len(parts) > 1 else parts[0]
    return shannon_entropy(target)


class SlidingWindowExtractor:
    """
    Maintains a 5-second sliding window over unidirectional packet events and
    computes WindowFeatureVector instances per active flow/source key.
    """

    def __init__(self, window_sec: float = 5.0, slide_sec: float = 1.0) -> None:
        self.window_sec = float(window_sec)
        self.slide_sec = float(slide_sec)
        self._buffer: Deque[PacketEvent] = deque()
        self._last_emit_ts: Optional[float] = None

    def _evict_expired(self, current_ts: float) -> None:
        cutoff = current_ts - self.window_sec
        while self._buffer and self._buffer[0].timestamp < cutoff:
            self._buffer.popleft()

    def add_packet(
        self,
        packet: PacketEvent | Dict[str, Any],
        ingest_ts: Optional[float] = None,
        force_emit: bool = False,
    ) -> List[WindowFeatureVector]:
        """
        Ingest a single packet into the sliding window.
        Emits feature vectors whenever `slide_sec` has elapsed or `force_emit=True`.
        """
        pkt = packet if isinstance(packet, PacketEvent) else PacketEvent.from_dict(packet)
        now_ts = ingest_ts if ingest_ts is not None else pkt.timestamp

        self._buffer.append(pkt)
        self._evict_expired(pkt.timestamp)

        if self._last_emit_ts is None:
            self._last_emit_ts = pkt.timestamp

        if force_emit or (pkt.timestamp - self._last_emit_ts) >= self.slide_sec:
            self._last_emit_ts = pkt.timestamp
            return self.extract_vectors(current_ts=pkt.timestamp, ingest_ts=now_ts)

        return []

    def extract_vectors(
        self,
        current_ts: Optional[float] = None,
        ingest_ts: Optional[float] = None,
    ) -> List[WindowFeatureVector]:
        """Compute WindowFeatureVector for every active (src_ip, dst_ip, dst_port, protocol) flow in the window."""
        if not self._buffer:
            return []

        ref_ts = current_ts if current_ts is not None else self._buffer[-1].timestamp
        self._evict_expired(ref_ts)
        if not self._buffer:
            return []

        window_start_ts = max(self._buffer[0].timestamp, ref_ts - self.window_sec)
        effective_duration = max(ref_ts - window_start_ts, 1e-3)
        # Use configured window_sec once buffer has filled at least 1 full window
        denom_sec = self.window_sec if (ref_ts - self._buffer[0].timestamp) >= (self.window_sec * 0.8) else effective_duration
        proc_ts = ingest_ts if ingest_ts is not None else ref_ts

        # Window-wide aggregates (needed for fanout & source IP entropy)
        dst_ip_src_ips: Dict[str, List[str]] = defaultdict(list)
        src_ip_dst_ports: Dict[str, set] = defaultdict(set)
        src_ip_dst_ips: Dict[str, set] = defaultdict(set)
        src_ip_dns_queries: Dict[str, List[PacketEvent]] = defaultdict(list)

        # Group packets by canonical 4-tuple flow key (src_ip, dst_ip, dst_port, protocol)
        flows: Dict[Tuple[str, str, int, str], List[PacketEvent]] = defaultdict(list)

        for pkt in self._buffer:
            dst_ip_src_ips[pkt.dst_ip].append(pkt.src_ip)
            src_ip_dst_ports[pkt.src_ip].add(pkt.dst_port)
            src_ip_dst_ips[pkt.src_ip].add(pkt.dst_ip)
            if pkt.is_dns:
                src_ip_dns_queries[pkt.src_ip].append(pkt)
            flows[(pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.protocol)].append(pkt)

        # Precompute per-dst_ip source entropy (distinguishes single-source vs distributed DDoS)
        dst_src_entropy: Dict[str, float] = {
            dst: shannon_entropy(srcs) for dst, srcs in dst_ip_src_ips.items()
        }

        vectors: List[WindowFeatureVector] = []
        for (src_ip, dst_ip, dst_port, protocol), pkts in flows.items():
            pkt_count = len(pkts)
            total_bytes = sum(p.byte_len for p in pkts)

            packet_rate_pps = pkt_count / denom_sec
            byte_rate_bps = (total_bytes * 8.0) / denom_sec

            # TCP SYN / SYN-ACK & incomplete handshake ratios
            syn_only = 0
            syn_ack = 0
            fin_or_rst = 0
            for p in pkts:
                flags = p.tcp_flags
                if "S" in flags and "A" not in flags:
                    syn_only += 1
                elif "S" in flags and "A" in flags:
                    syn_ack += 1
                if "F" in flags or "R" in flags:
                    fin_or_rst += 1

            syn_ack_ratio = float(syn_only) / max(float(syn_ack), 1.0)
            if protocol == "TCP" and pkt_count > 0:
                # High when SYNs are sent without completing/closing sessions
                unclosed = max(syn_only - (syn_ack + fin_or_rst), 0)
                incomplete_tcp_ratio = min(unclosed / float(pkt_count), 1.0)
            else:
                incomplete_tcp_ratio = 0.0

            # Inter-arrival time (IAT) statistics in milliseconds (C2 beaconing detection)
            if pkt_count >= 2:
                timestamps = np.array([p.timestamp for p in pkts], dtype=np.float64)
                iats_ms = np.diff(timestamps) * 1000.0
                iat_mean_ms = float(np.mean(iats_ms))
                iat_std_ms = float(np.std(iats_ms))
                iat_cv = float(iat_std_ms / iat_mean_ms) if iat_mean_ms > 1e-6 else 0.0
            else:
                iat_mean_ms = 0.0
                iat_std_ms = 0.0
                iat_cv = 0.0

            # Fanout metrics from source IP across the active 5s window
            dst_port_fanout = len(src_ip_dst_ports[src_ip])
            dst_ip_fanout = len(src_ip_dst_ips[src_ip])

            # DNS / DGA / Tunneling features
            dns_pkts = [p for p in pkts if p.is_dns] or (
                src_ip_dns_queries[src_ip] if protocol == "DNS" or dst_port == 53 else []
            )
            is_dns = len(dns_pkts) > 0
            if is_dns:
                named_pkts = [p for p in dns_pkts if p.dns_query_name]
                latest_qname = named_pkts[-1].dns_query_name if named_pkts else None
                if named_pkts:
                    entropies = [domain_shannon_entropy(p.dns_query_name) for p in named_pkts]
                    lengths = [len(p.dns_query_name or "") for p in named_pkts]
                    subdomains = [max((p.dns_query_name or "").count("."), 0) for p in named_pkts]
                    dns_domain_entropy = float(np.mean(entropies))
                    dns_query_length = int(np.max(lengths))
                    dns_subdomain_count = int(np.max(subdomains))
                else:
                    dns_domain_entropy = 0.0
                    dns_query_length = 0
                    dns_subdomain_count = 0

                txt_null_hits = sum(
                    1 for p in dns_pkts if p.dns_qtype in {"TXT", "NULL", "CNAME", "PRIVATE"}
                )
                dns_txt_null_ratio = float(txt_null_hits) / float(len(dns_pkts))
            else:
                latest_qname = None
                dns_domain_entropy = 0.0
                dns_query_length = 0
                dns_subdomain_count = 0
                dns_txt_null_ratio = 0.0

            sample_src_port = pkts[0].src_port
            flow_id = f"{src_ip}:{sample_src_port}->{dst_ip}:{dst_port}/{protocol}"

            vectors.append(
                WindowFeatureVector(
                    window_start_ts=round(window_start_ts, 6),
                    ingest_ts=round(proc_ts, 6),
                    flow_id=flow_id,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=protocol,
                    packet_rate_pps=round(packet_rate_pps, 4),
                    byte_rate_bps=round(byte_rate_bps, 4),
                    syn_ack_ratio=round(syn_ack_ratio, 4),
                    src_ip_entropy=round(dst_src_entropy.get(dst_ip, 0.0), 4),
                    dst_port_fanout=dst_port_fanout,
                    dst_ip_fanout=dst_ip_fanout,
                    incomplete_tcp_ratio=round(incomplete_tcp_ratio, 4),
                    iat_mean_ms=round(iat_mean_ms, 4),
                    iat_std_ms=round(iat_std_ms, 4),
                    iat_cv=round(iat_cv, 6),
                    is_dns=is_dns,
                    dns_query_name=latest_qname,
                    dns_domain_entropy=round(dns_domain_entropy, 4),
                    dns_query_length=dns_query_length,
                    dns_subdomain_count=dns_subdomain_count,
                    dns_txt_null_ratio=round(dns_txt_null_ratio, 4),
                )
            )

        return vectors


if __name__ == "__main__":
    # Quick smoke test verifying Port Scan & DGA DNS extraction
    extractor = SlidingWindowExtractor(window_sec=5.0, slide_sec=1.0)
    base_ts = 1733375660.0

    # Simulate a vertical port scan from 172.16.4.88 -> 10.0.2.10
    for i in range(65):
        extractor.add_packet(
            {
                "timestamp": base_ts + i * 0.05,
                "src_ip": "172.16.4.88",
                "dst_ip": "10.0.2.10",
                "src_port": 59100 + i,
                "dst_port": 20 + i,
                "protocol": "TCP",
                "byte_len": 60,
                "tcp_flags": "S",
            }
        )

    # Simulate a high-entropy DGA DNS query
    vectors = extractor.add_packet(
        {
            "timestamp": base_ts + 4.0,
            "src_ip": "10.0.3.19",
            "dst_ip": "8.8.8.8",
            "src_port": 61204,
            "dst_port": 53,
            "protocol": "DNS",
            "byte_len": 112,
            "dns_query_name": "xk9q2m8v1z0p7r4t.bad-c2.net",
            "dns_qtype": "TXT",
        },
        force_emit=True,
    )

    print(f"Extracted {len(vectors)} feature vectors:")
    for v in vectors[:2] + vectors[-1:]:
        print(" ", v.to_dict())