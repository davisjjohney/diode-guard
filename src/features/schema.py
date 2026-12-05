from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any


@dataclass
class WindowFeatureVector:
    window_start_ts: float
    ingest_ts: float
    flow_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str

    # Volumetric & DDoS features (CIC-DDoS2019)
    packet_rate_pps: float
    byte_rate_bps: float
    syn_ack_ratio: float
    src_ip_entropy: float

    # Recon & Port Scan features (CIC-IDS2017)
    dst_port_fanout: int
    dst_ip_fanout: int
    incomplete_tcp_ratio: float

    # Botnet C2 Beaconing features (CIC-IDS2017)
    iat_mean_ms: float
    iat_std_ms: float
    iat_cv: float

    # DGA & DNS Tunnelling features (CIC-Bell-DNS2021)
    is_dns: bool = False
    dns_query_name: Optional[str] = None
    dns_domain_entropy: float = 0.0
    dns_query_length: int = 0
    dns_subdomain_count: int = 0
    dns_txt_null_ratio: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)