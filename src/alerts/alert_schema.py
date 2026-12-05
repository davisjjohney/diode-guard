from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Dict, Any, Literal
import json

ThreatClass = Literal['BENIGN', 'VOLUMETRIC_DDOS', 'PORT_SCAN', 'BOTNET_C2_BEACON', 'DGA_DNS_TUNNEL']
SeverityLevel = Literal['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

@dataclass
class ThreatAlert:
    timestamp: str
    flow_id: str
    src_ip: str
    dst_ip: str
    threat_class: ThreatClass
    confidence_score: float
    severity: SeverityLevel
    evidence: Dict[str, Any]
    latency_ms: float

    @staticmethod
    def compute_severity(threat_class: ThreatClass, confidence: float) -> SeverityLevel:
        if threat_class == 'BENIGN':
            return 'LOW'
        if confidence >= 0.90:
            return 'CRITICAL'
        if confidence >= 0.75:
            return 'HIGH'
        return 'MEDIUM'

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def create(cls, flow_id: str, src_ip: str, dst_ip: str, threat_class: ThreatClass,
               confidence_score: float, evidence: Dict[str, Any], latency_ms: float) -> 'ThreatAlert':
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            threat_class=threat_class,
            confidence_score=round(float(confidence_score), 4),
            severity=cls.compute_severity(threat_class, confidence_score),
            evidence=evidence,
            latency_ms=round(float(latency_ms), 2),
        )
