from __future__ import annotations

import math
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

from src.alerts.alert_schema import ThreatAlert, ThreatClass
from src.features.window_extractor import domain_shannon_entropy

MODEL_ARTIFACT_PATH = Path("src/models/lgbm_threat_model.joblib")

# Common English/domain bigrams used to contrast natural domain names vs algorithmic DGA strings
COMMON_BIGRAMS = {
    "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es",
    "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to",
    "nt", "ng", "se", "ha", "as", "ou", "io", "le", "ve", "co",
    "me", "de", "hi", "ri", "ro", "ic", "ne", "ea", "ra", "ce",
    "li", "ch", "ll", "be", "ma", "si", "om", "ur", "ca", "el",
    "ta", "la", "ns", "di", "fo", "ho", "pe", "ec", "pr", "no",
    "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut",
    "ss", "so", "rs", "un", "lo", "wa", "ge", "ie", "wh", "ee",
    "wi", "em", "ad", "ol", "rt", "po", "we", "na", "ul", "ni",
    "go", "cl", "ap", "sh", "ex", "up", "my", "me", "uk", "com",
}

VOWELS = set("aeiouy")


class DgaDnsTunnelScorer:
    """
    Entropy + character n-gram + lexical/record-type anomaly scorer for detecting
    Domain Generation Algorithms (DGA) and DNS tunneling (CIC-Bell-DNS2021).
    """

    def __init__(self, threshold: float = 0.62) -> None:
        self.threshold = threshold

    @staticmethod
    def _bigram_naturalness(label: str) -> float:
        """Return ratio [0, 1] of character bigrams matching natural English/domain bigrams."""
        alpha_only = re.sub(r"[^a-z]", "", label.lower())
        if len(alpha_only) < 2:
            return 1.0
        bigrams = [alpha_only[i : i + 2] for i in range(len(alpha_only) - 1)]
        hits = sum(1 for bg in bigrams if bg in COMMON_BIGRAMS)
        return hits / float(len(bigrams))

    @staticmethod
    def _digit_consonant_anomaly(label: str) -> float:
        """Score unusual digit density or consonant clusters typical of DGA/hex/base32 tunnels."""
        cleaned = re.sub(r"[^a-z0-9]", "", label.lower())
        if not cleaned:
            return 0.0
        digit_ratio = sum(ch.isdigit() for ch in cleaned) / len(cleaned)
        letters = [ch for ch in cleaned if ch.isalpha()]
        if letters:
            consonant_ratio = sum(ch not in VOWELS for ch in letters) / len(letters)
        else:
            consonant_ratio = 1.0

        digit_score = min(digit_ratio / 0.30, 1.0)
        consonant_score = max(0.0, (consonant_ratio - 0.65) / 0.35)
        return min(0.6 * digit_score + 0.4 * consonant_score, 1.0)

    def score(self, features: Dict[str, Any]) -> Tuple[bool, float, Dict[str, Any]]:
        """
        Evaluate a feature dictionary for DGA / DNS tunneling.
        Returns (is_dga_tunnel, confidence_score, evidence_dict).
        """
        qname = str(features.get("dns_query_name") or "").strip().lower().rstrip(".")
        entropy = float(features.get("dns_domain_entropy", 0.0))
        if entropy == 0.0 and qname:
            entropy = domain_shannon_entropy(qname)

        qlen = int(features.get("dns_query_length", len(qname)))
        subdomains = int(features.get("dns_subdomain_count", max(qname.count("."), 0)))
        txt_null_ratio = float(features.get("dns_txt_null_ratio", 0.0))

        # Extract leftmost subdomain label for n-gram & lexical analysis
        parts = qname.split(".") if qname else []
        primary_label = parts[0] if parts else ""

        # Component 1: Normalized Shannon entropy (DGA/tunnel labels typically > 3.5 bits)
        entropy_score = float(np.clip((entropy - 2.6) / 1.8, 0.0, 1.0))

        # Component 2: Bigram unnaturalness (1.0 = completely random character transitions)
        ngram_anomaly = 1.0 - self._bigram_naturalness(primary_label) if primary_label else 0.0

        # Component 3: Digit/consonant randomness
        lexical_anomaly = self._digit_consonant_anomaly(primary_label)

        # Component 4: Tunneling indicators (long QNAME, deep subdomains, TXT/NULL records)
        length_score = float(np.clip((qlen - 24) / 36.0, 0.0, 1.0))
        subdomain_score = float(np.clip((subdomains - 2) / 4.0, 0.0, 1.0))
        tunnel_indicator = max(txt_null_ratio, 0.65 * length_score + 0.35 * subdomain_score)

        # Weighted ensemble score in [0, 1]
        raw_score = (
            0.35 * entropy_score
            + 0.25 * ngram_anomaly
            + 0.15 * lexical_anomaly
            + 0.25 * tunnel_indicator
        )
        confidence = float(np.clip(raw_score, 0.0, 0.9999))
        is_threat = confidence >= self.threshold

        evidence: Dict[str, Any] = {
            "dns_domain_entropy": round(entropy, 4),
            "dns_query_length": qlen,
            "dns_txt_null_ratio": round(txt_null_ratio, 4),
            "ngram_anomaly_score": round(ngram_anomaly, 4),
        }
        if qname:
            evidence["dns_query_name"] = qname

        return is_threat, confidence, evidence


class HybridThreatInferenceEngine:
    """Combines LightGBM flow classification with the DGA/DNS-Tunnel entropy & n-gram scorer."""

    def __init__(self, model_path: Path = MODEL_ARTIFACT_PATH) -> None:
        self.model_path = model_path
        self._artifact: Optional[Dict[str, Any]] = None
        self.dga_scorer = DgaDnsTunnelScorer(threshold=0.62)
        if self.model_path.exists():
            self._load_artifact()

    def _load_artifact(self) -> Dict[str, Any]:
        if self._artifact is None:
            if not self.model_path.exists():
                raise FileNotFoundError(
                    f"Trained LightGBM artifact not found at {self.model_path}. "
                    "Run `python -m src.models.train_classifiers` first."
                )
            self._artifact = joblib.load(self.model_path)
        return self._artifact

    def _extract_top_evidence(
        self,
        features: Dict[str, Any],
        feature_cols: List[str],
        feature_stats: Dict[str, Dict[str, float]],
        top_k: int = 3,
    ) -> Dict[str, Any]:
        """Rank the top-k most anomalous numeric features relative to training distribution."""
        deviations: List[Tuple[float, str, float]] = []
        for col in feature_cols:
            val = float(features.get(col, 0.0))
            stats = feature_stats.get(col, {"mean": 0.0, "std": 1.0})
            z_score = abs(val - stats["mean"]) / max(stats["std"], 1e-6)
            deviations.append((z_score, col, val))

        deviations.sort(key=lambda item: item[0], reverse=True)
        evidence: Dict[str, Any] = {}
        for _, col, val in deviations[:top_k]:
            evidence[col] = int(val) if col in {"dst_port_fanout", "dst_ip_fanout"} else round(val, 4)
        return evidence

    def predict_window(self, features: Dict[str, Any]) -> ThreatAlert:
        """
        Classify a WindowFeatureVector dictionary and return a standardized ThreatAlert.
        """
        t0 = time.perf_counter()

        flow_id = str(features.get("flow_id", "unknown"))
        src_ip = str(features.get("src_ip", "0.0.0.0"))
        dst_ip = str(features.get("dst_ip", "0.0.0.0"))

        is_dns = bool(
            features.get("is_dns", False)
            or str(features.get("protocol", "")).upper() == "DNS"
            or int(features.get("dst_port", 0)) == 53
        )

        # 1. Check DNS / DGA / Tunneling path first when DNS traffic is present
        if is_dns:
            is_dga, dga_conf, dga_evidence = self.dga_scorer.score(features)
            if is_dga:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                return ThreatAlert.create(
                    flow_id=flow_id,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    threat_class="DGA_DNS_TUNNEL",
                    confidence_score=dga_conf,
                    evidence=dga_evidence,
                    latency_ms=latency_ms,
                )

        # 2. Multi-class LightGBM inference for volumetric, scan, C2 beacon, or benign traffic
        artifact = self._load_artifact()
        model = artifact["model"]
        feature_cols: List[str] = artifact["feature_columns"]
        target_classes: List[ThreatClass] = artifact["target_classes"]
        feature_stats: Dict[str, Dict[str, float]] = artifact.get("feature_stats", {})

        row = np.array([[float(features.get(col, 0.0)) for col in feature_cols]], dtype=np.float64)
        probs = model.booster_.predict(row)[0]
        best_idx = int(np.argmax(probs))
        predicted_class: ThreatClass = target_classes[best_idx]
        confidence = float(probs[best_idx])

        evidence = self._extract_top_evidence(features, feature_cols, feature_stats, top_k=3)
        if is_dns and features.get("dns_query_name"):
            evidence["dns_query_name"] = features["dns_query_name"]

        latency_ms = (time.perf_counter() - t0) * 1000.0
        return ThreatAlert.create(
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            threat_class=predicted_class,
            confidence_score=confidence,
            evidence=evidence,
            latency_ms=latency_ms,
        )


# Module-level singleton & functional API required by Track 2 contract
_DEFAULT_ENGINE: Optional[HybridThreatInferenceEngine] = None


def predict_window(features: Dict[str, Any]) -> ThreatAlert:
    """Public Track 2 inference interface: predict_window(features: dict) -> ThreatAlert."""
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = HybridThreatInferenceEngine()
    return _DEFAULT_ENGINE.predict_window(features)


if __name__ == "__main__":
    # End-to-end verification across all 5 DiodeGuard threat classes
    sample_windows = [
        {
            "flow_id": "185.220.101.4:44120->10.0.1.15:80/TCP",
            "src_ip": "185.220.101.4",
            "dst_ip": "10.0.1.15",
            "dst_port": 80,
            "protocol": "TCP",
            "packet_rate_pps": 48200.0,
            "byte_rate_bps": 23136000.0,
            "syn_ack_ratio": 19.4,
            "src_ip_entropy": 4.12,
            "dst_port_fanout": 1,
            "dst_ip_fanout": 1,
            "incomplete_tcp_ratio": 0.92,
            "iat_mean_ms": 0.05,
            "iat_std_ms": 0.02,
            "iat_cv": 0.40,
        },
        {
            "flow_id": "172.16.4.88:59102->10.0.2.10:22/TCP",
            "src_ip": "172.16.4.88",
            "dst_ip": "10.0.2.10",
            "dst_port": 22,
            "protocol": "TCP",
            "packet_rate_pps": 140.0,
            "byte_rate_bps": 67200.0,
            "syn_ack_ratio": 15.0,
            "src_ip_entropy": 0.0,
            "dst_port_fanout": 65,
            "dst_ip_fanout": 1,
            "incomplete_tcp_ratio": 0.96,
            "iat_mean_ms": 28.0,
            "iat_std_ms": 12.0,
            "iat_cv": 0.42,
        },
        {
            "flow_id": "10.0.5.42:50311->91.214.124.77:443/TCP",
            "src_ip": "10.0.5.42",
            "dst_ip": "91.214.124.77",
            "dst_port": 443,
            "protocol": "TCP",
            "packet_rate_pps": 1.2,
            "byte_rate_bps": 1440.0,
            "syn_ack_ratio": 1.0,
            "src_ip_entropy": 0.0,
            "dst_port_fanout": 1,
            "dst_ip_fanout": 1,
            "incomplete_tcp_ratio": 0.0,
            "iat_mean_ms": 2500.0,
            "iat_std_ms": 8.5,
            "iat_cv": 0.0034,
        },
        {
            "flow_id": "10.0.3.19:61204->8.8.8.8:53/DNS",
            "src_ip": "10.0.3.19",
            "dst_ip": "8.8.8.8",
            "dst_port": 53,
            "protocol": "DNS",
            "is_dns": True,
            "dns_query_name": "xk9q2m8v1z0p7r4t.bad-c2.net",
            "dns_domain_entropy": 4.4366,
            "dns_query_length": 27,
            "dns_subdomain_count": 2,
            "dns_txt_null_ratio": 1.0,
        },
        {
            "flow_id": "10.0.1.24:54310->142.250.193.78:443/TCP",
            "src_ip": "10.0.1.24",
            "dst_ip": "142.250.193.78",
            "dst_port": 443,
            "protocol": "TCP",
            "packet_rate_pps": 28.0,
            "byte_rate_bps": 42000.0,
            "syn_ack_ratio": 1.0,
            "src_ip_entropy": 0.2,
            "dst_port_fanout": 1,
            "dst_ip_fanout": 2,
            "incomplete_tcp_ratio": 0.0,
            "iat_mean_ms": 180.0,
            "iat_std_ms": 210.0,
            "iat_cv": 1.16,
        },
    ]

    for win in sample_windows:
        alert = predict_window(win)
        print(alert.to_json())