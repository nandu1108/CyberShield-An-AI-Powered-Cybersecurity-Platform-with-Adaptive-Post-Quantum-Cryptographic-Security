"""Adaptive engine: threat level -> crypto configuration."""
LEVELS = ["standard", "elevated", "high"]
CONFIG = {
    "standard": {"kem": "ML-KEM-512", "sig": "ML-DSA-44", "ttl": 900},
    "elevated": {"kem": "ML-KEM-768", "sig": "ML-DSA-65", "ttl": 300},
    "high": {"kem": "ML-KEM-1024", "sig": "ML-DSA-87", "ttl": 60},
}


def level_for(score: int) -> str:
    return "high" if score >= 70 else "elevated" if score >= 40 else "standard"
