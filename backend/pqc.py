"""PQC and symmetric primitives. All library-specific code lives here."""
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

KEM = {"standard": ML_KEM_512, "elevated": ML_KEM_768, "high": ML_KEM_1024}
SIG = {"standard": ML_DSA_44, "elevated": ML_DSA_65, "high": ML_DSA_87}
KEY_FILE = Path(__file__).with_name("keys.json")


def load_identity():
    """Server signing keys, saved so that clients can pin the public keys."""
    if not KEY_FILE.exists():
        keys = {lvl: [k.hex() for k in alg.keygen()] for lvl, alg in SIG.items()}
        KEY_FILE.write_text(json.dumps(keys))
    return {lvl: tuple(map(bytes.fromhex, pair))
            for lvl, pair in json.loads(KEY_FILE.read_text()).items()}


def derive_key(shared: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, None, b"cybershield-v1").derive(shared)
