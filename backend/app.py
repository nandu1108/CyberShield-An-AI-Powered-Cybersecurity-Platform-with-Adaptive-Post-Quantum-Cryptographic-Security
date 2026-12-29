import base64
import json
import os
import time
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .adaptive import CONFIG, LEVELS, level_for
from .detector import analyze
from .pqc import KEM, SIG, derive_key, load_identity

app = FastAPI(title="CyberShield")
identity = load_identity()
sessions: dict = {}  # id -> (aes_key, level, expiry)

unb64 = base64.b64decode


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class Handshake(BaseModel):
    level: str = "standard"
    kem_public_key: str = Field(max_length=4000)


class Envelope(BaseModel):
    session_id: str
    iv: str
    data: str = Field(max_length=20000)


@app.post("/handshake")
def handshake(req: Handshake):
    if req.level not in LEVELS:
        raise HTTPException(400, "unknown level")
    try:
        client_pk = unb64(req.kem_public_key)
        shared, ct = KEM[req.level].encaps(client_pk)
    except ValueError:
        raise HTTPException(400, "bad public key")
    sid = str(uuid.uuid4())
    now = time.time()
    for old in [k for k, v in sessions.items() if v[2] < now]:
        del sessions[old]
    sessions[sid] = (derive_key(shared), req.level, now + CONFIG[req.level]["ttl"])
    public, secret = identity[req.level]
    signed = client_pk + ct + req.level.encode() + sid.encode()
    return {"session_id": sid, "ciphertext": b64(ct), "server_public_key": b64(public),
            "signature": b64(SIG[req.level].sign(secret, signed))}


@app.post("/analyze")
def analyze_route(req: Envelope):
    session = sessions.get(req.session_id)
    if not session or session[2] < time.time():
        raise HTTPException(401, "session expired")
    key, level, _ = session
    aes, aad = AESGCM(key), req.session_id.encode()
    try:
        url = json.loads(aes.decrypt(unb64(req.iv), unb64(req.data), aad))["url"]
        result = analyze(url)
    except (InvalidTag, ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(400, "could not read request")
    result.update(level=level, recommended_level=level_for(result["score"]))
    iv = os.urandom(12)
    return {"iv": b64(iv), "data": b64(aes.encrypt(iv, json.dumps(result).encode(), aad))}
