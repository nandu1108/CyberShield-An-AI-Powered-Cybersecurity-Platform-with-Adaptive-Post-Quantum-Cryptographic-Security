# CyberShield: base implementation

Chrome extension -> PQC channel (ML-KEM, ML-DSA, AES-256-GCM) -> FastAPI -> detector + adaptive engine.

## Run (Python 3.10+, Node 18+)
    python -m venv .venv
    .venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
    pip install -r requirements.txt
    uvicorn backend.app:app --port 8000


    (extension/channel.js is already built. After editing extension/src: cd extension && npm install && npm run build)
Then open chrome://extensions, turn on Developer mode, Load unpacked, choose `extension/`.

Test: `python -m pytest` and, with the server running, `node tests/e2e.mjs`.

## Train the model
Put a CSV of URLs and labels in `ml/data/`, run the command at the top of `ml/train.py`, restart the server.
Check which label value means phishing: datasets differ (PhiUSIIL on UCI uses 0 for phishing).
Also check that legitimate URLs in the data have paths. If they are all home pages, the model
learns "has a path = phishing" and scores look far better than real life.
Without a model, a rule-based score is used.

## Flow
1. Extension sends an ML-KEM public key; server replies with a ciphertext signed by ML-DSA.
2. Both derive an AES-256 key (HKDF-SHA256). URL and result travel encrypted.
3. Risk sets the next level: standard 512/44, elevated 768/65, high 1024/87.

## Limits and next steps
- PQC uses kyber-py and dilithium-py (easy to install, not hardened, demo only).
  The slides list liboqs: swap it in inside `backend/pqc.py`.
- Server key is trusted on first use. No client authentication, rate limit or replay protection.
  If you delete `backend/keys.json`, remove and reload the extension.
- Level follows the last page checked (all tabs share it).
- Only URL features. To add: page HTML and hyperlink features, XGBoost or deep models,
  warning before form submit, response-time evaluation.
