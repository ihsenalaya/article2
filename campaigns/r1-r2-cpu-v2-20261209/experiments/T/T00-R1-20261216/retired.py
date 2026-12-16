from oracle import *
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
def retired():
    file=Path(os.environ['ROOT'])/'deploy/azure/cpu-campaign-20260813/.run/secrets/agent-signing.env'
    raw=file.read_text()
    vals=[bytes.fromhex(re.search(k+'_KEY_HEX=[^0-9a-fA-F]*([0-9a-fA-F]{64})',raw)[1]) for k in ['PRIVATE','PUBLIC']]
    key=Ed25519PrivateKey.from_private_bytes(vals[0])
    assert key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)==vals[1]
    return key,vals[1].hex()
