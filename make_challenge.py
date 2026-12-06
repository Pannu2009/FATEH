import hashlib, json, os
from pathlib import Path
from shah64_pq_v03 import Shah64Tree, verify, _h

BASE = Path(__file__).resolve().parent
MSG = b"SHAH64 challenge v0.3 - verify me"

def xor_stream(key: bytes, data: bytes) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < len(data):
        block = _h(key + b":STREAM:" + ctr.to_bytes(8, "big"))
        out.extend(block)
        ctr += 1
    return bytes(a ^ b for a, b in zip(data, out))

def main():
    state_path = str(BASE / "challenge_state.json")
    # fresh tree for the challenge only - does not touch shah64_pq_state.json
    t = Shah64Tree(state_path=state_path)
    leaf = 0
    # lock key from leaf 0 private BEFORE signing - after sign it is wiped
    leaf_priv = t._leaf_privs[leaf]
    lock_key = _h(b"SHAH64-LOCK:" + b"".join(bytes(p) for p in leaf_priv))
    # secret file - owner edits this text if they want their own secret
    secret = b"SHAH64 secret flag: Ajay was here - v0.3 challenge\n"
    (BASE / "secret.txt").write_bytes(secret)
    locked = xor_stream(lock_key, secret)
    (BASE / "secret.txt.locked").write_bytes(locked)
    # save lock key PRIVATE - owner only, never share, chmod 0600
    pk_path = BASE / "lock_key.private"
    pk_path.write_bytes(lock_key.hex().encode())
    try:
        os.chmod(pk_path, 0o600)
    except Exception:
        pass
    # sign with leaf 0
    sig = t.sign(MSG)
    pub = {
        "version": "SHAH64-v0.3",
        "root_hex": t.root.hex(),
        "message": MSG.decode(),
        "leaf": sig["leaf"],
        "wots_hex": [b.hex() for b in sig["wots"]],
        "leaf_pub_hex": [b.hex() for b in sig["leaf_pub"]],
        "path_hex": [b.hex() for b in sig["path"]],
        "locked_file": "secret.txt.locked",
        "locked_sha3_512": _h(locked).hex(),
        "how_to_test": "Verify with Shah64Tree.verify_with_root(bytes.fromhex(root_hex), message.encode(), sig_from_json). Try to forge a signature for another message, or decrypt secret.txt.locked without lock_key.private. Do NOT share lock_key.private or challenge_state.json.",
    }
    (BASE / "shah64_pub.json").write_text(json.dumps(pub, indent=2))
    print("root:", t.root.hex()[:32] + "...")
    print("leaf used:", sig["leaf"])
    print("verify:", Shah64Tree.verify_with_root(t.root, MSG, sig))
    print("files made: shah64_pub.json, secret.txt, secret.txt.locked, lock_key.private (KEEP PRIVATE), challenge_state.json")
    print("share only: shah64_pub.json + secret.txt.locked + shah64_pq_v03.py + shah64.py")

if __name__ == "__main__":
    main()
