import hashlib, hmac, json, os, threading
from pathlib import Path
try:
    import fcntl
    _HAS_FCNTL = True
except ImportError:
    _HAS_FCNTL = False
from shah64 import make_shah64
VERSION = b"SHAH64-v0.3"
MSG_CHAINS = 64
CHECKSUM_CHAINS = 2
TOTAL_CHAINS = 66
MAX_STEPS = 255
TREE_LEAVES = 16
TREE_HEIGHT = 4
_STATE_LOCK = threading.Lock()
def _h(data: bytes) -> bytes:
    return hashlib.sha3_512(data).digest()
def _wipe(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0
def _to_ba(b) -> bytearray:
    if isinstance(b, bytearray):
        return b
    return bytearray(b)
def default_state_path():
    return str(Path(__file__).resolve().parent / "shah64_pq_state.json")
def _load_state(path):
    try:
        with open(path, "r") as f:
            s = json.load(f)
        if not isinstance(s, dict):
            return {"single": {}, "trees": {}}
        s.setdefault("single", {})
        s.setdefault("trees", {})
        return s
    except Exception:
        return {"single": {}, "trees": {}}
def _save_state_atomic(path, state):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    with open(tmp, "w") as f:
        json.dump(state, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    try:
        dfd = os.open(str(p.parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except Exception:
        pass
def _update_state(path, fn):
    with _STATE_LOCK:
        lock_path = path + ".lock"
        lf = None
        if _HAS_FCNTL:
            lf = open(lock_path, "a+")
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            state = _load_state(path)
            result = fn(state)
            _save_state_atomic(path, state)
            return result
        finally:
            if lf is not None:
                try:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                    lf.close()
                except Exception:
                    pass
def hash_step(data: bytes, step: int, chain: int, leaf: int = 0) -> bytes:
    prefix = VERSION + b"-STEP:" + leaf.to_bytes(4, "big") + b":" + chain.to_bytes(2, "big") + b":" + step.to_bytes(2, "big") + b":"
    return _h(prefix + data)
def _dummy(count: int, chain: int, leaf: int = 0, start: int = 0):
    v = b"\x00" * 64
    for s in range(start, start + count):
        v = hash_step(v, s, chain, leaf)
    return v
def hash_chain(val: bytes, count: int, chain: int, leaf: int = 0, start: int = 0) -> bytes:
    for s in range(start, start + count):
        val = hash_step(val, s, chain, leaf)
    return val
def sign_chain(priv_element: bytes, digit: int, chain: int, leaf: int = 0) -> bytes:
    v = hash_chain(priv_element, digit, chain, leaf, start=0)
    if digit < MAX_STEPS:
        _dummy(MAX_STEPS - digit, chain, leaf, start=digit)
    return v
def verify_chain(sig_element: bytes, digit: int, chain: int, leaf: int = 0) -> bytes:
    v = hash_chain(sig_element, MAX_STEPS - digit, chain, leaf, start=digit)
    if digit > 0:
        _dummy(digit, chain, leaf, start=0)
    return v
def derive_priv(master_ba: bytearray, chain: int, leaf: int = 0) -> bytearray:
    d = _h(VERSION + b"-PRIV:" + leaf.to_bytes(4, "big") + b":" + chain.to_bytes(2, "big") + b":" + bytes(master_ba))
    return bytearray(d)
def digits_for(message: bytes, bind: bytes):
    digest = _h(VERSION + b"-MSG:" + bind + b":" + message)
    msg_digits = list(digest)
    checksum = sum(MAX_STEPS - d for d in msg_digits)
    chk = checksum.to_bytes(CHECKSUM_CHAINS, "big")
    return msg_digits + list(chk), digest
def make_pub(priv_chains, leaf: int = 0):
    return [hash_chain(bytes(p), MAX_STEPS, i, leaf) for i, p in enumerate(priv_chains)]
def pub_hash(pub_chains) -> bytes:
    return _h(VERSION + b"-PUB:" + b"".join(bytes(p) for p in pub_chains))
def _valid_chain_list(x):
    if not isinstance(x, (list, tuple)) or len(x) != TOTAL_CHAINS:
        return False
    for e in x:
        if not isinstance(e, (bytes, bytearray)) or len(e) != 64:
            return False
    return True
def verify_with_digits(pub_chains, digits, sig, leaf: int = 0) -> bool:
    try:
        if not _valid_chain_list(pub_chains) or not _valid_chain_list(sig):
            return False
        if not isinstance(digits, (list, tuple)) or len(digits) != TOTAL_CHAINS:
            return False
        for d in digits:
            if not isinstance(d, int) or isinstance(d, bool) or d < 0 or d > MAX_STEPS:
                return False
        for i, d in enumerate(digits):
            v = verify_chain(bytes(sig[i]), d, i, leaf)
            if not hmac.compare_digest(v, bytes(pub_chains[i])):
                return False
        return True
    except Exception:
        return False
def verify(pub_chains, message: bytes, sig) -> bool:
    try:
        if not _valid_chain_list(pub_chains):
            return False
        bind = pub_hash(pub_chains)
        digits, _ = digits_for(message, bind)
        return verify_with_digits(pub_chains, digits, sig, leaf=0)
    except Exception:
        return False
class OneTimeKey:
    def __init__(self, master=None, state_path=None):
        self.state_path = state_path or default_state_path()
        self._lock = threading.Lock()
        if master is None:
            raw = make_shah64()
            master_ba = bytearray(raw)
            del raw
        else:
            master_ba = bytearray(master)
        try:
            self.priv = [derive_priv(master_ba, i, 0) for i in range(TOTAL_CHAINS)]
            self.pub = make_pub(self.priv, 0)
        finally:
            _wipe(master_ba)
        self._master = None
        self.bind = pub_hash(self.pub)
        self.state_key = self.bind.hex()
        self.used = False
        state = _load_state(self.state_path)
        if state.get("single", {}).get(self.state_key):
            for p in self.priv:
                _wipe(p)
            self.priv = None
            raise RuntimeError("MASTER/PUB ALREADY USED ON DISK - refusing to re-create a used one-time key")
    def sign(self, message: bytes):
        with self._lock:
            if self.used or self.priv is None:
                raise RuntimeError("ONE-TIME KEY ALREADY USED - generate a fresh keypair, never sign twice")
            def mark(state):
                if state.get("single", {}).get(self.state_key):
                    raise RuntimeError("MASTER/PUB ALREADY USED ON DISK - refusing to sign twice")
                state.setdefault("single", {})[self.state_key] = True
            _update_state(self.state_path, mark)
            self.used = True
            try:
                digits, _ = digits_for(message, self.bind)
                sig = [sign_chain(bytes(self.priv[i]), d, i, 0) for i, d in enumerate(digits)]
            finally:
                for p in self.priv:
                    _wipe(p)
                self.priv = None
            return sig
    def public_key(self):
        return self.pub
def leaf_hash(pub_chains) -> bytes:
    return _h(VERSION + b"-LEAF:" + b"".join(bytes(p) for p in pub_chains))
def merkle_parent(left: bytes, right: bytes) -> bytes:
    return _h(VERSION + b"-NODE:" + left + right)
def merkle_root(leaf_hashes):
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(merkle_parent(level[i], level[i+1]))
        level = nxt
    return level[0]
def merkle_path(leaf_hashes, idx: int):
    path = []
    level = list(leaf_hashes)
    cur = idx
    while len(level) > 1:
        sib = cur ^ 1
        path.append(level[sib])
        nxt = []
        for i in range(0, len(level), 2):
            nxt.append(merkle_parent(level[i], level[i+1]))
        level = nxt
        cur //= 2
    return path
def merkle_verify(root: bytes, leaf_h: bytes, idx: int, path) -> bool:
    try:
        if not isinstance(root, (bytes, bytearray)) or len(root) != 64:
            return False
        if not isinstance(leaf_h, (bytes, bytearray)) or len(leaf_h) != 64:
            return False
        if not isinstance(path, (list, tuple)) or len(path) != TREE_HEIGHT:
            return False
        for e in path:
            if not isinstance(e, (bytes, bytearray)) or len(e) != 64:
                return False
        cur = bytes(leaf_h)
        c = idx
        for sib in path:
            if c % 2 == 0:
                cur = merkle_parent(cur, bytes(sib))
            else:
                cur = merkle_parent(bytes(sib), cur)
            c //= 2
        return hmac.compare_digest(cur, bytes(root))
    except Exception:
        return False
class Shah64Tree:
    def __init__(self, master=None, state_path=None):
        self.state_path = state_path or default_state_path()
        self._lock = threading.Lock()
        if master is None:
            raw = make_shah64()
            master_ba = bytearray(raw)
            del raw
        else:
            master_ba = bytearray(master)
        self._leaf_privs = []
        self.leaf_pubs = []
        self.leaf_hashes = []
        try:
            for leaf in range(TREE_LEAVES):
                priv = [derive_priv(master_ba, i, leaf) for i in range(TOTAL_CHAINS)]
                pub = make_pub(priv, leaf)
                self._leaf_privs.append(priv)
                self.leaf_pubs.append(pub)
                self.leaf_hashes.append(leaf_hash(pub))
        finally:
            _wipe(master_ba)
        self._master = None
        self.root = merkle_root(self.leaf_hashes)
        self.root_hex = self.root.hex()
        state = _load_state(self.state_path)
        used_list = state.get("trees", {}).get(self.root_hex, [])
        self.used = set(int(x) for x in used_list if isinstance(x, int) and 0 <= x < TREE_LEAVES)
    def sign(self, message: bytes):
        with self._lock:
            state = _load_state(self.state_path)
            disk_used = set(int(x) for x in state.get("trees", {}).get(self.root_hex, []) if isinstance(x, int))
            self.used |= disk_used
            avail = [i for i in range(TREE_LEAVES) if i not in self.used]
            if not avail:
                raise RuntimeError("TREE EXHAUSTED - all 16 leaves used, generate a fresh tree")
            leaf = avail[0]
            def mark(s):
                lst = s.setdefault("trees", {}).setdefault(self.root_hex, [])
                if leaf in lst:
                    raise RuntimeError("LEAF ALREADY USED ON DISK")
                lst.append(leaf)
            _update_state(self.state_path, mark)
            self.used.add(leaf)
            priv = self._leaf_privs[leaf]
            if priv is None:
                raise RuntimeError("LEAF PRIV ALREADY WIPED")
            try:
                digits, _ = digits_for(message, self.root + leaf.to_bytes(4, "big"))
                sig_wots = [sign_chain(bytes(priv[i]), d, i, leaf) for i, d in enumerate(digits)]
            finally:
                for p in priv:
                    _wipe(p)
                self._leaf_privs[leaf] = None
            path = merkle_path(self.leaf_hashes, leaf)
            return {"leaf": leaf, "wots": sig_wots, "leaf_pub": self.leaf_pubs[leaf], "path": path}
    def verify(self, message: bytes, sig) -> bool:
        try:
            if not isinstance(sig, dict):
                return False
            if set(sig.keys()) != {"leaf", "wots", "leaf_pub", "path"}:
                return False
            leaf = sig["leaf"]; wots = sig["wots"]; leaf_pub = sig["leaf_pub"]; path = sig["path"]
            if not isinstance(leaf, int) or isinstance(leaf, bool) or leaf < 0 or leaf >= TREE_LEAVES:
                return False
            if not _valid_chain_list(wots) or not _valid_chain_list(leaf_pub):
                return False
            if not isinstance(path, (list, tuple)) or len(path) != TREE_HEIGHT:
                return False
            for e in path:
                if not isinstance(e, (bytes, bytearray)) or len(e) != 64:
                    return False
            stored = self.leaf_pubs[leaf]
            for a, b in zip(leaf_pub, stored):
                if not hmac.compare_digest(bytes(a), bytes(b)):
                    return False
            digits, _ = digits_for(message, self.root + leaf.to_bytes(4, "big"))
            if not verify_with_digits(leaf_pub, digits, wots, leaf=leaf):
                return False
            lh = leaf_hash(leaf_pub)
            return merkle_verify(self.root, lh, leaf, path)
        except Exception:
            return False
    @staticmethod
    def verify_with_root(root: bytes, message: bytes, sig) -> bool:
        try:
            if not isinstance(root, (bytes, bytearray)) or len(root) != 64:
                return False
            if not isinstance(sig, dict) or set(sig.keys()) != {"leaf", "wots", "leaf_pub", "path"}:
                return False
            leaf = sig["leaf"]; wots = sig["wots"]; leaf_pub = sig["leaf_pub"]; path = sig["path"]
            if not isinstance(leaf, int) or isinstance(leaf, bool) or leaf < 0 or leaf >= TREE_LEAVES:
                return False
            if not _valid_chain_list(wots) or not _valid_chain_list(leaf_pub):
                return False
            if not isinstance(path, (list, tuple)) or len(path) != TREE_HEIGHT:
                return False
            for e in path:
                if not isinstance(e, (bytes, bytearray)) or len(e) != 64:
                    return False
            digits, _ = digits_for(message, bytes(root) + leaf.to_bytes(4, "big"))
            if not verify_with_digits(leaf_pub, digits, wots, leaf=leaf):
                return False
            lh = leaf_hash(leaf_pub)
            return merkle_verify(bytes(root), lh, leaf, path)
        except Exception:
            return False
