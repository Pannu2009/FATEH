import os, hashlib, time, math
def astro_part():
    t = int(time.time())
    earth = (t / 86400 % 365) / 365 * 360
    mars = (t / 86400 % 687) / 687 * 360
    jupiter = (t / 86400 % 4333) / 4333 * 360
    s = f"{earth:.6f}:{mars:.6f}:{jupiter:.6f}:{t}"
    return hashlib.sha512(s.encode()).digest()
def quantum_part():
    return os.urandom(64)
def pq_mix(data):
    out = bytearray(data)
    for i in range(len(out)):
        out[i] = (out[i] + (i * 37 + 11) % 256) % 256
    return bytes(out)
def make_shah64():
    a = astro_part()
    q = quantum_part()
    seed = hashlib.sha512(a + q).digest()
    x = seed
    for r in range(64):
        x = hashlib.sha512(x + str(r).encode() + a).digest()
        x = pq_mix(x)
    key = hashlib.sha512(x).digest() + hashlib.sha3_512(x[::-1]).digest()
    return key
if __name__ == "__main__":
    k = make_shah64()
    print("SHAH64 v0.1")
    print("len:", len(k), "bytes")
    print("key hex:", k.hex())
    open("shah64.key", "wb").write(k)
    print("saved to shah64.key")
