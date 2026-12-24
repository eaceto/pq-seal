import hashlib, hmac
def hkdf(ikm, salt, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha384).digest()
    out = b""; t = b""; i = 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha384).digest(); out += t; i += 1
    return out[:n]
def label(p): return b"PQSL" + bytes([1, p])
ecdh = bytes(range(32)); mlkem = bytes(range(32, 64))
rec = bytes(i % 251 for i in range(4292))
resp = bytes((i * 7) % 256 for i in range(1633))
def u32(n): return n.to_bytes(4, "big")
ctx = hashlib.sha384(u32(0) + u32(len(rec)) + rec + u32(len(resp)) + resp).digest()
for p in (3, 0x0A):
    print("kdf", hex(p), hkdf(ecdh + mlkem, label(p), ctx, 44).hex())
print("body", hkdf(ecdh, label(0x0B), b"", 44).hex())
h = hashlib.sha512
pub = h(rec).digest()
print("commit", h(label(0x0C) + mlkem + pub).digest()[:32].hex())
print("signctx", (label(8) + pub + h(b"context").digest() + h(b"abc").digest()).hex())
lst = bytes([2]) + bytes(range(64))
blk = u32(3) + b"abc" + bytes(5)
print("seal", (label(9) + pub + h(b"context").digest() + h(lst).digest() + h(blk).digest()).hex())
print("seal-noctx", (label(9) + pub + h(b"").digest() + h(lst).digest() + h(blk).digest()).hex())
