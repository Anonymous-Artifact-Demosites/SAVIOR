import base64, hashlib, hmac, struct, sys, time

secret = sys.argv[1]
key = base64.b32decode("".join(secret.split()).upper())
c = int(time.time()) // 30
print("epoch", int(time.time()))
for k in (-2, -1, 0, 1, 2):
    d = hmac.new(key, struct.pack(">Q", c + k), hashlib.sha1).digest()
    o = d[-1] & 15
    print(k, f"{(struct.unpack('>I', d[o:o+4])[0] & 0x7FFFFFFF) % 1000000:06d}")
