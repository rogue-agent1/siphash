#!/usr/bin/env python3
"""siphash - SipHash-2-4 cryptographic hash (DoS-resistant, used in Python dict).

Usage: python siphash.py <message> [--key HEX]
"""
import sys, struct

def _rotl64(x, b):
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF

def siphash_2_4(msg, key=b'\x00'*16):
    assert len(key) == 16
    k0, k1 = struct.unpack('<QQ', key)
    v0 = k0 ^ 0x736f6d6570736575
    v1 = k1 ^ 0x646f72616e646f6d
    v2 = k0 ^ 0x6c7967656e657261
    v3 = k1 ^ 0x7465646279746573
    M = 0xFFFFFFFFFFFFFFFF

    def sipround():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & M; v1 = _rotl64(v1, 13); v1 ^= v0; v0 = _rotl64(v0, 32)
        v2 = (v2 + v3) & M; v3 = _rotl64(v3, 16); v3 ^= v2
        v0 = (v0 + v3) & M; v3 = _rotl64(v3, 21); v3 ^= v0
        v2 = (v2 + v1) & M; v1 = _rotl64(v1, 17); v1 ^= v2; v2 = _rotl64(v2, 32)

    # Process 8-byte blocks
    length = len(msg)
    blocks = length // 8
    for i in range(blocks):
        m = struct.unpack('<Q', msg[i*8:(i+1)*8])[0]
        v3 ^= m
        sipround(); sipround()
        v0 ^= m

    # Last block with length byte
    last = 0
    rem = length % 8
    for i in range(rem):
        last |= msg[blocks*8 + i] << (8*i)
    last |= (length & 0xff) << 56
    v3 ^= last
    sipround(); sipround()
    v0 ^= last

    # Finalization
    v2 ^= 0xff
    sipround(); sipround(); sipround(); sipround()
    return (v0 ^ v1 ^ v2 ^ v3) & M

def main():
    if len(sys.argv) < 2:
        print("Usage: python siphash.py <message> [--key HEX]")
        sys.exit(1)
    msg = sys.argv[1].encode()
    key = b'\x00' * 16
    if "--key" in sys.argv:
        i = sys.argv.index("--key")
        if i+1 < len(sys.argv):
            key = bytes.fromhex(sys.argv[i+1])
    h = siphash_2_4(msg, key)
    print(f"Message: {msg.decode()!r}")
    print(f"Key:     {key.hex()}")
    print(f"SipHash: {h:016x}")

    # Test vectors from the SipHash paper
    print("\nTest vectors (key=000102...0f):")
    test_key = bytes(range(16))
    for length in [0, 1, 3, 7, 8, 15]:
        test_msg = bytes(range(length))
        h = siphash_2_4(test_msg, test_key)
        print(f"  len={length:2d}: {h:016x}")

if __name__ == "__main__":
    main()
