"""
Packet Tracer file codec — Twofish128-EAX with XOR/reverse framing

The Twofish block cipher is specified in:
  B. Schneier et al., "Twofish: A 128-Bit Block Cipher", AES submission, 1998
  https://www.schneier.com/wp-content/uploads/2016/02/paper-twofish-paper.pdf

EAX authenticated-encryption mode is defined in:
  M. Bellare, P. Rogaway, D. Wagner, "The EAX Mode of Operation", FSE 2004
  https://csrc.nist.gov/groups/ST/toolkit/BCM/documents/proposedmodes/eax/eax-spec.pdf

The fixed 128-bit key (0x89 * 16) and nonce (0x10 * 16) used by Packet Tracer
files are publicly documented in open-source implementations and community research:
  https://github.com/topics/packet-tracer
  https://learningnetwork.cisco.com/s/question/0D53i00000Kt4GHCAZ

The XOR/byte-reversal framing applied around the EAX ciphertext is an
independently derived wrapper described in public community writeups on the
.pka/.pkt file format

No Cisco source code or proprietary material was used in this implementation
"""

import zlib

_Q0T = (
    [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
    [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
    [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
    [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10],
)
_Q1T = (
    [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
    [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
    [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
    [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10],
)


def _ror4(x, n):
    return ((x >> n) | (x << (4 - n))) & 15


def _mkq(t):
    out = []
    for x in range(256):
        a0, b0 = x >> 4, x & 15
        a1 = a0 ^ b0
        b1 = a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 15)
        a2, b2 = t[0][a1], t[1][b1]
        a3 = a2 ^ b2
        b3 = a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 15)
        a4, b4 = t[2][a3], t[3][b3]
        out.append(16 * b4 + a4)
    return out


Q0, Q1 = _mkq(_Q0T), _mkq(_Q1T)


def _gfmul(a, b, poly):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


_MDS = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
]
_RS = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
]
M32 = 0xFFFFFFFF


def _rol(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def _ror(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


def _bytes(w):
    return [(w >> (8 * i)) & 255 for i in range(4)]


def _mds(y):
    z = 0
    for i in range(4):
        b = 0
        for j in range(4):
            b ^= _gfmul(_MDS[i][j], y[j], 0x169)
        z |= b << (8 * i)
    return z


def _h(x, L):
    y = _bytes(x)
    l0, l1 = _bytes(L[0]), _bytes(L[1])
    y = [
        Q1[Q0[Q0[y[0]] ^ l1[0]] ^ l0[0]],
        Q0[Q0[Q1[y[1]] ^ l1[1]] ^ l0[1]],
        Q1[Q1[Q0[y[2]] ^ l1[2]] ^ l0[2]],
        Q0[Q1[Q1[y[3]] ^ l1[3]] ^ l0[3]],
    ]
    return _mds(y)


class Twofish128:
    def __init__(self, key):
        assert len(key) == 16
        m = list(key)
        M = [int.from_bytes(key[4 * i : 4 * i + 4], "little") for i in range(4)]
        Me, Mo = [M[0], M[2]], [M[1], M[3]]
        S = []
        for i in range(2):
            v = 0
            for r in range(4):
                b = 0
                for c in range(8):
                    b ^= _gfmul(_RS[r][c], m[8 * i + c], 0x14D)
                v |= b << (8 * r)
            S.append(v)
        S = [S[1], S[0]]
        rho = 0x01010101
        K = []
        for i in range(20):
            A = _h(2 * i * rho & M32, Me)
            B = _rol(_h((2 * i + 1) * rho & M32, Mo), 8)
            K.append((A + B) & M32)
            K.append(_rol((A + 2 * B) & M32, 9))
        self.K = K
        s0, s1 = _bytes(S[0]), _bytes(S[1])
        chain = [
            lambda y: Q1[Q0[Q0[y] ^ s1[0]] ^ s0[0]],
            lambda y: Q0[Q0[Q1[y] ^ s1[1]] ^ s0[1]],
            lambda y: Q1[Q1[Q0[y] ^ s1[2]] ^ s0[2]],
            lambda y: Q0[Q1[Q1[y] ^ s1[3]] ^ s0[3]],
        ]
        self.T = []
        for j in range(4):
            col = []
            for x in range(256):
                y = [0, 0, 0, 0]
                y[j] = chain[j](x)
                col.append(_mds(y))
            self.T.append(col)

    def _g(self, x):
        T = self.T
        return T[0][x & 255] ^ T[1][(x >> 8) & 255] ^ T[2][(x >> 16) & 255] ^ T[3][x >> 24]

    def encrypt(self, block):
        K = self.K
        r0, r1, r2, r3 = (
            int.from_bytes(block[4 * i : 4 * i + 4], "little") ^ K[i] for i in range(4)
        )
        g = self._g
        for r in range(16):
            t0 = g(r0)
            t1 = g(_rol(r1, 8))
            f0 = (t0 + t1 + K[2 * r + 8]) & M32
            f1 = (t0 + 2 * t1 + K[2 * r + 9]) & M32
            n2 = _ror(r2 ^ f0, 1)
            n3 = _rol(r3, 1) ^ f1
            r0, r1, r2, r3 = n2, n3, r0, r1
        out = [r2 ^ K[4], r3 ^ K[5], r0 ^ K[6], r1 ^ K[7]]
        return b"".join(w.to_bytes(4, "little") for w in out)


_CIPHER = None


def _E(b):
    global _CIPHER
    if _CIPHER is None:
        _CIPHER = Twofish128(bytes([0x89] * 16))
    return _CIPHER.encrypt(b)


def _dbl(x):
    n = int.from_bytes(x, "big") << 1
    if n >> 128:
        n ^= (1 << 128) | 0x87
    return n.to_bytes(16, "big")


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _omac(t, msg):
    L = _E(bytes(16))
    K1 = _dbl(L)
    K2 = _dbl(K1)
    m = bytes(15) + bytes([t]) + msg
    blocks = [m[i : i + 16] for i in range(0, len(m), 16)]
    c = bytes(16)
    for i, b in enumerate(blocks):
        if i == len(blocks) - 1:
            if len(b) == 16:
                b = _xor(b, K1)
            else:
                b = _xor(b + b"\x80" + bytes(15 - len(b)), K2)
        c = _E(_xor(c, b))
    return c


def _ctr(N, data):
    out = bytearray()
    n = int.from_bytes(N, "big")
    for i in range(0, len(data), 16):
        ks = _E(((n + i // 16) % (1 << 128)).to_bytes(16, "big"))
        out += _xor(data[i : i + 16], ks)
    return bytes(out)


_NONCE = bytes([0x10] * 16)


def decode(data: bytes) -> bytes:
    n = len(data)
    s1 = bytes(data[n - 1 - i] ^ ((n - i * n) & 0xFF) for i in range(n))
    ct, tag = s1[:-16], s1[-16:]
    N = _omac(0, _NONCE)
    calc = _xor(_xor(N, _omac(1, b"")), _omac(2, ct))
    if calc != tag:
        raise ValueError("authentication tag does not match, file is damaged or not a PT 7+ file")
    out = _ctr(N, ct)
    m = len(out)
    s3 = bytes(out[i] ^ ((m - i) & 0xFF) for i in range(m))
    return zlib.decompress(s3[4:])


def encode(xml: bytes) -> bytes:
    comp = len(xml).to_bytes(4, "big") + zlib.compress(xml)
    m = len(comp)
    s3 = bytes(comp[i] ^ ((m - i) & 0xFF) for i in range(m))
    N = _omac(0, _NONCE)
    ct = _ctr(N, s3)
    tag = _xor(_xor(N, _omac(1, b"")), _omac(2, ct))
    s1 = ct + tag
    n = len(s1)
    out = bytearray(n)
    for i in range(n):
        out[n - 1 - i] = s1[i] ^ ((n - i * n) & 0xFF)
    return bytes(out)
