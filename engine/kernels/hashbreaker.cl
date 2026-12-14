// Helpers need definitions when the compiler skips inlining.
static inline uint rol32(uint x, uint n) { return rotate(x, n); }
static inline uint ror32(uint x, uint n) { return rotate(x, 32U - n); }

__kernel void generate_mask_candidates(__global const uchar *charsets,
                                       __global const uint *charset_lengths,
                                       uint mask_length, uint candidate_stride, ulong candidate_offset,
                                       __global uchar *candidates,
                                       __global uint *lengths,
                                       uint candidate_count) {
    const uint gid = (uint)get_global_id(0);
    if (gid >= candidate_count) return;
    ulong value = candidate_offset + (ulong)gid;
    const uint output_offset = gid * candidate_stride;
    for (uint remaining = mask_length; remaining > 0; --remaining) {
        const uint position = remaining - 1U;
        const uint radix = charset_lengths[position];
        const uint choice = (uint)(value % (ulong)radix);
        value /= (ulong)radix;
        candidates[output_offset + position] = charsets[position * 256U + choice];
    }
    lengths[gid] = mask_length;
}

__constant uint MD5_K[64] = {
    0xd76aa478U,0xe8c7b756U,0x242070dbU,0xc1bdceeeU,0xf57c0fafU,0x4787c62aU,0xa8304613U,0xfd469501U,
    0x698098d8U,0x8b44f7afU,0xffff5bb1U,0x895cd7beU,0x6b901122U,0xfd987193U,0xa679438eU,0x49b40821U,
    0xf61e2562U,0xc040b340U,0x265e5a51U,0xe9b6c7aaU,0xd62f105dU,0x02441453U,0xd8a1e681U,0xe7d3fbc8U,
    0x21e1cde6U,0xc33707d6U,0xf4d50d87U,0x455a14edU,0xa9e3e905U,0xfcefa3f8U,0x676f02d9U,0x8d2a4c8aU,
    0xfffa3942U,0x8771f681U,0x6d9d6122U,0xfde5380cU,0xa4beea44U,0x4bdecfa9U,0xf6bb4b60U,0xbebfbc70U,
    0x289b7ec6U,0xeaa127faU,0xd4ef3085U,0x04881d05U,0xd9d4d039U,0xe6db99e5U,0x1fa27cf8U,0xc4ac5665U,
    0xf4292244U,0x432aff97U,0xab9423a7U,0xfc93a039U,0x655b59c3U,0x8f0ccc92U,0xffeff47dU,0x85845dd1U,
    0x6fa87e4fU,0xfe2ce6e0U,0xa3014314U,0x4e0811a1U,0xf7537e82U,0xbd3af235U,0x2ad7d2bbU,0xeb86d391U
};
__constant uint MD5_S[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22, 5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23, 6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};

__kernel void scan_md5(__global const uchar *candidates, __global const uint *lengths,
                       __global const uchar *targets, uint target_count,
                       volatile __global int *found, uint candidate_count) {
    const uint gid = (uint)get_global_id(0);
    if (gid >= candidate_count) return;
    const uint length = lengths[gid];
    if (length > 55U) return;
    uint m[16] = {0};
    const uint offset = gid * 56U;
    for (uint i = 0; i < length; ++i) m[i >> 2] |= ((uint)candidates[offset + i]) << ((i & 3U) * 8U);
    m[length >> 2] |= 0x80U << ((length & 3U) * 8U);
    m[14] = length * 8U;
    uint a = 0x67452301U, b = 0xefcdab89U, c = 0x98badcfeU, d = 0x10325476U;
    for (uint i = 0; i < 64U; ++i) {
        uint f, g;
        if (i < 16U) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32U) { f = (d & b) | (~d & c); g = (5U * i + 1U) & 15U; }
        else if (i < 48U) { f = b ^ c ^ d; g = (3U * i + 5U) & 15U; }
        else { f = c ^ (b | ~d); g = (7U * i) & 15U; }
        const uint old_d = d;
        d = c; c = b;
        b += rol32(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = old_d;
    }
    const uint digest[4] = {a + 0x67452301U,b + 0xefcdab89U,c + 0x98badcfeU,d + 0x10325476U};
    for (uint t = 0; t < target_count; ++t) {
        uint equal = 1U;
        for (uint j = 0; j < 16U; ++j)
            equal &= (((digest[j >> 2] >> ((j & 3U) * 8U)) & 255U) == (uint)targets[t * 16U + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}

__kernel void scan_sha1(__global const uchar *candidates, __global const uint *lengths,
                        __global const uchar *targets, uint target_count,
                        volatile __global int *found, uint candidate_count) {
    const uint gid = (uint)get_global_id(0);
    if (gid >= candidate_count) return;
    const uint length = lengths[gid];
    if (length > 55U) return;
    uint w[80] = {0};
    const uint offset = gid * 56U;
    for (uint i = 0; i < length; ++i) w[i >> 2] |= ((uint)candidates[offset + i]) << (24U - ((i & 3U) * 8U));
    w[length >> 2] |= 0x80U << (24U - ((length & 3U) * 8U));
    w[15] = length * 8U;
    for (uint i = 16U; i < 80U; ++i) w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1U);
    uint a=0x67452301U,b=0xefcdab89U,c=0x98badcfeU,d=0x10325476U,e=0xc3d2e1f0U;
    for (uint i = 0; i < 80U; ++i) {
        uint f,k;
        if (i < 20U) { f=(b&c)|(~b&d); k=0x5a827999U; }
        else if (i < 40U) { f=b^c^d; k=0x6ed9eba1U; }
        else if (i < 60U) { f=(b&c)|(b&d)|(c&d); k=0x8f1bbcdcU; }
        else { f=b^c^d; k=0xca62c1d6U; }
        const uint temp = rol32(a,5U) + f + e + k + w[i];
        e=d; d=c; c=rol32(b,30U); b=a; a=temp;
    }
    const uint digest[5] = {a+0x67452301U,b+0xefcdab89U,c+0x98badcfeU,d+0x10325476U,e+0xc3d2e1f0U};
    for (uint t = 0; t < target_count; ++t) {
        uint equal = 1U;
        for (uint j = 0; j < 20U; ++j)
            equal &= (((digest[j >> 2] >> (24U - ((j & 3U) * 8U))) & 255U) == (uint)targets[t * 20U + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}

__constant uint SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline void sha256_digest_one_block(__private const uchar *message, uint length, __private uint *digest) {
    uint w[64] = {0};
    for (uint i = 0; i < length; ++i) w[i >> 2] |= ((uint)message[i]) << (24U - ((i & 3U) * 8U));
    w[length >> 2] |= 0x80U << (24U - ((length & 3U) * 8U));
    w[15] = length * 8U;
    for (uint i = 16U; i < 64U; ++i) {
        const uint s0 = ror32(w[i-15],7U) ^ ror32(w[i-15],18U) ^ (w[i-15] >> 3U);
        const uint s1 = ror32(w[i-2],17U) ^ ror32(w[i-2],19U) ^ (w[i-2] >> 10U);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint a=0x6a09e667U,b=0xbb67ae85U,c=0x3c6ef372U,d=0xa54ff53aU;
    uint e=0x510e527fU,f=0x9b05688cU,g=0x1f83d9abU,h=0x5be0cd19U;
    for (uint i = 0; i < 64U; ++i) {
        const uint s1 = ror32(e,6U) ^ ror32(e,11U) ^ ror32(e,25U);
        const uint ch = (e & f) ^ (~e & g);
        const uint t1 = h + s1 + ch + SHA256_K[i] + w[i];
        const uint s0 = ror32(a,2U) ^ ror32(a,13U) ^ ror32(a,22U);
        const uint maj = (a & b) ^ (a & c) ^ (b & c);
        const uint t2 = s0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    digest[0]=a+0x6a09e667U; digest[1]=b+0xbb67ae85U; digest[2]=c+0x3c6ef372U; digest[3]=d+0xa54ff53aU;
    digest[4]=e+0x510e527fU; digest[5]=f+0x9b05688cU; digest[6]=g+0x1f83d9abU; digest[7]=h+0x5be0cd19U;
}

__kernel void scan_sha256(__global const uchar *candidates, __global const uint *lengths,
                          __global const uchar *targets, uint target_count,
                          volatile __global int *found, uint candidate_count) {
    const uint gid = (uint)get_global_id(0);
    if (gid >= candidate_count) return;
    const uint length = lengths[gid];
    if (length > 55U) return;
    const uint offset = gid * 56U;
    uchar message[56];
    for (uint i = 0; i < length; ++i) message[i] = candidates[offset + i];
    uint digest[8];
    sha256_digest_one_block(message, length, digest);
    for (uint t = 0; t < target_count; ++t) {
        uint equal = 1U;
        for (uint j = 0; j < 32U; ++j)
            equal &= (((digest[j >> 2] >> (24U - ((j & 3U) * 8U))) & 255U) == (uint)targets[t * 32U + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}

static inline void scan_sha256_salted_common(__global const uchar *candidates, __global const uint *lengths,
                                      __global const uchar *targets, uint target_count,
                                      __global const uchar *salts, __global const uint *salt_lengths,
                                      volatile __global int *found, uint candidate_count,
                                      uint prefix, uint gid) {
    if (gid >= candidate_count) return;
    const uint candidate_length = lengths[gid];
    const uint candidate_offset = gid * 56U;
    for (uint t = 0; t < target_count; ++t) {
        const uint salt_length = salt_lengths[t];
        const uint message_length = candidate_length + salt_length;
        if (message_length > 55U) continue;
        uchar message[56];
        const uint salt_offset = t * 56U;
        if (prefix) {
            for (uint i = 0; i < salt_length; ++i) message[i] = salts[salt_offset + i];
            for (uint i = 0; i < candidate_length; ++i) message[salt_length + i] = candidates[candidate_offset + i];
        } else {
            for (uint i = 0; i < candidate_length; ++i) message[i] = candidates[candidate_offset + i];
            for (uint i = 0; i < salt_length; ++i) message[candidate_length + i] = salts[salt_offset + i];
        }
        uint digest[8];
        sha256_digest_one_block(message, message_length, digest);
        uint equal = 1U;
        for (uint j = 0; j < 32U; ++j)
            equal &= (((digest[j >> 2] >> (24U - ((j & 3U) * 8U))) & 255U) == (uint)targets[t * 32U + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}

__kernel void scan_sha256_prefix(__global const uchar *candidates, __global const uint *lengths,
                                 __global const uchar *targets, uint target_count,
                                 __global const uchar *salts, __global const uint *salt_lengths,
                                 volatile __global int *found, uint candidate_count) {
    scan_sha256_salted_common(candidates, lengths, targets, target_count, salts, salt_lengths,
                              found, candidate_count, 1U, (uint)get_global_id(0));
}

__kernel void scan_sha256_suffix(__global const uchar *candidates, __global const uint *lengths,
                                 __global const uchar *targets, uint target_count,
                                 __global const uchar *salts, __global const uint *salt_lengths,
                                 volatile __global int *found, uint candidate_count) {
    scan_sha256_salted_common(candidates, lengths, targets, target_count, salts, salt_lengths,
                              found, candidate_count, 0U, (uint)get_global_id(0));
}

__constant ulong SHA512_K[80] = {
    0x428a2f98d728ae22UL,0x7137449123ef65cdUL,0xb5c0fbcfec4d3b2fUL,0xe9b5dba58189dbbcUL,
    0x3956c25bf348b538UL,0x59f111f1b605d019UL,0x923f82a4af194f9bUL,0xab1c5ed5da6d8118UL,
    0xd807aa98a3030242UL,0x12835b0145706fbeUL,0x243185be4ee4b28cUL,0x550c7dc3d5ffb4e2UL,
    0x72be5d74f27b896fUL,0x80deb1fe3b1696b1UL,0x9bdc06a725c71235UL,0xc19bf174cf692694UL,
    0xe49b69c19ef14ad2UL,0xefbe4786384f25e3UL,0x0fc19dc68b8cd5b5UL,0x240ca1cc77ac9c65UL,
    0x2de92c6f592b0275UL,0x4a7484aa6ea6e483UL,0x5cb0a9dcbd41fbd4UL,0x76f988da831153b5UL,
    0x983e5152ee66dfabUL,0xa831c66d2db43210UL,0xb00327c898fb213fUL,0xbf597fc7beef0ee4UL,
    0xc6e00bf33da88fc2UL,0xd5a79147930aa725UL,0x06ca6351e003826fUL,0x142929670a0e6e70UL,
    0x27b70a8546d22ffcUL,0x2e1b21385c26c926UL,0x4d2c6dfc5ac42aedUL,0x53380d139d95b3dfUL,
    0x650a73548baf63deUL,0x766a0abb3c77b2a8UL,0x81c2c92e47edaee6UL,0x92722c851482353bUL,
    0xa2bfe8a14cf10364UL,0xa81a664bbc423001UL,0xc24b8b70d0f89791UL,0xc76c51a30654be30UL,
    0xd192e819d6ef5218UL,0xd69906245565a910UL,0xf40e35855771202aUL,0x106aa07032bbd1b8UL,
    0x19a4c116b8d2d0c8UL,0x1e376c085141ab53UL,0x2748774cdf8eeb99UL,0x34b0bcb5e19b48a8UL,
    0x391c0cb3c5c95a63UL,0x4ed8aa4ae3418acbUL,0x5b9cca4f7763e373UL,0x682e6ff3d6b2b8a3UL,
    0x748f82ee5defb2fcUL,0x78a5636f43172f60UL,0x84c87814a1f0ab72UL,0x8cc702081a6439ecUL,
    0x90befffa23631e28UL,0xa4506cebde82bde9UL,0xbef9a3f7b2c67915UL,0xc67178f2e372532bUL,
    0xca273eceea26619cUL,0xd186b8c721c0c207UL,0xeada7dd6cde0eb1eUL,0xf57d4f7fee6ed178UL,
    0x06f067aa72176fbaUL,0x0a637dc5a2c898a6UL,0x113f9804bef90daeUL,0x1b710b35131c471bUL,
    0x28db77f523047d84UL,0x32caab7b40c72493UL,0x3c9ebe0a15c9bebcUL,0x431d67c49c100d4cUL,
    0x4cc5d4becb3e42b6UL,0x597f299cfc657e2aUL,0x5fcb6fab3ad6faecUL,0x6c44198c4a475817UL
};

static inline ulong ror64(ulong x, uint n) { return rotate(x, (ulong)(64U - n)); }

static inline void sha512_digest(__private const uchar *message, uint length, uint use_sha384,
                          __private ulong *digest) {
    ulong w[80] = {0};
    for (uint i = 0; i < length; ++i)
        w[i >> 3] |= ((ulong)message[i]) << (56U - ((i & 7U) * 8U));
    w[length >> 3] |= 0x80UL << (56U - ((length & 7U) * 8U));
    w[15] = ((ulong)length) * 8UL;
    for (uint i = 16U; i < 80U; ++i) {
        const ulong s0 = ror64(w[i-15],1U) ^ ror64(w[i-15],8U) ^ (w[i-15] >> 7U);
        const ulong s1 = ror64(w[i-2],19U) ^ ror64(w[i-2],61U) ^ (w[i-2] >> 6U);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    ulong a,b,c,d,e,f,g,h;
    if (use_sha384) {
        a=0xcbbb9d5dc1059ed8UL; b=0x629a292a367cd507UL; c=0x9159015a3070dd17UL; d=0x152fecd8f70e5939UL;
        e=0x67332667ffc00b31UL; f=0x8eb44a8768581511UL; g=0xdb0c2e0d64f98fa7UL; h=0x47b5481dbefa4fa4UL;
    } else {
        a=0x6a09e667f3bcc908UL; b=0xbb67ae8584caa73bUL; c=0x3c6ef372fe94f82bUL; d=0xa54ff53a5f1d36f1UL;
        e=0x510e527fade682d1UL; f=0x9b05688c2b3e6c1fUL; g=0x1f83d9abfb41bd6bUL; h=0x5be0cd19137e2179UL;
    }
    for (uint i = 0; i < 80U; ++i) {
        const ulong s1 = ror64(e,14U) ^ ror64(e,18U) ^ ror64(e,41U);
        const ulong ch = (e & f) ^ (~e & g);
        const ulong t1 = h + s1 + ch + SHA512_K[i] + w[i];
        const ulong s0 = ror64(a,28U) ^ ror64(a,34U) ^ ror64(a,39U);
        const ulong maj = (a & b) ^ (a & c) ^ (b & c);
        const ulong t2 = s0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    if (use_sha384) {
        digest[0]=a+0xcbbb9d5dc1059ed8UL; digest[1]=b+0x629a292a367cd507UL;
        digest[2]=c+0x9159015a3070dd17UL; digest[3]=d+0x152fecd8f70e5939UL;
        digest[4]=e+0x67332667ffc00b31UL; digest[5]=f+0x8eb44a8768581511UL;
    } else {
        digest[0]=a+0x6a09e667f3bcc908UL; digest[1]=b+0xbb67ae8584caa73bUL;
        digest[2]=c+0x3c6ef372fe94f82bUL; digest[3]=d+0xa54ff53a5f1d36f1UL;
        digest[4]=e+0x510e527fade682d1UL; digest[5]=f+0x9b05688c2b3e6c1fUL;
        digest[6]=g+0x1f83d9abfb41bd6bUL; digest[7]=h+0x5be0cd19137e2179UL;
    }
}

static inline void scan_sha512_common(__global const uchar *candidates, __global const uint *lengths,
                               __global const uchar *targets, uint target_count,
                               volatile __global int *found, uint candidate_count,
                               uint stride, uint digest_size, uint use_sha384, uint gid) {
    if (gid >= candidate_count) return;
    const uint length = lengths[gid];
    if (length > 111U) return;
    uchar message[112];
    const uint offset = gid * stride;
    for (uint i = 0; i < length; ++i) message[i] = candidates[offset + i];
    ulong digest[8] = {0};
    sha512_digest(message, length, use_sha384, digest);
    for (uint t = 0; t < target_count; ++t) {
        uint equal = 1U;
        for (uint j = 0; j < digest_size; ++j)
            equal &= (((digest[j >> 3] >> (56U - ((j & 7U) * 8U))) & 255UL) == (ulong)targets[t * digest_size + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}

__kernel void scan_sha384(__global const uchar *candidates, __global const uint *lengths,
                          __global const uchar *targets, uint target_count,
                          volatile __global int *found, uint candidate_count, uint stride) {
    const uint gid = (uint)get_global_id(0);
    scan_sha512_common(candidates, lengths, targets, target_count, found, candidate_count, stride, 48U, 1U, gid);
}

__kernel void scan_sha512(__global const uchar *candidates, __global const uint *lengths,
                          __global const uchar *targets, uint target_count,
                          volatile __global int *found, uint candidate_count, uint stride) {
    const uint gid = (uint)get_global_id(0);
    scan_sha512_common(candidates, lengths, targets, target_count, found, candidate_count, stride, 64U, 0U, gid);
}

static inline uint md4_f(uint x, uint y, uint z) { return (x & y) | (~x & z); }
static inline uint md4_g(uint x, uint y, uint z) { return (x & y) | (x & z) | (y & z); }
static inline uint md4_h(uint x, uint y, uint z) { return x ^ y ^ z; }

static inline void md4_compress(__private uint *state, __private const uint *x) {
    uint a=state[0], b=state[1], c=state[2], d=state[3];
    for (uint group = 0; group < 4U; ++group) {
        const uint base = group * 4U;
        a = rol32(a + md4_f(b,c,d) + x[base], 3U);
        d = rol32(d + md4_f(a,b,c) + x[base+1U], 7U);
        c = rol32(c + md4_f(d,a,b) + x[base+2U], 11U);
        b = rol32(b + md4_f(c,d,a) + x[base+3U], 19U);
    }
    for (uint group = 0; group < 4U; ++group) {
        a = rol32(a + md4_g(b,c,d) + x[group] + 0x5a827999U, 3U);
        d = rol32(d + md4_g(a,b,c) + x[group+4U] + 0x5a827999U, 5U);
        c = rol32(c + md4_g(d,a,b) + x[group+8U] + 0x5a827999U, 9U);
        b = rol32(b + md4_g(c,d,a) + x[group+12U] + 0x5a827999U, 13U);
    }
    const uint order[16] = {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15};
    for (uint group = 0; group < 4U; ++group) {
        const uint base = group * 4U;
        a = rol32(a + md4_h(b,c,d) + x[order[base]] + 0x6ed9eba1U, 3U);
        d = rol32(d + md4_h(a,b,c) + x[order[base+1U]] + 0x6ed9eba1U, 9U);
        c = rol32(c + md4_h(d,a,b) + x[order[base+2U]] + 0x6ed9eba1U, 11U);
        b = rol32(b + md4_h(c,d,a) + x[order[base+3U]] + 0x6ed9eba1U, 15U);
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

__kernel void scan_ntlm(__global const uchar *candidates, __global const uint *lengths,
                        __global const uchar *targets, uint target_count,
                        volatile __global int *found, uint candidate_count) {
    const uint gid = (uint)get_global_id(0);
    if (gid >= candidate_count) return;
    const uint length = lengths[gid];
    if (length > 55U) return;
    const uint input_offset = gid * 56U;
    uchar utf16[110];
    uint utf16_length = 0;
    for (uint i = 0; i < length;) {
        const uchar first = candidates[input_offset + i];
        uint codepoint = 0U;
        uint width = 0U;
        if (first < 0x80U) { codepoint = first; width = 1U; }
        else if ((first & 0xe0U) == 0xc0U) { codepoint = first & 0x1fU; width = 2U; }
        else if ((first & 0xf0U) == 0xe0U) { codepoint = first & 0x0fU; width = 3U; }
        else if ((first & 0xf8U) == 0xf0U) { codepoint = first & 0x07U; width = 4U; }
        else return;
        if (i + width > length) return;
        for (uint j = 1; j < width; ++j) {
            const uchar next = candidates[input_offset + i + j];
            if ((next & 0xc0U) != 0x80U) return;
            codepoint = (codepoint << 6U) | (next & 0x3fU);
        }
        if ((width == 2U && codepoint < 0x80U) || (width == 3U && codepoint < 0x800U) ||
            (width == 4U && codepoint < 0x10000U) || codepoint > 0x10ffffU ||
            (codepoint >= 0xd800U && codepoint <= 0xdfffU)) return;
        if (codepoint < 0x10000U) {
            if (utf16_length + 2U > 110U) return;
            utf16[utf16_length++] = (uchar)(codepoint & 255U);
            utf16[utf16_length++] = (uchar)(codepoint >> 8U);
        } else {
            if (utf16_length + 4U > 110U) return;
            const uint value = codepoint - 0x10000U;
            const uint high = 0xd800U + (value >> 10U);
            const uint low = 0xdc00U + (value & 0x3ffU);
            utf16[utf16_length++] = (uchar)(high & 255U); utf16[utf16_length++] = (uchar)(high >> 8U);
            utf16[utf16_length++] = (uchar)(low & 255U); utf16[utf16_length++] = (uchar)(low >> 8U);
        }
        i += width;
    }

    uint state[4] = {0x67452301U,0xefcdab89U,0x98badcfeU,0x10325476U};
    const uint block_count = (utf16_length + 9U + 63U) / 64U;
    for (uint block = 0; block < block_count; ++block) {
        uint words[16] = {0};
        for (uint byte = 0; byte < 64U; ++byte) {
            const uint absolute = block * 64U + byte;
            uchar value = 0;
            if (absolute < utf16_length) value = utf16[absolute];
            else if (absolute == utf16_length) value = 0x80U;
            words[byte >> 2U] |= ((uint)value) << ((byte & 3U) * 8U);
        }
        if (block + 1U == block_count) words[14] = utf16_length * 8U;
        md4_compress(state, words);
    }
    for (uint t = 0; t < target_count; ++t) {
        uint equal = 1U;
        for (uint j = 0; j < 16U; ++j)
            equal &= (((state[j >> 2U] >> ((j & 3U) * 8U)) & 255U) == (uint)targets[t * 16U + j]);
        if (equal) atomic_cmpxchg(found + t, -1, (int)gid);
    }
}
