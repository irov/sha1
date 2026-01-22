#include "sha1.h"

#include <string.h>

#define SHA1_BLK0(i) (block->l[i] = (sha1_rotl32(block->l[i],24)&0xFF00FF00) | (sha1_rotl32(block->l[i],8)&0x00FF00FF))
#define SHA1_BLK(i) (block->l[i&15] = sha1_rotl32(block->l[(i+13)&15]^block->l[(i+8)&15]^block->l[(i+2)&15]^block->l[i&15],1))

#define SHA1_R0(v,w,x,y,z,i) z+=((w&(x^y))^y)+SHA1_BLK0(i)+0x5A827999+sha1_rotl32(v,5);w=sha1_rotl32(w,30);
#define SHA1_R1(v,w,x,y,z,i) z+=((w&(x^y))^y)+SHA1_BLK(i)+0x5A827999+sha1_rotl32(v,5);w=sha1_rotl32(w,30);
#define SHA1_R2(v,w,x,y,z,i) z+=(w^x^y)+SHA1_BLK(i)+0x6ED9EBA1+sha1_rotl32(v,5);w=sha1_rotl32(w,30);
#define SHA1_R3(v,w,x,y,z,i) z+=(((w|x)&y)|(w&x))+SHA1_BLK(i)+0x8F1BBCDC+sha1_rotl32(v,5);w=sha1_rotl32(w,30);
#define SHA1_R4(v,w,x,y,z,i) z+=(w^x^y)+SHA1_BLK(i)+0xCA62C1D6+sha1_rotl32(v,5);w=sha1_rotl32(w,30);

#define SHA1_BUFF_COUNT 20

//////////////////////////////////////////////////////////////////////////
static uint32_t sha1_rotl32(uint32_t var, uint32_t hops)
{
    return (var << hops) | (var >> (32 - hops));
}
//////////////////////////////////////////////////////////////////////////
static void sha1_transform(const uint8_t * buffer, uint32_t state[5])
{
    typedef union
    {
        uint8_t c[64];
        uint32_t l[16];
    } CHAR64LONG16;

    CHAR64LONG16 blk = {0};
    for (size_t i = 0; i != 64; ++i)
    {
        blk.c[i] = buffer[i];
    }

    CHAR64LONG16* block = &blk;

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    SHA1_R0(a, b, c, d, e, 0); SHA1_R0(e, a, b, c, d, 1); SHA1_R0(d, e, a, b, c, 2); SHA1_R0(c, d, e, a, b, 3);
    SHA1_R0(b, c, d, e, a, 4); SHA1_R0(a, b, c, d, e, 5); SHA1_R0(e, a, b, c, d, 6); SHA1_R0(d, e, a, b, c, 7);
    SHA1_R0(c, d, e, a, b, 8); SHA1_R0(b, c, d, e, a, 9); SHA1_R0(a, b, c, d, e, 10); SHA1_R0(e, a, b, c, d, 11);
    SHA1_R0(d, e, a, b, c, 12); SHA1_R0(c, d, e, a, b, 13); SHA1_R0(b, c, d, e, a, 14); SHA1_R0(a, b, c, d, e, 15);
    SHA1_R1(e, a, b, c, d, 16); SHA1_R1(d, e, a, b, c, 17); SHA1_R1(c, d, e, a, b, 18); SHA1_R1(b, c, d, e, a, 19);
    SHA1_R2(a, b, c, d, e, 20); SHA1_R2(e, a, b, c, d, 21); SHA1_R2(d, e, a, b, c, 22); SHA1_R2(c, d, e, a, b, 23);
    SHA1_R2(b, c, d, e, a, 24); SHA1_R2(a, b, c, d, e, 25); SHA1_R2(e, a, b, c, d, 26); SHA1_R2(d, e, a, b, c, 27);
    SHA1_R2(c, d, e, a, b, 28); SHA1_R2(b, c, d, e, a, 29); SHA1_R2(a, b, c, d, e, 30); SHA1_R2(e, a, b, c, d, 31);
    SHA1_R2(d, e, a, b, c, 32); SHA1_R2(c, d, e, a, b, 33); SHA1_R2(b, c, d, e, a, 34); SHA1_R2(a, b, c, d, e, 35);
    SHA1_R2(e, a, b, c, d, 36); SHA1_R2(d, e, a, b, c, 37); SHA1_R2(c, d, e, a, b, 38); SHA1_R2(b, c, d, e, a, 39);
    SHA1_R3(a, b, c, d, e, 40); SHA1_R3(e, a, b, c, d, 41); SHA1_R3(d, e, a, b, c, 42); SHA1_R3(c, d, e, a, b, 43);
    SHA1_R3(b, c, d, e, a, 44); SHA1_R3(a, b, c, d, e, 45); SHA1_R3(e, a, b, c, d, 46); SHA1_R3(d, e, a, b, c, 47);
    SHA1_R3(c, d, e, a, b, 48); SHA1_R3(b, c, d, e, a, 49); SHA1_R3(a, b, c, d, e, 50); SHA1_R3(e, a, b, c, d, 51);
    SHA1_R3(d, e, a, b, c, 52); SHA1_R3(c, d, e, a, b, 53); SHA1_R3(b, c, d, e, a, 54); SHA1_R3(a, b, c, d, e, 55);
    SHA1_R3(e, a, b, c, d, 56); SHA1_R3(d, e, a, b, c, 57); SHA1_R3(c, d, e, a, b, 58); SHA1_R3(b, c, d, e, a, 59);
    SHA1_R4(a, b, c, d, e, 60); SHA1_R4(e, a, b, c, d, 61); SHA1_R4(d, e, a, b, c, 62); SHA1_R4(c, d, e, a, b, 63);
    SHA1_R4(b, c, d, e, a, 64); SHA1_R4(a, b, c, d, e, 65); SHA1_R4(e, a, b, c, d, 66); SHA1_R4(d, e, a, b, c, 67);
    SHA1_R4(c, d, e, a, b, 68); SHA1_R4(b, c, d, e, a, 69); SHA1_R4(a, b, c, d, e, 70); SHA1_R4(e, a, b, c, d, 71);
    SHA1_R4(d, e, a, b, c, 72); SHA1_R4(c, d, e, a, b, 73); SHA1_R4(b, c, d, e, a, 74); SHA1_R4(a, b, c, d, e, 75);
    SHA1_R4(e, a, b, c, d, 76); SHA1_R4(d, e, a, b, c, 77); SHA1_R4(c, d, e, a, b, 78); SHA1_R4(b, c, d, e, a, 79);

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}
//////////////////////////////////////////////////////////////////////////
static void sha1_update(uint8_t buffer[64], uint32_t state[5], uint32_t count[2], const uint8_t* data, size_t len)
{
    uint32_t j = (count[0] >> 3) & 63;

    uint32_t bits_low = (uint32_t)(len << 3);
    uint32_t bits_high = (uint32_t)(len >> 29);

    count[0] += bits_low;

    if (count[0] < bits_low)
    {
        count[1]++;
    }

    count[1] += bits_high;

    size_t i;

    if ((j + len) > 63)
    {
        i = 64 - j;

        memcpy(buffer + j, data, i * sizeof(uint8_t));

        sha1_transform(buffer, state);

        for (; i + 63 < len; i += 64)
        {
            sha1_transform(data + i, state);
        }

        j = 0;
    }
    else
    {
        i = 0;
    }

    memcpy(buffer + j, &data[i], (len - i) * sizeof(uint8_t));
}
//////////////////////////////////////////////////////////////////////////
void sha1_buffer(const void* _buffer, size_t _size, uint8_t* const _sha1, size_t _digestSize)
{
    uint8_t buffer[64];
    uint32_t state[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    uint32_t count[2] = { 0, 0 };

    (void)memset(buffer, 0, sizeof(buffer));

    sha1_update(buffer, state, count, (const uint8_t*)_buffer, _size);
    
    uint8_t finalcount[8];

    finalcount[0] = (uint8_t)((count[1] >> 24) & 255u);
    finalcount[1] = (uint8_t)((count[1] >> 16) & 255u);
    finalcount[2] = (uint8_t)((count[1] >> 8) & 255u);
    finalcount[3] = (uint8_t)((count[1] >> 0) & 255u);
    finalcount[4] = (uint8_t)((count[0] >> 24) & 255u);
    finalcount[5] = (uint8_t)((count[0] >> 16) & 255u);
    finalcount[6] = (uint8_t)((count[0] >> 8) & 255u);
    finalcount[7] = (uint8_t)((count[0] >> 0) & 255u);

    uint8_t pad[] = { 0x80 };
    sha1_update(buffer, state, count, pad, 1);

    while ((count[0] & 504) != 448)
    {
        uint8_t zero[] = { 0x00 };
        sha1_update(buffer, state, count, zero, 1);
    }

    sha1_update(buffer, state, count, finalcount, 8);

    for (size_t i = 0; i != _digestSize; i++)
    {
        _sha1[i] = (uint8_t)((state[(i >> 2) % 5] >> ((3 - (i & 3)) * 8)) & 255);
    }
}
//////////////////////////////////////////////////////////////////////////
