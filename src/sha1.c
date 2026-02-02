#include "sha1.h"

#define SHA1_ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define SHA1_BLK0(i) (block->l[i] = (SHA1_ROTL32(block->l[i],24)&0xFF00FF00) | (SHA1_ROTL32(block->l[i],8)&0x00FF00FF))
#define SHA1_BLK(i) (block->l[i&15] = SHA1_ROTL32(block->l[(i+13)&15]^block->l[(i+8)&15]^block->l[(i+2)&15]^block->l[i&15],1))

#define SHA1_R0(v,w,x,y,z,i) z+=((w&(x^y))^y)+SHA1_BLK0(i)+0x5A827999+SHA1_ROTL32(v,5);w=SHA1_ROTL32(w,30);
#define SHA1_R1(v,w,x,y,z,i) z+=((w&(x^y))^y)+SHA1_BLK(i)+0x5A827999+SHA1_ROTL32(v,5);w=SHA1_ROTL32(w,30);
#define SHA1_R2(v,w,x,y,z,i) z+=(w^x^y)+SHA1_BLK(i)+0x6ED9EBA1+SHA1_ROTL32(v,5);w=SHA1_ROTL32(w,30);
#define SHA1_R3(v,w,x,y,z,i) z+=(((w|x)&y)|(w&x))+SHA1_BLK(i)+0x8F1BBCDC+SHA1_ROTL32(v,5);w=SHA1_ROTL32(w,30);
#define SHA1_R4(v,w,x,y,z,i) z+=(w^x^y)+SHA1_BLK(i)+0xCA62C1D6+SHA1_ROTL32(v,5);w=SHA1_ROTL32(w,30);

#define SHA1_BUFF_COUNT 20

//////////////////////////////////////////////////////////////////////////
static inline void sha1_copy_u8( uint8_t * _dst, const uint8_t * _src, size_t _size )
{
    for( size_t k = 0; k != _size; ++k )
    {
        _dst[k] = _src[k];
    }
}
//////////////////////////////////////////////////////////////////////////
static void sha1_transform( const uint8_t * _buffer, uint32_t _state[5] )
{
    typedef union
    {
        uint8_t c[64];
        uint32_t l[16];
    } CHAR64LONG16;

    CHAR64LONG16 blk = {0};
    for( size_t i = 0; i != 64; ++i )
    {
        blk.c[i] = _buffer[i];
    }

    CHAR64LONG16 * block = &blk;

    uint32_t a = _state[0];
    uint32_t b = _state[1];
    uint32_t c = _state[2];
    uint32_t d = _state[3];
    uint32_t e = _state[4];

    SHA1_R0( a, b, c, d, e, 0 ); SHA1_R0( e, a, b, c, d, 1 ); SHA1_R0( d, e, a, b, c, 2 ); SHA1_R0( c, d, e, a, b, 3 );
    SHA1_R0( b, c, d, e, a, 4 ); SHA1_R0( a, b, c, d, e, 5 ); SHA1_R0( e, a, b, c, d, 6 ); SHA1_R0( d, e, a, b, c, 7 );
    SHA1_R0( c, d, e, a, b, 8 ); SHA1_R0( b, c, d, e, a, 9 ); SHA1_R0( a, b, c, d, e, 10 ); SHA1_R0( e, a, b, c, d, 11 );
    SHA1_R0( d, e, a, b, c, 12 ); SHA1_R0( c, d, e, a, b, 13 ); SHA1_R0( b, c, d, e, a, 14 ); SHA1_R0( a, b, c, d, e, 15 );
    SHA1_R1( e, a, b, c, d, 16 ); SHA1_R1( d, e, a, b, c, 17 ); SHA1_R1( c, d, e, a, b, 18 ); SHA1_R1( b, c, d, e, a, 19 );
    SHA1_R2( a, b, c, d, e, 20 ); SHA1_R2( e, a, b, c, d, 21 ); SHA1_R2( d, e, a, b, c, 22 ); SHA1_R2( c, d, e, a, b, 23 );
    SHA1_R2( b, c, d, e, a, 24 ); SHA1_R2( a, b, c, d, e, 25 ); SHA1_R2( e, a, b, c, d, 26 ); SHA1_R2( d, e, a, b, c, 27 );
    SHA1_R2( c, d, e, a, b, 28 ); SHA1_R2( b, c, d, e, a, 29 ); SHA1_R2( a, b, c, d, e, 30 ); SHA1_R2( e, a, b, c, d, 31 );
    SHA1_R2( d, e, a, b, c, 32 ); SHA1_R2( c, d, e, a, b, 33 ); SHA1_R2( b, c, d, e, a, 34 ); SHA1_R2( a, b, c, d, e, 35 );
    SHA1_R2( e, a, b, c, d, 36 ); SHA1_R2( d, e, a, b, c, 37 ); SHA1_R2( c, d, e, a, b, 38 ); SHA1_R2( b, c, d, e, a, 39 );
    SHA1_R3( a, b, c, d, e, 40 ); SHA1_R3( e, a, b, c, d, 41 ); SHA1_R3( d, e, a, b, c, 42 ); SHA1_R3( c, d, e, a, b, 43 );
    SHA1_R3( b, c, d, e, a, 44 ); SHA1_R3( a, b, c, d, e, 45 ); SHA1_R3( e, a, b, c, d, 46 ); SHA1_R3( d, e, a, b, c, 47 );
    SHA1_R3( c, d, e, a, b, 48 ); SHA1_R3( b, c, d, e, a, 49 ); SHA1_R3( a, b, c, d, e, 50 ); SHA1_R3( e, a, b, c, d, 51 );
    SHA1_R3( d, e, a, b, c, 52 ); SHA1_R3( c, d, e, a, b, 53 ); SHA1_R3( b, c, d, e, a, 54 ); SHA1_R3( a, b, c, d, e, 55 );
    SHA1_R3( e, a, b, c, d, 56 ); SHA1_R3( d, e, a, b, c, 57 ); SHA1_R3( c, d, e, a, b, 58 ); SHA1_R3( b, c, d, e, a, 59 );
    SHA1_R4( a, b, c, d, e, 60 ); SHA1_R4( e, a, b, c, d, 61 ); SHA1_R4( d, e, a, b, c, 62 ); SHA1_R4( c, d, e, a, b, 63 );
    SHA1_R4( b, c, d, e, a, 64 ); SHA1_R4( a, b, c, d, e, 65 ); SHA1_R4( e, a, b, c, d, 66 ); SHA1_R4( d, e, a, b, c, 67 );
    SHA1_R4( c, d, e, a, b, 68 ); SHA1_R4( b, c, d, e, a, 69 ); SHA1_R4( a, b, c, d, e, 70 ); SHA1_R4( e, a, b, c, d, 71 );
    SHA1_R4( d, e, a, b, c, 72 ); SHA1_R4( c, d, e, a, b, 73 ); SHA1_R4( b, c, d, e, a, 74 ); SHA1_R4( a, b, c, d, e, 75 );
    SHA1_R4( e, a, b, c, d, 76 ); SHA1_R4( d, e, a, b, c, 77 ); SHA1_R4( c, d, e, a, b, 78 ); SHA1_R4( b, c, d, e, a, 79 );

    _state[0] += a;
    _state[1] += b;
    _state[2] += c;
    _state[3] += d;
    _state[4] += e;
}
//////////////////////////////////////////////////////////////////////////
static void sha1_update( uint8_t _buffer[64], uint32_t _state[5], size_t _count[2], const uint8_t * _data, size_t _size )
{
    size_t j = (_count[0] >> 3) & 63;

    size_t bits_low = _size << 3;
    size_t bits_high = _size >> 29;

    _count[0] += bits_low;

    if( _count[0] < bits_low )
    {
        _count[1]++;
    }

    _count[1] += bits_high;

    if( j + _size <= 63 )
    {
        sha1_copy_u8( _buffer + j, _data, _size );

        return;
    }

    size_t i = 64 - j;

    sha1_copy_u8( _buffer + j, _data, i );

    sha1_transform( _buffer, _state );

    for( ; i + 63 < _size; i += 64 )
    {
        sha1_transform( _data + i, _state );
    }

    sha1_copy_u8( _buffer, &_data[i], (_size - i) );
}
//////////////////////////////////////////////////////////////////////////
void sha1_data( const void * _data, size_t _size, uint8_t * const _sha1, size_t _sha1size )
{
    uint8_t buffer[64] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    uint32_t state[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    size_t count[2] = {0, 0};

    sha1_update( buffer, state, count, (const uint8_t *)_data, _size );

    uint8_t finalcount[8];

    finalcount[0] = (uint8_t)((count[1] >> 24) & 0xFF);
    finalcount[1] = (uint8_t)((count[1] >> 16) & 0xFF);
    finalcount[2] = (uint8_t)((count[1] >> 8) & 0xFF);
    finalcount[3] = (uint8_t)((count[1] >> 0) & 0xFF);
    finalcount[4] = (uint8_t)((count[0] >> 24) & 0xFF);
    finalcount[5] = (uint8_t)((count[0] >> 16) & 0xFF);
    finalcount[6] = (uint8_t)((count[0] >> 8) & 0xFF);
    finalcount[7] = (uint8_t)((count[0] >> 0) & 0xFF);

    uint8_t pad[] = {0x80};
    sha1_update( buffer, state, count, pad, 1 );

    size_t j = (count[0] >> 3) & 63u;
    size_t padZeros = (j <= 56) ? (56 - j) : (64 + 56 - j);

    if( padZeros != 0 )
    {
        const uint8_t zeros[64] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };

        sha1_update( buffer, state, count, zeros, padZeros );
    }

    sha1_update( buffer, state, count, finalcount, 8 );

    for( size_t i = 0; i != _sha1size; i++ )
    {
        _sha1[i] = (uint8_t)((state[(i >> 2) % 5] >> ((3 - (i & 3)) * 8)) & 0xFF);
    }
}
//////////////////////////////////////////////////////////////////////////
