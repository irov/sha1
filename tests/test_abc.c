#include "sha1.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char expected_abc[20] = {
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
    0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
    0x9c, 0xd0, 0xd8, 0x9d
};

static const unsigned char expected_empty[20] = {
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d,
    0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09
};

static int run_one(const char *label, const void *msg, size_t len, const unsigned char *expected)
{
    unsigned char digest[20];
    size_t i;

    sha1_buffer(msg, len, digest, sizeof(digest));

    if (memcmp(digest, expected, 20) != 0)
    {
        fprintf(stderr, "SHA-1(%s) mismatch:\n  got ", label);

        for (i = 0; i < 20; i++)
        {
            fprintf(stderr, "%02x", digest[i]);
        }

        fprintf(stderr, "\n  expected ");

        for (i = 0; i < 20; i++)
        {
            fprintf(stderr, "%02x", expected[i]);
        }

        fprintf(stderr, "\n");

        return 1;
    }

    printf("SHA-1(%s) OK\n", label);

    return 0;
}

int main(void)
{
    if (run_one("\"abc\"", "abc", 3, expected_abc) != 0)
    {
        return EXIT_FAILURE;
    }

    if (run_one("\"\"", "", 0, expected_empty) != 0)
    {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
