/*
 * Xoodyak AEAD with the standard NIST LWC API (same API as Ascon and Schwaemm),
 * built on the XKCP Cyclist interface. Replaces xoodyak_wrapper.c for the benchmark.
 *
 * Differences from xoodyak_wrapper.c:
 *   - associated data is supported (Absorb(AD) after Absorb(nonce)), as in the
 *     Xoodyak NIST submission, so the output can match the official KAT vectors
 *   - tag check is constant-time
 *   - plaintext is wiped on authentication failure
 *
 * Put this file in AV-SECUREBENCH/Xoodyak/ (outside the vendored XKCP tree).
 */
#include <stddef.h>
#include <string.h>
#include "Xoodyak.h"

#define KEYBYTES   16
#define NPUBBYTES  16
#define TAGBYTES   16

int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen,
                        const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *nsec, const unsigned char *npub,
                        const unsigned char *k)
{
    Xoodyak_Instance instance;
    (void)nsec;
    Xoodyak_Initialize(&instance, k, KEYBYTES, NULL, 0, NULL, 0);
    Xoodyak_Absorb(&instance, npub, NPUBBYTES);
    Xoodyak_Absorb(&instance, ad, (size_t)adlen);
    Xoodyak_Encrypt(&instance, m, c, (size_t)mlen);
    Xoodyak_Squeeze(&instance, c + mlen, TAGBYTES);
    *clen = mlen + TAGBYTES;
    return 0;
}

int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen,
                        unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad,
                        unsigned long long adlen, const unsigned char *npub,
                        const unsigned char *k)
{
    Xoodyak_Instance instance;
    unsigned char tag[TAGBYTES];
    unsigned char diff = 0;
    size_t i, ptlen;
    (void)nsec;
    if (clen < TAGBYTES) return -1;
    ptlen = (size_t)(clen - TAGBYTES);
    Xoodyak_Initialize(&instance, k, KEYBYTES, NULL, 0, NULL, 0);
    Xoodyak_Absorb(&instance, npub, NPUBBYTES);
    Xoodyak_Absorb(&instance, ad, (size_t)adlen);
    Xoodyak_Decrypt(&instance, c, m, ptlen);
    Xoodyak_Squeeze(&instance, tag, TAGBYTES);
    for (i = 0; i < TAGBYTES; i++) diff |= (unsigned char)(tag[i] ^ c[ptlen + i]);
    if (diff != 0) {
        memset(m, 0, ptlen);
        return -1;
    }
    *mlen = ptlen;
    return 0;
}
