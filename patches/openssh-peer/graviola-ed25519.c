#include "includes.h"
#include <stdint.h>
#include <string.h>
#include "crypto_api.h"
#include "graviola_ssh_ffi.h"

int
crypto_sign_ed25519_keypair(unsigned char *pk, unsigned char *sk)
{
	arc4random_buf(sk, 32);
	if (!graviola_ssh_ed25519_public(sk, pk)) {
		explicit_bzero(sk, 64);
		explicit_bzero(pk, 32);
		return -1;
	}
	memcpy(sk + 32, pk, 32);
	return 0;
}

int
crypto_sign_ed25519(unsigned char *sm, unsigned long long *smlen,
    const unsigned char *m, unsigned long long mlen, const unsigned char *sk)
{
	*smlen = 0;
	if (mlen > SIZE_MAX - 64)
		return -1;
	memmove(sm + 64, m, (size_t)mlen);
	if (!graviola_ssh_ed25519_sign(sk, sm + 64, (size_t)mlen, sm))
		return -1;
	*smlen = mlen + 64;
	return 0;
}

int
crypto_sign_ed25519_open(unsigned char *m, unsigned long long *mlen,
    const unsigned char *sm, unsigned long long smlen, const unsigned char *pk)
{
	*mlen = (unsigned long long)-1;
	if (smlen > SIZE_MAX)
		return -1;
	if (smlen < 64 || !graviola_ssh_ed25519_verify(pk, sm, sm + 64, (size_t)smlen - 64)) {
		memset(m, 0, (size_t)smlen);
		return -1;
	}
	memmove(m, sm + 64, (size_t)smlen - 64);
	memset(m + smlen - 64, 0, 64);
	*mlen = smlen - 64;
	return 0;
}
