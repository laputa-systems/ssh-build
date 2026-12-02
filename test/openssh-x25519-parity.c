#include "includes.h"
#include <stdio.h>
#include <string.h>
#include "sshbuf.h"
#include "kex.h"

static int
emit(const u_char key[32], const u_char peer[32], int raw)
{
	struct sshbuf *out = sshbuf_new();
	const u_char *p;
	size_t i;
	int ret = 1;

	if (out == NULL || kexc25519_shared_key_ext(key, peer, out, raw) != 0)
		goto out;
	p = sshbuf_ptr(out);
	printf("%d ", raw);
	for (i = 0; i < sshbuf_len(out); i++)
		printf("%02x", p[i]);
	putchar('\n');
	ret = 0;
out:
	sshbuf_free(out);
	return ret;
}

static int
pairwise(void)
{
	u_char a[32], a_pub[32], b[32], b_pub[32];
	struct sshbuf *ab = sshbuf_new(), *ba = sshbuf_new();
	int result = 1;

	if (ab == NULL || ba == NULL)
		goto out;
	kexc25519_keygen(a, a_pub);
	kexc25519_keygen(b, b_pub);
	if (kexc25519_shared_key_ext(a, b_pub, ab, 1) != 0 ||
	    kexc25519_shared_key_ext(b, a_pub, ba, 1) != 0 ||
	    sshbuf_len(ab) != 32 || sshbuf_len(ba) != 32 ||
	    memcmp(sshbuf_ptr(ab), sshbuf_ptr(ba), 32) != 0)
		goto out;
	puts("pairwise ok");
	result = 0;
out:
	explicit_bzero(a, sizeof(a));
	explicit_bzero(b, sizeof(b));
	sshbuf_free(ab);
	sshbuf_free(ba);
	return result;
}

int
main(void)
{
	const u_char key[32] = {
		0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d,
		0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e, 0xdd,
		0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18,
		0x50, 0x6a, 0x22, 0x44, 0xba, 0x44, 0x9a, 0xc4
	};
	const u_char peer[32] = {
		0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb,
		0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f, 0x7c,
		0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b,
		0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab, 0x1c, 0x4c
	};
	return emit(key, peer, 1) || emit(key, peer, 0) || pairwise();
}
