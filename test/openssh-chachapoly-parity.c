#include "includes.h"
#include <stdio.h>
#include <string.h>
#include "cipher.h"

static int
run(size_t aadlen)
{
	struct sshcipher_ctx *enc = NULL, *dec = NULL;
	const struct sshcipher *cipher = cipher_by_name("chacha20-poly1305@openssh.com");
	u_char key[64], packet[36], encrypted[52], plain[36];
	u_int packet_len;
	size_t i, total = aadlen + 32;
	int n, count = aadlen ? 3 : 1, ret = 1;

	for (i = 0; i < sizeof(key); i++)
		key[i] = i;
	for (i = 0; i < sizeof(packet); i++)
		packet[i] = i;
	if (cipher == NULL || cipher_init(&enc, cipher, key, sizeof(key), NULL, 0, CIPHER_ENCRYPT) != 0 ||
	    cipher_init(&dec, cipher, key, sizeof(key), NULL, 0, CIPHER_DECRYPT) != 0)
		goto out;
	for (n = 0; n < count; n++) {
		if (cipher_crypt(enc, n, encrypted, packet, 32, aadlen, 16) != 0 ||
		    (aadlen && (cipher_get_length(dec, &packet_len, n, encrypted, total) != 0 ||
		    packet_len != 0x00010203)) ||
		    cipher_crypt(dec, n, plain, encrypted, 32, aadlen, 16) != 0 ||
		    memcmp(packet, plain, total) != 0)
			goto out;
		printf("%zu %d ", aadlen, n);
		for (i = 0; i < total + 16; i++)
			printf("%02x", encrypted[i]);
		putchar('\n');
	}
	ret = 0;
out:
	cipher_free(enc);
	cipher_free(dec);
	return ret;
}

int
main(void)
{
	return run(0) || run(4);
}
