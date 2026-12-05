#include "includes.h"
#include <stdio.h>
#include <string.h>
#include "cipher.h"

static void
print_bytes(const char *name, size_t aadlen, const char *case_name,
    const u_char *data, size_t len)
{
	size_t i;
	printf("%s %zu %s ", name, aadlen, case_name);
	for (i = 0; i < len; i++)
		printf("%02x", data[i]);
	putchar('\n');
}

static int
run(const char *name, size_t keylen, size_t aadlen)
{
	struct sshcipher_ctx *enc = NULL, *dec = NULL, *restored = NULL;
	const struct sshcipher *cipher = cipher_by_name(name);
	u_char key[32], iv[12], exported[12], packet[36], encrypted[52], plain[36];
	size_t i, packetlen = aadlen + 32;
	int n, ret = 1;

	for (i = 0; i < sizeof(key); i++)
		key[i] = i;
	for (i = 0; i < sizeof(iv); i++)
		iv[i] = i + 32;
	for (i = 0; i < sizeof(packet); i++)
		packet[i] = i;
	if (cipher == NULL || cipher_init(&enc, cipher, key, keylen, iv, sizeof(iv), CIPHER_ENCRYPT) != 0 ||
	    cipher_init(&dec, cipher, key, keylen, iv, sizeof(iv), CIPHER_DECRYPT) != 0 ||
	    cipher_init(&restored, cipher, key, keylen, iv, sizeof(iv), CIPHER_ENCRYPT) != 0)
		goto out;
	for (n = 0; n < 3; n++) {
		if (cipher_crypt(enc, n, encrypted, packet, 32, aadlen, 16) != 0 ||
		    cipher_crypt(dec, n, plain, encrypted, 32, aadlen, 16) != 0 ||
		    memcmp(packet, plain, packetlen) != 0)
			goto out;
		print_bytes(name, aadlen, "packet", encrypted, packetlen + 16);
	}
	if (cipher_get_keyiv(enc, exported, sizeof(exported)) != 0 ||
	    cipher_set_keyiv(restored, exported, sizeof(exported)) != 0)
		goto out;
	print_bytes(name, aadlen, "export", exported, sizeof(exported));
	if (cipher_crypt(restored, 3, encrypted, packet, 32, aadlen, 16) != 0 ||
	    cipher_crypt(dec, 3, plain, encrypted, 32, aadlen, 16) != 0 ||
	    memcmp(packet, plain, packetlen) != 0)
		goto out;
	print_bytes(name, aadlen, "restored", encrypted, packetlen + 16);
	if (cipher_crypt(enc, 4, encrypted, packet, 32, aadlen, 16) != 0 ||
	    cipher_crypt(dec, 4, plain, encrypted, 32, aadlen, 16) != 0 ||
	    memcmp(packet, plain, packetlen) != 0)
		goto out;
	print_bytes(name, aadlen, "continued", encrypted, packetlen + 16);
	ret = 0;
out:
	cipher_free(enc);
	cipher_free(dec);
	cipher_free(restored);
	return ret;
}

int
main(void)
{
	return run("aes128-gcm@openssh.com", 16, 0) ||
	    run("aes128-gcm@openssh.com", 16, 4) ||
	    run("aes256-gcm@openssh.com", 32, 0) ||
	    run("aes256-gcm@openssh.com", 32, 4);
}
