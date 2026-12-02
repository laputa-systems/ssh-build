#include "includes.h"
#include <stdint.h>
#include <string.h>
#include "cipher-chachapoly.h"
#include "graviola_ssh_ffi.h"
#include "misc.h"
#include "sshbuf.h"
#include "ssherr.h"

#ifdef WITH_OPENSSL
#error "Graviola OpenSSH adapter requires --without-openssl"
#endif

struct chachapoly_ctx {
	graviola_ssh_chacha *cipher;
};

struct chachapoly_ctx *
chachapoly_new(const u_char *key, u_int keylen)
{
	struct chachapoly_ctx *ctx;

	if (keylen != 64 || (ctx = calloc(1, sizeof(*ctx))) == NULL)
		return NULL;
	if ((ctx->cipher = graviola_ssh_chacha_new(key)) == NULL) {
		free(ctx);
		return NULL;
	}
	return ctx;
}

void
chachapoly_free(struct chachapoly_ctx *ctx)
{
	if (ctx == NULL)
		return;
	graviola_ssh_chacha_free(ctx->cipher);
	freezero(ctx, sizeof(*ctx));
}

int
chachapoly_crypt(struct chachapoly_ctx *ctx, u_int seqnr, u_char *dest,
    const u_char *src, u_int len, u_int aadlen, u_int authlen, int do_encrypt)
{
	u_char *scratch;
	size_t total = (size_t)len + aadlen;
	int ok;

	if (authlen != 16 || (aadlen != 0 && aadlen != 4) ||
	    (aadlen == 0 && seqnr != 0) || total < len)
		return SSH_ERR_INVALID_ARGUMENT;
	if (do_encrypt) {
		memmove(dest, src, total);
		ok = graviola_ssh_chacha_seal(ctx->cipher, seqnr, aadlen,
		    dest, total, dest + total);
		return ok ? 0 : SSH_ERR_INTERNAL_ERROR;
	}
	if ((scratch = malloc(total ? total : 1)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	memcpy(scratch, src, total);
	ok = graviola_ssh_chacha_open(ctx->cipher, seqnr, aadlen,
	    scratch, total, src + total);
	if (ok)
		memmove(dest, scratch, total);
	freezero(scratch, total ? total : 1);
	return ok ? 0 : SSH_ERR_MAC_INVALID;
}

int
chachapoly_get_length(struct chachapoly_ctx *ctx, u_int *plenp, u_int seqnr,
    const u_char *cp, u_int len)
{
	u_char decoded[4];

	if (len < sizeof(decoded))
		return SSH_ERR_MESSAGE_INCOMPLETE;
	if (!graviola_ssh_chacha_length(ctx->cipher, seqnr, cp, decoded))
		return SSH_ERR_INTERNAL_ERROR;
	*plenp = PEEK_U32(decoded);
	return 0;
}
