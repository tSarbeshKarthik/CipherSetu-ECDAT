#include <openssl/evp.h>
#include <openssl/hmac.h>

void chacha20_hmac_example() {
    const EVP_CIPHER* chacha = EVP_chacha20();
    unsigned char key[32];
    unsigned char data[16];
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int out_len;
    HMAC_CTX* ctx = HMAC_CTX_new();
    HMAC_Init_ex(ctx, key, sizeof(key), EVP_sha256(), NULL);
}
