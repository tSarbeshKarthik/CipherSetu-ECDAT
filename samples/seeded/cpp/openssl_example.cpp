#include <openssl/evp.h>

void crypto_example() {
    const EVP_CIPHER* cipher = EVP_aes_256_gcm();
    const EVP_MD* digest = EVP_sha256();
}
