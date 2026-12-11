#include <openssl/evp.h>

void legacy_digest_example() {
    const EVP_MD* digest = EVP_md5();
}
