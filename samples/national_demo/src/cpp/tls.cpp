#include <openssl/evp.h>
void crypto() {
  const EVP_CIPHER* c = EVP_aes_256_gcm();
  const EVP_MD* d = EVP_sha256();
  int x = EVP_PKEY_RSA;
}
