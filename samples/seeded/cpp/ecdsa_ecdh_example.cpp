#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>

void ecdsa_ecdh_example() {
    EC_KEY* key = EC_KEY_generate_key();
    unsigned char digest[32];
    unsigned char signature[128];
    unsigned int sig_len;
    ECDSA_sign(0, digest, sizeof(digest), signature, &sig_len, key);
    unsigned char shared_secret[32];
    ECDH_compute_key(shared_secret, sizeof(shared_secret), NULL, key, NULL);
}
