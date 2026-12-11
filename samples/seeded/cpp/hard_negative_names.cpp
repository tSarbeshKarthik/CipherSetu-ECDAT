// Hard negative: comment and dead code that mentions cryptography but never calls
// into a crypto API. A real analyzer must not flag these as findings.
//
// TODO: consider AES-256-GCM for the payload cache someday.

#if 0
// This block references SHA-256 and RSA but is compiled out entirely.
int disabled_example() {
    return 0;
}
#endif

int ordinary_function(int x) {
    return x * 2;
}
