// Hard negative: comments and identifiers that look cryptographic but never call
// into a crypto API. A real analyzer must not flag these.

class DesPlainesUtilities {
    // "Des" is short for "Des Plaines" (a place name), not the DES cipher.
    String cityName() {
        return "Des Plaines";
    }

    // Talking ABOUT RSA in a comment (e.g. "migrate away from RSA-2048") must not
    // itself produce a finding without an actual call site.
    void describeMigrationPlan() {
        System.out.println("Planned: migrate away from RSA-2048 next quarter.");
    }
}
