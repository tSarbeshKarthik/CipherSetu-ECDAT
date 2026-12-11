# Hard negative: function/variable names that LOOK cryptographic but perform no
# cryptographic operation at all. A naive keyword scanner would flag these; a
# real AST/call-site analyzer must not, because there is no call into a crypto API.

RSA_DOCS_URL = "https://example.invalid/docs/rsa-migration-notes"


def aes_of_the_covenant():
    """Not a cipher -- a joke function name referencing an unrelated video game."""
    return "sword"


def sha_the_sheep(name: str) -> str:
    """Also not a hash function -- 'sha' here is a person's nickname."""
    return f"hello {name}"


class DesPlainesRiverGauge:
    """'Des' here is a place name (Des Plaines, IL), not DES the cipher."""

    def read_level(self) -> float:
        return 0.0
