"""Small shared helpers for the analysis modules."""

# Common two-label public suffixes used in India and elsewhere. A full Public
# Suffix List would be more complete; this keeps the project dependency-free.
TWO_LEVEL_SUFFIXES = {
    "co.in", "org.in", "gov.in", "ac.in", "nic.in", "net.in", "res.in", "edu.in",
    "co.uk", "org.uk", "ac.uk", "com.au", "co.nz", "com.sg",
}


def base_domain(domain: str) -> str:
    """'mail.sbi.co.in' -> 'sbi.co.in'; 'a.b.example.com' -> 'example.com'."""
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()
