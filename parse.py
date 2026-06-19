"""Parse file.csv and extract CERT_DOMAIN values for TLS 1.3 + X25519 rows.

Filters rows where:
  - TLS is "1.3"  (the column value is e.g. "TLS 1.3")
  - CURVE contains the "X25519" field (substring match, so both
    "X25519" and "X25519MLKEM768" qualify)

Writes the matching CERT_DOMAIN values to output.txt as a single
space-separated line.
"""

import csv
import os

DIR = os.path.dirname(os.path.abspath(__file__))
INPUT = os.path.join(DIR, "file.csv")
OUTPUT = os.path.join(DIR, "output.txt")


def is_domain(value):
    """Return True if value looks like a real domain name.

    Rejects entries such as "Lucky", "localhost",
    "CloudFlare Origin Certificate" (free text) and bare IP
    addresses like "104.225.158.54". Wildcard domains
    (e.g. "*.cdn.myqcloud.com") are accepted.
    """
    if not value or " " in value or "." not in value:
        return False
    tld = value.rsplit(".", 1)[-1]
    # A real TLD is alphabetic; a numeric last label means an IP address.
    return tld.isalpha()


def main():
    domains = []
    with open(INPUT, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            tls = (row.get("TLS") or "").strip()
            curve = (row.get("CURVE") or "").strip()
            domain = (row.get("CERT_DOMAIN") or "").strip()

            if tls.endswith("1.3") and "X25519" in curve and is_domain(domain):
                # Strip the leading wildcard, e.g. "*.blegass.com" -> "blegass.com"
                if domain.startswith("*."):
                    domain = domain[2:]
                domains.append(domain)

    with open(OUTPUT, "w", encoding="utf-8") as f:
        f.write(" ".join(domains))

    print(f"Wrote {len(domains)} domains to {OUTPUT}")


if __name__ == "__main__":
    main()
