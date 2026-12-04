"""Classify observed algorithm parameters outside the scored BMC audit."""

import re

_TLS_GROUPS = {
    "mlkem1024": "CNSA 2.0 KEM parameter",
    "secp384r1mlkem1024": "Hybrid PQC with ML-KEM-1024",
    "x25519mlkem768": "Hybrid PQC",
    "secp256r1mlkem768": "Hybrid PQC",
    "mlkem768": "General PQC",
    "mlkem512": "General PQC",
    "x25519kyber768draft00": "Deprecated draft hybrid",
    **dict.fromkeys(("x25519", "x448", "secp256r1", "prime256v1", "p-256",
                    "secp384r1", "p-384", "secp521r1", "p-521", "ffdhe2048",
                    "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"), "Classical"),
}


def tls_group_classification(group: str) -> str:
    return _TLS_GROUPS.get(group.casefold(), "Unknown group" if group else "Group unavailable")


def leaf_algorithm_classification(algorithm: str, *, signature: bool = False) -> str:
    if algorithm == "ML-DSA-87":
        return "CNSA 2.0 signature parameter"
    if algorithm in {"ML-DSA-44", "ML-DSA-65"} or re.fullmatch(r"SLH-DSA-(SHA2|SHAKE)-(128|192|256)[sf]", algorithm):
        return "General PQC"
    if algorithm in {"LMS-HSS", "XMSS"}:
        return "Stateful PQC with use-case restrictions"
    if signature and algorithm in {
        "md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1", "dsa-with-sha1",
    }:
        return "Deprecated signature"
    return ""
