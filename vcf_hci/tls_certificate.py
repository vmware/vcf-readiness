"""Extract algorithm identifiers from a bounded DER leaf certificate.

This observer does not validate a certificate, key, signature or chain. It only
decodes the envelope and the fields needed for passive TLS inventory.
"""

from typing import Optional, TypedDict

_MAX_CERT_BYTES = 1024 * 1024
_MAX_OID_BYTES = 128
_MAX_OID_ARC_BYTES = 10
_SEQUENCE = 0x30
_INTEGER = 0x02
_BIT_STRING = 0x03
_OID = 0x06

_RSA = "1.2.840.113549.1.1.1"
_RSA_PSS = "1.2.840.113549.1.1.10"
_EC = "1.2.840.10045.2.1"
_PQC_SIGNATURES = {
    # RFCs 9881, 9909 and 9802.
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "1.2.840.113549.1.9.16.3.17": "LMS-HSS",
}
_EDWARDS_SIGNATURES = {"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"}
_SUBJECT_KEYS = {
    **_PQC_SIGNATURES,
    **_EDWARDS_SIGNATURES,
    _RSA: "RSA",
    _RSA_PSS: "RSA",
    _EC: "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
}
_CERT_SIGNATURES = {
    **_PQC_SIGNATURES,
    **_EDWARDS_SIGNATURES,
    _RSA_PSS: "RSASSA-PSS",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
}
_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.10": "secp256k1",
    "1.3.132.0.33": "P-224",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1",
    "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
}


class AlgorithmObservation(TypedDict):
    algorithm_oid: str
    algorithm: Optional[str]
    parameters_oid: Optional[str]
    reason: Optional[str]


class SubjectKeyObservation(AlgorithmObservation):
    curve: Optional[str]
    rsa_bits: Optional[int]


class LeafCertificateObservation(TypedDict):
    parse_status: str
    subject_key: Optional[SubjectKeyObservation]
    signature: Optional[AlgorithmObservation]


class _MalformedDER(ValueError):
    pass


class _Reader:
    """Read single-octet-tag DER fields from a known parent boundary."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def peek(self) -> Optional[int]:
        if self.offset < len(self.data):
            return self.data[self.offset]
        return None

    def read(self, expected: Optional[int] = None) -> bytes:
        start = self.offset
        if start + 2 > len(self.data):
            raise _MalformedDER("Truncated field header")
        tag = self.data[start]
        if tag == 0 or tag & 0x1F == 0x1F or (expected is not None and tag != expected):
            raise _MalformedDER("Unexpected field tag")
        length = self.data[start + 1]
        start += 2
        if length >= 0x80:
            count = length - 0x80
            if not 1 <= count <= 3 or start + count > len(self.data) or self.data[start] == 0:
                raise _MalformedDER("Invalid long-form length")
            length = int.from_bytes(self.data[start : start + count], "big")
            if length < 128:
                raise _MalformedDER("Nonminimal long-form length")
            start += count
        end = start + length
        if end > len(self.data):
            raise _MalformedDER("Field overruns its parent")
        self.offset = end
        return self.data[start:end]

    def finish(self) -> None:
        if self.offset != len(self.data):
            raise _MalformedDER("Unexpected trailing fields")


def _oid(value: bytes) -> str:
    if not 1 <= len(value) <= _MAX_OID_BYTES:
        raise _MalformedDER("Unsupported OID length")
    arcs = []
    arc = width = 0
    for byte in value:
        if (width == 0 and byte == 0x80) or width == _MAX_OID_ARC_BYTES:
            raise _MalformedDER("Invalid or unsupported OID component")
        arc = (arc << 7) | (byte & 0x7F)
        width += 1
        if byte < 0x80:
            arcs.append(arc)
            arc = width = 0
    if width:
        raise _MalformedDER("Incomplete OID component")
    first = min(arcs[0] // 40, 2)
    arcs[:1] = [first, arcs[0] - 40 * first]
    return ".".join(map(str, arcs))


def _algorithm(data: bytes, names: dict[str, str]) -> AlgorithmObservation:
    reader = _Reader(data)
    oid = _oid(reader.read(_OID))
    param_tag = reader.peek()
    param_oid = None
    if param_tag is not None:
        value = reader.read()
        if param_tag == _OID:
            param_oid = _oid(value)
        elif param_tag == 0x05 and value:
            raise _MalformedDER("Invalid NULL parameter")
    reader.finish()
    name = names.get(oid)
    return {
        "algorithm_oid": oid,
        "algorithm": name,
        "parameters_oid": param_oid,
        "reason": None if name is not None else "unrecognized_algorithm",
    }


def _integer(value: bytes) -> bytes:
    if not value or (len(value) > 1 and (
        (value[0] == 0 and value[1] < 0x80) or (value[0] == 0xFF and value[1] >= 0x80)
    )):
        raise _MalformedDER("Invalid INTEGER encoding")
    return value


def _positive_integer(value: bytes) -> bytes:
    value = _integer(value)
    if value == b"\x00" or value[0] >= 0x80:
        raise _MalformedDER("Expected positive INTEGER")
    return value[1:] if value[0] == 0 else value


def _bit_string(value: bytes) -> bytes:
    if len(value) < 2 or value[0] > 7 or value[-1] & ((1 << value[0]) - 1):
        raise _MalformedDER("Invalid BIT STRING encoding")
    return value


def _rsa_bits(key: bytes) -> int:
    if key[0] != 0:
        raise _MalformedDER("RSA key is not octet-aligned")
    key_wrapper = _Reader(key[1:])
    rsa_key = _Reader(key_wrapper.read(_SEQUENCE))
    key_wrapper.finish()
    modulus = _positive_integer(rsa_key.read(_INTEGER))
    _positive_integer(rsa_key.read(_INTEGER))  # exponent
    rsa_key.finish()
    return (len(modulus) - 1) * 8 + modulus[0].bit_length()


def _subject_key(spki: bytes) -> SubjectKeyObservation:
    fields = _Reader(spki)
    algorithm = _algorithm(fields.read(_SEQUENCE), _SUBJECT_KEYS)
    key = _bit_string(fields.read(_BIT_STRING))
    fields.finish()
    oid = algorithm["algorithm_oid"]
    param_oid = algorithm["parameters_oid"]
    return {
        **algorithm,
        "curve": _CURVES.get(param_oid) if oid == _EC and param_oid is not None else None,
        "rsa_bits": _rsa_bits(key) if oid in (_RSA, _RSA_PSS) else None,
    }


def _inspect(der: bytes) -> LeafCertificateObservation:
    if not 1 <= len(der) <= _MAX_CERT_BYTES:
        raise _MalformedDER("Unsupported certificate size")
    envelope = _Reader(der)
    certificate = _Reader(envelope.read(_SEQUENCE))
    envelope.finish()
    tbs = _Reader(certificate.read(_SEQUENCE))
    outer_algorithm = certificate.read(_SEQUENCE)
    _bit_string(certificate.read(_BIT_STRING))
    certificate.finish()

    if tbs.peek() == 0xA0:
        version = _Reader(tbs.read(0xA0))
        if version.read(_INTEGER) not in (b"\x01", b"\x02"):
            raise _MalformedDER("Unexpected explicit certificate version")
        version.finish()
    _integer(tbs.read(_INTEGER))  # serial number
    if tbs.read(_SEQUENCE) != outer_algorithm:
        raise _MalformedDER("Certificate signature identifiers differ")
    tbs.read(_SEQUENCE)  # issuer name
    tbs.read(_SEQUENCE)  # validity
    tbs.read(_SEQUENCE)  # subject name
    subject_key = _subject_key(tbs.read(_SEQUENCE))
    for tag in (0x81, 0x82, 0xA3):  # issuer and subject IDs, extensions
        if tbs.peek() == tag:
            tbs.read(tag)
    tbs.finish()
    return {
        "parse_status": "parsed",
        "subject_key": subject_key,
        "signature": _algorithm(outer_algorithm, _CERT_SIGNATURES),
    }


def inspect_leaf_certificate(der: bytes) -> LeafCertificateObservation:
    """Report leaf algorithm facts without retaining any certificate bytes."""
    try:
        return _inspect(der)
    except _MalformedDER:
        return {"parse_status": "parse_error", "subject_key": None, "signature": None}
