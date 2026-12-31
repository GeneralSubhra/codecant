"""An inventory of the cryptography in a repository: what the code uses, and the certificates and keys that are files.

A line that contains the marker openaunt:ignore has its asset, but is not reported as a finding. How many findings that leaves out of a file is in `skipped`.
"""

import ast
import os
import re
import stat
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace

from ..gitdiff import git, in_place, long_path, real_path
from ..tools import _relative, _relative_only
from .complexity import JS_FILES, LOOK_BACK, UNBALANCED, ParserProcess, _is_word, _JsScanner
from .docstrings import VENDORED, Budget, first_of_each_rule, in_parser, limited, python_tree, source_texts
from .sast import IGNORE, IGNORED, MAX_STEPS, NEWLINE, TEST_FILE, Rule, _elements, _is_constant, _Js, _keyword, _last_name, _must_be_unpredictable, _Names, _plain, _snippet, add_findings, suppressed
from .sbom import MAX_TEXT, bom, shown

# ponytail: one call at a time, and only what it says as a literal. An algorithm, a key size or a mode that comes from a
# variable is not followed. The upgrade path is a dedicated analyser with data flow.

UNKNOWN = "unknown"
RATINGS = ("fix-now", "plan-migration", "not-assessed", "no-issue")
# How much of one assigned value is searched for a call, which keeps the scan linear.
MAX_NODES = 2000
# A larger number is not a key size or an iteration count.
MAX_NUMBER = 10**12
MAX_EXPONENT = 40
# Of a repository.
MAX_ASSETS = 20_000
MIN_ITERATIONS = 100_000
# Bits of a key, or of the curve for EC.
MIN_BITS = {"RSA": 2048, "DH": 2048, "EC": 224, "ECDSA": 224, "ECDH": 224}


@dataclass(frozen=True, slots=True)
class Use:
    kind: str
    algorithm: str
    library: str
    line: int
    mode: str | None = None
    bits: int | None = None
    curve: str | None = None
    # Of a key derivation function.
    hash: str | None = None
    iterations: int | None = None
    # Of a protocol.
    version: str | None = None
    # More for the detail.
    note: str | None = None
    # A key of VERDICTS, when it is not for _verdict to choose.
    verdict: str | None = None
    # Of the line, how many bytes are the end of a string that starts on a line above, such as a key.
    in_string: int = 0


# Algorithms

# By the name in lower case without separators.
ALGORITHMS = {
    **{name.lower().replace("-", ""): name for name in ("MD2", "MD4", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512")},
    **{name.lower(): name for name in ("SHAKE128", "SHAKE256", "BLAKE2b", "BLAKE2s", "AES", "DES", "3DES", "RC2", "RC4", "Blowfish", "RSA", "DSA", "DH", "EC", "ECDSA", "ECDH")},
    **{name.lower(): name for name in ("Ed25519", "Ed448", "X25519", "X448", "HMAC", "PBKDF2", "HKDF", "scrypt", "bcrypt", "Argon2")},
    "sha": "SHA-1", "sha512224": "SHA-512/224", "sha512256": "SHA-512/256", "blake2b512": "BLAKE2b", "blake2s256": "BLAKE2s",
    "tripledes": "3DES", "des3": "3DES", "desede": "3DES", "desede3": "3DES", "arc2": "RC2", "arc4": "RC4", "bf": "Blowfish",
    "aes128": "AES", "aes192": "AES", "aes256": "AES", "chacha20poly1305": "ChaCha20-Poly1305",
    "rsasha1": "RSA-SHA1", "rsamd5": "RSA-MD5", "rsapss": "RSA", "rsaoaep": "RSA", "rsassapkcs1v15": "RSA", "argon2id": "Argon2", "argon2i": "Argon2", "argon2d": "Argon2",
}  # fmt: skip
SEPARATORS = re.compile(r"[-_/. ]")
# Text from the code gets into the results only as the name of an algorithm, a mode or a curve. A key in the place of one
# has letters and digits too, so other names have to consist of these words and of short numbers.
NAME = re.compile(r"[A-Za-z0-9 ._/+-]{1,40}")
NAME_PARTS = re.compile(r"[a-z]+|[0-9]+")
NAME_WORDS = frozenset(
    """md sha shake blake b s ripemd rmd whirlpool tiger sm keccak k kmac cshake turboshake tuplehash ascon gost streebog md5sha skein hash xof
    aes des ede ede3 rc arc arcfour bf blowfish twofish cast idea seed aria camellia salsa xsalsa chacha xchacha serpent skipjack tea xtea tripledes poly
    rsa dsa rsassa pkcs oaep pss dh ec ecc ecdh ecdsa ed eddsa x ml kem slh dilithium kyber falcon sphincs elgamal ecies siphash hmac cmac gmac mac umac
    id with encryption and v cbc ecb ctr cfb ofb gcm ccm ocb siv eax xts wrap kw kwp pad cts stream
    pbkdf hkdf scrypt bcrypt argon i d crypt apr phpass salted ldap django unix lmhash nthash ntlm bsd sun htdigest scram plaintext""".split()
)
MODES = frozenset("GCM CCM EAX OCB SIV GCM-SIV CBC ECB CTR CFB CFB1 CFB8 CFB128 OFB OFB8 XTS KW KWP WRAP CTS OPENPGP".split())
CURVE = re.compile(r"(?:NIST[ -]?)?[PBK]-?[0-9]{3}|(?:secp|sect)[0-9]{3}[kr][12]|prime[0-9]{3}v[1-3]|brainpoolP?[0-9]{3}[rt]1|(?:curve|ed|x)(?:25519|448)|sm2", re.IGNORECASE)

# By algorithm, a key of VERDICTS or the check that chooses one.
STRENGTHS = {
    **dict.fromkeys(["MD2", "MD4", "MD5", "SHA-1", "RSA-SHA1", "RSA-MD5"], "weak-hash"),
    **dict.fromkeys(["DES", "3DES", "RC2", "RC4", "Blowfish"], "broken-cipher"),
    **dict.fromkeys(["RSA", "DH", "EC", "ECDSA", "ECDH", "Ed25519", "Ed448", "X25519", "X448"], "quantum"),
    **dict.fromkeys(["SHA-224", "SHA-512/224"], "short-hash"),
    **dict.fromkeys(["SHA-256", "SHA-384", "SHA-512", "SHA-512/256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256", "BLAKE2b", "BLAKE2s"], "sound"),
    **dict.fromkeys(["ChaCha20-Poly1305", "HKDF", "scrypt", "bcrypt", "Argon2"], "sound"),
    "DSA": "dsa",
    "AES": "mode",
    "PBKDF2": "iterations",
    "TLS": "version",
    "SSL": "old-protocol",
    "HMAC": "unknown-hash",
    "CSPRNG": "secure-random",
    "Mersenne Twister": "predictable",
}
# Broken so far that an HMAC or a key derivation function should not be made of them either.
WORST_HASHES = {"MD2", "MD4", "MD5", "RSA-MD5"}
CIPHER_MODES = {
    **dict.fromkeys(["GCM", "CCM", "EAX", "OCB", "SIV", "GCM-SIV", "CBC with HMAC"], "sound"),
    "CBC": "cbc",
    None: "no-mode",
}
TLS_VERSIONS = {"1.0": "old-protocol", "1.1": "old-protocol", "1.2": "sound-protocol", "1.3": "sound-protocol", None: "no-version"}

# The rating, the reason for it, and the rule that reports it.
VERDICTS = {
    "weak-hash": ("fix-now", "{algorithm} is broken, because different inputs with the same hash can be made.", "OC-CRYPTO-001"),
    "worst-hash": ("fix-now", "{algorithm} is used here with a hash function that is broken.", "OC-CRYPTO-001"),
    "broken-cipher": ("fix-now", "{algorithm} is a cipher that can be broken or is no longer allowed.", "OC-CRYPTO-002"),
    "ecb": ("fix-now", "The ECB mode shows which blocks of the text are equal.", "OC-CRYPTO-003"),
    "small-key": ("fix-now", "This {algorithm} key is too small to resist an attack today.", "OC-CRYPTO-004"),
    "dsa": ("fix-now", "DSA is no longer allowed for new signatures.", "OC-CRYPTO-005"),
    "old-protocol": ("fix-now", "SSL and TLS before version 1.2 have known attacks and are no longer allowed.", "OC-CRYPTO-006"),
    "few-iterations": ("fix-now", "{iterations} iterations of PBKDF2 are too few to slow down guessing, and at least 100,000 are expected.", "OC-CRYPTO-007"),
    "no-iv": ("fix-now", "This function takes no initialisation vector and derives a weak key from the password.", "OC-CRYPTO-008"),
    "private-key": ("fix-now", "A private key is stored in the repository, where everyone with access to it or its history can read it.", "OC-CRYPTO-009"),
    "predictable": ("not-assessed", "The random module is no cryptography, and the code scanner reports where its values have to be hard to guess.", None),
    "quantum": ("plan-migration", "{algorithm} is sound today, but a large quantum computer could break it.", None),
    "short-hash": ("plan-migration", "{algorithm} is being phased out in favour of longer hashes.", None),
    "old-hash": ("plan-migration", "The known attacks on this hash do not break this use of it, but it is being phased out.", None),
    "cbc": ("plan-migration", "The CBC mode does not detect changes to the encrypted text, and this call shows no MAC that does.", None),
    "sound": ("no-issue", "{algorithm} has no known practical weakness when it is used this way.", None),
    "sound-protocol": ("no-issue", "TLS {version} has no known practical weakness.", None),
    "secure-random": ("no-issue", "The value comes from the secure random generator of the operating system.", None),
    "not-for-security": ("no-issue", "The call says that security does not depend on this hash.", None),
    "not-literal": ("not-assessed", "The algorithm is not written as a literal in this call.", None),
    "not-known": ("not-assessed", "OpenAunt has no rating for this algorithm.", None),
    "no-mode": ("not-assessed", "The mode of this cipher is not visible in this call.", None),
    "other-mode": ("not-assessed", "OpenAunt has no rating for this mode, which may not detect changes to the encrypted text.", None),
    "no-iterations": ("not-assessed", "The number of iterations is not written as a literal in this call.", None),
    "no-version": ("not-assessed", "The versions that this setting allows depend on the installed library.", None),
    "unknown-hash": ("not-assessed", "The hash function of this HMAC is not visible in this call.", None),
    "file": ("not-assessed", "The algorithm is inside the file, of which only the first lines are read.", None),
    "container": ("not-assessed", "This kind of file can hold private keys, but its first lines do not say so.", None),
}

RULES = {
    "OC-CRYPTO-001": Rule("minor", "CWE-328", "Broken hash function", "Use SHA-256, a password hash such as Argon2 for passwords, or say that security does not depend on it, in Python with usedforsecurity=False."),
    "OC-CRYPTO-002": Rule("major", "CWE-327", "Broken cipher", "Use AES in GCM mode or ChaCha20-Poly1305."),
    "OC-CRYPTO-003": Rule("major", "CWE-327", "Cipher in ECB mode", "Use the GCM mode with a new nonce for each message."),
    "OC-CRYPTO-004": Rule("major", "CWE-326", "Key that is too small", "Use at least 2048 bits for RSA and DH, or a curve of 256 bits."),
    "OC-CRYPTO-005": Rule("major", "CWE-327", "Signature algorithm that is no longer allowed", "Use Ed25519 or ECDSA."),
    "OC-CRYPTO-006": Rule("major", "CWE-327", "Old protocol version", "Allow TLS 1.2 and later only."),
    "OC-CRYPTO-007": Rule("minor", "CWE-916", "Too few iterations", "Use 600,000 iterations with SHA-256, or Argon2."),
    "OC-CRYPTO-008": Rule("major", "CWE-327", "Cipher without an initialisation vector", "Use createCipheriv with AES in GCM mode and a new random vector for each message."),
    "OC-CRYPTO-009": Rule("major", "CWE-321", "Private key in the repository", "Replace the key, keep the new one in a secret store, and remove this one from the repository."),
}


def _canonical(name: str | None) -> str:
    """The usual name of an algorithm, or `name` itself when it is not in the table but can only be such a name."""
    if not name or not NAME.fullmatch(name):
        return UNKNOWN
    parts = NAME_PARTS.findall(name.lower())
    is_name = any(part.isalpha() for part in parts) and all(part in NAME_WORDS if part.isalpha() else len(part) <= 4 for part in parts)
    return ALGORITHMS.get(SEPARATORS.sub("", name.lower())) or (name if is_name else UNKNOWN)


def _known_mode(name: str | None) -> str | None:
    return name.upper() if name and name.upper() in MODES else None


def _known_curve(name: str | None) -> str | None:
    return name if name and CURVE.fullmatch(name) else None


def _hmac(hash_name: str | None) -> str:
    return "HMAC" if hash_name in (None, UNKNOWN) else f"HMAC-{hash_name}"


def _verdict(use: Use) -> str:
    """The key in VERDICTS."""
    if use.verdict:
        return use.verdict
    is_hmac = use.algorithm.startswith("HMAC-")
    if (use.algorithm.removeprefix("HMAC-") if is_hmac else use.kind == "kdf" and use.hash) in WORST_HASHES:
        return "worst-hash"
    strength = STRENGTHS.get(use.algorithm.removeprefix("HMAC-"), "not-literal" if use.algorithm == UNKNOWN else "not-known")
    if use.mode == "ECB" and strength != "broken-cipher":
        return "ecb"
    if strength == "weak-hash" and is_hmac:
        return "old-hash"
    if strength == "quantum":
        size = re.search(r"\d{3,}", use.curve or "")
        bits = int(size[0]) if size else use.bits
        return "small-key" if bits is not None and bits < MIN_BITS.get(use.algorithm, 0) else "quantum"
    if strength == "mode":
        return CIPHER_MODES.get(use.mode, "other-mode")
    if strength == "iterations":
        return "no-iterations" if use.iterations is None else "few-iterations" if use.iterations < MIN_ITERATIONS else "sound"
    return TLS_VERSIONS.get(use.version, "no-version") if strength == "version" else strength


def _detail(use: Use) -> str | None:
    bits = None if use.bits is None else f"{use.bits}-bit key"
    iterations = None if use.iterations is None else f"{use.iterations} iterations"
    return shown(", ".join(part for part in (use.mode, bits, use.curve, use.hash, iterations, use.version, use.note) if part and part != UNKNOWN), MAX_TEXT) or None


# Python

HASHLIB = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s"}
# The kind, algorithm and mode of calls whose arguments do not matter. For the names, see _call_name.
FIXED_CALLS = {
    "hashlib.scrypt": ("kdf", "scrypt", None),
    "hazmat.scrypt.Scrypt": ("kdf", "scrypt", None),
    "Crypto.Protocol.KDF.scrypt": ("kdf", "scrypt", None),
    **dict.fromkeys(["hazmat.hkdf.HKDF", "hazmat.hkdf.HKDFExpand", "Crypto.Protocol.KDF.HKDF"], ("kdf", "HKDF", None)),
    **dict.fromkeys(["hazmat.argon2.Argon2id", "hazmat.argon2.Argon2i", "hazmat.argon2.Argon2d"], ("kdf", "Argon2", None)),
    **dict.fromkeys([f"argon2.{name}" for name in ("PasswordHasher", "hash_password", "hash_password_raw", "low_level.hash_secret", "low_level.hash_secret_raw")], ("kdf", "Argon2", None)),
    **dict.fromkeys(["bcrypt.hashpw", "bcrypt.checkpw", "bcrypt.gensalt", "bcrypt.kdf", "Crypto.Protocol.KDF.bcrypt"], ("kdf", "bcrypt", None)),
    **{f"hazmat.aead.{name}{method}": ("cipher", "AES", mode) for name, mode in (("AESGCM", "GCM"), ("AESCCM", "CCM"), ("AESOCB3", "OCB"), ("AESSIV", "SIV"), ("AESGCMSIV", "GCM-SIV")) for method in ("", ".generate_key")},
    **dict.fromkeys(["hazmat.aead.ChaCha20Poly1305", "hazmat.aead.ChaCha20Poly1305.generate_key"], ("cipher", "ChaCha20-Poly1305", None)),
    **{
        f"hazmat.{name.lower()}.{name}{side}Key.{method}": ("key", name, None)
        for name in ("Ed25519", "Ed448", "X25519", "X448")
        for side in ("Private", "Public")
        for method in ("generate", "from_private_bytes", "from_public_bytes")
    },
    **dict.fromkeys([f"secrets.{name}" for name in ("token_bytes", "token_hex", "token_urlsafe", "choice", "randbelow", "randbits", "SystemRandom")], ("random", "CSPRNG", None)),
    "os.urandom": ("random", "CSPRNG", None),
    "hazmat.ec.ECDH": ("key-exchange", "ECDH", None),
    "hazmat.ec.ECDSA": ("signature", "ECDSA", None),
}
# The algorithm of calls that make a key, and where their key size is.
KEY_CALLS = {
    "hazmat.rsa.generate_private_key": ("RSA", 1, "key_size"),
    "hazmat.dsa.generate_private_key": ("DSA", 0, "key_size"),
    "hazmat.dsa.generate_parameters": ("DSA", 0, "key_size"),
    "hazmat.dh.generate_parameters": ("DH", 1, "key_size"),
    "Crypto.PublicKey.RSA.generate": ("RSA", 0, "bits"),
    "Crypto.PublicKey.DSA.generate": ("DSA", 0, "bits"),
}
CURVE_CALLS = {"hazmat.ec.generate_private_key": (0, "curve"), "Crypto.PublicKey.ECC.generate": (0, "curve")}
PARAMIKO_KEYS = {"RSAKey": "RSA", "DSSKey": "DSA", "ECDSAKey": "ECDSA", "Ed25519Key": "Ed25519"}
# The position and name of the hash argument.
PBKDF2_CALLS = {"hashlib.pbkdf2_hmac": (0, "hash_name"), "hazmat.pbkdf2.PBKDF2HMAC": (0, "algorithm"), "Crypto.Protocol.KDF.PBKDF2": (5, "hmac_hash_module")}
HMAC_CALLS = {"hmac.new": (2, "digestmod"), "hmac.digest": (2, "digest"), "hazmat.hmac.HMAC": (1, "algorithm"), "Crypto.Hash.HMAC.new": (2, "digestmod")}
# In these the known attacks on an old hash do not apply. One-time passwords are an HMAC.
OLD_HASH_CALLS = {"hazmat.padding.MGF1": (0, "algorithm"), "hazmat.padding.OAEP": (1, "algorithm"), "hazmat.totp.TOTP": (2, "algorithm"), "hazmat.hotp.HOTP": (2, "algorithm")}
NAMED_HASHES = {"hashlib.new": (0, "name"), "hashlib.file_digest": (1, "digest")}
CIPHER_CALLS = {"hazmat.ciphers.Cipher", "hazmat.base.Cipher"}
PYCRYPTO_CIPHERS = {"AES": "AES", "DES": "DES", "DES3": "3DES", "ARC2": "RC2", "ARC4": "RC4", "Blowfish": "Blowfish", "ChaCha20_Poly1305": "ChaCha20-Poly1305", "PKCS1_OAEP": "RSA", "PKCS1_v1_5": "RSA"}
# Names of cryptography.hazmat.primitives.hashes that are not a hash function.
NOT_HASHES = {"Hash", "HashContext", "HashAlgorithm", "ExtendableOutputFunction", "XOFHash"}
HASH_MODULES = ("hashlib.", "hazmat.hashes.", "Crypto.Hash.")
# In the arguments of these a hash is a type, and nothing is computed with it.
TYPE_CHECKS = {"builtins.isinstance", "builtins.issubclass", "builtins.hasattr"}
METHODS = {"generate", "generate_key", "from_private_bytes", "from_public_bytes"}
RANDOM_CALLS = {f"random.{name}" for name in ("random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "uniform", "randbytes")}

PYTHON_PROTOCOLS = {
    f"ssl.{prefix}{name}": protocol
    for prefix, names in {
        "PROTOCOL_": {"SSLv2": ("SSL", "2.0"), "SSLv23": ("TLS", None), "TLS": ("TLS", None), "TLS_CLIENT": ("TLS", None), "TLS_SERVER": ("TLS", None)},
        "TLSVersion.": {"TLSv1_3": ("TLS", "1.3"), "MINIMUM_SUPPORTED": ("TLS", None)},
    }.items()
    for name, protocol in {**names, "SSLv3": ("SSL", "3.0"), "TLSv1": ("TLS", "1.0"), "TLSv1_1": ("TLS", "1.1"), "TLSv1_2": ("TLS", "1.2")}.items()
}
# The names of JSON Web Algorithms. "none" is no cryptography.
JWT_ALGORITHMS = {
    **{f"HS{bits}": ("mac", f"HMAC-SHA-{bits}") for bits in (256, 384, 512)},
    **{f"{family}{bits}": ("signature", "RSA") for family in ("RS", "PS") for bits in (256, 384, 512)},
    **{name: ("signature", "ECDSA") for name in ("ES256", "ES384", "ES512", "ES256K")},
    "EdDSA": ("signature", "Ed25519"),
}
PASSLIB = {
    "bcrypt": "bcrypt", "bcrypt_sha256": "bcrypt", "argon2": "Argon2", "scrypt": "scrypt", "md5_crypt": "MD5", "apr_md5_crypt": "MD5", "sha1_crypt": "SHA-1", "des_crypt": "DES",
    **dict.fromkeys(["pbkdf2_sha1", "pbkdf2_sha256", "pbkdf2_sha512"], "PBKDF2"),
}  # fmt: skip


def _call_name(name: str) -> str:
    """A full name in the short form that the tables have: without the packages of cryptography.hazmat, which vary."""
    if name.startswith("cryptography.hazmat."):
        parts = name.split(".")
        return ".".join(["hazmat", *parts[-3 if parts[-1] in METHODS else -2 :]])
    return "Crypto." + name.removeprefix("Cryptodome.") if name.startswith("Cryptodome.") else name


def _argument(call: ast.Call, index: int, name: str) -> ast.expr | None:
    return call.args[index] if len(call.args) > index else _keyword(call, name)


def _text(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _number(node: ast.AST | None, depth: int = 5) -> int | None:
    """The value of a number, also when it is written as in `100 * 1000`, `10**5` or `1e5`."""
    value = None
    if isinstance(node, ast.Constant) and (type(node.value) is int or (type(node.value) is float and node.value.is_integer())):
        value = int(node.value)
    elif depth and isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Pow)):
        value = _product(_number(node.left, depth - 1), _number(node.right, depth - 1), isinstance(node.op, ast.Pow))
    return value if value is not None and value < MAX_NUMBER else None


def _product(left: int | None, right: int | None, is_power: bool) -> int | None:
    if left is None or right is None or (is_power and right > MAX_EXPONENT):
        return None
    return left**right if is_power else left * right


def _jwt_use(name: str | None, library: str, line: int) -> Iterator[Use]:
    if name is None:
        yield Use("signature", UNKNOWN, library, line)
    elif name.lower() != "none":
        kind, algorithm = JWT_ALGORITHMS.get(name, ("signature", _canonical(name)))
        yield Use(kind, algorithm, library, line, note=name if name in JWT_ALGORITHMS else None)


def _passlib_use(name: str, library: str, line: int) -> Use:
    return Use("kdf", PASSLIB.get(name) or _canonical(name), library, line, note=name if name in PASSLIB else None)


class _Python:
    """The uses of cryptography in the syntax tree of a module."""

    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.names = _Names(tree)
        self.budget = Budget()
        # Where strings of more than one line end, by line.
        self.string_ends: dict[int, int] = {}
        # Calls that are an argument of another use, and those of a hash in OLD_HASH_CALLS.
        self.part_of_other: set[ast.AST] = set()
        self.old_allowed: set[ast.AST] = set()

    def uses(self) -> Iterator[Use]:
        compared: set[ast.AST] = set()
        # Breadth first, so that a call comes before those in its arguments.
        for node in self.budget.walk(self.tree):
            if isinstance(node, ast.Call):
                full = self.names.dotted(node.func)
                if full and node not in self.part_of_other:
                    yield from self._call(node, _call_name(full), shown(full, MAX_TEXT), node.func.end_lineno)
                if full not in TYPE_CHECKS:
                    yield from self._passed(node)
            elif isinstance(node, ast.Compare):
                # Also those in `v in (a, b)`.
                compared.update(part for value in [node.left, *node.comparators] for part in [value, *_elements(value)])
            elif isinstance(node, ast.Constant) and node.end_lineno > node.lineno:
                self.string_ends[node.end_lineno] = max(node.end_col_offset, self.string_ends.get(node.end_lineno, 0))
            elif isinstance(node, ast.MatchValue):
                compared.add(node.value)
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) and node not in compared:
                yield from self._name(node)
            elif isinstance(node, ast.Assign):
                yield from self._assignment(node.targets, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                yield from self._assignment([node.target], node.value)

    def _hash(self, node: ast.AST | None) -> str:
        """The hash function that an argument names: a string, a function, a module or an object."""
        text = _text(node)
        if text is not None:
            return _canonical(text)
        if isinstance(node, ast.Call):
            self.part_of_other.add(node)
            node = node.func
        elif node:
            self.part_of_other.add(node)
        name = _call_name(self.names.dotted(node))
        return _canonical(name.removesuffix(".new").rpartition(".")[2]) if name.startswith(HASH_MODULES) else UNKNOWN

    def _passed(self, call: ast.Call) -> Iterator[Use]:
        """The hash functions that are arguments themselves, as in `f(digestmod=hashlib.md5)`, and not already part of another use."""
        for argument in [*call.args, *(keyword.value for keyword in call.keywords)]:
            if not isinstance(argument, (ast.Name, ast.Attribute)) or argument in self.part_of_other:
                continue
            full = self.names.dotted(argument)
            first, _, last = _call_name(full).rpartition(".")
            algorithm = _canonical(last)
            if _is_hash(first, last) or (first == "Crypto.Hash" and algorithm.startswith(("MD", "SHA", "BLAKE"))):
                yield self._hash_use(call, algorithm, shown(full, MAX_TEXT), argument.end_lineno)

    def _call(self, call: ast.Call, name: str, library: str, line: int) -> Iterator[Use]:
        first, _, last = name.rpartition(".")
        if name in FIXED_CALLS:
            kind, algorithm, mode = FIXED_CALLS[name]
            rounds = _number(_argument(call, 0, "rounds")) if name == "bcrypt.gensalt" else None
            bits = _number(_argument(call, 0, "bit_length")) if last == "generate_key" and algorithm == "AES" else None
            hash_name = self._hash(_argument(call, 0, "algorithm")) if first == "hazmat.hkdf" else UNKNOWN
            yield Use(kind, algorithm, library, line, mode=mode, bits=bits, hash=hash_name, note=None if rounds is None else f"cost {rounds}")
        elif name in KEY_CALLS:
            algorithm, index, keyword = KEY_CALLS[name]
            yield Use("key", algorithm, library, line, bits=_number(_argument(call, index, keyword)))
        elif name in CURVE_CALLS:
            curve = _argument(call, *CURVE_CALLS[name])
            called = _call_name(self.names.dotted(curve.func if isinstance(curve, ast.Call) else curve))
            yield Use("key", "EC", library, line, curve=_known_curve(_text(curve) or called.removeprefix("hazmat.ec.")))
        elif name in PBKDF2_CALLS:
            hash_name = self._hash(_argument(call, *PBKDF2_CALLS[name]))
            count = _number(_argument(call, 3, "count" if name.startswith("Crypto.") else "iterations"))
            yield Use("kdf", "PBKDF2", library, line, hash=hash_name, iterations=count)
        elif name in HMAC_CALLS:
            yield Use("mac", _hmac(self._hash(_argument(call, *HMAC_CALLS[name]))), library, line)
        elif name in OLD_HASH_CALLS:
            argument = _argument(call, *OLD_HASH_CALLS[name])
            if isinstance(argument, ast.Call):
                self.old_allowed.add(argument)
        elif name in NAMED_HASHES:
            yield self._hash_use(call, self._hash(_argument(call, *NAMED_HASHES[name])), library, line)
        elif name in CIPHER_CALLS:
            yield self._cipher(call, library, line)
        elif _is_hash(first, last):
            yield self._hash_use(call, _canonical(last), library, line)
        elif first == "hazmat.algorithms":
            yield Use("cipher", _canonical(last), library, line, bits=_name_bits(last))
        elif name == "hazmat.modes.ECB":
            yield Use("cipher", UNKNOWN, library, line, mode="ECB")
        elif first.startswith("Crypto.") and last == "new":
            yield from self._pycrypto(call, first, library, line)
        elif first in ("jwt", "jose.jwt") and last in ("encode", "decode"):
            yield from self._jwt(call, last, library, line)
        elif name == "passlib.context.CryptContext":
            for scheme in _elements(_argument(call, 0, "schemes")):
                if _text(scheme):
                    yield _passlib_use(_text(scheme), library, line)
        elif name.startswith("paramiko."):
            key = next((PARAMIKO_KEYS[part] for part in name.split(".") if part in PARAMIKO_KEYS), None)
            if key:
                bits = _number(_argument(call, 2 if key == "ECDSA" else 0, "bits")) if last == "generate" else None
                yield Use("key", key, library, line, bits=bits)

    def _hash_use(self, call: ast.Call, algorithm: str, library: str, line: int) -> Use:
        verdict = None
        if STRENGTHS.get(algorithm) == "weak-hash":
            verdict = "not-for-security" if _is_constant(_keyword(call, "usedforsecurity"), False) else "old-hash" if call in self.old_allowed else None
        return Use("hash", algorithm, library, line, note="not used for security" if verdict == "not-for-security" else None, verdict=verdict)

    def _cipher(self, call: ast.Call, library: str, line: int) -> Use:
        """A Cipher(algorithm, mode) of cryptography.hazmat."""
        parts = []
        for index, keyword, module in ((0, "algorithm", "hazmat.algorithms."), (1, "mode", "hazmat.modes.")):
            argument = _argument(call, index, keyword)
            name = _call_name(self.names.dotted(argument.func)) if isinstance(argument, ast.Call) else ""
            if name.startswith(module):
                self.part_of_other.add(argument)
            parts.append(name.removeprefix(module) if name.startswith(module) else None)
        algorithm, mode = parts
        return Use("cipher", _canonical(algorithm), library, line, mode=_known_mode(mode), bits=_name_bits(algorithm))

    def _pycrypto(self, call: ast.Call, module: str, library: str, line: int) -> Iterator[Use]:
        _, _, name = module.rpartition(".")
        if module.startswith("Crypto.Hash.") and (_canonical(name) in STRENGTHS or name.startswith("RIPEMD")):
            yield self._hash_use(call, _canonical(name), library, line)
        elif module.startswith("Crypto.Cipher."):
            _, found, mode = self.names.dotted(_argument(call, 1, "mode")).rpartition(".MODE_")
            yield Use("cipher", PYCRYPTO_CIPHERS.get(name) or _canonical(name), library, line, mode=_known_mode(mode) if found else None)

    def _jwt(self, call: ast.Call, function: str, library: str, line: int) -> Iterator[Use]:
        algorithms = _argument(call, 2, "algorithm" if function == "encode" else "algorithms")
        for algorithm in _elements(algorithms) if algorithms else []:
            yield from _jwt_use(_text(algorithm), library, line)

    def _name(self, node: ast.Name | ast.Attribute) -> Iterator[Use]:
        full = self.names.dotted(node)
        if full in PYTHON_PROTOCOLS:
            algorithm, version = PYTHON_PROTOCOLS[full]
            yield Use("protocol", algorithm, full, node.end_lineno, version=version)
        elif full.startswith("passlib.hash.") and full.count(".") == 2:
            yield _passlib_use(_last_name(node) if isinstance(node, ast.Attribute) else full.rpartition(".")[2], shown(full, MAX_TEXT), node.end_lineno)

    def _assignment(self, targets: list[ast.expr], value: ast.expr | None) -> Iterator[Use]:
        """A value from the random module for a name that has to be hard to guess."""
        targets = [element for target in targets for element in _elements(target) if element]
        names = [_text(t.slice) or "" if isinstance(t, ast.Subscript) else _last_name(t) for t in targets]
        # As in sast.py: random.choice alone picks one of the values there are, it does not make a new one.
        if not value or not any(map(_must_be_unpredictable, names)) or (isinstance(value, ast.Call) and self.names.dotted(value.func) == "random.choice"):
            return
        for node, _ in zip(self.budget.walk(value), range(MAX_NODES)):
            full = self.names.dotted(node.func) if isinstance(node, ast.Call) else ""
            if full in RANDOM_CALLS:
                yield Use("random", "Mersenne Twister", full, node.func.end_lineno)


def _is_hash(module: str, name: str) -> bool:
    return (module == "hashlib" and name in HASHLIB) or (module == "hazmat.hashes" and name[:1].isupper() and name not in NOT_HASHES)


def _name_bits(name: str | None) -> int | None:
    """The key size in a name such as AES256."""
    size = re.search(r"(?:128|192|256)\Z", name or "")
    return int(size[0]) if size else None


@limited
def check_python(source: str) -> tuple[str | None, list[Use]]:
    """The reason the source cannot be parsed, if there is one, and its uses. Runs in the parser process, which has a time limit."""
    reason, tree = python_tree(source)
    if not tree:
        return reason, []
    module = _Python(tree)
    uses = list(module.uses())
    return None, [replace(use, in_string=module.string_ends.get(use.line, 0)) for use in uses]


# JavaScript and TypeScript

JS_MODULES = {"crypto": "crypto", "node:crypto": "crypto", "jsonwebtoken": "jsonwebtoken", "bcrypt": "bcrypt", "bcryptjs": "bcrypt"}
JS_ROOTS = {"window", "globalThis", "global", "self"}
# What the global object crypto of a browser has. Everything else is that of the Node module, which has to be imported.
WEB_CRYPTO = {"subtle", "getRandomValues", "randomUUID"}
MAX_CHAIN = 5
# Of the tokens of a number.
MAX_OPERANDS = 9
JS_NUMBER = re.compile(r"([0-9][0-9_]{0,15})(?:e([0-9]))?", re.IGNORECASE)
OPENSSL_CIPHER = re.compile(r"(?:id-)?(aes|des-ede3|des-ede|des3|des|rc2|rc4|bf|blowfish)-?(128|192|256|40|64)?(?:-([a-z0-9]+))?(-hmac-[a-z0-9-]+)?", re.IGNORECASE)
JS_PROTOCOLS = {
    "minVersion": {"TLSv1": ("TLS", "1.0"), "TLSv1.1": ("TLS", "1.1"), "TLSv1.2": ("TLS", "1.2"), "TLSv1.3": ("TLS", "1.3")},
    "secureProtocol": {
        f"{name}{side}_method": protocol
        for name, protocol in {"SSLv2": ("SSL", "2.0"), "SSLv3": ("SSL", "3.0"), "SSLv23": ("TLS", None), "TLS": ("TLS", None), "TLSv1": ("TLS", "1.0"), "TLSv1_1": ("TLS", "1.1"), "TLSv1_2": ("TLS", "1.2")}.items()
        for side in ("", "_client", "_server")
    },
}
# The position of the algorithm in the calls of Web Crypto.
SUBTLE_CALLS = {**dict.fromkeys(["digest", "encrypt", "decrypt", "sign", "verify", "generateKey", "deriveKey", "deriveBits"], 0), "importKey": 2}
SUBTLE_KINDS = {"HMAC": "mac", "PBKDF2": "kdf", "HKDF": "kdf", "AES": "cipher", "ECDSA": "signature", "Ed25519": "signature", "Ed448": "signature", "ECDH": "key-exchange", "X25519": "key-exchange", "X448": "key-exchange"}

Range = tuple[int, int]


class _Source(_Js):
    max_steps = MAX_STEPS

    def _import(self, i: int) -> None:
        # Only sast.py needs the imports of child_process, and finding their names is not linear for nested braces.
        pass

    def literal(self, value: Range | None) -> str | None:
        """The text of a string literal."""
        if not value or value[1] - value[0] != 1 or self.token(value[0])[:1] not in ("'", '"'):
            return None
        return _plain(self.token(value[0]))

    def number(self, value: Range | None) -> int | None:
        """The value of a number, also when it is written as in `100 * 1000` or `10 ** 5`."""
        if not value or value[1] - value[0] > MAX_OPERANDS:
            return None
        total = 1
        for factor in "".join(self.tokens[slice(*value)]).replace("**", "^").split("*"):
            matches = [JS_NUMBER.fullmatch(number) for number in factor.split("^")]
            numbers = [int(match[1].replace("_", "")) * 10 ** int(match[2] or 0) if match else None for match in matches]
            number = numbers[0] if len(numbers) == 1 else _product(*numbers, True) if len(numbers) == 2 else None
            if number is None:
                return None
            total *= number
        return total if total < MAX_NUMBER else None


def _argument_at(arguments: list[Range], index: int) -> Range | None:
    return arguments[index] if len(arguments) > index else None


def _js_imports(js: _Source) -> dict[str, str]:
    """What the imported names of a file stand for: a module, or a module and a name in it, such as crypto.createHash."""
    imports: dict[str, str] = {}
    for i, token in enumerate(js.tokens):
        js.spend(1)
        if token == "crypto" and js.token(i - 1) in ("const", "let", "var") and js.token(i + 1) == "=" and js.token(i + 2) not in JS_ROOTS:
            # Another object of that name, unless what follows is an import.
            imports[token] = "other"
        if token[:1] not in ("'", '"'):
            continue
        module = JS_MODULES.get(_plain(token), "other")
        if js.token(i - 1) == "from":
            names = i - 2
        elif js.token(i - 1) == "(" and js.token(i - 2) in ("require", "import"):
            names = i - 3 - (js.token(i - 3) == "await")
            if js.token(names) != "=":
                continue
            names -= 1
            # `const hash = require('crypto').createHash`
            if js.token(i + 2) == ".":
                module += f".{js.token(i + 3)}"
        else:
            continue
        if js.token(names) == "}":
            start = js.opener[names]
            for k in range(start + 1, min(names, start + LOOK_BACK)):
                js.spend(1)
                if js.token(k - 1) in ("{", ","):
                    renamed = js.token(k + 1) in ("as", ":")
                    imports[js.token(k + 2 if renamed else k)] = f"{module}.{js.token(k)}"
            names = start - 2 if js.token(start - 1) == "," else -1
        if _is_word(js.token(names)):
            imports[js.token(names)] = module
    return imports


def _js_name(js: _Source, name: int, imports: dict[str, str]) -> str:
    """The full name of the function that the word before a call stands for, as in the tables. Empty when it is of no interest."""
    parts = [js.token(name)]
    while js.token(name - 1) in (".", "?.") and len(parts) < MAX_CHAIN:
        name -= 2
        parts.append(js.token(name))
    parts.reverse()
    if parts[0] == ")" and js.token(name - 3) == "require":
        parts[0] = JS_MODULES.get(_plain(js.token(name - 1)), "other")
    else:
        if parts[0] in JS_ROOTS and len(parts) > 1:
            del parts[0]
        is_global = parts[0] == "subtle" or (parts[0] == "crypto" and len(parts) > 1 and parts[1] in WEB_CRYPTO)
        parts[0] = imports.get(parts[0], parts[0] if is_global else "other")
    if len(parts) > 1 and parts[-2].endswith("subtle") and (len(parts) == 2 or parts[-3].lower().endswith("crypto")):
        return f"subtle.{parts[-1]}"
    return ".".join(parts)


def _openssl_cipher(name: str) -> dict:
    """What a name such as aes-256-gcm says."""
    match = OPENSSL_CIPHER.fullmatch(name)
    if not match:
        return {"algorithm": _canonical(name)}
    # The short names aes256 and des3 stand for the CBC mode.
    mode = _known_mode(match[3] or ("CBC" if match[2] else None))
    return {"algorithm": _canonical(match[1]), "bits": int(match[2]) if match[2] else None, "mode": "CBC with HMAC" if match[4] and mode == "CBC" else mode}


def _js_cipher(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    name = js.literal(_argument_at(arguments, 0))
    parts = _openssl_cipher(name or "")
    yield {"kind": "cipher", **parts, "verdict": None if function.endswith("iv") else "no-iv"}


def _js_hash(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    algorithm = _canonical(js.literal(_argument_at(arguments, 0)))
    yield {"kind": "hash", "algorithm": algorithm} if function == "createHash" else {"kind": "mac", "algorithm": _hmac(algorithm)}


def _js_signature(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    name = js.literal(_argument_at(arguments, 0)) or ""
    algorithm = _canonical(name)
    if STRENGTHS.get(algorithm) == "weak-hash":
        yield {"kind": "signature", "algorithm": algorithm}
    else:
        # Mostly the name of a hash alone. The key then decides about the algorithm.
        yield {"kind": "signature", "algorithm": "RSA" if name.upper().startswith("RSA-") else UNKNOWN, "hash": _canonical(name.upper().removeprefix("RSA-"))}


def _js_diffie_hellman(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    yield {"kind": "key", "algorithm": "DH", "bits": js.number(_argument_at(arguments, 0))}


def _js_pbkdf2(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    yield {"kind": "kdf", "algorithm": "PBKDF2", "iterations": js.number(_argument_at(arguments, 2)), "hash": _canonical(js.literal(_argument_at(arguments, 4)))}


def _js_key_pair(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    name = js.literal(_argument_at(arguments, 0))
    options = js.options(arguments[1][0]) if len(arguments) > 1 else {}
    curve = _known_curve(js.literal(options.get("namedCurve")))
    yield {"kind": "key", "algorithm": _canonical(name), "bits": js.number(options.get("modulusLength") or options.get("primeLength")), "curve": curve}


def _js_subtle(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    argument = _argument_at(arguments, SUBTLE_CALLS[function])
    options = js.options(argument[0]) if argument else {}
    name = js.literal(options.get("name")) or js.literal(argument)
    if not name:
        yield {"kind": {"digest": "hash", "sign": "signature", "verify": "signature", "deriveKey": "kdf", "deriveBits": "kdf"}.get(function, "key" if "Key" in function else "cipher"), "algorithm": UNKNOWN}
        return
    family, _, mode = name.partition("-")
    algorithm = "AES" if family.upper() == "AES" else _canonical(name)
    if function == "importKey" and algorithm in ("PBKDF2", "HKDF"):
        # The password. The call that derives a key from it has the parameters.
        return
    hash_value = options.get("hash")
    hash_name = js.literal(hash_value) or (js.literal(js.options(hash_value[0]).get("name")) if hash_value else None)
    kind = "hash" if function == "digest" else "key" if "Key" in function and function != "deriveKey" and algorithm != "HMAC" else SUBTLE_KINDS.get(algorithm, "cipher" if "crypt" in function else "signature")
    yield {
        "kind": kind,
        "algorithm": _hmac(_canonical(hash_name)) if algorithm == "HMAC" else algorithm,
        "mode": _known_mode(mode) if algorithm == "AES" else None,
        "bits": js.number(options.get("modulusLength") or options.get("length")) if algorithm in ("AES", "RSA") else None,
        "curve": _known_curve(js.literal(options.get("namedCurve"))),
        "hash": _canonical(hash_name) if algorithm != "HMAC" else None,
        "iterations": js.number(options.get("iterations")) if algorithm == "PBKDF2" else None,
        # It is in the table, so this is one of its spellings.
        "note": name if algorithm == "RSA" else None,
    }


def _js_fixed(js: _Source, function: str, arguments: list[Range]) -> Iterator[dict]:
    kind, algorithm = {**dict.fromkeys(["randomBytes", *WEB_CRYPTO], ("random", "CSPRNG")), "scrypt": ("kdf", "scrypt"), "scryptSync": ("kdf", "scrypt")}.get(function, ("kdf", "bcrypt"))
    cost = js.number(_argument_at(arguments, 0 if function.startswith("genSalt") else 1)) if algorithm == "bcrypt" and not function.startswith("compare") else None
    yield {"kind": kind, "algorithm": algorithm, "note": None if cost is None else f"cost {cost}"}


JS_CALLS = {
    **dict.fromkeys(["crypto.createHash", "crypto.createHmac"], _js_hash),
    **dict.fromkeys([f"crypto.{name}" for name in ("createCipher", "createDecipher", "createCipheriv", "createDecipheriv")], _js_cipher),
    **dict.fromkeys(["crypto.pbkdf2", "crypto.pbkdf2Sync"], _js_pbkdf2),
    **dict.fromkeys(["crypto.generateKeyPair", "crypto.generateKeyPairSync"], _js_key_pair),
    **dict.fromkeys([f"crypto.{name}" for name in ("randomBytes", "getRandomValues", "randomUUID", "scrypt", "scryptSync")], _js_fixed),
    **dict.fromkeys(["crypto.createSign", "crypto.createVerify"], _js_signature),
    "crypto.createDiffieHellman": _js_diffie_hellman,
    **dict.fromkeys([f"bcrypt.{name}" for name in ("hash", "hashSync", "compare", "compareSync", "genSalt", "genSaltSync")], _js_fixed),
    **{f"subtle.{name}": _js_subtle for name in SUBTLE_CALLS},
}


def _js_jwt(js: _Source, arguments: list[Range], library: str, line: int) -> Iterator[Use]:
    for start, _ in arguments:
        options = js.options(start)
        values = [options["algorithm"]] if "algorithm" in options else []
        if "algorithms" in options:
            first = options["algorithms"][0]
            values += js.arguments(first) if js.token(first) == "[" and first in js.closer else [options["algorithms"]]
        for value in values:
            yield from _jwt_use(js.literal(value), library, line)


def js_uses(js: _Source) -> Iterator[Use]:
    imports = _js_imports(js)
    for i, token in enumerate(js.tokens):
        js.spend(1)
        if token == "(":
            at = js.scanner._before_type_parameters(i - 1)
            name = _js_name(js, at, imports) if _is_word(js.token(at)) else ""
            if name in JS_CALLS:
                for parts in JS_CALLS[name](js, name.rpartition(".")[2], js.arguments(i)):
                    yield Use(library=name, line=js.line(at), **parts)
            elif name in ("jsonwebtoken.sign", "jsonwebtoken.verify"):
                yield from _js_jwt(js, js.arguments(i), name, js.line(at))
        elif _plain(token) in JS_PROTOCOLS and js.token(i + 1) == ":" and js.token(i - 1) in ("{", ","):
            protocol = JS_PROTOCOLS[_plain(token)].get(js.literal((i + 2, i + 3)))
            if protocol:
                yield Use("protocol", protocol[0], f"tls.{_plain(token)}", js.line(i), version=protocol[1])


# Certificates and keys

KEY_FILE = re.compile(r"\.(pem|crt|cer|key|p12|pfx|jks)\Z|(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)\Z", re.IGNORECASE)
PEM_HEADER = re.compile(
    r"-----BEGIN ((?:(?:RSA|EC|DSA|DH|OPENSSH|ENCRYPTED|SSH2|SSH2 ENCRYPTED|ANY|PGP) )?(?:PRIVATE|PUBLIC) KEY(?: BLOCK)?|(?:(?:X509|TRUSTED|NEW) )?CERTIFICATE(?: REQUEST)?|X509 CRL|PKCS7|CMS|(?:EC|DH|DSA) PARAMETERS)-----"
)
PEM_ALGORITHMS = {"RSA": "RSA", "EC": "EC", "DSA": "DSA", "DH": "DH"}
CONTAINERS = {"p12": "PKCS #12", "pfx": "PKCS #12", "jks": "Java KeyStore"}
# Before the header there can be blank lines, and the attributes that openssl writes.
MAX_LINES = 20
MAX_HEAD_BYTES = 8192


def _first_lines(real_root: str, name: str) -> tuple[str | None, list[str]]:
    """The reason to skip a tracked file, if there is one, and its first lines. The checks are those of tracked_texts, which reads whole files."""
    file = os.path.normpath(os.path.join(real_root, name))
    try:
        # Before anything touches the file system, as there.
        _relative_only(name)
        _relative(real_root, file)
    except ValueError as err:
        return str(err), []
    if not in_place(real_root, name):
        return "missing or reached through a link", []
    try:
        if not stat.S_ISREG(os.lstat(long_path(file)).st_mode):
            return "not a regular file", []
        # Without a buffer, which would take in more of the file.
        with open(long_path(file), "rb", buffering=0) as f:
            # The header is readable in UTF-16 as well without the zeros.
            return None, NEWLINE.split(f.read(MAX_HEAD_BYTES).replace(b"\0", b"").decode("latin-1"))[:MAX_LINES]
    except (OSError, ValueError):
        return "unreadable", []


def _file_use(extension: str | None, lines: list[str]) -> tuple[Use, str]:
    """What a file with these first lines is, and the snippet for it: at most the header, never something else from the file.

    `extension` is None for a file with the name that ssh-keygen gives to a private key.
    """
    headers = [(number, header) for number, line in enumerate(lines, 1) if (header := PEM_HEADER.search(line))]
    if not headers:
        kind = "key" if extension in (None, "key", *CONTAINERS) else "certificate"
        library = CONTAINERS.get(extension, f".{extension} file" if extension else "SSH key file")
        return Use(kind, UNKNOWN, library, 1, verdict="container" if kind == "key" else "file"), ""
    # A private key counts more than the certificate or the parameters before it.
    line, header = next((item for item in headers if "PRIVATE KEY" in item[1][1]), headers[0])
    label = header[1]
    algorithm = PEM_ALGORITHMS.get(label.partition(" ")[0], UNKNOWN)
    if "PRIVATE KEY" in label:
        note = "encrypted private key" if "ENCRYPTED" in label else "private key"
        return Use("key", algorithm, "PEM", line, note=note, verdict="private-key"), header[0]
    kind = "certificate" if "CERTIFICATE" in label or label in ("X509 CRL", "PKCS7", "CMS") else "key"
    note = "public key" if "PUBLIC KEY" in label else label.lower()
    # A file with EC PARAMETERS mostly goes on with a private key.
    verdict = "container" if label == "EC PARAMETERS" else "file" if algorithm == UNKNOWN else None
    return Use(kind, algorithm, "PEM", line, note=note, verdict=verdict), header[0]


# The scan


def _asset(file: str, use: Use, snippet: str) -> tuple[dict, str | None]:
    """The asset, and the rule that reports it, if one does."""
    rating, why, rule = VERDICTS[_verdict(use)]
    asset = {
        "kind": use.kind,
        "algorithm": use.algorithm,
        "detail": _detail(use),
        "library": use.library,
        "file": file,
        "line": use.line,
        "snippet": snippet,
        "rating": rating,
        "why": why.format(algorithm=use.algorithm, version=use.version, iterations=use.iterations),
    }
    return asset, rule


def _finding(asset: dict, rule_id: str, in_tests: bool) -> dict:
    rule = RULES[rule_id]
    subject = "" if asset["algorithm"] == UNKNOWN else f": {asset['algorithm']}"
    return {
        "file": asset["file"],
        "line": asset["line"],
        "severity": "minor" if in_tests else rule.severity,
        "category": "security",
        "title": shown(rule.title + subject, MAX_TEXT),
        "body": f"{asset['why']} {rule.body}" + (" This is in test or example code, so it is rated minor." if in_tests else ""),
        "rule": rule_id,
        "cwe": rule.cwe,
        "snippet": asset["snippet"],
    }


def _add(file: str, lines: list[str], uses: list[Use], result: dict) -> None:
    # Each line once: a long one can have many uses.
    texts = {number: lines[number - 1] if number <= len(lines) else "" for number in {use.line for use in uses}}
    in_string = {use.line: use.in_string for use in uses}
    snippets = {number: _snippet(text.encode(errors="replace")[in_string[number] :].decode(errors="replace"), literals=True) for number, text in texts.items()}
    ignored = {number for number, text in texts.items() if IGNORED.search(text)}
    left_out = 0
    for use in dict.fromkeys(uses):
        asset, rule = _asset(file, use, snippets[use.line])
        result["assets"].append(asset)
        if rule and use.line in ignored:
            left_out += 1
        elif rule:
            result["findings"].append(_finding(asset, rule, bool(TEST_FILE.search(file))))
    result["skipped"] += suppressed(file, left_out)


@limited
def _scanned(file: str, text: str, parser: ParserProcess) -> tuple[str | None, dict | None]:
    """The reason the file cannot be scanned, if there is one, and its assets, findings and notes."""
    if file.endswith(".py"):
        reason, uses = in_parser(parser, check_python, text)
        # Python counts a lone \r as a line end.
        lines, uses = NEWLINE.split(text), [Use(*use) for use in uses or []]
    else:
        scanner = _JsScanner(text, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
        reason = UNBALANCED if scanner.run() else None
        lines, uses = text.split("\n"), [] if reason else list(js_uses(_Source(scanner)))
    result: dict[str, list] = {"assets": [], "findings": [], "skipped": []}
    _add(file, lines, uses, result)
    return reason, result


def _keep_most_urgent(assets: list[dict]) -> int:
    """Leave MAX_ASSETS in the list. Gives how many went."""
    more = len(assets) - MAX_ASSETS
    if more > 0:
        assets.sort(key=lambda asset: RATINGS.index(asset["rating"]))
        del assets[MAX_ASSETS:]
    return max(0, more)


def scan_crypto(root: str) -> dict:
    """The cryptography in the Python, JavaScript and TypeScript files of a repository, and its certificate and key files."""
    result: dict[str, list] = {"assets": [], "findings": [], "skipped": [], "errors": []}
    more = 0
    with ParserProcess() as parser:
        for file, text in source_texts(root, lambda name: name.endswith((".py", *JS_FILES)), result["skipped"]):
            reason, found = _scanned(file, text, parser)
            if reason:
                result["skipped"].append({"path": file, "reason": reason})
            else:
                result["assets"] += found["assets"]
                result["skipped"] += found["skipped"]
                # Not for every file, because it sorts them all.
                more += _keep_most_urgent(result["assets"]) if len(result["assets"]) > 2 * MAX_ASSETS else 0
                add_findings(result["findings"], first_of_each_rule(found["findings"], result["skipped"]), result["skipped"])
    real_root = real_path(root)
    for file in sorted(name for name in set(git(real_root, "ls-files", "-z").split("\0")) if KEY_FILE.search(name)):
        reason, lines = ("vendored", []) if VENDORED.search(file) else _first_lines(real_root, file)
        if reason:
            result["skipped"].append({"path": file, "reason": reason})
            continue
        extension = KEY_FILE.search(file)[1]
        use, header = _file_use(extension and extension.lower(), lines)
        found = {"assets": result["assets"], "findings": [], "skipped": result["skipped"]}
        _add(file, [""] * (use.line - 1) + [header + (f" {IGNORE}" if IGNORED.search(lines[use.line - 1]) else "")], [use], found)
        add_findings(result["findings"], found["findings"], result["skipped"])
    more += _keep_most_urgent(result["assets"])
    if more:
        result["skipped"].append({"path": "uses of cryptography", "reason": f"{more} more, none of them more urgent, are not listed"})
    result["assets"].sort(key=lambda a: (a["file"], a["line"], a["kind"], a["algorithm"], a["detail"] or "", a["library"]))
    result["findings"].sort(key=lambda f: (f["file"], f["line"], f["title"], f["body"]))
    return result


def summarise_crypto(assets: list[dict]) -> dict:
    """The numbers for a page."""
    ratings = Counter(asset["rating"] for asset in assets)
    return {
        "total": len(assets),
        "byRating": {rating: ratings[rating] for rating in RATINGS},
        "byKind": dict(sorted(Counter(asset["kind"] for asset in assets).items())),
        "byAlgorithm": dict(sorted(Counter(asset["algorithm"] for asset in assets).items())),
    }


# CycloneDX

PRIMITIVES = {"hash": "hash", "mac": "mac", "kdf": "kdf", "signature": "signature", "key-exchange": "key-agree", "random": "drbg", "cipher": "block-cipher"}
CIPHER_PRIMITIVES = {"RC4": "stream-cipher", "ChaCha20": "stream-cipher", "Salsa20": "stream-cipher", "ChaCha20-Poly1305": "ae", "RSA": "pke", UNKNOWN: "unknown"}
AUTHENTICATED = ("GCM", "CCM", "EAX", "OCB", "SIV", "GCM-SIV", "CBC with HMAC")
CYCLONEDX_MODES = {"CBC": "cbc", "ECB": "ecb", "CCM": "ccm", "GCM": "gcm", "CFB": "cfb", "OFB": "ofb", "CTR": "ctr"}
KEY_BITS = re.compile(r"([0-9]+)-bit key")


def _crypto_properties(asset: dict) -> dict:
    detail = asset["detail"] or ""
    bits = KEY_BITS.search(detail)
    if asset["kind"] == "certificate":
        return {"assetType": "certificate"}
    if asset["kind"] == "protocol":
        return {"assetType": "protocol", "protocolProperties": {"type": "tls", **({"version": detail} if detail else {})}}
    if asset["kind"] == "key":
        kind = next((kind for kind in ("private", "public") if f"{kind} key" in detail), None)
        return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": f"{kind}-key" if kind else "key", **({"size": int(bits[1])} if bits else {})}}
    primitive = PRIMITIVES[asset["kind"]]
    mode = detail.partition(",")[0]
    if asset["kind"] == "cipher":
        primitive = "ae" if mode in AUTHENTICATED else CIPHER_PRIMITIVES.get(asset["algorithm"], primitive)
    properties = {"primitive": primitive}
    if bits:
        properties["parameterSetIdentifier"] = bits[1]
    if asset["kind"] == "cipher" and mode in CYCLONEDX_MODES:
        properties["mode"] = CYCLONEDX_MODES[mode]
    return {"assetType": "algorithm", "algorithmProperties": properties}


def to_cbom(assets: list[dict], name: str, version: str | None = None, *, serial_number: str | None = None, timestamp: str | None = None) -> dict:
    """A CycloneDX 1.6 document about the repository `name`, with one component for each asset."""
    components = [
        {
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{number}",
            "name": asset["algorithm"],
            "cryptoProperties": _crypto_properties(asset),
            "evidence": {"occurrences": [{"location": shown(asset["file"], 10 * MAX_TEXT), "line": asset["line"]}]},
            "properties": [{"name": f"openaunt:{key}", "value": asset[key]} for key in ("kind", "detail", "library", "rating", "why") if asset[key]],
        }
        for number, asset in enumerate(assets, 1)
    ]
    return bom("1.6", name, version, serial_number, timestamp, components)
