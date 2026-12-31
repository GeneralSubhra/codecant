import contextlib
import json
import os
import random
import time
import unittest
from collections import Counter
from unittest import mock

from test_gitdiff import git, junction, temp_repo, write
from test_scanner_sbom import SERIAL, check_syntax

from openaunt.scanners import crypto, docstrings
from openaunt.scanners.complexity import _JsScanner
from openaunt.scanners.crypto import scan_crypto, summarise_crypto, to_cbom

MEGABYTE = 1024 * 1024
FIX, PLAN, OPEN, OK = "fix-now", "plan-migration", "not-assessed", "no-issue"
# Put together here, so that a scan of this repository does not find them.
HEADER = "-----BEGIN {}-----"
PRIVATE = HEADER.format("RSA PRIVATE " + "KEY")
TOKEN = "ghp" + "_" + "a1B2" * 9


def python(source):
    """The kind, algorithm, detail and rating of each use in a Python file."""
    reason, uses = crypto.check_python(source)
    assert reason is None, reason
    return rated(uses)


def js_source(source, file="a.tsx"):
    scanner = _JsScanner(source, jsx=not file.endswith(".ts"), typescript=file.endswith((".ts", ".tsx")))
    return None if scanner.run() else crypto._Source(scanner)


def js(source, file="a.tsx"):
    return rated(crypto.js_uses(js_source(source, file)))


def rated(uses):
    assets = [crypto._asset("a", use, "")[0] for use in uses]
    return [(a["kind"], a["algorithm"], a["detail"], a["rating"]) for a in assets]


HAZMAT = "from cryptography.hazmat.primitives"
# Code and all its uses. Without any for the near misses.
PYTHON = [
    ("import hashlib\nhashlib.md5(a)", [("hash", "MD5", None, FIX)]),
    ("import hashlib\nhashlib.md5(a, usedforsecurity=False)", [("hash", "MD5", "not used for security", OK)]),
    ("import hashlib\nhashlib.md5(a, usedforsecurity=True)", [("hash", "MD5", None, FIX)]),
    ("from hashlib import sha1 as h\nh()", [("hash", "SHA-1", None, FIX)]),
    ("import hashlib as x\nx.sha224(); x.sha256(); x.sha3_512(); x.blake2b(); x.shake_128()", [("hash", "SHA-224", None, PLAN), ("hash", "SHA-256", None, OK), ("hash", "SHA3-512", None, OK), ("hash", "BLAKE2b", None, OK), ("hash", "SHAKE128", None, OK)]),
    ("import hashlib\nhashlib.new('sha-1', a); hashlib.new('SHA512'); hashlib.new(a); hashlib.new('whirlpool')", [("hash", "SHA-1", None, FIX), ("hash", "SHA-512", None, OK), ("hash", "unknown", None, OPEN), ("hash", "whirlpool", None, OPEN)]),
    ("import hashlib\nhashlib.new('md5', usedforsecurity=False)", [("hash", "MD5", "not used for security", OK)]),
    ("import hashlib\nhashlib.file_digest(f, 'sha256')", [("hash", "SHA-256", None, OK)]),
    ("import hashlib\n# hashlib.md5(a)\n'hashlib.md5(a)'\nhashlib.algorithms_available", []),
    ("md5(a)\nself.hashlib.md5(a)\ndef sha1(a): pass\nsha1(b)", []),
    ("from .hashlib import md5\nmd5(a)", []),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 100_000)", [("kdf", "PBKDF2", "SHA-256, 100000 iterations", OK)]),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha1', p, s, iterations=99_999)", [("kdf", "PBKDF2", "SHA-1, 99999 iterations", FIX)]),
    ("import hashlib\nhashlib.pbkdf2_hmac(h, p, s, n)", [("kdf", "PBKDF2", None, OPEN)]),
    ("import hashlib\nhashlib.scrypt(p, salt=s, n=2, r=8, p=1)", [("kdf", "scrypt", None, OK)]),
    ("import hmac, hashlib\nhmac.new(k, m, hashlib.sha256)", [("mac", "HMAC-SHA-256", None, OK)]),
    ("import hmac\nhmac.new(k, digestmod='sha1'); hmac.digest(k, m, 'md5')", [("mac", "HMAC-SHA-1", None, PLAN), ("mac", "HMAC-MD5", None, FIX)]),
    ("import hmac\nhmac.new(k, m, d); hmac.compare_digest(a, b)", [("mac", "HMAC", None, OPEN)]),
    ("import secrets\nsecrets.token_hex(); secrets.compare_digest(a, b)", [("random", "CSPRNG", None, OK)]),
    ("import os\nos.urandom(16); os.getpid()", [("random", "CSPRNG", None, OK)]),
    ("import random\nsession_token = str(random.random())", [("random", "Mersenne Twister", None, OPEN)]),
    ("import random\ncolour = random.random()\nkey = random.choice(keys)\nif token == random.random(): pass", []),
    ("import ssl\nssl.PROTOCOL_TLSv1; ssl.PROTOCOL_SSLv3; ssl.PROTOCOL_TLS_CLIENT", [("protocol", "TLS", "1.0", FIX), ("protocol", "SSL", "3.0", FIX), ("protocol", "TLS", None, OPEN)]),
    ("from ssl import TLSVersion as V\nc.minimum_version = V.TLSv1_1", [("protocol", "TLS", "1.1", FIX)]),
    ("import ssl\nc.minimum_version = ssl.TLSVersion.TLSv1_2\nc.minimum_version = ssl.TLSVersion.TLSv1_3", [("protocol", "TLS", "1.2", OK), ("protocol", "TLS", "1.3", OK)]),
    ("import ssl\nif c.minimum_version < ssl.TLSVersion.TLSv1_1: pass\nc.options |= ssl.OP_NO_TLSv1\nTLSVersion.TLSv1", []),
    (f"{HAZMAT}.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2047)", [("key", "RSA", "2047-bit key", FIX)]),
    (f"{HAZMAT}.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)", [("key", "RSA", "2048-bit key", PLAN)]),
    (f"{HAZMAT}.asymmetric import rsa\nrsa.generate_private_key(65537, bits)\nrsa.RSAPublicNumbers(e, n)\ngenerate_private_key(1, 2)", [("key", "RSA", None, PLAN)]),
    (f"{HAZMAT}.asymmetric import dsa, dh\ndsa.generate_private_key(3072); dh.generate_parameters(generator=2, key_size=1024); dh.generate_parameters(2, 2048)", [("key", "DSA", "3072-bit key", FIX), ("key", "DH", "1024-bit key", FIX), ("key", "DH", "2048-bit key", PLAN)]),
    (f"{HAZMAT}.asymmetric import ec\nec.generate_private_key(ec.SECP256R1()); ec.generate_private_key(ec.SECP192R1()); ec.generate_private_key(c)", [("key", "EC", "SECP256R1", PLAN), ("key", "EC", "SECP192R1", FIX), ("key", "EC", None, PLAN)]),
    (f"{HAZMAT}.asymmetric import ec\nk.exchange(ec.ECDH(), p)", [("key-exchange", "ECDH", None, PLAN)]),
    (f"{HAZMAT}.asymmetric import ec\n{HAZMAT} import hashes\nk.sign(a, ec.ECDSA(hashes.SHA1()))", [("signature", "ECDSA", None, PLAN), ("hash", "SHA-1", None, FIX)]),
    (f"{HAZMAT}.asymmetric.ed25519 import Ed25519PrivateKey as K\nK.generate()\ndef f(a: K): isinstance(a, K)", [("key", "Ed25519", None, PLAN)]),
    (f"{HAZMAT}.asymmetric import x25519\nx25519.X25519PublicKey.from_public_bytes(a)", [("key", "X25519", None, PLAN)]),
    (f"{HAZMAT} import hashes\nhashes.Hash(hashes.MD5()); hashes.SHA512_256(); hashes.SM3()", [("hash", "SHA-512/256", None, OK), ("hash", "SM3", None, OPEN), ("hash", "MD5", None, FIX)]),
    (f"{HAZMAT} import hashes, hmac\nhmac.HMAC(k, hashes.SHA384())", [("mac", "HMAC-SHA-384", None, OK)]),
    (f"{HAZMAT} import hashes\n{HAZMAT}.asymmetric import padding\npadding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)", [("hash", "SHA-1", None, PLAN)] * 2),
    (f"{HAZMAT} import hashes\n{HAZMAT}.kdf.pbkdf2 import PBKDF2HMAC\nPBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=s, iterations=1000)", [("kdf", "PBKDF2", "SHA-1, 1000 iterations", FIX)]),
    (f"{HAZMAT} import hashes\n{HAZMAT}.kdf.hkdf import HKDF\n{HAZMAT}.kdf.scrypt import Scrypt\nHKDF(algorithm=hashes.SHA1()); Scrypt(salt=s)", [("kdf", "HKDF", "SHA-1", OK), ("kdf", "scrypt", None, OK)]),
    (f"{HAZMAT}.ciphers import Cipher, algorithms, modes\nCipher(algorithms.AES(k), modes.CBC(iv)); Cipher(algorithms.AES256(k), modes.GCM(iv)); Cipher(algorithms.AES(k), modes.ECB())", [("cipher", "AES", "CBC", PLAN), ("cipher", "AES", "GCM, 256-bit key", OK), ("cipher", "AES", "ECB", FIX)]),
    (f"{HAZMAT}.ciphers import Cipher, algorithms, modes\nCipher(algorithms.AES(k), modes.CTR(n)); Cipher(algorithms.AES(k), m); Cipher(a, m); Cipher(algorithms.Camellia(k), modes.CBC(iv))", [("cipher", "AES", "CTR", OPEN), ("cipher", "AES", None, OPEN), ("cipher", "unknown", None, OPEN), ("cipher", "Camellia", "CBC", OPEN)]),
    ("from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES, ARC4, Blowfish, RC2\nTripleDES(k); ARC4(k); Blowfish(k); RC2(k)", [("cipher", name, None, FIX) for name in ("3DES", "RC4", "Blowfish", "RC2")]),
    (f"{HAZMAT}.ciphers import modes\nm = modes.ECB()\nmodes.CBC(iv)", [("cipher", "unknown", "ECB", FIX)]),
    (f"{HAZMAT}.ciphers.aead import AESGCM, ChaCha20Poly1305, AESCCM\nAESGCM(k); AESGCM.generate_key(bit_length=256); ChaCha20Poly1305(k); AESCCM(k)", [("cipher", "AES", "GCM", OK), ("cipher", "AES", "GCM, 256-bit key", OK), ("cipher", "ChaCha20-Poly1305", None, OK), ("cipher", "AES", "CCM", OK)]),
    ("Cipher(algorithms.AES(k), modes.ECB())\nAESGCM(k)", []),
    ("from Crypto.Cipher import AES, DES as D, DES3\nAES.new(k, AES.MODE_GCM); AES.new(k, AES.MODE_CBC, iv); AES.new(k, mode=AES.MODE_ECB); AES.new(k, m); D.new(k, D.MODE_CBC); DES3.new(k)", [("cipher", "AES", "GCM", OK), ("cipher", "AES", "CBC", PLAN), ("cipher", "AES", "ECB", FIX), ("cipher", "AES", None, OPEN), ("cipher", "DES", "CBC", FIX), ("cipher", "3DES", None, FIX)]),
    ("from Cryptodome.Cipher import ChaCha20_Poly1305, Salsa20, ARC4\nChaCha20_Poly1305.new(key=k); Salsa20.new(k); ARC4.new(k)", [("cipher", "ChaCha20-Poly1305", None, OK), ("cipher", "Salsa20", None, OPEN), ("cipher", "RC4", None, FIX)]),
    ("from Crypto.Hash import MD5, HMAC, SHA256\nMD5.new(a); HMAC.new(k, digestmod=SHA256)", [("hash", "MD5", None, FIX), ("mac", "HMAC-SHA-256", None, OK)]),
    ("from Crypto.PublicKey import RSA, ECC, DSA\nRSA.generate(1024); ECC.generate(curve='P-256'); DSA.generate(2048); RSA.import_key(a)", [("key", "RSA", "1024-bit key", FIX), ("key", "EC", "P-256", PLAN), ("key", "DSA", "2048-bit key", FIX)]),
    ("from Crypto.Protocol.KDF import PBKDF2, scrypt\nfrom Crypto.Hash import SHA512\nPBKDF2(p, s, 32, count=1000000, hmac_hash_module=SHA512); PBKDF2(p, s); scrypt(p, s, 32, 1, 1, 1)", [("kdf", "PBKDF2", "SHA-512, 1000000 iterations", OK), ("kdf", "PBKDF2", None, OPEN), ("kdf", "scrypt", None, OK)]),
    ("AES.new(k, AES.MODE_ECB)\nMD5.new(a)", []),
    ("import bcrypt\nbcrypt.gensalt(rounds=12)\nbcrypt.__version__", [("kdf", "bcrypt", "cost 12", OK)]),
    ("from argon2 import PasswordHasher\nPasswordHasher().hash(p)", [("kdf", "Argon2", None, OK)]),
    ("PasswordHasher()\nself.bcrypt.hashpw(a, b)", []),
    ("from passlib.hash import bcrypt, md5_crypt as m, pbkdf2_sha256\nbcrypt.hash(p); m.verify(p, h); pbkdf2_sha256.hash(p)", [("kdf", "bcrypt", "bcrypt", OK), ("kdf", "MD5", "md5_crypt", FIX), ("kdf", "PBKDF2", "pbkdf2_sha256", OPEN)]),
    ("from passlib.context import CryptContext\nCryptContext(schemes=['argon2', 'sha512_crypt', x])", [("kdf", "Argon2", "argon2", OK), ("kdf", "sha512_crypt", None, OPEN)]),
    ("import passlib.hash\npasslib.hash.des_crypt.hash(p)", [("kdf", "DES", "des_crypt", FIX)]),
    ("import jwt\njwt.encode(p, k, algorithm='HS256'); jwt.decode(t, k, algorithms=['RS256', 'ES256', 'EdDSA'])", [("mac", "HMAC-SHA-256", "HS256", OK), ("signature", "RSA", "RS256", PLAN), ("signature", "ECDSA", "ES256", PLAN), ("signature", "Ed25519", "EdDSA", PLAN)]),
    ("import jwt\njwt.encode(p, k, a); jwt.decode(t, k, ['XS1']); jwt.decode(t, options=o); jwt.decode(t, algorithms=['none']); jwt.get_unverified_header(t)", [("signature", "unknown", None, OPEN)] * 2),
    ("jwt = x()\njwt.encode(p, k, algorithm='HS256')", []),
    ("import paramiko\nparamiko.RSAKey.generate(1024); paramiko.RSAKey.generate(bits=4096); paramiko.DSSKey(filename=f); paramiko.Ed25519Key.from_private_key_file(f); paramiko.SSHClient()", [("key", "RSA", "1024-bit key", FIX), ("key", "RSA", "4096-bit key", PLAN), ("key", "DSA", None, FIX), ("key", "Ed25519", None, PLAN)]),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 10**5); hashlib.pbkdf2_hmac('sha256', p, s, 99 * 1000); hashlib.pbkdf2_hmac('sha256', p, s, 1e5); hashlib.pbkdf2_hmac('sha256', p, s, 6 * 10**5)", [("kdf", "PBKDF2", f"SHA-256, {count} iterations", rating) for count, rating in ((100000, OK), (99000, FIX), (100000, OK), (600000, OK))]),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 9**9**9); hashlib.pbkdf2_hmac('sha256', p, s, 10**-1); hashlib.pbkdf2_hmac('sha256', p, s, 1.5); hashlib.pbkdf2_hmac('sha256', p, s, n * 1000)", [("kdf", "PBKDF2", "SHA-256", OPEN)] * 4),
    ("import hashlib\nhashlib.pbkdf2_hmac('md5', p, s, 200000); hashlib.pbkdf2_hmac('md5', p, s, 1); hashlib.pbkdf2_hmac('md5', p, s, n); hashlib.pbkdf2_hmac('sha1', p, s, 200000)", [("kdf", "PBKDF2", "MD5, 200000 iterations", FIX), ("kdf", "PBKDF2", "MD5, 1 iterations", FIX), ("kdf", "PBKDF2", "MD5", FIX), ("kdf", "PBKDF2", "SHA-1, 200000 iterations", OK)]),
    ("import hashlib, hmac\nf(m, digestmod=hashlib.md5); map(hashlib.sha256, a); hmac.new(k, m, hashlib.sha1); f(hashlib.md5, usedforsecurity=False)", [("hash", "MD5", None, FIX), ("hash", "SHA-256", None, OK), ("mac", "HMAC-SHA-1", None, PLAN), ("hash", "MD5", "not used for security", OK)]),
    (f"{HAZMAT} import hashes\nf(hashes.SHA1); f(hashes.SHA1()); isinstance(a, hashes.SHA1); f(hashes.Hash, hashes.HashAlgorithm)", [("hash", "SHA-1", None, FIX)] * 2),
    ("from Crypto.Hash import MD5, HMAC\nf(p, hashmod=MD5); f(HMAC)", [("hash", "MD5", None, FIX)]),
    ("import ssl\nif v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1): raise a\nif v not in [ssl.PROTOCOL_TLSv1]: pass\nmatch v:\n    case ssl.PROTOCOL_SSLv3: pass", []),
    ("import ssl\nfor v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2): pass", [("protocol", "TLS", "1.0", FIX), ("protocol", "TLS", "1.2", OK)]),
    ("import hashlib\nhashlib.new('RSA-SHA1'); hashlib.new('sm3')", [("hash", "RSA-SHA1", None, FIX), ("hash", "sm3", None, OPEN)]),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, 0x" + "f" * 5000 + ")", [("kdf", "PBKDF2", "SHA-256", OPEN)]),
]
CRYPTO = "import crypto from 'crypto'\n"
JAVASCRIPT = [
    (CRYPTO + "crypto.createHash('md5'); crypto.createHash(\"sha256\"); crypto.createHash(a); crypto.createHash('SHA-' + a); crypto.createHash('blake2b512')", [("hash", "MD5", None, FIX), ("hash", "SHA-256", None, OK), ("hash", "unknown", None, OPEN), ("hash", "unknown", None, OPEN), ("hash", "BLAKE2b", None, OK)]),
    ("import { createHash as h, createHmac } from 'node:crypto'\nh('sha1'); createHmac('sha256', k); createHmac('sha1', k); createHmac(a, k)", [("hash", "SHA-1", None, FIX), ("mac", "HMAC-SHA-256", None, OK), ("mac", "HMAC-SHA-1", None, PLAN), ("mac", "HMAC", None, OPEN)]),
    ("const { createHash: h, randomBytes } = require('crypto'); h('md5'); randomBytes(9)", [("hash", "MD5", None, FIX), ("random", "CSPRNG", None, OK)]),
    ("require('crypto').createHash('md5')", [("hash", "MD5", None, FIX)]),
    ("const h = require('crypto').createHash; h('md5')", [("hash", "MD5", None, FIX)]),
    ("import x, { createHash } from 'crypto'; x?.createHash('md5'); createHash('md5')", [("hash", "MD5", None, FIX)] * 2),
    ("import * as c from 'crypto'\nc.randomBytes(1)\nconst d = await import('crypto')\nd.randomBytes(1)", [("random", "CSPRNG", None, OK)] * 2),
    ("// crypto.createHash('md5')\n'crypto.createHash(\"md5\")'; `crypto.createHash('md5')`; /crypto.createHash('md5')/", []),
    ("crypto.createHash('md5'); const h = window.crypto.createHash('md5'); function f(crypto) { crypto.createCipher('des', p) }", []),
    ("const crypto = myThing(); crypto.createHash('md5'); crypto.subtle.digest('SHA-1', a)", []),
    ("const crypto = globalThis.crypto; crypto.subtle.digest('SHA-1', a); crypto.getRandomValues(a); window.crypto.randomUUID()", [("hash", "SHA-1", None, FIX), ("random", "CSPRNG", None, OK), ("random", "CSPRNG", None, OK)]),
    ("const crypto = require('node:crypto'); crypto.createHash('md5'); crypto.randomUUID()", [("hash", "MD5", None, FIX), ("random", "CSPRNG", None, OK)]),
    (CRYPTO + "crypto.createDiffieHellman(512); crypto.createDiffieHellman(2 * 1024); crypto.createDiffieHellman(prime)", [("key", "DH", "512-bit key", FIX), ("key", "DH", "2048-bit key", PLAN), ("key", "DH", None, PLAN)]),
    (CRYPTO + "crypto.createHash('RSA-SHA1'); crypto.createSign('RSA-SHA1'); crypto.createVerify('RSA-MD5'); crypto.createSign('RSA-SHA256'); crypto.createSign('sha256'); crypto.createSign(a)", [("hash", "RSA-SHA1", None, FIX), ("signature", "RSA-SHA1", None, FIX), ("signature", "RSA-MD5", None, FIX), ("signature", "RSA", "SHA-256", PLAN), ("signature", "unknown", "SHA-256", OPEN), ("signature", "unknown", None, OPEN)]),
    (CRYPTO + "crypto.createHmac('md5', k); crypto.pbkdf2Sync(p, s, 1e6, 64, 'md5'); crypto.pbkdf2Sync(p, s, 100 * 1000, 64, 'sha512'); crypto.pbkdf2Sync(p, s, 10 ** 4, 64, 'sha512'); crypto.pbkdf2Sync(p, s, 9 ** 99 ** 9, 64, 'sha512')", [("mac", "HMAC-MD5", None, FIX), ("kdf", "PBKDF2", "MD5, 1000000 iterations", FIX), ("kdf", "PBKDF2", "SHA-512, 100000 iterations", OK), ("kdf", "PBKDF2", "SHA-512, 10000 iterations", FIX), ("kdf", "PBKDF2", "SHA-512", OPEN)]),
    ("createHash('md5'); db.createHash('md5'); function createHmac(a) {}; a.crypto.createHash('md5')", []),
    ("import crypto from './crypto'\nimport { createHash } from 'other'\ncrypto.createHash('md5'); createHash('md5')", []),
    (CRYPTO + "crypto.createCipheriv('aes-256-gcm', k, iv); crypto.createDecipheriv('aes-128-cbc', k, iv); crypto.createCipheriv('AES-256-ECB', k, null); crypto.createCipheriv(a, k, iv)", [("cipher", "AES", "GCM, 256-bit key", OK), ("cipher", "AES", "CBC, 128-bit key", PLAN), ("cipher", "AES", "ECB, 256-bit key", FIX), ("cipher", "unknown", None, OPEN)]),
    (CRYPTO + "crypto.createCipheriv('des-ede3-cbc', k, iv); crypto.createCipheriv('rc4', k, ''); crypto.createCipheriv('bf-cbc', k, iv); crypto.createCipheriv('des', k, iv); crypto.createCipheriv('rc2-40-cbc', k, iv)", [("cipher", "3DES", "CBC", FIX), ("cipher", "RC4", None, FIX), ("cipher", "Blowfish", "CBC", FIX), ("cipher", "DES", None, FIX), ("cipher", "RC2", "CBC, 40-bit key", FIX)]),
    (CRYPTO + "crypto.createCipheriv('chacha20-poly1305', k, iv); crypto.createCipheriv('aes-128-ctr', k, iv); crypto.createCipheriv('aes-256-cbc-hmac-sha256', k, iv); crypto.createCipheriv('aes256', k, iv); crypto.createCipheriv('sm4-cbc', k, iv)", [("cipher", "ChaCha20-Poly1305", None, OK), ("cipher", "AES", "CTR, 128-bit key", OPEN), ("cipher", "AES", "CBC with HMAC, 256-bit key", OK), ("cipher", "AES", "CBC, 256-bit key", PLAN), ("cipher", "sm4-cbc", None, OPEN)]),
    (CRYPTO + "crypto.createCipher('aes-256-gcm', p); crypto.createDecipher(a, p)", [("cipher", "AES", "GCM, 256-bit key", FIX), ("cipher", "unknown", None, FIX)]),
    (CRYPTO + "crypto.pbkdf2Sync(p, s, 99_999, 64, 'sha512'); crypto.pbkdf2(p, s, 100000, 64, 'sha512', f); crypto.pbkdf2(p, s, 1e5, 64, d); crypto.pbkdf2(p, s, n, 64, 'sha1')", [("kdf", "PBKDF2", "SHA-512, 99999 iterations", FIX), ("kdf", "PBKDF2", "SHA-512, 100000 iterations", OK), ("kdf", "PBKDF2", "100000 iterations", OK), ("kdf", "PBKDF2", "SHA-1", OPEN)]),
    (CRYPTO + "crypto.scryptSync(p, s, 64); scrypt(p)", [("kdf", "scrypt", None, OK)]),
    (CRYPTO + "crypto.generateKeyPairSync('rsa', { modulusLength: 2047 }); crypto.generateKeyPair('rsa', { modulusLength: 2048 }, f); crypto.generateKeyPair('rsa', o, f)", [("key", "RSA", "2047-bit key", FIX), ("key", "RSA", "2048-bit key", PLAN), ("key", "RSA", None, PLAN)]),
    (CRYPTO + "crypto.generateKeyPair('ec', { namedCurve: 'secp256k1' }); crypto.generateKeyPair('dsa', { modulusLength: 2048 }); crypto.generateKeyPair('ed25519'); crypto.generateKeyPair(a); crypto.generateKeyPair('ml-kem-768')", [("key", "EC", "secp256k1", PLAN), ("key", "DSA", "2048-bit key", FIX), ("key", "Ed25519", None, PLAN), ("key", "unknown", None, OPEN), ("key", "ml-kem-768", None, OPEN)]),
    ("crypto.subtle.digest('SHA-1', a); window.crypto.subtle.digest({ name: 'SHA-256' }, a); crypto.subtle.digest(a, b)", [("hash", "SHA-1", None, FIX), ("hash", "SHA-256", None, OK), ("hash", "unknown", None, OPEN)]),
    ("const { subtle } = require('crypto').webcrypto; subtle.encrypt({ name: 'AES-CBC', iv }, k, a); subtle.encrypt({ name: 'AES-GCM', iv }, k, a); subtle.decrypt(o, k, a)", [("cipher", "AES", "CBC", PLAN), ("cipher", "AES", "GCM", OK), ("cipher", "unknown", None, OPEN)]),
    ("import { webcrypto } from 'crypto'; webcrypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 1024, hash: 'SHA-256' }, true, u)", [("key", "RSA", "1024-bit key, SHA-256, RSA-OAEP", FIX)]),
    ("crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, u); crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, u); crypto.subtle.importKey('raw', a, { name: 'HMAC', hash: { name: 'SHA-256' } }, false, u)", [("key", "AES", "GCM, 256-bit key", OK), ("key", "ECDSA", "P-256", PLAN), ("mac", "HMAC-SHA-256", None, OK)]),
    ("crypto.subtle.importKey('raw', p, 'PBKDF2', false, u); crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 1000, hash: 'SHA-256' }, k, 256); crypto.subtle.deriveKey({ name: 'ECDH', public: p }, k, o, true, u)", [("kdf", "PBKDF2", "SHA-256, 1000 iterations", FIX), ("key-exchange", "ECDH", None, PLAN)]),
    ("crypto.subtle.sign('RSASSA-PKCS1-v1_5', k, a); crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, s, a); crypto.subtle.sign('HMAC', k, a)", [("signature", "RSA", "RSASSA-PKCS1-v1_5", PLAN), ("signature", "ECDSA", "SHA-256", PLAN), ("mac", "HMAC", None, OPEN)]),
    ("subject.digest('SHA-1'); message.digest('SHA-1'); a.subtle.digest('SHA-1')", []),
    ("import jwt from 'jsonwebtoken'\njwt.sign(p, k, { algorithm: 'RS256' }); jwt.verify(t, k, { algorithms: ['HS256', a, 'none'] }); jwt.sign(p, k); jwt.verify(t, k, { algorithms })", [("signature", "RSA", "RS256", PLAN), ("mac", "HMAC-SHA-256", "HS256", OK), ("signature", "unknown", None, OPEN)]),
    ("jwt.sign(p, k, { algorithm: 'RS256' })\nimport { sign } from './x'\nsign(p, k, { algorithm: 'RS256' })", []),
    ("import bcrypt from 'bcryptjs'\nbcrypt.hash(p, 10); bcrypt.compare(p, h); bcrypt.genSaltSync(12)", [("kdf", "bcrypt", "cost 10", OK), ("kdf", "bcrypt", None, OK), ("kdf", "bcrypt", "cost 12", OK)]),
    ("bcrypt.hash(p, 10)", []),
    ("tls.connect({ minVersion: 'TLSv1.1' }); tls.connect({ port, 'minVersion': 'TLSv1.2' }); x({ secureProtocol: 'TLSv1_method' }); x({ secureProtocol: 'SSLv23_client_method' })", [("protocol", "TLS", "1.1", FIX), ("protocol", "TLS", "1.2", OK), ("protocol", "TLS", "1.0", FIX), ("protocol", "TLS", None, OPEN)]),
    ("x({ minVersion: '1.0' }); x({ minVersion: v }); a ? minVersion : 'TLSv1'; 'minVersion: TLSv1'; // minVersion: 'TLSv1'", []),
]


class DetectionTest(unittest.TestCase):
    def test_python(self):
        for source, expected in PYTHON:
            with self.subTest(source[:200]):
                self.assertCountEqual(python(source), expected)

    def test_javascript(self):
        for source, expected in JAVASCRIPT:
            with self.subTest(source):
                self.assertEqual(js(source), expected)

    def test_every_verdict_has_a_rating_and_a_rule(self):
        for rating, why, rule in crypto.VERDICTS.values():
            self.assertIn(rating, crypto.RATINGS)
            self.assertEqual(rule is not None, rating == FIX)
            self.assertTrue(why.endswith(".") and ". " not in why, why)
        self.assertEqual({rule for _, _, rule in crypto.VERDICTS.values()} - {None}, set(crypto.RULES))
        self.assertLessEqual({s for s in crypto.STRENGTHS.values()} - set(crypto.VERDICTS), {"mode", "iterations", "version"})


PLANTED = "Zx9_plainSECRETvalue42"
LEAKS = {
    "a.py": f"""import hmac,hashlib,jwt
from Crypto.Cipher import AES
from Crypto.PublicKey import ECC
from passlib.context import CryptContext
hmac.new(b"{PLANTED}", m, "sha256")
jwt.encode(p, "{PLANTED}", algorithm="HS256")
jwt.encode(p, k, algorithm="{PLANTED}")
AES.new(b"{PLANTED}", AES.MODE_GCM)
hashlib.pbkdf2_hmac("sha256", b"{PLANTED}", b"salt", 1000)
hashlib.md5(b"{PLANTED}")
db="postgres://u:{PLANTED}@host/db"; x=hashlib.sha1(db)
PASSWORD="{PLANTED}"; hashlib.sha256(PASSWORD)
hashlib.new("{PLANTED}")
hashlib.pbkdf2_hmac("{PLANTED}", p, s, 1000)
ECC.generate(curve="{PLANTED}")
CryptContext(["{PLANTED}"])
hashlib.md5(b"{PLANTED}")  # openaunt:ignore
""",
    "key.py": f'import hashlib\nKEY = """{HEADER.format("RSA PRIVATE " + "KEY")}\nMIIEpAIBAAKCAQEA\n{PLANTED}=="""; H = hashlib.sha1(KEY)\n',
    "b.js": f"""const crypto=require('crypto'); const jwt=require('jsonwebtoken');
jwt.sign(p, '{PLANTED}', {{algorithm:'HS256'}});
jwt.sign(p, k, {{algorithm:'{PLANTED}'}});
crypto.createHmac('sha256', '{PLANTED}');
crypto.createCipheriv('aes-256-cbc', '{PLANTED}', iv);
crypto.createCipheriv('aes-256-{PLANTED}', k, iv);
crypto.createCipheriv('aes-256-{PLANTED.replace("_", "")}', k, iv);
crypto.createCipher('{PLANTED}', p);
crypto.generateKeyPairSync('ec', {{namedCurve:'{PLANTED}'}});
crypto.subtle.encrypt('AES-{PLANTED}', k, a);
https.request({{key:'{PLANTED}', minVersion:'TLSv1'}});
""",
    "c.key": f"{HEADER.format(PLANTED)}\n{PLANTED}\n",
    "d.pem": f"{PRIVATE}{PLANTED}\n",
    "e.p12": PLANTED,
    "id_rsa": PLANTED,
}


class ScanTest(unittest.TestCase):
    def scan(self, files):
        return scan_crypto(temp_repo(self, files))

    def test_an_asset_and_its_finding(self):
        result = self.scan({"src/a.py": "import hashlib\n\n  \nif a:\n    hashlib.md5(b)  # c\n    hashlib.sha256(b)\n"})
        why = "MD5 is broken, because different inputs with the same hash can be made."
        shared = {"file": "src/a.py", "line": 5, "snippet": "hashlib.md5(b)  # c"}
        self.assertEqual(result["assets"][0], {**shared, "kind": "hash", "algorithm": "MD5", "detail": None, "library": "hashlib.md5", "rating": FIX, "why": why})
        self.assertEqual(result["findings"], [{**shared, "severity": "minor", "category": "security", "title": "Broken hash function: MD5", "body": f"{why} {crypto.RULES['OC-CRYPTO-001'].body}", "rule": "OC-CRYPTO-001", "cwe": "CWE-328"}])
        self.assertEqual((len(result["assets"]), result["skipped"], result["errors"]), (2, [], []))

    def test_lines_and_order(self):
        files = {"b.py": "import hashlib, ssl\r\n\r\n(hashlib\r\n .md5(a))\r\nssl.PROTOCOL_TLSv1\r\n", "a.ts": "import { createHash } from 'crypto'\n\ncreateHash(\n  'md5')\n"}
        root = temp_repo(self, files)
        result = scan_crypto(root)
        self.assertEqual([(f["file"], f["line"], f["severity"]) for f in result["findings"]], [("a.ts", 3, "minor"), ("b.py", 4, "minor"), ("b.py", 5, "major")])
        self.assertEqual(scan_crypto(root), result)

    def test_test_code_is_minor(self):
        source = "import ssl\nssl.PROTOCOL_TLSv1\n"
        findings = self.scan({"tests/a.py": source, "test_a.py": source, "a.py": source, "fixtures/a.key": PRIVATE, "a.key": PRIVATE})["findings"]
        self.assertEqual({f["file"]: f["severity"] for f in findings}, {"tests/a.py": "minor", "test_a.py": "minor", "a.py": "major", "fixtures/a.key": "minor", "a.key": "major"})
        self.assertTrue(all(("test or example code" in f["body"]) == (f["severity"] == "minor") for f in findings))

    def test_the_ignore_marker_keeps_the_asset(self):
        files = {"a.py": "import hashlib\nhashlib.md5(a)  # openaunt:ignore\nhashlib.md5(a)\n", "a.js": "require('crypto').createHash('md5') // openaunt:ignore\n", "a.key": f"{PRIVATE} openaunt:ignore\n"}
        result = self.scan(files)
        self.assertEqual([a["file"] for a in result["assets"]], ["a.js", "a.key", "a.py", "a.py"])
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("a.py", 3)])
        self.assertEqual(result["skipped"], [{"path": "a.js", "reason": "1 finding(s) suppressed by an ignore comment"}, {"path": "a.py", "reason": "1 finding(s) suppressed by an ignore comment"}, {"path": "a.key", "reason": "1 finding(s) suppressed by an ignore comment"}])

    def test_key_and_certificate_files(self):
        def pem(label):
            return f"{HEADER.format(label)}\nSECRETBODY\n"

        files = {
            "a.pem": pem("CERTIFICATE"), "b.key": pem("PRIVATE " + "KEY"), "c.PEM": pem("EC PRIVATE " + "KEY"), "d.key": pem("ENCRYPTED PRIVATE " + "KEY"), "e.pem": pem("PUBLIC KEY"), "f.pem": pem("RSA PUBLIC KEY"),
            "g.pem": pem("EC PARAMETERS"), "h.p12": b"\x30\x82SECRETBODY", "i.jks": b"\xfe\xedSECRETBODY", "j.crt": b"\x30\x82SECRETBODY", "k.key": "SECRETBODY", "l.pem": f"SECRETBODY\n{PRIVATE}\n", "m.pem": f"{PRIVATE}SECRETBODY", "n.pfx": "", "key.txt": PRIVATE,
        }  # fmt: skip
        result = self.scan(files)
        found = {a["file"]: (a["kind"], a["algorithm"], a["detail"], a["rating"]) for a in result["assets"]}
        expected = {
            "a.pem": ("certificate", "unknown", "certificate", OPEN), "b.key": ("key", "unknown", "private key", FIX), "c.PEM": ("key", "EC", "private key", FIX), "d.key": ("key", "unknown", "encrypted private key", FIX),
            "e.pem": ("key", "unknown", "public key", OPEN), "f.pem": ("key", "RSA", "public key", PLAN), "g.pem": ("key", "EC", "ec parameters", OPEN), "h.p12": ("key", "unknown", None, OPEN), "i.jks": ("key", "unknown", None, OPEN),
            "j.crt": ("certificate", "unknown", None, OPEN), "k.key": ("key", "unknown", None, OPEN), "l.pem": ("key", "RSA", "private key", FIX), "m.pem": ("key", "RSA", "private key", FIX), "n.pfx": ("key", "unknown", None, OPEN),
        }  # fmt: skip
        self.assertEqual(found, expected)
        self.assertEqual({(f["file"], f["severity"], f["cwe"], f["snippet"]) for f in result["findings"]}, {(name, "major", "CWE-321", "-----BEGIN … PRIVATE KEY-----") for name in ("b.key", "c.PEM", "d.key", "l.pem", "m.pem")})
        self.assertNotIn("SECRETBODY", json.dumps(result))

    def test_a_literal_key_is_in_no_field(self):
        result = self.scan(LEAKS)
        count = Counter(a["file"] for a in result["assets"])
        self.assertEqual(count, {"a.py": 13, "key.py": 1, "b.js": 10, "c.key": 1, "d.pem": 1, "e.p12": 1, "id_rsa": 1})
        document = to_cbom(result["assets"], "a")
        for text in (json.dumps(result), json.dumps(document)):
            for planted in (PLANTED, PLANTED.upper(), PLANTED.replace("_", "")):
                self.assertNotIn(planted.lower(), text.lower())
        self.assertTrue(all(a["rating"] == OPEN for a in result["assets"] if a["algorithm"] == "unknown" and a["file"] == "a.py"))
        # What is not a key is still there.
        self.assertIn('hmac.new(b"[redacted]", m, "sha256")', [a["snippet"] for a in result["assets"]])

    def test_a_short_literal_is_not_in_a_snippet(self):
        result = self.scan({"a.js": "const { createCipher } = require('crypto');\ncreateCipher('des', 'hunter2');\n", "b.py": 'import hashlib\nhashlib.md5(b"hunter2")\n'})
        self.assertEqual({f["snippet"] for f in result["findings"]}, {"createCipher('des', '[redacted]');", 'hashlib.md5(b"[redacted]")'})
        self.assertNotIn("hunter2", json.dumps(result))

    def test_only_the_name_of_an_algorithm_is_shown(self):
        for name in ("whirlpool", "ripemd160", "camellia-256-cbc", "sha512_crypt", "ML-KEM-768", "SM3"):
            self.assertEqual(crypto._canonical(name), name)
        for name in (None, "", "hunter2", "aes-secret", "2048", "sha12345", "sha\n256", "a" * 41, "sha" + "-" * 40, "md5\u202e"):
            self.assertEqual(crypto._canonical(name), "unknown", name)

    def test_a_lone_carriage_return_ends_a_line(self):
        [asset] = self.scan({"a.py": "import hashlib\r# openaunt:ignore\rhashlib.md5(a)\r\nb\n"})["assets"]
        self.assertEqual((asset["line"], asset["snippet"]), (3, "hashlib.md5(a)"))

    def test_the_header_of_a_key_can_be_on_a_later_line(self):
        files = {
            "a.pem": f"Bag Attributes\n    friendlyName: x\n\n{PRIVATE}\nSECRETBODY\n", "b.pem": f"\r\n{PRIVATE}\r\n", "c.pem": PRIVATE.encode("utf-16"), "d.pem": f"{HEADER.format('CERTIFICATE')}\nx\n{HEADER.format('END')}\n{PRIVATE}\n",
            "e.pem": "\n" * 19 + PRIVATE, "f.pem": "\n" * 20 + PRIVATE, "g.pem": f"\n{PRIVATE} openaunt:ignore\n", "x/id_ed25519": HEADER.format("OPENSSH PRIVATE " + "KEY"), "x/id_ed25519.pub": PRIVATE, "my_id_rsa": PRIVATE, "id_ecdsa": "SECRETBODY",
        }  # fmt: skip
        result = self.scan(files)
        self.assertEqual({a["file"]: (a["line"], a["rating"]) for a in result["assets"]}, {"a.pem": (4, FIX), "b.pem": (2, FIX), "c.pem": (1, FIX), "d.pem": (4, FIX), "e.pem": (20, FIX), "f.pem": (1, OPEN), "g.pem": (2, FIX), "x/id_ed25519": (1, FIX), "id_ecdsa": (1, OPEN)})
        self.assertEqual([f["file"] for f in result["findings"]], ["a.pem", "b.pem", "c.pem", "d.pem", "e.pem", "x/id_ed25519"])
        self.assertNotIn("SECRETBODY", json.dumps(result))
        self.assertNotIn("friendlyName", json.dumps(result))

    def test_vendored_files_are_skipped(self):
        files = {"vendor/a.py": "import hashlib\nhashlib.md5()", "dist/a.js": "require('crypto').createHash('md5')", "node_modules/a/k.pem": PRIVATE}
        result = self.scan(files)
        self.assertEqual((result["assets"], result["findings"], {s["path"]: s["reason"] for s in result["skipped"]}), ([], [], dict.fromkeys(files, "vendored")))

    def test_the_limits_on_results(self):
        files = {f"{name}.py": "import hashlib\n" + "hashlib.sha256()\n" * 60 + "hashlib.md5()\n" * 60 for name in "abc"}
        with mock.patch.object(crypto, "MAX_ASSETS", 200), mock.patch("openaunt.scanners.sast.MAX_FINDINGS", 120):
            result = self.scan(files)
        self.assertEqual(summarise_crypto(result["assets"])["byRating"], {FIX: 180, PLAN: 0, OPEN: 0, OK: 20})
        self.assertEqual(len(result["findings"]), 120)
        left_out = [(s["path"], s["reason"].partition(" ")[0]) for s in result["skipped"]]
        self.assertEqual(left_out, [("a.py", "10"), ("b.py", "10"), ("c.py", "10"), ("c.py", "30"), ("uses of cryptography", "160")])

    def test_one_file_does_not_take_the_others_with_it(self):
        with mock.patch.object(crypto._Source, "max_steps", 500), mock.patch.object(docstrings, "MAX_STEPS", 500):
            result = self.scan({"a.js": "a;" * 1000, "b.js": "require('crypto').createHash('md5')"})
            self.assertEqual(crypto.check_python("a = 1\n" * 1000), ("too much work to scan", None))
        self.assertEqual(([a["file"] for a in result["assets"]], result["skipped"]), (["b.js"], [{"path": "a.js", "reason": "too much work to scan"}]))
        with mock.patch.object(crypto, "js_uses", side_effect=[MemoryError, [crypto.Use("hash", "MD5", "a", 1)]]):
            result = self.scan({"a.js": "a", "b.js": "b"})
        self.assertEqual(([a["file"] for a in result["assets"]], result["skipped"]), (["b.js"], [{"path": "a.js", "reason": "needs too much memory to scan"}]))

    def test_text_is_clean_and_has_no_secrets(self):
        source = f"import hashlib\nhashlib.new('a\u202eb\\x1bc', '{TOKEN}') #\x1b[31m\nhashlib.new('{'x' * 300}'); hashlib.new('{TOKEN}')\n"
        result = self.scan({"a.py": source, "a.js": f"import crypto from 'crypto'\ncrypto.createHash('\u202e{'y' * 500}') // {TOKEN}\n"})
        text = json.dumps(result, ensure_ascii=False)
        for unwanted in ("\u202e", "\x1b", TOKEN):
            self.assertNotIn(unwanted, text)
        self.assertEqual({len(a["algorithm"]) <= 200 and len(a["snippet"]) <= 200 for a in result["assets"]}, {True})
        self.assertEqual({a["algorithm"] for a in result["assets"]}, {"unknown"})

    def test_files_that_cannot_be_scanned_are_skipped(self):
        files = {"a.min.js": "x", "b.js": "crypto.createHash('md5')}", "c.py": "def", "d.py": "a\n" + " " * MEGABYTE, "e.js": "a\0", "f.py": "# DO NOT EDIT\nimport hashlib\nhashlib.md5()", "h.py": "a" + ".b" * 100_000}
        result = self.scan(files)
        reasons = {s["path"]: s["reason"] for s in result["skipped"]}
        self.assertEqual(reasons, {"a.min.js": "generated", "b.js": "brackets do not balance", "c.py": "syntax error", "d.py": "over 1 MB", "e.js": "binary", "f.py": "generated", "h.py": "generated"})
        self.assertEqual(result["assets"], [])

    def test_only_tracked_files_inside_the_repository_are_read(self):
        root = temp_repo(self, {".gitignore": "ignored.key\n", "in/a.key": PRIVATE})
        write(root, {"ignored.key": PRIVATE, "untracked.key": PRIVATE, "outside.key": PRIVATE, "real/b.key": PRIVATE})
        blob = git(root, "rev-parse", "HEAD:in/a.key").strip()
        git(root, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.key")
        if os.name == "nt":
            git(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},linked/b.key")
            junction(os.path.join(root, "linked"), os.path.join(root, "real"))
        result = scan_crypto(root)
        self.assertEqual([a["file"] for a in result["assets"]], ["in/a.key"])
        self.assertEqual([s["path"] for s in result["skipped"]], ["link.key", *(["linked/b.key"] if os.name == "nt" else [])])

    def test_paths_that_lead_out_are_refused_before_any_file_system_call(self):
        root = os.path.realpath(temp_repo(self, {"a.key": PRIVATE}))
        with mock.patch.object(crypto, "in_place", side_effect=AssertionError("used")), mock.patch.object(crypto.os, "lstat", side_effect=AssertionError("used")):
            for name in ["../x.key", "a/../../x.key", "/x.key", "//host/share/x.key", "\\\\host\\share\\x.key", "C:/x.key"]:
                self.assertEqual(crypto._first_lines(root, name), ("path is outside the repository", []), name)
        self.assertEqual(crypto._first_lines(root, "a.key"), (None, [PRIVATE]))


class SummaryAndCbomTest(unittest.TestCase):
    SOURCE = (
        "import hashlib, hmac, ssl, os, jwt\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "hashlib.md5(a)\nhashlib.sha256(a)\nhmac.new(k, m, 'sha256')\nssl.PROTOCOL_TLSv1_2\nos.urandom(1)\nrsa.generate_private_key(65537, 2048)\n"
        "Cipher(algorithms.AES256(k), modes.GCM(a))\nCipher(algorithms.AES(k), modes.CBC(a))\nhashlib.new(a)\njwt.encode(a, k, 'ES256')\n"
    )

    def test_the_summary(self):
        assets = scan_crypto(temp_repo(self, {"a.py": self.SOURCE, "a.pem": HEADER.format("CERTIFICATE")}))["assets"]
        summary = {
            "total": 11,
            "byRating": {FIX: 1, PLAN: 3, OPEN: 2, OK: 5},
            "byKind": {"certificate": 1, "cipher": 2, "hash": 3, "key": 1, "mac": 1, "protocol": 1, "random": 1, "signature": 1},
            "byAlgorithm": {"AES": 2, "CSPRNG": 1, "ECDSA": 1, "HMAC-SHA-256": 1, "MD5": 1, "RSA": 1, "SHA-256": 1, "TLS": 1, "unknown": 2},
        }
        self.assertEqual(summarise_crypto(assets), summary)
        self.assertEqual(summarise_crypto([]), {"total": 0, "byRating": dict.fromkeys((FIX, PLAN, OPEN, OK), 0), "byKind": {}, "byAlgorithm": {}})

    def test_the_cbom(self):
        assets = scan_crypto(temp_repo(self, {"a.py": self.SOURCE, "a.pem": HEADER.format("CERTIFICATE"), "b.key": PRIVATE}))["assets"]
        document = to_cbom(assets, "app", serial_number=SERIAL)
        self.assertEqual((document["bomFormat"], document["specVersion"], document["serialNumber"], document["metadata"]["component"]["name"]), ("CycloneDX", "1.6", SERIAL, "app"))
        self.assertEqual({c["type"] for c in document["components"]}, {"cryptographic-asset"})
        self.assertEqual([c["evidence"] for c in document["components"]], [{"occurrences": [{"location": a["file"], "line": a["line"]}]} for a in assets])
        self.assertEqual(len({c["bom-ref"] for c in document["components"]}), len(assets))
        properties = {(a["file"], a["line"]): c["cryptoProperties"] for a, c in zip(assets, document["components"])}
        self.assertEqual(properties["a.pem", 1], {"assetType": "certificate"})
        self.assertEqual(properties["b.key", 1], {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}})
        self.assertEqual(properties["a.py", 4], {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}})
        self.assertEqual(properties["a.py", 7], {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.2"}})
        self.assertEqual(properties["a.py", 9], {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "key", "size": 2048}})
        self.assertEqual(properties["a.py", 10], {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm"}})
        self.assertEqual(properties["a.py", 11]["algorithmProperties"], {"primitive": "block-cipher", "mode": "cbc"})
        self.assertIn({"name": "openaunt:rating", "value": FIX}, document["components"][1]["properties"])
        self.assertEqual(document, to_cbom(assets, "app", serial_number=SERIAL))


class HostileInputTest(unittest.TestCase):
    def test_random_input_never_raises(self):
        words = """( ) [ ] { } < > => = : ; , . ?. + - ' " ` ${ # // import from as require( 'crypto' "crypto" 'jsonwebtoken' crypto createHash createHmac createCipheriv createCipher generateKeyPair pbkdf2 subtle digest
            importKey 'md5' 'aes-256-cbc' {name: modulusLength: hash: 1024 1e9 minVersion: 'TLSv1' jwt sign algorithms: const await hashlib md5 hmac new ssl TLSVersion Cipher algorithms modes AES ECB random token ( ( ) )""".split()
        words += ["\n", " ", "\r", "\0", "é", "\u2028", "\ud800", "import hashlib, hmac, ssl, jwt, random\n", "from cryptography.hazmat.primitives.ciphers import *\n", "0x" + "f" * 9000]
        chance = random.Random(1)
        start = time.monotonic()
        # Files that parse, with random calls.
        names = ["hashlib.new", "hmac.new", "h.PBKDF2HMAC", "h.HKDF", "c.Cipher", "a.AES", "m.ECB", "jwt.encode", "jwt.decode", "D.DES.new", "D.AES.new", "rsa.generate_private_key", "ec.generate_private_key", "paramiko.RSAKey.generate", "CryptContext", "AESGCM.generate_key"]
        values = ["1", "-1", "'md5'", "'\\ud800'", "x", "None", "[]", "['none', 1, x]", "*x", "0x" + "f" * 9000, "''", "hashlib.sha1", "m.CBC(1)", "a.AES", "{}", "lambda: 1"]
        keywords = ["mode", "algorithm", "key_size", "iterations", "digestmod", "schemes", "bits", "curve", "bit_length", "algorithms", "name"]
        imports = "import hashlib, hmac, jwt, paramiko\nfrom Crypto import Cipher as D\nfrom passlib.context import CryptContext\nfrom cryptography.hazmat.primitives.asymmetric import rsa, ec\nimport cryptography.hazmat.primitives.ciphers as c\nfrom cryptography.hazmat.primitives.ciphers import algorithms as a, modes as m\nimport cryptography.hazmat.primitives.kdf.hkdf as h\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        parsed = 0
        for i in range(6000):
            source = chance.choice(["", " "]).join(chance.choices(words, k=chance.randrange(60)))
            scanned = js_source(source, chance.choice(["a.js", "a.ts", "a.tsx"]))
            uses = list(crypto.js_uses(scanned)) if scanned else []
            uses += crypto.check_python(source)[1]
            calls = [f"{chance.choice(names)}({', '.join([*chance.choices(values, k=chance.randrange(4)), *(f'{k}={v}' for k, v in zip(chance.sample(keywords, chance.randrange(3)), chance.choices([v for v in values if v[0] != '*'], k=3)))])})" for _ in range(3)]
            reason, found = crypto.check_python(imports + "\n".join(calls))
            parsed += reason is None
            json.dumps(to_cbom([crypto._asset("a", use, "")[0] for use in [*uses, *found]], "a"))
        self.assertGreater(parsed, 5000)
        self.assertLess(time.monotonic() - start, 90)

    def test_large_input_takes_a_limited_time(self):
        units = [
            "crypto.createHash(", "crypto.createHash('md5'),", "crypto.subtle.digest({name:", "crypto.generateKeyPair('rsa',{modulusLength:", "jwt.sign({algorithms:[", "x({minVersion:'TLSv1'}),", "a.crypto.", "'crypto',",
            "{", "(", "'", "a?.", "require('crypto').", "{a,b}from'crypto';", "a={b:require('crypto')},", "crypto.pbkdf2(a,b,1,2,'sha1'),", "'crypto'", "'child_process',",
        ]  # fmt: skip
        for unit in units:
            source = "import crypto from 'crypto'; import jwt from 'jsonwebtoken';" + (unit * (MEGABYTE // len(unit)))
            opened = [c for c in unit if c in "([{"]
            balanced = unit * (MEGABYTE // (len(unit) * 2)) + "a" + "".join({"(": ")", "[": "]", "{": "}"}[c] for c in reversed(opened)) * (MEGABYTE // (len(unit) * 2))
            for text in (source, balanced):
                start = time.monotonic()
                scanned = js_source(text)
                if scanned:
                    with contextlib.suppress(docstrings.TooManySteps):
                        crypto._add("a.js", [text], list(crypto.js_uses(scanned)), {"assets": [], "findings": [], "skipped": []})
                self.assertLess(time.monotonic() - start, 40, unit)

    def test_nested_imports_take_a_limited_time(self):
        for module in ("crypto", "child_process"):
            unit = f"}}from'{module}'"
            count = MEGABYTE // (len(unit) + 1)
            start = time.monotonic()
            with self.assertRaises(docstrings.TooManySteps):
                list(crypto.js_uses(js_source("{" * count + unit * count)))
            self.assertLess(time.monotonic() - start, 40, module)

    def test_many_findings_on_one_line_take_linear_time(self):
        uses = "".join(f"crypto.pbkdf2(p,s,{i});" for i in range(38_000))
        # Without the blank lines it would count as minified.
        root = temp_repo(self, {"a.js": f"import crypto from 'crypto';{uses}" + "\n" * 4000})
        start = time.process_time()
        result = scan_crypto(root)
        self.assertLess(time.process_time() - start, 20)
        self.assertEqual((len(result["assets"]), len(result["findings"])), (20_000, 50))

    def test_large_python_takes_a_limited_time(self):
        imports = "import hashlib, random, hmac\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n" + "\n" * 4000
        size = MEGABYTE - 5000
        sources = {
            "calls.py": "hashlib.md5();" * (size // 14), "fields.py": 'x = f"' + "{a}" * (size // 3 - 10) + '"', "tokens.py": "token=random.random();" * (size // 22), "nested.py": "hmac.new(1,2," * 90 + "a" + ")" * 90,
            "sum.py": "token=" + "random.random()+" * 5000 + "1", "ciphers.py": "Cipher(algorithms.AES(k),modes.ECB());" * (size // 38), "chain.py": "a.b.c.d.e.f.g.h.i.j.k;" * (size // 22), "names.py": f"import {'a' * (size // 2)} as q\n" + "q.x();" * (size // 12),
        }  # fmt: skip
        root = temp_repo(self, {name: imports + text for name, text in sources.items()})
        start = time.monotonic()
        result = scan_crypto(root)
        self.assertLess(time.monotonic() - start, 200)
        paths = {a["file"] for a in result["assets"]} | {s["path"] for s in result["skipped"]}
        self.assertLessEqual({"calls.py", "nested.py", "ciphers.py", "sum.py"}, paths)

    def test_the_module_is_valid_in_python_3_11(self):
        check_syntax(self, "crypto")


if __name__ == "__main__":
    unittest.main()
