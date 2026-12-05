'''
Functions and classes for dealing with a checked-in file,
protected.yaml, which stores secret data securely.

There are two public classes: KeyFile, and Creds.

Two object formats exist. The legacy (X25519) format (NaCl SealedBox,
object version byte 0, pwdkm v0-v2) is read-only. The post-quantum (PQ)
format (HPKE with X-Wing, object version byte 3, pwdkm v3) is the only
one written. A file never mixes the two.
'''
import os
import re
import hmac
import base64
import collections
import datetime
import hashlib
import struct
from io import StringIO

import attr
import nacl.public  # legacy (X25519) reads only
import nacl.exceptions
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import schema
import ruamel.yaml
from ._vendor.dictutils import OMD
from ._vendor.fileutils import atomic_save


_VALID_NAME_RE = re.compile(r"^[A-Za-z][-_A-Za-z0-9]*\Z")


class PPError(Exception):
    pass


class PPKeyError(PPError, KeyError):
    pass


# _coerce to handle ruamel type switcheroo
def _coerce(type_, sub_schema):
    return schema.And(schema.Use(type_), sub_schema)


def _as_d(sub_schema): return _coerce(dict, sub_schema)
def _as_l(sub_schema): return _coerce(list, sub_schema)


_PRINTABLE_NAME_RE = r"^[^\x00-\x1f\x7f-\x9f]+\Z"

# x-* keys are annotations: preserved verbatim, never interpreted. They
# are the only extension point (root, custodian, and domain meta levels).
_ANNOTATION_KEY = schema.Regex(r'^x-[^\x00-\x1f\x7f-\x9f]*\Z')

# the schema library stops at the first key schema a key matches, so
# domain names exclude the reserved meta and x- prefixes
_DOMAIN_NAME_RE = r"^(?!meta)(?!x-)[^\x00-\x1f\x7f-\x9f]+\Z"

_FILE_SCHEMA = schema.Schema(_as_d(
{
    "audit-log": _as_l([str]),
    "key-custodians": _as_d({
        schema.Optional(schema.Regex(_PRINTABLE_NAME_RE)): _as_d({
            "pwdkm": str,
            schema.Optional("pwdkm-created"): str,
            schema.Optional("pwdkm-next"): str,
            schema.Optional("pwdkm-next-created"): str,
            schema.Optional("pwdkm-prev"): str,
            schema.Optional("pwdkm-prev-created"): str,
            schema.Optional(_ANNOTATION_KEY): object,
        }),
    }),
    schema.Optional(_ANNOTATION_KEY): object,
    schema.Optional(schema.Regex(_DOMAIN_NAME_RE)): _as_d({
        "meta": _as_d({
            "owners": _as_d({schema.Optional(schema.Regex(_PRINTABLE_NAME_RE)): str}),
            schema.Optional("owners-prev"): _as_d(
                {schema.Optional(schema.Regex(_PRINTABLE_NAME_RE)): str}),
            "public-key": str,
            schema.Optional(_ANNOTATION_KEY): object,
        }),
        schema.Optional(schema.Regex("^secret-[A-Za-z][-_A-Za-z0-9]*$")): str,
    }),
}))

_SCHEMA_ERROR_MAX = 300


def _summarize_schema_error(se):
    '''
    One short line from a SchemaError. The schema library appends the repr
    of the offending data ("Wrong key 'k' in {...}", up to the whole file),
    which is dropped; whatever else it quotes is capped.
    '''
    msg = ' '.join(str(se).split())
    msg = re.sub(r"(Wrong keys? .+?) in \{.*", r'\1', msg)
    if len(msg) > _SCHEMA_ERROR_MAX:
        msg = msg[:_SCHEMA_ERROR_MAX] + '...'
    return msg


def _check_domain_name(name):
    'refuse domain names that would not read back from the file as a domain'
    if name.startswith('x-'):
        reason = 'names starting with "x-" are reserved for annotations'
    elif name.startswith('meta'):
        reason = ('names starting with "meta" cannot be read back by any'
                  ' pocket_protector release')
    elif name in ('key-custodians', 'audit-log'):
        reason = 'that name is a reserved key of the protected file'
    elif not re.match(_DOMAIN_NAME_RE, name):
        reason = 'names must be non-empty and free of control characters'
    else:
        return
    raise PPError('invalid domain name %r: %s' % (name, reason))


# KDF difficulty levels (opslimit, memlimit in bytes)
KDF_SENSITIVE = (4, 268435456)  # ~0.8s, 256 MiB - production default
KDF_INTERACTIVE = (2, 67108864)  # ~0.1s, 64 MiB - dev/testing

# Load-time bounds for stored KDF cost parameters. A hostile edit to
# protected.yaml must not be able to OOM/stall a loader (PP-003).
KDF_OPSLIMIT_MAX = 4
KDF_MEMLIMIT_MAX = 1073741824  # 1 GiB
KDF_OPSLIMIT_MIN = 1
KDF_MEMLIMIT_MIN = 8192

# Load-time ceilings for hostile protected.yaml (audit YAML-DOS-001): the
# format never uses anchors/aliases and nests at most ~4 levels.
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB; ~1.6 KB per PQ secret gives room for ~6,000 secrets
MAX_YAML_DEPTH = 100

# Raw key passphrase format: P<64 hex chars>P
# When passphrase has sufficient entropy, KDF can be bypassed entirely.
_RAW_KEY_RE = re.compile(r'^P([0-9a-f]{64})P$')
KDF_RAW_KEY = 'raw'  # sentinel for raw-key custodians

# Module-level KDF defaults: legacy pwdkm v0 custodians derive with these,
# and new passphrase keys store them explicitly.
OPSLIMIT = KDF_SENSITIVE[0]
MEMLIMIT = KDF_SENSITIVE[1]

# Post-quantum (PQ) format: HPKE with X-Wing (ML-KEM-768 + X25519),
# draft-connolly-cfrg-xwing-kem.
_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256,
                    hpke.AEAD.CHACHA20_POLY1305)
_XWING_PK_SIZE = 1216
_MLKEM768_PK_SIZE = 1184
_V_LEGACY, _V_PQ = 0, 3
_PWDKM_V3_SIZE = 1242

_LEGACY_WRITE_MSG = (
    'cannot {action}: {path} uses the legacy (X25519) format, which this'
    ' release reads but no longer writes. To move it to the post-quantum'
    ' (PQ) format, each key custodian runs `pprotect rotate stage`, then'
    ' owners run `pprotect rotate apply`. To keep writing the legacy format,'
    ' use pocket_protector 26.4.4 or a later 26.4.x release; those work'
    ' until `pprotect rotate apply` converts the file.')

_MIXED_MSG = (
    '{path} mixes legacy (X25519) and post-quantum (PQ) format objects'
    ' ({detail}); a PQ-format file never accepts legacy-format objects.'
    ' Was a branch from before `pprotect rotate apply` merged?')

_DECRYPT_FAILED_MSG = 'decryption failed: wrong key, or tampered or misplaced ciphertext'


def _env_flag(name, default=False):
    'parse a boolean env var: only 1/true/yes (case-insensitive) enable'
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ('1', 'true', 'yes')


def _now_str():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


# NOTE: this is a public class since it must be passed in
@attr.s(frozen=True)
class Creds(object):
    "Stores credentials used to open a KeyFile"
    name = attr.ib(validator=attr.validators.instance_of(str))
    passphrase = attr.ib(validator=attr.validators.instance_of(str))
    name_source = attr.ib(default=None)
    passphrase_source = attr.ib(default=None)

    @classmethod
    def from_env(cls, prefix=None):
        """Create Creds from environment variables.

        Args:
            prefix: Env var prefix (e.g. 'MYAPP' reads MYAPP_USER / MYAPP_PASSPHRASE).
                    If None, falls back to PPROTECT_ENV_PREFIX env var, then 'PPROTECT'.

        Returns:
            Creds with name and passphrase from env vars, or empty strings if unset.
            name_source and passphrase_source record which env vars were consulted.
        """
        if prefix is None:
            prefix = os.getenv('PPROTECT_ENV_PREFIX', 'PPROTECT')
        user_var = prefix + '_USER'
        pass_var = prefix + '_PASSPHRASE'
        return cls(
            name=os.getenv(user_var, ''),
            passphrase=os.getenv(pass_var, ''),
            name_source='env var: %s' % user_var,
            passphrase_source='env var: %s' % pass_var,
        )


def _kdf(creds, salt, opslimit=None, memlimit=None):
    name = creds.name.encode('utf8')
    passphrase = creds.passphrase.encode('utf8')

    valet_key = hashlib.sha512(passphrase + salt + name).digest()
    # valet key can be used to share credentials
    # without exposing password
    ops = opslimit if opslimit is not None else OPSLIMIT
    mem = memlimit if memlimit is not None else MEMLIMIT
    # byte-identical to libsodium's crypto_pwhash_argon2id (lanes=1, KiB)
    return Argon2id(salt=hashlib.sha512(salt + name).digest()[:16], length=32,
                    iterations=ops, lanes=1, memory_cost=mem // 1024).derive(valet_key)


def _kdf_raw(creds, salt):
    '''Derive key directly from high-entropy passphrase (P<64hex>P format).
    No argon2 — the passphrase IS the entropy.'''
    name = creds.name.encode('utf8')
    passphrase = creds.passphrase.encode('utf8')
    return hashlib.sha512(passphrase + salt + name).digest()[:32]


def generate_raw_passphrase():
    '''Generate a P<64hex>P raw-key passphrase with 256 bits of entropy.'''
    return 'P' + os.urandom(32).hex() + 'P'


def is_raw_passphrase(passphrase):
    '''Check if passphrase matches the P<64hex>P raw-key format.'''
    return bool(_RAW_KEY_RE.match(passphrase))


def _xwing_keypair(seed):
    'X-Wing KeyGen from a 32-byte seed: (private key, 1216-byte public key)'
    if len(seed) != 32:
        raise PPError('invalid post-quantum (PQ) key seed')
    expanded = hashlib.shake_256(seed).digest(96)
    mlkem_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    x25519_key = x25519.X25519PrivateKey.from_private_bytes(expanded[64:])
    public = (mlkem_key.public_key().public_bytes_raw()
              + x25519_key.public_key().public_bytes_raw())
    return hpke.MLKEM768X25519PrivateKey(mlkem_key, x25519_key), public


def _xwing_private_key(seed):
    return _xwing_keypair(seed)[0]


def _xwing_public_bytes(seed):
    return _xwing_keypair(seed)[1]


def _xwing_public_key(pk_bytes):
    if len(pk_bytes) != _XWING_PK_SIZE:
        raise PPError('invalid post-quantum (PQ) public key')
    try:
        return hpke.MLKEM768X25519PublicKey(
            mlkem.MLKEM768PublicKey.from_public_bytes(pk_bytes[:_MLKEM768_PK_SIZE]),
            x25519.X25519PublicKey.from_public_bytes(pk_bytes[_MLKEM768_PK_SIZE:]))
    except ValueError:
        raise PPError('invalid post-quantum (PQ) public key')


def _info(purpose, domain_name, item_name):
    '''HPKE info binding a PQ ciphertext to its place in the file, so a
    wrap or secret moved to another name or domain fails to decrypt.'''
    return (b'pocket_protector/pq/' + purpose + b'\0'
            + domain_name.encode('utf8') + b'\0' + item_name.encode('utf8'))


def _decode(b64):
    '''
    Decode a base64 object into (version, payload). Version 0 is the
    legacy (X25519) format, version 3 the post-quantum (PQ) format; any
    other version byte is refused cleanly.
    '''
    raw = base64.b64decode(b64)
    if raw[:1] in (b'\x00', b'\x03'):
        return raw[0], raw[1:]
    raise PPError('version %s object not supported' % (raw[0] if raw else 'missing'))


def _encode(version, raw):
    return base64.b64encode(bytes([version]) + raw).decode('utf8')


class _MixedFormatError(PPError):
    'raised by object parsers; KeyFile adds the path'


def _check_kdf_params(name, opslimit, memlimit):
    if opslimit < KDF_OPSLIMIT_MIN or memlimit < KDF_MEMLIMIT_MIN:
        raise PPError('custodian %r stored KDF params below minimum' % name)
    if ((opslimit > KDF_OPSLIMIT_MAX or memlimit > KDF_MEMLIMIT_MAX)
            and not _env_flag('PPROTECT_TRUST_KDF_PARAMS')):
        raise PPError('custodian %r stored KDF params exceed limits:'
                      ' opslimit=%r (max %r), memlimit=%r (max %r);'
                      ' set PPROTECT_TRUST_KDF_PARAMS=1 to load anyway'
                      % (name, opslimit, KDF_OPSLIMIT_MAX, memlimit, KDF_MEMLIMIT_MAX))


class _UnlockedKey(object):
    'a private key, legacy (X25519 SealedBox) or post-quantum (PQ, HPKE)'
    __slots__ = ('version', 'private')

    def __init__(self, version, private):
        self.version = version
        self.private = private

    def open(self, blob, info=b''):
        try:
            if self.version == _V_PQ:
                return _SUITE.decrypt(blob, self.private, info=info)
            return nacl.public.SealedBox(self.private).decrypt(blob)
        except (InvalidTag, nacl.exceptions.CryptoError):
            raise PPError(_DECRYPT_FAILED_MSG)


@attr.s(frozen=True)
class _CustodianKey(object):
    '''
    One pwdkm payload: a passphrase-derived (or raw-key) public key plus
    the salt and KDF params needed to re-derive its private half.

    pwdkm layouts (first byte is the version):
      v0: salt(8) | x25519 pk(32), module-default KDF          (legacy)
      v1: ops <I | mem <I | salt(8) | x25519 pk(32)            (legacy)
      v2: salt(8) | x25519 pk(32), raw key                     (legacy)
      v3: kdf(1) 0=argon2id 1=raw | ops <I | mem <I | salt(16) | X-Wing pk(1216)
    '''
    version = attr.ib()
    salt = attr.ib()
    public_key = attr.ib()
    opslimit = attr.ib(default=None)
    memlimit = attr.ib(default=None)
    raw_key = attr.ib(default=False)

    @property
    def is_pq(self):
        return self.version == _V_PQ

    def kdf_type(self):
        return 'raw' if self.raw_key else 'argon2id'

    @classmethod
    def new(cls, creds, raw_key=False, opslimit=None, memlimit=None):
        'a fresh post-quantum (PQ) key; the KDF output is the X-Wing seed'
        salt = os.urandom(16)
        if raw_key:
            if not is_raw_passphrase(creds.passphrase):
                raise PPError('raw-key passphrase must match P<64 hex chars>P format')
            opslimit = memlimit = None
            seed = _kdf_raw(creds, salt)
        else:
            opslimit = OPSLIMIT if opslimit is None else opslimit
            memlimit = MEMLIMIT if memlimit is None else memlimit
            seed = _kdf(creds, salt, opslimit, memlimit)
        return cls(version=_V_PQ, salt=salt, public_key=_xwing_public_bytes(seed),
                   opslimit=opslimit, memlimit=memlimit, raw_key=bool(raw_key))

    @classmethod
    def from_b64(cls, name, b64):
        raw = base64.b64decode(b64)
        if not raw:
            raise PPError('custodian %r pwdkm is empty' % name)
        version = raw[0]

        def check_len(expected):
            if len(raw) != expected:
                raise PPError('custodian %r pwdkm v%d: expected %d bytes, got %d'
                              % (name, version, expected, len(raw)))

        if version == 0:
            check_len(41)
            return cls(version=0, salt=raw[1:9], public_key=raw[9:41])
        elif version == 1:
            check_len(49)
            opslimit, memlimit = struct.unpack_from('<II', raw, 1)
            _check_kdf_params(name, opslimit, memlimit)
            return cls(version=1, salt=raw[9:17], public_key=raw[17:49],
                       opslimit=opslimit, memlimit=memlimit)
        elif version == 2:
            check_len(41)
            return cls(version=2, salt=raw[1:9], public_key=raw[9:41], raw_key=True)
        elif version == 3:
            check_len(_PWDKM_V3_SIZE)
            kdf = raw[1]
            opslimit, memlimit = struct.unpack_from('<II', raw, 2)
            salt, public_key = raw[10:26], raw[26:]
            if kdf == 1:
                if opslimit or memlimit:
                    raise PPError('custodian %r raw PQ key has KDF params' % name)
                opslimit = memlimit = None
            elif kdf == 0:
                _check_kdf_params(name, opslimit, memlimit)
            else:
                raise PPError('custodian %r pwdkm v3: unknown KDF type %d' % (name, kdf))
            _xwing_public_key(public_key)
            return cls(version=3, salt=salt, public_key=public_key,
                       opslimit=opslimit, memlimit=memlimit, raw_key=(kdf == 1))
        raise PPError('unsupported pwdkm version %s' % version)

    def to_b64(self):
        if self.version == 0:
            raw = b'\x00' + self.salt + self.public_key
        elif self.version == 1:
            raw = (b'\x01' + struct.pack('<II', self.opslimit, self.memlimit)
                   + self.salt + self.public_key)
        elif self.version == 2:
            raw = b'\x02' + self.salt + self.public_key
        else:
            raw = (b'\x03' + (b'\x01' if self.raw_key else b'\x00')
                   + struct.pack('<II', self.opslimit or 0, self.memlimit or 0)
                   + self.salt + self.public_key)
        return base64.b64encode(raw).decode('utf8')

    def unlock(self, creds):
        'derive the private key; None if creds do not match this key'
        if self.raw_key:
            seed = _kdf_raw(creds, self.salt)
        else:
            # v0 keeps None params, which means the module defaults
            seed = _kdf(creds, self.salt, self.opslimit, self.memlimit)
        if self.is_pq:
            private, public = _xwing_keypair(seed)
        else:
            private = nacl.public.PrivateKey(seed)
            public = private.public_key.encode()
        if not hmac.compare_digest(public, self.public_key):
            return None
        return _UnlockedKey(_V_PQ if self.is_pq else _V_LEGACY, private)

    def seal(self, data, info):
        return _SUITE.encrypt(data, _xwing_public_key(self.public_key), info=info)


@attr.s(frozen=True)
class _KeyCustodian(object):
    '''
    represents a key-custodian, who may be granted ownership
    (aka the ability to decrypt secrets) in one or more domains.

    Besides the current key, a custodian may have a staged key (next,
    promoted at the next rotation apply) and a previous key (kept after
    apply until retired).
    '''
    name = attr.ib()
    key = attr.ib()
    created = attr.ib(default=None)
    next_key = attr.ib(default=None)
    next_created = attr.ib(default=None)
    prev_key = attr.ib(default=None)
    prev_created = attr.ib(default=None)
    annotations = attr.ib(default=attr.Factory(dict))

    @classmethod
    def from_creds(cls, creds, opslimit=None, memlimit=None):
        'create a new user based on new credentials'
        return cls(name=creds.name,
                   key=_CustodianKey.new(creds, opslimit=opslimit, memlimit=memlimit),
                   created=_now_str())

    @classmethod
    def from_raw_creds(cls, creds):
        'create a new user from a raw-key (P<64hex>P) passphrase'
        return cls(name=creds.name, key=_CustodianKey.new(creds, raw_key=True),
                   created=_now_str())

    @classmethod
    def from_data(cls, name, data):
        def opt_key(field):
            if field not in data:
                return None
            key = _CustodianKey.from_b64(name, data[field])
            if not key.is_pq:
                raise PPError('custodian %r: staged and previous keys must use'
                              ' the post-quantum (PQ) format' % name)
            return key

        def opt_str(field):
            return str(data[field]) if field in data else None

        key = _CustodianKey.from_b64(name, data['pwdkm'])
        prev_key = opt_key('pwdkm-prev')
        if prev_key is not None and not key.is_pq:
            raise PPError('custodian %r: staged and previous keys must use'
                          ' the post-quantum (PQ) format' % name)
        return cls(
            name=name, key=key, created=opt_str('pwdkm-created'),
            next_key=opt_key('pwdkm-next'), next_created=opt_str('pwdkm-next-created'),
            prev_key=prev_key, prev_created=opt_str('pwdkm-prev-created'),
            annotations={k: v for k, v in data.items() if k.startswith('x-')})

    def as_data(self):
        fields = [('pwdkm', self.key), ('pwdkm-created', self.created),
                  ('pwdkm-next', self.next_key), ('pwdkm-next-created', self.next_created),
                  ('pwdkm-prev', self.prev_key), ('pwdkm-prev-created', self.prev_created)]
        data = collections.OrderedDict()
        for field, val in fields:
            if val is None:
                continue
            data[field] = val.to_b64() if isinstance(val, _CustodianKey) else val
        data.update(sorted(self.annotations.items()))
        return data

    def unlock(self, creds):
        "return (slot, _UnlockedKey), slot being 'current' or 'prev'"
        if creds.name != self.name:
            raise PPError('credential name mismatch: expected %r, got %r'
                          % (self.name, creds.name))
        for slot, key in (('current', self.key), ('prev', self.prev_key)):
            if key is None:
                continue
            unlocked = key.unlock(creds)
            if unlocked is not None:
                return slot, unlocked
        raise PPError('incorrect passphrase for %s' % self.name)

    def encrypt_for(self, data, info=b''):
        'encrypt the passed bytes so that this key-custodian can decrypt'
        if not self.key.is_pq:
            raise PPError('custodian %s has a legacy (X25519) key; this release'
                          ' does not encrypt to legacy keys' % self.name)
        return self.key.seal(data, info)

    def encrypt_for_prev(self, data, info=b''):
        'encrypt the passed bytes to this custodian\'s previous key'
        return self.prev_key.seal(data, info)

    def decrypt_as(self, creds, data, info=b''):
        'decrypt the passed bytes that were encrypted for this key-custodian'
        _, unlocked = self.unlock(creds)
        return unlocked.open(data, info)


def _err_map_attrib(item_name):
    'utility for giving good error messages'
    class MissingErrDict(dict):
        def __missing__(self, key):
            raise PPKeyError("no {0} of name {1} (known {0}s are {2})".format(
                item_name, key, ", ".join(self)))
    return attr.ib(default=attr.Factory(dict), converter=MissingErrDict)


def _deleted(mapping, key):
    '''
    like sort() vs sorted(), return a dict copy of mapping
    with key del'd out
    '''
    ret = dict(mapping)
    del ret[key]
    return ret


def _setitem(mapping, key, val):
    '''
    returns a dict-copy of mapping with key set to val
    '''
    ret = dict(mapping)
    ret[key] = val
    return ret


@attr.s(frozen=True)
class _EncryptedKeyDomain(object):
    '''
    Represents a key domain with all values encrypted.

    PQ format: the domain key is a 32-byte X-Wing seed; owners hold HPKE
    wraps of it, bound to (domain, owner) via info; secrets are HPKE
    ciphertexts bound to (domain, secret name). Legacy format: an X25519
    keypair with SealedBox wraps and secrets.
    '''
    _name = attr.ib()
    _version = attr.ib()
    _pub_key = attr.ib()
    _secrets = _err_map_attrib('secret')
    _owners = _err_map_attrib('owner')
    _owners_prev = attr.ib(default=attr.Factory(dict))
    annotations = attr.ib(default=attr.Factory(dict))

    @property
    def is_legacy(self):
        return self._version == _V_LEGACY

    def _unlock_with(self, custodian_name, slot, unlocked):
        'open this domain with an unlocked custodian key: (domain key, raw seed)'
        if slot == 'prev':
            if custodian_name not in self._owners_prev:
                raise PPError("%s's previous key cannot open %s; use the current passphrase"
                              % (custodian_name, self._name))
            wrap = self._owners_prev[custodian_name]
        else:
            wrap = self._owners[custodian_name]
        seed = unlocked.open(wrap, _info(b'owner', self._name, custodian_name))
        if self._version == _V_PQ:
            return _UnlockedKey(_V_PQ, _xwing_private_key(seed)), seed
        return _UnlockedKey(_V_LEGACY, nacl.public.PrivateKey(seed)), seed

    def _unlock_domain(self, key_custodian, creds):
        if creds.name not in self._owners:
            raise PPError('{} is not an owner of {}'.format(creds.name, self._name))
        slot, unlocked = key_custodian.unlock(creds)
        return self._unlock_with(key_custodian.name, slot, unlocked)

    def _decrypt_all(self, domain_key):
        return {name: domain_key.open(blob, _info(b'secret', self._name, name)).decode('utf8')
                for name, blob in self._secrets.items()}

    def get_decrypted(self, key_custodian, creds):
        domain_key, _ = self._unlock_domain(key_custodian, creds)
        return _KeyDomain(self._decrypt_all(domain_key))

    def set_secret(self, name, value):
        'return a copy of the EncryptedKeyDomain with the new secret name/value'
        name_match = _VALID_NAME_RE.match(name)
        if not name_match:
            raise ValueError('valid secret names must begin with a letter, and'
                             ' consist only of ASCII letters, digits,'
                             ' hyphens, and underscores, not: %r' % name)

        secrets = dict(self._secrets)
        secrets[name] = _SUITE.encrypt(value.encode('utf8'), _xwing_public_key(self._pub_key),
                                       info=_info(b'secret', self._name, name))
        return attr.evolve(self, secrets=secrets)

    def add_secret(self, name, value):
        'like set_secret, but errors if secret exists'
        if name in self._secrets:
            raise PPError('secret {} already exists in {}'.format(
                name, self._name))
        return self.set_secret(name, value)

    def update_secret(self, name, value):
        'like set_secret, but errors if secret doesnt exist'
        chk = self._secrets[name]  # for error msg
        return self.set_secret(name, value)

    def rm_secret(self, name):
        return attr.evolve(self, secrets=_deleted(self._secrets, name))

    def add_owner(self, cur_creds, cur_custodian, new_custodian):
        'add a new owner based on a current owners credentials'
        if not new_custodian.key.is_pq:
            raise PPError('custodian %s still has a legacy (X25519) key; they must run'
                          ' `pprotect rotate stage` and the file must go through'
                          ' `pprotect rotate apply` first' % new_custodian.name)
        _, seed = self._unlock_domain(cur_custodian, cur_creds)
        info = _info(b'owner', self._name, new_custodian.name)
        owners = dict(self._owners)
        owners[new_custodian.name] = new_custodian.encrypt_for(seed, info)
        owners_prev = dict(self._owners_prev)
        if new_custodian.prev_key is not None:
            owners_prev[new_custodian.name] = new_custodian.encrypt_for_prev(seed, info)
        return attr.evolve(self, owners=owners, owners_prev=owners_prev)

    def rm_owner(self, key_custodian_name):
        'remove owner, checking that domain has at least one user'
        if key_custodian_name not in self._owners:
            raise PPError("{} not an owner of {} (owners are {})".format(
                key_custodian_name, self._name, ", ".join(self._owners)))
        if len(self._owners) == 1:
            raise PPError(
                "cannot delete last owner {} from {} "
                "(secrets would be irretrievable)".format(key_custodian_name, self._name))
        owners_prev = dict(self._owners_prev)
        owners_prev.pop(key_custodian_name, None)
        return attr.evolve(self, owners=_deleted(self._owners, key_custodian_name),
                           owners_prev=owners_prev)

    def get_owner_names(self):
        return list(self._owners)

    def without_prev_wraps(self, custodian_names):
        'a copy without the previous-key wraps of the named custodians'
        return attr.evolve(self, owners_prev={
            name: wrap for name, wrap in self._owners_prev.items()
            if name not in custodian_names})

    @classmethod
    def _build(cls, name, plain_secrets, owner_custodians, annotations):
        'a fresh PQ domain: new seed, secrets encrypted, seed wrapped per owner'
        seed = os.urandom(32)
        private, pub_key = _xwing_keypair(seed)
        public = private.public_key()
        secrets = {
            secret_name: _SUITE.encrypt(value.encode('utf8'), public,
                                        info=_info(b'secret', name, secret_name))
            for secret_name, value in plain_secrets.items()}
        owners, owners_prev = {}, {}
        for custodian in owner_custodians:
            info = _info(b'owner', name, custodian.name)
            owners[custodian.name] = custodian.encrypt_for(seed, info)
            if custodian.prev_key is not None:
                owners_prev[custodian.name] = custodian.encrypt_for_prev(seed, info)
        return cls(name=name, version=_V_PQ, pub_key=pub_key, secrets=secrets,
                   owners=owners, owners_prev=owners_prev, annotations=dict(annotations))

    def rekeyed(self, plain_secrets, custodians):
        '''a fresh PQ copy of this domain under a new domain key, wrapped to
        each owner's current key (and previous key, when one exists)'''
        return self._build(self._name, plain_secrets,
                           [custodians[name] for name in self._owners],
                           self.annotations)

    @classmethod
    def from_owner(cls, name, key_custodian):
        'create a new (empty) EncryptedKeyDomain with an initial owner'
        return cls._build(name, {}, [key_custodian], {})

    @classmethod
    def from_data(cls, name, data):
        'convert nested dict/list/str to instance'
        meta = data['meta']
        version, pub_key = _decode(meta['public-key'])
        versions = {version}

        def decode_map(mapping):
            ret = {}
            for key, val in mapping.items():
                obj_version, ret[key] = _decode(val)
                versions.add(obj_version)
            return ret

        secrets = decode_map({key[len('secret-'):]: val for key, val in data.items()
                              if key.startswith('secret-')})
        owners = decode_map(meta['owners'])
        owners_prev = decode_map(meta.get('owners-prev', {}))
        if len(versions) > 1 or (version == _V_LEGACY and owners_prev):
            raise _MixedFormatError('domain %s' % name)
        if version == _V_PQ:
            _xwing_public_key(pub_key)
        elif len(pub_key) != nacl.public.PublicKey.SIZE:
            raise PPError('domain %s: invalid legacy (X25519) public key' % name)
        return cls(
            name=name, version=version, pub_key=pub_key, secrets=secrets,
            owners=owners, owners_prev=owners_prev,
            annotations={k: v for k, v in meta.items() if k.startswith('x-')})

    def as_data(self):
        'convert instance to nested dict/list/str'
        version = self._version
        data = collections.OrderedDict(sorted(
            ("secret-" + name, _encode(version, val))
            for name, val in self._secrets.items()))
        meta = collections.OrderedDict([
            ("public-key", _encode(version, self._pub_key)),
            ("owners", collections.OrderedDict(sorted(
                (name, _encode(version, wrap)) for name, wrap in self._owners.items()))),
        ])
        if self._owners_prev:
            meta["owners-prev"] = collections.OrderedDict(sorted(
                (name, _encode(version, wrap)) for name, wrap in self._owners_prev.items()))
        meta.update(sorted(self.annotations.items()))
        data['meta'] = meta
        return data


class _KeyDomain(dict):
    'Represents a decrypted key domain which secrets can be read from'
    def __missing__(self, key):
        raise PPKeyError("no secret {} (known secrets are {})".format(
            key, ", ".join(self)))


def _represent_ordereddict(dumper, data):
    value = []
    for item_key, item_value in data.items():
        node_key = dumper.represent_data(item_key)
        node_value = dumper.represent_data(item_value)
        value.append((node_key, node_value))
    return ruamel.yaml.nodes.MappingNode(u'tag:yaml.org,2002:map', value)


ruamel.yaml.representer.RoundTripRepresenter.add_representer(
    collections.OrderedDict, _represent_ordereddict)


def _name_list(names):
    names = sorted(names)
    if len(names) > 3:
        return ', '.join(names[:3]) + ', ...'
    return ', '.join(names)


@attr.s(frozen=True)
class KeyFile(object):
    '''
    Represents a key-file (containing many domains)
    Can be read from and written to disk
    '''
    path = attr.ib()
    _domains = _err_map_attrib('domain')
    _key_custodians = _err_map_attrib('key custodian')
    _log = attr.ib(default=attr.Factory(list))
    annotations = attr.ib(default=attr.Factory(dict))
    _yaml = ruamel.yaml.YAML()  # class var
    _yaml.width = 100

    @classmethod
    def create(cls, path):
        blank = cls(path=path)
        ret = attr.evolve(blank, log=blank._new_log('created'))
        return ret

    @classmethod
    def from_file(cls, path):
        'create a new KeyFile from path'
        return cls.from_contents_and_path(_read_limited(path).decode('utf8'), path)

    @classmethod
    def _check_yaml_safety(cls, contents):
        'reject YAML features the pocket_protector format never uses, pre-load'
        depth = 0
        for event in cls._yaml.parse(contents):
            if isinstance(event, ruamel.yaml.events.AliasEvent):
                raise PPError('protected file contains YAML aliases, which the'
                              ' pocket_protector format never uses; refusing to'
                              ' load a potentially hostile file')
            if isinstance(event, ruamel.yaml.events.CollectionStartEvent):
                depth += 1
                if depth > MAX_YAML_DEPTH:
                    raise PPError('protected file nesting exceeds %d levels;'
                                  ' refusing to load' % MAX_YAML_DEPTH)
            elif isinstance(event, ruamel.yaml.events.CollectionEndEvent):
                depth -= 1

    @classmethod
    def from_contents_and_path(cls, bytes, path):
        'create a new KeyFile from file contents'
        if len(bytes) > MAX_FILE_BYTES:
            raise PPError('protected contents exceed %d bytes; refusing to load'
                          % MAX_FILE_BYTES)
        cls._check_yaml_safety(bytes)
        contents = cls._yaml.load(bytes)
        try:
            _FILE_SCHEMA.validate(contents)
        except schema.SchemaError as se:
            raise PPError('%s does not match the protected file format: %s'
                          % (path, _summarize_schema_error(se)))
        log = contents.pop('audit-log')
        annotations = {key: contents.pop(key) for key in list(contents)
                       if key.startswith('x-')}
        try:
            key_custodians = {
                name: _KeyCustodian.from_data(name, val)
                for name, val in contents.pop('key-custodians').items()}
            encrypted_domains = {
                name: _EncryptedKeyDomain.from_data(name, data)
                for name, data in contents.items()}
        except _MixedFormatError as mfe:
            raise PPError(_MIXED_MSG.format(path=path, detail=mfe.args[0]))

        # the ratchet: a PQ-format file never accepts legacy-format objects
        legacy = ([name for name, dom in encrypted_domains.items() if dom.is_legacy]
                  + [name for name, kc in key_custodians.items() if not kc.key.is_pq])
        pq = ([name for name, dom in encrypted_domains.items() if not dom.is_legacy]
              + [name for name, kc in key_custodians.items() if kc.key.is_pq])
        if legacy and pq:
            detail = 'legacy: %s; PQ: %s' % (_name_list(legacy), _name_list(pq))
            raise PPError(_MIXED_MSG.format(path=path, detail=detail))

        return cls(
            path=path, domains=encrypted_domains,
            key_custodians=key_custodians, log=log, annotations=annotations)

    @property
    def is_legacy(self):
        'True if this file uses the read-only legacy (X25519) format'
        return (any(dom.is_legacy for dom in self._domains.values())
                or any(not kc.key.is_pq for kc in self._key_custodians.values()))

    def _require_writable(self, action):
        if self.is_legacy:
            raise PPError(_LEGACY_WRITE_MSG.format(action=action, path=self.path))

    def get_domain_names(self):
        return sorted(self._domains.keys())

    def get_domain_secret_names(self, domain_name):
        domain = self._domains[domain_name]
        return sorted(domain._secrets.keys())

    def get_all_secret_names(self):
        "return a map of secret names to names of domains that contain that secret"
        res = OMD()
        for domain_name, domain in self._domains.items():
            secrets_dict = domain._secrets
            for secret_name in secrets_dict:
                res.add(secret_name, domain_name)
        return res.todict(True)

    def get_contents(self):
        data = collections.OrderedDict(sorted([
            (domain_name, domain.as_data())
            for domain_name, domain in self._domains.items()]))
        data['key-custodians'] = collections.OrderedDict(sorted([
            (name, kc.as_data())
            for name, kc in self._key_custodians.items()]))
        data['audit-log'] = self._log
        data.update(sorted(self.annotations.items()))
        stream = StringIO()
        self._yaml.dump(data, stream)
        text = stream.getvalue()
        return text

    def _new_log(self, entry, *a, **kw):
        new_entry = _now_str() + ' -- ' + (entry.format(*a, **kw))
        return self._log + [new_entry]

    def get_audit_log(self):
        return list(self._log)

    def write(self):
        'write contents to file'
        data = self.get_contents().encode('utf8')
        if len(data) > MAX_FILE_BYTES:
            raise PPError(
                'protected file at %s would be %d bytes, exceeding the %d-byte limit;'
                ' refusing to write a file that could not be loaded. Nothing was written.'
                ' Post-quantum (PQ) secrets take about 1.6 KB each: move some domains or'
                ' secrets to another protected file (rm-secret and rm-domain work on'
                ' legacy-format files too), then retry.'
                % (self.path, len(data), MAX_FILE_BYTES))
        with atomic_save(self.path) as file:
            file.write(data)
        return

    def add_domain(self, domain_name, key_custodian_name):
        '''
        return a copy with a new domain, empty but with one initial key custodian
        owner who can add other owners
        '''
        self._require_writable('add domain %s' % domain_name)
        _check_domain_name(domain_name)
        if domain_name in self._domains:
            raise PPError('tried to add domain that already exists: {}'.format(domain_name))
        key_custodian = self._key_custodians[key_custodian_name]
        domains = dict(self._domains)
        domains[domain_name] = _EncryptedKeyDomain.from_owner(
            domain_name, key_custodian)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('created domain {} with owner {}',
                              domain_name, key_custodian_name))

    def rm_domain(self, domain_name):
        '''
        return a copy with domain domain_name removed
        '''
        return attr.evolve(
            self, domains=_deleted(self._domains, domain_name),
            log=self._new_log('deleted domain {}', domain_name))

    def set_secret(self, domain_name, name, value):
        'return a copy of the KeyFile with the given secret name and value added to a domain'
        self._require_writable('set secret %s in %s' % (name, domain_name))
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].set_secret(name, value)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('set secret {} in {}', name, domain_name))

    def add_secret(self, domain_name, name, value):
        'add a secret that doesnt exist yet'
        self._require_writable('add secret %s in %s' % (name, domain_name))
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].add_secret(name, value)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('added secret {} in {}', name, domain_name))

    def update_secret(self, domain_name, name, value):
        'update the value of a secret that already exists'
        self._require_writable('update secret %s in %s' % (name, domain_name))
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].update_secret(name, value)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('updated secret {} in {}', name, domain_name))

    def rm_secret(self, domain_name, name):
        'return a copy with secret removed from domain'
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].rm_secret(name)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('removed secret {} from {}', name, domain_name))

    def add_owner(self, domain_name, key_custodian_name, creds):
        '''
        Register a new key custodian owner of domain_name based on the
        credentials of an existing owner
        '''
        self._require_writable('add owner %s to %s' % (key_custodian_name, domain_name))
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].add_owner(
            cur_creds=creds, cur_custodian=self._key_custodians[creds.name],
            new_custodian=self._key_custodians[key_custodian_name])
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('{} added owner {} to {}',
                creds.name, key_custodian_name, domain_name))

    def rm_owner(self, domain_name, key_custodian_name):
        '''
        Remove an owner from domain.
        (NOTE: due to file history, the removed owner
        will still be able to get to values until you rotate
        the domain keypair, and secret values)
        '''
        return attr.evolve(
            self, domains=_setitem(
                self._domains, domain_name,
                self._domains[domain_name].rm_owner(key_custodian_name)),
            log=self._new_log('removed owner {} from {}',
                key_custodian_name, domain_name))

    def _add_custodian(self, custodian, log_entry):
        'callers check for an existing name before paying for key derivation'
        key_custodians = dict(self._key_custodians)
        key_custodians[custodian.name] = custodian
        return attr.evolve(
            self, key_custodians=key_custodians,
            log=self._new_log(log_entry, custodian.name))

    def add_key_custodian(self, creds, opslimit=None, memlimit=None):
        self._require_writable('add key custodian %s' % creds.name)
        if creds.name in self._key_custodians:
            raise PPError(
                'tried to add key custodian that already exists: {}'.format(creds.name))
        return self._add_custodian(
            _KeyCustodian.from_creds(creds, opslimit=opslimit, memlimit=memlimit),
            'created key custodian {}')

    def add_raw_key_custodian(self, creds):
        'add a key custodian using a raw-key (P<64hex>P) passphrase, no KDF'
        self._require_writable('add key custodian %s' % creds.name)
        if creds.name in self._key_custodians:
            raise PPError(
                'tried to add key custodian that already exists: {}'.format(creds.name))
        return self._add_custodian(_KeyCustodian.from_raw_creds(creds),
                                   'created raw-key custodian {}')

    def rm_key_custodian(self, key_custodian_name):
        'remove key custodian and all domain ownerships'
        key_custodians = dict(self._key_custodians)
        domains = dict(self._domains)
        owned = []
        for name, domain in self._domains.items():
            if key_custodian_name in domain.get_owner_names():
                domains[name] = domain.rm_owner(key_custodian_name)
                owned.append(name)
        del key_custodians[key_custodian_name]
        return attr.evolve(
            self, key_custodians=key_custodians, domains=domains,
            log=self._new_log('removed key custodian {} (was owner of {})',
                key_custodian_name, ", ".join(owned)))

    def decrypt_domain(self, domain_name, creds):
        return self._domains[domain_name].get_decrypted(
            self._key_custodians[creds.name], creds)

    def set_key_custodian_passphrase(self, creds, new_passphrase, opslimit=None, memlimit=None):
        self._require_writable('change passphrase for %s' % creds.name)
        new_key = _CustodianKey.new(Creds(creds.name, new_passphrase),
                                    opslimit=opslimit, memlimit=memlimit)
        return self._replace_key_custodian(creds, new_key, 'updated key custodian passphrase')

    def rekey_custodian(self, creds, new_creds, raw_key=False, opslimit=None, memlimit=None):
        '''Replace a custodian's key material entirely (new passphrase, new KDF type).
        The custodian name (email) must match between creds and new_creds.'''
        self._require_writable('rekey custodian %s' % creds.name)
        if creds.name != new_creds.name:
            raise PPError('rekey requires same custodian name, got %s and %s' % (creds.name, new_creds.name))
        new_key = _CustodianKey.new(new_creds, raw_key=raw_key,
                                    opslimit=opslimit, memlimit=memlimit)
        return self._replace_key_custodian(creds, new_key, 'rekeyed custodian')

    def _replace_key_custodian(self, creds, new_key, log_action):
        '''Internal: replace a custodian's key material and re-encrypt domain ownership.'''
        cur_kc = self._key_custodians[creds.name]
        new_kc = attr.evolve(cur_kc, key=new_key, created=_now_str())
        key_custodians = dict(self._key_custodians)
        key_custodians[creds.name] = new_kc
        domains = dict(self._domains)
        updated = []
        for name, domain in domains.items():
            if creds.name in domain.get_owner_names():
                domains[name] = self._domains[name].add_owner(
                    cur_creds=creds, cur_custodian=cur_kc, new_custodian=new_kc)
                updated.append(name)
        return attr.evolve(
            self, key_custodians=key_custodians, domains=domains,
            log=self._new_log(
                '{} for {} (updated domains -> {})',
                    log_action, creds.name, ', '.join(updated)))

    def check_creds(self, creds):
        try:
            key_custodian = self._key_custodians[creds.name]
        except KeyError:
            return False
        try:
            key_custodian.unlock(creds)
        except PPError:
            return False
        return True

    def get_custodian_domains(self, key_custodian_name):
        '''Return list of domain names where key_custodian_name is an owner.'''
        return [name for name, domain in self._domains.items()
                if key_custodian_name in domain.get_owner_names()]

    def has_staged_key(self, key_custodian_name):
        'Whether the custodian has a staged key (`pprotect rotate stage`) waiting for rotate apply.'
        return self._key_custodians[key_custodian_name].next_key is not None

    def migrate_owner(self, new_custodian_name, creds, domain_names=None):
        '''Add new_custodian_name as owner to all (or specified) domains owned by creds user.'''
        if new_custodian_name not in self._key_custodians:
            raise PPError('no key custodian named %s' % new_custodian_name)
        if domain_names is None:
            domain_names = self.get_custodian_domains(creds.name)
        if not domain_names:
            raise PPError('%s does not own any domains' % creds.name)
        result = self
        for domain_name in domain_names:
            result = result.add_owner(domain_name, new_custodian_name, creds)
        return result

    def rotate_domain_key(self, domain_name, creds):
        '''
        rotate the keypair used to secure a domain
        NIST recommends keys be rotated and not kept in use for more than ~1-3 years
        see http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r4.pdf
        Recommendation for Key Management, Part 1: General
        section 5.3.6 Cryptoperiod Recommendations for Specific Key Types
        '''
        self._require_writable('rotate keys for domain %s' % domain_name)
        cur_domain = self._domains[domain_name]
        cur_secrets = cur_domain.get_decrypted(self._key_custodians[creds.name], creds)
        domains = dict(self._domains)
        domains[domain_name] = cur_domain.rekeyed(dict(cur_secrets), self._key_custodians)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('rotated key for domain {}', domain_name))

    # Staged key rotation. A custodian stages a next key (stage_key); once
    # every key is staged, an owner applies (apply_rotation): fresh domain
    # keys, every secret re-encrypted, staged keys promoted. On a PQ file,
    # replaced keys stay usable as previous keys until retired
    # (retire_previous_keys). The first apply on a legacy file converts it
    # to the PQ format.

    def get_custodian_key_type(self, name):
        "'raw' or 'argon2id'"
        return self._key_custodians[name].key.kdf_type()

    def stage_key(self, creds, new_passphrase=None, raw_key=None, opslimit=None, memlimit=None):
        '''
        Stage a new post-quantum (PQ) key for creds' custodian, replacing
        any earlier staged key. It takes effect at the next apply. A blank
        new_passphrase keeps the current one (the fresh salt still makes
        the key new); raw_key=None keeps the current key type, and unset
        KDF params keep the current ones.
        '''
        custodian = self._key_custodians[creds.name]
        slot, _ = custodian.unlock(creds)
        if slot != 'current':
            raise PPError('stage requires your current passphrase, not the previous one')
        cur_key = custodian.key
        if raw_key is None:
            raw_key = cur_key.raw_key
        if cur_key.raw_key and not raw_key and not new_passphrase:
            raise PPError('choose a new passphrase when changing a raw key to a passphrase key')
        if not raw_key and not cur_key.raw_key and opslimit is None and memlimit is None:
            # v0 keys have None params: the module defaults, now stored explicitly
            opslimit, memlimit = cur_key.opslimit, cur_key.memlimit
        next_key = _CustodianKey.new(Creds(creds.name, new_passphrase or creds.passphrase),
                                     raw_key=raw_key, opslimit=opslimit, memlimit=memlimit)
        staged = attr.evolve(custodian, next_key=next_key, next_created=_now_str())
        return attr.evolve(
            self, key_custodians=_setitem(self._key_custodians, creds.name, staged),
            log=self._new_log('staged new key for {}', creds.name))

    def get_rotation_status(self):
        '''
        {'format': 'legacy' | 'pq',
         'custodians': [{'name', 'key_format', 'created', 'staged_created',
                         'previous_created'}, ...],
         'blockers': [str, ...],
         'dropped_at_apply': [name, ...]}

        dropped_at_apply: on a legacy file, custodians with an unstaged
        legacy key who own no domains; apply removes them, since a legacy
        key cannot stay in a PQ-format file.
        '''
        is_legacy = self.is_legacy
        custodians, unstaged, prev_blockers, dropped = [], [], [], []
        for name in sorted(self._key_custodians):
            kc = self._key_custodians[name]
            custodians.append({
                'name': name,
                'key_format': 'pq' if kc.key.is_pq else 'legacy',
                'created': kc.created,
                'staged_created': kc.next_created,
                'previous_created': kc.prev_created})
            if is_legacy and not kc.key.is_pq and kc.next_key is None:
                owned = sorted(self.get_custodian_domains(name))
                if owned:
                    unstaged.append(
                        '%s has not staged a key and owns %s: they run `pprotect rotate stage`,'
                        ' or an owner removes them with `pprotect rm-owner`'
                        % (name, ', '.join(owned)))
                else:
                    dropped.append(name)
            if kc.prev_key is not None:
                prev_blockers.append('%s still has a previous key: run `pprotect rotate retire` first'
                                     % name)
        return {'format': 'legacy' if is_legacy else 'pq',
                'custodians': custodians,
                'blockers': unstaged + prev_blockers,
                'dropped_at_apply': dropped}

    def apply_rotation(self, creds_list):
        '''
        Rotate the whole file: promote every staged key, give every domain
        a fresh PQ domain key, and re-encrypt every secret. creds_list must
        cover at least one owner of every domain. On a legacy file this is
        the conversion to the post-quantum (PQ) format.
        '''
        status = self.get_rotation_status()
        if status['blockers']:
            raise PPError('cannot apply rotation:\n  - ' + '\n  - '.join(status['blockers']))
        was_legacy = status['format'] == 'legacy'

        unlocked = collections.OrderedDict()
        for creds in creds_list:
            if creds.name in unlocked:
                continue
            slot, key = self._key_custodians[creds.name].unlock(creds)
            if slot != 'current':
                raise PPError('incorrect passphrase for %s' % creds.name)
            unlocked[creds.name] = key

        uncovered = [name for name, domain in self._domains.items()
                     if not any(owner in unlocked for owner in domain.get_owner_names())]
        if uncovered:
            raise PPError('rotation needs credentials from an owner of: '
                          + ', '.join(sorted(uncovered)))

        plain = {}
        for name, domain in self._domains.items():
            owner = next(owner for owner in unlocked if owner in domain.get_owner_names())
            domain_key, _ = domain._unlock_with(owner, 'current', unlocked[owner])
            plain[name] = domain._decrypt_all(domain_key)

        custodians, promoted = {}, []
        for name, kc in self._key_custodians.items():
            if kc.next_key is not None:
                # a legacy key is never kept as a previous key
                keep = kc.key.is_pq
                kc = attr.evolve(
                    kc, key=kc.next_key, created=kc.next_created,
                    next_key=None, next_created=None,
                    prev_key=kc.key if keep else None,
                    prev_created=kc.created if keep else None)
                promoted.append(name)
            custodians[name] = kc

        result = self
        if was_legacy:
            for name in status['dropped_at_apply']:
                del custodians[name]
                result = attr.evolve(result, log=result._new_log(
                    'removed unstaged key custodian {} (legacy key, owned no domains)', name))

        domains = {name: domain.rekeyed(plain[name], custodians)
                   for name, domain in self._domains.items()}
        result = attr.evolve(
            result, key_custodians=custodians, domains=domains,
            log=result._new_log('applied key rotation (domains: {}; promoted keys: {})',
                                ', '.join(sorted(domains)) or 'none',
                                ', '.join(sorted(promoted)) or 'none'))
        if was_legacy:
            result = attr.evolve(result, log=result._new_log(
                'converted to post-quantum (PQ) format'))
        return result

    def retire_previous_keys(self, names=None):
        '''
        Delete previous custodian keys and their domain wraps, ending the
        overlap after an apply. names=None retires every previous key.
        '''
        if names is None:
            names = sorted(name for name, kc in self._key_custodians.items()
                           if kc.prev_key is not None)
            if not names:
                raise PPError('no previous keys to retire')
        custodians = dict(self._key_custodians)
        for name in names:
            kc = self._key_custodians[name]
            if kc.prev_key is None:
                raise PPError('%s has no previous key' % name)
            custodians[name] = attr.evolve(kc, prev_key=None, prev_created=None)
        result = attr.evolve(
            self, key_custodians=custodians,
            domains={name: domain.without_prev_wraps(names)
                     for name, domain in self._domains.items()})
        for name in names:
            result = attr.evolve(result, log=result._new_log('retired previous key for {}', name))
        return result

    def truncate_audit_log(self, max_keep):
        max_keep = int(max_keep)
        if len(self._log) < max_keep:
            return self
        msg = 'truncated %s audit log entries' % (len(self._log) - max_keep)
        new_log = [msg] + self._log[-max_keep:]
        return attr.evolve(self, log=new_log)


def _read_limited(path):
    with open(path, 'rb') as file:
        raw = file.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise PPError('protected file at %s exceeds %d bytes; refusing to load'
                      % (path, MAX_FILE_BYTES))
    return raw


def read_audit_log(path):
    '''
    Return the audit-log entries of the protected file at path without
    schema validation or key parsing, so the log stays readable on files
    this release cannot otherwise load (e.g. newer formats).
    '''
    contents = _read_limited(path).decode('utf8')
    KeyFile._check_yaml_safety(contents)
    data = KeyFile._yaml.load(contents)
    if not isinstance(data, dict) or not isinstance(data.get('audit-log'), list):
        raise PPError('no audit-log list in %s' % path)
    return [str(entry) for entry in data['audit-log']]
