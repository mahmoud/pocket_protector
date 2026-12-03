'''
Functions and classes for dealing with a checked-in file,
protected.yaml, which stores secret data securely.

There are two public classes: KeyFile, and Creds.
'''
import os
import re
import base64
import collections
import datetime
import hashlib
import struct
from io import StringIO

import attr
import nacl.utils
import nacl.public
import nacl.secret
import nacl.pwhash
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
            # written by pocket_protector 26.5's staged key rotation;
            # carried verbatim, never interpreted by this release
            schema.Optional("pwdkm-created"): str,
            schema.Optional("pwdkm-next"): str,
            schema.Optional("pwdkm-next-created"): str,
            schema.Optional(_ANNOTATION_KEY): object,
        }),
    }),
    schema.Optional(_ANNOTATION_KEY): object,
    schema.Optional(schema.Regex(_DOMAIN_NAME_RE)): _as_d({
        "meta": _as_d({
            "owners": _as_d({schema.Optional(schema.Regex(_PRINTABLE_NAME_RE)): str}),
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


# KDF difficulty levels (opslimit, memlimit)
KDF_SENSITIVE = (nacl.pwhash.argon2id.OPSLIMIT_SENSITIVE, nacl.pwhash.argon2id.MEMLIMIT_MODERATE)  # ~0.8s, 256MB - production default
KDF_INTERACTIVE = (nacl.pwhash.argon2id.OPSLIMIT_INTERACTIVE, nacl.pwhash.argon2id.MEMLIMIT_INTERACTIVE)  # ~0.1s, 64MB - dev/testing

# Load-time ceiling for stored v1 KDF cost parameters. A hostile edit to
# protected.yaml must not be able to OOM/stall a loader (PP-003).
KDF_OPSLIMIT_MAX = nacl.pwhash.argon2id.OPSLIMIT_SENSITIVE  # 4
KDF_MEMLIMIT_MAX = nacl.pwhash.argon2id.MEMLIMIT_SENSITIVE  # 1 GiB

# Load-time ceilings for hostile protected.yaml (audit YAML-DOS-001): the
# format never uses anchors/aliases and nests at most ~4 levels.
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB; ~200 bytes per secret gives ~50x headroom
MAX_YAML_DEPTH = 100

# Raw key passphrase format: P<64 hex chars>P
# When passphrase has sufficient entropy, KDF can be bypassed entirely.
_RAW_KEY_RE = re.compile(r'^P([0-9a-f]{64})P$')
KDF_RAW_KEY = 'raw'  # sentinel for raw-key custodians

# Keep module-level defaults for backward compat (v0 custodians use these)
OPSLIMIT = KDF_SENSITIVE[0]
MEMLIMIT = KDF_SENSITIVE[1]


def _env_flag(name, default=False):
    'parse a boolean env var: only 1/true/yes (case-insensitive) enable'
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ('1', 'true', 'yes')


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
    return nacl.pwhash.argon2id.kdf(
        nacl.public.PrivateKey.SIZE,
        valet_key, hashlib.sha512(salt + name).digest()[:16],
        opslimit=opslimit if opslimit is not None else OPSLIMIT,
        memlimit=memlimit if memlimit is not None else MEMLIMIT)


def _kdf_raw(creds, salt):
    '''Derive key directly from high-entropy passphrase (P<64hex>P format).
    No argon2 — the passphrase IS the entropy.'''
    name = creds.name.encode('utf8')
    passphrase = creds.passphrase.encode('utf8')
    return hashlib.sha512(passphrase + salt + name).digest()[:nacl.public.PrivateKey.SIZE]


def generate_raw_passphrase():
    '''Generate a P<64hex>P raw-key passphrase with 256 bits of entropy.'''
    return 'P' + os.urandom(32).hex() + 'P'


def is_raw_passphrase(passphrase):
    '''Check if passphrase matches the P<64hex>P raw-key format.'''
    return bool(_RAW_KEY_RE.match(passphrase))


def _decode(b64):
    '''
    assert everything is version 0
    later on for e.g. algorithm flexibility
    version 1, 2, 3 could be added with object
    specific encoder / decoder
    (this would be a lot of code work, but the files would
    be forwards compatible, and backwards can at least
    detect the problem and notify the user cleanly)
    '''
    raw = base64.b64decode(b64)
    if raw[:1] == b'\0':
        return raw[1:]
    raise PPError('version %s object not supported' % ord(raw[:1]))


def _encode(raw):
    'add version 0 byte to everything'
    return base64.b64encode(b'\0' + raw).decode('utf8')


_PQ_FORMAT_MSG = ("{path} uses the post-quantum (PQ) format written by"
                  " pocket_protector 26.5.0 or later; upgrade to read it:"
                  " pip install 'pocket_protector>=26.5'")


def _is_pq_object(b64):
    'whether a base64 object string starts with the post-quantum (PQ) version byte, 3'
    try:
        return isinstance(b64, str) and base64.b64decode(b64[:4])[:1] == b'\x03'
    except ValueError:  # binascii.Error: not base64; left to the schema and parsers
        return False


def _uses_pq_format(contents):
    '''
    Whether loaded, not yet validated, file contents hold anything only
    pocket_protector 26.5+ writes once `rotate apply` has run: post-quantum
    (PQ) objects (version byte 3) or previous-key fields. A staged key
    (pwdkm-next) is not a marker: legacy files carry those. Accepts any
    shape; malformed input is the schema's to reject.
    '''
    if not isinstance(contents, dict):
        return False
    custodians = contents.get('key-custodians')
    if isinstance(custodians, dict):
        for custodian in custodians.values():
            if not isinstance(custodian, dict):
                continue
            if ('pwdkm-prev' in custodian or 'pwdkm-prev-created' in custodian
                    or _is_pq_object(custodian.get('pwdkm'))):
                return True
    for name, domain in contents.items():
        if (name in ('key-custodians', 'audit-log') or not isinstance(domain, dict)
                or (isinstance(name, str) and name.startswith('x-'))):
            continue
        blobs = [val for key, val in domain.items()
                 if isinstance(key, str) and key.startswith('secret-')]
        meta = domain.get('meta')
        if isinstance(meta, dict):
            if 'owners-prev' in meta:
                return True
            blobs.append(meta.get('public-key'))
            owners = meta.get('owners')
            if isinstance(owners, dict):
                blobs.extend(owners.values())
        if any(_is_pq_object(blob) for blob in blobs):
            return True
    return False


@attr.s(frozen=True)
class _KeyCustodian(object):
    '''
    represents a key-custodian, who may be granted ownership
    (aka the ability to decrypt secrets) in one or more domains
    '''
    name = attr.ib()
    _public_key = attr.ib()
    _salt = attr.ib()
    _opslimit = attr.ib(default=None)
    _memlimit = attr.ib(default=None)
    _raw_key = attr.ib(default=False)
    # written by pocket_protector 26.5's staged rotation (and x-* annotations):
    # carried verbatim, never parsed or used by this release
    created = attr.ib(default=None)        # pwdkm-created
    next_pwdkm = attr.ib(default=None)     # pwdkm-next, opaque text
    next_created = attr.ib(default=None)   # pwdkm-next-created
    annotations = attr.ib(default=attr.Factory(dict))

    def encrypt_for(self, bytes):
        'encrypt the passed bytes so that this key-custodian can decrypt'
        return nacl.public.SealedBox(self._public_key).encrypt(bytes)

    def decrypt_as(self, creds, bytes):
        'decrypt the passed bytes that were encrypted for this key-custodian'
        if creds.name != self.name:
            raise PPError('credential name mismatch: expected %r, got %r'
                          % (self.name, creds.name))
        if self._raw_key:
            key_bytes = _kdf_raw(creds, self._salt)
        else:
            key_bytes = _kdf(creds, self._salt,
                             opslimit=self._opslimit,
                             memlimit=self._memlimit)
        return nacl.public.SealedBox(
            nacl.public.PrivateKey(key_bytes)).decrypt(bytes)

    @classmethod
    def from_creds(cls, creds, opslimit=None, memlimit=None):
        'create a new user based on new credentials'
        salt = os.urandom(8)
        private_key = nacl.public.PrivateKey(_kdf(creds, salt,
                                                  opslimit=opslimit,
                                                  memlimit=memlimit))
        return cls(
            name=creds.name, public_key=private_key.public_key, salt=salt,
            opslimit=opslimit, memlimit=memlimit, raw_key=False)
    @classmethod
    def from_raw_creds(cls, creds):
        'create a new user from a raw-key (P<64hex>P) passphrase'
        if not is_raw_passphrase(creds.passphrase):
            raise PPError('raw-key passphrase must match P<64 hex chars>P format')
        salt = os.urandom(8)
        private_key = nacl.public.PrivateKey(_kdf_raw(creds, salt))
        return cls(
            name=creds.name, public_key=private_key.public_key, salt=salt,
            opslimit=None, memlimit=None, raw_key=True)

    @classmethod
    def from_data(cls, name, data):
        carried = dict(
            created=data.get('pwdkm-created'), next_pwdkm=data.get('pwdkm-next'),
            next_created=data.get('pwdkm-next-created'),
            annotations={k: v for k, v in data.items() if k.startswith('x-')})
        # password derived key material
        raw = base64.b64decode(data['pwdkm'])
        version = raw[0]
        if version == 0:
            # v0: version(1) + salt(8) + pubkey(32)
            if len(raw) != 41:
                raise PPError('custodian %r pwdkm v%d: expected %d bytes, got %d'
                              % (name, version, 41, len(raw)))
            payload = raw[1:]
            salt, public_key = payload[:8], payload[8:8 + nacl.public.PublicKey.SIZE]
            return cls(
                name=name, public_key=nacl.public.PublicKey(public_key),
                salt=salt, opslimit=None, memlimit=None, **carried)
        elif version == 1:
            # v1: version(1) + opslimit(4 LE) + memlimit(4 LE) + salt(8) + pubkey(32)
            if len(raw) != 49:
                raise PPError('custodian %r pwdkm v%d: expected %d bytes, got %d'
                              % (name, version, 49, len(raw)))
            opslimit, memlimit = struct.unpack_from('<II', raw, 1)
            if ((opslimit > KDF_OPSLIMIT_MAX or memlimit > KDF_MEMLIMIT_MAX)
                    and not _env_flag('PPROTECT_TRUST_KDF_PARAMS')):
                raise PPError('custodian %r stored KDF params exceed limits:'
                              ' opslimit=%r (max %r), memlimit=%r (max %r);'
                              ' set PPROTECT_TRUST_KDF_PARAMS=1 to load anyway'
                              % (name, opslimit, KDF_OPSLIMIT_MAX, memlimit, KDF_MEMLIMIT_MAX))
            payload = raw[9:]
            salt, public_key = payload[:8], payload[8:8 + nacl.public.PublicKey.SIZE]
            return cls(
                name=name, public_key=nacl.public.PublicKey(public_key),
                salt=salt, opslimit=opslimit, memlimit=memlimit, raw_key=False,
                **carried)
        elif version == 2:
            # v2: version(1) + salt(8) + pubkey(32) - raw key, no argon2
            if len(raw) != 41:
                raise PPError('custodian %r pwdkm v%d: expected %d bytes, got %d'
                              % (name, version, 41, len(raw)))
            payload = raw[1:]
            salt, public_key = payload[:8], payload[8:8 + nacl.public.PublicKey.SIZE]
            return cls(
                name=name, public_key=nacl.public.PublicKey(public_key),
                salt=salt, opslimit=None, memlimit=None, raw_key=True, **carried)
        else:
            raise PPError('unsupported pwdkm version %s' % version)

    def as_data(self):
        if self._raw_key:
            # v2 format
            raw = b'\x02' + self._salt + self._public_key.encode()
        elif self._opslimit is not None and self._memlimit is not None:
            # v1 format
            raw = (b'\x01'
                   + struct.pack('<II', self._opslimit, self._memlimit)
                   + self._salt + self._public_key.encode())
        else:
            # v0 format (backward compat)
            raw = b'\x00' + self._salt + self._public_key.encode()
        data = collections.OrderedDict([('pwdkm', base64.b64encode(raw).decode('utf8'))])
        for field, val in (('pwdkm-created', self.created), ('pwdkm-next', self.next_pwdkm),
                           ('pwdkm-next-created', self.next_created)):
            if val is not None:
                data[field] = val
        data.update(sorted(self.annotations.items()))
        return data


@attr.s(frozen=True)
class _Owner(object):
    'represents an ownership relationship between a key-custodian and a key-domain'
    _name = attr.ib()
    _enc_domain_private_key = attr.ib()

    @classmethod
    def from_custodian_and_pkey(cls, key_custodian, pkey):
        '''
        create an ownership relationship based on a key_custodian
        and decrypted private key
        '''
        return cls(key_custodian.name, key_custodian.encrypt_for(pkey.encode()))

    def decrypt_private_key_bytes(self, creds, key_custodian):
        'decrypt the private key based on the passphrase'
        return key_custodian.decrypt_as(creds, self._enc_domain_private_key)

    @classmethod
    def from_data(cls, name, encrypted_private_key_bytes):
        return cls(name, _decode(encrypted_private_key_bytes))

    def as_data(self):
        return _encode(self._enc_domain_private_key)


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
    'Represents a key domain with all values encrypted.'
    _name = attr.ib()
    _pub_key = attr.ib()
    _secrets = _err_map_attrib('secret')
    _owners = _err_map_attrib('owner')
    annotations = attr.ib(default=attr.Factory(dict))

    def _decrypt_private_key(self, key_custodian, creds):
        return nacl.public.PrivateKey(
            self._owners[creds.name].decrypt_private_key_bytes(
                creds, key_custodian))

    def get_decrypted(self, key_custodian, creds):
        if creds.name not in self._owners:
            raise PPError('{} is not an owner of {}'.format(
                creds.name, self._name))
        box = nacl.public.SealedBox(self._decrypt_private_key(
            key_custodian, creds))
        secrets = {}
        for name, val in self._secrets.items():
            secrets[name] = box.decrypt(val).decode('utf8')
        return _KeyDomain(secrets)

    def set_secret(self, name, value):
        'return a copy of the EncryptedKeyDomain with the new secret name/value'
        name_match = _VALID_NAME_RE.match(name)
        if not name_match:
            raise ValueError('valid secret names must begin with a letter, and'
                             ' consist only of ASCII letters, digits,'
                             ' hyphens, and underscores, not: %r' % name)

        secrets = dict(self._secrets)
        box = nacl.public.SealedBox(self._pub_key)
        secrets[name] = box.encrypt(value.encode('utf8'))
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

    def add_owner(self, cur_creds, cur_key_custodian, new_key_custodian):
        'add a new owner based on a current owners credentials'
        domain_private_key = self._decrypt_private_key(
            cur_key_custodian, cur_creds)
        owners = dict(self._owners)
        owners[new_key_custodian.name] = _Owner.from_custodian_and_pkey(
            new_key_custodian, domain_private_key)
        return attr.evolve(self, owners=owners)

    def rm_owner(self, key_custodian_name):
        'remove owner, checking that domain has at least one user'
        if key_custodian_name not in self._owners:
            raise PPError("{} not an owner of {} (owners are {})".format(
                key_custodian_name, self._name, ", ".join(self._owners)))
        if len(self._owners) == 1:
            raise PPError(
                "cannot delete last owner {} from {} "
                "(secrets would be irretrievable)".format(key_custodian_name, self._name))
        return attr.evolve(self, owners=_deleted(self._owners, key_custodian_name))

    def get_owner_names(self):
        return list(self._owners)

    @classmethod
    def from_owner(cls, name, key_custodian):
        'create a new (empty) EncryptedKeyDomain with an initial owner'
        domain_private_key = nacl.public.PrivateKey.generate()
        return cls(
            name=name,
            pub_key=domain_private_key.public_key,
            secrets={},
            owners={
                key_custodian.name:
                    _Owner.from_custodian_and_pkey(
                        key_custodian, domain_private_key)})

    @classmethod
    def from_data(cls, name, data):
        'convert nested dict/list/str to instance'
        return cls(
            name=name,
            pub_key=nacl.public.PublicKey(
                _decode(data['meta']['public-key'])),
            owners={
                name: _Owner.from_data(name, owner_data)
                for name, owner_data in data['meta']['owners'].items()},
            secrets={
                name.split('secret-', 1)[1]: _decode(val)
                for name, val in data.items()
                if name.startswith('secret-')},
            annotations={k: v for k, v in data['meta'].items() if k.startswith('x-')})

    def as_data(self):
        'convert instance to nested dict/list/str'
        data = { "secret-" + name: _encode(val)
                 for name, val in self._secrets.items() }
        # ensure keys go in sorted order
        data = collections.OrderedDict(sorted(data.items()))
        data['meta'] = collections.OrderedDict([
            ("public-key", _encode(self._pub_key.encode())),
            ("owners", collections.OrderedDict(
                sorted([(name, owner.as_data()) for name, owner in self._owners.items()]))),
        ])
        data['meta'].update(sorted(self.annotations.items()))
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
        if _uses_pq_format(contents):
            raise PPError(_PQ_FORMAT_MSG.format(path=path))
        try:
            _FILE_SCHEMA.validate(contents)
        except schema.SchemaError as se:
            raise PPError('%s does not match the protected file format: %s'
                          % (path, _summarize_schema_error(se)))
        log = contents.pop('audit-log')
        annotations = {key: contents.pop(key) for key in list(contents)
                       if key.startswith('x-')}
        key_custodians = {
            name: _KeyCustodian.from_data(name, val)
            for name, val in contents.pop('key-custodians').items()}
        encrypted_domains = {
            name: _EncryptedKeyDomain.from_data(name, data)
            for name, data in contents.items() }
        return cls(
            path=path, domains=encrypted_domains,
            key_custodians=key_custodians, log=log, annotations=annotations)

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
        cur_time_str = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        new_entry = cur_time_str + ' -- ' + (entry.format(*a, **kw))
        return self._log + [new_entry]

    def get_audit_log(self):
        return list(self._log)

    def write(self):
        'write contents to file'
        contents = self.get_contents()
        with atomic_save(self.path) as file:
            file.write(contents.encode('utf8'))
        return

    def add_domain(self, domain_name, key_custodian_name):
        '''
        return a copy with a new domain, empty but with one initial key custodian
        owner who can add other owners
        '''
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
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].set_secret(name, value)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('set secret {} in {}', name, domain_name))

    def add_secret(self, domain_name, name, value):
        'add a secret that doesnt exist yet'
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].add_secret(name, value)
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('added secret {} in {}', name, domain_name))

    def update_secret(self, domain_name, name, value):
        'update the value of a secret that already exists'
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
        domains = dict(self._domains)
        domains[domain_name] = self._domains[domain_name].add_owner(
            cur_creds=creds, cur_key_custodian=self._key_custodians[creds.name],
            new_key_custodian=self._key_custodians[key_custodian_name])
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

    def add_key_custodian(self, creds, opslimit=None, memlimit=None):
        key_custodians = dict(self._key_custodians)
        if creds.name in key_custodians:
            raise PPError(
                'tried to add key custodian that already exists: {}'.format(creds.name))
        key_custodians[creds.name] = _KeyCustodian.from_creds(creds, opslimit=opslimit, memlimit=memlimit)
        return attr.evolve(
            self, key_custodians=key_custodians,
            log=self._new_log('created key custodian {}', creds.name))

    def add_raw_key_custodian(self, creds):
        'add a key custodian using a raw-key (P<64hex>P) passphrase, no KDF'
        key_custodians = dict(self._key_custodians)
        if creds.name in key_custodians:
            raise PPError(
                'tried to add key custodian that already exists: {}'.format(creds.name))
        key_custodians[creds.name] = _KeyCustodian.from_raw_creds(creds)
        return attr.evolve(
            self, key_custodians=key_custodians,
            log=self._new_log('created raw-key custodian {}', creds.name))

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
        new_kc = _KeyCustodian.from_creds(Creds(creds.name, new_passphrase), opslimit=opslimit, memlimit=memlimit)
        return self._replace_key_custodian(creds, new_kc, 'updated key custodian passphrase')

    def rekey_custodian(self, creds, new_creds, raw_key=False, opslimit=None, memlimit=None):
        '''Replace a custodian's key material entirely (new passphrase, new KDF type).
        The custodian name (email) must match between creds and new_creds.'''
        if creds.name != new_creds.name:
            raise PPError('rekey requires same custodian name, got %s and %s' % (creds.name, new_creds.name))
        if raw_key:
            new_kc = _KeyCustodian.from_raw_creds(new_creds)
        else:
            new_kc = _KeyCustodian.from_creds(new_creds, opslimit=opslimit, memlimit=memlimit)
        return self._replace_key_custodian(creds, new_kc, 'rekeyed custodian')

    def _replace_key_custodian(self, creds, new_kc, log_action):
        '''Internal: replace a custodian's key material and re-encrypt domain ownership.'''
        cur_kc = self._key_custodians[creds.name]
        # a staged key is independent of the current one and survives;
        # pwdkm-created described the key being replaced, so it is dropped
        new_kc = attr.evolve(new_kc, next_pwdkm=cur_kc.next_pwdkm,
                             next_created=cur_kc.next_created,
                             annotations=cur_kc.annotations)
        key_custodians = dict(self._key_custodians)
        key_custodians[creds.name] = new_kc
        domains = dict(self._domains)
        updated = []
        for name, domain in domains.items():
            if creds.name in domain.get_owner_names():
                domains[name] = self._domains[name].add_owner(
                    cur_creds=creds, cur_key_custodian=cur_kc,
                    new_key_custodian=new_kc)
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
            key_custodian.decrypt_as(creds, key_custodian.encrypt_for(b'\0'))
        except Exception:  # TODO: what crypto error?
            return False
        return True

    def get_custodian_domains(self, key_custodian_name):
        '''Return list of domain names where key_custodian_name is an owner.'''
        return [name for name, domain in self._domains.items()
                if key_custodian_name in domain.get_owner_names()]

    def has_staged_key(self, key_custodian_name):
        '''Whether the custodian carries a key staged by pocket_protector
        26.5's `pprotect rotate stage` (preserved, never used, by this release).'''
        return self._key_custodians[key_custodian_name].next_pwdkm is not None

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
        cur_domain = self._domains[domain_name]
        key_custodian = self._key_custodians[creds.name]
        cur_secrets = cur_domain.get_decrypted(key_custodian, creds)
        new_domain = attr.evolve(
            _EncryptedKeyDomain.from_owner(domain_name, key_custodian),
            annotations=cur_domain.annotations)
        for name, val in cur_secrets.items():
            new_domain = new_domain.set_secret(name, val)
        for owner_name in cur_domain.get_owner_names():
            new_domain = new_domain.add_owner(
                cur_creds=creds, cur_key_custodian=key_custodian,
                new_key_custodian=self._key_custodians[owner_name])
        domains = dict(self._domains)
        domains[domain_name] = new_domain
        return attr.evolve(
            self, domains=domains,
            log=self._new_log('rotated key for domain {}', domain_name))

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
