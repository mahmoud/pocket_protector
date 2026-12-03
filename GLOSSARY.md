# Glossary

**Key custodian**: an identity (email) holding a passphrase-derived keypair.

**Domain**: a named set of secrets sharing one domain keypair.

**Owner**: a custodian who can decrypt a domain (holds a wrap of its key).

**Legacy format**: X25519 / NaCl SealedBox objects (version byte 0; pwdkm v0–v2).

**PQ format**: X-Wing (ML-KEM-768 + X25519) HPKE objects (version byte 3).

**Staged key**: a custodian's next key (`pwdkm-next`), published before use.

**Apply**: whole-file rotation (fresh domain keys, secrets re-encrypted, staged keys promoted); the first apply on a legacy file is the migration.

**Previous key**: a custodian's replaced key (`pwdkm-prev`), still accepted until retired.

**Retire**: deleting previous keys and their wraps; ends the overlap.

**Ratchet**: the rule that a PQ-format file never receives legacy-format objects.

**Annotation**: an `x-*` key pprotect preserves but never interprets.
