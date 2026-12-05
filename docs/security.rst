Security Design
===============

This document describes PocketProtector's security architecture, threat
model, and considerations for agent and automation use.


Theory of operation
-------------------

PocketProtector's ``protected.yaml`` file consists of *key domains* at
the root level. Each domain stores data encrypted by a keypair:

* The **public key** is stored in plaintext, so that anyone may encrypt
  and add a new secret.
* The **private key** is encrypted with each owner's passphrase. The
  owners are known as *key custodians*, and their private keys are
  protected by passphrases.

New files use the post-quantum (PQ) format: HPKE with X-Wing
(ML-KEM-768 + X25519), HKDF-SHA256 and ChaCha20-Poly1305. Older files use the legacy
format, NaCl's ``SealedBox`` (Curve25519 + XSalsa20-Poly1305), which
this release reads but no longer writes. Passphrases are processed
through Argon2id key derivation.


File structure
--------------

The ``protected.yaml`` file is a self-contained YAML document:

.. code-block:: yaml

   dev:
     meta:
       public-key: <base64>
       owners:
         alice@example.com: <encrypted-private-key>
         tom@example.com: <encrypted-private-key>
     secret-db-password: <encrypted-value>
     secret-api-key: <encrypted-value>
   prod:
     meta:
       public-key: <base64>
       owners:
         tom@example.com: <encrypted-private-key>
     secret-db-password: <encrypted-value>
   key-custodians:
     alice@example.com:
       pwdkm: <base64>
       pwdkm-created: '2026-01-01T00:00:00Z'
     tom@example.com:
       pwdkm: <base64>
       pwdkm-created: '2026-01-01T00:00:00Z'
   audit-log:
   - "2026-01-01T00:00:00Z -- created key custodian tom@example.com"
   - "2026-01-01T00:00:01Z -- created domain dev with owner tom@example.com"

All state PocketProtector needs to operate is included in this file. The
file is designed for ``git diff``, ``git blame``, and ``git log``.

Custodian entries may also carry a staged key (``pwdkm-next``) and a
previous key (``pwdkm-prev``), each with a ``-created`` timestamp; see
:doc:`rotation`. Keys starting with ``x-`` at the root, under a
custodian, or in a domain's ``meta`` are annotations: preserved on every
write, never interpreted. Every other key is rejected.

``audit-log`` entries are unauthenticated free-form strings: anyone
with write access to ``protected.yaml`` can add, edit, or remove
them. ``list-audit-log`` is informational only; VCS history
(``git log protected.yaml``) is the authoritative record of who
changed what (AUDIT-INTEG-001).


Cryptographic details
---------------------

* **Key derivation**: Argon2id via pyca/cryptography (byte-identical to
  libsodium's ``crypto_pwhash_argon2id``, which earlier releases used
  through PyNaCl). Three modes:

  * ``hard`` (default): opslimit 4, memlimit 256 MiB -- ~0.8s
  * ``fast``: opslimit 2, memlimit 64 MiB -- ~0.1s
  * ``raw``: No KDF. A 256-bit random key is used directly. Format:
    ``P<64 hex chars>P``. Format validation checks shape, not entropy; key
    strength depends on its randomness source, so use the built-in
    ``os.urandom``-backed generator rather than hand-crafted hex.

  Stored KDF costs (pwdkm v1 and v3) are checked when the file is loaded,
  before any key derivation. The maximum ``opslimit`` is **4** and the
  maximum ``memlimit`` is **1,073,741,824 bytes (1 GiB)**. Exceeding either
  ceiling raises ``PPError``; costs are never silently clamped because that
  would change the derived key. Costs below opslimit 1 or memlimit 8192
  bytes are always refused.

  For a trusted file that intentionally uses higher costs, set
  ``PPROTECT_TRUST_KDF_PARAMS=1`` before loading it. Only ``1``,
  ``true``, or ``yes`` (case-insensitive) enables trusting; any other
  value, including ``0`` and ``false``, leaves the ceilings active for
  both CLI and library callers. Leave it unset for untrusted files, and
  ensure sufficient memory and CPU are available before deriving a key
  with trusted higher costs.

* **Salt construction (accepted as-is)**: the effective Argon2id salt
  for each custodian is ``sha512(salt ‖ custodian name)[:16]`` -- 16
  bytes, the RFC 9106 salt width, carrying the stored random salt
  (``os.urandom(16)`` for PQ keys, ``os.urandom(8)`` for legacy keys)
  plus the per-custodian name. Salts require uniqueness, not secrecy;
  this construction is deterministic per custodian name by design, and
  the audit finding (KDF-SALT-001) is accepted rather than changed.

* **Encryption**: HPKE with X-Wing (ML-KEM-768 + X25519) for PQ-format
  files; NaCl ``SealedBox`` (X25519) is read-only for legacy-format files.
  A custodian's 32-byte KDF output is their X-Wing seed; a domain key is a
  random 32-byte X-Wing seed, wrapped to each owner.
* **Secret storage**: Each secret is encrypted with the domain's public
  key. Only domain owners (who hold the private key, encrypted under
  their passphrase) can decrypt. In the PQ format, the HPKE ``info``
  binds each secret to its domain and name, and each owner wrap to its
  domain and owner, so ciphertext moved elsewhere in the file fails to
  decrypt.
* **Versioned binary format**: Key material is prefixed with a version
  byte for forward compatibility: object version 0 is legacy, 3 is PQ.
  Custodian ``pwdkm`` payloads must be exactly 41 bytes for v0/v2,
  49 bytes for v1, or 1242 bytes for v3 (PQ) after Base64 decoding; both
  truncated payloads and trailing bytes raise ``PPError``.


Formats and key rotation
------------------------

Legacy-format files are read-only; ``pprotect rotate stage`` and
``pprotect rotate apply`` move them to the PQ format, and the same
commands handle routine key rotation afterwards. A file never mixes the
two formats. See :doc:`rotation`, which covers the 2026-12-01 NSA
advisory (`PDF
<https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>`_)
and `Filippo Valsorda's reading of it
<https://words.filippo.io/nsa-advisory/>`_ that prompted the change.


Threat model
------------

**Assumed attacker capability**: Read access to ``protected.yaml``. This
could happen because a developer's laptop is compromised, GitHub
credentials are compromised, or git history is accidentally pushed to a
public repo.

**What the attacker gets**: Environment and secret names, and which
secrets are used in which environments. The names and structure are
visible; values are not.

**What the attacker cannot do**: Decrypt any secret values without the
correct custodian passphrase.

**Write access**: PocketProtector does not provide write protection.
Write access control is delegated to the VCS (git permissions, signed
commits, branch protection). Neither the file nor individual entries are
signed, since the security model assumes an attacker does not have write
access. Note that write subcommands (``add-secret``, ``update-secret``,
``rm-secret``, ``rm-domain``, ``rm-owner``) require no credentials by
design; an attacker with write access can substitute a domain's
``meta.public-key`` so that secrets added afterwards encrypt to the
attacker (existing secrets stay safe). See the README FAQ,
"Securing Write Access" (UNAUTH-MUT-001, PUBKEY-SUB-001).

The file is designed for use alongside VCS tools:

* ``git log protected.yaml`` -- view change history
* ``git blame protected.yaml`` -- see who changed what
* Signed commits are a particularly good complement

Supply chain
------------

Direct runtime dependencies are attrs, cryptography (pyca), PyNaCl
(legacy-format reads only), ruamel.yaml, schema, and
face, plus vendored boltons code (``pocket_protector/_vendor``,
BSD-licensed, copied verbatim from boltons 25.0.0 -- the exact
artifact an OSTIF audit reviewed). pocket_protector, face, and boltons
share a maintainer; downstream users should weigh that trust decision
(DEP-FACE-001). CI actions are SHA-pinned and the lockfile records
package hashes. face's ``--flagfile`` (an arbitrary file read,
pre-auth) is disabled at the root Command; a face upgrade changing
that default must be caught in review.


Passphrase security by domain
------------------------------

Passphrase security will depend on the domain:

* A **development** domain may set the passphrase as an environment
  variable or hardcode it in a configuration file. The risk is low --
  dev secrets are typically non-sensitive.
* A **production** domain would likely require manual entry of an
  authorized release engineer, or use AWS/GCP/Heroku key management
  solutions to inject the passphrase.

This layered approach lets teams balance security with convenience for
each environment.


Agent and automation security
------------------------------

PocketProtector is commonly used in CI/CD pipelines and increasingly
alongside AI coding agents. In these contexts, secret hygiene matters
more than usual.

``PPROTECT_ENABLE_DEBUG`` (``1``/``true``/``yes``, case-insensitive)
drops the CLI into ``pdb.post_mortem()`` on unhandled exceptions. It
is for interactive debugging only; never enable it in automation, where
it would hang the process at a debugger prompt.

In-repo agent-instruction files (``.omp/skills/**``) are maintainer
tooling that runs shell commands at release time. Treat changes to them
as release-critical in code review (SUPPLY-OMP-001).

Credential injection: safest to weakest
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

1. **pprotect exec** (safest): Decrypts a domain and injects secrets as
   env vars into a child process. The custodian passphrase is scrubbed
   from the child environment. Secrets exist only in the child process
   memory, never on disk or in the parent env.

   .. code-block:: bash

      pprotect exec --domain prod -- ./myapp --flag arg

2. **--passphrase-file from a restricted mount**: Store the passphrase
   on a tmpfs or Docker secret mount with ``0400`` permissions. Keeps
   the passphrase off the command line and out of the process
   environment.

   .. code-block:: bash

      pprotect decrypt-domain prod --passphrase-file /run/secrets/pp_pass

3. **PPROTECT_PASSPHRASE env var** (simplest): The classic option but
   not the safest. Readable by any subprocess, including AI agents,
   build scripts, and debug tooling.

Security note on pprotect exec
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An agent or process that can run arbitrary commands could call
``pprotect decrypt-domain`` directly. ``exec`` reduces *accidental*
exposure (logged output, env dumps, process listings), not adversarial
exfiltration by a fully compromised agent. Defense in depth still
applies: restrict filesystem access, use scoped custodians, and audit
the ``protected.yaml`` change log.


What PocketProtector is not
----------------------------

PocketProtector manages **static deploy-time secrets** -- database
passwords, API keys, TLS certificates. It is not a runtime credential
manager.

Explicit non-goals:

* **Network daemon / SaaS mode** -- serverless is the value prop
* **Time-limited credentials** -- no clock-based expiry; use
  ``pprotect exec`` to limit secret lifetime to a process
* **Per-secret access control** -- domains are the access boundary
* **MCP server mode** -- use ``pprotect exec`` to inject secrets into
  MCP server processes at startup
* **Output redaction** -- PocketProtector does not scan subprocess
  output for leaked secret values
* **Repo leak scanning** -- PocketProtector does not scan source files
  for accidentally committed secrets
