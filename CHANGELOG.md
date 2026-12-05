PocketProtector's CHANGELOG
============================

PocketProtector is a growing utility! This document records its growth.

PocketProtector uses the [CalVer](https://calver.org) versioning
scheme (`YY.MINOR.MICRO`).

Check this page when upgrading, we strive to keep the updates
summarized and readable.

26.5.0
------
*(December 4, 2026)*

* New post-quantum (PQ) file format: HPKE with X-Wing (ML-KEM-768 +
  X25519), prompted by the 2026-12-01 NSA advisory. Files from earlier
  releases (legacy X25519 format) stay readable but are read-only; move
  them to the PQ format with `pprotect rotate stage` and
  `pprotect rotate apply`. Upgrade every reader to 26.4.4 or later before
  the first `rotate stage`, and to 26.5 before `rotate apply`. See the
  [rotation guide](https://pocket-protector.readthedocs.io/en/latest/rotation.html).
* New `pprotect rotate stage|status|apply|retire` for staged, asynchronous
  key rotation with a two-key overlap until `retire`.
* Argon2id now runs through pyca/cryptography (`cryptography>=48` is a new
  dependency); derived keys are unchanged.
* Writes that would make a protected file larger than the 10 MiB load
  limit are refused and leave the file untouched. PQ secrets take about
  1.6 KB each; split larger legacy files before `rotate apply`.

26.4.4
------
*(December 3, 2026)*

* Bridge release for 26.5's post-quantum (PQ) format and staged key
  rotation. Files in which custodians have run 26.5's
  `pprotect rotate stage` stay readable and writable, and the staged keys
  are preserved on every write, so readers only need 26.5 once
  `pprotect rotate apply` has run. See the
  [rotation notes](https://pocket-protector.readthedocs.io/en/latest/rotation.html).
* PQ-format files are refused with a one-line upgrade message.
* `x-*` annotation keys are preserved at the root, under custodians, and in
  domain `meta`. Domain names starting with `x-` are now reserved.
* `add-domain` refuses names that could not be read back (`x-*`, `meta*`,
  `key-custodians`, `audit-log`, control characters) instead of writing a
  broken file.
* A protected file that does not match the format now fails with a one-line
  error (exit 1) instead of a `SchemaError` traceback.
* Write commands print a note that 26.5 makes legacy-format files read-only
  until they are moved to the PQ format. `set-key-custodian-passphrase` and
  `rekey-custodian` also note when a staged key keeps its earlier passphrase.
* `list-audit-log` works on files that fail validation, PQ-format files
  included.
* `init` creates the protected file exclusively, refusing to follow a
  symlink (even a dangling one) at the target path (INIT-SYMLINK-001).

26.4.3
------
*(October 8, 2026)*

* `exec` refuses to inject secrets whose names would set loader or
  interpreter variables (`PATH`, `IFS`, `ENV`, `BASH_ENV`, `NODE_OPTIONS`,
  `PERL5OPT`, `PERL5LIB`, `LD_*`, `DYLD_*`, `PYTHON*`, `GIT_*`); use
  `--prefix` or `--uppercase` to inject them under another name (EXEC-ENV-001).
* Replace terminal control characters with U+FFFD in listings, audit log,
  `--confirm` diffs, and error messages, so a hostile protected file cannot
  inject terminal escapes (TERM-ESC-001, CHAIN-03).
* Reject protected files over 10 MiB, with YAML aliases, nested deeper than
  100 levels, or with control characters in custodian or domain names
  (YAML-DOS-001).
* Disable face's undocumented `--flagfile`, which read arbitrary files before
  authentication (CHAIN-01/02/04/05).
* Boolean env vars (`PPROTECT_TRUST_KDF_PARAMS`, `PPROTECT_ENABLE_DEBUG`)
  only enable on `1`, `true`, or `yes` (ENV-BOOL-001).
* `rm-owner` warns that a removed owner can still decrypt until domain keys
  are rotated and secret values changed (RM-OWNER-001).
* Vendor the boltons modules in use; `boltons` is no longer a direct
  dependency (DEP-FACE-001).
* Document audit-resolved trust assumptions in the security docs.

26.4.2
------
*(September 7, 2026)*

* Quote shell command substitution in the eval recipes to prevent word
  splitting and pathname expansion (PP-002); place options before the domain.
* Reject stored v1 KDF costs above 4 operations or 1 GiB before derivation;
  allow explicit trusted-file loading with PPROTECT_TRUST_KDF_PARAMS=1 (PP-003).
* Reject truncated or overlong custodian key material in all wire versions
  instead of accepting trailing bytes or leaking low-level errors (HO-001).
* Clarify that raw-key format validation does not establish entropy; use the
  built-in randomness-backed generator rather than hand-crafted hex (HO-002).

26.4.1
------
*(July 23, 2026)*

* Promote --ignore-env to a visible, documented flag (was hidden with display=False)
* Fix --ignore-env to actually skip credential env var reads (previously only gated the error check)
* Allow --non-interactive --ignore-env when --passphrase-file supplies credentials
* Improve error message for --non-interactive + --ignore-env to reference CLI flags

26.4.0
------
*(July 21, 2026)*

* Add --domain, --secret-name, and --from-file flags to add-secret and
  update-secret, so secret values (multi-line PEMs, values >1024 bytes)
  can be loaded from a file or stdin instead of an interactive prompt
* CI: pin GitHub Actions to commit SHAs and restrict workflow token permissions

26.3.0
------
*(June 18, 2026)*

* Add Creds.from_env() classmethod for reading credentials from environment
* Organize CLI subcommands into groups (Access Management, Domain Management,
  Secret Management, Secret Access) for clearer ``--help`` output
* Drop Python 3.9 support (face 26.0.1 requires Python 3.10+)

26.1.0
------
*(June 3, 2026)*

* Add PPROTECT_ENV_PREFIX env var for setting --env-prefix default
* Tighten shell escaping and secret name validation
* Documentation improvements: new 'Why PocketProtector' page, ReadTheDocs setup

26.0.0
------
*(May 8, 2026)*

* Add exec subcommand for injecting secrets into subprocess environments
* Add output format options (env, shell, json, raw) for decrypt-domain
* Add --env-prefix flag for configurable credential environment variable prefix
* Add secret name filter for decrypt-domain
* Add v2 raw-key custodians with hex passphrase support
* Add per-custodian KDF parameters (sensitive, interactive)
* Add rekey-custodian command
* Add migrate-owner command
* Add list-user-secrets command
* Replace --fast-crypto with --key-type (hard, fast, raw)
* Fix list-all-secrets command
* Switch to flit build backend with pyproject.toml
* Add GitHub Actions CI (Python 3.9-3.14, Linux/Mac/Windows) and OIDC publishing
* Fix datetime.utcnow() deprecation warning
* Drop Python 2 support


20.0.1
------
*(January 22, 2020)*

* Fix new user prompt formatting

20.0.0
------
*(January 21, 2020)*

* Python 3 support by way of refactor to use the [face](https://github.com/mahmoud/face) framework
* Extensive testing

18.0.1
------
*(August 22, 2018)*

Fix a schema validation error that occurred when loading a protected
file, due to a breaking change in `ruamel.yaml` version
0.15.55. That's [0ver](https://0ver.org/), folks.

18.0.0
------
*(February 5, 2018)*

Initial release with complete featureset.
