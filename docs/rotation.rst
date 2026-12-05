Key rotation
============

Overview
--------

A rotation replaces the keys protecting a ``protected.yaml`` file in one
step, called **apply**:

* every domain gets a fresh domain key;
* every secret is re-encrypted under its domain's new key;
* every custodian who has **staged** a new key has it promoted to their
  current key.

Rotation is staged because an owner can only wrap a domain key to
public keys that are already in the file. Each custodian publishes their
next public key ahead of time (``pprotect rotate stage``), commits it,
and moves on; nobody has to be in the same room or share a passphrase.
Once every key is staged, any owner runs ``pprotect rotate apply``.

The same flow serves ordinary rotations (an annual passphrase change, a
departed teammate) and the one-time upgrade of a legacy file to the
post-quantum (PQ) format, described at the end of this page.


Staging a key
-------------

.. code-block:: bash

   pprotect rotate stage

Prompts for your email and current passphrase, then for a new
passphrase. Leaving the new passphrase blank keeps your current one;
the staged key is still new, since it gets a fresh salt.

* ``--key-type fast`` or ``--key-type hard`` stages a passphrase key with
  that KDF cost. Without ``--key-type`` the staged key keeps your
  current key type and KDF cost.
* ``--key-type raw`` generates a new raw key and asks you to confirm you
  saved it. A custodian who already has a raw key and stages without
  ``--key-type`` keeps that raw key (with a new salt).
* Changing a raw key to a passphrase key requires a new passphrase.

Staging again replaces your earlier staged key. Staging writes the file,
so commit it like any other change.


Changing a passphrase after staging
-----------------------------------

A staged key keeps the passphrase chosen when it was staged. If you
change your passphrase with ``set-key-custodian-passphrase`` or
``rekey-custodian`` after staging, run ``pprotect rotate stage`` again.
Otherwise the staged key, with the earlier passphrase, takes over at
``rotate apply``. Both commands print a note when this applies.


Checking readiness
------------------

.. code-block:: bash

   pprotect rotate status

Shows the file's format, each custodian's key format and dates, and
whether apply can run. For example, a legacy file midway through
staging:

.. code-block:: text

   format: legacy (X25519)
   custodians:
     bot@example.com: legacy key; staged PQ key 2026-12-04T17:02:11Z
     kurt@example.com: legacy key; staged PQ key 2026-12-04T16:40:55Z
     mh@example.com: legacy key
   apply: blocked
     - mh@example.com has not staged a key and owns dev, prod: they run `pprotect rotate stage`, or an owner removes them with `pprotect rm-owner`

Once every blocker is cleared, the last line reads ``apply: ready``.


Applying
--------

.. code-block:: bash

   pprotect rotate apply

Run as any domain owner. Apply decrypts every domain, so it needs
credentials from at least one owner of each domain. Your own
credentials come from the usual sources (``--user``, environment,
``--passphrase-file``, or a prompt). For each domain you do not own,
apply prints ``Still need an owner of: ...`` and prompts for another
owner's email and passphrase. Co-owners type their passphrase into your
terminal, so collect those in person or on a call.

With ``--non-interactive``, apply fails and names the domains it still
needs credentials for, instead of prompting.

Apply is always a full rotation: fresh domain keys and every secret
re-encrypted, even when only one custodian staged a key.


Overlap and retiring
--------------------

After an apply, each custodian whose key was replaced keeps the old key
as a **previous key**. Both passphrases decrypt every domain the
custodian owns, so a deploy secret store holding the old passphrase
keeps working until you switch it over.

When every deploy has moved to the new passphrases, delete the previous
keys:

.. code-block:: bash

   pprotect rotate retire          # prompts for one custodian's email
   pprotect rotate retire --all    # every previous key

The next apply is refused until previous keys are retired, so at most
two keys per custodian are ever live. Staging also requires your
current passphrase, not the previous one.


Custodians who never stage
--------------------------

Apply waits for every custodian who owns a domain. If someone has left,
or will not stage in time, an owner removes them from each domain they
own:

.. code-block:: bash

   pprotect rm-owner

On a legacy file, custodians with an unstaged legacy key who own no
domains are removed at apply (apply prints their names, and the audit
log records it), because a legacy key cannot remain in a PQ-format file.
Re-adding someone later is the usual ``pprotect add-key-custodian``
followed by ``pprotect add-owner``.


Rotation accounting for CI
--------------------------

Each custodian entry records when its keys were created:

* ``pwdkm-created``: the current key;
* ``pwdkm-next-created``: the staged key, if any;
* ``pwdkm-prev-created``: the previous key, if any.

These are plain UTC timestamps. pprotect enforces no rotation policy;
a CI check can. For example, with the jq-syntax ``yq``
(``pip install yq``), list custodians whose current key is over a year
old (custodians from older files, with no date recorded, are listed
too):

.. code-block:: bash

   yq -r '(now - 365*86400 | strftime("%Y-%m-%dT%H:%M:%SZ")) as $cutoff
          | ."key-custodians" | to_entries[]
          | select((.value."pwdkm-created" // "") < $cutoff) | .key' protected.yaml

Policy metadata belongs in **annotations**: any key starting with ``x-``
at the root, under a custodian, or in a domain's ``meta``. pprotect
preserves annotations through every write and never interprets them.

.. code-block:: yaml

   x-rotation-policy: annual
   key-custodians:
     deploy-bot@example.com:
       pwdkm: <base64>
       pwdkm-created: '2026-12-04T17:02:11Z'
       x-owner-team: infra


Post-quantum format upgrade
---------------------------

Why
~~~

On 2026-12-01 the NSA published the advisory `"Immediate Actions Push
Toward PQC"
<https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>`_
(linked from Filippo Valsorda's post; the PDF may refuse automated
downloads). `Filippo Valsorda reads it
<https://words.filippo.io/nsa-advisory/>`_ as saying 256-bit elliptic
curves, X25519 included, are likely broken or much weaker than thought.

Legacy-format files encrypt every secret to X25519 keys, and their
public keys sit in plaintext in the file. Because ``protected.yaml``
lives in git, every revision ever committed is available to anyone who
has, or later gets, a copy of the repository: a classic
harvest-now-decrypt-later target.

The post-quantum (PQ) format uses HPKE with `X-Wing
<https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>`_, a
hybrid KEM combining ML-KEM-768 with X25519. It stays secure as long as
either component does.

Before you start
~~~~~~~~~~~~~~~~

Upgrade readers (CI runners, deploy images, every teammate's machine)
in two steps:

1. To pocket_protector 26.4.4 or later before the first
   ``pprotect rotate stage``. Releases before 26.4.4 fail on a file as
   soon as one custodian has staged; 26.4.4 keeps reading and writing
   it, and preserves the staged keys.
2. To 26.5 or later before ``pprotect rotate apply``. Releases before
   26.5 refuse PQ-format files.

This release reads legacy-format files but does not write them: adding
or changing secrets, owners, domains, or custodians fails with a message
pointing here. Deletions and the ``rotate`` commands still work. If you
need to keep writing a legacy file for a while, do those writes with
26.4.4 (or a later 26.4.x); it works until ``rotate apply`` converts
the file.

Steps
~~~~~

1. Every key custodian runs ``pprotect rotate stage`` and commits.
2. Check ``pprotect rotate status`` until it reads ``apply: ready``.
3. One owner runs ``pprotect rotate apply``, collecting a co-owner's
   credentials for any domain they do not own, and commits.

No overlap for this apply
~~~~~~~~~~~~~~~~~~~~~~~~~

The migration apply does not keep previous keys: keeping a legacy key
would mean wrapping the new PQ domain keys to X25519. Deploy secret
stores therefore need the new passphrase the moment the apply lands.
Bots and CI custodians should stage with a blank passphrase (or keep
their raw key), so their stored passphrase stays valid.

After
~~~~~

The file is now in the PQ format, and a **ratchet** keeps it there: a
file mixing legacy and PQ objects is refused at load time. The usual
cause is a branch cut before the apply being merged afterwards; redo
that branch's changes on top of the converted file.

Git history still holds the legacy ciphertext. Where that history may
have leaked, rotate the secret values themselves (new database
passwords, new API keys), not just the keys protecting them.

PQ objects are larger: about 1.6 KB per secret, against about 100
bytes before.

A protected file is capped at 10 MiB, which is room for about 6,000 PQ
secrets. An apply, or any other write, that would go over the cap is
refused and leaves the file untouched. To convert a larger legacy file,
split it first: create a second protected file with
``pprotect init --file``, add the domains and secrets you are moving to
it, delete them from the original with ``pprotect rm-secret`` or
``pprotect rm-domain`` (both work on legacy files), then run
``pprotect rotate apply`` again.
