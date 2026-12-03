Key rotation and the post-quantum format
========================================

pocket_protector 26.5 introduces a post-quantum (PQ) file format and
staged key rotation (``pprotect rotate``). This page describes how
26.4.4 behaves around that change. The full rotation guide ships with
26.5 and replaces this page.


What 26.5 changes
-----------------

* Files written by 26.4.x and earlier use the legacy (X25519) format.
  26.5 still reads them, but no longer adds or changes secrets, owners,
  domains, or custodians in them.
* To move a file to the PQ format, every key custodian runs
  ``pprotect rotate stage`` with 26.5, which stores a staged key next to
  their current one. The file is still legacy-format at that point.
* Once everyone has staged, an owner runs ``pprotect rotate apply``,
  which converts the file to the PQ format.


What 26.4.4 does
----------------

* It reads and writes legacy-format files that contain staged keys, and
  preserves the staged keys on every write. Teammates and automation on
  26.4.4 keep working while custodians stage.
* It refuses PQ-format files with a message asking you to upgrade.
* Its write commands print a note pointing to this page.

Releases before 26.4.4 fail on a file as soon as one custodian has
staged.


Upgrade order
-------------

1. Upgrade every reader (CI runners, deploy images, teammates' machines)
   to 26.4.4 or later before the first ``pprotect rotate stage``.
2. Upgrade every reader to 26.5 or later before ``pprotect rotate apply``.


Changing a passphrase after staging
-----------------------------------

A staged key keeps the passphrase chosen when it was staged. If you
change your passphrase with ``set-key-custodian-passphrase`` or
``rekey-custodian`` after staging, run ``pprotect rotate stage`` again
with 26.5. Otherwise the staged key, with the earlier passphrase, takes
over at ``rotate apply``.
