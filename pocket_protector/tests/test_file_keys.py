import os
import base64
import hashlib
import shutil
import struct
import tempfile

import pytest

import schema

from pocket_protector import file_keys


# Frozen legacy-format (X25519) file: pwdkm v0 (kurt), v1 (mh), v2 (bot).
# Generated once by the 26.4 writers; never regenerate it, since the
# legacy writers no longer exist.
LEGACY_FIXTURE = {
    'path': os.path.join(os.path.dirname(__file__), 'fixtures', 'legacy_protected.yaml'),
    'kurt': file_keys.Creds('kurt@example.com', 'kurt-legacy-pass'),
    'mh': file_keys.Creds('mh@example.com', 'mh-legacy-pass'),
    'bot': file_keys.Creds('bot@example.com', 'P' + '0123456789abcdef' * 4 + 'P'),
    'owners': {'dev': ('kurt', 'mh'), 'prod': ('mh', 'bot'), 'ops': ('kurt',)},
    'secrets': {
        'dev': {'db_password': 'dev-db', 'api_key': 'dev-api'},
        'prod': {'token': 'prod-token'},
        'ops': {'pager': 'ops-pager'},
    },
}


def _legacy_copy(tmp_path):
    dest = str(tmp_path / 'protected.yaml')
    shutil.copyfile(LEGACY_FIXTURE['path'], dest)
    return dest


def test_legacy_fixture_decrypts(tmp_path, _fast_crypto):
    kf = file_keys.KeyFile.from_file(_legacy_copy(tmp_path))
    for domain, owners in LEGACY_FIXTURE['owners'].items():
        for owner in owners:
            got = kf.decrypt_domain(domain, LEGACY_FIXTURE[owner])
            assert dict(got) == LEGACY_FIXTURE['secrets'][domain]


def _pq_fixture_kf(path):
    "a PQ-format KeyFile with the legacy fixture's custodians, domains and secrets"
    fx = LEGACY_FIXTURE
    kf = file_keys.KeyFile.create(path=path)
    kf = kf.add_key_custodian(fx['kurt'])
    kf = kf.add_key_custodian(fx['mh'], opslimit=1, memlimit=8192)
    kf = kf.add_raw_key_custodian(fx['bot'])
    for domain, owners in fx['owners'].items():
        first = fx[owners[0]]
        kf = kf.add_domain(domain, first.name)
        for owner in owners[1:]:
            kf = kf.add_owner(domain, fx[owner].name, first)
        for name, value in fx['secrets'][domain].items():
            kf = kf.add_secret(domain, name, value)
    return kf


def _yaml_load(text):
    return file_keys.KeyFile._yaml.load(text)


def _yaml_dump(data):
    from io import StringIO
    stream = StringIO()
    file_keys.KeyFile._yaml.dump(data, stream)
    return stream.getvalue()


def _legacy_data():
    with open(LEGACY_FIXTURE['path']) as f:
        return _yaml_load(f.read())


def test_xwing_keygen_matches_draft_vector():
    # draft-connolly-cfrg-xwing-kem-11, Appendix C, vector 1
    seed = bytes.fromhex('7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26')
    pk = file_keys._xwing_public_bytes(seed)
    assert len(pk) == 1216
    assert hashlib.sha256(pk).hexdigest() == (
        '2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb')


def test_legacy_file_is_read_only(tmp_path, _fast_crypto):
    kurt = LEGACY_FIXTURE['kurt']
    kf = file_keys.KeyFile.from_file(_legacy_copy(tmp_path))
    assert kf.is_legacy
    with pytest.raises(file_keys.PPError, match=r'legacy \(X25519\) format') as exc_info:
        kf.add_secret('dev', 'x', 'y')
    msg = str(exc_info.value)
    assert 'cannot add secret x in dev' in msg
    assert 'rotate stage' in msg and '26.4.4 or a later 26.4.x' in msg

    writers = [
        lambda: kf.set_secret('dev', 'db_password', 'new'),
        lambda: kf.add_domain('new', kurt.name),
        lambda: kf.add_owner('ops', LEGACY_FIXTURE['mh'].name, kurt),
        lambda: kf.add_key_custodian(file_keys.Creds('new@example.com', 'pw')),
        lambda: kf.set_key_custodian_passphrase(kurt, 'new-pass'),
        lambda: kf.rotate_domain_key('ops', kurt),
    ]
    for writer in writers:
        with pytest.raises(file_keys.PPError, match=r'legacy \(X25519\) format'):
            writer()

    trimmed = kf.rm_secret('dev', 'api_key')
    assert dict(trimmed.decrypt_domain('dev', kurt)) == {'db_password': 'dev-db'}


def test_mixed_format_rejected(tmp_path, _fast_crypto):
    path = str(tmp_path / 'protected.yaml')
    pq_text = _pq_fixture_kf(path).get_contents()
    assert not file_keys.KeyFile.from_contents_and_path(pq_text, path).is_legacy
    legacy = _legacy_data()

    data = _yaml_load(pq_text)
    data['prod']['secret-token'] = legacy['prod']['secret-token']
    with pytest.raises(file_keys.PPError,
                       match=r'mixes legacy \(X25519\) and post-quantum \(PQ\) format'
                             r' objects \(domain prod\)'):
        file_keys.KeyFile.from_contents_and_path(_yaml_dump(data), path)

    data = _yaml_load(pq_text)
    data['ops2'] = legacy['ops']
    with pytest.raises(file_keys.PPError,
                       match=r'mixes .* \(legacy: ops2; PQ: bot@example.com, dev, kurt@example.com, \.\.\.\)'):
        file_keys.KeyFile.from_contents_and_path(_yaml_dump(data), path)


def test_pq_secret_ciphertext_bound_to_name(tmp_path, _fast_crypto):
    path = str(tmp_path / 'protected.yaml')
    data = _yaml_load(_pq_fixture_kf(path).get_contents())
    dev = data['dev']
    dev['secret-db_password'], dev['secret-api_key'] = dev['secret-api_key'], dev['secret-db_password']
    kf = file_keys.KeyFile.from_contents_and_path(_yaml_dump(data), path)
    with pytest.raises(file_keys.PPError, match='decryption failed'):
        kf.decrypt_domain('dev', LEGACY_FIXTURE['kurt'])


MH_PQ = file_keys.Creds('mh@example.com', 'mh-pq-pass')


def _reload(kf):
    return file_keys.KeyFile.from_contents_and_path(kf.get_contents(), kf.path)


def _staged_legacy(tmp_path):
    'the legacy fixture with everyone staged: kurt same passphrase, mh new, bot raw kept'
    fx = LEGACY_FIXTURE
    kf = file_keys.KeyFile.from_file(_legacy_copy(tmp_path))
    kf = kf.stage_key(fx['kurt'])
    kf = kf.stage_key(fx['mh'], new_passphrase=MH_PQ.passphrase)
    kf = kf.stage_key(fx['bot'])
    return _reload(kf)


def test_legacy_to_pq_migration(tmp_path, _fast_crypto):
    fx = LEGACY_FIXTURE
    staged = _staged_legacy(tmp_path)
    assert staged.is_legacy
    assert staged.get_rotation_status()['blockers'] == []
    applied = staged.apply_rotation([fx['kurt'], fx['mh']])

    reloaded = _reload(applied)
    assert not reloaded.is_legacy
    data = _yaml_load(applied.get_contents())
    for custodian in data['key-custodians'].values():
        assert base64.b64decode(custodian['pwdkm'])[0] == 3
        assert custodian['pwdkm-created']
        assert 'pwdkm-next' not in custodian and 'pwdkm-prev' not in custodian
    for domain in fx['owners']:
        meta = data[domain]['meta']
        blobs = ([meta['public-key']] + list(meta['owners'].values())
                 + [v for k, v in data[domain].items() if k.startswith('secret-')])
        assert all(base64.b64decode(blob)[0] == 3 for blob in blobs)
        assert 'owners-prev' not in meta

    post_apply = {'kurt': fx['kurt'], 'mh': MH_PQ, 'bot': fx['bot']}
    for domain, owners in fx['owners'].items():
        for owner in owners:
            got = reloaded.decrypt_domain(domain, post_apply[owner])
            assert dict(got) == fx['secrets'][domain]
    assert not reloaded.check_creds(fx['mh'])
    assert reloaded.get_audit_log()[-1].endswith('converted to post-quantum (PQ) format')


def test_apply_blocked_until_everyone_staged(tmp_path, _fast_crypto):
    fx = LEGACY_FIXTURE
    kf = file_keys.KeyFile.from_file(_legacy_copy(tmp_path))
    kf = kf.stage_key(fx['kurt']).stage_key(fx['mh'], new_passphrase=MH_PQ.passphrase)
    blockers = kf.get_rotation_status()['blockers']
    assert len(blockers) == 1
    assert blockers[0].startswith('bot@example.com has not staged a key and owns prod')
    with pytest.raises(file_keys.PPError, match='bot@example.com'):
        kf.apply_rotation([fx['kurt'], fx['mh']])

    kf = kf.rm_owner('prod', fx['bot'].name)
    status = kf.get_rotation_status()
    assert status['blockers'] == []
    assert status['dropped_at_apply'] == ['bot@example.com']
    applied = _reload(kf.apply_rotation([fx['kurt'], fx['mh']]))
    names = [c['name'] for c in applied.get_rotation_status()['custodians']]
    assert names == ['kurt@example.com', 'mh@example.com']
    assert dict(applied.decrypt_domain('prod', MH_PQ)) == fx['secrets']['prod']


def test_apply_requires_owner_coverage(tmp_path, _fast_crypto):
    kf = _staged_legacy(tmp_path)
    with pytest.raises(file_keys.PPError,
                       match='rotation needs credentials from an owner of: prod$'):
        kf.apply_rotation([LEGACY_FIXTURE['kurt']])


def test_pq_rotation_overlap_and_retire(tmp_path, _fast_crypto):
    fx = LEGACY_FIXTURE
    migrated = _staged_legacy(tmp_path).apply_rotation([fx['kurt'], fx['mh']])
    mh_2 = file_keys.Creds(MH_PQ.name, 'mh-pq-2')
    kf = migrated.stage_key(MH_PQ, new_passphrase=mh_2.passphrase)
    kf = _reload(kf.apply_rotation([fx['kurt'], MH_PQ]))

    for creds in (MH_PQ, mh_2):
        for domain in ('dev', 'prod'):
            assert dict(kf.decrypt_domain(domain, creds)) == fx['secrets'][domain]
    # a grant made during the overlap also opens with the previous passphrase
    granted = _reload(kf.add_owner('ops', MH_PQ.name, fx['kurt']))
    for creds in (MH_PQ, mh_2):
        assert dict(granted.decrypt_domain('ops', creds)) == fx['secrets']['ops']
    assert 'owners-prev' not in granted.retire_previous_keys().get_contents()
    with pytest.raises(file_keys.PPError, match='current passphrase, not the previous'):
        kf.stage_key(MH_PQ)

    status = kf.get_rotation_status()
    assert status['blockers'] == [
        'mh@example.com still has a previous key: run `pprotect rotate retire` first']
    with pytest.raises(file_keys.PPError, match='cannot apply rotation'):
        kf.apply_rotation([fx['kurt'], mh_2])

    with pytest.raises(file_keys.PPError, match='kurt@example.com has no previous key'):
        kf.retire_previous_keys([fx['kurt'].name])
    retired = _reload(kf.retire_previous_keys([MH_PQ.name]))
    assert not retired.check_creds(MH_PQ)
    assert retired.check_creds(mh_2)
    assert dict(retired.decrypt_domain('prod', mh_2)) == fx['secrets']['prod']
    contents = retired.get_contents()
    assert 'owners-prev' not in contents and 'pwdkm-prev' not in contents
    with pytest.raises(file_keys.PPError, match='no previous keys to retire'):
        retired.retire_previous_keys()


def test_file_keys(_fast_crypto):
    bob_creds = file_keys.Creds('bob@example.com', 'super-secret')
    alice_creds = file_keys.Creds('alice@example.com', 'super-duper-secret')

    _prev = [None]
    def chk(fk):
        assert fk.from_contents_and_path(fk.get_contents(), fk.path) == fk
        assert _prev[0] != fk, "function call resulted in no changes to data"
        _prev[0] = fk

    tmp = tempfile.NamedTemporaryFile()
    test1 = test = file_keys.KeyFile.create(path=tmp.name)
    chk(test)
    test2 = test = test.add_key_custodian(bob_creds)
    chk(test)
    test3 = test = test.add_domain('new_domain', bob_creds.name)
    chk(test)

    with pytest.raises(ValueError):
        test3f = test = test.add_secret('new_domain', '$brokenkey', 'world')

    test3a = test = test.add_secret('new_domain', 'hello', 'world')
    chk(test)
    test3b = test = test.update_secret('new_domain', 'hello', 'world2')
    chk(test)
    test4 = test = test.set_secret('new_domain', 'hello', 'world')
    chk(test)
    test4a = test = test.rm_secret('new_domain', 'hello')
    chk(test)
    test4b = test = test.set_secret('new_domain', 'hello', 'world')
    chk(test)
    assert test.decrypt_domain('new_domain', bob_creds)['hello'] == 'world'
    test5 = test = test.set_secret('new_domain', 'hello', 'better-world')
    chk(test)
    assert test.decrypt_domain('new_domain', bob_creds)['hello'] == 'better-world'
    test6 = test = test.add_key_custodian(alice_creds)
    chk(test)
    test7 = test = test.add_owner('new_domain', alice_creds.name, bob_creds)
    chk(test)
    test8 = _test = test.rm_owner('new_domain', alice_creds.name)
    chk(_test)  # throw away this mutation
    test9 = _test = test.rm_key_custodian(alice_creds.name)
    chk(_test)  # throw away this mutation
    test9a = _test = test.rm_domain('new_domain')
    chk(_test)
    before_rotate = test.decrypt_domain('new_domain', bob_creds)
    test10 = test = test.rotate_domain_key('new_domain', bob_creds)
    chk(test)
    assert test.get_all_secret_names() == {'hello': ['new_domain']}
    assert test.decrypt_domain('new_domain', bob_creds) == before_rotate
    test11 = test = test.set_key_custodian_passphrase(bob_creds, 'ultra-extra-secret')
    test.write()
    round_trip = file_keys.KeyFile.from_file(test.path)
    assert round_trip == test
    print("generated file:")
    print(open(test.path).read())
    print("...")


def test_custodian_kdf_params_round_trip(_fast_crypto):
    """Custodians with explicit KDF params round-trip correctly."""
    from pocket_protector.file_keys import KDF_INTERACTIVE, _KeyCustodian
    creds = file_keys.Creds('kdfuser@example.com', 'test-passphrase')
    # Create with explicit KDF params
    kc = _KeyCustodian.from_creds(creds, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    # Round-trip through data
    data = kc.as_data()
    kc2 = _KeyCustodian.from_data(creds.name, data)
    assert (kc2.key.opslimit, kc2.key.memlimit) == KDF_INTERACTIVE
    # Verify decrypt works
    enc = kc.encrypt_for(b'hello')
    dec = kc2.decrypt_as(creds, enc)
    assert dec == b'hello'


def test_default_and_explicit_kdf_custodians(_fast_crypto):
    """Default-KDF and explicit-KDF custodians coexist in the same KeyFile."""
    from pocket_protector.file_keys import KDF_INTERACTIVE
    # bob gets the module-default KDF params
    bob = file_keys.Creds('bob@example.com', 'secret1')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    # alice gets explicit params
    alice = file_keys.Creds('alice@example.com', 'secret2')
    kf = kf.add_key_custodian(alice, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    # Add domain, add secret
    kf = kf.add_domain('dev', bob.name)
    kf = kf.add_owner('dev', alice.name, bob)
    kf = kf.set_secret('dev', 'key1', 'value1')
    # Write and re-read
    kf.write()
    kf2 = file_keys.KeyFile.from_file(tmp.name)
    # Both can decrypt
    assert kf2.decrypt_domain('dev', bob)['key1'] == 'value1'
    assert kf2.decrypt_domain('dev', alice)['key1'] == 'value1'


def test_kdf_params_in_keyfile(_fast_crypto):
    """Test that KDF params survive KeyFile serialization."""
    from pocket_protector.file_keys import KDF_INTERACTIVE
    creds = file_keys.Creds('user@example.com', 'mypass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(creds, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    kf = kf.add_domain('test', creds.name)
    kf = kf.set_secret('test', 'secret1', 'value1')
    kf.write()
    kf2 = file_keys.KeyFile.from_file(tmp.name)
    assert kf2.decrypt_domain('test', creds)['secret1'] == 'value1'
    assert kf2 == kf


def test_check_creds(_fast_crypto):
    """check_creds works for default and explicit KDF custodians."""
    from pocket_protector.file_keys import KDF_INTERACTIVE
    bob = file_keys.Creds('bob@example.com', 'secret1')
    alice = file_keys.Creds('alice@example.com', 'secret2')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_key_custodian(alice, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    assert kf.check_creds(bob)
    assert kf.check_creds(alice)
    assert not kf.check_creds(file_keys.Creds('bob@example.com', 'wrong'))
    assert not kf.check_creds(file_keys.Creds('nobody@example.com', 'whatever'))


def test_truncate_audit_log(_fast_crypto):
    """Test audit log truncation."""
    creds = file_keys.Creds('user@example.com', 'pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(creds)
    kf = kf.add_domain('d', creds.name)
    for i in range(20):
        kf = kf.set_secret('d', f'key{i}', f'val{i}')
    # Should have >20 log entries
    assert len(kf.get_audit_log()) > 20
    kf2 = kf.truncate_audit_log(5)
    assert len(kf2.get_audit_log()) == 6  # 1 truncation message + 5 kept


def test_error_cases(_fast_crypto):
    """Test error handling."""
    creds = file_keys.Creds('user@example.com', 'pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(creds)
    kf = kf.add_domain('d', creds.name)
    kf = kf.set_secret('d', 'key1', 'val1')

    # Can't add duplicate domain
    with pytest.raises(file_keys.PPError):
        kf.add_domain('d', creds.name)

    # Can't add duplicate custodian
    with pytest.raises(file_keys.PPError):
        kf.add_key_custodian(creds)

    # Can't add secret that exists
    with pytest.raises(file_keys.PPError):
        kf.add_secret('d', 'key1', 'other')

    # Can't access nonexistent domain
    with pytest.raises(file_keys.PPKeyError):
        kf.decrypt_domain('nonexistent', creds)

    # Invalid secret name
    with pytest.raises(ValueError):
        kf.set_secret('d', '$invalid', 'val')


def test_set_passphrase_with_kdf_params(_fast_crypto):
    """Test set_key_custodian_passphrase with explicit KDF params."""
    from pocket_protector.file_keys import KDF_INTERACTIVE
    bob = file_keys.Creds('bob@example.com', 'secret1')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_domain('prod', bob.name)
    kf = kf.set_secret('prod', 'db-pass', 'hunter2')
    # Change passphrase with explicit KDF params
    new_pass = 'new-secret1'
    kf = kf.set_key_custodian_passphrase(
        bob, new_pass,
        opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    # Verify decrypt works with new passphrase
    new_bob = file_keys.Creds('bob@example.com', new_pass)
    assert kf.decrypt_domain('prod', new_bob)['db-pass'] == 'hunter2'
    # Round-trip through file
    kf.write()
    kf2 = file_keys.KeyFile.from_file(tmp.name)
    assert kf2 == kf
    assert kf2.decrypt_domain('prod', new_bob)['db-pass'] == 'hunter2'


def test_get_custodian_domains(_fast_crypto):
    """Test get_custodian_domains returns correct domain lists."""
    alice = file_keys.Creds('alice@example.com', 'alice-pass')
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(alice)
    kf = kf.add_key_custodian(bob)
    # Alice owns both domains
    kf = kf.add_domain('domain1', alice.name)
    kf = kf.add_domain('domain2', alice.name)
    # Bob owns only domain1
    kf = kf.add_owner('domain1', bob.name, alice)
    alice_domains = kf.get_custodian_domains(alice.name)
    bob_domains = kf.get_custodian_domains(bob.name)
    assert sorted(alice_domains) == ['domain1', 'domain2']
    assert sorted(bob_domains) == ['domain1']


def test_migrate_owner(_fast_crypto):
    """Test migrate_owner transfers ownership across all domains."""
    alice = file_keys.Creds('alice@example.com', 'alice-pass')
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(alice)
    kf = kf.add_key_custodian(bob)
    # Alice owns three domains with secrets
    for d in ('d1', 'd2', 'd3'):
        kf = kf.add_domain(d, alice.name)
        kf = kf.set_secret(d, 'key', 'val-' + d)
    # Migrate ownership to bob
    kf = kf.migrate_owner(bob.name, alice)
    # Bob should now own all three
    assert sorted(kf.get_custodian_domains(bob.name)) == ['d1', 'd2', 'd3']
    # Bob can decrypt all three
    for d in ('d1', 'd2', 'd3'):
        assert kf.decrypt_domain(d, bob)['key'] == 'val-' + d
    # Error: nonexistent new custodian
    with pytest.raises(Exception):
        kf.migrate_owner('nobody@example.com', alice)
    # Error: user with no domains
    carol = file_keys.Creds('carol@example.com', 'carol-pass')
    kf2 = kf.add_key_custodian(carol)
    with pytest.raises(Exception):
        kf2.migrate_owner(bob.name, carol)


def test_custodian_ops_touch_only_owned_domains(_fast_crypto):
    """rm/rekey/migrate act only on the custodian's own domains."""
    alice = file_keys.Creds('alice@example.com', 'alice-pass')
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    carol = file_keys.Creds('carol@example.com', 'carol-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    for c in (alice, bob, carol):
        kf = kf.add_key_custodian(c)
    kf = kf.add_domain('shared', alice.name)
    kf = kf.add_owner('shared', bob.name, alice)
    kf = kf.add_domain('alice-only', alice.name)
    for d in ('shared', 'alice-only'):
        kf = kf.set_secret(d, 'key', 'val-' + d)

    removed = kf.rm_key_custodian(bob.name)
    assert removed.get_audit_log()[-1].endswith('(was owner of shared)')
    assert removed.get_custodian_domains(bob.name) == []
    assert sorted(removed.get_custodian_domains(alice.name)) == ['alice-only', 'shared']

    new_bob = file_keys.Creds(bob.name, 'new-bob-pass')
    rekeyed = kf.rekey_custodian(bob, new_bob)
    assert rekeyed.get_audit_log()[-1].endswith('(updated domains -> shared)')
    assert rekeyed.decrypt_domain('shared', new_bob)['key'] == 'val-shared'
    assert rekeyed.decrypt_domain('alice-only', alice)['key'] == 'val-alice-only'

    migrated = kf.migrate_owner(carol.name, alice, domain_names=['alice-only'])
    assert migrated.get_custodian_domains(carol.name) == ['alice-only']
    assert migrated.decrypt_domain('alice-only', carol)['key'] == 'val-alice-only'


def test_decrypt_as_name_mismatch(_fast_crypto):
    """A custodian's key refuses creds issued under another name."""
    alice = file_keys.Creds('alice@example.com', 'shared-pass')
    mallory = file_keys.Creds('mallory@example.com', 'shared-pass')
    kc = file_keys._KeyCustodian.from_creds(alice)
    ciphertext = kc.encrypt_for(b'secret')
    with pytest.raises(file_keys.PPError, match='name mismatch'):
        kc.decrypt_as(mallory, ciphertext)
    assert kc.decrypt_as(alice, ciphertext) == b'secret'



def test_raw_key_custodian(_fast_crypto):
    """Test raw-key custodian creation, encrypt/decrypt, and round-trip."""
    from pocket_protector.file_keys import generate_raw_passphrase, is_raw_passphrase, _KeyCustodian
    passphrase = generate_raw_passphrase()
    assert is_raw_passphrase(passphrase)
    assert not is_raw_passphrase('notarawkey')
    assert not is_raw_passphrase('P1234P')  # too short

    creds = file_keys.Creds('rawuser@example.com', passphrase)
    kc = _KeyCustodian.from_raw_creds(creds)
    # Round-trip through data
    data = kc.as_data()
    kc2 = _KeyCustodian.from_data(creds.name, data)
    assert kc2.key.raw_key is True
    # Encrypt/decrypt
    enc = kc.encrypt_for(b'secret-data')
    dec = kc2.decrypt_as(creds, enc)
    assert dec == b'secret-data'


def test_raw_key_in_keyfile(_fast_crypto):
    """Test raw-key custodian works end-to-end in a KeyFile."""
    from pocket_protector.file_keys import generate_raw_passphrase
    passphrase = generate_raw_passphrase()
    raw_creds = file_keys.Creds('raw@example.com', passphrase)
    bob = file_keys.Creds('bob@example.com', 'bob-pass')

    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_raw_key_custodian(raw_creds)
    kf = kf.add_domain('dev', bob.name)
    kf = kf.add_owner('dev', raw_creds.name, bob)
    kf = kf.set_secret('dev', 'db_pass', 'hunter2')

    # Both can decrypt
    assert kf.decrypt_domain('dev', bob)['db_pass'] == 'hunter2'
    assert kf.decrypt_domain('dev', raw_creds)['db_pass'] == 'hunter2'

    # Round-trip through file
    kf.write()
    kf2 = file_keys.KeyFile.from_file(tmp.name)
    assert kf2 == kf
    assert kf2.decrypt_domain('dev', raw_creds)['db_pass'] == 'hunter2'
    assert kf2.check_creds(raw_creds)
    assert kf2.check_creds(bob)


def test_default_explicit_and_raw_custodians_coexist(_fast_crypto):
    """Default-KDF, explicit-KDF and raw-key custodians coexist in one KeyFile."""
    from pocket_protector.file_keys import KDF_INTERACTIVE, generate_raw_passphrase
    default_creds = file_keys.Creds('default@example.com', 'pass0')
    explicit_creds = file_keys.Creds('explicit@example.com', 'pass1')
    raw_creds = file_keys.Creds('raw@example.com', generate_raw_passphrase())

    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(default_creds)
    kf = kf.add_key_custodian(explicit_creds, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    kf = kf.add_raw_key_custodian(raw_creds)

    kf = kf.add_domain('shared', default_creds.name)
    kf = kf.add_owner('shared', explicit_creds.name, default_creds)
    kf = kf.add_owner('shared', raw_creds.name, default_creds)
    kf = kf.set_secret('shared', 'token', 'abc123')

    kf.write()
    kf2 = file_keys.KeyFile.from_file(tmp.name)
    assert kf2 == kf
    for c in (default_creds, explicit_creds, raw_creds):
        assert kf2.decrypt_domain('shared', c)['token'] == 'abc123'
        assert kf2.check_creds(c)


def test_raw_key_invalid_passphrase(_fast_crypto):
    """Test that from_raw_creds rejects non-raw passphrases."""
    from pocket_protector.file_keys import _KeyCustodian
    bad_creds = file_keys.Creds('user@example.com', 'regular-password')
    with pytest.raises(file_keys.PPError):
        _KeyCustodian.from_raw_creds(bad_creds)



def test_decode_unsupported_version(_fast_crypto):
    """Test that _decode() raises PPError for non-zero version byte."""
    from pocket_protector.file_keys import _decode
    bad_b64 = base64.b64encode(b'\x05' + b'some payload').decode('utf8')
    with pytest.raises(file_keys.PPError, match='not supported'):
        _decode(bad_b64)


def test_custodian_from_data_unsupported_version(_fast_crypto):
    """Test _KeyCustodian.from_data with unknown version byte."""
    from pocket_protector.file_keys import _KeyCustodian
    raw = b'\x63' + b'\x00' * 40
    encoded = base64.b64encode(raw).decode('utf8')
    with pytest.raises(file_keys.PPError, match='unsupported'):
        _KeyCustodian.from_data('user@example.com', {'pwdkm': encoded})


def test_v1_kdf_params_bounded(monkeypatch):
    import struct

    name = 'user@example.com'
    monkeypatch.delenv('PPROTECT_TRUST_KDF_PARAMS', raising=False)
    # Each ceiling is independent; neither an AND nor an off-by-one is safe.
    for opslimit, memlimit in [
            (file_keys.KDF_OPSLIMIT_MAX + 1, file_keys.KDF_INTERACTIVE[1]),
            (file_keys.KDF_INTERACTIVE[0], file_keys.KDF_MEMLIMIT_MAX + 1),
            (0xFFFFFFFF, 0xFFFFFFFF)]:
        raw = b'\x01' + struct.pack('<II', opslimit, memlimit) + b'\x00' * 40
        data = {'pwdkm': base64.b64encode(raw).decode('utf8')}
        with pytest.raises(file_keys.PPError, match='exceed limits'):
            file_keys._KeyCustodian.from_data(name, data)

    # Trusting stored costs must preserve them, never silently clamp them.
    monkeypatch.setenv('PPROTECT_TRUST_KDF_PARAMS', '1')
    trusted = file_keys._KeyCustodian.from_data(name, data)
    assert trusted.as_data() == data

    # Strict parsing: 0/false do not enable trusting (ENV-BOOL-001).
    for falsy in ('0', 'false'):
        monkeypatch.setenv('PPROTECT_TRUST_KDF_PARAMS', falsy)
        with pytest.raises(file_keys.PPError, match='exceed limits'):
            file_keys._KeyCustodian.from_data(name, data)

    monkeypatch.delenv('PPROTECT_TRUST_KDF_PARAMS')
    raw = (b'\x01'
           + struct.pack('<II', file_keys.KDF_OPSLIMIT_MAX, file_keys.KDF_MEMLIMIT_MAX)
           + b'\x00' * 40)
    boundary = {'pwdkm': base64.b64encode(raw).decode('utf8')}
    assert file_keys._KeyCustodian.from_data(name, boundary).as_data() == boundary


def test_pwdkm_trailing_bytes_rejected(_fast_crypto):
    creds = file_keys.Creds('user@example.com', 'passphrase')
    pq = file_keys._KeyCustodian.from_creds(
        creds, opslimit=file_keys.KDF_INTERACTIVE[0], memlimit=file_keys.KDF_INTERACTIVE[1])
    payloads = [
        b'\x00' + b'\x00' * 40,
        b'\x01' + struct.pack('<II', *file_keys.KDF_INTERACTIVE) + b'\x00' * 40,
        b'\x02' + b'\x00' * 40,
        base64.b64decode(pq.as_data()['pwdkm']),
    ]
    for raw in payloads:
        data = {'pwdkm': base64.b64encode(raw + b'tail').decode('utf8')}
        with pytest.raises(file_keys.PPError, match='expected %d bytes' % len(raw)):
            file_keys._KeyCustodian.from_data(creds.name, data)


@pytest.mark.parametrize('version, expected', [(0, 41), (1, 49), (2, 41), (3, 1242)])
def test_pwdkm_short_payloads_rejected(version, expected):
    # A version byte alone must fail before unpacking costs or constructing keys.
    data = {'pwdkm': base64.b64encode(bytes([version])).decode('utf8')}
    with pytest.raises(file_keys.PPError, match='expected %d bytes, got 1' % expected):
        file_keys._KeyCustodian.from_data('user@example.com', data)


def test_decrypt_domain_non_owner(_fast_crypto):
    """Test that decrypt_domain raises PPError for non-owner."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    alice = file_keys.Creds('alice@example.com', 'alice-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_key_custodian(alice)
    kf = kf.add_domain('domain', bob.name)  # only bob is owner
    kf = kf.set_secret('domain', 'key', 'val')
    with pytest.raises(file_keys.PPError, match='not an owner'):
        kf.decrypt_domain('domain', alice)


def test_rm_owner_not_an_owner(_fast_crypto):
    """Test rm_owner raises PPError when custodian is not an owner."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_domain('domain', bob.name)
    with pytest.raises(file_keys.PPError, match='not an owner'):
        kf.rm_owner('domain', 'nonexistent@example.com')


def test_rm_owner_last_owner(_fast_crypto):
    """Test rm_owner raises PPError when removing the last owner."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_domain('domain', bob.name)
    with pytest.raises(file_keys.PPError, match='irretrievable'):
        kf.rm_owner('domain', bob.name)


def test_key_domain_missing_secret(_fast_crypto):
    """Test _KeyDomain raises PPKeyError on missing key."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_domain('domain', bob.name)
    kf = kf.set_secret('domain', 'exists', 'val')
    decrypted = kf.decrypt_domain('domain', bob)
    with pytest.raises(file_keys.PPKeyError, match='no secret'):
        decrypted['nonexistent']


def test_add_raw_key_custodian_duplicate(_fast_crypto):
    """Test add_raw_key_custodian raises PPError for duplicate email."""
    from pocket_protector.file_keys import generate_raw_passphrase
    passphrase = generate_raw_passphrase()
    creds = file_keys.Creds('raw@example.com', passphrase)
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_raw_key_custodian(creds)
    with pytest.raises(file_keys.PPError, match='already exists'):
        kf.add_raw_key_custodian(creds)


def test_rekey_custodian_name_mismatch(_fast_crypto):
    """Test rekey_custodian raises PPError when names differ."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    alice = file_keys.Creds('alice@example.com', 'alice-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    with pytest.raises(file_keys.PPError, match='same custodian name'):
        kf.rekey_custodian(bob, alice)


def test_rekey_custodian_kdf(_fast_crypto):
    """Test rekey_custodian with raw_key=False (KDF path)."""
    bob = file_keys.Creds('bob@example.com', 'bob-pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(bob)
    kf = kf.add_domain('domain', bob.name)
    kf = kf.set_secret('domain', 'key', 'val')
    new_bob = file_keys.Creds('bob@example.com', 'new-bob-pass')
    kf = kf.rekey_custodian(bob, new_bob, raw_key=False)
    assert kf.decrypt_domain('domain', new_bob)['key'] == 'val'
    assert kf.check_creds(new_bob)
    assert not kf.check_creds(bob)


def test_truncate_audit_log_no_op(_fast_crypto):
    """Test truncate_audit_log returns same object when log is short."""
    creds = file_keys.Creds('user@example.com', 'pass')
    tmp = tempfile.NamedTemporaryFile()
    kf = file_keys.KeyFile.create(path=tmp.name)
    kf = kf.add_key_custodian(creds)
    # kf has 2 log entries (create + add_key_custodian)
    result = kf.truncate_audit_log(100)
    assert result is kf


def test_valid_name_re_rejects_az_range_extras():
    """Verify _VALID_NAME_RE rejects chars that [A-z] incorrectly matched."""
    from pocket_protector.file_keys import _VALID_NAME_RE
    # These are ASCII 91-96, between Z(90) and a(97)
    for bad_char in ['[', '\\', ']', '^', '`']:
        name = bad_char + 'test'
        assert _VALID_NAME_RE.match(name) is None, 'should reject name starting with %r' % bad_char
        name = 'a' + bad_char
        assert _VALID_NAME_RE.match(name) is None, 'should reject name containing %r' % bad_char
    # Valid names still work
    assert _VALID_NAME_RE.match('validName')
    assert _VALID_NAME_RE.match('also-valid')
    assert _VALID_NAME_RE.match('and_this_123')


def test_creds_from_env_default(monkeypatch):
    """Creds.from_env() reads PPROTECT_USER / PPROTECT_PASSPHRASE by default."""
    monkeypatch.setenv('PPROTECT_USER', 'alice@example.com')
    monkeypatch.setenv('PPROTECT_PASSPHRASE', 'secret123')
    creds = file_keys.Creds.from_env()
    assert creds.name == 'alice@example.com'
    assert creds.passphrase == 'secret123'
    assert creds.name_source == 'env var: PPROTECT_USER'
    assert creds.passphrase_source == 'env var: PPROTECT_PASSPHRASE'


def test_creds_from_env_custom_prefix(monkeypatch):
    """Creds.from_env(prefix='MYAPP') reads MYAPP_USER / MYAPP_PASSPHRASE."""
    monkeypatch.setenv('MYAPP_USER', 'bob@example.com')
    monkeypatch.setenv('MYAPP_PASSPHRASE', 'hunter2')
    creds = file_keys.Creds.from_env(prefix='MYAPP')
    assert creds.name == 'bob@example.com'
    assert creds.passphrase == 'hunter2'
    assert creds.name_source == 'env var: MYAPP_USER'
    assert creds.passphrase_source == 'env var: MYAPP_PASSPHRASE'


def test_creds_from_env_prefix_from_env_var(monkeypatch):
    """Creds.from_env() respects PPROTECT_ENV_PREFIX when no prefix arg given."""
    monkeypatch.setenv('PPROTECT_ENV_PREFIX', 'PROJ')
    monkeypatch.setenv('PROJ_USER', 'carol@example.com')
    monkeypatch.setenv('PROJ_PASSPHRASE', 'p4ss')
    creds = file_keys.Creds.from_env()
    assert creds.name == 'carol@example.com'
    assert creds.passphrase == 'p4ss'
    assert creds.name_source == 'env var: PROJ_USER'
    assert creds.passphrase_source == 'env var: PROJ_PASSPHRASE'


def test_creds_from_env_explicit_prefix_overrides_env_var(monkeypatch):
    """Explicit prefix= arg takes precedence over PPROTECT_ENV_PREFIX."""
    monkeypatch.setenv('PPROTECT_ENV_PREFIX', 'IGNORED')
    monkeypatch.setenv('REAL_USER', 'dave@example.com')
    monkeypatch.setenv('REAL_PASSPHRASE', 'correct')
    creds = file_keys.Creds.from_env(prefix='REAL')
    assert creds.name == 'dave@example.com'
    assert creds.passphrase == 'correct'


def test_creds_from_env_missing_vars(monkeypatch):
    """Creds.from_env() returns empty strings when env vars are unset."""
    monkeypatch.delenv('PPROTECT_USER', raising=False)
    monkeypatch.delenv('PPROTECT_PASSPHRASE', raising=False)
    monkeypatch.delenv('PPROTECT_ENV_PREFIX', raising=False)
    creds = file_keys.Creds.from_env()
    assert creds.name == ''
    assert creds.passphrase == ''


@pytest.mark.parametrize('value,expected', [
    ('1', True), ('true', True), ('YES', True), (' Yes ', True),
    ('0', False), ('false', False), ('no', False), ('', False),
    ('on', False)])
def test_env_flag(monkeypatch, value, expected):
    """_env_flag enables on 1/true/yes only; anything else is False."""
    monkeypatch.setenv('PPROTECT_TEST_FLAG', value)
    assert file_keys._env_flag('PPROTECT_TEST_FLAG') is expected


def test_env_flag_unset(monkeypatch):
    """Unset env var yields the default (False)."""
    monkeypatch.delenv('PPROTECT_TEST_FLAG', raising=False)
    assert file_keys._env_flag('PPROTECT_TEST_FLAG') is False
    assert file_keys._env_flag('PPROTECT_TEST_FLAG', default=True) is True


def test_schema_rejects_control_char_names():
    """Hostile control-char names (TERM-ESC-001) must fail at load."""
    valid = {
        'audit-log': [],
        'key-custodians': {
            'alice@example.com': {'pwdkm': 'AAAA'}},
        'my-domain': {
            'meta': {
                'owners': {'alice@example.com': 'alice@example.com'},
                'public-key': 'AAAA'},
            'secret-token': 'BBBB'},
    }
    file_keys._FILE_SCHEMA.validate(valid)  # printable corpus passes

    for mutate in [
            lambda d: d['key-custodians'].__setitem__('a\x1bb', {'pwdkm': 'AAAA'}),
            lambda d: d.__setitem__('de\x1bv', d.pop('my-domain')),
            lambda d: d['my-domain']['meta']['owners'].__setitem__(
                'ow\x1bner', 'alice@example.com')]:
        hostile = {k: (dict(v) if isinstance(v, dict) else list(v))
                   for k, v in valid.items()}
        hostile['my-domain'] = {
            'meta': {'owners': dict(valid['my-domain']['meta']['owners']),
                     'public-key': 'AAAA'},
            'secret-token': 'BBBB'}
        mutate(hostile)
        with pytest.raises(schema.SchemaError):
            file_keys._FILE_SCHEMA.validate(hostile)


def test_yaml_aliases_rejected():
    """A protected file using YAML aliases must be refused pre-load."""
    with pytest.raises(file_keys.PPError, match='alias'):
        file_keys.KeyFile.from_contents_and_path('x: &a [1]\ny: *a', 'x.yaml')


def test_yaml_depth_rejected():
    """Deeply nested YAML must fail as PPError, not RecursionError."""
    with pytest.raises(file_keys.PPError, match='nesting'):
        file_keys.KeyFile.from_contents_and_path('x: ' + '[' * 200 + ']' * 200,
                                                 'x.yaml')


def test_oversized_contents_rejected(tmp_path, monkeypatch):
    """Both from_contents_and_path and from_file enforce the byte cap."""
    monkeypatch.setattr(file_keys, 'MAX_FILE_BYTES', 100)
    with pytest.raises(file_keys.PPError, match='exceed'):
        file_keys.KeyFile.from_contents_and_path('x' * 101, 'x.yaml')
    big = tmp_path / 'big.yaml'
    big.write_text('x' * 101, encoding='utf8')
    with pytest.raises(file_keys.PPError, match='exceed'):
        file_keys.KeyFile.from_file(str(big))


def test_passphrase_change_keeps_staged_key(tmp_path, _fast_crypto):
    fx = LEGACY_FIXTURE
    kf = _staged_legacy(tmp_path).apply_rotation([fx['kurt'], fx['mh']])
    assert not kf.has_staged_key(MH_PQ.name)
    kf = kf.stage_key(MH_PQ, new_passphrase='mh-staged')
    staged = _yaml_load(kf.get_contents())['key-custodians'][MH_PQ.name]['pwdkm-next']
    mh_now = file_keys.Creds(MH_PQ.name, 'mh-now')
    kf = _reload(kf.set_key_custodian_passphrase(MH_PQ, mh_now.passphrase))
    assert kf.has_staged_key(MH_PQ.name)
    assert _yaml_load(kf.get_contents())['key-custodians'][MH_PQ.name]['pwdkm-next'] == staged
    assert dict(kf.decrypt_domain('prod', mh_now)) == fx['secrets']['prod']
    # the staged key, with the passphrase it was staged with, takes over at apply
    applied = _reload(kf.apply_rotation([fx['kurt'], mh_now]))
    mh_staged = file_keys.Creds(MH_PQ.name, 'mh-staged')
    assert dict(applied.decrypt_domain('prod', mh_staged)) == fx['secrets']['prod']
