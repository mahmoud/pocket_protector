"""End-to-end key rotation and legacy-to-PQ migration through the CLI.

Runs the real `pprotect` command in-process on real files. Speed comes
from _fast_crypto (module-default Argon2id cost 1/8192) and the legacy
fixture's stored (1, 8192) params; no subprocesses.
"""
import base64
import json
import shutil
from io import StringIO

import pytest
import ruamel.yaml
from face import CommandChecker

from pocket_protector import cli, file_keys
from pocket_protector.file_keys import Creds
from pocket_protector.tests.test_file_keys import LEGACY_FIXTURE

pytestmark = pytest.mark.usefixtures('_fast_crypto')

KURT = LEGACY_FIXTURE['kurt']
MH = LEGACY_FIXTURE['mh']
BOT = LEGACY_FIXTURE['bot']
MH_PQ = Creds(MH.name, 'mh-pq-pass')
SECRETS = LEGACY_FIXTURE['secrets']


def _legacy(tmp_path):
    shutil.copyfile(LEGACY_FIXTURE['path'], str(tmp_path / 'protected.yaml'))


def _env(creds):
    return {'PPROTECT_USER': creds.name, 'PPROTECT_PASSPHRASE': creds.passphrase}


def _cc(tmp_path, creds=None):
    return CommandChecker(cli._get_cmd(), chdir=str(tmp_path),
                          env=_env(creds) if creds else None, reraise=True)


def _decrypt(tmp_path, creds, domain):
    res = _cc(tmp_path, creds).run(['pprotect', 'decrypt-domain', domain])
    return json.loads(res.stdout)


def _out(res):
    return res.stdout + res.stderr


def _status(tmp_path):
    return _cc(tmp_path).run(['pprotect', 'rotate', 'status']).stdout


def _load(tmp_path):
    return ruamel.yaml.YAML().load((tmp_path / 'protected.yaml').read_text(encoding='utf8'))


def _dump(tmp_path, data):
    stream = StringIO()
    ruamel.yaml.YAML().dump(data, stream)
    (tmp_path / 'protected.yaml').write_text(stream.getvalue(), encoding='utf8')


def _stage(tmp_path, who):
    'stage kurt (same passphrase), mh (mh-pq-pass) or bot (raw, kept)'
    # a trailing '' terminates the blank confirmation line
    inputs = {'kurt': [KURT.name, KURT.passphrase, '', '', ''],
              'mh': [MH.name, MH.passphrase, MH_PQ.passphrase, MH_PQ.passphrase],
              'bot': [BOT.name, BOT.passphrase]}
    res = _cc(tmp_path).run(['pprotect', 'rotate', 'stage'], input=inputs[who])
    assert 'Staged.' in res.stdout
    return res


def _migrate(tmp_path):
    _legacy(tmp_path)
    for who in ('kurt', 'mh', 'bot'):
        _stage(tmp_path, who)
    return _cc(tmp_path, KURT).run(['pprotect', 'rotate', 'apply'],
                                   input=[MH.name, MH.passphrase])


def test_legacy_reads(tmp_path):
    _legacy(tmp_path)
    assert _decrypt(tmp_path, KURT, 'dev') == SECRETS['dev']
    assert _decrypt(tmp_path, MH, 'dev') == SECRETS['dev']
    assert _decrypt(tmp_path, BOT, 'prod') == SECRETS['prod']
    assert _decrypt(tmp_path, KURT, 'ops') == SECRETS['ops']
    assert 'format: legacy (X25519)' in _status(tmp_path)


def test_legacy_writes_refused_deletions_allowed(tmp_path):
    _legacy(tmp_path)
    value_file = tmp_path / 'value.txt'
    value_file.write_text('new-value', encoding='utf8')
    cc = _cc(tmp_path, KURT)
    res = cc.fail_1(['pprotect', 'add-secret', '--domain', 'dev', '--secret-name', 'x',
                     '--from-file', str(value_file)])
    assert 'legacy (X25519) format' in _out(res)
    assert 'pprotect rotate stage' in _out(res)
    assert '26.4.4 or a later 26.4.x' in _out(res)

    cc.run(['pprotect', 'rm-secret'], input=['dev', 'api_key'])
    res = cc.run(['pprotect', 'list-domain-secrets', 'dev'])
    assert res.stdout.splitlines() == ['db_password']


def test_full_migration(tmp_path):
    _legacy(tmp_path)
    status = _status(tmp_path)
    assert 'apply: blocked' in status
    for creds in (KURT, MH, BOT):
        assert '%s has not staged a key' % creds.name in status

    _stage(tmp_path, 'kurt')
    _stage(tmp_path, 'mh')
    assert 'Keeping your current raw key' in _stage(tmp_path, 'bot').stdout
    assert 'apply: ready' in _status(tmp_path)

    res = _cc(tmp_path, KURT).run(['pprotect', 'rotate', 'apply'],
                                  input=[MH.name, MH.passphrase])
    assert 'Still need an owner of: prod' in res.stdout
    assert 'Converting to the post-quantum (PQ) format' in res.stdout
    assert 'version-control history' in res.stdout

    assert 'format: post-quantum (PQ)' in _status(tmp_path)
    for custodian in _load(tmp_path)['key-custodians'].values():
        assert base64.b64decode(custodian['pwdkm'])[0] == 3

    post_apply = {'kurt': KURT, 'mh': MH_PQ, 'bot': BOT}
    for domain, owners in LEGACY_FIXTURE['owners'].items():
        for owner in owners:
            assert _decrypt(tmp_path, post_apply[owner], domain) == SECRETS[domain]
    _cc(tmp_path, MH).fail_1(['pprotect', 'decrypt-domain', 'dev'])

    value_file = tmp_path / 'value.txt'
    value_file.write_text('pq-value', encoding='utf8')
    _cc(tmp_path, KURT).run(['pprotect', 'add-secret', '--domain', 'dev', '--secret-name',
                             'pq_secret', '--from-file', str(value_file)])
    assert _decrypt(tmp_path, KURT, 'dev')['pq_secret'] == 'pq-value'

    res = _cc(tmp_path).run(['pprotect', 'list-audit-log'])
    assert 'converted to post-quantum (PQ) format' in res.stdout


def test_apply_non_interactive_needs_coverage(tmp_path):
    _legacy(tmp_path)
    for who in ('kurt', 'mh', 'bot'):
        _stage(tmp_path, who)
    res = _cc(tmp_path, KURT).fail_1(['pprotect', 'rotate', 'apply', '--non-interactive'])
    assert 'needs credentials from an owner of: prod' in _out(res)
    assert 'format: legacy (X25519)' in _status(tmp_path)


def test_laggard_removed_with_rm_owner(tmp_path):
    _legacy(tmp_path)
    _stage(tmp_path, 'kurt')
    _stage(tmp_path, 'mh')
    status = _status(tmp_path)
    assert 'apply: blocked' in status
    assert '%s has not staged a key and owns prod' % BOT.name in status

    _cc(tmp_path).run(['pprotect', 'rm-owner'], input=['prod', BOT.name])
    res = _cc(tmp_path, KURT).run(['pprotect', 'rotate', 'apply'],
                                  input=[MH.name, MH.passphrase])
    assert ('Removing unstaged key custodians who own no domains: %s' % BOT.name
            in res.stdout)
    assert BOT.name not in _load(tmp_path)['key-custodians']
    assert _decrypt(tmp_path, MH_PQ, 'prod') == SECRETS['prod']


def test_apply_refuses_oversized_result(tmp_path, monkeypatch):
    _legacy(tmp_path)
    for who in ('kurt', 'mh', 'bot'):
        _stage(tmp_path, who)
    path = tmp_path / 'protected.yaml'
    staged = path.read_bytes()
    # the staged fixture is about 7.8 KB; its PQ conversion is about 25 KB
    monkeypatch.setattr(file_keys, 'MAX_FILE_BYTES', 10000)
    res = _cc(tmp_path, KURT).fail_1(['pprotect', 'rotate', 'apply'],
                                     input=[MH.name, MH.passphrase])
    assert 'refusing to write' in _out(res)
    assert path.read_bytes() == staged
    assert 'format: legacy (X25519)' in _status(tmp_path)


def test_pq_rotation_overlap_and_retire(tmp_path):
    mh_1, mh_2 = Creds(MH.name, 'mh-1'), Creds(MH.name, 'mh-2')
    cc = _cc(tmp_path)
    cc.run(['pprotect', 'init'], input=[KURT.name, KURT.passphrase, KURT.passphrase])
    cc = _cc(tmp_path, KURT)
    cc.run(['pprotect', 'add-key-custodian'], input=[MH.name, mh_1.passphrase, mh_1.passphrase])
    cc.run(['pprotect', 'add-domain'], input=['dev'])
    cc.run(['pprotect', 'add-owner'], input=['dev', MH.name])
    cc.run(['pprotect', 'add-secret'], input=['dev', 'token', 'tok-value'])

    _cc(tmp_path).run(['pprotect', 'rotate', 'stage'],
                      input=[MH.name, mh_1.passphrase, mh_2.passphrase, mh_2.passphrase])
    cc.run(['pprotect', 'rotate', 'apply'])
    for creds in (mh_1, mh_2):
        assert _decrypt(tmp_path, creds, 'dev') == {'token': 'tok-value'}
    # a domain granted during the overlap opens with the previous passphrase too
    cc.run(['pprotect', 'add-domain'], input=['prod'])
    cc.run(['pprotect', 'add-secret'], input=['prod', 'token', 'prod-value'])
    cc.run(['pprotect', 'add-owner'], input=['prod', MH.name])
    for creds in (mh_1, mh_2):
        assert _decrypt(tmp_path, creds, 'prod') == {'token': 'prod-value'}

    status = _status(tmp_path)
    assert 'previous key' in status and 'apply: blocked' in status
    cc.fail_1(['pprotect', 'rotate', 'apply'])

    _cc(tmp_path).run(['pprotect', 'rotate', 'retire', '--all'])
    _cc(tmp_path, mh_1).fail_1(['pprotect', 'decrypt-domain', 'dev'])
    assert _decrypt(tmp_path, mh_2, 'dev') == {'token': 'tok-value'}
    text = (tmp_path / 'protected.yaml').read_text(encoding='utf8')
    assert 'owners-prev' not in text and 'pwdkm-prev' not in text


def test_mixed_file_rejected(tmp_path):
    _migrate(tmp_path)
    data = _load(tmp_path)
    legacy = ruamel.yaml.YAML().load(open(LEGACY_FIXTURE['path'], encoding='utf8'))
    data['prod']['secret-token'] = legacy['prod']['secret-token']
    _dump(tmp_path, data)
    res = _cc(tmp_path, MH_PQ).fail_1(['pprotect', 'decrypt-domain', 'prod'])
    assert 'mixes legacy (X25519) and post-quantum (PQ)' in _out(res)


def test_annotations_survive_cli_writes(tmp_path):
    _migrate(tmp_path)
    data = _load(tmp_path)
    data['x-team'] = 'infra'
    data['key-custodians'][MH.name]['x-note'] = 'deploy bot'
    data['dev']['meta']['x-policy'] = {'rotate': 'annual'}
    _dump(tmp_path, data)

    _cc(tmp_path, KURT).run(['pprotect', 'add-secret'], input=['dev', 'extra', 'extra-value'])
    _stage(tmp_path, 'kurt')
    _cc(tmp_path, KURT).run(['pprotect', 'rotate', 'apply'],
                            input=[MH_PQ.name, MH_PQ.passphrase])
    assert 'pwdkm-prev' in (tmp_path / 'protected.yaml').read_text(encoding='utf8')

    data = _load(tmp_path)
    assert data['x-team'] == 'infra'
    assert data['key-custodians'][MH.name]['x-note'] == 'deploy bot'
    assert dict(data['dev']['meta']['x-policy']) == {'rotate': 'annual'}
    assert _decrypt(tmp_path, MH_PQ, 'dev')['extra'] == 'extra-value'


def test_audit_log_on_invalid_file(tmp_path):
    _legacy(tmp_path)
    data = _load(tmp_path)
    data['key-custodians'][BOT.name]['pwdkm-future'] = 'abc'
    _dump(tmp_path, data)
    res = _cc(tmp_path).run(['pprotect', 'list-audit-log'])
    assert res.stdout.splitlines() == list(data['audit-log'])
    res = _cc(tmp_path).fail_1(['pprotect', 'list-domains'])
    assert 'does not match the protected file format' in _out(res)
