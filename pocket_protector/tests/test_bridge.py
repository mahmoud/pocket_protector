"""26.4.4 bridge: legacy files carrying pocket_protector 26.5 staged-rotation
keys stay readable and writable; post-quantum (PQ) files are refused cleanly."""
import base64
import copy
import os
import shutil
import subprocess
import sys
from io import StringIO

import pytest
from face import CommandChecker

from pocket_protector import cli, file_keys
from pocket_protector.tests.test_file_keys import LEGACY_FIXTURE

pytestmark = pytest.mark.usefixtures('_fast_crypto')

_FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')
# legacy_protected.yaml after 26.5's `rotate stage` for all three custodians
# (staged passphrases: kurt unchanged, mh 'mh-pq-pass', bot raw key unchanged).
# Current keys and secrets are those of LEGACY_FIXTURE. Never regenerate.
STAGED_PATH = os.path.join(_FIXTURES, 'legacy_staged_protected.yaml')
# the staged file after 26.5's `rotate apply`: PQ format. Never regenerate.
PQ_PATH = os.path.join(_FIXTURES, 'pq_migrated_protected.yaml')

kurt, mh, bot = LEGACY_FIXTURE['kurt'], LEGACY_FIXTURE['mh'], LEGACY_FIXTURE['bot']


def _copy(src, tmp_path):
    dest = str(tmp_path / 'protected.yaml')
    shutil.copyfile(src, dest)
    return dest


def _text(path):
    # text mode on purpose: a Windows checkout may hold CRLF fixtures
    with open(path, encoding='utf8') as f:
        return f.read()


def _custodian_section(text):
    return text[text.index('\nkey-custodians:\n'):text.index('\naudit-log:\n')]


def _load(text):
    return file_keys.KeyFile._yaml.load(text)


def _dump(data):
    stream = StringIO()
    file_keys.KeyFile._yaml.dump(data, stream)
    return stream.getvalue()


def _cc(tmp_path, creds=None):
    env = None
    if creds:
        env = {'PPROTECT_USER': creds.name, 'PPROTECT_PASSPHRASE': creds.passphrase}
    # reraise=True: any exception other than SystemExit fails the test,
    # which is what proves "no traceback"
    return CommandChecker(cli._get_cmd(), chdir=str(tmp_path), env=env, reraise=True)


def _set(*path_and_value):
    'a mutation of parsed file data: set data[path[0]]...[path[-1]] = value'
    *path, key, value = path_and_value

    def mutate(data):
        target = data
        for part in path:
            target = target[part]
        target[key] = value
    return mutate


def _mutated_staged(mutate):
    'text of the staged fixture with mutate applied to its parsed data'
    data = _load(_text(STAGED_PATH))
    mutate(data)
    return _dump(data)


def test_staged_fixture_decrypts(tmp_path):
    kf = file_keys.KeyFile.from_file(_copy(STAGED_PATH, tmp_path))
    for domain, owners in LEGACY_FIXTURE['owners'].items():
        for owner in owners:
            got = kf.decrypt_domain(domain, LEGACY_FIXTURE[owner])
            assert dict(got) == LEGACY_FIXTURE['secrets'][domain]


@pytest.mark.parametrize('mutate', [
    lambda kf: kf.add_secret('dev', 'bridge_secret', 'v'),
    lambda kf: kf.update_secret('dev', 'api_key', 'v'),
    lambda kf: kf.rm_secret('dev', 'api_key'),
    lambda kf: kf.rm_owner('dev', mh.name),
    lambda kf: kf.add_owner('ops', mh.name, kurt),
    lambda kf: kf.rotate_domain_key('ops', kurt),
    lambda kf: kf.rm_domain('ops'),
], ids=['add_secret', 'update_secret', 'rm_secret', 'rm_owner', 'add_owner',
        'rotate_domain_key', 'rm_domain'])
def test_staged_keys_survive_writes(tmp_path, mutate):
    path = _copy(STAGED_PATH, tmp_path)
    contents = mutate(file_keys.KeyFile.from_file(path)).get_contents()
    section = _custodian_section(contents)
    assert section == _custodian_section(_text(STAGED_PATH))
    assert section.count('pwdkm-next:') == 3
    assert section.count('pwdkm-next-created:') == 3


def test_added_secret_reads_back_from_staged_file(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    kf = file_keys.KeyFile.from_file(path).add_secret('dev', 'bridge_secret', 'v')
    reloaded = file_keys.KeyFile.from_contents_and_path(kf.get_contents(), path)
    assert reloaded.decrypt_domain('dev', kurt)['bridge_secret'] == 'v'


def test_passphrase_change_keeps_staged_key(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    orig = _load(_text(STAGED_PATH))['key-custodians']
    kf = file_keys.KeyFile.from_file(path)
    assert kf.has_staged_key(mh.name)

    mh_new = file_keys.Creds(mh.name, 'mh-new')
    kurt_new = file_keys.Creds(kurt.name, 'kurt-new')
    kf = kf.set_key_custodian_passphrase(mh, mh_new.passphrase)
    kf = kf.rekey_custodian(kurt, kurt_new)
    assert kf.has_staged_key(mh.name)

    custodians = _load(kf.get_contents())['key-custodians']
    for name in (mh.name, kurt.name):
        assert custodians[name]['pwdkm'] != orig[name]['pwdkm']
        assert custodians[name]['pwdkm-next'] == orig[name]['pwdkm-next']
        assert custodians[name]['pwdkm-next-created'] == orig[name]['pwdkm-next-created']
    for creds in (mh_new, kurt_new):
        assert dict(kf.decrypt_domain('dev', creds)) == LEGACY_FIXTURE['secrets']['dev']

    kf = kf.rm_key_custodian(bot.name)
    assert bot.name not in _load(kf.get_contents())['key-custodians']

    unstaged = file_keys.KeyFile.from_file(LEGACY_FIXTURE['path'])
    assert not unstaged.has_staged_key(kurt.name)


def test_pwdkm_created_kept_until_key_replaced(tmp_path):
    # 26.5 never writes pwdkm-created on a legacy key; a hand-edited file may
    contents = _mutated_staged(
        _set('key-custodians', kurt.name, 'pwdkm-created', '2026-01-01T00:00:00Z'))
    kf = file_keys.KeyFile.from_contents_and_path(contents, str(tmp_path / 'protected.yaml'))

    kept = _load(kf.add_secret('dev', 'bridge_secret', 'v').get_contents())
    kept = kept['key-custodians'][kurt.name]
    assert kept['pwdkm-created'] == '2026-01-01T00:00:00Z'
    assert list(kept) == ['pwdkm', 'pwdkm-created', 'pwdkm-next', 'pwdkm-next-created']

    # the date described the key that rekey replaces
    rekeyed = kf.rekey_custodian(kurt, file_keys.Creds(kurt.name, 'kurt-new'))
    rekeyed = _load(rekeyed.get_contents())['key-custodians'][kurt.name]
    assert list(rekeyed) == ['pwdkm', 'pwdkm-next', 'pwdkm-next-created']


def test_annotations_round_trip(tmp_path):
    def annotate(data):
        data['x-team'] = 'infra'
        data['key-custodians'][bot.name]['x-note'] = 'bot'
        data['dev']['meta']['x-policy'] = {'rotate': 'annual'}

    kf = file_keys.KeyFile.from_contents_and_path(
        _mutated_staged(annotate), str(tmp_path / 'protected.yaml'))
    assert 'x-team' not in kf.get_domain_names()
    kf = kf.set_secret('dev', 'new_secret', 'value')
    kf = kf.rotate_domain_key('dev', kurt)

    out = _load(kf.get_contents())
    assert out['x-team'] == 'infra'
    assert out['key-custodians'][bot.name]['x-note'] == 'bot'
    assert out['dev']['meta']['x-policy'] == {'rotate': 'annual'}
    assert list(out['key-custodians'][bot.name]) == [
        'pwdkm', 'pwdkm-next', 'pwdkm-next-created', 'x-note']
    assert list(out['dev']['meta']) == ['public-key', 'owners', 'x-policy']
    assert list(out)[-2:] == ['audit-log', 'x-team']


def _copy_ops_to_metadata(data):
    # deepcopy: reusing the node would make ruamel emit an alias, which the
    # loader rejects for a different reason
    data['metadata'] = copy.deepcopy(data['ops'])


@pytest.mark.parametrize('make_contents,reason', [
    (lambda: _mutated_staged(_set('key-custodians', kurt.name, 'pwdkm-future', 'abc')),
     "Key 'key-custodians' error: Key 'kurt@example.com' error: Wrong key 'pwdkm-future'"),
    (lambda: _mutated_staged(_set('dev', 'meta', 'foo', 'bar')),
     "Key 'dev' error: Key 'meta' error: Wrong key 'foo'"),
    (lambda: _mutated_staged(_set('dev', 'x-note', 'n')),
     "Key 'dev' error: Wrong key 'x-note'"),
    (lambda: _mutated_staged(_set('x-\x1bq', 1)), r"Wrong key 'x-\x1bq'"),
    (lambda: _mutated_staged(_set('key-custodians', kurt.name, 'x-\x1b', 1)),
     r"Key 'key-custodians' error: Key 'kurt@example.com' error: Wrong key 'x-\x1b'"),
    (lambda: _mutated_staged(_copy_ops_to_metadata), "Wrong key 'metadata'"),
    (lambda: '- just a list\n', None),
    (lambda: '', None),
], ids=['custodian-unknown-key', 'meta-unknown-key', 'domain-level-annotation',
        'root-annotation-control-char', 'custodian-annotation-control-char',
        'root-meta-prefix', 'list', 'empty'])
def test_unknown_keys_still_rejected(tmp_path, make_contents, reason):
    path = str(tmp_path / 'protected.yaml')
    with pytest.raises(file_keys.PPError,
                       match='does not match the protected file format') as exc:
        file_keys.KeyFile.from_contents_and_path(make_contents(), path)
    if reason:
        # the whole message: the schema library's dump of the offending
        # mapping (up to the entire file) is not part of it
        assert str(exc.value) == (
            '%s does not match the protected file format: %s' % (path, reason))


def test_format_error_is_capped(tmp_path):
    # a value of the wrong type is quoted by the schema library; a hostile
    # or mangled file must not turn that into an error of arbitrary size
    path = str(tmp_path / 'protected.yaml')
    contents = _mutated_staged(_set('dev', 'secret-api_key', ['x' * 50] * 1000))
    with pytest.raises(file_keys.PPError,
                       match='does not match the protected file format') as exc:
        file_keys.KeyFile.from_contents_and_path(contents, path)
    reason = str(exc.value).split('format: ', 1)[1]
    assert reason.startswith("Key 'dev' error: Key 'secret-api_key' error: ")
    assert len(reason) == file_keys._SCHEMA_ERROR_MAX + len('...')


@pytest.mark.parametrize('name,fragment', [
    ('x-ray', 'reserved for annotations'),
    ('metabase', 'cannot be read back'),
    ('meta', 'cannot be read back'),
    ('audit-log', 'reserved key'),
    ('key-custodians', 'reserved key'),
    ('', 'non-empty'),
    ('a\x1bb', 'control characters'),
])
def test_add_domain_reserved_names(tmp_path, name, fragment):
    kf = file_keys.KeyFile.from_file(_copy(STAGED_PATH, tmp_path))
    with pytest.raises(file_keys.PPError, match='invalid domain name') as exc:
        kf.add_domain(name, kurt.name)
    assert fragment in str(exc.value)


def test_add_domain_near_reserved_names_read_back(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    kf = file_keys.KeyFile.from_file(path)
    names = ['prod-meta', 'Meta', 'my-x-ray']
    for name in names:
        kf = kf.add_domain(name, kurt.name)
    reloaded = file_keys.KeyFile.from_contents_and_path(kf.get_contents(), path)
    assert set(names) <= set(reloaded.get_domain_names())


# a base64 object whose version byte is 3: what every PQ object starts with
_V3 = base64.b64encode(b'\x03' + b'\x00' * 40).decode()


def test_pq_file_refused_api(tmp_path):
    path = _copy(PQ_PATH, tmp_path)
    with pytest.raises(file_keys.PPError) as exc:
        file_keys.KeyFile.from_file(path)
    assert str(exc.value) == (
        "%s uses the post-quantum (PQ) format written by pocket_protector 26.5.0"
        " or later; upgrade to read it: pip install 'pocket_protector>=26.5'" % path)


def _promote_staged_key(data):
    custodian = data['key-custodians'][kurt.name]
    custodian['pwdkm'] = custodian['pwdkm-next']


def _add_prev_key(data):
    custodian = data['key-custodians'][kurt.name]
    custodian['pwdkm-prev'] = custodian['pwdkm-next']


@pytest.mark.parametrize('mutate', [
    _promote_staged_key,
    _add_prev_key,
    _set('key-custodians', kurt.name, 'pwdkm-prev-created', '2026-01-01T00:00:00Z'),
    _set('dev', 'meta', 'owners-prev', {}),
    _set('dev', 'meta', 'public-key', _V3),
    _set('dev', 'meta', 'owners', mh.name, _V3),
    _set('dev', 'secret-api_key', _V3),
], ids=['pwdkm', 'pwdkm-prev', 'pwdkm-prev-created', 'owners-prev', 'public-key',
        'owner-wrap', 'secret'])
def test_pq_markers_refused(tmp_path, mutate):
    with pytest.raises(file_keys.PPError,
                       match=r'post-quantum \(PQ\) format written by pocket_protector 26\.5\.0'):
        file_keys.KeyFile.from_contents_and_path(
            _mutated_staged(mutate), str(tmp_path / 'protected.yaml'))


def test_staged_keys_are_not_pq_markers(tmp_path):
    staged = _load(_text(STAGED_PATH))['key-custodians']
    assert all(file_keys._is_pq_object(kc['pwdkm-next']) for kc in staged.values())
    assert file_keys.KeyFile.from_file(_copy(STAGED_PATH, tmp_path))


@pytest.mark.parametrize('contents', [
    '- a\n',
    'key-custodians: [1, 2]\naudit-log: []\n',
    'audit-log: []\nkey-custodians: {a: 1}\ndev: [1]\n',
])
def test_pq_detection_tolerates_malformed(tmp_path, contents):
    # PPError from the schema, never AttributeError / TypeError from detection
    with pytest.raises(file_keys.PPError, match='does not match the protected file format'):
        file_keys.KeyFile.from_contents_and_path(contents, str(tmp_path / 'protected.yaml'))


def test_read_audit_log_ignores_schema(tmp_path):
    pq_log = file_keys.read_audit_log(_copy(PQ_PATH, tmp_path))
    assert pq_log[-1].endswith('converted to post-quantum (PQ) format')

    unknown = tmp_path / 'unknown.yaml'
    unknown.write_text(_mutated_staged(
        _set('key-custodians', kurt.name, 'pwdkm-future', 'abc')), encoding='utf8')
    with pytest.raises(file_keys.PPError):
        file_keys.KeyFile.from_file(str(unknown))
    assert file_keys.read_audit_log(str(unknown)) == _load(_text(STAGED_PATH))['audit-log']

    not_a_file = tmp_path / 'list.yaml'
    not_a_file.write_text('- just a list\n', encoding='utf8')
    with pytest.raises(file_keys.PPError, match='no audit-log list'):
        file_keys.read_audit_log(str(not_a_file))


def _write_mutated_staged(tmp_path, mutate):
    path = tmp_path / 'protected.yaml'
    path.write_text(_mutated_staged(mutate), encoding='utf8')
    return str(path)


def test_cli_writes_keep_staged_keys_and_warn(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    cc = _cc(tmp_path, kurt)
    for argv, cmd_input in (
            (['pprotect', 'add-secret'], ['dev', 'bridge_secret', 'bridge-value']),
            (['pprotect', 'rm-owner'], ['dev', mh.name])):
        res = cc.run(argv, input=cmd_input)
        assert _custodian_section(_text(path)) == _custodian_section(_text(STAGED_PATH))
        assert res.stderr.endswith(cli._LEGACY_WRITE_NOTE + '\n')
        assert ('note: pocket_protector 26.5 makes legacy-format files read-only'
                in res.stderr)

    res = cc.run(['pprotect', 'decrypt-domain', '--secret', 'bridge_secret', 'dev'])
    assert res.stdout == 'bridge-value\n'


def test_cli_reads_do_not_warn(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    cc = _cc(tmp_path, mh)
    for argv in (['decrypt-domain', 'dev'], ['list-domains'],
                 ['list-domain-secrets', 'dev'], ['list-all-secrets'],
                 ['list-user-secrets'], ['list-audit-log']):
        res = cc.run(['pprotect'] + argv)
        assert '26.5' not in res.stderr, argv

    # mh, not kurt: the subprocess does not get _fast_crypto, and mh's
    # pwdkm v1 stores its own KDF cost
    env = {**os.environ, 'PPROTECT_USER': mh.name, 'PPROTECT_PASSPHRASE': mh.passphrase}
    result = subprocess.run(
        ['pprotect', 'exec', '--non-interactive', '--domain', 'dev', '--file', path,
         '--', sys.executable, '-c', 'import os; print(os.environ["api_key"])'],
        capture_output=True, text=True, env=env)
    assert result.returncode == 0, 'stderr: %s' % result.stderr
    assert result.stdout == 'dev-api\n'
    assert '26.5' not in result.stderr


def test_cli_failed_write_does_not_warn(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    res = _cc(tmp_path, kurt).fail_1(['pprotect', 'add-secret'],
                                     input=['dev', 'api_key', 'dup'])  # secret exists
    assert '26.5' not in res.stderr
    assert _text(path) == _text(STAGED_PATH)


def test_cli_pq_file_refused(tmp_path):
    path = _copy(PQ_PATH, tmp_path)
    value_file = tmp_path / 'value.txt'
    value_file.write_text('v', encoding='utf8')
    cc = _cc(tmp_path, kurt)
    for argv in (['list-domains'], ['decrypt-domain', 'dev'],
                 ['add-secret', '--domain', 'dev', '--secret-name', 'x',
                  '--from-file', str(value_file)]):
        res = cc.fail_1(['pprotect'] + argv)
        assert "pip install 'pocket_protector>=26.5'" in res.stderr, argv
        assert 'Traceback' not in res.stderr
        assert _text(path) == _text(PQ_PATH)

    res = cc.run(['pprotect', 'list-audit-log'])
    assert res.stdout.splitlines()[-1].endswith('converted to post-quantum (PQ) format')


def test_cli_unknown_key_is_clean_error(tmp_path):
    _write_mutated_staged(
        tmp_path, _set('key-custodians', kurt.name, 'pwdkm-future', 'abc'))
    res = _cc(tmp_path).fail_1(['pprotect', 'list-domains'])
    assert 'does not match the protected file format' in res.stderr


def test_cli_passphrase_change_notes_staged_key(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    staged = _load(_text(STAGED_PATH))['key-custodians']
    cc = _cc(tmp_path)
    change_mh = dict(input=[mh.name, mh.passphrase, 'mh-new', 'mh-new'])

    res = cc.run('pprotect set-key-custodian-passphrase', **change_mh)
    assert 'mh@example.com has a staged key' in res.stderr
    written = _load(_text(path))['key-custodians'][mh.name]
    assert written['pwdkm'] != staged[mh.name]['pwdkm']
    assert written['pwdkm-next'] == staged[mh.name]['pwdkm-next']

    res = cc.run('pprotect rekey-custodian',
                 input=[kurt.name, kurt.passphrase, 'kurt-new', 'kurt-new'])
    assert 'kurt@example.com has a staged key' in res.stderr

    shutil.copyfile(LEGACY_FIXTURE['path'], path)  # no staged keys
    res = cc.run('pprotect set-key-custodian-passphrase', **change_mh)
    assert 'staged key' not in res.stderr


def test_cli_add_domain_reserved_name(tmp_path):
    path = _copy(STAGED_PATH, tmp_path)
    res = _cc(tmp_path, kurt).fail_1(['pprotect', 'add-domain'], input=['x-ray'])
    assert 'reserved for annotations' in res.stderr
    assert _text(path) == _text(STAGED_PATH)
