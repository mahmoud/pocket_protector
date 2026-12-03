# -*- coding: utf-8 -*-
"""
pocket_protector

People-centric secret management system, built to work with modern distributed version control systems.
"""
# Note that the doc above is part of "pprotect -h" output, add to it wisely.

import os
import re
import sys
import json
import shlex
import difflib

from face import Command, CommandGroup, Flag, face_middleware, CommandLineError, UsageError, echo, prompt

from . import __version__
from .file_keys import KeyFile, Creds, PPError, read_audit_log

_ANSI_FORE_RED = '\x1b[31m'
_ANSI_FORE_GREEN = '\x1b[32m'
_ANSI_RESET_ALL = '\x1b[0m'

_CONTROL_CHAR_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def _sanitize_for_terminal(text):
    """Replace C0/C1 control chars with U+FFFD before terminal display.

    File-sourced strings must not inject terminal escapes (TERM-ESC-001).
    Replacement, not removal: keeps tampering visible and avoids silent
    display collisions. face's echo(color=False) does not strip these.
    """
    return _CONTROL_CHAR_RE.sub('\ufffd', text)


DEFAULT_ENV_PREFIX = 'PPROTECT'

_STAGED_KEY_NOTE = (
    'note: %s has a staged key (pprotect rotate stage) that still uses the'
    ' passphrase chosen when it was staged; it replaces this key at rotate'
    ' apply. Run pprotect rotate stage again to stage a key for the new'
    ' passphrase.')


def _note_staged_key(wkf, name):
    if wkf.has_staged_key(name):
        echo.err(_sanitize_for_terminal(_STAGED_KEY_NOTE % name))


def _env_var_names(prefix):
    """Return (user_var, passphrase_var) for a given prefix."""
    return (prefix + '_USER', prefix + '_PASSPHRASE')

# TODO: custodian-signed values. allow custodians to sign values
# added/set by others, then produced reports on which secrets have been
# updated/changed but not signed yet. enables a review/audit mechanism.
def _create_protected(path):
    # 'x' (O_CREAT|O_EXCL) refuses an existing path and closes the
    # exists()/open() race; on POSIX that covers any symlink, dangling or
    # not. Windows follows a dangling symlink even on an exclusive create,
    # hence the islink check first (audit INIT-SYMLINK-001).
    try:
        if os.path.islink(path):
            raise FileExistsError(path)
        open(path, 'xb').close()
    except FileExistsError:
        raise UsageError('Protected file already exists: %s' % path, 2)
    kf = KeyFile.create(path=path)
    kf.write()
    return kf


def _ensure_protected(path):
    if not os.path.exists(path):
        raise UsageError('Protected file not found: %s' % path, 2)
    kf = KeyFile.from_file(path)
    return kf


def _get_colorized_lines(lines):
    ret = []
    colors = {'-': _ANSI_FORE_RED, '+': _ANSI_FORE_GREEN}
    for line in lines:
        if line[0] in colors:
            line = colors[line[0]] + line + _ANSI_RESET_ALL
        ret.append(line)
    return ret


def _get_new_creds(confirm=True):
    user_id = prompt('User email: ')
    passphrase = prompt.secret('Passphrase: ', confirm=confirm)
    ret = Creds(user_id, passphrase)
    return ret


def _get_creds(kf,
               user=None,
               interactive=True,
               check_env=True,
               passphrase_file=None,
               user_env_var='PPROTECT_USER',
               pass_env_var='PPROTECT_PASSPHRASE'):
    if not interactive and not check_env and not passphrase_file:
        raise UsageError('--non-interactive with --ignore-env requires'
                         ' --passphrase-file (and --user) to supply credentials', 2)
    user_source = 'argument'
    passphrase, passphrase_source = None, None
    if passphrase_file:
        passphrase_file = os.path.abspath(passphrase_file)
        try:
            passphrase = open(passphrase_file, 'rb').read().decode('utf8').strip()
        except IOError as ioe:
            if getattr(ioe, 'strerror', None):
                msg = '%s while reading passphrase from file at "%s"' % (ioe.strerror, passphrase_file)
            else:
                msg = 'Failed to read passphrase from file at "%s"' % passphrase_file
            raise UsageError(msg=msg)
        else:
            passphrase_source = "passphrase file: %s" % passphrase_file
    if check_env:
        if user is None and user_env_var:
            user = os.getenv(user_env_var)
            user_source = 'env var: %s' % user_env_var
        if passphrase is None and pass_env_var:
            passphrase = os.getenv(pass_env_var)
            passphrase_source = 'env var: %s' % pass_env_var

    if interactive:
        msg = ''
        if user is None:
            msg = 'Verify credentials for %s' % kf.path
        elif passphrase is None:
            msg = 'Verify passphrase for %s (Using user %s from %s)' % (kf.path, user, user_source)
        if msg:
            echo.err(msg)

        if user is None:
            user = prompt('User email: ')
            user_source = 'stdin'
        if passphrase is None:
            passphrase = prompt.secret('Passphrase: ', confirm=False)
            passphrase_source = 'stdin'

    creds = Creds(user or '', passphrase or '',
                  name_source=user_source, passphrase_source=passphrase_source)
    _check_creds(kf, creds)

    return creds


def _check_creds(kf, creds):
    if kf.check_creds(creds):
        return True

    msg = 'Invalid user email'
    if creds.name_source:
        msg += ' (from %s)' % creds.name_source
    msg += ' or passphrase'
    if creds.passphrase_source:
        msg += ' (from %s)' % creds.passphrase_source
    msg += '. Check credentials and try again.'
    empty_fields = []
    if creds.name == '':
        empty_fields.append('user ID')
    if creds.passphrase == '':
        empty_fields.append('passphrase')
    if empty_fields:
        msg += ' (Warning: Empty ' + ' and '.join(empty_fields) + '.)'

    raise UsageError(msg, 1)


def _get_cmd(prepare=False):
    # flagfile=False: face's --flagfile reads arbitrary files from argv and
    # echoes their content to stderr pre-auth (audit CHAIN-01/02/04/05).
    cmd = Command(name='pocket_protector', func=None, doc=__doc__, flagfile=False)  # func=None means output help

    # add flags
    cmd.add('--file', missing='protected.yaml',
            doc='path to the PocketProtector-managed file, defaults to protected.yaml in the working directory')
    cmd.add('--confirm', parse_as=True,
            doc='show diff and prompt for confirmation before modifying the file')
    cmd.add('--non-interactive', parse_as=True,
            doc='disable falling back to interactive authentication, useful for automation')
    cmd.add('--ignore-env', parse_as=True,
            doc='ignore credential environment variables (e.g., PPROTECT_USER,'
                ' PPROTECT_PASSPHRASE), forcing credentials from flags or interactive prompt')
    cmd.add('--user', char='-u',
            doc="the acting user's email credential")
    cmd.add('--passphrase-file',
            doc='path to a file containing only the passphrase, likely provided by a deployment system')
    cmd.add('--key-type',
            doc='custodian key type: hard (default, slow KDF), fast (quick KDF), or raw (no KDF, generated key)')
    cmd.add('--output-format',
            doc='output format for decrypt-domain: json (default), env, or shell')
    cmd.add('--secret',
            doc='decrypt a single secret by name (decrypt-domain only)')
    cmd.add('--domain',
            doc='domain name (used by exec, add-secret, and update-secret)')
    cmd.add('--secret-name',
            doc='secret name (add-secret and update-secret)')
    cmd.add('--from-file',
            doc="read the secret value from this file path, verbatim;"
                " pass - to read from stdin (add-secret and update-secret)")
    cmd.add('--prefix',
            doc='prefix to prepend to secret env var names (exec only)')
    cmd.add('--uppercase', parse_as=True,
            doc='convert secret names to UPPER_CASE env var names (exec only)')
    cmd.add('--no-passthrough', parse_as=True,
            doc='exec with clean env: secrets + PATH/HOME/TERM/LANG only')
    cmd.add('--env-prefix', missing=os.getenv('PPROTECT_ENV_PREFIX', DEFAULT_ENV_PREFIX),
            doc='env var prefix for USER and PASSPHRASE credentials'
                ' (default: PPROTECT, overridable via PPROTECT_ENV_PREFIX env var)')

    # add middlewares, outermost first ("first added, first called")
    cmd.add(mw_verify_creds)
    cmd.add(mw_write_kf)
    cmd.add(mw_ensure_kf)
    cmd.add(mw_exit_handler)

    # bare (ungrouped) subcommands
    cmd.add(add_key_custodian, name='init', doc='create a new protected')
    cmd.add(print_version, name='version')
    cmd.add(list_audit_log)

    # Access Management (create, list, update, misc, delete)
    access = CommandGroup('Access Management')
    access.add(add_key_custodian)
    access.add(list_user_secrets)
    access.add(set_key_custodian_passphrase)
    access.add(rekey_custodian)
    cmd.add(access)

    # Domain Management (create, list, read, update, misc, delete)
    domains = CommandGroup('Domain Management')
    domains.add(add_domain)
    domains.add(add_owner)
    domains.add(list_domains)
    domains.add(rotate_domain_keys)
    domains.add(migrate_owner)
    domains.add(rm_owner)
    domains.add(rm_domain)
    cmd.add(domains)

    # Key Rotation (stage, status, apply, retire)
    rotate = Command(None, name='rotate',
                     doc='key rotation: stage, status, apply, retire'
                         ' (also moves legacy files to the PQ format)')
    rotate.add(rotate_stage, name='stage',
               doc='stage a new key for yourself; it takes effect at the next rotate apply')
    rotate.add(rotate_status, name='status',
               doc="show each custodian's keys and whether rotate apply can run")
    rotate.add(rotate_apply, name='apply',
               doc='rotate every domain key and promote staged keys'
                   ' (moves legacy files to the PQ format)')
    retire = Command(rotate_retire, name='retire',
                     doc='delete previous custodian keys kept after rotate apply')
    retire.add('--all', parse_as=True, doc='retire every previous key')
    rotate.add(retire)
    rotation = CommandGroup('Key Rotation')
    rotation.add(rotate)
    cmd.add(rotation)

    # Secret Management (create, list, update, delete)
    secrets = CommandGroup('Secret Management')
    secrets.add(add_secret)
    secrets.add(list_domain_secrets, posargs={'count': 1, 'provides': 'domain_name'})
    secrets.add(list_all_secrets)
    secrets.add(update_secret)
    secrets.add(rm_secret)
    cmd.add(secrets)

    # Secret Access (read, misc)
    secret_access = CommandGroup('Secret Access')
    secret_access.add(decrypt_domain, posargs={'count': 1, 'provides': 'domain_name'})
    secret_access.add(exec_command, name='exec', post_posargs=True)
    cmd.add(secret_access)

    if prepare:
        cmd.prepare()  # an optional check on all subcommands, not just the one being executed

    return cmd


def main(argv=None):  # pragma: no cover  (see note in tests.test_cli.test_main)
    cmd = _get_cmd()

    cmd.run(argv=argv)  # exit behavior is handled by mw_exit_handler

    return


"""
The following subcommand handlers all update/write to a protected file (wkf).
"""

_KEY_TYPES = ('hard', 'fast', 'raw')


def _validate_key_type(key_type):
    if key_type and key_type not in _KEY_TYPES:
        raise UsageError('--key-type must be one of: %s' % ', '.join(_KEY_TYPES))
    return key_type


def _show_raw_key_and_confirm(passphrase):
    '''Display a generated raw key and require YES confirmation. Returns True if confirmed.'''
    echo('')
    echo('=' * 72)
    echo('  GENERATED RAW KEY (copy this now, it will not be shown again):')
    echo('')
    echo('  ' + passphrase)
    echo('')
    echo('  Store this key securely. It is your passphrase.')
    echo('  LOSS OF THIS KEY MEANS LOSS OF CUSTODIAN ACCESS.')
    echo('=' * 72)
    echo('')
    confirm = prompt('Have you saved the key? Type YES to confirm: ')
    return confirm.strip() == 'YES'


def add_key_custodian(wkf, key_type=None):
    'add a new key custodian to the protected'
    from .file_keys import KDF_INTERACTIVE, generate_raw_passphrase
    key_type = _validate_key_type(key_type)
    echo('Adding new key custodian.')
    if key_type == 'raw':
        user_id = prompt('User email: ')
        passphrase = generate_raw_passphrase()
        if not _show_raw_key_and_confirm(passphrase):
            echo('Aborting. Key was not confirmed.')
            return None
        creds = Creds(user_id, passphrase)
        return wkf.add_raw_key_custodian(creds)
    creds = _get_new_creds()
    if key_type == 'fast':
        return wkf.add_key_custodian(creds, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    return wkf.add_key_custodian(creds)


def add_domain(wkf, creds):
    'add a new domain to the protected'
    echo('Adding new domain.')
    domain_name = prompt('Domain name: ')

    return wkf.add_domain(domain_name, creds.name)


def rm_domain(wkf):
    'remove a domain and all of its keys from the protected'
    echo('Removing domain.')
    domain_name = prompt('Domain name: ')
    return wkf.rm_domain(domain_name)


def add_owner(wkf, creds):
    'add a key custodian to the owner list of a specific domain'
    echo('Adding domain owner.')
    domain_name = prompt('Domain name: ')
    new_owner_name = prompt('New owner email: ')
    return wkf.add_owner(domain_name, new_owner_name, creds)


def rm_owner(wkf):
    'remove a key custodian from the owner list of a domain'
    echo('Removing domain owner.')
    domain_name = prompt('Domain name: ')
    owner_name = prompt('Owner email: ')
    ret = wkf.rm_owner(domain_name, owner_name)
    echo.err('Note: the removed owner can still decrypt this domain (from this'
             ' file revision and all earlier ones) until you run'
             ' rotate-domain-keys and change the secret values.')
    return ret


def _read_secret_value(from_file):
    """Read a secret value verbatim from a file path, or stdin if '-'."""
    if from_file == '-':
        return sys.stdin.read()
    try:
        with open(from_file) as f:
            return f.read()
    except OSError as e:
        raise UsageError('unable to read secret value from %r: %s' % (from_file, e))


def add_secret(wkf, domain, secret_name, from_file):
    'add a secret to a domain'
    echo('Adding secret value.')
    domain_name = domain or prompt('Domain name: ')
    secret_name = secret_name or prompt('Secret name: ')
    if from_file is not None:
        secret_value = _read_secret_value(from_file)
    else:
        secret_value = prompt('Secret value: ')
    return wkf.add_secret(domain_name, secret_name, secret_value)


def update_secret(wkf, domain, secret_name, from_file):
    'update a secret value in a domain'
    echo('Updating secret value.')
    domain_name = domain or prompt('Domain name: ')
    secret_name = secret_name or prompt('Secret name: ')
    if from_file is not None:
        secret_value = _read_secret_value(from_file)
    else:
        secret_value = prompt('Secret value: ')
    return wkf.update_secret(domain_name, secret_name, secret_value)


def rm_secret(wkf):
    'remove a secret from a domain'
    echo('Updating secret value.')
    domain_name = prompt('Domain name: ')
    secret_name = prompt('Secret name: ')
    return wkf.rm_secret(domain_name, secret_name)


def set_key_custodian_passphrase(wkf, key_type=None):
    'update a key custodian passphrase'
    from .file_keys import KDF_INTERACTIVE
    key_type = _validate_key_type(key_type)
    user_id = prompt('User email: ')
    passphrase = prompt.secret('Current passphrase: ')
    creds = Creds(user_id, passphrase)
    _check_creds(wkf, creds)
    new_passphrase = prompt.secret('New passphrase: ', confirm=True)
    if key_type == 'fast':
        ret = wkf.set_key_custodian_passphrase(creds, new_passphrase, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
    else:
        ret = wkf.set_key_custodian_passphrase(creds, new_passphrase)
    _note_staged_key(wkf, creds.name)
    return ret


def rekey_custodian(wkf, key_type=None):
    'change a custodian key type (hard/fast/raw) and passphrase, re-encrypting all owned domains'
    from .file_keys import KDF_INTERACTIVE, generate_raw_passphrase
    key_type = _validate_key_type(key_type) or 'hard'
    user_id = prompt('User email: ')
    passphrase = prompt.secret('Current passphrase: ')
    creds = Creds(user_id, passphrase)
    _check_creds(wkf, creds)
    if key_type == 'raw':
        new_passphrase = generate_raw_passphrase()
        if not _show_raw_key_and_confirm(new_passphrase):
            echo('Aborting. Key was not confirmed.')
            return None
        new_creds = Creds(creds.name, new_passphrase)
        ret = wkf.rekey_custodian(creds, new_creds, raw_key=True)
    else:
        new_passphrase = prompt.secret('New passphrase: ', confirm=True)
        new_creds = Creds(creds.name, new_passphrase)
        if key_type == 'fast':
            ret = wkf.rekey_custodian(creds, new_creds, opslimit=KDF_INTERACTIVE[0], memlimit=KDF_INTERACTIVE[1])
        else:
            ret = wkf.rekey_custodian(creds, new_creds)
    _note_staged_key(wkf, creds.name)
    return ret


def rotate_domain_keys(wkf, creds):
    'rotate the internal encryption keys for a given domain'
    domain_name = prompt('Domain name: ')
    return wkf.rotate_domain_key(domain_name, creds)


def migrate_owner(wkf, creds):
    'grant a custodian ownership of all domains you own'
    new_owner = prompt('New owner email: ')
    owned = wkf.get_custodian_domains(creds.name)
    if not owned:
        echo('You do not own any domains.')
        return None
    echo('Will add %s as owner to: %s' % (new_owner, ', '.join(sorted(owned))))
    confirm = prompt('Proceed? [y/N] ')
    if not confirm.lower().startswith('y'):
        echo('Aborting.')
        return None
    return wkf.migrate_owner(new_owner, creds)


def rotate_stage(wkf, key_type=None):
    'stage a new key for yourself; it takes effect at the next rotate apply'
    from .file_keys import KDF_INTERACTIVE, KDF_SENSITIVE, generate_raw_passphrase
    user_id = prompt('User email: ')
    passphrase = prompt.secret('Current passphrase: ', confirm=False)
    creds = Creds(user_id, passphrase)
    _check_creds(wkf, creds)
    key_type = _validate_key_type(key_type)
    if key_type == 'raw':
        new_passphrase = generate_raw_passphrase()
        if not _show_raw_key_and_confirm(new_passphrase):
            echo('Aborting. Key was not confirmed.')
            return None
        ret = wkf.stage_key(creds, new_passphrase=new_passphrase, raw_key=True)
    elif key_type is None and wkf.get_custodian_key_type(creds.name) == 'raw':
        echo('Keeping your current raw key (new salt). Use --key-type raw to generate a new one.')
        ret = wkf.stage_key(creds)
    else:
        new_passphrase = prompt.secret('New passphrase (blank to keep current): ', confirm=True)
        opslimit = memlimit = None
        if key_type == 'fast':
            opslimit, memlimit = KDF_INTERACTIVE
        elif key_type == 'hard':
            opslimit, memlimit = KDF_SENSITIVE
        ret = wkf.stage_key(creds, new_passphrase=new_passphrase or None,
                            raw_key=False if key_type else None,
                            opslimit=opslimit, memlimit=memlimit)
    echo('Staged. It takes effect when an owner runs: pprotect rotate apply')
    return ret


def rotate_apply(wkf, creds, non_interactive):
    'rotate every domain key and promote staged keys (moves legacy files to the PQ format)'
    status = wkf.get_rotation_status()
    if status['blockers']:
        raise UsageError('cannot apply rotation:\n  - ' + '\n  - '.join(
            _sanitize_for_terminal(b) for b in status['blockers']), 1)
    creds_list = [creds]
    while True:
        covered = set()
        for c in creds_list:
            covered.update(wkf.get_custodian_domains(c.name))
        uncovered = sorted(set(wkf.get_domain_names()) - covered)
        if not uncovered:
            break
        needed = _sanitize_for_terminal(', '.join(uncovered))
        if non_interactive:
            raise UsageError('rotation needs credentials from an owner of: %s'
                             ' (run interactively to enter them)' % needed, 1)
        echo('Still need an owner of: %s' % needed)
        owner = Creds(prompt('Owner email: '), prompt.secret('Owner passphrase: ', confirm=False))
        _check_creds(wkf, owner)
        if not set(wkf.get_custodian_domains(owner.name)) & set(uncovered):
            echo('%s owns none of those domains.' % _sanitize_for_terminal(owner.name))
            continue
        creds_list.append(owner)

    if wkf.is_legacy:
        echo('Converting to the post-quantum (PQ) format; pocket_protector'
             ' 26.4.x and earlier can no longer read this file.')
    if status['dropped_at_apply']:
        echo(_sanitize_for_terminal('Removing unstaged key custodians who own no domains: %s'
                                    % ', '.join(status['dropped_at_apply'])))
    echo('Secret values encrypted under earlier keys stay readable in version-control'
         ' history; rotate the secret values themselves if that history may have leaked.')
    return wkf.apply_rotation(creds_list)


def rotate_retire(wkf, all=False):
    'delete previous custodian keys kept after rotate apply'
    if all:
        return wkf.retire_previous_keys(None)
    name = prompt('Custodian email: ')
    return wkf.retire_previous_keys([name])


_VALID_SHELL_IDENTIFIER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

_OUTPUT_FORMATS = ('json', 'env', 'shell')


def _validate_output_format(output_format):
    if output_format is not None and output_format not in _OUTPUT_FORMATS:
        raise UsageError('--output-format must be one of: %s' % ', '.join(_OUTPUT_FORMATS))
    return output_format


def _format_secret_env(name, value):
    """Format a single name=value pair, shell-safe via single-quoting."""
    return '%s=%s' % (name, shlex.quote(value))


"""
Read-only operations follow
"""

def print_version():
    'print the PocketProtector version and exit'
    echo('pocket_protector version %s' % __version__)
    sys.exit(0)


def decrypt_domain(kf, creds, domain_name, output_format=None, secret=None):
    'decrypt and display cleartext for a domain, with optional format and secret filter'
    output_format = _validate_output_format(output_format)
    decrypted_dict = kf.decrypt_domain(domain_name, creds)

    if secret is not None:
        if secret not in decrypted_dict:
            raise UsageError('secret %r not found in domain %r' % (secret, domain_name))

    # Default format: json, unless --secret without explicit --output-format → raw value
    if output_format is None:
        if secret is not None:
            echo(decrypted_dict[secret])
        else:
            echo(json.dumps(decrypted_dict, indent=2, sort_keys=True))
    elif output_format == 'json':
        if secret is not None:
            echo(json.dumps({secret: decrypted_dict[secret]}, indent=2, sort_keys=True))
        else:
            echo(json.dumps(decrypted_dict, indent=2, sort_keys=True))
    elif output_format in ('env', 'shell'):
        prefix = 'export ' if output_format == 'shell' else ''
        items = {secret: decrypted_dict[secret]} if secret else decrypted_dict
        for name in sorted(items):
            if not _VALID_SHELL_IDENTIFIER.match(name):
                raise UsageError('%r is not a valid shell identifier;'
                                 ' cannot safely represent in env/shell format' % name)
            echo(prefix + _format_secret_env(name, items[name]))

    return 0


# Minimal env vars preserved when --no-passthrough is used
_PASSTHROUGH_VARS = ('PATH', 'HOME', 'TERM', 'LANG', 'USER', 'SHELL', 'LOGNAME')

# Env vars scrubbed from the child process unconditionally
_SCRUBBED_VARS = ('PPROTECT_PASSPHRASE', 'PPROTECT_USER', 'PPROTECT_ENV_PREFIX')

# Env names a hostile protected.yaml must not be able to set via a secret
# name (audit EXEC-ENV-001): loader/interpreter variables turn a file
# write into code execution in the exec'd child. Checked after
# --prefix/--uppercase transformation, so those remain escape hatches.
_RESERVED_ENV_EXACT = frozenset([
    'PATH', 'IFS', 'ENV', 'BASH_ENV', 'NODE_OPTIONS', 'PERL5OPT', 'PERL5LIB'])
_RESERVED_ENV_PREFIXES = ('LD_', 'DYLD_', 'PYTHON', 'GIT_')


def _is_reserved_env_name(name):
    return (name in _RESERVED_ENV_EXACT
            or name.startswith(_RESERVED_ENV_PREFIXES))


def _transform_secret_name(name, prefix=None, uppercase=False):
    """Apply prefix and/or uppercase transformation to a secret name."""
    if uppercase:
        name = re.sub(r'[^A-Za-z0-9]', '_', name).upper()
    if prefix:
        name = prefix + '_' + name
    return name


def _build_exec_env(decrypted_dict, prefix=None, uppercase=False,
                    no_passthrough=False, base_env=None, env_prefix=DEFAULT_ENV_PREFIX):
    """Build the child process environment for exec.

    Returns a dict of env vars: decrypted secrets (optionally transformed)
    injected into either a passthrough or minimal base environment, with
    credential vars always scrubbed.
    """
    if base_env is None:
        base_env = os.environ

    # Build secret env vars with optional name transformations
    secret_env = {}
    for name, value in decrypted_dict.items():
        env_name = _transform_secret_name(name, prefix=prefix, uppercase=uppercase)
        if env_name in secret_env:
            raise UsageError(
                'secret name collision after transformation: %r and a prior secret both map to %r'
                % (name, env_name))
        secret_env[env_name] = value


    reserved = sorted(n for n in secret_env if _is_reserved_env_name(n))
    if reserved:
        raise UsageError(
            'refusing to inject secrets as reserved env var names (%s);'
            ' such names can turn a protected.yaml write into code'
            ' execution. Use --prefix or --uppercase to transform secret'
            ' names.' % ', '.join(reserved))

    # Build the child environment
    if no_passthrough:
        child_env = {k: base_env[k] for k in _PASSTHROUGH_VARS if k in base_env}
    else:
        child_env = dict(base_env)

    # Always scrub default PPROTECT_* plus any custom prefix vars
    scrub_vars = set(_SCRUBBED_VARS)
    if env_prefix != DEFAULT_ENV_PREFIX:
        custom_user, custom_pass = _env_var_names(env_prefix)
        scrub_vars.add(custom_user)
        scrub_vars.add(custom_pass)
    for var in scrub_vars:
        child_env.pop(var, None)

    # Inject decrypted secrets (after scrub, so secrets named PPROTECT_* still work)
    child_env.update(secret_env)

    return child_env


def exec_command(kf, creds, domain, post_posargs_,
                 prefix=None, uppercase=False, no_passthrough=False,
                 env_prefix=DEFAULT_ENV_PREFIX):
    'run a command with decrypted domain secrets injected as environment variables'
    if not domain:
        raise UsageError('--domain is required for exec')
    if not post_posargs_:
        raise UsageError('exec requires a command after -- (e.g. pprotect exec --domain prod -- ./myapp)')

    decrypted_dict = kf.decrypt_domain(domain, creds)
    child_env = _build_exec_env(decrypted_dict, prefix=prefix, uppercase=uppercase,
                                no_passthrough=no_passthrough, env_prefix=env_prefix)

    cmd_args = list(post_posargs_)
    executable = cmd_args[0]

    # Use os.execvpe to replace the current process (Unix).
    # On Windows, fall back to subprocess since execvpe behavior differs.
    if sys.platform == 'win32':
        import subprocess
        result = subprocess.run(cmd_args, env=child_env)
        sys.exit(result.returncode)
    else:
        os.execvpe(executable, cmd_args, child_env)

def list_domains(kf):
    'print a list of domain names, if any'
    domain_names = kf.get_domain_names()
    if domain_names:
        echo('\n'.join(_sanitize_for_terminal(n) for n in domain_names))
    else:
        echo.err('(No domains in protected at %s)' % kf.path)
    return


def list_domain_secrets(kf, domain_name):
    'print a list of secret names for a given domain'
    secret_names = kf.get_domain_secret_names(domain_name)
    if secret_names:
        echo('\n'.join(secret_names))
    else:
        echo.err('(No secrets in domain %r of protected at %s)'
                 % (domain_name, kf.path))
    return


def list_all_secrets(kf):
    'print a list of all secret names, along with the domains that define each'
    secrets_map = kf.get_all_secret_names()
    if not secrets_map:
        echo.err('(No secrets in protected at %s)' % kf.path)
    else:
        for secret_name in sorted(secrets_map):
            domain_names = sorted(set(secrets_map[secret_name]))
            echo(_sanitize_for_terminal('%s: %s' % (secret_name, ', '.join(domain_names))))
    return


def list_audit_log(file):
    'print audit log entries, one per line (informational; git history is the authoritative record)'
    path = os.path.abspath(file or 'protected.yaml')
    if not os.path.exists(path):
        raise UsageError('Protected file not found: %s' % path, 2)
    echo('\n'.join(_sanitize_for_terminal(e) for e in read_audit_log(path)))
    return


def rotate_status(kf):
    "show each custodian's keys and whether rotate apply can run"
    status = kf.get_rotation_status()
    lines = ['format: %s' % ('legacy (X25519)' if status['format'] == 'legacy'
                             else 'post-quantum (PQ)'),
             'custodians:']
    for c in status['custodians']:
        line = '  %s: %s key' % (c['name'], 'PQ' if c['key_format'] == 'pq' else 'legacy')
        if c['created']:
            line += ' ' + c['created']
        if c['staged_created']:
            line += '; staged PQ key ' + c['staged_created']
        if c['previous_created']:
            line += '; previous key ' + c['previous_created']
        lines.append(line)
    if status['blockers']:
        lines.append('apply: blocked')
        lines.extend('  - ' + b for b in status['blockers'])
    else:
        lines.append('apply: ready')
    echo('\n'.join(_sanitize_for_terminal(line) for line in lines))
    return


def list_user_secrets(kf, creds):
    'display domains and secrets accessible to the authenticated user'
    owned = kf.get_custodian_domains(creds.name)
    if not owned:
        echo.err('User %s does not own any domains.' % creds.name)
        return
    for domain_name in sorted(owned):
        secrets = kf.get_domain_secret_names(domain_name)
        echo(_sanitize_for_terminal('%s: %s' % (domain_name, ', '.join(secrets) if secrets else '(no secrets)')))
    return


"""
End subcommand handlers

Begin middlewares
"""


@face_middleware(provides=['creds'], optional=True)
def mw_verify_creds(next_, kf, user, ignore_env, non_interactive, passphrase_file, env_prefix):
    user_var, pass_var = _env_var_names(env_prefix)
    creds = _get_creds(kf, user,
                       check_env=not ignore_env,
                       interactive=not non_interactive,
                       passphrase_file=passphrase_file,
                       user_env_var=user_var,
                       pass_env_var=pass_var)
    return next_(creds=creds)


@face_middleware(provides=['kf'], optional=True)
def mw_ensure_kf(next_, file, subcmds_):
    file_path = file or 'protected.yaml'
    file_abs_path = os.path.abspath(file_path)
    init_kf = subcmds_[0] == 'init'
    if init_kf:
        kf = _create_protected(file_abs_path)
    else:
        kf = _ensure_protected(file_abs_path)

    try:
        ret = next_(kf=kf)
    except:
        if init_kf:
            try:
                os.unlink(file_abs_path)
            except Exception:
                echo.err('Warning: failed to remove file: %s' % file_abs_path)
        raise

    return ret


@face_middleware(provides=['wkf'], optional=True)
def mw_write_kf(next_, kf, confirm):
    if not os.access(kf.path, os.W_OK):
        raise UsageError('expected %r to be a writable file. Check the'
                         ' permissions and try again.' % kf.path)

    modified_kf = next_(wkf=kf)

    if not modified_kf:
        return modified_kf

    if confirm:
        diff_lines = list(difflib.unified_diff(kf.get_contents().splitlines(),
                                               modified_kf.get_contents().splitlines(),
                                               kf.path + '.old', kf.path + '.new'))
        diff_lines = [_sanitize_for_terminal(l) for l in diff_lines]
        diff_lines = _get_colorized_lines(diff_lines)
        echo('Changes to be written:\n')
        echo('\n'.join(diff_lines) + '\n')
        do_write = prompt('Write changes? [y/N] ')
        if not do_write.lower().startswith('y'):
            echo('Aborting...')
            sys.exit(0)

    modified_kf.write()

    return


@face_middleware
def mw_exit_handler(next_):
    status = 55  # should always be set to something else
    try:
        try:
            status = next_() or 0
        except PPError as ppe:
            raise UsageError(_sanitize_for_terminal(ppe.args[0]))
    except KeyboardInterrupt:
        echo('')
        status = 130
    except EOFError:
        echo('')
        status = 1

    sys.exit(status)
