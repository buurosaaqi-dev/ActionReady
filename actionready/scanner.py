"""Local, conservative workflow inspection. No repository code is executed."""
from pathlib import Path
import re
import yaml
from .parser import read_yaml
from .models import Finding, Report
from .lockfile import Lockfile

MAX_WORKFLOWS = 1000
SHA = re.compile(r'[0-9a-fA-F]{40}\\Z')

def scan(root: Path, visibility='unknown', event_policy='unknown') -> Report:
    root = root.resolve()
    folder = root / '.github' / 'workflows'
    report = Report(0, [])
    def add(rule, level, file, loc, message, guidance):
        report.findings.append(Finding(rule, level, file, loc, message, guidance))
    if not root.is_dir():
        raise ValueError('repository path is not a directory')
    if (root / '.github').is_symlink() or folder.is_symlink():
        raise ValueError('symlinked workflow directory is not supported')
    if not folder.is_dir():
        return report
    lock = folder / 'actions.lock'
    lock_present = not lock.is_symlink() and lock.is_file()
    lockfile = Lockfile.load(lock) if lock_present else None
    if lockfile is not None and lockfile.error:
        add('AR304', 'warning', lock.relative_to(root).as_posix(), '', 'Lockfile structure could not be verified.', 'Regenerate with the official gh actions-lock extension; do not edit by hand.')
    paths = sorted(p for p in folder.iterdir() if p.suffix in ('.yaml', '.yml'))
    if len(paths) > MAX_WORKFLOWS:
        raise ValueError('too many workflows (limit 1000)')
    for path in paths:
        file = path.relative_to(root).as_posix()
        report.workflows += 1
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError('not a regular non-symlink file')
            doc = read_yaml(path)
            if not isinstance(doc, dict) or not isinstance(doc.get('jobs'), dict):
                raise ValueError('expected workflow mapping with jobs')
        except (OSError, ValueError, yaml.YAMLError, RecursionError):
            report.incomplete = True
            add('AR000', 'error', file, '', 'Workflow could not be safely parsed.', 'Check YAML syntax, file size, aliases and duplicate keys; review manually.')
            continue
        events = doc.get('on', [])
        if not isinstance(events, (str, list, dict)) or not events:
            report.incomplete = True
            add('AR000','error',file,'on','Missing or invalid event declaration.','Review workflow syntax.')
        triggers = {events} if isinstance(events, str) else set(x for x in events if isinstance(x, str)) if isinstance(events, (dict, list)) else set()
        privileged = 'pull_request_target' in triggers
        if privileged and visibility in ('public', 'unknown'):
            if event_policy != 'allow':
                level = 'error' if visibility == 'public' and event_policy == 'block' else 'warning'
                add('AR101', level, file, 'on.pull_request_target',
                    'Potential December 2, 2026 event-policy block.' if event_policy == 'unknown' else 'Configured event policy may block this workflow.',
                    'Check Actions Policy Insights and applicable event policy. Prefer pull_request for untrusted code; retain privileged triggers only for reviewed metadata-only work.')
        if 'permissions' not in doc:
            add('AR201', 'info', file, 'permissions', 'No explicit workflow token permissions.', 'Set minimal workflow or job permissions; effective defaults depend on repository settings.')
        if doc.get('permissions') == 'write-all':
            add('AR202', 'warning', file, 'permissions', 'Workflow grants write-all.', 'Replace broad permissions with only the required scopes.')
        has_remote = False
        for job_id, job in doc['jobs'].items():
            if not isinstance(job, dict):
                report.incomplete = True
                add('AR000','error',file,'jobs','Invalid job mapping.','Review workflow syntax.')
                continue
            loc = f'jobs.{job_id}'
            if job.get('permissions') == 'write-all':
                add('AR202','warning',file,loc+'.permissions','Job grants write-all.','Grant only required scopes.')
            steps = job.get('steps', [])
            if not isinstance(steps, list):
                report.incomplete = True
                add('AR000','error',file,loc+'.steps','Invalid steps list.','Review workflow syntax.')
                continue
            uses_entries = [(loc+'.uses',job.get('uses'),True)]
            for i, step in enumerate(steps):
                if not isinstance(step, dict):
                    report.incomplete = True
                    add('AR000','error',file,f'{loc}.steps[{i}]','Invalid step mapping.','Review workflow syntax.')
                    continue
                sloc = f'{loc}.steps[{i}]'
                uses = step.get('uses')
                uses_entries.append((sloc+'.uses',uses,False))
                if privileged and isinstance(uses,str) and uses.lower().startswith('actions/checkout@'):
                    settings = step.get('with')
                    ref = settings.get('ref','') if isinstance(settings,dict) else ''
                    if isinstance(ref,str) and ('github.event.pull_request.head' in ref or 'refs/pull/' in ref):
                        add('AR102','warning',file,sloc,'Privileged trigger checks out a pull-request ref.','Do not execute untrusted pull-request code with base-repository privileges. Separate unprivileged CI from privileged metadata operations.')
            for uloc, uses, reusable in uses_entries:
                if not isinstance(uses,str) or uses.startswith(('./','$/','docker://')):
                    continue
                if '@' not in uses:
                    continue
                _, ref = uses.rsplit('@',1)
                if not reusable:
                    has_remote = True
                if not SHA.fullmatch(ref):
                    if reusable or lockfile is None or not lockfile.covers(file, uses):
                        add('AR301','info',file,uloc,'Remote dependency uses a non-SHA reference.','Review dependency; pin to a verified commit or use applicable official workflow dependency locking.')
                    else:
                        add('AR303','info',file,uloc,'Non-SHA action reference has a structurally valid direct lock entry; remote identity and transitive coverage are unverified.','Run gh actions-lock --verify using the official authenticated extension and review the result.')
        if has_remote and lockfile is not None and not lockfile.error and file not in lockfile.workflows:
            add('AR305','info',file,'','Workflow is not onboarded to dependency locking.','Use the official extension to onboard this workflow if required.')
        if has_remote and not lock_present:
            add('AR302','info',file,'','No regular actions.lock file found for this repository.','Consider official workflow dependency locking; missing lockfile is not proof of a policy violation.')
    return report
