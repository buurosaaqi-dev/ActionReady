import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .scanner import scan
from .reports import sarif, html_report

LEVELS = {'info': 1, 'warning': 2, 'error': 3}

def main(argv=None):
    parser = argparse.ArgumentParser(prog='actionready', description='Read-only GitHub Actions migration readiness audit')
    parser.add_argument('path', nargs='?', default='.', help='local repository directory')
    parser.add_argument('--visibility', choices=['public','private','internal','unknown'], default='unknown')
    parser.add_argument('--event-policy', choices=['allow','block','unknown'], default='unknown', help='applicable pull_request_target policy as confirmed by maintainer')
    parser.add_argument('--format', choices=['text','json','sarif','html'], default='text')
    parser.add_argument('--fail-on', choices=['none','info','warning','error'], default='error')
    parser.add_argument('--version', action='version', version=__version__)
    args = parser.parse_args(argv)
    try:
        report = scan(Path(args.path), args.visibility, args.event_policy)
    except (ValueError, OSError) as exc:
        print(f'actionready: {exc}', file=sys.stderr)
        return 2
    if args.format == 'json':
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
    elif args.format == 'sarif':
        print(json.dumps(sarif(report), indent=2, ensure_ascii=True))
    elif args.format == 'html':
        print(html_report(report))
    else:
        print(f'ActionReady {__version__}: {report.workflows} workflow(s), {len(report.findings)} finding(s)')
        for f in report.findings:
            # JSON escaping prevents terminal control characters in untrusted paths/keys.
            location = json.dumps(f.file + (':'+f.location if f.location else ''), ensure_ascii=True)
            print(f'[{f.level.upper()}] {f.rule} {location}\n  {f.message}\n  Next: {f.guidance}')
        if report.incomplete:
            print('Scan incomplete: manual review required.')
        if not report.workflows:
            print('No workflows found; no readiness conclusion can be drawn.')
    if report.incomplete:
        return 2
    if args.fail_on != 'none' and any(LEVELS[f.level] >= LEVELS[args.fail_on] for f in report.findings):
        return 1
    return 0
