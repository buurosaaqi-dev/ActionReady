import tempfile
from pathlib import Path
import unittest
import json
import subprocess
import sys
from actionready.scanner import scan

BASE = 'on: pull_request_target\npermissions: {}\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n'
class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root / '.github/workflows'
        self.folder.mkdir(parents=True)
    def put(self, data=BASE):
        (self.folder/'test.yml').write_text(data, encoding='utf-8')
    def rules(self, **kwargs):
        return {f.rule for f in scan(self.root, **kwargs).findings}
    def test_trigger_and_yaml_on(self):
        self.put(); self.assertIn('AR101', self.rules(visibility='public'))
    def test_private(self):
        self.put(); self.assertNotIn('AR101', self.rules(visibility='private'))
    def test_explicit_allow(self):
        self.put(); self.assertNotIn('AR101', self.rules(visibility='public',event_policy='allow'))
    def test_explicit_block(self):
        self.put(); r=scan(self.root,'public','block'); self.assertEqual(next(f.level for f in r.findings if f.rule=='AR101'),'error')
    def test_mapping_trigger(self):
        self.put(BASE.replace('on: pull_request_target','on:\n  pull_request_target:\n    types: [opened]')); self.assertIn('AR101',self.rules())
    def test_list_trigger(self):
        self.put(BASE.replace('on: pull_request_target','on: [push, pull_request_target]')); self.assertIn('AR101',self.rules())
    def test_permissions(self):
        self.put(BASE.replace('permissions: {}','permissions: write-all')); self.assertIn('AR202',self.rules())
    def test_missing_permissions(self):
        self.put(BASE.replace('permissions: {}\n','')); self.assertIn('AR201',self.rules())
    def test_untrusted_ref(self):
        self.put(BASE+'        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n'); self.assertIn('AR102',self.rules())
    def test_privileged_head_repository_checkout(self):
        workflow = BASE + '        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n'
        self.put(workflow)
        self.assertIn('AR102', self.rules())
        self.put(workflow.replace('on: pull_request_target', 'on: pull_request'))
        self.assertNotIn('AR102', self.rules())
    def test_missing_lock(self):
        self.put(); self.assertTrue({'AR301','AR302'} <= self.rules())
    def test_lock_exists_not_verified(self):
        self.put(); (self.folder/'actions.lock').write_text('{}'); r=self.rules(); self.assertIn('AR304',r); self.assertIn('AR301',r); self.assertNotIn('AR303',r)
    def test_valid_direct_lock(self):
        self.put()
        (self.folder/'actions.lock').write_text("version: v0.0.3\nworkflows:\n  .github/workflows/test.yml: [actions/checkout@v4]\ndependencies:\n  actions/checkout@v4:\n    ref: v4\n    commit: sha1-" + "a"*40 + "\n    owner_id: 1\n    repo_id: 2\n")
        self.assertIn('AR303', self.rules())
        self.assertNotIn('AR301', self.rules())
    def test_unonboarded_lock(self):
        self.put()
        (self.folder/'actions.lock').write_text("version: v0.0.3\nworkflows: {}\ndependencies: {}\n")
        self.assertTrue({'AR305','AR301'} <= self.rules())
    def test_missing_event(self):
        self.put(BASE.replace('on: pull_request_target\n',''))
        self.assertTrue(scan(self.root).incomplete)
    def test_malformed_event_list_is_incomplete(self):
        self.put(BASE.replace('on: pull_request_target', 'on: [push, true]'))
        self.assertTrue(scan(self.root).incomplete)
    def test_pinned_ref(self):
        self.put(BASE.replace('@v4','@'+'a'*40)); self.assertNotIn('AR301',self.rules())
    def test_duplicate_key(self):
        self.put(BASE+'on: push\n'); self.assertTrue(scan(self.root).incomplete)
    def test_bad_yaml(self):
        self.put('on: ['); self.assertTrue(scan(self.root).incomplete)
    def test_alias(self):
        self.put('on: &a push\njobs: {x: *a}'); self.assertTrue(scan(self.root).incomplete)
    def test_symlink(self):
        target=self.root/'external.yml'; target.write_text(BASE)
        try:
            (self.folder/'test.yml').symlink_to(target)
        except OSError:
            self.skipTest('symlink creation unavailable')
        self.assertTrue(scan(self.root).incomplete)
    def test_no_workflows(self):
        self.assertEqual(scan(self.root).workflows,0)
    def test_cli_json_and_threshold(self):
        self.put(); p=subprocess.run([sys.executable,'-m','actionready',str(self.root),'--format','json','--fail-on','warning'],capture_output=True,text=True); self.assertEqual(p.returncode,1); self.assertEqual(json.loads(p.stdout)['workflows'],1)
    def test_cli_incomplete(self):
        self.put('on: ['); p=subprocess.run([sys.executable,'-m','actionready',str(self.root),'--fail-on','none'],capture_output=True,text=True); self.assertEqual(p.returncode,2)
if __name__ == '__main__': unittest.main()
