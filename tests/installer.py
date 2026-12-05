#!/usr/bin/env python3
"""Installer staging and policy-adapter fixtures; never install on the host."""
import hashlib
import pathlib
import subprocess
import tempfile
import unittest

INSTALLER = pathlib.Path(__file__).resolve().parents[1] / 'install.sh'
NAMES = ('spm', 'spmd', 'spm-sandbox-worker', 'spm-runtime-worker', 'spm-script-worker')
ARCHES = {'x86_64': 'x86_64-linux-gnu', 'aarch64': 'aarch64-linux-gnu', 'armv7l': 'armv7-linux-gnueabihf', 'i686': 'i686-linux-gnu', 'riscv64': 'riscv64-linux-gnu'}
ARCH = ARCHES[subprocess.check_output(['uname', '-m'], text=True).strip()]

class InstallerFixtures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = pathlib.Path(self.tmp.name)
        self.assets = self.base / 'assets'
        self.assets.mkdir()
        lines = []
        for name in NAMES:
            path = self.assets / f'{name}-{ARCH}'
            # Deliberately not executable code: staging must never execute it.
            path.write_bytes(('fixture ' + name).encode())
            lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name)
        (self.assets / 'checksums.txt').write_text('\n'.join(lines) + '\n')
        self.dest = self.base / 'root'

    def stage(self, *args):
        return subprocess.run(['bash', str(INSTALLER), '--from-dir', str(self.assets), '--destdir', str(self.dest), *args], capture_output=True, text=True)

    def test_stages_all_five_without_executing_or_starting_anything(self):
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('nothing activated', result.stdout)
        for name in NAMES:
            target = self.dest / 'usr/local/bin' / name
            self.assertEqual(target.read_bytes(), (self.assets / f'{name}-{ARCH}').read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        unit = (self.dest / 'etc/systemd/system/spmd.service').read_text()
        self.assertIn('Delegate=cpu memory pids', unit)

    def test_checksum_failure_preserves_preexisting_binary(self):
        target = self.dest / 'usr/local/bin/spm'
        target.parent.mkdir(parents=True)
        target.write_text('old binary')
        (self.assets / f'spm-{ARCH}').write_text('tampered')
        result = self.stage()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_text(), 'old binary')
        self.assertFalse((target.parent / 'spmd').exists())

    def test_duplicate_or_missing_checksums_fail_closed(self):
        path = self.assets / 'checksums.txt'
        original = path.read_text()
        for content in ['', original + original.splitlines()[0] + '\n']:
            path.write_text(content)
            self.assertNotEqual(self.stage().returncode, 0)
            self.assertFalse((self.dest / 'usr/local/bin/spm').exists())

    def test_symlink_ancestry_and_destination_are_refused(self):
        outside = self.base / 'outside'
        outside.mkdir()
        self.dest.mkdir()
        (self.dest / 'usr').symlink_to(outside, target_is_directory=True)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual(list(outside.iterdir()), [])
        (self.dest / 'usr').unlink()
        target = self.dest / 'usr/local/bin/spm'
        target.parent.mkdir(parents=True)
        victim = outside / 'victim'
        victim.write_text('preserve')
        target.symlink_to(victim)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual(victim.read_text(), 'preserve')

    def test_stale_installer_symlink_is_refused(self):
        target = self.dest / 'usr/local/bin/spm.spm-new'
        target.parent.mkdir(parents=True)
        victim = self.base / 'victim'
        victim.write_text('preserve')
        target.symlink_to(victim)
        self.assertNotEqual(self.stage().returncode, 0)
        self.assertEqual(victim.read_text(), 'preserve')

    def test_mid_install_failure_restores_the_previous_bundle(self):
        target = self.dest / 'usr/local/bin'
        target.mkdir(parents=True)
        for name in NAMES:
            (target / name).write_text('old ' + name)
        tools = self.base / 'tools'
        tools.mkdir()
        tool = tools / 'install'
        tool.write_text('#!/bin/bash\ncase "$*" in *spmd-' + ARCH + '*) exit 77;; esac\nexec /usr/bin/install "$@"\n')
        tool.chmod(0o755)
        # Inject only a failing install utility into a staging-only copy.
        script = self.base / 'installer-fixture.sh'
        script.write_text(INSTALLER.read_text().replace('export PATH=/usr/sbin:/usr/bin:/sbin:/bin', 'export PATH=' + str(tools) + ':/usr/sbin:/usr/bin:/sbin:/bin'))
        result = subprocess.run(['bash', str(script), '--destdir', str(self.dest), '--from-dir', str(self.assets)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring prior binaries', result.stderr)
        for name in NAMES:
            self.assertEqual((target / name).read_text(), 'old ' + name)

    def test_existing_admin_unit_is_preserved(self):
        unit = self.dest / 'etc/systemd/system/spmd.service'
        unit.parent.mkdir(parents=True)
        unit.write_text('administrator unit')
        result = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(unit.read_text(), 'administrator unit')

    def test_selinux_adapter_restores_then_checks_and_propagates_failure(self):
        text = INSTALLER.read_text()
        helper = text[text.index('relabel() {'):text.index('\nrollback() {')]
        for mode in ['Enforcing', 'Permissive', 'Disabled']:
            for restore_status, verify_status in [(0, 0), (1, 0), (0, 1)]:
                with self.subTest(mode=mode, restore=restore_status, verify=verify_status):
                    # Only mocked functions run; no host labeling utility is invoked.
                    script = f'''SELINUX={mode}
restorecon() {{ printf 'restore\\n'; return {restore_status}; }}
matchpathcon() {{ printf 'verify\\n'; return {verify_status}; }}
{helper}
relabel /temporary/fixture
'''
                    result = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
                    if mode == 'Disabled':
                        self.assertEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, '')
                    else:
                        self.assertEqual(result.returncode, 0 if restore_status == verify_status == 0 else 1)
                        self.assertEqual(result.stdout, 'restore\n' if restore_status else 'restore\nverify\n')

if __name__ == '__main__':
    unittest.main()
