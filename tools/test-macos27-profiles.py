#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host unit tests for multi-build macOS 27.3 / 27.3.1 native_macos27 profiles."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_macos27 as nm


class NativeMacos27ProfileTests(unittest.TestCase):
    def tearDown(self):
        nm.select('26C5035r')

    def test_profile_key_parity_and_invariants(self):
        self.assertEqual(set(nm.PROFILES.keys()), {'26C5035r', '26C91'})
        p_old = nm.PROFILES['26C5035r']
        p_new = nm.PROFILES['26C91']
        self.assertEqual(set(p_old.keys()), set(p_new.keys()))
        self.assertEqual(set(p_old['NATIVE_BINDINGS'].keys()), set(p_new['NATIVE_BINDINGS'].keys()))
        for build, prof in nm.PROFILES.items():
            self.assertEqual(prof['VENDOR_OPS'] + prof['VENDOR_OPS_BYTES'], prof['VENDOR_HOOKS'][3], build)
            self.assertEqual(prof['VENDOR_OPCODES'], prof['VENDOR_HOOKS'][3] + 8, build)
            self.assertEqual(prof['CAVE'] & 3, 0, build)
            self.assertEqual(prof['BZERO'] & 3, 0, build)
            self.assertEqual(prof['DESCRIPTORS'] & 7, 0, build)

    def test_select_switches_globals_and_layout_header(self):
        self.assertEqual(nm.select('26C91'), '26C91')
        self.assertEqual(nm.ACTIVE_BUILD, '26C91')
        self.assertEqual(nm.ORIGINAL_SHA256, nm.PROFILES['26C91']['ORIGINAL_SHA256'])
        self.assertEqual(nm.ORIGINAL_UUID, '61E66C3C-31A4-35E9-ADE2-448643A6140A')
        hdr_26c91 = nm.layout_header()
        self.assertIn('0x100196de8ULL', hdr_26c91)
        self.assertEqual(nm.select('26C5035r'), '26C5035r')
        hdr_old = nm.layout_header()
        self.assertIn('0x100196a24ULL', hdr_old)
        self.assertNotEqual(hdr_26c91, hdr_old)

    def test_negative_controls_unknown_build_and_sha(self):
        with self.assertRaises(ValueError):
            nm.select('26C9999z')
        with tempfile.TemporaryDirectory() as td:
            bogus = Path(td) / 'bluetoothd.arm64e'
            bogus.write_bytes(b'not-a-valid-bluetoothd-slice')
            with self.assertRaises(ValueError):
                nm.detect_build(bogus)


    def test_detect_build_positive_match_via_monkeypatched_profile(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / 'bt.arm64e'
            sample.write_bytes(b'synthetic-26c91-slice')
            orig = nm.PROFILES['26C91']['ORIGINAL_SHA256']
            try:
                nm.PROFILES['26C91']['ORIGINAL_SHA256'] = hashlib.sha256(b'synthetic-26c91-slice').hexdigest()
                self.assertEqual(nm.detect_build(sample), '26C91')
            finally:
                nm.PROFILES['26C91']['ORIGINAL_SHA256'] = orig


    def test_build_userland_ipsw_build_crosscheck(self):
        import hashlib, importlib.util
        spec = importlib.util.spec_from_file_location('qbt_bu_mod', Path(__file__).resolve().with_name('build-userland.py'))
        bu_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bu_mod)
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / 'bt.arm64e'
            sample.write_bytes(b'synthetic-26c91-slice')
            orig = nm.PROFILES['26C91']['ORIGINAL_SHA256']
            try:
                nm.PROFILES['26C91']['ORIGINAL_SHA256'] = hashlib.sha256(b'synthetic-26c91-slice').hexdigest()
                # (a) unset/blank expected_build selects detected 26C91
                self.assertEqual(bu_mod.resolve_macos_build(nm, sample, ''), '26C91')
                # (b) matching UNIXNU_IPSW_BUILD succeeds
                self.assertEqual(bu_mod.resolve_macos_build(nm, sample, '26C91'), '26C91')
                # (c) mismatched UNIXNU_IPSW_BUILD fails loudly
                with self.assertRaises(ValueError):
                    bu_mod.resolve_macos_build(nm, sample, '26C5035r')
            finally:
                nm.PROFILES['26C91']['ORIGINAL_SHA256'] = orig


if __name__ == '__main__':
    unittest.main()
