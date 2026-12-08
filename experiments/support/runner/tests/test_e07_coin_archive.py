"""Archive I/O and rejection tests, with semantic/statistics callbacks isolated.

The full real 300-sequence campaign is tested separately. Fixtures here are not
scientific evidence. Test directories are retained: no automatic file cleanup.
"""
import contextlib
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import e07_coin as coin
import e07_coin_archive as packing


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='e07-coin-archive-test-'))
        self.results = self.root / 'measured'
        self.build = self.root / 'build'
        self.out = self.root / 'sealed'
        self.figures = self.root / 'figures' / 'sealed'
        self.results.mkdir()
        self.build.mkdir()
        for name in ['user.bpa', 'coin-function.txar', 'driver-off', 'driver-diagnostic',
                     'A/kernel.elf', 'C/kernel.elf', 'B/kernel.elf', 'source.tar.gz', 'source.patch', 'user.log']:
            path = self.build / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('test fixture ' + name).encode())
        files = {str(p.relative_to(self.build)): dict(sha256=coin.sha(p), bytes=p.stat().st_size)
                 for p in self.build.rglob('*') if p.is_file()}
        coin.write(self.build / 'manifest.json', dict(files=files))
        coin.write(self.results / 'sampling.json', dict(profile='paper', blocks=10, steady=100,
                   warmup=2, cold=1, build=str(self.build), manifest_sha256=coin.sha(self.build / 'manifest.json')))
        self.name = 'b00-A-op1-n1'
        self.raw = dict(operation=1, count=1, diagnostic=False, driver_sha256=coin.sha(self.build / 'driver-off'),
                        bpa_sha256=coin.sha(self.build / 'user.bpa'), kernel_sha256=coin.sha(self.build / 'A/kernel.elf'))
        coin.write(self.results / (self.name + '.json'), self.raw)
        coin.write(self.results / (self.name + '.request.json'), dict(operation=1, count=1,
                   measured_transactions=100, warmup_transactions=2, resource_limit=50_000_000,
                   diagnostic=False, bpa_sha256=self.raw['bpa_sha256'], kernel_sha256=self.raw['kernel_sha256'],
                   coin_module_sha256=None))
        coin.write(self.results / 'index.json', [dict(name=self.name, raw=self.name + '.json',
                   sha256=coin.sha(self.results / (self.name + '.json')), block=0, route='A', operation=1, count=1)])
        (self.results / (self.name + '.log')).write_text('recorded log\n')
        self.validation = dict(status='PASS', sequences=1)

    def fake_verify(self, directory, write_result=True):
        if Path(directory) == self.results:
            self.assertFalse(write_result, 'source evidence must not be rewritten')
        if write_result:
            coin.write(Path(directory) / 'verification.json', self.validation)
        return self.validation

    def fake_report(self, directory):
        (directory / 'experiment-report.md').write_text('fixture generated report\n')
        for name in ['summary.json', 'paired-deltas.json']:
            coin.write(directory / name, [])
        (directory / 'samples.csv').write_text('fixture-only\n')
        for name in packing.PLOT_NAMES:
            for ext in packing.PLOT_FORMATS:
                (directory / f'{name}.{ext}').write_bytes(f'fixture figure {name} {ext}'.encode())

    def archive(self, **kwargs):
        with patch.object(coin, 'exclusive', return_value=contextlib.nullcontext()), \
             patch.object(coin, 'verify_saved', side_effect=self.fake_verify), \
             patch.object(coin, 'report', side_effect=self.fake_report):
            return coin.archive(self.results, kwargs.pop('out', self.out), build=self.build,
                                figures=kwargs.pop('figures', self.figures), **kwargs)

    def fingerprints(self, directory):
        return {str(p.relative_to(directory)): coin.sha(p) for p in directory.rglob('*') if p.is_file()}

    def test_roundtrip_checksums_publication_and_inputs_unchanged(self):
        before = self.fingerprints(self.results), self.fingerprints(self.build)
        result = self.archive()
        self.assertFalse(result['transactions_reexecuted'])
        index = coin.read_json(self.out / 'index.json')
        row = index[0]
        with gzip.open(self.out / row['raw'], 'rb') as stream:
            self.assertEqual(stream.read(), (self.results / (self.name + '.json')).read_bytes())
        self.assertEqual(row['uncompressed_sha256'], coin.sha(self.results / (self.name + '.json')))
        for name, record in coin.read_json(self.out / 'checksums.json').items():
            self.assertEqual(coin.sha(self.out / name), record['sha256'])
        self.assertEqual(coin.read_json(self.out / 'archive.json')['status'], 'complete')
        self.assertEqual(coin.read_json(self.figures / 'publication.json')['status'], 'complete')
        self.assertEqual((self.out / 'source' / (self.name + '.log')).read_text(), 'recorded log\n')
        self.assertEqual((self.out / 'build/user.log').read_bytes(), (self.build / 'user.log').read_bytes())
        self.assertEqual(before, (self.fingerprints(self.results), self.fingerprints(self.build)))

    def test_existing_archive_is_not_overwritten(self):
        self.out.mkdir()
        (self.out / 'historical').write_text('preserve')
        with self.assertRaisesRegex(ValueError, 'destination already exists'):
            self.archive()
        self.assertEqual((self.out / 'historical').read_text(), 'preserve')
        self.assertFalse(self.figures.exists())

    def test_existing_publication_rejects_before_creating_archive(self):
        self.figures.mkdir(parents=True)
        (self.figures / 'latency.png').write_bytes(b'historical')
        with self.assertRaisesRegex(ValueError, 'figure destination already exists'):
            self.archive()
        self.assertFalse(self.out.exists())
        self.assertEqual((self.figures / 'latency.png').read_bytes(), b'historical')

    def test_corrupt_artifact_is_rejected_before_outputs(self):
        (self.build / 'driver-off').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'changed frozen build'):
            self.archive()
        self.assertFalse(self.out.exists())
        self.assertFalse(self.figures.exists())

    def test_corrupt_raw_is_rejected_before_outputs(self):
        with (self.results / (self.name + '.json')).open('a') as f:
            f.write('\n')
        with self.assertRaisesRegex(ValueError, 'raw checksum mismatch'):
            self.archive()
        self.assertFalse(self.out.exists())

    def test_path_escape_is_rejected(self):
        index = coin.read_json(self.results / 'index.json')
        index[0]['raw'] = '../build/user.log'
        coin.write(self.results / 'index.json', index)
        with self.assertRaisesRegex(ValueError, 'unsafe archive member'):
            self.archive()
        self.assertFalse(self.out.exists())

    def test_outputs_may_not_be_inside_measured_data(self):
        with self.assertRaisesRegex(ValueError, 'overlaps an input'):
            self.archive(out=self.results / 'new-archive')
        self.assertFalse((self.results / 'new-archive').exists())

    def test_dangling_destination_symlink_is_rejected(self):
        self.out.symlink_to(self.root / 'does-not-exist', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'destination already exists'):
            self.archive()
        self.assertFalse((self.root / 'does-not-exist').exists())

    def test_partial_failure_is_marked_and_never_published(self):
        with patch.object(packing, 'compress_file', side_effect=OSError('injected write failure')):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.archive()
        self.assertEqual(coin.read_json(self.out / 'archive.json')['status'], 'failed')
        self.assertFalse(self.figures.exists())
        self.assertTrue((self.results / (self.name + '.json')).is_file())

    def test_gzip_bytes_are_deterministic_and_legacy_figure_is_preserved(self):
        self.figures.parent.mkdir()
        legacy = self.figures.parent / 'latency.png'
        legacy.write_bytes(b'legacy figure')
        self.archive()
        second = self.root / 'sealed-again'
        self.archive(out=second, figures=self.figures.parent / 'sealed-again')
        path = 'raw/' + self.name + '.json.gz'
        self.assertEqual((self.out / path).read_bytes(), (second / path).read_bytes())
        self.assertEqual(legacy.read_bytes(), b'legacy figure')


if __name__ == '__main__':
    unittest.main()
