"""Regression checks for source-only navigation and input isolation."""
import importlib.util
import gzip
from pathlib import Path
import tempfile
import unittest

import script_test_paths

spec = importlib.util.spec_from_file_location('public_docs', (script_test_paths.SCRIPTS / 'acceptance/check-public-docs.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PublicDocsTests(unittest.TestCase):
    def test_reference_links_html_and_case_insensitive_markdown(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.MD').write_text('[guide][g]\n[g]: absent.md\n<img src="missing.svg">\n[broken][undefined]\n')
            self.assertEqual({r[2] for r in module.audit(root)},
                             {'missing-target', 'missing-reference-definition'})

    def test_fenced_private_paths_and_supplementary_documentation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.md').write_text('```sh\ncat /home/private/design.md\n```\n')
            (root/'module.rs').write_text('//! See TxPlane-design-docs/private.md\nfn main() {}\n')
            (root/'guide.py').write_text('"""Read TxPlane-design-docs/private.md."""\n')
            (root/'method.py').write_text('METHOD = dict(requirements="TxPlane-design-docs/private.md")\n')
            (root/'figure.svg').write_text('<svg><text>/home/private</text><image href="absent.png"/></svg>')
            rows = list(module.audit(root))
            self.assertEqual(sum(r[2] == 'internal-reference' for r in rows), 5)
            self.assertIn('missing-target', {r[2] for r in rows})

    def test_missing_targets_anchors_and_internal_references_fail(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.md').write_text('# Root\n[missing](absent.md)\n[anchor](guide.md#absent)\n[escape](../private.md)\nSee /home/private/design.md\n')
            (root/'guide.md').write_text('# Guide\n')
            self.assertEqual({row[2] for row in module.audit(root)},
                             {'missing-target', 'missing-anchor', 'outside-source', 'internal-reference'})

    def test_unicode_duplicate_and_explicit_anchors_and_encoded_paths(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.md').write_text('[first](guide%20one.md#说明)\n[duplicate](guide%20one.md#说明-1)\n[explicit](guide%20one.md#stable)\n')
            (root/'guide one.md').write_text('# 说明\n# 说明\n<a id="stable"></a>\n')
            self.assertEqual(list(module.audit(root)), [])

    def test_code_examples_are_not_navigation_and_old_revisions_are_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.md').write_text('```md\n[example](missing.md)\n```\n' + 'Refer to `'+'a'*40+'`\n')
            self.assertEqual([row[2] for row in module.audit(root)], ['historical-revision-reference'])

    def test_short_revisions_and_checkout_examples_are_rejected_but_sha256_is_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'README.md').write_text('Source baseline: `abc12345`\n```sh\ngit checkout abc12345\n```\nSHA256: `'+'a'*64+'`\n')
            self.assertEqual([row[2] for row in module.audit(root)],
                             ['historical-revision-reference', 'historical-revision-reference'])

    def test_worktree_scope_matches_delivery_and_rejects_unclassified_documents(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root/'release').mkdir()
            (root/'README.md').write_text('# Public\n')
            (root/'internal.md').write_text('Source commit `abc12345`\n')
            with gzip.open(root/'release/scope.tsv.gz', 'wt') as f:
                f.write('path\tscope\nREADME.md\t源码仓\ninternal.md\t内部\n')
            (root/'experiments/results').mkdir(parents=True)
            (root/'experiments/results/generated.md').write_text('# Ignored runtime output\n')
            self.assertEqual(list(module.audit(root)), [])
            (root/'unclassified.md').write_text('# New file\n')
            self.assertEqual([r[2] for r in module.audit(root)], ['unclassified-document'])

    def test_only_local_virtual_environment_is_excluded_from_discovery(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'release').mkdir()
            (root/'README.md').write_text('# Public')
            with gzip.open(root/'release/scope.tsv.gz', 'wt') as f:
                f.write('path\tscope\nREADME.md\t源码仓\n')
            env = root/'experiments/.venv'
            env.mkdir(parents=True)
            (env/'LICENSE.md').write_text('# Dependency')
            self.assertEqual([r[2] for r in module.audit(root)], ['unclassified-document'])
            (env/'pyvenv.cfg').touch()
            self.assertEqual(list(module.audit(root)), [])
            env.rename(env.parent/'custom-python')
            self.assertEqual(list(module.audit(root)), [])
            (env.parent/'guide.md').touch()
            self.assertEqual([r[0] for r in module.audit(root)], ['experiments/guide.md'])

    def test_export_skips_marked_venv_for_markdown_and_supplementary_files(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            env = root/'tools'/'python-env'
            package = env/'lib'/'package'
            package.mkdir(parents=True)
            (env/'pyvenv.cfg').touch()
            (env/'README.md').write_text('[broken](missing.md)')
            (package/'plot.html').write_text('<img src="missing.svg">')
            (package/'broken.py').write_text('invalid python!')
            guide = root/'.venv'
            guide.mkdir()
            (guide/'guide.md').write_text('[broken](missing.md)')
            (root/'plot.html').write_text('<img src="missing.svg">')
            self.assertEqual([(r[0], r[2]) for r in module.audit(root)],
                             [('.venv/guide.md', 'missing-target'), ('plot.html', 'missing-target')])

    def test_optional_batch_prose_is_outside_the_source_check(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / 'release').mkdir()
            (root / 'README.md').write_text('# Current run')
            with gzip.open(root / 'release/scope.tsv.gz', 'wt') as stream:
                stream.write('path\tscope\nREADME.md\t源码仓\nold-pilot.md\t按批次配套\n')
            self.assertEqual(list(module.audit(root)), [])
            (root / 'old-pilot.md').write_text('git checkout abc12345\n[link](absent.md)\n')
            self.assertEqual(list(module.audit(root)), [])
            self.assertEqual([r[2] for r in module.audit(root, ['old-pilot.md'])],
                             ['historical-revision-reference', 'missing-target'])

    def test_missing_public_document_and_duplicate_scope_cannot_pass(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root/'release').mkdir()
            with gzip.open(root/'release/scope.tsv.gz', 'wt') as f:
                f.write('path\tscope\nmissing.md\t源码仓\n')
            self.assertEqual([r[2] for r in module.audit(root)], ['missing-document'])
            with gzip.open(root/'release/scope.tsv.gz', 'wt') as f:
                f.write('path\tscope\nREADME.md\t源码仓\nREADME.md\t内部\n')
            self.assertEqual([r[2] for r in module.audit(root)], ['invalid-scope'])

    def test_missing_selected_document_and_escaping_symlink_fail(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            root = Path(d)
            (Path(outside)/'secret.md').write_text('# Secret\n')
            (root/'linked.md').symlink_to(Path(outside)/'secret.md')
            (root/'README.md').write_text('[outside](linked.md)\n')
            self.assertEqual([row[2] for row in module.audit(root, ['missing.md','README.md'])],
                             ['missing-document', 'outside-source'])


if __name__ == '__main__':
    unittest.main()
