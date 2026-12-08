"""Check delivered navigation, figure text and source-authored documentation locally.

The default checks the delivered tree, or its approved public scope when the internal
scope register is present. Unclassified Markdown is rejected. --document selects a scoped check;
a passing subset does not establish that the complete source is ready for release.
"""
import argparse
import ast
import csv
import gzip
import os
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import unquote, urlsplit

LINK = re.compile(r'!?\[[^\]\n]*\]\((<[^>]+>|[^\s)]+)(?:\s+"[^"]*")?\)')
REFERENCE = re.compile(r'^\s{0,3}\[([^\]]+)\]:\s*(<[^>]+>|[^\s]+)')
REFERENCE_USE = re.compile(r'!?\[([^\]\n]+)\]\[([^\]\n]*)\]')
HTML_LINK = re.compile(r'\b(?:href|src)\s*=\s*["\']([^"\']+)["\']', re.I)
PRIVATE = re.compile(r'TxPlane-design-docs|file://(?:/|[^`\s])|/home/|/nvme_|10\.10\.\d+\.\d+')
REVISION = re.compile(r'(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])')
SHORT_REVISION = re.compile(r"`[0-9a-f]{7,12}`")
REVISION_CONTEXT = re.compile(r"commit|revision|source|master|rebase|基线|提交|分支|源码|测量", re.I)
REVISION_COMMAND = re.compile(r"(?:git (?:show|checkout)\s+|--(?:baseline|sdk-base)(?:=|\s+)|master@)[0-9a-f]{7,40}\b")
EXCLUDED = {'.git', 'target', 'node_modules'}
FIGURE_TEXT = {'.svg', '.html', '.htm', '.tex'}


def prose_lines(text):
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        marker = re.match(r'^\s*(`{3,}|~{3,})', line)
        if marker:
            if fence is None:
                fence = marker[1][0]
            elif marker[1][0] == fence:
                fence = None
            continue
        if fence is None:
            yield number, line


def anchors(text):
    result, counts = set(), {}
    for _, line in prose_lines(text):
        result.update(re.findall(r'<(?:a|[a-z0-9]+)\b[^>]*\bid=["\']([^"\']+)["\']', line, re.I))
        heading = re.match(r'^#{1,6}\s+(.+?)(?:\s+#+)?\s*$', line)
        if heading:
            slug = ''.join(c for c in heading[1].lower().strip()
                           if c in '-_ ' or not unicodedata.category(c).startswith(('P', 'S'))).replace(' ', '-')
            count = counts.get(slug, 0)
            result.add(slug + (f'-{count}' if count else ''))
            counts[slug] = count + 1
    return result


def discover_documents(root, suffixes):
    for directory, dirs, files in os.walk(root):
        base = Path(directory)
        if 'pyvenv.cfg' in files and (base/'pyvenv.cfg').is_file():
            dirs.clear()
            continue
        dirs[:] = [name for name in dirs if name not in EXCLUDED]
        for name in files:
            if Path(name).suffix.lower() in suffixes:
                yield base/name


def public_documents(root):
    register = root/'release/scope.tsv.gz'
    discovered = sorted(discover_documents(root, {'.md'}))
    if not register.is_file():
        return discovered, []
    with gzip.open(register, 'rt', encoding='utf-8') as stream:
        reader = csv.DictReader(stream, delimiter='\t')
        if not reader.fieldnames or not {'path', 'scope'} <= set(reader.fieldnames):
            raise ValueError('invalid public scope columns')
        rows = list(reader)
    paths = [row['path'] for row in rows]
    if len(paths) != len(set(paths)):
        raise ValueError('duplicate scope path')
    for name in paths:
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('scope path escapes source')
    selected = sorted(root/row['path'] for row in rows
                      if row['path'].lower().endswith('.md')
                      and row['scope'] == '源码仓')
    if not selected:
        raise ValueError('empty public Markdown scope')
    known = set(paths)
    unknown = [(p.relative_to(root).as_posix(), 0, 'unclassified-document', p.relative_to(root).as_posix())
               for p in discovered if p.relative_to(root).as_posix() not in known
               and not p.relative_to(root).as_posix().startswith('experiments/results/')]
    return selected, unknown


def supplementary_documents(root):
    """Figure text and source-authored documentation, restricted to delivered paths."""
    register = root/'release/scope.tsv.gz'
    suffixes = FIGURE_TEXT | {'.py', '.rs'}
    if not register.is_file():
        yield from sorted(discover_documents(root, suffixes))
        return
    with gzip.open(register, 'rt', encoding='utf-8') as stream:
        paths = [root/row['path'] for row in csv.DictReader(stream, delimiter='\t')
                 if row['scope'] == '源码仓']
    for path in paths:
        relative = path.relative_to(root)
        if any(part in EXCLUDED for part in relative.parts):
            continue
        if path.suffix.lower() in suffixes:
            yield path


def documentation_lines(path):
    text = path.read_text(encoding='utf-8')
    if path.suffix.lower() in FIGURE_TEXT:
        return list(enumerate(text.splitlines(), 1))
    if path.suffix == '.rs':
        return [(n, line) for n, line in enumerate(text.splitlines(), 1)
                if re.match(r'^\s*(?://[!/]|\*|/\*[!*])', line)]
    tree = ast.parse(text)
    result = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                value = node.body[0].value
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    result.extend((value.lineno+n, line) for n, line in enumerate(value.value.splitlines()))
        # Method declarations are exported documentation inputs, not immutable observation metadata.
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'METHOD' for t in node.targets):
            result.extend((node.lineno+n, line) for n, line in enumerate(ast.get_source_segment(text, node).splitlines()))
    return result


def references(text):
    definitions = {match[1].casefold(): match[2] for _, line in prose_lines(text)
                   if (match := REFERENCE.match(line))}
    for number, line in prose_lines(text):
        yield from ((number, raw) for raw in LINK.findall(line) + HTML_LINK.findall(line))
        for label, key in REFERENCE_USE.findall(line):
            raw = definitions.get((key or label).casefold())
            if raw is not None:
                yield number, raw
            else:
                yield number, 'missing-reference-definition:'+ (key or label)
        # Check every definition, including shortcut references and currently unused definitions.
        if match := REFERENCE.match(line):
            yield number, match[2]


def audit(root, documents=None):
    root = root.resolve()
    if documents:
        paths = [root/name for name in documents]
    else:
        try:
            paths, findings = public_documents(root)
        except (OSError, ValueError, UnicodeError, KeyError) as error:
            yield ('release/scope.tsv.gz', 0, 'invalid-scope', str(error))
            return
        yield from findings
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if any(part in EXCLUDED for part in path.relative_to(root).parts):
            continue
        if not path.resolve().is_relative_to(root) or not path.is_file():
            yield (relative, 0, 'missing-document', relative)
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except UnicodeError:
            yield (relative, 0, 'invalid-utf8', relative)
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if (REVISION.search(line) or REVISION_COMMAND.search(line)
                    or (REVISION_CONTEXT.search(line) and SHORT_REVISION.search(line))):
                yield (relative, number, 'historical-revision-reference', line.strip())
            if PRIVATE.search(line):
                yield (relative, number, 'internal-reference', line.strip())
        for number, raw in references(text):
            if raw.startswith('missing-reference-definition:'):
                yield (relative, number, 'missing-reference-definition', raw.split(':', 1)[1])
                continue
            ref = urlsplit(unquote(raw.strip('<>')))
            if ref.scheme or ref.netloc:
                continue
            target = (path.parent / ref.path).resolve() if ref.path else path.resolve()
            if not target.is_relative_to(root):
                kind = 'outside-source'
            elif not target.exists():
                kind = 'missing-target'
            elif ref.fragment and target.is_file() and target.suffix.lower() == '.md' and ref.fragment not in anchors(target.read_text(encoding='utf-8')):
                kind = 'missing-anchor'
            else:
                continue
            yield (relative, number, kind, raw)
    if not documents:
        for path in supplementary_documents(root):
            relative = path.relative_to(root).as_posix()
            if not path.is_file() or not path.resolve().is_relative_to(root):
                yield relative, 0, 'missing-or-external-document-input', relative
                continue
            try:
                lines = documentation_lines(path)
            except (OSError, UnicodeError, SyntaxError) as error:
                yield relative, 0, 'invalid-document-input', str(error)
                continue
            for number, line in lines:
                if PRIVATE.search(line):
                    yield relative, number, 'internal-reference', line.strip()
                if path.suffix.lower() in FIGURE_TEXT and REVISION.search(line):
                    yield relative, number, 'historical-revision-reference', line.strip()
                for raw in HTML_LINK.findall(line):
                    ref = urlsplit(unquote(raw))
                    if ref.scheme or ref.netloc or not ref.path:
                        continue
                    target = (path.parent/ref.path).resolve()
                    if not target.is_relative_to(root):
                        yield relative, number, 'outside-source', raw
                    elif not target.exists():
                        yield relative, number, 'missing-target', raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--document', action='append', help='relative Markdown path; repeat for a scoped check')
    args = parser.parse_args()
    if not args.root.is_dir():
        parser.error('--root must be an existing directory')
    for name in args.document or []:
        if Path(name).is_absolute() or '..' in Path(name).parts:
            parser.error('--document must stay within the source root')
    writer = csv.writer(sys.stdout, delimiter='\t', lineterminator='\n')
    writer.writerow(['source', 'line', 'finding', 'reference'])
    findings = list(audit(args.root, args.document))
    writer.writerows(findings)
    print(f'{"Scoped" if args.document else "Full"} check: {len(findings)} findings require review', file=sys.stderr)
    return bool(findings)


if __name__ == '__main__':
    raise SystemExit(main())
