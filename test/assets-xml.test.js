'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(ROOT, 'assets');
const BUILD_ASSETS_PY = path.join(ROOT, 'scripts', 'build-assets.py');

function findPython3() {
  const res = spawnSync('python3', ['--version'], { encoding: 'utf8', shell: false });
  return res.status === 0 ? 'python3' : null;
}

const PYTHON3 = findPython3();

function runPython(code, args = []) {
  const env = { ...process.env, PYTHONDONTWRITEBYTECODE: '1' };
  return spawnSync(PYTHON3, ['-B', '-c', code, ...args], {
    encoding: 'utf8',
    env,
    shell: false,
    timeout: 15000,
  });
}

function getSvgFiles() {
  return fs
    .readdirSync(ASSETS_DIR)
    .filter((f) => f.endsWith('.svg'))
    .sort()
    .map((f) => path.join(ASSETS_DIR, f));
}

function assertPureJsSvgXmlWellFormed(svgText, label) {
  const trimmed = svgText.trim();
  const withoutDecl = trimmed.replace(/^<\?xml[\s\S]*?\?>\s*/, '');
  assert.ok(withoutDecl.startsWith('<svg'), `${label}: must start with <svg root element`);
  assert.ok(withoutDecl.endsWith('</svg>'), `${label}: must end with </svg> closing tag`);

  // Check for unescaped ampersands outside valid XML entities / numeric character refs
  const unescapedAmp = svgText.match(/&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/);
  assert.strictEqual(
    unescapedAmp,
    null,
    `${label}: contains unescaped '&' near index ${unescapedAmp ? unescapedAmp.index : -1}`
  );

  // Check XML comments: no unclosed '<!--', no '--' inside comment body, no trailing '-'
  let searchFrom = 0;
  while (true) {
    const start = svgText.indexOf('<!--', searchFrom);
    if (start === -1) break;
    const end = svgText.indexOf('-->', start + 4);
    assert.notStrictEqual(end, -1, `${label}: contains unclosed XML comment at index ${start}`);
    const body = svgText.slice(start + 4, end);
    assert.ok(!body.includes('--'), `${label}: XML comment must not contain '--'`);
    assert.ok(!body.endsWith('-'), `${label}: XML comment must not end with '-' before '-->'`);
    searchFrom = end + 3;
  }

  // Check balanced <title>...</title> tags (non-nested)
  const openTitles = svgText.match(/<title(?:\s[^>]*)?>/g) || [];
  const closeTitles = svgText.match(/<\/title>/g) || [];
  assert.strictEqual(
    openTitles.length,
    closeTitles.length,
    `${label}: unbalanced <title> tags (${openTitles.length} open vs ${closeTitles.length} close)`
  );
  let depth = 0;
  for (const m of svgText.matchAll(/<(\/?)title(?:\s[^>]*)?>/g)) {
    depth += m[1] === '/' ? -1 : 1;
    assert.ok(depth >= 0 && depth <= 1, `${label}: malformed or nested <title> element`);
  }
  assert.strictEqual(depth, 0, `${label}: unclosed <title> element`);
}

test('all assets/*.svg pass pure-JS strict structural XML checks', () => {
  const svgFiles = getSvgFiles();
  assert.ok(svgFiles.length > 0, 'Expected at least one SVG file in assets/');

  for (const filePath of svgFiles) {
    const rel = path.relative(ROOT, filePath);
    const content = fs.readFileSync(filePath, 'utf8');
    assertPureJsSvgXmlWellFormed(content, rel);
  }
});

test('all assets/*.svg parse strictly with Python xml.etree.ElementTree', (t) => {
  if (!PYTHON3) {
    t.skip('python3 not available');
    return;
  }
  const svgFiles = getSvgFiles();
  assert.ok(svgFiles.length > 0, 'Expected at least one SVG file in assets/');

  const pyCode = [
    'import sys, xml.etree.ElementTree as ET',
    'for p in sys.argv[1:]:',
    '    with open(p, "rb") as fh:',
    '        root = ET.fromstring(fh.read())',
    '    local = root.tag.rsplit("}", 1)[-1]',
    '    assert local == "svg", f"{p}: unexpected root {root.tag}"',
  ].join('\n');

  const res = runPython(pyCode, svgFiles);
  assert.strictEqual(res.status, 0, `ET.fromstring failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
});

test('scripts/build-assets.py compiles cleanly with py_compile', (t) => {
  if (!PYTHON3) {
    t.skip('python3 not available');
    return;
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'edgelord-pycompile-'));
  try {
    const cfile = path.join(tmpDir, 'build-assets.pyc');
    const pyCode = [
      'import py_compile, sys',
      'py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)',
    ].join('\n');
    const res = runPython(pyCode, [BUILD_ASSETS_PY, cfile]);
    assert.strictEqual(res.status, 0, `py_compile failed:\n${res.stderr}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('scripts/build-assets.py enforces XML safety, cross-platform fonts, and explicit warnings', () => {
  const src = fs.readFileSync(BUILD_ASSETS_PY, 'utf8');

  // XML safety imports and helpers
  assert.match(src, /import xml\.etree\.ElementTree as ET/);
  assert.match(src, /from xml\.sax\.saxutils import escape as xml_escape, quoteattr as xml_quoteattr/);
  assert.match(src, /def validate_xml_comment\(/);
  assert.match(src, /def validate_svg_xml\(/);

  // build_badge and build_seal use xml_quoteattr, xml_escape, and validate_svg_xml
  const badgeMatch = src.match(/def build_badge\([\s\S]*?\n(?=def )/);
  const sealMatch = src.match(/def build_seal\([\s\S]*?\n(?=def )/);
  assert.ok(badgeMatch, 'build_badge function not found');
  assert.ok(sealMatch, 'build_seal function not found');
  for (const [name, body] of [['build_badge', badgeMatch[0]], ['build_seal', sealMatch[0]]]) {
    assert.ok(body.includes('xml_quoteattr('), `${name} must quote SVG attributes via xml_quoteattr`);
    assert.ok(body.includes('xml_escape('), `${name} must escape SVG text via xml_escape`);
    assert.ok(body.includes('validate_svg_xml('), `${name} must validate generated SVG via validate_svg_xml`);
  }

  // Cross-platform font fallbacks (macOS + Linux + Windows)
  assert.ok(src.includes('/System/Library/Fonts/Menlo.ttc'), 'missing macOS Menlo fallback');
  assert.ok(src.includes('/usr/share/fonts/truetype/dejavu/DejaVuSansMono'), 'missing Linux DejaVu fallback');
  assert.ok(src.includes('/usr/share/fonts/truetype/liberation/LiberationMono'), 'missing Linux Liberation fallback');
  assert.ok(src.includes('/usr/share/fonts/TTF/DejaVuSansMono'), 'missing Arch/TTF Linux fallback');
  assert.ok(src.includes('/usr/share/fonts/truetype/ubuntu/UbuntuMono'), 'missing Ubuntu Linux fallback');
  assert.ok(src.includes('C:/Windows/Fonts/consolab.ttf'), 'missing Windows Consolas Bold fallback');
  assert.ok(src.includes('C:/Windows/Fonts/consola.ttf'), 'missing Windows Consolas fallback');
  assert.ok(src.includes('C:/Windows/Fonts/courbd.ttf'), 'missing Windows Courier Bold fallback');
  assert.ok(src.includes('C:/Windows/Fonts/cour.ttf'), 'missing Windows Courier fallback');
  assert.ok(src.includes('ImageFont.load_default(size=size)'), 'missing sized load_default fallback');

  // No silent error swallowing
  assert.doesNotMatch(src, /except\s+Exception\s*:/, 'must not catch broad Exception silently');
  assert.match(src, /except\s+OSError/, 'must narrow font/subprocess errors to OSError');
  assert.match(src, /res\.returncode\s*!=\s*0/, 'must check iconutil returncode != 0');
  assert.match(src, /file=sys\.stderr/, 'must emit warnings to sys.stderr');
});

test('build-assets.py XML helpers and warning paths behave correctly under hostile inputs', (t) => {
  if (!PYTHON3) {
    t.skip('python3 not available');
    return;
  }

  const pyCode = [
    'import importlib.util, io, contextlib, pathlib, subprocess, sys, unittest.mock as mock',
    'spec = importlib.util.spec_from_file_location("build_assets", sys.argv[1])',
    'mod = importlib.util.module_from_spec(spec)',
    'spec.loader.exec_module(mod)',
    '',
    '# 1. validate_xml_comment',
    'assert mod.validate_xml_comment("clean svg comment") == "clean svg comment"',
    'for bad in ("foo -- bar", "--", "trailing-", 123):',
    '    try:',
    '        mod.validate_xml_comment(bad)',
    '        raise AssertionError(f"Expected ValueError for {bad!r}")',
    '    except ValueError:',
    '        pass',
    '',
    '# 2. validate_svg_xml accepts escaped &amp; and clean comment',
    'good_svg = \'<svg xmlns="http://www.w3.org/2000/svg"><!-- safe --><title>A &amp; B</title></svg>\'',
    'assert mod.validate_svg_xml(good_svg, label="good.svg") == good_svg',
    '',
    '# 3. validate_svg_xml rejects hostile payloads',
    'hostile_svgs = [',
    '    \'<svg xmlns="http://www.w3.org/2000/svg"><title>A & B</title></svg>\',',
    '    \'<svg xmlns="http://www.w3.org/2000/svg"><!-- bad -- comment --></svg>\',',
    '    \'<svg xmlns="http://www.w3.org/2000/svg"><!-- bad ---></svg>\',',
    '    \'<svg xmlns="http://www.w3.org/2000/svg"><!-- unclosed</svg>\',',
    '    \'<html><title>not svg</title></html>\',',
    '    \'\',',
    ']',
    'for bad_svg in hostile_svgs:',
    '    try:',
    '        mod.validate_svg_xml(bad_svg, label="hostile.svg")',
    '        raise AssertionError(f"Expected ValueError for hostile SVG: {bad_svg!r}")',
    '    except ValueError:',
    '        pass',
    '',
    '# 4. build_icns warns to sys.stderr when iconutil is missing',
    'stderr_buf = io.StringIO()',
    'with mock.patch.object(mod.shutil, "which", return_value=None), contextlib.redirect_stderr(stderr_buf):',
    '    ok = mod.build_icns(None, pathlib.Path("/tmp/fake.icns"))',
    'assert ok is False',
    'assert "iconutil" in stderr_buf.getvalue() and "WARNING" in stderr_buf.getvalue(), stderr_buf.getvalue()',
    '',
    '# 5. build_icns warns to sys.stderr on non-zero exit code',
    'class FakeTile:',
    '    def save(self, *args, **kwargs): pass',
    'fake_res = subprocess.CompletedProcess(["iconutil"], 1, stdout="", stderr="invalid iconset")',
    'stderr_buf = io.StringIO()',
    'with mock.patch.object(mod.shutil, "which", return_value="/usr/bin/iconutil"), \\',
    '     mock.patch.object(mod, "Image", object()), \\',
    '     mock.patch.object(mod, "crop_square_avatar", return_value=FakeTile()), \\',
    '     mock.patch.object(mod.subprocess, "run", return_value=fake_res), \\',
    '     contextlib.redirect_stderr(stderr_buf):',
    '    ok = mod.build_icns(object(), pathlib.Path("/tmp/fake.icns"))',
    'assert ok is False',
    'err_text = stderr_buf.getvalue()',
    'assert "exit 1" in err_text and "invalid iconset" in err_text, err_text',
    '',
    '# 6. build_icns warns to sys.stderr on OSError executing iconutil',
    'stderr_buf = io.StringIO()',
    'with mock.patch.object(mod.shutil, "which", return_value="/usr/bin/iconutil"), \\',
    '     mock.patch.object(mod, "Image", object()), \\',
    '     mock.patch.object(mod, "crop_square_avatar", return_value=FakeTile()), \\',
    '     mock.patch.object(mod.subprocess, "run", side_effect=OSError("exec failed")), \\',
    '     contextlib.redirect_stderr(stderr_buf):',
    '    ok = mod.build_icns(object(), pathlib.Path("/tmp/fake.icns"))',
    'assert ok is False',
    'assert "exec failed" in stderr_buf.getvalue(), stderr_buf.getvalue()',
    '',
    '# 7. load_mono_font warns to sys.stderr when falling back to Pillow default font (both modern and legacy signatures)',
    'class ModernFont:',
    '    @staticmethod',
    '    def load_default(size=None): return ("default", size)',
    'class LegacyFont:',
    '    @staticmethod',
    '    def load_default(): return ("legacy-default",)',
    'for font_cls, expected in ((ModernFont, ("default", 18)), (LegacyFont, ("legacy-default",))):',
    '    stderr_buf = io.StringIO()',
    '    with mock.patch.object(mod, "Image", object()), \\',
    '         mock.patch.object(mod, "ImageFont", font_cls), \\',
    '         mock.patch.object(mod.os.path, "exists", return_value=False), \\',
    '         contextlib.redirect_stderr(stderr_buf):',
    '        got = mod.load_mono_font(18, bold=True)',
    '    assert got == expected, f"got {got!r}, expected {expected!r}"',
    '    assert "WARNING" in stderr_buf.getvalue(), stderr_buf.getvalue()',
    'print("ALL_PYTHON_HELPER_ASSERTIONS_PASSED")',
  ].join('\n');

  const res = runPython(pyCode, [BUILD_ASSETS_PY]);
  assert.strictEqual(
    res.status,
    0,
    `Python helper tests failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`
  );
  assert.match(res.stdout, /ALL_PYTHON_HELPER_ASSERTIONS_PASSED/);
});
