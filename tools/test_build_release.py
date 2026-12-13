import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import build_release

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TransformGoSourceTests(unittest.TestCase):
    def test_gnome_gsettings_schemas_are_preserved(self):
        src = (
            'schemas := []struct {\n'
            '\tschema string\n'
            '\tscheme string\n'
            '}{\n'
            '\t{"org.gnome.system.proxy.https", "http"},\n'
            '\t{"org.gnome.system.proxy.http", "http"},\n'
            '\t{"org.gnome.system.proxy.socks", "socks5"},\n'
            '}\n'
        )
        out = build_release.transform_go_source(src)
        self.assertIn('"org.gnome.system.proxy.https"', out)
        self.assertIn('"org.gnome.system.proxy.http"', out)
        self.assertIn('"org.gnome.system.proxy.socks"', out)
        self.assertNotIn("k4.", out)

    def test_package_qualifiers_and_imports_are_obfuscated(self):
        src = (
            'package proxy\n'
            '\n'
            'import "agy-unlocker/internal/proxy"\n'
            '\n'
            'func f() {\n'
            '\tproxy.Start()\n'
            '}\n'
        )
        out = build_release.transform_go_source(src)
        self.assertIn("package k4", out)
        self.assertIn('"app/internal/k4"', out)
        self.assertIn("k4.Start()", out)

    def test_literals_and_comments_are_untouched(self):
        src = (
            'package proxy\n'
            '// proxy.Start must stay in comments, and a//b is not a comment\n'
            'const msg = "call proxy.Start at https://proxy.example.com"\n'
            'const raw = `proxy.Start raw`\n'
            'const tag = `json:"proxy.Start"`\n'
            'const runeVal = \'"\'\n'
        )
        out = build_release.transform_go_source(src)
        self.assertIn("// proxy.Start must stay in comments, and a//b is not a comment", out)
        self.assertIn('"call proxy.Start at https://proxy.example.com"', out)
        self.assertIn("`proxy.Start raw`", out)
        self.assertIn('`json:"proxy.Start"`', out)
        self.assertIn("const runeVal = '\"'", out)
        self.assertNotIn("k4.Start", out)

    def test_repo_sources_never_produce_k4_gsettings_schema(self):
        offenders = []
        for path in ROOT.rglob("*.go"):
            if ".git" in path.parts or path.name.endswith("_test.go"):
                continue
            transformed = build_release.transform_go_source(path.read_text(encoding="utf-8"))
            if "org.gnome.system.k4" in transformed:
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual([], offenders)


if __name__ == "__main__":
    unittest.main()
