import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pulsecheck.cli import analyze_file, main, score  # noqa: E402


def rules_for(sample):
    findings = analyze_file(ROOT / "samples" / sample, sample)
    return findings, {f.rule for f in findings}


class TestSamples(unittest.TestCase):
    def test_bad_robot_fires_core_rules(self):
        findings, rules = rules_for("bad_robot.c")
        for expected in ("QNX001", "QNX002", "QNX003", "QNX004",
                         "QNX005", "QNX006", "QNX008", "QNX009"):
            self.assertIn(expected, rules, f"{expected} missing: {rules}")
        self.assertLess(score(findings), 50)

    def test_good_robot_is_clean(self):
        findings, rules = rules_for("good_robot.c")
        self.assertEqual(findings, [], f"unexpected findings: {findings}")
        self.assertEqual(score(findings), 100)

    def test_comments_and_strings_do_not_fire(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.c"
            p.write_text(
                "/* malloc(1); printf(\"x\"); */\n"
                "const char *s = \"while(1) { malloc(2); }\";\n"
                "int main(void) { return 0; }\n")
            self.assertEqual(analyze_file(p, "x.c"), [])

    def test_interrupt_lock_imbalance(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.c"
            p.write_text(
                "void f(void) {\n"
                "    InterruptLock(&spin);\n"
                "    if (x) return;\n"
                "}\n")
            rules = {f.rule for f in analyze_file(p, "x.c")}
            self.assertIn("QNX007", rules)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "pulsecheck", *args],
            cwd=ROOT, capture_output=True, text=True)

    def test_json_output_and_fail_on(self):
        r = self.run_cli("scan", "samples/bad_robot.c", "--format", "json",
                         "--fail-on", "high")
        self.assertEqual(r.returncode, 1)
        data = json.loads(r.stdout)
        self.assertGreater(len(data["findings"]), 0)
        self.assertLess(data["score"], 100)

    def test_good_passes_ci_gate(self):
        r = self.run_cli("scan", "samples/good_robot.c", "--fail-on", "low")
        self.assertEqual(r.returncode, 0)
        self.assertIn("100/100", r.stdout)

    def test_html_report(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.html"
            rc = main(["scan", str(ROOT / "samples"), "--format", "html",
                       "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertIn("PulseCheck", out.read_text())

    def test_missing_path(self):
        self.assertEqual(main(["scan", "/nonexistent-xyz"]), 2)


if __name__ == "__main__":
    unittest.main()
