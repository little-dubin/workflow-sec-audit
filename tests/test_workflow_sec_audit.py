import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import workflow_sec_audit as wsa


class TestWorkflowSecAudit(unittest.TestCase):
    def test_clean_pinned_workflow_passes(self) -> None:
        clean_yaml = """name: Secure CI
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: third-party/scan-action@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
        env:
          API_TOKEN: ${{ secrets.SCAN_TOKEN }}
"""
        findings = wsa.audit_workflow_text(clean_yaml, ".github/workflows/ci.yml")
        self.assertEqual(findings, [])

    def test_detects_unpinned_third_party_action(self) -> None:
        yaml_text = """name: Deploy
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: acme-corp/deploy-action@v2
"""
        findings = wsa.audit_workflow_text(yaml_text, "deploy.yml")
        rules = [f.rule for f in findings]
        self.assertIn("unpinned-third-party-action", rules)

    def test_detects_write_all_permissions_and_pr_target(self) -> None:
        yaml_text = """name: PR Target Triage
on:
  pull_request_target:
permissions: write-all
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
"""
        findings = wsa.audit_workflow_text(yaml_text, "triage.yml")
        rules = {f.rule for f in findings}
        self.assertIn("pull-request-target-trigger", rules)
        self.assertIn("excessive-permissions", rules)
        self.assertIn("dangerous-pr-target-checkout", rules)
        self.assertIn("untrusted-expression-injection", rules)

    def test_detects_hardcoded_github_token(self) -> None:
        fake_pat = "ghp_" + ("A1b2C3d4E5f6" * 3)
        yaml_text = f"""name: Release
on: [push]
jobs:
  publish:
    runs-on: ubuntu-latest
    env:
      GH_TOKEN: "{fake_pat}"
    steps:
      - run: echo "publishing"
"""
        findings = wsa.audit_workflow_text(yaml_text, "release.yml")
        self.assertTrue(any(f.rule == "hardcoded-secret" for f in findings))

    def test_cli_scans_repo_workflows_with_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "on: [push]\npermissions: write-all\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: vendor/tool@main\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = wsa.main(["--repo", tmp, "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["scanned_files"], 1)
            self.assertGreaterEqual(payload["high_count"], 2)


if __name__ == "__main__":
    unittest.main()
