import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/require-merged-refs.yml"

# Replace only the remote GitHub API; execute the workflow's real shell. The fake answers
# from a state file keyed by "<owner/name>:<ref>" and "<owner/name>:<sha>".
FAKE_GH = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
state = json.loads(Path(os.environ["FAKE_STATE"]).read_text())
args = sys.argv[2:]
parts = next(a for a in args if a.startswith("repos/")).split("/")
repository = parts[1] + "/" + parts[2]
if len(parts) == 3:
    result = {"default_branch": state[repository]["default_branch"]}
elif parts[3] == "commits":
    result = {"sha": state[repository]["refs"][parts[4]]}
else:
    head = parts[4].split("...")[1]
    result = {"status": state[repository]["compare"][head]}
print(result[args[args.index("--jq") + 1].lstrip(".")])
'''


class RequireMergedRefsTests(unittest.TestCase):
    def run_workflow(self, refs, *, enforce="true", ahead="ahead"):
        state = {
            "kernel/hypeman": {
                "default_branch": "main",
                "refs": {"main": "123abc", "fix-branch": "456def"},
                "compare": {"123abc": "identical", "456def": ahead},
            },
            "kernel/kernel": {
                "default_branch": "main",
                "refs": {"v1.2.3": "789aaa"},
                "compare": {"789aaa": "behind"},
            },
        }
        script = yaml.safe_load(WORKFLOW.read_text())["jobs"]["check"]["steps"][0]["run"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gh").write_text(FAKE_GH)
            (root / "gh").chmod(0o755)
            (root / "state.json").write_text(json.dumps(state))
            env = {
                **os.environ, "PATH": f"{root}:{os.environ['PATH']}", "FAKE_STATE": str(root / "state.json"),
                "REFS": json.dumps(refs), "ENFORCE": enforce, "GH_TOKEN": "token",
            }
            return subprocess.run(["bash", "-c", script], env=env, cwd=root, capture_output=True, text=True)

    def test_passes_when_every_ref_is_on_the_default_branch(self):
        result = self.run_workflow([
            {"repository": "kernel/hypeman", "ref": "main"},
            {"repository": "kernel/kernel", "ref": "v1.2.3"},
            {"repository": "kernel/kernel", "ref": ""},
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("kernel/kernel: v1.2.3 is on main (789aaa)", result.stdout)
        self.assertIn("no ref given", result.stdout)

    def test_fails_when_a_ref_is_not_on_the_default_branch(self):
        result = self.run_workflow([
            {"repository": "kernel/hypeman", "ref": "main"},
            {"repository": "kernel/hypeman", "ref": "fix-branch"},
        ])
        self.assertEqual(result.returncode, 1)
        self.assertIn("kernel/hypeman: fix-branch (456def) is not on main (compare says ahead)", result.stdout)
        self.assertIn("::error::", result.stdout)

    def test_not_enforced_only_reports(self):
        result = self.run_workflow([{"repository": "kernel/hypeman", "ref": "fix-branch"}], enforce="false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("is not on main", result.stdout)


if __name__ == "__main__":
    unittest.main()
