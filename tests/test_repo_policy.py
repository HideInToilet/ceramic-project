"""Unit tests for ceramic-project repo policy, 57-bit codec invariants, and Antigravity Stop hook."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.repo_policy.lint import (  # noqa: E402
    check_agents_md,
    check_markdown_links,
    check_stale_urls_and_forbidden_paths,
    run_all_checks,
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CODEC = _load_module(
    "codec_business_id_57",
    REPO_ROOT / "deployment_artifacts/wechat_cloudrun/decoder_api/codec_business_id_57.py",
)
STOP_HOOK = _load_module(
    "ceramic_verify_on_stop",
    REPO_ROOT / ".agents/hooks/verify_on_stop.py",
)


class RepoPolicyTests(unittest.TestCase):
    def test_repo_passes_strict_policy_checks(self) -> None:
        violations = run_all_checks(REPO_ROOT, strict_docs=True)
        self.assertEqual(violations, [], "\n".join(v.format() for v in violations))

    def test_detects_stale_owner_and_legacy_baselines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale_owner = "lylei" + "5"
            stale_step = "step" + "113100"
            (root / "README.md").write_text(
                f"https://github.com/{stale_owner}/ceramic-project.git {stale_step}\n",
                encoding="utf-8",
            )
            (root / ".planning").mkdir()
            (root / ".planning/STATE.md").write_text("stale\n", encoding="utf-8")
            (root / "cloudfunctions").mkdir()
            (root / "cloudfunctions/index.js").write_text("legacy\n", encoding="utf-8")
            (root / "comparison_exports").mkdir()
            (root / "comparison_exports/README.md").write_text("legacy\n", encoding="utf-8")
            violations = check_stale_urls_and_forbidden_paths(
                root,
                ["README.md", ".planning/STATE.md", "cloudfunctions/index.js", "comparison_exports/README.md"],
            )
            rules = {v.rule for v in violations}
            self.assertEqual(rules, {"LINT-03"})
            self.assertEqual(len(violations), 5)

    def test_detects_broken_markdown_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("See [missing](does_not_exist.md).\n", encoding="utf-8")
            violations = check_markdown_links(root, ["README.md"])
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rule, "LINT-06")

    def test_enforces_agents_md_size_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AGENTS.md").write_text("x" * 2000, encoding="utf-8")
            violations = check_agents_md(root, strict_docs=True)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].rule, "LINT-07")


class Codec57BitTests(unittest.TestCase):
    def test_roundtrip_preserves_leading_zeros(self) -> None:
        payload, bch_data = CODEC.encode_fields("00001", "260101", "000007")
        self.assertEqual(len(payload), 57)
        self.assertEqual(len(bch_data), 61)
        recovered = CODEC.parse_bch5_data(bch_data)
        self.assertEqual(recovered.enterprise, "00001")
        self.assertEqual(recovered.date, "260101")
        self.assertEqual(recovered.serial, "000007")
        self.assertEqual(recovered.decimal, "00001260101000007")

    def test_single_bit_flip_rejected_by_crc4(self) -> None:
        _, bch_data = CODEC.encode_fields("12345", "261016", "000042")
        flipped = ("1" if bch_data[0] == "0" else "0") + bch_data[1:]
        with self.assertRaises(ValueError):
            CODEC.parse_bch5_data(flipped)

    def test_invalid_date_rejected(self) -> None:
        with self.assertRaises(ValueError):
            CODEC.pack_identifier("00001", "260230", "000001")


class StopHookTests(unittest.TestCase):
    def test_non_no_tool_call_stops_immediately(self) -> None:
        res = STOP_HOOK.evaluate_stop_hook({"terminationReason": "USER_CANCELLED"}, repo_root=REPO_ROOT)
        self.assertEqual(res, {"decision": "stop"})

    def test_continuation_cap_prevents_infinite_loop(self) -> None:
        res = STOP_HOOK.evaluate_stop_hook(
            {"terminationReason": "NO_TOOL_CALL", "continuationActive": True, "executionNum": 2},
            repo_root=REPO_ROOT,
        )
        self.assertEqual(res, {"decision": "stop"})

    def test_hooks_json_is_valid(self) -> None:
        cfg = json.loads((REPO_ROOT / ".agents/hooks.json").read_text(encoding="utf-8"))
        self.assertIn("ceramic-project-stop-verify", cfg)
        self.assertIn("Stop", cfg["ceramic-project-stop-verify"])


if __name__ == "__main__":
    unittest.main()
