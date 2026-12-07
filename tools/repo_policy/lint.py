"""Executable lint rules enforcing ceramic-project's runtime, manifest, security, and doc contracts."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .policy import POLICY, CeramicRepoPolicy

LFS_POINTER_HEADER = "version https://git-lfs.github.com/spec/v1"
LFS_OID_RE = re.compile(r"^oid sha256:([0-9a-f]{64})$", re.MULTILINE)
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
LATEX_BLOCK_RE = re.compile(r"\$\$.*?\$\$|\\\[.*?\\\]", re.DOTALL)
LATEX_INLINE_RE = re.compile(r"\$(?!\$).*?(?<!\\)\$|\\\(.*?\\\)")
SECRET_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----")),
    ("github-pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    message: str

    def format(self) -> str:
        return f"[{self.rule}] {self.path}: {self.message}"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_lfs_pointer_oid(path: Path) -> str | None:
    try:
        head = path.read_bytes()[:512]
    except OSError:
        return None
    if not head.startswith(LFS_POINTER_HEADER.encode("ascii")):
        return None
    text = head.decode("utf-8", errors="replace")
    match = LFS_OID_RE.search(text)
    return match.group(1) if match else None


def _extract_python_constants(path: Path) -> dict[str, object]:
    tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    constants: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                constants[node.targets[0].id] = ast.literal_eval(node.value)
            except Exception:
                pass
    return constants


def _git_tracked_files(repo_root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-files"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]
    results: list[str] = []
    for item in repo_root.rglob("*"):
        if item.is_file() and ".git" not in item.parts:
            results.append(item.relative_to(repo_root).as_posix())
    return sorted(results)


def check_manifest_integrity(repo_root: Path, policy: CeramicRepoPolicy = POLICY) -> list[Violation]:
    """LINT-01: Verify package-manifest.json pins match runtime files and Git LFS pointers."""
    violations: list[Violation] = []
    manifest_path = repo_root / policy.manifest_relpath
    if not manifest_path.is_file():
        return [Violation("LINT-01", policy.manifest_relpath, "missing package-manifest.json")]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [Violation("LINT-01", policy.manifest_relpath, f"invalid JSON: {exc}")]

    hashes = manifest.get("sha256")
    if not isinstance(hashes, dict) or not hashes:
        return [Violation("LINT-01", policy.manifest_relpath, "manifest missing non-empty 'sha256' object")]

    pkg_root = policy.package_root(repo_root)
    lfs_set = set(policy.lfs_model_relpaths)
    if hashes.get(policy.expected_checkpoint_relpath) != policy.expected_checkpoint_sha256:
        violations.append(
            Violation(
                "LINT-01",
                policy.manifest_relpath,
                f"checkpoint hash mismatch for {policy.expected_checkpoint_relpath}",
            )
        )

    for rel, expected in sorted(hashes.items()):
        target = pkg_root / rel
        full_rel = f"{policy.package_dir}/{rel}"
        if not target.is_file():
            violations.append(Violation("LINT-01", full_rel, "file listed in package-manifest.json is missing"))
            continue
        pointer_oid = _parse_lfs_pointer_oid(target)
        if rel in lfs_set and pointer_oid is not None:
            if pointer_oid != expected:
                violations.append(
                    Violation(
                        "LINT-01",
                        full_rel,
                        f"Git LFS pointer oid {pointer_oid} != manifest {expected}",
                    )
                )
            continue
        actual = _sha256_file(target)
        if actual != expected:
            violations.append(
                Violation("LINT-01", full_rel, f"SHA-256 mismatch: actual {actual} != manifest {expected}")
            )
    return violations


def check_protocol_and_identity_sync(repo_root: Path, policy: CeramicRepoPolicy = POLICY) -> list[Violation]:
    """LINT-02: Verify 57-bit protocol & step114750 constants stay synchronized across code and core docs."""
    violations: list[Violation] = []
    pkg_root = policy.package_root(repo_root)

    codec_path = pkg_root / "decoder_api/codec_business_id_57.py"
    app_path = pkg_root / "decoder_api/app.py"
    serve_path = pkg_root / "serve.py"

    for p in (codec_path, app_path, serve_path):
        if not p.is_file():
            violations.append(Violation("LINT-02", p.relative_to(repo_root).as_posix(), "missing service source file"))
    if violations:
        return violations

    codec_consts = _extract_python_constants(codec_path)
    if codec_consts.get("PAYLOAD_BITS") != policy.expected_payload_bits:
        violations.append(Violation("LINT-02", codec_path.relative_to(repo_root).as_posix(), "PAYLOAD_BITS != 57"))
    if codec_consts.get("BCH_DATA_BITS") != policy.expected_bch_data_bits:
        violations.append(Violation("LINT-02", codec_path.relative_to(repo_root).as_posix(), "BCH_DATA_BITS != 61"))

    app_consts = _extract_python_constants(app_path)
    expected_app = {
        "MODEL_NAME": policy.expected_model_name,
        "EXPECTED_PAYLOAD_BITS": policy.expected_payload_bits,
        "NETWORK_CODEWORD_BITS": policy.expected_network_codeword_bits,
        "EXPECTED_ECC_VERSION": policy.expected_ecc_version,
    }
    for key, expected_val in expected_app.items():
        if app_consts.get(key) != expected_val:
            violations.append(
                Violation(
                    "LINT-02",
                    app_path.relative_to(repo_root).as_posix(),
                    f"{key}={app_consts.get(key)!r} != expected {expected_val!r}",
                )
            )

    serve_text = serve_path.read_text(encoding="utf-8-sig")
    if policy.expected_checkpoint_sha256 not in serve_text:
        violations.append(
            Violation(
                "LINT-02",
                serve_path.relative_to(repo_root).as_posix(),
                "serve.py missing pinned step114750 checkpoint SHA-256",
            )
        )

    for doc_rel in policy.core_docs:
        doc_path = repo_root / doc_rel
        if not doc_path.is_file():
            violations.append(Violation("LINT-02", doc_rel, "missing core document"))
            continue
        text = doc_path.read_text(encoding="utf-8-sig")
        for token_name, token in (
            ("checkpoint SHA-256", policy.expected_checkpoint_sha256),
            ("step", policy.expected_step),
            ("protocol", policy.expected_protocol),
            ("release", policy.expected_release),
        ):
            if token not in text:
                violations.append(Violation("LINT-02", doc_rel, f"core doc missing {token_name} ({token})"))
        if policy.stale_checkpoint_sha256 in text or policy.stale_step_marker in text.lower():
            violations.append(
                Violation("LINT-02", doc_rel, "core doc references superseded step 113100 baseline")
            )
    return violations


def check_stale_urls_and_forbidden_paths(
    repo_root: Path, tracked_files: Iterable[str], policy: CeramicRepoPolicy = POLICY
) -> list[Violation]:
    """LINT-03 & LINT-04: Ban stale GitHub owners, .planning residue, secrets, and forbidden tracked paths."""
    violations: list[Violation] = []
    banned_owner_re = re.compile(
        r"github\.com[:/](?:" + "|".join(re.escape(o) for o in policy.banned_owners) + r")/",
        re.IGNORECASE,
    )
    stale_baseline_re = re.compile(
        r"(?:step[\s_-]*113100|" + re.escape(policy.stale_checkpoint_sha256) + r")",
        re.IGNORECASE,
    )
    forbidden_dirs = set(policy.forbidden_tracked_dirs)
    lfs_allowed = {f"{policy.package_dir}/{rel}" for rel in policy.lfs_model_relpaths}

    for rel in tracked_files:
        parts = rel.split("/")
        if parts[0] in forbidden_dirs:
            violations.append(Violation("LINT-03", rel, f"forbidden tracked directory '{parts[0]}/'"))
            continue

        lower = rel.lower()
        if any(lower.endswith(sfx) for sfx in policy.forbidden_tracked_suffixes):
            violations.append(Violation("LINT-04", rel, "sensitive or runtime artifact suffix tracked in Git"))
            continue

        if lower.endswith((".pt", ".pth", ".ckpt")) and rel not in lfs_allowed:
            violations.append(Violation("LINT-04", rel, "unapproved model binary tracked outside LFS allowlist"))
            continue

        full = repo_root / rel
        if not full.is_file():
            continue
        if full.suffix.lower() in {".md", ".txt", ".py", ".js", ".json", ".yml", ".yaml", ".sh", ".ps1"}:
            text = full.read_text(encoding="utf-8-sig", errors="replace")
            if banned_owner_re.search(text):
                violations.append(Violation("LINT-03", rel, "contains deprecated GitHub owner URL (use HideInToilet)"))
            if not rel.startswith(("tools/repo_policy/", "tests/")):
                if stale_baseline_re.search(text):
                    violations.append(
                        Violation("LINT-03", rel, "references superseded step 113100 baseline; keep only step114750")
                    )
            if not rel.startswith("tests/"):
                for label, pat in SECRET_PATTERNS:
                    if pat.search(text):
                        violations.append(Violation("LINT-04", rel, f"potential secret detected ({label})"))
    return violations


def check_python_syntax(repo_root: Path, tracked_files: Iterable[str]) -> list[Violation]:
    """LINT-05: Ensure every Python source file parses cleanly."""
    violations: list[Violation] = []
    for rel in tracked_files:
        if not rel.endswith(".py"):
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        try:
            ast.parse(full.read_text(encoding="utf-8-sig"), filename=rel)
        except SyntaxError as exc:
            violations.append(Violation("LINT-05", rel, f"Python syntax error at line {exc.lineno}: {exc.msg}"))
    return violations


def check_markdown_links(repo_root: Path, tracked_files: Iterable[str]) -> list[Violation]:
    """LINT-06: Verify relative markdown links resolve to existing files or directories."""
    violations: list[Violation] = []
    for rel in tracked_files:
        if not rel.lower().endswith(".md"):
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        text = full.read_text(encoding="utf-8-sig", errors="replace")
        cleaned = CODE_FENCE_RE.sub("", text)
        cleaned = INLINE_CODE_RE.sub("", cleaned)
        cleaned = LATEX_BLOCK_RE.sub("", cleaned)
        cleaned = LATEX_INLINE_RE.sub("", cleaned)
        for match in MD_LINK_RE.finditer(cleaned):
            raw_target = match.group(1).strip().strip("<>")
            if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:", "file://")):
                continue
            target_no_anchor = raw_target.split("#", 1)[0].split("?", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (full.parent / target_no_anchor).resolve()
            if not resolved.exists():
                violations.append(Violation("LINT-06", rel, f"broken relative link '{raw_target}'"))
    return violations


def check_agents_md(repo_root: Path, strict_docs: bool, policy: CeramicRepoPolicy = POLICY) -> list[Violation]:
    """LINT-07: Keep root AGENTS.md present and concise."""
    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        return [Violation("LINT-07", "AGENTS.md", "missing minimal root AGENTS.md")]
    size = agents_path.stat().st_size
    if strict_docs and size > policy.max_agents_md_bytes:
        return [
            Violation(
                "LINT-07",
                "AGENTS.md",
                f"AGENTS.md is {size} bytes (cap {policy.max_agents_md_bytes} bytes); move rules into lints/tests",
            )
        ]
    return []


def run_all_checks(
    repo_root: Path,
    *,
    strict_docs: bool = False,
    policy: CeramicRepoPolicy = POLICY,
) -> list[Violation]:
    tracked = _git_tracked_files(repo_root)
    violations: list[Violation] = []
    violations.extend(check_manifest_integrity(repo_root, policy))
    violations.extend(check_protocol_and_identity_sync(repo_root, policy))
    violations.extend(check_stale_urls_and_forbidden_paths(repo_root, tracked, policy))
    violations.extend(check_python_syntax(repo_root, tracked))
    violations.extend(check_markdown_links(repo_root, tracked))
    violations.extend(check_agents_md(repo_root, strict_docs, policy))
    return violations
