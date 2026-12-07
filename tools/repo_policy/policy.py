"""Typed single-source policy invariants for ceramic-project."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CeramicRepoPolicy:
    repo_owner: str = "HideInToilet"
    repo_name: str = "ceramic-project"
    banned_owners: tuple[str, ...] = ("lylei5", "liylei666-hub")
    package_dir: str = "deployment_artifacts/wechat_cloudrun"
    manifest_relpath: str = "deployment_artifacts/wechat_cloudrun/package-manifest.json"
    expected_api_version: str = "2.3.0"
    expected_release: str = "robustness-20261016"
    expected_step: str = "114750"
    expected_model_name: str = "trustmark-q-57bit-robust-step114750-locator5-perspective-rotation"
    expected_protocol: str = "57bit-crc4-bch5"
    expected_payload_bits: int = 57
    expected_bch_data_bits: int = 61
    expected_crc_bits: int = 4
    expected_network_codeword_bits: int = 100
    expected_ecc_version: int = 1
    expected_checkpoint_relpath: str = "weights/checkpoint-step114750.pt"
    expected_checkpoint_sha256: str = "6dd2b1e14f79f0ce3c02c1eafb48e1da8bfe2cfcd664564ecd39c69678275674"
    stale_checkpoint_sha256: str = "834d33d4666921f1ae6416d5c3a9d08a7ac60dc9dc21f4ce907caa5923e1d6ef"
    stale_step_marker: str = "step 113100"
    lfs_model_relpaths: tuple[str, ...] = (
        "weights/checkpoint-step114750.pt",
        "src/trustmark/models/encoder_Q.ckpt",
        "src/trustmark/models/decoder_Q.ckpt",
    )
    core_docs: tuple[str, ...] = (
        "README.md",
        "57BIT_RETAINED_STATE.md",
        "NEW_CHAT_HANDOFF.md",
        "deployment_artifacts/README.md",
    )
    max_agents_md_bytes: int = 1500
    forbidden_tracked_dirs: tuple[str, ...] = (
        ".planning",
        "cloudfunctions",
        "comparison_exports",
        ".playwright-cli",
        "credentials",
        "secrets",
        "output",
        "outputs",
        "tmp",
    )
    forbidden_tracked_suffixes: tuple[str, ...] = (
        ".env",
        ".pem",
        ".key",
        ".ppk",
        ".p12",
        ".jks",
        ".secret",
        ".log",
    )

    def package_root(self, repo_root: Path) -> Path:
        return repo_root / self.package_dir


POLICY = CeramicRepoPolicy()
