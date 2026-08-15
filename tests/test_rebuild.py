"""Aggregator tests: scanning, digest cross-checks, determinism, README table."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import rebuild  # noqa: E402


def make_node(node_id: str, capability: str) -> dict:
    return {
        "model_version": "0.2",
        "id": node_id,
        "version": "1.0.0",
        "implementation_digest": "sha256:" + "a" * 64,
        "description": f"{node_id} description",
        "inputs": [],
        "outputs": [],
        "parameters": [],
        "runtime": "python",
        "entrypoint": "pkg.ung_nodes:fn",
        "capabilities": [capability],
        "effects": [],
        "permissions": [],
        "determinism": "deterministic",
        "idempotency": "idempotent",
        "preconditions": [],
        "postconditions": [],
        "invariants": [],
        "failure_modes": [],
        "resources": [],
        "verifier": "",
        "source": "pkg/ung_nodes.py",
    }


def write_pack(
    repo_dir: Path,
    pack_id: str,
    nodes: list[dict],
    *,
    admitted: bool | None = True,
    break_capabilities_digest: bool = False,
    break_manifest_closure: bool = False,
) -> None:
    pack = repo_dir / "nodepack"
    pack.mkdir(parents=True)
    registry = {
        "model_version": "0.2",
        "id": f"registry.{pack_id}",
        "version": "1.0.0",
        "nodes": nodes,
        "candidates": [
            {
                "id": f"candidate.{node['id']}.default",
                "node_id": node["id"],
                "node_version": node["version"],
                "implementation_digest": node["implementation_digest"],
                "parameters": {},
                "deployment": "",
            }
            for node in nodes
        ],
    }
    registry_digest = rebuild.sha256_digest(registry)
    node_digests = [rebuild.sha256_digest(node) for node in nodes]
    manifest = {
        "discovery_version": "0.1",
        "id": pack_id,
        "version": "1.0.0",
        "description": "test pack",
        "node_spec_digests": (
            ["sha256:" + "f" * 64] if break_manifest_closure else node_digests
        ),
        "descriptor_digests": [],
        "embedding_record_digests": [],
        "artifacts": [],
        "dependencies": [],
        "source": f"https://github.com/example/{repo_dir.name}",
        "license": "MIT",
        "extensions": {},
    }
    capabilities = {
        "registry_id": registry["id"],
        "registry_digest": (
            "sha256:" + "0" * 64 if break_capabilities_digest else registry_digest
        ),
    }
    (pack / "manifest.json").write_text(rebuild.render_document(manifest))
    (pack / "registry.json").write_text(rebuild.render_document(registry))
    (pack / "registry-capabilities.json").write_text(
        rebuild.render_document(capabilities)
    )
    if admitted is not None:
        admission = {
            "admission_model_version": "0.1",
            "all_admitted": admitted,
            "registry_digest": registry_digest,
            "decision_total": len(nodes) * len(nodes),
            "snapshot_digest": "sha256:" + "b" * 64,
            "nodes": [{"node_id": node["id"], "admitted": admitted} for node in nodes],
        }
        (pack / "admission.json").write_text(rebuild.render_document(admission))


@pytest.fixture
def repos_root(tmp_path: Path) -> Path:
    root = tmp_path / "repos"
    write_pack(
        root / "alpha", "amarel.alpha-node-pack",
        [make_node("amarel.alpha.do-thing", "thing.do"),
         make_node("amarel.alpha.undo-thing", "thing.undo")],
    )
    write_pack(
        root / "beta", "amarel.beta-node-pack",
        [make_node("amarel.beta.do-thing", "thing.do")],
        admitted=None,
    )
    (root / "gamma").mkdir()  # repo without a nodepack is ignored
    return root


@pytest.fixture
def registry_repo(tmp_path: Path) -> Path:
    target = tmp_path / "nodepack-registry"
    target.mkdir()
    shutil.copy(
        Path(__file__).resolve().parents[1] / "README.md", target / "README.md"
    )
    return target


class TestScan:
    def test_scan_collects_valid_packs(self, repos_root):
        packs, problems = rebuild.scan_repos(repos_root)
        assert problems == []
        assert [pack["pack_id"] for pack in packs] == [
            "amarel.alpha-node-pack", "amarel.beta-node-pack",
        ]
        alpha = packs[0]
        assert alpha["node_count"] == 2
        assert alpha["candidate_count"] == 2
        assert alpha["capabilities"] == ["thing.do", "thing.undo"]
        assert alpha["admitted"] is True
        assert alpha["admission"]["admitted_node_count"] == 2

    def test_pack_without_admission_is_unproven(self, repos_root):
        packs, _ = rebuild.scan_repos(repos_root)
        beta = packs[1]
        assert beta["admitted"] is None
        assert beta["admission"] is None

    def test_broken_capabilities_digest_is_reported(self, repos_root):
        write_pack(
            repos_root / "delta", "amarel.delta-node-pack",
            [make_node("amarel.delta.x", "thing.x")],
            break_capabilities_digest=True,
        )
        packs, problems = rebuild.scan_repos(repos_root)
        assert len(packs) == 2  # delta excluded
        assert any("does not identify" in problem for problem in problems)

    def test_broken_manifest_closure_is_reported(self, repos_root):
        write_pack(
            repos_root / "delta", "amarel.delta-node-pack",
            [make_node("amarel.delta.x", "thing.x")],
            break_manifest_closure=True,
        )
        _, problems = rebuild.scan_repos(repos_root)
        assert any("node_spec_digests do not equal" in problem for problem in problems)

    def test_stale_admission_binding_is_reported(self, repos_root):
        admission_path = repos_root / "alpha" / "nodepack" / "admission.json"
        admission = json.loads(admission_path.read_text())
        admission["registry_digest"] = "sha256:" + "9" * 64
        admission_path.write_text(rebuild.render_document(admission))
        packs, problems = rebuild.scan_repos(repos_root)
        assert [pack["pack_id"] for pack in packs] == ["amarel.beta-node-pack"]
        assert any("identifies a different registry digest" in p for p in problems)


class TestDocuments:
    def test_registry_document_shape(self, repos_root):
        packs, _ = rebuild.scan_repos(repos_root)
        document = rebuild.build_registry_document(packs)
        assert document["pack_count"] == 2
        assert document["node_count"] == 3
        assert document["candidate_count"] == 3
        node_ids = [node["node_id"] for node in document["nodes"]]
        assert node_ids == sorted(node_ids)
        assert all("nodes" not in pack for pack in document["packs"])
        assert document["packs"][0]["registry_digest"].startswith("sha256:")

    def test_capabilities_document_groups_across_packs(self, repos_root):
        packs, _ = rebuild.scan_repos(repos_root)
        document = rebuild.build_capabilities_document(packs)
        assert document["capabilities"]["thing.do"] == [
            "amarel.alpha.do-thing", "amarel.beta.do-thing",
        ]
        assert document["capability_count"] == 2

    def test_readme_table_cells(self, repos_root):
        packs, _ = rebuild.scan_repos(repos_root)
        table = rebuild.render_readme_table(packs, [])
        assert "| `amarel.alpha-node-pack` |" in table
        assert "yes (2/2)" in table
        assert "unproven" in table
        assert "`thing.do`" in table

    def test_failed_admission_shows_no(self, tmp_path):
        root = tmp_path / "repos"
        write_pack(
            root / "bad", "amarel.bad-node-pack",
            [make_node("amarel.bad.x", "thing.x")], admitted=False,
        )
        packs, _ = rebuild.scan_repos(root)
        table = rebuild.render_readme_table(packs, [])
        assert "| NO |" in table


class TestRebuild:
    def test_rebuild_writes_everything(self, repos_root, registry_repo):
        summary = rebuild.rebuild(repos_root, registry_repo)
        assert summary["pack_count"] == 2
        assert summary["problems"] == []
        registry = json.loads((registry_repo / "registry.json").read_text())
        assert registry["portfolio_registry_version"] == "0.1"
        capabilities = json.loads((registry_repo / "capabilities.json").read_text())
        assert "thing.do" in capabilities["capabilities"]
        readme = (registry_repo / "README.md").read_text()
        assert rebuild.BEGIN_MARK in readme and rebuild.END_MARK in readme
        assert "amarel.alpha-node-pack" in readme

    def test_rebuild_is_byte_deterministic(self, repos_root, registry_repo):
        rebuild.rebuild(repos_root, registry_repo)
        first = {
            name: (registry_repo / name).read_text()
            for name in ("registry.json", "capabilities.json", "README.md")
        }
        rebuild.rebuild(repos_root, registry_repo)
        second = {
            name: (registry_repo / name).read_text()
            for name in ("registry.json", "capabilities.json", "README.md")
        }
        assert first == second

    def test_rebuild_reports_problems_and_keeps_good_packs(
        self, repos_root, registry_repo
    ):
        write_pack(
            repos_root / "delta", "amarel.delta-node-pack",
            [make_node("amarel.delta.x", "thing.x")],
            break_capabilities_digest=True,
        )
        summary = rebuild.rebuild(repos_root, registry_repo)
        assert summary["pack_count"] == 2
        assert len(summary["problems"]) == 1
        readme = (registry_repo / "README.md").read_text()
        assert "Scan problems" in readme

    def test_missing_markers_raise(self, repos_root, tmp_path):
        target = tmp_path / "bare"
        target.mkdir()
        (target / "README.md").write_text("# no markers\n")
        with pytest.raises(rebuild.PackError, match="REGISTRY markers"):
            rebuild.rebuild(repos_root, target)
