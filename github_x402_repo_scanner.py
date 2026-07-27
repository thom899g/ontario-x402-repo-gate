"""Evidence-only pre-launch scanner for public GitHub x402 repositories.

The scanner reads a bounded set of public repository files through GitHub's
API. It returns file paths and derived checks, never repository contents. Files
with sensitive-looking names are listed but deliberately not downloaded.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

SCHEMA = "ontario.github_x402_repo_scan.v1"
GITHUB_API = "https://api.github.com"
OFFICIAL_X402_SOURCE = "https://github.com/x402-foundation/x402"
MAX_TREE_ENTRIES = 25000
MAX_FILES = 56
MAX_FILE_BYTES = 120_000
MAX_TOTAL_BYTES = 1_200_000
CACHE_TTL_SECONDS = 300

_REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_CODE_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".py", ".go", ".rs", ".java", ".rb", ".php")
_TEST_MARKERS = ("/test/", "/tests/", "_test.", ".test.", ".spec.", "/__tests__/")
_MANIFEST_NAMES = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "cargo.toml",
    "pom.xml",
    "build.gradle",
    "composer.json",
    "gemfile",
}
_DOC_SUFFIXES = (".md", ".mdx", ".rst", ".txt")
_SENSITIVE_SAFE_MARKERS = ("example", "sample", "template", "fixture", "fake", "dummy")
_SENSITIVE_EXACT = {
    ".env",
    "credentials.json",
    "service-account.json",
    "service_account.json",
    "id_rsa",
    "id_ed25519",
}
_LOCAL_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "__pycache__",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "coverage",
    ".next",
}


def _utcnow_iso_z() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ScannerError(Exception):
    """Public error safe to return from the scanner API."""

    def __init__(self, message: str, *, code: str, status_code: int) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


class GitHubClientProtocol(Protocol):
    def get_repository(self, owner: str, repo: str) -> dict[str, Any]: ...

    def get_tree(self, owner: str, repo: str, ref: str) -> dict[str, Any]: ...

    def get_file(self, owner: str, repo: str, ref: str, path: str) -> str: ...


class GitHubClient:
    """Small GitHub API client restricted to constructed api.github.com URLs."""

    def __init__(self, *, timeout_seconds: int = 8) -> None:
        self.timeout_seconds = timeout_seconds
        self.token = str(os.getenv("GITHUB_API_TOKEN") or "").strip()

    def _get_json(self, path: str) -> dict[str, Any]:
        url = f"{GITHUB_API}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "OntarioX402RepoScanner/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(url, headers=headers, method="GET")
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                payload = response.read(8_000_000)
        except HTTPError as exc:
            if exc.code == 404:
                raise ScannerError(
                    "Public GitHub repository was not found.",
                    code="repository_not_found",
                    status_code=404,
                ) from None
            if exc.code in {403, 429}:
                raise ScannerError(
                    "GitHub scan capacity is temporarily exhausted. Try again after the API limit resets.",
                    code="github_rate_limited",
                    status_code=429,
                ) from None
            raise ScannerError(
                "GitHub could not provide repository evidence for this scan.",
                code="github_api_error",
                status_code=502,
            ) from None
        except (URLError, TimeoutError):
            raise ScannerError(
                "GitHub did not respond before the scan timeout.",
                code="github_unavailable",
                status_code=502,
            ) from None

        try:
            import json

            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ScannerError(
                "GitHub returned an unreadable repository response.",
                code="github_invalid_response",
                status_code=502,
            ) from None
        if not isinstance(decoded, dict):
            raise ScannerError(
                "GitHub returned an unexpected repository response.",
                code="github_invalid_response",
                status_code=502,
            )
        return decoded

    def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        return self._get_json(f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}")

    def get_tree(self, owner: str, repo: str, ref: str) -> dict[str, Any]:
        return self._get_json(
            f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/git/trees/"
            f"{quote(ref, safe='')}?recursive=1"
        )

    def get_file(self, owner: str, repo: str, ref: str, path: str) -> str:
        """Read a known public tree path from GitHub's fixed raw-content host."""
        url = (
            "https://raw.githubusercontent.com/"
            f"{quote(owner, safe='')}/{quote(repo, safe='')}/{quote(ref, safe='')}/"
            f"{quote(path, safe='/')}"
        )
        request = Request(url, headers={"User-Agent": "OntarioX402RepoScanner/1.0"}, method="GET")
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                raw = response.read(MAX_FILE_BYTES + 1)
        except HTTPError as exc:
            if exc.code == 404:
                return ""
            raise ScannerError(
                "GitHub could not provide a selected repository file.",
                code="github_api_error",
                status_code=502,
            ) from None
        except (URLError, TimeoutError):
            raise ScannerError(
                "GitHub did not respond before the scan timeout.",
                code="github_unavailable",
                status_code=502,
            ) from None
        if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
            return ""
        return raw.decode("utf-8", errors="replace")


class LocalRepositoryClient:
    """Filesystem adapter used by the portable CLI and GitHub Action."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._tree: list[dict[str, Any]] | None = None

    def _build_tree(self) -> list[dict[str, Any]]:
        if self._tree is not None:
            return self._tree
        entries = []
        for current_root, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in _LOCAL_EXCLUDED_DIRS
                and not (Path(current_root) / name).is_symlink()
            )
            for filename in sorted(filenames):
                candidate = Path(current_root) / filename
                if candidate.is_symlink() or not candidate.is_file():
                    continue
                try:
                    relative = candidate.relative_to(self.root).as_posix()
                    stat = candidate.stat()
                except (OSError, ValueError):
                    continue
                entries.append(
                    {
                        "path": relative,
                        "type": "blob",
                        "sha": hashlib.sha256(
                            f"{relative}|{stat.st_size}|{stat.st_mtime_ns}".encode("utf-8")
                        ).hexdigest(),
                        "size": stat.st_size,
                    }
                )
                if len(entries) >= MAX_TREE_ENTRIES:
                    self._tree = entries
                    return entries
        self._tree = entries
        return entries

    def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        github_name = str(os.getenv("GITHUB_REPOSITORY") or "").strip()
        full_name = github_name if "/" in github_name else f"local/{self.root.name}"
        github_url = f"https://github.com/{full_name}" if not full_name.startswith("local/") else ""
        return {
            "full_name": full_name,
            "html_url": github_url,
            "default_branch": str(os.getenv("GITHUB_REF_NAME") or "working-tree"),
            "private": False,
            "archived": False,
            "fork": False,
            "pushed_at": None,
            "source": "local_worktree",
        }

    def get_tree(self, owner: str, repo: str, ref: str) -> dict[str, Any]:
        entries = self._build_tree()
        digest = hashlib.sha256(
            "\n".join(str(entry["sha"]) for entry in entries).encode("utf-8")
        ).hexdigest()
        return {
            "sha": digest,
            "tree": entries,
            "truncated": len(entries) >= MAX_TREE_ENTRIES,
        }

    def get_file(self, owner: str, repo: str, ref: str, path: str) -> str:
        candidate = (self.root / path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            return ""
        if candidate.is_symlink() or not candidate.is_file():
            return ""
        try:
            raw = candidate.read_bytes()
        except OSError:
            return ""
        if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
            return ""
        return raw.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class RepositoryRef:
    owner: str
    repo: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.full_name}"


_cache_lock = threading.Lock()
_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def parse_repository_url(value: Any) -> RepositoryRef:
    raw = str(value or "").strip()
    if raw and "://" not in raw:
        raw = f"https://{raw}"
    try:
        parsed = urlparse(raw)
    except ValueError:
        parsed = urlparse("")
    host = (parsed.hostname or "").lower()
    parts = [part for part in parsed.path.split("/") if part]
    if (
        parsed.scheme != "https"
        or host not in {"github.com", "www.github.com"}
        or len(parts) != 2
        or parsed.query
        or parsed.fragment
    ):
        raise ScannerError(
            "repository_url must be a public GitHub repository URL such as https://github.com/owner/repo",
            code="invalid_repository_url",
            status_code=400,
        )
    owner = parts[0]
    repo = parts[1][:-4] if parts[1].lower().endswith(".git") else parts[1]
    if (
        not _REPO_PART.fullmatch(owner)
        or not _REPO_PART.fullmatch(repo)
        or owner in {".", ".."}
        or repo in {".", ".."}
    ):
        raise ScannerError(
            "repository_url contains an invalid GitHub owner or repository name",
            code="invalid_repository_url",
            status_code=400,
        )
    return RepositoryRef(owner=owner, repo=repo)


def _is_sensitive_path(path: str) -> bool:
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if any(marker in name for marker in _SENSITIVE_SAFE_MARKERS):
        return False
    if name in _SENSITIVE_EXACT:
        return True
    if name.startswith(".env."):
        return True
    if name.endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    if "firebase-adminsdk" in name or "service-account" in name or "service_account" in name:
        return True
    if name.startswith(("secrets.", "secret.", "deploy-token.", "access-token.")):
        return True
    return False


def _candidate_priority(path: str) -> tuple[int, str]:
    lower = f"/{path.lower()}"
    name = lower.rsplit("/", 1)[-1]
    if "/.well-known/" in lower or "openapi" in name or "swagger" in name:
        return (0, lower)
    if name in _MANIFEST_NAMES:
        return (1, lower)
    if "/.github/workflows/" in lower and name.endswith((".yml", ".yaml")):
        return (2, lower)
    if any(marker in lower for marker in _TEST_MARKERS):
        return (3, lower)
    if "x402" in lower or any(marker in lower for marker in ("payment", "facilitator", "paywall")):
        return (4, lower)
    if name.startswith("readme") or (lower.endswith(_DOC_SUFFIXES) and "/docs/" in lower):
        return (5, lower)
    if lower.endswith(_CODE_SUFFIXES) and lower.count("/") <= 3:
        return (6, lower)
    return (99, lower)


def _select_candidates(entries: list[dict[str, Any]], sensitive: set[str]) -> list[dict[str, Any]]:
    groups: dict[int, list[dict[str, Any]]] = {priority: [] for priority in range(7)}
    for entry in entries:
        path = str(entry.get("path") or "")
        size = int(entry.get("size") or 0)
        priority, _ = _candidate_priority(path)
        if (
            entry.get("type") == "blob"
            and path
            and path not in sensitive
            and priority < 99
            and 0 <= size <= MAX_FILE_BYTES
            and str(entry.get("sha") or "")
        ):
            groups[priority].append(entry)
    quotas = {0: 8, 1: 8, 2: 8, 3: 12, 4: 12, 5: 6, 6: 4}
    selected = []
    overflow = []
    for priority in range(7):
        group = sorted(groups[priority], key=lambda item: str(item.get("path") or "").lower())
        selected.extend(group[: quotas[priority]])
        overflow.extend(group[quotas[priority] :])
    if len(selected) < MAX_FILES:
        overflow.sort(key=lambda item: _candidate_priority(str(item.get("path") or "")))
        selected.extend(overflow[: MAX_FILES - len(selected)])
    return selected[:MAX_FILES]


def _matching_paths(files: dict[str, str], predicate: Any) -> list[str]:
    return sorted(path for path, text in files.items() if predicate(path.lower(), text.lower()))[:8]


def _check(
    check_id: str,
    name: str,
    status: str,
    points: int,
    max_points: int,
    evidence_paths: list[str],
    observed: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "name": name,
        "status": status,
        "points": points,
        "max_points": max_points,
        "evidence_paths": evidence_paths[:5],
        "observed": observed,
        "remediation": remediation,
    }


def _evaluate(paths: list[str], files: dict[str, str], sensitive_paths: list[str]) -> list[dict[str, Any]]:
    lower_paths = [path.lower() for path in paths]
    manifest_evidence = _matching_paths(
        files,
        lambda path, text: path.rsplit("/", 1)[-1] in _MANIFEST_NAMES
        and bool(re.search(r"(?:@x402/|\bx402(?:\[|==|>=|~=|\s|\"|')|github\.com/(?:coinbase|x402-foundation)/x402)", text)),
    )
    implementation_evidence = _matching_paths(
        files,
        lambda path, text: path.endswith(_CODE_SUFFIXES)
        and any(
            marker in text
            for marker in (
                "paymentmiddleware",
                "x402resourceserver",
                "x402httpresourceserver",
                "httpfacilitatorclient",
                "payment-required",
                "payment_requirements",
                "x402version",
            )
        ),
    )
    if manifest_evidence and implementation_evidence:
        implementation = _check(
            "x402_implementation",
            "x402 dependency and server implementation",
            "pass",
            20,
            20,
            sorted(set(manifest_evidence + implementation_evidence)),
            "Found both an x402 dependency declaration and server-side implementation markers.",
            "Keep the SDK version pinned or bounded and review official migration notes before release.",
        )
    elif manifest_evidence or implementation_evidence:
        implementation = _check(
            "x402_implementation",
            "x402 dependency and server implementation",
            "warn",
            10,
            20,
            sorted(set(manifest_evidence + implementation_evidence)),
            "Found partial x402 implementation evidence, but not both dependency and server markers.",
            "Declare the x402 SDK explicitly and show the protected server route that emits the payment challenge.",
        )
    else:
        implementation = _check(
            "x402_implementation",
            "x402 dependency and server implementation",
            "fail",
            0,
            20,
            [],
            "No bounded x402 dependency or server implementation evidence was found.",
            "Add an official x402 SDK dependency and protect at least one server route before launch.",
        )

    test_evidence = _matching_paths(
        files,
        lambda path, text: any(marker in f"/{path}" for marker in _TEST_MARKERS)
        and "402" in text
        and any(marker in text for marker in ("payment-required", "x402version", "accepts", "paymentrequirements")),
    )
    any_tests = sorted(path for path in paths if any(marker in f"/{path.lower()}" for marker in _TEST_MARKERS))[:8]
    if test_evidence:
        tests = _check(
            "payment_challenge_tests",
            "HTTP 402 challenge tests",
            "pass",
            20,
            20,
            test_evidence,
            "Found tests that assert HTTP 402 and structured payment challenge evidence.",
            "Also test malformed payment, wrong network or asset, failed settlement, and paid-but-denied behavior.",
        )
    elif any_tests:
        tests = _check(
            "payment_challenge_tests",
            "HTTP 402 challenge tests",
            "warn",
            6,
            20,
            any_tests,
            "Tests exist, but the bounded scan did not find an explicit x402 challenge assertion.",
            "Add a test that calls the protected route unpaid and asserts 402 plus PAYMENT-REQUIRED/x402Version/accepts metadata.",
        )
    else:
        tests = _check(
            "payment_challenge_tests",
            "HTTP 402 challenge tests",
            "fail",
            0,
            20,
            [],
            "No payment challenge test evidence was found.",
            "Add an integration test for the unpaid 402 response and a negative test that fails closed on invalid payment.",
        )

    config_evidence = _matching_paths(
        files,
        lambda path, text: any(marker in text for marker in ("price", "amount", "maxamountrequired", "price_usdc"))
        and any(marker in text for marker in ("eip155:", "base", "solana", "stellar", "network"))
        and any(marker in text for marker in ("payto", "pay_to", "asset", "usdc")),
    )
    if config_evidence:
        config = _check(
            "payment_configuration",
            "Price, network, asset, and recipient configuration",
            "pass",
            15,
            15,
            config_evidence,
            "Found payment configuration evidence covering amount, network, and asset or recipient fields.",
            "Keep production values environment-specific and test that challenge metadata matches the intended network and asset.",
        )
    else:
        partial_config = _matching_paths(
            files,
            lambda path, text: any(marker in text for marker in ("price", "amount", "network", "payto", "usdc")),
        )
        config = _check(
            "payment_configuration",
            "Price, network, asset, and recipient configuration",
            "warn" if partial_config else "fail",
            6 if partial_config else 0,
            15,
            partial_config,
            "Only partial payment configuration evidence was found." if partial_config else "No explicit payment configuration evidence was found.",
            "Document and validate the amount, CAIP-2 network, asset, payTo recipient, and timeout used in the 402 challenge.",
        )

    docs_evidence = _matching_paths(
        files,
        lambda path, text: path.endswith(_DOC_SUFFIXES)
        and "402" in text
        and any(marker in text for marker in ("price", "amount", "usdc"))
        and any(marker in text for marker in ("network", "base", "eip155:")),
    )
    if docs_evidence:
        docs = _check(
            "buyer_documentation",
            "Buyer-facing endpoint documentation",
            "pass",
            10,
            10,
            docs_evidence,
            "Found documentation that explains payment behavior, price or amount, and network context.",
            "Keep endpoint method, response shape, retry behavior, and settlement failure behavior current.",
        )
    else:
        docs = _check(
            "buyer_documentation",
            "Buyer-facing endpoint documentation",
            "fail",
            0,
            10,
            [],
            "No complete buyer-facing x402 payment explanation was found.",
            "Add a README example with method, endpoint, unpaid 402 response, price, network, asset, paid retry, and error behavior.",
        )

    discovery_paths = sorted(
        path
        for path in paths
        if (
            path.lower() in {"llms.txt", ".well-known/x402.json", ".well-known/mcp.json", ".well-known/agents.json"}
            or "openapi" in path.lower()
            or "swagger" in path.lower()
        )
    )[:8]
    if len(discovery_paths) >= 2:
        discovery = _check(
            "discovery_metadata",
            "Discovery and API metadata",
            "pass",
            10,
            10,
            discovery_paths,
            "Found multiple machine-readable API or agent discovery surfaces.",
            "Keep these files aligned with the deployed route; registry acceptance is a separate external step.",
        )
    elif discovery_paths:
        discovery = _check(
            "discovery_metadata",
            "Discovery and API metadata",
            "warn",
            5,
            10,
            discovery_paths,
            "Found one machine-readable API or agent discovery surface.",
            "Add OpenAPI plus the discovery metadata required by the specific agent or MCP registry you target.",
        )
    else:
        discovery = _check(
            "discovery_metadata",
            "Discovery and API metadata",
            "fail",
            0,
            10,
            [],
            "No OpenAPI or agent discovery metadata was found.",
            "Publish OpenAPI and the registry-specific machine metadata agents need to understand endpoint purpose, inputs, price, and network.",
        )

    workflow_paths = sorted(
        path for path in paths if path.lower().startswith(".github/workflows/") and path.lower().endswith((".yml", ".yaml"))
    )[:8]
    gated_workflows = _matching_paths(
        files,
        lambda path, text: path.startswith(".github/workflows/")
        and path.endswith((".yml", ".yaml"))
        and any(marker in text for marker in ("x402", "payment-required", "pytest", "npm test", "go test", "pnpm test")),
    )
    if gated_workflows:
        ci = _check(
            "ci_release_gate",
            "CI release gate",
            "pass",
            10,
            10,
            gated_workflows,
            "Found a CI workflow with x402 or executable test-gate evidence.",
            "Make the challenge test required on the protected release branch and rerun live readiness after deployment.",
        )
    elif workflow_paths:
        ci = _check(
            "ci_release_gate",
            "CI release gate",
            "warn",
            5,
            10,
            workflow_paths,
            "CI exists, but this scan did not find an explicit x402 or test release gate.",
            "Run the x402 challenge test in CI and block release when it fails.",
        )
    else:
        ci = _check(
            "ci_release_gate",
            "CI release gate",
            "fail",
            0,
            10,
            [],
            "No GitHub Actions workflow was found.",
            "Add a pull-request workflow that executes x402 challenge tests before release.",
        )

    if sensitive_paths:
        hygiene = _check(
            "credential_hygiene",
            "Credential filename hygiene",
            "fail",
            0,
            15,
            sensitive_paths,
            f"Found {len(sensitive_paths)} potentially sensitive filename(s). Their contents were not downloaded.",
            "Remove tracked deploy credentials, move runtime secrets to ignored local config or a secret manager, and rotate material that was exposed.",
        )
    else:
        hygiene = _check(
            "credential_hygiene",
            "Credential filename hygiene",
            "pass",
            15,
            15,
            [],
            "No sensitive-looking filenames were found in the scanned tree.",
            "Keep secret scanning in CI; this filename check does not inspect file contents or git history.",
        )

    return [implementation, tests, config, docs, discovery, ci, hygiene]


def _scan_uncached(repo_ref: RepositoryRef, client: GitHubClientProtocol) -> dict[str, Any]:
    metadata = client.get_repository(repo_ref.owner, repo_ref.repo)
    if bool(metadata.get("private")):
        raise ScannerError(
            "Private repositories are not accepted by the public scanner.",
            code="private_repository_not_allowed",
            status_code=400,
        )
    default_branch = str(metadata.get("default_branch") or "main")[:200]
    tree_payload = client.get_tree(repo_ref.owner, repo_ref.repo, default_branch)
    raw_tree = tree_payload.get("tree") or []
    if not isinstance(raw_tree, list):
        raise ScannerError(
            "GitHub did not return a repository file tree.",
            code="github_invalid_response",
            status_code=502,
        )
    entries = [entry for entry in raw_tree[:MAX_TREE_ENTRIES] if isinstance(entry, dict)]
    paths = sorted(str(entry.get("path") or "") for entry in entries if str(entry.get("path") or ""))
    sensitive_paths = sorted(path for path in paths if _is_sensitive_path(path))
    sensitive_set = set(sensitive_paths)

    selected = _select_candidates(entries, sensitive_set)
    bounded_selected = []
    estimated_bytes = 0
    for entry in selected:
        size = int(entry.get("size") or 0)
        if estimated_bytes + size > MAX_TOTAL_BYTES:
            continue
        bounded_selected.append(entry)
        estimated_bytes += size

    files: dict[str, str] = {}
    fetch_failures = 0

    def fetch_file(entry: dict[str, Any]) -> tuple[str, str]:
        path = str(entry.get("path") or "")
        return (
            path,
            client.get_file(repo_ref.owner, repo_ref.repo, default_branch, path),
        )

    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="ontario-github-scan") as pool:
        futures = [pool.submit(fetch_file, entry) for entry in bounded_selected]
        for future in as_completed(futures):
            try:
                path, text = future.result()
            except ScannerError:
                fetch_failures += 1
                continue
            if text:
                files[path] = text

    checks = _evaluate(paths, files, sensitive_paths)
    score = sum(int(check["points"]) for check in checks)
    critical_failures = {
        check["id"]
        for check in checks
        if check["status"] == "fail" and check["id"] in {"x402_implementation", "payment_challenge_tests", "credential_hygiene"}
    }
    if score >= 85 and not critical_failures:
        grade = "launch_evidence_ready"
    elif score >= 65:
        grade = "close_to_launch"
    else:
        grade = "needs_work"

    canonical_full_name = str(metadata.get("full_name") or repo_ref.full_name)[:220]
    canonical_url = str(
        metadata.get("html_url")
        or ("" if metadata.get("source") == "local_worktree" else repo_ref.url)
    )
    tree_sha = str(tree_payload.get("sha") or default_branch)
    digest_material = f"{canonical_full_name}|{default_branch}|{tree_sha}|{score}"
    report_id = "ghx402_" + hashlib.sha256(digest_material.encode("utf-8")).hexdigest()[:18]
    incomplete_reasons = []
    if bool(tree_payload.get("truncated")) or len(raw_tree) > MAX_TREE_ENTRIES:
        incomplete_reasons.append("GitHub returned a truncated or capped file tree.")
    if fetch_failures:
        incomplete_reasons.append(f"{fetch_failures} selected file(s) could not be read.")

    next_actions = [
        {
            "check_id": check["id"],
            "priority": "blocking" if check["status"] == "fail" else "improve",
            "action": check["remediation"],
        }
        for check in checks
        if check["status"] != "pass"
    ]
    return {
        "schema": SCHEMA,
        "report_id": report_id,
        "scanned_at": _utcnow_iso_z(),
        "status": "complete_with_limits" if incomplete_reasons else "complete",
        "repository": {
            "full_name": canonical_full_name,
            "url": canonical_url,
            "source": str(metadata.get("source") or "github_public_api"),
            "default_branch": default_branch,
            "archived": bool(metadata.get("archived")),
            "fork": bool(metadata.get("fork")),
            "pushed_at": metadata.get("pushed_at"),
            "tree_truncated": bool(tree_payload.get("truncated")),
        },
        "score": score,
        "max_score": 100,
        "grade": grade,
        "summary": {
            "passed": sum(1 for check in checks if check["status"] == "pass"),
            "warnings": sum(1 for check in checks if check["status"] == "warn"),
            "failed": sum(1 for check in checks if check["status"] == "fail"),
            "available_paths": len(paths),
            "inspected_files": len(files),
        },
        "checks": checks,
        "sensitive_filenames": {
            "count": len(sensitive_paths),
            "paths": sensitive_paths[:50],
            "contents_fetched": False,
            "boundary": "Filename heuristics only. Ontario does not inspect secret values or git history.",
        },
        "inspected_paths": sorted(files),
        "incomplete_reasons": incomplete_reasons,
        "next_actions": next_actions,
        "methodology": {
            "official_x402_reference": OFFICIAL_X402_SOURCE,
            "transport_reference": "https://github.com/x402-foundation/x402/blob/main/specs/transports-v2/http.md",
            "scope": (
                "Current local worktree plus a bounded set of small implementation, test, CI, metadata, and documentation files."
                if metadata.get("source") == "local_worktree"
                else "Public default-branch repository tree plus a bounded set of small implementation, test, CI, metadata, and documentation files."
            ),
            "does_not": [
                "execute repository code",
                "download sensitive-looking files",
                "inspect secret values or git history",
                "probe a deployed endpoint",
                "verify facilitator settlement",
            ]
            + ([] if metadata.get("source") == "local_worktree" else ["clone or inspect private repositories"]),
        },
        "commercial_next_step": {
            "free_action": "Fix failed checks, then run Ontario's free live endpoint verifier after deployment.",
            "free_verifier_url": "https://ontarioprotocol.com/verify",
            "optional_review": "Fixed $199 MCP + x402 Agent Catalog Launch Pack after a free scope decision.",
            "charged_now": False,
            "portable_gate_url": "https://ontarioprotocol.com/static/downloads/ontario-x402-repo-gate.zip",
            "portable_gate_manifest_url": "https://ontarioprotocol.com/static/downloads/ontario-x402-repo-gate-manifest.json",
        },
        "trust_boundary": (
            "This is repository evidence, not a security audit or runtime certification. "
            "A passing scan does not prove endpoint safety, correct deployment, settlement success, service quality, or future behavior."
        ),
    }


def scan(repository_url: Any, *, client: GitHubClientProtocol | None = None) -> dict[str, Any]:
    """Scan one public GitHub repository and return derived evidence only."""
    repo_ref = parse_repository_url(repository_url)
    cache_key = repo_ref.full_name.lower()
    if client is None:
        with _cache_lock:
            cached = _cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < CACHE_TTL_SECONDS:
                return cached[1]
        result = _scan_uncached(repo_ref, GitHubClient())
        with _cache_lock:
            _cache[cache_key] = (time.monotonic(), result)
            if len(_cache) > 256:
                oldest = min(_cache, key=lambda key: _cache[key][0])
                _cache.pop(oldest, None)
        return result
    return _scan_uncached(repo_ref, client)


def scan_local(path: Any = ".") -> dict[str, Any]:
    """Scan one local worktree without network access or code execution."""
    root = Path(str(path or ".")).expanduser().resolve()
    if not root.is_dir():
        raise ScannerError(
            "path must identify a readable repository directory",
            code="invalid_repository_path",
            status_code=400,
        )
    return _scan_uncached(
        RepositoryRef(owner="local", repo="repository"),
        LocalRepositoryClient(root),
    )
