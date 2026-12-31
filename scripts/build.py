#!/usr/bin/env python3
"""Validate and build Mihomo rulesets (.yaml, .list, .mrs) for GitHub Releases."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
LISTS_DIR = REPO_ROOT / "lists"
SOURCE_DIR = REPO_ROOT / "source"
SOURCES_JSON = SOURCE_DIR / "sources.json"

_URL_CACHE: dict[str, str] = {}

VALID_CLASSICAL_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-WILDCARD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "IP-ASN",
    "GEOIP",
    "SRC-GEOIP",
    "SRC-IP-ASN",
    "SRC-IP-CIDR",
    "SRC-IP-SUFFIX",
    "DST-PORT",
    "SRC-PORT",
    "IN-PORT",
    "IN-TYPE",
    "IN-USER",
    "IN-NAME",
    "PROCESS-PATH",
    "PROCESS-PATH-REGEX",
    "PROCESS-PATH-WILDCARD",
    "PROCESS-NAME",
    "PROCESS-NAME-REGEX",
    "PROCESS-NAME-WILDCARD",
    "UID",
    "NETWORK",
    "DSCP",
}

REGEX_RULE_TYPES = {
    "DOMAIN-REGEX",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
}

DOMAIN_LABEL_RE = re.compile(
    r"^(\+\.|\.)?(\*\.|[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$"
)


@dataclass
class BuiltArtifact:
    name: str
    behavior: str
    rules_count: int
    files: list[Path]


def strip_inline_comment(line: str) -> str:
    if " #" in line:
        return line.split(" #", 1)[0].rstrip()
    return line.rstrip()


def validate_classical_yaml(path: Path) -> int:
    """Validate a classical Mihomo YAML ruleset file and return its rule count."""
    rel = path.relative_to(REPO_ROOT)
    lines = path.read_text(encoding="utf-8").splitlines()
    in_payload = False
    seen: set[tuple[str, str]] = set()
    count = 0

    for lineno, raw in enumerate(lines, 1):
        if raw.rstrip(" \t") != raw:
            raise ValueError(f"{rel}:{lineno}: trailing whitespace")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "payload:":
            if in_payload:
                raise ValueError(f"{rel}:{lineno}: duplicate 'payload:' header")
            in_payload = True
            continue
        if not in_payload:
            raise ValueError(f"{rel}:{lineno}: rule outside 'payload:' section: {raw!r}")
        if not raw.startswith("  - "):
            raise ValueError(f"{rel}:{lineno}: expected '  - ' indentation: {raw!r}")

        body = strip_inline_comment(raw[4:]).strip()
        if (body.startswith("'") and body.endswith("'")) or (
            body.startswith('"') and body.endswith('"')
        ):
            body = body[1:-1]

        parts = body.split(",", 1)
        if len(parts) != 2:
            raise ValueError(f"{rel}:{lineno}: invalid classical rule: {body!r}")

        rtype, value = parts[0].strip(), parts[1].strip()
        if rtype not in VALID_CLASSICAL_TYPES:
            raise ValueError(f"{rel}:{lineno}: unsupported rule type {rtype!r}")
        if not value:
            raise ValueError(f"{rel}:{lineno}: empty rule value")

        if rtype in REGEX_RULE_TYPES:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"{rel}:{lineno}: invalid regex {value!r}: {exc}") from exc

        key = (rtype, value.lower())
        if key in seen:
            raise ValueError(f"{rel}:{lineno}: duplicate rule: {rtype},{value}")
        seen.add(key)
        count += 1

    if not in_payload:
        raise ValueError(f"{rel}: missing 'payload:' section")
    if count == 0:
        raise ValueError(f"{rel}: ruleset has no rules")

    return count


def fetch_url(url: str, retries: int = 3) -> str:
    if url in _URL_CACHE:
        return _URL_CACHE[url]

    headers = {"User-Agent": "mihomo-rulesets-builder/1.0"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and ("github.com" in url or "githubusercontent.com" in url):
        headers["Authorization"] = f"Bearer {token}"

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                data = resp.read().decode("utf-8", errors="replace")
                _URL_CACHE[url] = data
                return data
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)

    raise RuntimeError(f"Failed to fetch {url} after {retries} attempts: {last_err}") from last_err


def _extract_singbox_rules(obj: object, behavior: str | None) -> list[str]:
    entries: list[str] = []
    if not isinstance(obj, dict):
        return entries

    def walk_rule(rule: dict) -> None:
        if behavior in (None, "domain"):
            for d in rule.get("domain", []) or []:
                entries.append(f"={d}")
            for d in rule.get("domain_suffix", []) or []:
                entries.append(str(d))
        if behavior in (None, "ipcidr"):
            for cidr in rule.get("ip_cidr", []) or []:
                entries.append(str(cidr))
        for nested in rule.get("rules", []) or []:
            if isinstance(nested, dict):
                walk_rule(nested)

    for rule in obj.get("rules", []) or []:
        if isinstance(rule, dict):
            walk_rule(rule)
    return entries


def parse_raw_entries(text: str, behavior: str | None = None) -> list[str]:
    """Parse entries from plain .txt/.lst, Mihomo YAML payload, or sing-box JSON rule-sets."""
    stripped_doc = text.lstrip()
    if stripped_doc.startswith("{"):
        try:
            parsed = json.loads(stripped_doc)
        except json.JSONDecodeError:
            pass
        else:
            if isinstance(parsed, dict) and "rules" in parsed:
                return _extract_singbox_rules(parsed, behavior)

    entries: list[str] = []
    for raw in text.splitlines():
        line = strip_inline_comment(raw).strip()
        if not line or line.startswith("#") or line == "payload:":
            continue
        if line.startswith("- "):
            line = line[2:].strip()
        if (line.startswith("'") and line.endswith("'")) or (
            line.startswith('"') and line.endswith('"')
        ):
            line = line[1:-1].strip()
        if not line:
            continue
        entries.append(line)
    return entries


def normalize_domain_entry(raw: str, default_suffix: bool = True) -> str:
    """Normalize a domain rule to Mihomo domain behavior syntax.

    Prefix '=' or 'full:' forces exact domain match (no '+.').
    """
    entry = raw.strip().lower()
    exact = False
    if entry.startswith("="):
        exact = True
        entry = entry[1:].strip()
    elif entry.startswith("full:"):
        exact = True
        entry = entry[5:].strip()
    elif entry.startswith("domain-suffix,"):
        entry = "+." + entry.split(",", 1)[1].strip()
    elif entry.startswith("domain,"):
        exact = True
        entry = entry.split(",", 1)[1].strip()

    if entry.startswith("*."):
        entry = "+" + entry[1:]

    if not exact and default_suffix and not entry.startswith((".", "+.")):
        entry = f"+.{entry}"

    check = entry
    if check.startswith("+."):
        check = check[2:]
    elif check.startswith("."):
        check = check[1:]

    if not check or not DOMAIN_LABEL_RE.match(check):
        raise ValueError(f"Invalid domain entry: {raw!r}")

    return entry


def normalize_ipcidr_entries(
    raw_entries: Iterable[str],
    strict: bool = True,
    label: str = "",
) -> list[str]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    skipped = 0
    for raw in raw_entries:
        item = raw.strip()
        if item.lower().startswith(("ip-cidr,", "ip-cidr6,")):
            item = item.split(",", 1)[1].strip()
            if "," in item:
                item = item.split(",", 1)[0].strip()
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            if strict:
                raise
            skipped += 1
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)

    if skipped:
        prefix = f"'{label}': " if label else ""
        print(f"[WARN] {prefix}skipped {skipped} invalid ipcidr entries", file=sys.stderr)

    collapsed_v4 = [str(n) for n in ipaddress.collapse_addresses(v4)]
    collapsed_v6 = [str(n) for n in ipaddress.collapse_addresses(v6)]
    return collapsed_v4 + collapsed_v6


def normalize_domain_entries(
    raw_entries: Iterable[str],
    excludes: Iterable[str] = (),
    default_suffix: bool = True,
    strict: bool = True,
    label: str = "",
) -> list[str]:
    excluded: set[str] = set()
    for ex in excludes:
        ex_clean = ex.strip().lower()
        if ex_clean.startswith(("=", "+.", ".")):
            excluded.add(ex_clean.lstrip("=+").lstrip("."))
            excluded.add(ex_clean)
        else:
            excluded.add(ex_clean)
            excluded.add(f"+.{ex_clean}")

    result: set[str] = set()
    skipped = 0
    for raw in raw_entries:
        try:
            norm = normalize_domain_entry(raw, default_suffix=default_suffix)
        except ValueError:
            if strict:
                raise
            skipped += 1
            continue
        bare = norm.lstrip("+").lstrip(".")
        if norm in excluded or bare in excluded:
            continue
        result.add(norm)

    if skipped:
        prefix = f"'{label}': " if label else ""
        print(f"[WARN] {prefix}skipped {skipped} invalid domain entries", file=sys.stderr)

    return sorted(result)


def write_domain_or_ipcidr_outputs(
    name: str,
    behavior: str,
    entries: list[str],
    output_dir: Path,
    mihomo_bin: str | None,
) -> BuiltArtifact:
    yaml_path = output_dir / f"{name}.yaml"
    list_path = output_dir / f"{name}.list"

    yaml_lines = ["payload:"] + [f"  - '{entry}'" for entry in entries]
    yaml_path.write_text("\n".join(yaml_lines) + "\n", encoding="utf-8", newline="\n")
    list_path.write_text("\n".join(entries) + "\n", encoding="utf-8", newline="\n")

    files = [yaml_path, list_path]

    if mihomo_bin:
        mrs_path = output_dir / f"{name}.mrs"
        cmd = [mihomo_bin, "convert-ruleset", behavior, "text", str(list_path), str(mrs_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"mihomo convert-ruleset failed for {name}: {proc.stderr or proc.stdout}"
            )
        files.append(mrs_path)

    return BuiltArtifact(name=name, behavior=behavior, rules_count=len(entries), files=files)


def collect_local_source_files() -> list[tuple[str, str, Path]]:
    """Find *.domain.txt and *.ipcidr.txt files under source/."""
    found: list[tuple[str, str, Path]] = []
    if not SOURCE_DIR.exists():
        return found

    for path in sorted(SOURCE_DIR.rglob("*.txt")):
        if path.name.endswith(".domain.txt"):
            name = path.name[: -len(".domain.txt")]
            found.append((name, "domain", path))
        elif path.name.endswith(".ipcidr.txt"):
            name = path.name[: -len(".ipcidr.txt")]
            found.append((name, "ipcidr", path))
    return found


def load_sources_manifest() -> list[dict]:
    if not SOURCES_JSON.exists():
        return []
    data = json.loads(SOURCES_JSON.read_text(encoding="utf-8"))
    rulesets = data.get("rulesets", [])
    if not isinstance(rulesets, list):
        raise ValueError("source/sources.json: 'rulesets' must be a list")
    return rulesets


def format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def write_release_notes(artifacts: list[BuiltArtifact], output_dir: Path) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"Автоматическая сборка правил для Mihomo ({now}).",
        "",
        "| Ruleset | Behavior | Правил | Файлы |",
        "| :--- | :--- | ---: | :--- |",
    ]
    for art in sorted(artifacts, key=lambda a: a.name.lower()):
        file_desc = ", ".join(
            f"`{f.name}` ({format_size(f.stat().st_size)})" for f in art.files
        )
        lines.append(f"| `{art.name}` | `{art.behavior}` | {art.rules_count} | {file_desc} |")
    lines.append("")
    (output_dir / "RELEASE_NOTES.md").write_text(
        "\n".join(lines), encoding="utf-8", newline="\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and build Mihomo rulesets.")
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Output directory for built artifacts (default: dist)",
    )
    parser.add_argument(
        "--mihomo",
        default="mihomo",
        help="Path to mihomo binary for .mrs compilation (default: mihomo)",
    )
    parser.add_argument(
        "--no-mrs",
        action="store_true",
        help="Skip .mrs compilation even if mihomo is available",
    )
    parser.add_argument(
        "--no-remote",
        action="store_true",
        help="Skip fetching remote URLs from source/sources.json",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate lists/ and local source/ files without writing dist/",
    )
    args = parser.parse_args()

    mihomo_bin: str | None = None
    if not args.validate_only and not args.no_mrs:
        resolved = shutil.which(args.mihomo)
        if not resolved:
            print(
                f"ERROR: mihomo binary '{args.mihomo}' not found in PATH (use --no-mrs to skip).",
                file=sys.stderr,
            )
            return 1
        mihomo_bin = resolved

    if not args.validate_only:
        if args.output.exists():
            shutil.rmtree(args.output)
        args.output.mkdir(parents=True, exist_ok=True)

    used_names: set[str] = set()
    artifacts: list[BuiltArtifact] = []

    def register_name(name: str, origin: str) -> None:
        key = name.lower()
        if key in used_names:
            raise ValueError(f"Duplicate output ruleset name '{name}' from {origin}")
        used_names.add(key)

    # 1. Validate and collect classical YAML rulesets from lists/
    for yaml_path in sorted(LISTS_DIR.rglob("*.yaml")):
        count = validate_classical_yaml(yaml_path)
        name = yaml_path.stem
        register_name(name, str(yaml_path.relative_to(REPO_ROOT)))
        print(f"[OK] classical {yaml_path.relative_to(REPO_ROOT)} ({count} rules)")

        if not args.validate_only:
            dst = args.output / yaml_path.name
            shutil.copy2(yaml_path, dst)
            artifacts.append(
                BuiltArtifact(name=name, behavior="classical", rules_count=count, files=[dst])
            )

    # 2. Validate and build local source/**/*.domain.txt and *.ipcidr.txt
    for name, behavior, path in collect_local_source_files():
        register_name(name, str(path.relative_to(REPO_ROOT)))
        raw_entries = parse_raw_entries(path.read_text(encoding="utf-8"), behavior=behavior)
        if behavior == "domain":
            entries = normalize_domain_entries(raw_entries, label=name)
        else:
            entries = normalize_ipcidr_entries(raw_entries, label=name)

        if not entries:
            raise ValueError(f"{path.relative_to(REPO_ROOT)}: no valid entries found")
        print(f"[OK] {behavior} {path.relative_to(REPO_ROOT)} ({len(entries)} rules)")

        if not args.validate_only:
            artifacts.append(
                write_domain_or_ipcidr_outputs(name, behavior, entries, args.output, mihomo_bin)
            )

    # 3. Validate and build remote/composite rulesets from source/sources.json
    for spec in load_sources_manifest():
        name = spec["name"]
        behavior = spec["behavior"]
        enabled = spec.get("enabled", True)
        if behavior not in {"domain", "ipcidr"}:
            raise ValueError(f"sources.json '{name}': invalid behavior {behavior!r}")

        filter_regex_str = spec.get("filter_regex")
        filter_re = re.compile(filter_regex_str, re.IGNORECASE) if filter_regex_str else None

        include_files = [REPO_ROOT / p for p in spec.get("include", [])]
        exclude_files = [REPO_ROOT / p for p in spec.get("exclude", [])]
        for f in include_files + exclude_files:
            if not f.exists():
                raise ValueError(f"sources.json '{name}': missing local file {f}")

        if not enabled:
            print(f"[SKIP] {name} (disabled in source/sources.json)")
            continue

        register_name(name, f"source/sources.json ({name})")

        if args.validate_only or args.no_remote:
            print(f"[OK] manifest entry '{name}' ({behavior}, remote fetch skipped)")
            continue

        remote_entries: list[str] = []
        for url in spec.get("urls", []):
            cached = url in _URL_CACHE
            print(f"[{'CACHE' if cached else 'FETCH'}] {name} <- {url}")
            remote_entries.extend(parse_raw_entries(fetch_url(url), behavior=behavior))

        if filter_re is not None:
            remote_entries = [e for e in remote_entries if filter_re.search(e)]

        raw_entries = list(remote_entries)
        raw_entries.extend(spec.get("include_entries", []))
        for inc in include_files:
            raw_entries.extend(parse_raw_entries(inc.read_text(encoding="utf-8"), behavior=behavior))

        excludes: list[str] = list(spec.get("exclude_entries", []))
        for exc in exclude_files:
            excludes.extend(parse_raw_entries(exc.read_text(encoding="utf-8"), behavior=behavior))

        if behavior == "domain":
            default_suffix = spec.get("default_suffix", True)
            entries = normalize_domain_entries(
                raw_entries,
                excludes=excludes,
                default_suffix=default_suffix,
                strict=False,
                label=name,
            )
        else:
            exclude_set = set(normalize_ipcidr_entries(excludes, strict=True)) if excludes else set()
            entries = [
                e
                for e in normalize_ipcidr_entries(raw_entries, strict=False, label=name)
                if e not in exclude_set
            ]

        if not entries:
            raise ValueError(f"sources.json '{name}': produced 0 entries")

        print(f"[OK] remote {behavior} '{name}' ({len(entries)} rules)")
        artifacts.append(
            write_domain_or_ipcidr_outputs(name, behavior, entries, args.output, mihomo_bin)
        )

    if not args.validate_only:
        write_release_notes(artifacts, args.output)
        print(f"\nBuilt {len(artifacts)} rulesets into {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
