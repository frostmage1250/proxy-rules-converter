#!/usr/bin/env python3
"""Build native Egern rule sets (rules/*.yaml) from the classical lists in config/rules.json."""

import argparse
import http.client
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "config" / "rules.json"
RULE_DIR = ROOT / "rules"

FIELDS = {
    "DOMAIN": "domain_set",
    "DOMAIN-SUFFIX": "domain_suffix_set",
    "DOMAIN-KEYWORD": "domain_keyword_set",
    "DOMAIN-WILDCARD": "domain_wildcard_set",
    "DOMAIN-REGEX": "domain_regex_set",
    "IP-CIDR": "ip_cidr_set",
    "IP-CIDR6": "ip_cidr6_set",
    "IP-ASN": "asn_set",
}
IP_TYPES = {"IP-CIDR", "IP-CIDR6", "IP-ASN"}
IGNORED_TYPES = {"PROCESS-NAME"}
RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
DOWNLOAD_MAX_ATTEMPTS = 5
DOWNLOAD_BACKOFF_SECONDS = 2.0
DOWNLOAD_MAX_RETRY_AFTER_SECONDS = 60.0


class BuildError(RuntimeError):
    pass


def _parse_into(text, name, skip_types, fields, skipped, no_resolve, exclude=()):
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        where = f"{name}:{number}: {line!r}"
        kind, _, rest = (part.strip() for part in line.partition(","))
        kind = kind.upper()
        if kind in IGNORED_TYPES or kind in skip_types:
            skipped[kind] = skipped.get(kind, 0) + 1
            continue
        if kind not in FIELDS:
            raise BuildError(f"{where}: unsupported rule type {kind}")
        # A regex may contain commas, so it takes the rest of the line and has no options.
        value, *options = [rest] if kind == "DOMAIN-REGEX" else [p.strip() for p in rest.split(",")]
        if not value:
            raise BuildError(f"{where}: missing value")
        if value in exclude:
            continue
        if any(option != "no-resolve" for option in options) or (options and kind not in IP_TYPES):
            raise BuildError(f"{where}: unsupported options {options}")
        field = FIELDS[kind]
        if kind in ("IP-CIDR", "IP-CIDR6"):
            try:
                version = ipaddress.ip_network(value, strict=False).version
            except ValueError:
                raise BuildError(f"{where}: invalid IP network") from None
            if kind == "IP-CIDR6" and version != 6:
                raise BuildError(f"{where}: IP-CIDR6 with an IPv4 network")
            field = "ip_cidr6_set" if version == 6 else "ip_cidr_set"  # Bett writes IPv6 as IP-CIDR.
        elif kind == "IP-ASN" and not re.fullmatch(r"(?:AS)?\d+", value, re.IGNORECASE):
            raise BuildError(f"{where}: invalid ASN")
        if kind == "IP-ASN":
            value = re.sub(r"^AS", "", value, flags=re.IGNORECASE)  # Egern expects bare digits.
        if kind in IP_TYPES:
            no_resolve.add("no-resolve" in options)
        fields.setdefault(field, {})[value] = None  # dict keeps first-occurrence order, drops duplicates


def convert_many(inputs, name, force_no_resolve=None):
    """Convert and merge multiple (text, label, skip_types[, exclude]) classical sources into one Egern rule set."""
    fields, skipped, no_resolve = {}, {}, set()
    for text, label, skip_types, *rest in inputs:
        exclude = rest[0] if rest else ()
        _parse_into(text, label, skip_types, fields, skipped, no_resolve, exclude=exclude)
    if not fields:
        raise BuildError(f"{name}: no rules left after conversion")
    if force_no_resolve is None and len(no_resolve) > 1:
        raise BuildError(f"{name}: some IP rules use no-resolve and some do not")
    rules = {field: list(values) for field, values in fields.items()}
    if (force_no_resolve is True and no_resolve) or (force_no_resolve is None and no_resolve == {True}):
        rules["no_resolve"] = True
    return rules, skipped


def convert(text, name, skip_types=(), force_no_resolve=None, exclude=()):
    """Convert classical `TYPE,VALUE[,options]` lines to an Egern rule set; return (rules, skipped)."""
    return convert_many([(text, name, skip_types, exclude)], name, force_no_resolve=force_no_resolve)


def resolve(entry, sources):
    """Return (url, skip_types, exclude) for a manifest entry: "prefix:path", a full URL, or {"source": ...}."""
    options = entry if isinstance(entry, dict) else {"source": entry}
    source = options["source"]
    prefix, _, path = source.partition(":")
    if prefix in sources:
        src = sources[prefix]
        url = src["base"] + urllib.parse.quote(path)  # quotes "@" and "!" in Bett names
        skip = src.get("skip_types", [])
        exclude = src.get("exclude", [])
    elif source.startswith("https://"):
        url, skip, exclude = source, [], []
    else:
        raise BuildError(f"Unknown source {source!r}")
    return url, set(options.get("skip_types", skip)), set(options.get("exclude", exclude))


def resolve_all(entry, sources):
    """Return [(url, skip_types, exclude), ...] for a single-source or multi-source manifest entry."""
    if isinstance(entry, dict) and "sources" in entry:
        if "source" in entry:
            raise BuildError("Entry cannot specify both 'source' and 'sources'")
        raw_sources = entry["sources"]
        if not isinstance(raw_sources, list) or not raw_sources:
            raise BuildError("Entry 'sources' must be a non-empty list")
        override_skip = entry.get("skip_types")
        extra_exclude = set(entry.get("exclude", ()))
        resolved = []
        for item in raw_sources:
            url, skip, exclude = resolve(item, sources)
            if override_skip is not None and not (isinstance(item, dict) and "skip_types" in item):
                skip = set(override_skip)
            resolved.append((url, skip, exclude | extra_exclude))
        return resolved
    return [resolve(entry, sources)]


def _retry_delay_seconds(attempt, backoff_seconds, headers=None):
    default_delay = backoff_seconds * (2 ** (attempt - 1))
    if headers is None:
        return default_delay
    raw_retry_after = headers.get("Retry-After")
    if raw_retry_after is None:
        return default_delay
    try:
        parsed = float(raw_retry_after.strip())
    except ValueError:
        return default_delay
    if parsed < 0:
        return default_delay
    return min(parsed, DOWNLOAD_MAX_RETRY_AFTER_SECONDS)


def download(
    url,
    *,
    max_attempts=DOWNLOAD_MAX_ATTEMPTS,
    backoff_seconds=DOWNLOAD_BACKOFF_SECONDS,
    sleep=time.sleep,
):
    request = urllib.request.Request(url, headers={"User-Agent": "egern-rules-builder/2"})
    for attempt in range(1, max_attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8-sig")
        except urllib.error.HTTPError as exc:
            headers, code, reason = exc.headers, exc.code, exc.reason
            exc.close()
            if code in RETRYABLE_HTTP_STATUSES and attempt < max_attempts:
                delay = _retry_delay_seconds(attempt, backoff_seconds, headers)
                print(
                    f"retrying {url} after HTTP {code} {reason} "
                    f"(attempt {attempt}/{max_attempts}, waiting {delay:.1f}s)...",
                    file=sys.stderr,
                    flush=True,
                )
                sleep(delay)
                continue
            raise BuildError(f"Download failed: {url}: HTTP {code} {reason}") from None
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if attempt < max_attempts:
                delay = _retry_delay_seconds(attempt, backoff_seconds)
                print(
                    f"retrying {url} after {reason} "
                    f"(attempt {attempt}/{max_attempts}, waiting {delay:.1f}s)...",
                    file=sys.stderr,
                    flush=True,
                )
                sleep(delay)
                continue
            raise BuildError(f"Download failed: {url}: {reason}") from None


def _sparse_pattern(rel_path):
    escaped = re.sub(r"([\\*?\[\]])", r"\\\1", rel_path.lstrip("/"))
    return "/" + escaped


def _iter_raw_sources(entry):
    if isinstance(entry, dict) and "sources" in entry:
        return entry["sources"]
    return [entry]


def collect_git_mappings(entries, sources):
    """Map resolved URLs to (source_prefix, repo_rel_path) for git-backed sources."""
    mappings = {}
    for entry in entries.values():
        for item in _iter_raw_sources(entry):
            source = item["source"] if isinstance(item, dict) else item
            prefix, _, path = source.partition(":")
            src = sources.get(prefix)
            if not src or not src.get("repo") or not src.get("ref"):
                continue
            url, _, _ = resolve(item, sources)
            rel_path = (src.get("root", "") + path).lstrip("/")
            mappings[url] = (prefix, rel_path)
    return mappings


def fetch_git_batch(
    repo,
    ref,
    rel_paths,
    *,
    max_attempts=DOWNLOAD_MAX_ATTEMPTS,
    backoff_seconds=DOWNLOAD_BACKOFF_SECONDS,
    sleep=time.sleep,
    run=subprocess.run,
):
    """Fetch multiple files from one git repo/ref in a single sparse-checkout clone."""
    unique_paths = list(dict.fromkeys(rel_paths))
    if not unique_paths:
        return {}
    stdin_patterns = "\n".join(_sparse_pattern(p) for p in unique_paths) + "\n"
    for attempt in range(1, max_attempts + 1):
        try:
            with tempfile.TemporaryDirectory(prefix="egern-git-") as tmp_name:
                tmp_dir = Path(tmp_name)
                run(
                    [
                        "git", "clone", "--quiet", "--depth", "1",
                        "--filter=blob:none", "--no-checkout",
                        "--single-branch", "--branch", ref,
                        repo, str(tmp_dir),
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                run(
                    ["git", "-C", str(tmp_dir), "sparse-checkout", "set", "--no-cone", "--stdin"],
                    input=stdin_patterns,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                run(
                    ["git", "-C", str(tmp_dir), "checkout", "--quiet"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                contents = {}
                for rel_path in unique_paths:
                    file_path = tmp_dir / rel_path
                    if not file_path.is_file():
                        raise BuildError(f"Missing file in {repo}@{ref}: {rel_path}")
                    contents[rel_path] = file_path.read_text(encoding="utf-8-sig")
                return contents
        except BuildError:
            raise
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            detail = (exc.stderr or exc.stdout or str(exc)).strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
            if attempt < max_attempts:
                delay = _retry_delay_seconds(attempt, backoff_seconds)
                print(
                    f"retrying git fetch {repo}@{ref} after {detail} "
                    f"(attempt {attempt}/{max_attempts}, waiting {delay:.1f}s)...",
                    file=sys.stderr,
                    flush=True,
                )
                sleep(delay)
                continue
            raise BuildError(f"Git fetch failed: {repo}@{ref}: {detail}") from None


def fetch_all_sources(
    resolved_by_file,
    git_mappings,
    sources,
    *,
    use_git=None,
    git_fetcher=fetch_git_batch,
    http_fetcher=download,
):
    """Fetch every unique URL once, batching git-backed sources into a single sparse clone per repo."""
    if use_git is None:
        use_git = shutil.which("git") is not None

    unique_urls = list(dict.fromkeys(
        url
        for resolved_sources in resolved_by_file.values()
        for url, _, _ in resolved_sources
    ))
    contents = {}

    if use_git:
        grouped = {}
        for url in unique_urls:
            mapping = git_mappings.get(url)
            if mapping is not None:
                prefix, rel_path = mapping
                grouped.setdefault(prefix, []).append((url, rel_path))
        for prefix, items in grouped.items():
            src = sources[prefix]
            print(
                f"Fetching {len(items)} file(s) from {prefix} ({src['repo']}@{src['ref']}) in 1 batch...",
                flush=True,
            )
            fetched = git_fetcher(src["repo"], src["ref"], [rel_path for _, rel_path in items])
            for url, rel_path in items:
                contents[url] = fetched[rel_path]

    for url in unique_urls:
        if url not in contents:
            contents[url] = http_fetcher(url)
    return contents


def dump(rules):
    return yaml.safe_dump(rules, allow_unicode=True, sort_keys=False, width=1000).encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="+", metavar="NAME", help="build only these files (with or without .yaml)")
    parser.add_argument("--check", action="store_true", help="exit 1 if any output would change; write nothing")
    args = parser.parse_args(argv)

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    entries = manifest["rules"]
    if args.only:
        wanted = [name if name.endswith(".yaml") else name + ".yaml" for name in args.only]
        missing = [name for name in wanted if name not in entries]
        if missing:
            raise BuildError(f"Not in manifest: {', '.join(missing)}")
        entries = {name: entries[name] for name in wanted}

    resolved_by_file = {
        filename: resolve_all(entry, manifest["sources"])
        for filename, entry in entries.items()
    }
    git_mappings = collect_git_mappings(entries, manifest["sources"])
    downloaded = fetch_all_sources(resolved_by_file, git_mappings, manifest["sources"])

    outputs = {}  # convert everything before touching rules/
    for filename, entry in entries.items():
        resolved_sources = resolved_by_file[filename]
        force_no_resolve = entry.get("no_resolve") if isinstance(entry, dict) else None
        inputs = [
            (downloaded[url], filename if len(resolved_sources) == 1 else f"{filename} ({url})", skip_types, exclude)
            for url, skip_types, exclude in resolved_sources
        ]
        rules, skipped = convert_many(inputs, filename, force_no_resolve=force_no_resolve)
        outputs[filename] = dump(rules)
        counts = ", ".join(f"{k}={len(v)}" for k, v in rules.items() if isinstance(v, list))
        extra = "".join(f", skipped {k}={n}" for k, n in skipped.items())
        flag = ", no_resolve" if rules.get("no_resolve") else ""
        print(f"{filename}: {counts}{flag}{extra}", flush=True)

    changed = [name for name, data in outputs.items()
               if not (RULE_DIR / name).is_file() or (RULE_DIR / name).read_bytes() != data]
    if args.check:
        print(f"{len(changed)} of {len(outputs)} files would change: {', '.join(changed) or '-'}")
        return 1 if changed else 0
    RULE_DIR.mkdir(exist_ok=True)
    for name in changed:
        (RULE_DIR / name).write_bytes(outputs[name])
    print(f"Wrote {len(changed)} of {len(outputs)} files.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BuildError as exc:
        sys.exit(f"error: {exc}")
