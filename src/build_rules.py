#!/usr/bin/env python3
"""Build native Egern rule sets (rules/*.yaml) from the classical lists in config/rules.json."""

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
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


def parse_extra(entry):
    """Return optional inline classical rule lines from a manifest entry."""
    if not isinstance(entry, dict) or "extra" not in entry:
        return []
    extra = entry["extra"]
    if not isinstance(extra, list) or not extra or any(not isinstance(line, str) for line in extra):
        raise BuildError("Entry 'extra' must be a non-empty list of strings")
    return extra


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "egern-rules-builder/2"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read().decode("utf-8-sig")
    except urllib.error.HTTPError as exc:
        raise BuildError(f"Download failed: {url}: HTTP {exc.code} {exc.reason}") from None
    except urllib.error.URLError as exc:
        raise BuildError(f"Download failed: {url}: {exc.reason}") from None


def fetch_repo(repo, ref, paths, run=subprocess.run):
    """Fetch multiple files from a git repo/ref in one sparse-checkout clone."""
    with tempfile.TemporaryDirectory(prefix="egern-git-") as tmp:
        patterns = "\n".join("/" + re.sub(r"([\\*?\[\]])", r"\\\1", p) for p in paths) + "\n"
        try:
            run(["git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--no-checkout",
                 "--single-branch", "--branch", ref, repo, tmp], check=True, capture_output=True, text=True)
            run(["git", "-C", tmp, "sparse-checkout", "set", "--no-cone", "--stdin"],
                input=patterns, check=True, capture_output=True, text=True)
            run(["git", "-C", tmp, "checkout", "--quiet"], check=True, capture_output=True, text=True)
        except (subprocess.CalledProcessError, OSError) as exc:
            detail = (exc.stderr or exc.stdout or str(exc)).strip() if isinstance(exc, subprocess.CalledProcessError) else str(exc)
            raise BuildError(f"Git fetch failed: {repo}@{ref}: {detail}") from None
        root = Path(tmp)
        contents = {}
        for rel in paths:
            target = root / rel
            if not target.is_file():
                raise BuildError(f"Missing file in {repo}@{ref}: {rel}")
            contents[rel] = target.read_text(encoding="utf-8-sig")
        return contents


def fetch_sources(entries, resolved_by_file, sources, *, repo_fetcher=fetch_repo, http_fetcher=download):
    """Fetch each git-backed source in one sparse clone and remaining unique URLs via HTTP."""
    by_repo = {}
    for entry in entries.values():
        items = entry["sources"] if isinstance(entry, dict) and "sources" in entry else [entry]
        for item in items:
            raw = item["source"] if isinstance(item, dict) else item
            prefix, _, path = raw.partition(":")
            src = sources.get(prefix)
            if src and src.get("repo") and src.get("ref"):
                url, _, _ = resolve(item, sources)
                by_repo.setdefault(prefix, {})[url] = (src.get("root", "") + path).lstrip("/")

    contents = {}
    for prefix, url_to_path in by_repo.items():
        src = sources[prefix]
        fetched = repo_fetcher(src["repo"], src["ref"], list(dict.fromkeys(url_to_path.values())))
        for url, rel in url_to_path.items():
            contents[url] = fetched[rel]

    for resolved in resolved_by_file.values():
        for url, _, _ in resolved:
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

    resolved_by_file = {name: resolve_all(entry, manifest["sources"]) for name, entry in entries.items()}
    extras_by_file = {name: parse_extra(entry) for name, entry in entries.items()}
    downloaded = fetch_sources(entries, resolved_by_file, manifest["sources"])

    outputs = {}  # convert everything before touching rules/
    for filename, entry in entries.items():
        resolved_sources = resolved_by_file[filename]
        force_no_resolve = entry.get("no_resolve") if isinstance(entry, dict) else None
        inputs = [
            (downloaded[url], filename if len(resolved_sources) == 1 else f"{filename} ({url})", skip_types, exclude)
            for url, skip_types, exclude in resolved_sources
        ]
        if extras_by_file[filename]:
            inputs.append(("\n".join(extras_by_file[filename]), f"{filename} (extra)", set(), set()))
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
