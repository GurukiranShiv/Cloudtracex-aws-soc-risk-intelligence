#!/usr/bin/env python3
"""
Download real public AWS security input data for CloudSentinelX.

This script does not generate fake sample data. It downloads public datasets/references
that can legally be used for security research and portfolio demonstrations.
"""
from __future__ import annotations
import argparse
import json
import tarfile
from pathlib import Path
from typing import Iterable
import requests

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ROOT / "inputs"

GITHUB_API = "https://api.github.com/repos/invictus-ir/aws_dataset/contents/CloudTrail?ref=main"
RAW_BASE = "https://raw.githubusercontent.com/invictus-ir/aws_dataset/refs/heads/main/CloudTrail/"
FLAWS_TAR = "http://summitroute.com/downloads/flaws_cloudtrail_logs.tar"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _download(url: str, dest: Path, timeout: int = 90) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with requests.get(url, stream=True, timeout=timeout) as r:
        r.raise_for_status()
        with dest.open("wb") as f:
            for chunk in r.iter_content(chunk_size=1024 * 128):
                if chunk:
                    f.write(chunk)


def download_invictus(limit: int) -> None:
    dest = INPUTS / "cloudtrail" / "invictus_aws_dataset"
    dest.mkdir(parents=True, exist_ok=True)
    print(f"[+] Querying GitHub API: {GITHUB_API}")
    data = requests.get(GITHUB_API, timeout=60).json()
    if not isinstance(data, list):
        raise RuntimeError(f"Unexpected GitHub API response: {data}")
    files = [item for item in data if item.get("name", "").endswith(".json")]
    if limit:
        files = files[:limit]
    for item in files:
        name = item["name"]
        url = item.get("download_url") or RAW_BASE + name
        print(f"    downloading {name}")
        _download(url, dest / name)
    manifest = {
        "source": "https://github.com/invictus-ir/aws_dataset",
        "description": "CloudTrail events from a Stratus Red Team AWS attack simulation",
        "files_downloaded": len(files),
    }
    (dest / "SOURCE_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[+] Saved {len(files)} CloudTrail files to {dest}")


def download_flaws(include_large: bool) -> None:
    if not include_large:
        print("[!] flAWS dataset is large (~240MB). Re-run with --include-large to download it.")
        return
    dest = INPUTS / "cloudtrail" / "flaws_cloudtrail"
    archive = dest / "flaws_cloudtrail_logs.tar"
    print(f"[+] Downloading large flAWS CloudTrail dataset from {FLAWS_TAR}")
    _download(FLAWS_TAR, archive, timeout=600)
    extract_dir = dest / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)
    print("[+] Extracting tar archive")
    with tarfile.open(archive) as tf:
        def safe_members(members):
            for member in members:
                target = extract_dir / member.name
                if not str(target.resolve()).startswith(str(extract_dir.resolve())):
                    raise RuntimeError(f"Unsafe tar path: {member.name}")
                yield member
        tf.extractall(extract_dir, members=safe_members(tf.getmembers()))
    manifest = {
        "source": "https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/",
        "download_url": FLAWS_TAR,
        "description": "Anonymized CloudTrail logs from the public flAWS AWS security training environment",
    }
    (dest / "SOURCE_MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def download_kev() -> None:
    dest = INPUTS / "threatintel" / "cisa_kev.json"
    print(f"[+] Downloading CISA KEV catalog: {CISA_KEV}")
    _download(CISA_KEV, dest)


def main() -> None:
    parser = argparse.ArgumentParser(description="Download public CloudSentinelX inputs")
    parser.add_argument("--source", choices=["all", "invictus", "flaws", "kev"], default="all")
    parser.add_argument("--limit", type=int, default=40, help="Number of Invictus CloudTrail files to download; 0 = all")
    parser.add_argument("--include-large", action="store_true", help="Download large optional datasets such as flAWS CloudTrail tar")
    args = parser.parse_args()

    if args.source in {"all", "invictus"}:
        download_invictus(args.limit)
    if args.source in {"all", "kev"}:
        download_kev()
    if args.source in {"all", "flaws"}:
        download_flaws(args.include_large)
    print("[+] Done. Start the app and refresh the dashboard.")


if __name__ == "__main__":
    main()
