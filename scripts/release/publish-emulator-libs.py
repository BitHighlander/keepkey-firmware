#!/usr/bin/env python3
"""Publish the two emulator libraries and their version as one verified draft."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


TAG = "emulator-dylib-latest"
FILES = ("libkkemu-macos-arm64.dylib", "libkkemu-win-x64.dll", "VERSION.txt")


def gh(*args):
    return subprocess.check_output(["gh", *args])


def releases(api):
    # The tag lookup endpoint omits drafts. List all pages so a failed lookup
    # or an older release cannot be mistaken for a first publication.
    pages = json.loads(gh("api", api + "?per_page=100", "--paginate", "--slurp"))
    result = {}
    for page in pages:
        for release in page:
            tag = release["tag_name"]
            if tag.startswith(TAG):
                if tag in result:
                    raise RuntimeError("ambiguous rolling release: " + tag)
                result[tag] = release
    return result


def download(api, asset):
    return gh("api", f"{api}/assets/{asset['id']}", "-H", "Accept: application/octet-stream")


def published_number(api, release):
    versions = [a for a in release["assets"] if a["name"] == "VERSION.txt" and a["state"] == "uploaded"]
    if len(versions) != 1:
        raise RuntimeError("missing or ambiguous published VERSION.txt")
    fields = {}
    for line in download(api, versions[0]).decode().splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise RuntimeError("malformed published VERSION.txt")
        fields[key] = value
    if "run_number" in fields:
        if not re.fullmatch(r"[1-9][0-9]*", fields["run_number"]):
            raise RuntimeError("invalid published run number")
        return int(fields["run_number"])

    # The previous publisher recorded branch and commit but no run number.
    # Require its exact push history before replacing an unnumbered set.
    branch, sha = fields.get("branch"), fields.get("commit", "")
    if branch not in ("alpha", "develop") or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError("unknown legacy rolling release")
    runs = api.rsplit("/", 1)[0] + "/actions/workflows/ci.yml/runs"
    query = f"?event=push&status=success&branch={branch}&head_sha={sha}&per_page=100"
    pages = json.loads(gh("api", runs + query, "--paginate", "--slurp"))
    numbers = [run["run_number"] for page in pages for run in page["workflow_runs"]]
    if not numbers:
        raise RuntimeError("no successful CI push found for the published libraries")
    return max(numbers)


def retag(api, release, tag, draft):
    path = f"{api}/{release['id']}"
    try:
        updated = json.loads(gh("api", path, "-X", "PATCH", "-f", "tag_name=" + tag,
                                "-F", "draft=" + str(draft).lower()))
    except subprocess.CalledProcessError:
        # The request may have succeeded even if its response was lost.
        updated = json.loads(gh("api", path))
    if updated["tag_name"] != tag or updated["draft"] != draft:
        raise RuntimeError("failed to move rolling release to " + tag)
    return updated


def discard_draft(api, tag):
    try:
        draft = releases(api).get(tag)
        if draft and draft["draft"]:
            gh("api", f"{api}/{draft['id']}", "-X", "DELETE")
    except (subprocess.CalledProcessError, ValueError, RuntimeError):
        print("::warning::Could not clean up draft " + tag)


def publish(directory, notes):
    repo = os.environ["GITHUB_REPOSITORY"]
    api = f"repos/{repo}/releases"
    stage = TAG + "-stage-" + os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"]
    index = releases(api)
    previous = index.get(TAG)
    if not previous:
        # Recover a complete set parked by an interrupted handover.
        parked = [r for tag, r in index.items()
                  if r["draft"] and tag == f"{TAG}-previous-{r['id']}"]
        if len(parked) > 1:
            raise RuntimeError("ambiguous previous rolling release")
        if parked:
            previous = retag(api, parked[0], TAG, False)
    if previous and (previous["draft"] or previous.get("immutable")):
        raise RuntimeError("the rolling release is not a mutable published release")
    number = int(os.environ["GITHUB_RUN_NUMBER"])
    if previous and number <= published_number(api, previous):
        print(f"::notice::Skipping rolling run {number}, already published or superseded")
        return
    if stage in index:
        raise RuntimeError("staging release already exists")
    paths = [directory / name for name in FILES]
    if any(p.is_symlink() or not p.is_file() or not p.stat().st_size for p in paths):
        raise RuntimeError("missing or invalid rolling release assets")
    version = (directory / "VERSION.txt").read_text().splitlines()
    if [line for line in version if line.startswith("run_number=")] != [f"run_number={number}"]:
        raise RuntimeError("rolling VERSION.txt does not identify this run")
    backup = None
    published = False
    try:
        gh("release", "create", stage, *map(str, paths), "--repo", repo, "--draft", "--prerelease",
           "--target", os.environ["GITHUB_SHA"], "--title", "Emulator libraries (rolling)", "--notes", notes)
        candidate = releases(api)[stage]
        assets = candidate["assets"]
        if (not candidate["draft"] or not candidate["prerelease"] or
                sorted(a["name"] for a in assets) != sorted(FILES)):
            raise RuntimeError("unexpected rolling draft or asset set")
        for asset in assets:
            if (asset["state"] != "uploaded" or
                    download(api, asset) != (directory / asset["name"]).read_bytes()):
                raise RuntimeError("rolling upload mismatch: " + asset["name"])

        # GitHub has no multi-asset swap. Only move intact releases by ID.
        # Never overwrite an individual file on the published release.
        if previous:
            backup = f"{TAG}-previous-{previous['id']}"
            retag(api, previous, backup, True)
        retag(api, candidate, TAG, False)
        published = True
    finally:
        if not published:
            if backup:
                retag(api, previous, TAG, False)
            discard_draft(api, stage)
    if backup:
        discard_draft(api, backup)


if __name__ == "__main__":
    publish(Path("release-dylib"), sys.argv[1])
