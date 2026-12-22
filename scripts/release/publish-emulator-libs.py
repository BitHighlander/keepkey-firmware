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
# Every line the CI workflow writes to a numbered VERSION.txt.
IDENTITY = {"firmware_version", "commit", "branch", "run_number", "built_at"}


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


def version_fields(text, kind):
    # The one parser for both the staged and the published VERSION.txt.
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in fields:
            raise RuntimeError("malformed %s VERSION.txt" % kind)
        fields[key] = value
    # A numbered VERSION.txt names the complete build identity. The older
    # unnumbered format is resolved separately in published_number().
    if "run_number" in fields and (
            set(fields) != IDENTITY or not all(fields.values()) or
            fields["branch"] not in ("alpha", "develop") or
            not re.fullmatch(r"[0-9a-f]{40}", fields["commit"]) or
            not re.fullmatch(r"[1-9][0-9]*", fields["run_number"])):
        raise RuntimeError("incomplete or invalid %s VERSION.txt identity" % kind)
    return fields


def complete(release):
    # Exactly the published file set, each one uploaded and nonempty.
    assets = release["assets"]
    return (sorted(a["name"] for a in assets) == sorted(FILES) and
            all(a["state"] == "uploaded" and a["size"] > 0 for a in assets))


def published_number(api, release):
    versions = [a for a in release["assets"] if a["name"] == "VERSION.txt" and a["state"] == "uploaded"]
    if len(versions) != 1:
        raise RuntimeError("missing or ambiguous published VERSION.txt")
    fields = version_fields(download(api, versions[0]).decode(), "published")
    if "run_number" in fields:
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
        moved = updated["tag_name"] == tag and updated["draft"] == draft
    except (subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        moved = False
    if not moved:
        # The request may have succeeded even if its response was lost or
        # malformed. Read the release back by ID before deciding.
        updated = json.loads(gh("api", path))
    if updated["tag_name"] != tag or updated["draft"] != draft:
        raise RuntimeError("failed to move rolling release to " + tag)
    return updated


def move_tag(api, sha):
    # Publishing under an existing tag ignores --target, so the rolling tag
    # would keep naming the first commit ever published. Point it at the
    # commit these binaries were built from. The assets are already live, so
    # a failure here only leaves the tag behind: warn, never roll back.
    ref = api.rsplit("/", 1)[0] + "/git/refs/tags/" + TAG
    try:
        moved = json.loads(gh("api", ref, "-X", "PATCH", "-f", "sha=" + sha, "-F", "force=true"))
        if moved["object"]["sha"] != sha:
            raise RuntimeError("tag not moved")
    except (subprocess.CalledProcessError, ValueError, KeyError, TypeError, RuntimeError):
        print("::warning::Could not move tag " + TAG + " to " + sha)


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
    # Check the live release before deleting anything.
    if previous and (previous["draft"] or previous.get("immutable")):
        raise RuntimeError("the rolling release is not a mutable published release")
    # The concurrency lock admits one publisher, so every staging draft was
    # left by an interrupted run. Remove them before staging another.
    for tag, release in list(index.items()):
        if release["draft"] and tag.startswith(TAG + "-stage-"):
            gh("api", f"{api}/{release['id']}", "-X", "DELETE")
            del index[tag]
    parked = [r for tag, r in index.items()
              if r["draft"] and tag == f"{TAG}-previous-{r['id']}"]
    if previous:
        # A live set makes every parked backup stale (a failed cleanup left
        # it). Remove them before parking the live set, so no interruption
        # can ever leave two backups and no live release.
        for stale in parked:
            gh("api", f"{api}/{stale['id']}", "-X", "DELETE")
    elif len(parked) > 1:
        raise RuntimeError("ambiguous previous rolling release")
    elif parked and not complete(parked[0]):
        # An incomplete set is no rollback target. Drop it and publish a
        # verified set in its place.
        gh("api", f"{api}/{parked[0]['id']}", "-X", "DELETE")
    elif parked:
        # Recover a complete set parked by an interrupted handover. Check it
        # while it is still a draft: never publish an unverified backup.
        if not parked[0]["prerelease"]:
            raise RuntimeError("parked rolling release is not a prerelease")
        published_number(api, parked[0])
        previous = retag(api, parked[0], TAG, False)
    number = int(os.environ["GITHUB_RUN_NUMBER"])
    # Only a complete set counts as published. Any verified set replaces an
    # incomplete one, which is also parked and restored if this run fails.
    if previous and complete(previous) and number <= published_number(api, previous):
        print(f"::notice::Skipping rolling run {number}, already published or superseded")
        return
    if stage in index:
        raise RuntimeError("staging release already exists")
    paths = [directory / name for name in FILES]
    if any(p.is_symlink() or not p.is_file() or not p.stat().st_size for p in paths):
        raise RuntimeError("missing or invalid rolling release assets")
    version = version_fields((directory / "VERSION.txt").read_text(), "rolling")
    if (version.get("run_number") != str(number) or
            version.get("commit") != os.environ["GITHUB_SHA"] or
            version.get("branch") != os.environ["GITHUB_REF_NAME"]):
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
    move_tag(api, os.environ["GITHUB_SHA"])
    if backup:
        discard_draft(api, backup)


if __name__ == "__main__":
    publish(Path("release-dylib"), sys.argv[1])
