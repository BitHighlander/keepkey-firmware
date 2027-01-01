"""Partition pytest's complete collection and reassemble verified broad-suite JUnit."""
import argparse
import json
import math
import os
from pathlib import Path
import runpy
import xml.etree.ElementTree as ET


def manifest(nodes, index, count):
    if not 0 <= index < count <= len(nodes):
        raise ValueError("invalid or empty pytest shard")
    return dict(index=index, count=count, collected=nodes, assigned=nodes[index::count])


class SubtestCount:
    """Pytest 9 counts passing subtests in tests= without adding testcase nodes."""
    def __init__(self):
        self.passed = 0

    def pytest_runtest_logreport(self, report):
        if (report.when == "call" and report.passed and
                type(report).__name__ == "SubtestReport"):
            self.passed += 1


def pytest_collection_modifyitems(session, items):
    index = int(os.environ["KK_SHARD_INDEX"])
    count = int(os.environ["KK_SHARD_COUNT"])
    session.kk_shard = manifest([item.nodeid for item in items], index, count)
    session.kk_subtests = SubtestCount()
    session.config.pluginmanager.register(session.kk_subtests)
    omitted = [item for i, item in enumerate(items) if i % count != index]
    items[:] = items[index::count]
    if omitted:
        session.config.hook.pytest_deselected(items=omitted)


def pytest_sessionfinish(session, exitstatus):
    if hasattr(session, "kk_shard"):
        path = Path(os.environ["KK_SHARD_MANIFEST"])
        if session.kk_subtests.passed:
            session.kk_shard["passed_subtests"] = session.kk_subtests.passed
        path.write_text(json.dumps(dict(session.kk_shard, exitstatus=int(exitstatus))))


def identity(nodeid):
    # Match pytest's JUnit naming. Parameters can themselves contain :: and /.
    base, bracket, params = nodeid.partition("[")
    path, *names = base.split("::")
    if not path.endswith(".py") or not names or not all(names):
        raise ValueError("invalid pytest nodeid: %r" % nodeid)
    classname = ".".join([path[:-3].replace("/", ".")] + names[:-1])
    return classname, names[-1] + bracket + params


def merge(parts, count, output):
    # Load the report policy only in the merger, outside pytest workers.
    report = Path(__file__).resolve().parents[1] / "generate-test-report.py"
    case_status = runpy.run_path(str(report))["case_status"]
    workers = [parts / ("broad-%d" % i) for i in range(count)]
    if not workers or set(parts.glob("broad-*")) != set(workers):
        raise ValueError("missing or unexpected broad shard")
    ordered = None
    elapsed = 0
    skipped = 0
    for index, worker in enumerate(workers):
        path = worker / "python-keepkey" / "junit.xml"
        metadata = worker / "manifest.json"
        status = path.with_name("status")
        if (list(worker.rglob("*.xml")) != [path] or
                list(worker.rglob("manifest.json")) != [metadata] or
                not status.is_file() or status.read_text().strip() != "0"):
            raise ValueError("missing, unexpected or failed worker input in %s" % worker)
        data = json.loads(metadata.read_text())
        if ordered is None:
            nodes = data["collected"]
            if not isinstance(nodes, list) or not all(isinstance(n, str) for n in nodes):
                raise ValueError("invalid pytest collection")
            expected = [identity(n) for n in nodes]
            if len(set(expected)) != len(nodes):
                raise ValueError("duplicate pytest identity")
            ordered = [None] * len(nodes)
        # JSON true and 2.0 compare equal to 1 and 2: require real integers.
        passed_subtests = data.pop("passed_subtests", 0)
        if (type(passed_subtests) is not int or passed_subtests < 0 or
                any(type(data.get(k)) is not int for k in ("index", "count", "exitstatus")) or
                data != dict(manifest(nodes, index, count), exitstatus=0)):
            raise ValueError("failed shard or inconsistent collection/assignment in %s" % worker)

        root = ET.parse(path).getroot()
        suite = root[0] if root.tag == "testsuites" and len(root) == 1 else root
        cases = suite.findall("testcase")
        if (suite.tag != "testsuite" or len(suite) != len(cases) or
                list(suite.iter("testcase")) != cases or suite.find(".//testsuite") is not None or
                [(c.get("classname"), c.get("name")) for c in cases] != expected[index::count]):
            raise ValueError("JUnit does not match assigned tests in %s" % path)
        skips = sum(case_status(c) == "skip" for c in cases)
        counts = dict(tests=len(cases) + passed_subtests, skipped=skips, failures=0, errors=0)
        duration = float(suite.get("time", "0"))
        if (not math.isfinite(duration) or duration < 0 or
                any(suite.get(k) != str(v) for k, v in counts.items()) or
                suite.find(".//error") is not None or suite.find(".//failure") is not None):
            raise ValueError("failed or inconsistent JUnit in %s" % path)
        ordered[index::count] = cases
        elapsed += duration
        skipped += skips
    if not math.isfinite(elapsed):
        raise ValueError("merged JUnit duration overflows")

    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", name="pytest", tests=str(len(ordered)),
                          skipped=str(skipped), failures="0", errors="0", time="%.3f" % elapsed)
    suite.extend(ordered)
    output.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(output, encoding="utf-8", xml_declaration=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parts", type=Path, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        merge(args.parts, args.count, args.output)
    except (ValueError, OSError, KeyError, TypeError, ET.ParseError) as exc:
        parser.error(str(exc))
