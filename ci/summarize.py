"""Publish unit test results (and any compiler errors) as GitHub annotations."""
import glob
import re
import xml.etree.ElementTree as ET


def annotate(level, title, message):
    message = message[:3500].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    print(f"::{level} title={title}::{message}")


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


run = skipped = 0
failures = []
for path in glob.glob("app/build/test-results/testDebugUnitTest/*.xml"):
    for case in ET.parse(path).getroot().iter("testcase"):
        run += 1
        if case.find("skipped") is not None:
            skipped += 1
        problem = case.find("failure")
        if problem is None:
            problem = case.find("error")
        if problem is not None:
            name = f"{case.get('classname').split('.')[-1]}.{case.get('name')}"
            failures.append(f"{name}\n{(problem.text or '')[:600]}")

level = "error" if failures else "notice" if run else "warning"
annotate(level, "Unit tests", f"{run} run, {len(failures)} failed, {skipped} skipped\n" + "\n".join(failures))

for path in ("/tmp/build.log", "/tmp/test.log"):
    log = read(path)
    if "BUILD FAILED" in log or re.search(r"^e: ", log, re.M):
        errors = re.findall(r"^e: .*", log, re.M)
        tail = log[log.find("BUILD FAILED") - 1500:] if not errors else "\n".join(errors)
        annotate("error", f"Gradle failure in {path}", tail)
