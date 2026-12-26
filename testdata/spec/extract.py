#!/usr/bin/env python3
"""Extracts the examples of the specifications in spec/ to this directory. See README.md.

Each example is a range of lines of one specification. The text of a specification is that of its PDF, so what the layout
did to it is undone in the same way for each: the indentation is removed, blank lines are dropped, and a value that was
broken after a hyphen is joined again. Whatever else has to change for an example to be used is in its "repairs", each
with the reason, so that nothing is corrected silently.
"""

import json
import pathlib
import re
import sys
import textwrap

HERE = pathlib.Path(__file__).resolve().parent
SPEC = HERE.parent.parent / "spec"


def extract(example):
    lines = (SPEC / example["spec"]).read_text(encoding="utf-8").replace("\f", "\n").split("\n")
    first, last = example["lines"]
    text = "\n".join(line for line in lines[first - 1 : last] if line.strip())
    text = re.sub(r"-\n\s*", "-", textwrap.dedent(text))

    for repair in example.get("repairs", []):
        if repair["old"] not in text:
            raise SystemExit(f"{example['name']}: {repair['old']!r} is not in the example")
        text = text.replace(repair["old"], repair["new"])

    if example.get("join"):
        text = re.sub(r"\s+", "", text)

    return text.strip() + "\n"


def main():
    check = sys.argv[1:] == ["--check"]
    failed = False
    for example in json.loads((HERE / "examples.json").read_text(encoding="utf-8")):
        path, text = HERE / example["name"], extract(example)
        if not check:
            path.write_text(text, encoding="utf-8")
        elif not path.is_file() or path.read_text(encoding="utf-8") != text:
            print(f"{example['name']} is not what the specification has", file=sys.stderr)
            failed = True
    sys.exit(failed)


if __name__ == "__main__":
    main()
