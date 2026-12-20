#!/usr/bin/env python3
"""Rewrites the starter's aggregate JaCoCo report for Coveralls: python3 -I flatten-jacoco.py <in.xml> <out.xml>.

Coveralls reads only /report/package, but report-aggregate nests packages in one <group> per module; this moves them
to the top and prefixes each with its module's source directory, so the paths are relative to the repository root.
"""
import pathlib
import sys
import xml.etree.ElementTree as ET

source, target = sys.argv[1], sys.argv[2]
root = pathlib.Path(__file__).resolve().parents[3]
report = ET.parse(source).getroot()
files = 0
for group in report.findall("group"):
    for package in group.findall("package"):
        package.set("name", f"{group.get('name')}/src/main/java/{package.get('name')}")
        for sourcefile in package.findall("sourcefile"):
            path = root / package.get("name") / sourcefile.get("name")
            if not path.is_file():
                sys.exit(f"no source file for the report entry {path}")
            files += 1
        report.append(package)
    report.remove(group)
if files == 0:
    sys.exit(f"no source files in {source}")
ET.ElementTree(report).write(target, encoding="UTF-8", xml_declaration=True)
print(f"{files} source files written to {target}")
