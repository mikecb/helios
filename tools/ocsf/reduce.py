#!/usr/bin/env python3
"""Reduces a compiled OCSF schema to what Helios embeds.

The OCSF schema is published as source (github.com/ocsf/ocsf-schema) and turned
into one document by the project's own compiler
(github.com/ocsf/ocsf-schema-compiler, Python 3.14):

    ocsf-schema-compiler path/to/ocsf-schema > compiled.json
    tools/ocsf/reduce.py compiled.json > crates/helios-ocsf/schema/1.9.0.json

Helios needs the names, types and enumerations, and none of the prose, so this
drops the descriptions, references and display hints. What is left is about a
tenth of the size.
"""

import json
import sys

REQUIREMENT = {"required": "req", "recommended": "rec"}


def attribute(a):
    out = {}
    if a["type"] == "object_t":
        out["o"] = a["object_type"]
    else:
        out["t"] = a["type"]
    if a.get("is_array"):
        out["a"] = True
    if a.get("requirement") in REQUIREMENT:
        out["r"] = REQUIREMENT[a["requirement"]]
    if a.get("sibling"):
        out["s"] = a["sibling"]
    if isinstance(a.get("enum"), dict):
        out["e"] = {k: v.get("caption", "") for k, v in a["enum"].items()}
    return out


def attributes(owner):
    return {name: attribute(a) for name, a in owner["attributes"].items()}


def main():
    compiled = json.load(open(sys.argv[1]))
    types = {}
    for name, t in compiled["dictionary"]["types"]["attributes"].items():
        entry = {}
        if "type" in t:
            entry["base"] = t["type"]
        if "observable" in t:
            entry["observable"] = t["observable"]
        types[name] = entry
    objects = {
        name: {"caption": o["caption"], "attrs": attributes(o)}
        for name, o in compiled["objects"].items()
    }
    classes = {
        name: {
            "uid": c["uid"],
            "caption": c["caption"],
            "category_uid": c.get("category_uid", 0),
            "category": c.get("category_name", ""),
            "attrs": attributes(c),
        }
        for name, c in compiled["classes"].items()
    }
    out = {
        "version": compiled["version"],
        "types": types,
        "objects": objects,
        "classes": classes,
    }
    # One class, object or type to a line: small, and a new version of OCSF
    # still shows as a diff of the lines that changed.
    dump = lambda v: json.dumps(v, sort_keys=True, separators=(",", ":"))
    w = sys.stdout.write
    w("{\n")
    w(f'"version":{dump(out["version"])},\n')
    for i, section in enumerate(("types", "objects", "classes")):
        w(f'"{section}":{{\n')
        w(",\n".join(f"{dump(k)}:{dump(v)}" for k, v in sorted(out[section].items())))
        w("\n}" + ("," if i < 2 else "") + "\n")
    w("}\n")


if __name__ == "__main__":
    main()
