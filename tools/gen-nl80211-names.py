#!/usr/bin/env python3
"""Regenerate crates/awdl-nl80211/src/names.rs from a Linux <linux/nl80211.h>.

Usage: tools/gen-nl80211-names.py PATH/TO/linux/nl80211.h > crates/awdl-nl80211/src/names.rs

The Android NDK ships the header under
toolchains/llvm/prebuilt/<host>/sysroot/usr/include/linux/nl80211.h.
"""
import re
import sys


def enumerators(src, name):
    body = re.search(r"enum %s\s*\{(.*?)\};" % name, src, re.S).group(1)
    value, known = -1, {}
    for item in (x.strip() for x in body.split(",")):
        if not item:
            continue
        if "=" in item:
            key, expr = (s.strip() for s in item.split("=", 1))
            minus_one = re.fullmatch(r"(\w+)\s*-\s*1", expr)
            if minus_one:
                value = known[minus_one.group(1)] - 1
            else:
                value = known[expr] if expr in known else int(expr, 0)
        else:
            key, value = item, value + 1
        known[key] = value
        yield key, value


def table(src, enum, prefix, const):
    names = {}
    for key, value in enumerators(src, enum):
        if key.startswith(("__", "NUM_")) or key.endswith(("_MAX", "_INVALID", "_UNSPEC")):
            continue
        names.setdefault(value, key[len(prefix):])
    lines = [f"pub(crate) const {const}: &[(u32, &str)] = &["]
    lines += [f'    ({v}, "{names[v]}"),' for v in sorted(names)]
    return "\n".join(lines + ["];", ""])


def main():
    src = re.sub(r"/\*.*?\*/", "", open(sys.argv[1]).read(), flags=re.S)
    print("// Generated from the Linux UAPI header <linux/nl80211.h> by")
    print("// tools/gen-nl80211-names.py. Do not edit by hand.")
    print()
    print(table(src, "nl80211_commands", "NL80211_CMD_", "COMMANDS"))
    print(table(src, "nl80211_iftype", "NL80211_IFTYPE_", "IFTYPES"))
    print(table(src, "nl80211_ext_feature_index", "NL80211_EXT_FEATURE_", "EXT_FEATURES"), end="")


if __name__ == "__main__":
    main()
