"""Isolated regular-expression search over a fixed list of workspace files.

Run as a separate interpreter (``python -I -S search_worker.py``) by
``evidence.run_search_batch``; the parent enforces a hard wall-clock timeout and
kills this process if a pattern backtracks catastrophically. Uses only the
standard library and reads only the files it is given (already resolved inside
the evidence root by the parent). Input and output are JSON on stdin/stdout.
"""

import fnmatch
import json
import re
import sys

MAX_MATCHED_PATHS = 50


def glob_matches(path, pattern):
    if pattern in ("", "*", "**", "**/*"):
        return True
    if fnmatch.fnmatchcase(path, pattern):
        return True
    trimmed = pattern
    while trimmed.startswith("**/"):
        trimmed = trimmed[3:]
        if fnmatch.fnmatchcase(path, trimmed):
            return True
    return "/" not in pattern and fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)


def main():
    request = json.loads(sys.stdin.read())
    root = request["root"]
    files = request["files"]
    budget = int(request["budget_bytes"])
    max_file_bytes = int(request["max_file_bytes"])
    searches = []
    for item in request["searches"]:
        searches.append(
            {
                "id": item["id"],
                "regex": re.compile(item["pattern"], re.MULTILINE),
                "glob": item.get("path_glob") or "**",
                "matches": [],
                "match_count": 0,
                "files_scanned": 0,
            }
        )
    scanned_bytes = 0
    truncated = False
    skipped_binary = 0
    for relative in files:
        interested = [search for search in searches if glob_matches(relative, search["glob"])]
        if not interested:
            continue
        try:
            with open(f"{root}/{relative}", "rb") as handle:
                data = handle.read(max_file_bytes + 1)
        except OSError:
            continue
        if len(data) > max_file_bytes:
            continue
        if b"\x00" in data[:8192]:
            skipped_binary += 1
            continue
        if scanned_bytes + len(data) > budget:
            truncated = True
            break
        scanned_bytes += len(data)
        text = data.decode("utf-8", errors="replace")
        for search in interested:
            search["files_scanned"] += 1
            if search["regex"].search(text):
                search["match_count"] += 1
                if len(search["matches"]) < MAX_MATCHED_PATHS:
                    search["matches"].append(relative)
    json.dump(
        {
            "scanned_bytes": scanned_bytes,
            "truncated": truncated,
            "skipped_binary": skipped_binary,
            "results": {
                search["id"]: {
                    "matches": search["matches"],
                    "match_count": search["match_count"],
                    "files_scanned": search["files_scanned"],
                }
                for search in searches
            },
        },
        sys.stdout,
    )


if __name__ == "__main__":
    main()
