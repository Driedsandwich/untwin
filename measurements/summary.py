#!/usr/bin/env python3
"""Recompute the numbers in the README from the saved reports: python3 summary.py"""
import collections, json, pathlib, statistics, tarfile

ARCHIVE = pathlib.Path(__file__).with_name("virtax-0.1.26.tar.xz")


def symbol(page):
    return page["writer"].get("sym") or "unknown"


with tarfile.open(ARCHIVE) as tar:
    text = {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers()}

for name in ("redis-compare-1.json", "redis-compare-2.json", "python-compare.json",
             "postgres-compare-1.json", "postgres-compare-2.json"):
    idle, before, after, idle_after = json.loads(text[name])["samples"]
    print(name)
    for label, arm in (("before", before), ("idle", idle), ("after", after), ("idle after", idle_after)):
        print(f"  {label:<11} median {statistics.median(arm):>7,.0f}  range {min(arm):,}-{max(arm):,}")
    was = statistics.median(before) - statistics.median(idle)
    now = statistics.median(after) - statistics.median(idle_after)
    print(f"  idle taken off: {was:,.0f} -> {now:,.0f}, {100 * (was - now) / was:.1f}% fewer")

for name, sym in (("redis-get.jsonl", "lookupKey"), ("redis-no-touch.jsonl", "lookupKey"), ("redis-sleep.jsonl", "lookupKey"),
                  ("python-list.jsonl", "_PyEval_EvalFrameDefault"), ("postgres-cold.jsonl", "clear_page_erms"),
                  ("postgres-warm.jsonl", "clear_page_erms"), ("postgres-default.jsonl", "clear_page_erms")):
    print(name)
    for line in text[name].splitlines():
        run = json.loads(line)
        # Every page is in the report, so nothing here depends on its own totals.
        pages = collections.Counter(symbol(p) for p in run["pages"])
        same = sum(symbol(p) == sym and p["versus_fork"] == "same" for p in run["pages"])
        grown = len(run["pages"])
        assert grown == run["grown"] and run["lost"] == 0
        if name.startswith("postgres"):
            kernel = sum(n for s, n in pages.items() if s.startswith(("clear_page", "copy_mc")))
            cache = sum(p["owner"] == "kernel:pagecache" for p in run["pages"])
            print(f"  cleared or copied by the kernel {kernel:,} ({100 * kernel / grown:.0f}%), owned by the page cache {cache:,} ({100 * cache / grown:.0f}%)")
        print(f"  {grown:,} pages, {sym} {pages[sym]:,} ({100 * pages[sym] / grown:.0f}%), "
              f"{same:,} of them with the same bytes, {run['unnamed']:,} with no writer")
