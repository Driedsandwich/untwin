#!/usr/bin/env python3
"""Check an untwin JSON report against the joined pages-first and pages-second lists."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys


EXPECTED = {
    "write_new_bytes": ("kw-first", "rewritten"),
    "write_same_bytes": ("kw-first", "same"),
    "write_then_free": None,
    "only_read": None,
    "write_in_second_process": ("kw-second", "few_words"),
}
PAGES = {
    "write_new_bytes": 1000, "write_same_bytes": 700, "write_then_free": 400,
    "only_read": 4000, "write_in_second_process": 300,
}
COLUMNS = (
    "Expected", "Matched", "Missing", "Wrong writer", "Unnamed",
    "Wrong owner", "Wrong change", "Unexpected",
)


def load_expected(path):
    pages = {}
    with path.open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            function, pfn_text = line.split()
            if function not in EXPECTED or not pfn_text.isascii() or not pfn_text.isdecimal():
                raise ValueError(f"invalid page entry on line {number}")
            pfn = int(pfn_text)
            if pfn <= 0 or pfn in pages:
                raise ValueError(f"invalid or repeated page number on line {number}")
            pages[pfn] = function
    if Counter(pages.values()) != PAGES:
        raise ValueError("the page list does not have the expected number of pages per function")
    return pages


def load_report(path):
    with path.open(encoding="utf-8") as source:
        report = json.load(source)
    if not isinstance(report, dict) or report.get("complete") is not True:
        raise ValueError("a complete report is required")
    if not isinstance(report.get("pages"), list):
        raise ValueError("the report has no page array")
    pages = {}
    for page in report["pages"]:
        pfn = page["pfn"]
        symbol = page["writer"]["sym"]
        if type(pfn) is not int or pfn < 0 or pfn in pages:
            raise ValueError("invalid or repeated page number in the report")
        if symbol is not None and not isinstance(symbol, str):
            raise ValueError("a writer symbol must be a string or null")
        pages[pfn] = page
    late_row = any(row["writer"]["sym"] == "write_too_late" for row in report.get("rows", []))
    return pages, late_row


def check(expected, pages, late_row):
    counts = {function: Counter() for function in EXPECTED}
    freed_seen = freed_original = 0
    for pfn, function in expected.items():
        row = counts[function]
        row["Expected"] += 1
        page = pages.get(pfn)
        if function == "only_read":
            row["Matched" if page is None else "Unexpected"] += 1
        elif page is None:
            row["Missing"] += 1
        else:
            writer = page["writer"]
            symbol = writer["sym"]
            if writer.get("space") != "user" or writer.get("map") != "/known_writers":
                symbol = f"{symbol} elsewhere" if symbol else None
            if symbol != function:
                row["Unnamed" if symbol is None else "Wrong writer"] += 1
            details = EXPECTED[function]
            reported_owner = page.get("owner")
            if function == "write_then_free":
                freed_seen += 1
                freed_original += (
                    isinstance(reported_owner, dict) and reported_owner.get("comm") == "kw-first"
                )
            owner_matches = change_matches = True
            if details is not None:
                owner, change = details
                owner_matches = (
                    isinstance(reported_owner, dict) and reported_owner.get("comm") == owner
                )
                change_matches = page.get("versus_fork") == change
                row["Wrong owner"] += not owner_matches
                row["Wrong change"] += not change_matches
            row["Matched"] += symbol == function and owner_matches and change_matches

    extra = Counter()
    page_tables = Counter()
    late_pages = 0
    for pfn, page in pages.items():
        writer = page["writer"]
        symbol = writer["sym"]
        late_pages += symbol == "write_too_late"
        if (
            pfn not in expected
            and symbol
            and symbol.startswith("write_")
            and writer.get("space") != "kernel"
        ):
            # The CPU marks a page dirty in the page table, so a store also writes that page.
            is_table = page.get("owner") == "kernel:pgtable"
            (page_tables if is_table else extra)[symbol] += 1

    rows = [("Function", *COLUMNS)]
    for function, row in counts.items():
        rows.append((function, *(str(row[column]) for column in COLUMNS)))
    widths = [max(map(len, column)) for column in zip(*rows)]
    for name, *values in rows:
        print(name.ljust(widths[0]), *(value.rjust(width) for value, width in zip(values, widths[1:])))
    print(f"write_then_free: owner and byte changes not checked. Observed owner kw-first on "
          f"{freed_original} of {freed_seen} reported pages.")
    print(f"Page tables written by the same stores: {sum(page_tables.values())}")
    print(f"Unexpected pages with write_ symbols: {sum(extra.values())}")
    for symbol, count in sorted(extra.items()):
        print(f"  {symbol}: {count}")
    print(f"Pages attributed to write_too_late: {late_pages}")
    if late_row:
        print("A report row names write_too_late.")
    all_matched = all(row["Matched"] == row["Expected"] for row in counts.values())
    return 0 if all_matched and not (extra or late_pages or late_row) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("page_list", type=Path)
    args = parser.parse_args()
    try:
        expected = load_expected(args.page_list)
        pages, late_row = load_report(args.report)
        return check(expected, pages, late_row)
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"check_known: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
