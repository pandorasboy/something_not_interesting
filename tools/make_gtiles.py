#!/usr/bin/env python3
"""Generate a local Growtopia tile layout from a JSON grid of item IDs."""

import argparse
import json
from pathlib import Path
import re
from struct import Struct

HEADER = Struct("<4sBBHHHI")
CELL = Struct("<5H2B4I")
STACK = Struct("<IHH")
DISPLAYS = {"none": 0, "block": 1, "shelf": 2, "unavailable": 3}
BOXES = {1422, 2488}
MAX_STACKS = 16384


def integer(value, maximum, name):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer from 0 to {maximum}")
    return value


def encode_cell(value):
    if type(value) is int:
        value = {"foreground": value}
    if not isinstance(value, dict):
        raise ValueError("A tile must be an item ID or an object")
    supported = {"foreground", "background", "flags", "visual", "background_visual",
                 "extra_tag", "display", "items"}
    if value.keys() - supported:
        raise ValueError(f"Unknown tile fields: {sorted(value.keys() - supported)}")
    fg, bg, flags, visual, bg_visual = (
        integer(value.get(key, default), 65535, key) for key, default in
        (("foreground", 0), ("background", 0), ("flags", 0), ("visual", 65535),
         ("background_visual", 65535))
    )
    if fg == 65535 or bg == 65535:
        raise ValueError("65535 is reserved for missing items in the preview")
    tag = integer(value.get("extra_tag", 0), 255, "extra_tag")
    kind = value.get("display", "none")
    if not isinstance(kind, str) or kind not in DISPLAYS:
        raise ValueError("Unknown display type")
    items = value.get("items", [])
    limit = {"block": 1, "shelf": 4}.get(kind, 0)
    if not isinstance(items, list) or len(items) > limit or (limit and not fg):
        raise ValueError("Display Block takes one item and Display Shelf takes up to four")
    items = [integer(item, 65534, "display item") for item in items]
    return fg, CELL.pack(fg, bg, flags, visual, bg_visual, tag, DISPLAYS[kind],
                         *(items + [0] * (4 - len(items))))


def encode_layout(document):
    if not isinstance(document, dict):
        raise ValueError("The layout must be a JSON object")
    rows = document.get("tiles")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 256 or not isinstance(rows[0], list):
        raise ValueError("tiles must be a nonempty array of up to 256 rows")
    width, height = len(rows[0]), len(rows)
    if not 1 <= width <= 256 or any(not isinstance(row, list) or len(row) != width for row in rows):
        raise ValueError("Each row must have the same width from 1 to 256")
    raw_name = document.get("name", "World")
    if not isinstance(raw_name, str):
        raise ValueError("name must be a string")
    name = re.sub(r"[^A-Za-z0-9_ -]", "_", raw_name[:64]).encode("ascii") or b"World"
    cells = [encode_cell(value) for row in rows for value in row]
    objects = document.get("display_stacks", [])
    if not isinstance(objects, list) or len(objects) > MAX_STACKS:
        raise ValueError(f"display_stacks must contain at most {MAX_STACKS} entries")
    stacks = []
    for record in objects:
        if not isinstance(record, dict) or set(record) != {"x", "y", "item", "count"}:
            raise ValueError("A display stack requires x, y, item, and count")
        x = integer(record["x"], width - 1, "x")
        y = integer(record["y"], height - 1, "y")
        item = integer(record["item"], 65534, "item")
        count = integer(record["count"], 65535, "count")
        index = y * width + x
        if not item or not count or cells[index][0] not in BOXES:
            raise ValueError("A display stack needs a nonzero item and count inside a Display Box")
        stacks.append((index, item, count))
    return (HEADER.pack(b"GTIL", 1, 0, width, height, len(name), len(stacks)) + name
            + b"".join(payload for _, payload in cells)
            + b"".join(STACK.pack(*stack) for stack in sorted(stacks)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON layout")
    parser.add_argument("output", type=Path, help="New .gtiles file")
    args = parser.parse_args()
    try:
        if args.output.suffix.lower() != ".gtiles":
            raise ValueError("The output filename must end in .gtiles")
        data = encode_layout(json.loads(args.input.read_text(encoding="utf-8")))
        with args.output.open("xb") as output:
            output.write(data)
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
