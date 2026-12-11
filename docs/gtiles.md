# Generating a .gtiles layout

4.03 reads GTIL v1 and v2. The generator and the 4.03 exporter write v1, and
the 5.62 exporter writes v2 with item identities. A layout
describes what to preview at each coordinate. Import it through **/tiles → Import**
and select it to overlay the layout starting at the world's top-left corner.

Create a rectangular JSON grid. Each entry can be a foreground item ID, including
0 for empty, or an object with separate foreground and background IDs.

```json
{
  "name": "EXAMPLE",
  "tiles": [
    [0, {"background": 14}, 0],
    [2, {"foreground": 3, "flags": 16, "extra_tag": 4}, 2],
    [2, 2, 2]
  ]
}
```

Run the generator from the repository root.

```sh
python3 tools/make_gtiles.py layout.json EXAMPLE.gtiles
```

For an image or a generated world, choose a palette of item IDs from the target
client and map each pixel or design cell to one palette entry. Use foreground,
background, or both per cell. The generator keeps blank cells and checks the
file structure. The 4.03 importer checks the IDs against its loaded catalog and
draws the stock red **EMPTY** sprite for unavailable items, including unknown
trees. For 5.62 transfers, export again with the updated library to include the
original item identities. Older files have only numeric IDs and cannot detect
all cases where the same ID describes a different item. A planted tree uses the seed's ID
and extra tag 4. Decimal flag 16 also marks a generated tile as a tree.

Other tile fields are `visual`, `background_visual`, `extra_tag`, and `flags`.
Omit the two visual indices for generated and cross-version layouts so the
destination client picks its own base sprite. Use `"display": "block"` or
`"display": "shelf"` with an `items` array for one or four item IDs respectively.
For Display Boxes and Transmatter Fields, add `display_stacks` as an array of
objects with `x`, `y`, `item`, and `count`. Coordinates start at zero.

## Binary format

Integers use little endian. Cell order is row-major from the top-left.

| Section | Fields |
| --- | --- |
| 16-byte header | ASCII `GTIL`, version u8 (1 or 2), reserved u8 (0), width u16, height u16, name length u16, display stack count u32 |
| Name | 1–64 ASCII bytes, letters, digits, spaces, hyphens and underscores |
| Each 28-byte cell | Foreground u16, background u16, flags u16, foreground visual u16, background visual u16, extra tag u8, display kind u8, four displayed item IDs u32 each |
| Each 8-byte display stack | Linear cell index u32, item ID u16, quantity u16 |
| v2 identity table | Count u32, followed by that many records of item ID u16, item type u16, and display name hash u32 |

Each dimension is 1–256 cells. Display kind is 0 for none, 1 for a single
displayed item, 2 for a four-slot shelf, or 3 for unavailable settings. Empty
slots use ID 0. Unspecified visual indices use 65535. The maximum stack count is
16,384. The file describes a local preview and contains no placement instructions.

The v2 identity records use strictly increasing IDs from 1 to 65,534. The hash
is 32-bit FNV-1a over the original display name bytes. The importer requires the
ID, item type, and hash to match its item data. References omitted from the v2
identity table are unavailable.
