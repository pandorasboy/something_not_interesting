# Generating a .gtiles layout

4.03 reads GTIL v1 through v5. The generator writes v1 and the 4.03 exporter
writes v5. The 5.62 exporter writes v4 with item identities and optional source sprites. A layout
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
file structure. The 4.03 importer skips an unavailable preview layer so the
live world stays visible. Re-export old 5.62 layouts to carry source art and
avoid resolving a reused numeric ID to unrelated art. A planted tree uses a
seed ID and extra tag 4. Decimal flag 16 also marks a generated tile as a tree.

Other tile fields are `visual`, `background_visual`, `extra_tag`, and `flags`.
Omit the two visual selectors for generated and cross-version layouts so the
destination client picks its own base sprite. Use `"display": "block"` or
`"display": "shelf"` with an `items` array for one or four item IDs respectively.
For Display Boxes and Transmatter Fields, add `display_stacks` as an array of
objects with `x`, `y`, `item`, and `count`. Coordinates start at zero.

## Binary format

Integers use little endian. Cell order is row-major from the top-left.

| Section | Fields |
| --- | --- |
| 16-byte header | ASCII `GTIL`, version u8 (1–5), reserved u8 (0), width u16, height u16, name length u16, display stack count u32 |
| Name | 1–64 ASCII bytes, letters, digits, spaces, hyphens and underscores |
| Each 28-byte cell | Foreground u16, background u16, flags u16, foreground visual u16, background visual u16, extra tag u8, display kind u8, four displayed item IDs u32 each |
| Each 8-byte display stack | Linear cell index u32, item ID u16, quantity u16 |
| v2–v5 identity table | Count u32, followed by that many records of item ID u16, item type u16, and display name hash u32 |
| V5 identity extension | Each identity also has a texture-name fingerprint u32, file checksum u32, frame columns u16, frame rows u16, frame width u16 and frame height u16 |
| v3 and v4 sprite table | Count u16 (0–1,024), then item ID u16 and 4,096 RGBA bytes per entry |

Each dimension is 1–256 cells. Display kind is 0 for none, 1 for a single
displayed item, 2 for a four-slot shelf, or 3 for unavailable settings. Empty
slots use ID 0. Unspecified visual selectors use 65535. The maximum stack count is
16,384. The file describes a local preview and contains no placement instructions.

The v2 identity records use strictly increasing IDs from 1 to 65,534. The hash
is 32-bit FNV-1a over the original display name bytes. The importer requires the ID, item type, and hash to match before it uses the
local item art. Source IDs and display slots remain in the layout when local
art is unavailable.

Sprite IDs are strictly increasing and each sprite has an identity record.
Pixels are stored in 32×32 rows, top to bottom, with straight RGBA. A seed
identity's sprite is a composite of the mature tree's trunk and canopy. The
5.62 exporter copies supported frames from its own installed tile atlases.
The sprites provide a base view of the tiles. Fruit, growth progress, and
animation are outside the sprite table.

V4 uses catalog-grid crops and includes clothing icon atlases. V3 placements
and slot records still import. The preview skips V3's embedded sprites because
earlier exporters could crop unrelated cells from an atlas.

V5 stores each tile's relative foreground and background selectors. On a
matching texture and frame grid, 4.03 resolves supported selectors from the
item's catalog origin and storage mode. Other cases use the item's base
frame on the loaded atlas or portable artwork when available. Music sheets remain in the
saved background layer, including sheets under foreground blocks. Special
native effects and tile-specific state can differ in the preview.
