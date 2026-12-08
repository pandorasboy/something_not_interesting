"""Build texture payloads from the matching newer base APK."""
import pathlib
import re
import sys
import zipfile

from compile_item_renderers import compile_rules


def main(apk, weather_source, clothing_source, output):
    weather_names = sorted(set(re.findall(r'"(bg_[A-Za-z0-9_]+\.rttex)"', weather_source.read_text())))
    clothing_table = clothing_source.read_text().split('Clothing kClothing[] = {', 1)[1].split('};', 1)[0]
    atlases = sorted(set(re.findall(r'"([A-Za-z0-9_]+\.rttex)"', clothing_table)))
    if not weather_names or not atlases:
        raise ValueError("missing preview texture definitions")
    with zipfile.ZipFile(apk) as archive:
        assets = {name: archive.read("assets/game/" + name) for name in weather_names + atlases}
        entries = set(archive.namelist())
        for name in atlases:
            icon = pathlib.Path(name).stem + "_icon.rttex"
            if "assets/game/" + icon in entries:
                assets[icon] = archive.read("assets/game/" + icon)

        rule_source, rule_assets, rule_count = compile_rules(archive, clothing_source.read_text())
        pet_assets = re.findall(r'^ +\{\d+, "(game/[A-Za-z0-9_/]+\.rttex)", \d+\},$', clothing_source.read_text(), re.M)
        for path in pet_assets:
            if "assets/" + path in entries:
                rule_assets["renderer_" + path.replace("/", "_")] = "assets/" + path
        aliases = {}
        for key, path in sorted(rule_assets.items()):
            name = pathlib.PurePosixPath(path).name
            if path == "assets/game/" + name:
                if name not in assets:
                    assets[name] = archive.read(path)
                aliases[key] = name
            else:
                assets[key] = archive.read(path)
        print(f"Compiled clothing sprite rules for {rule_count} items")

    assembly = ['.pushsection .rodata.qol_previews,"a",%progbits']
    declarations = []
    table = []
    for index, (name, asset) in enumerate(assets.items()):
        if not asset.startswith((b"RTPACK", b"RTTXTR")):
            raise ValueError(f"unsupported texture: {name}")
        path = output.with_name(name)
        path.write_bytes(asset)
        symbol = f"qol_preview_texture_{index}"
        assembly.extend(('.balign 4', f'.global {symbol}', f'.hidden {symbol}',
                         f'{symbol}:', f'.incbin "{path}"'))
        declarations.append(f'extern "C" const unsigned char {symbol}[];')
        table.append(f'    {{"{name}", {symbol}, {len(asset)}}},')
    for key, name in aliases.items():
        source = table[list(assets).index(name)]
        table.append(source.replace(f'"{name}"', f'"{key}"', 1))
    assembly.append('.popsection')

    output.write_text(
        '#include "game/preview_texture.hpp"\n'
        '#include <cstring>\n'
        + '\n'.join(declarations) + '\n'
        + 'asm(R"QOL(\n' + '\n'.join(assembly) + '\n)QOL");\n'
        + 'namespace game { namespace preview_texture {\n'
        + 'Texture embedded(const char* path) {\n'
        + '    static constexpr struct { const char* name; const unsigned char* bytes; size_t size; } textures[] = {\n'
        + '\n'.join(table) + '\n    };\n'
        + '    for (const auto& texture : textures) {\n'
        + '        if (std::strcmp(path, texture.name)==0) return {texture.bytes, texture.size};\n'
        + '    }\n    return {};\n}\n} }\n'
        + rule_source
    )


if __name__ == "__main__":
    main(*map(pathlib.Path, sys.argv[1:]))
