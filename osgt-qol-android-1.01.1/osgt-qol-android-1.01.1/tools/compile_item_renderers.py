"""Compile compatible sprite and frame animation rules from the newer client."""
import json
from hashlib import sha256
from pathlib import PurePosixPath
import re
import xml.etree.ElementTree as ET

LAYERS = {
    "RenderBackpack": "Back", "RenderFrontpack": "Front", "RenderPet": "Pet",
    "RenderBehind": "Behind", "RenderInFront": "InFront", "RenderHat": "Hat",
    "RenderBackHat": "BackHat", "RenderShoes": "Shoes", "RenderTransform": "Transform",
    "RenderHandItem": "Hand", "RenderBackHandItem": "BackHand",
    "RenderFaceItem": "Face", "RenderHair": "Hair", "RenderBackHair": "BackHair",
    "RenderChestItem": "Chest", "RenderChestBackItem": "BackChest",
}
ALIGNMENT = {
    "UPPER_LEFT", "CENTER", "DOWN_CENTER", "UPPER_RIGHT", "DOWN_LEFT",
    "UPPER_CENTER", "LEFT_CENTER", "DOWN_RIGHT", "RIGHT_CENTER",
}
BLEND = {"NORMAL": "Normal", "ADDITIVE": "Additive", "PREMULTIPLIED_ALPHA": "Premultiplied"}
STATES = {
    "Action.Equip": "Idle", "Action.Idle": "Idle", "Action.Move": "Move",
    "Action.Jump": "Jump", "Action.Fall": "Fall", "Action.Punch": "Punch",
    "Motion.Idle": "Idle", "Motion.None": "Idle", "Motion.Move": "Move",
    "Motion.Jump": "Jump", "Motion.Fall": "Fall", "Motion.Punch": "Punch",
    "Pet.Idle": "Idle", "Pet.Walk": "Move", "Pet.Fly": "Jump",
    "Pet.FlyingShoot": "Punch", "Pet.IdleShoot": "Punch", "PetPunch.True": "Punch",
    "HeadAnim.Idle": "Idle", "HeadAnim.Punch": "Punch", "HeadAnim.Blink": "Idle",
    "Main.Idle": "Idle", "Main.Walk": "Move", "Main.Jump": "Jump", "Main.Fall": "Fall",
    "Main.PunchOnGround": "Punch", "Main.PunchInAir": "Punch",
    "Transform.Idle": "Idle", "Transform.Walk": "Move", "Transform.Jump": "Jump",
    "Transform.Fall": "Fall", "Transform.Punch": "Punch",
}
ACTIONS = {"PUNCH": "Punch", "JUMP": "Jump", "FALL": "Fall"}


def vec(value):
    return tuple(float(part.strip().rstrip("f")) for part in value.split(","))


def pair(value):
    values = vec(value)
    return values * 2 if len(values) == 1 else values


def truth(node, key, default=False):
    return node.get(key, str(default)).lower() in ("true", "1")


def cpp_float(value):
    return f"{value:.7g}" + (".0" if value.is_integer() else "") + "f"


def motion(node, inherited="Any"):
    if node.get("onState") or node.get("onAction"):
        return STATES.get(node.get("onState")) or ACTIONS.get(node.get("onAction"))
    return inherited


def clip_frames(node):
    if node.tag == "SequenceAnimation":
        return [frame for child in node if child.tag == "SpriteAnimation" for frame in clip_frames(child)]
    frames = [tuple(map(int, frame.text.strip().split(","))) for frame in node.findall("Frame")]
    duration = max(1, int(node.get("animTime", "500")) // max(1, len(frames)))
    return [(x, y, duration) for x, y in frames]


def animation_rows(data, sprite):
    for node in data.findall("./Animations/*"):
        if node.tag not in ("SequenceAnimation", "SpriteAnimation"):
            continue
        target = node.get("sprite")
        if node.tag == "SequenceAnimation":
            targets = {child.get("sprite") for child in node}
            if len(targets) == 1:
                target = next(iter(targets))
        if target != sprite:
            continue
        state = STATES.get(node.get("playOnState"), "Any" if truth(node, "autoPlay") else None)
        if state and (frames := clip_frames(node)):
            yield state, truth(node, "isLoop"), frames


def commands(node, facing=0, state="Any", offset=(0., 0.)):
    for child in node:
        if child.tag == "StopIf":
            condition = child.find("IsFacingLeft")
            if condition is None or len(child) != 1:
                break
            face = -1 if (condition.text or "").strip().lower() == "true" else 1
            if facing == -face:
                break
            facing = face
        elif child.tag == "Group":
            side = {"Facing.Left": -1, "Facing.Right": 1}.get(child.get("onState"), 0)
            if side and (not facing or facing == side):
                yield from commands(child, side, state, offset)
                continue
            group_state = motion(child, state)
            if group_state and not (set(child.attrib) - {"onState", "onAction"}):
                yield from commands(child, facing, group_state, offset)
        elif child.tag == "Translate" and not (set(child.attrib) - {"forceValue"}):
            try:
                x, y, z = vec(child.text)
            except (ValueError, AttributeError):
                break
            if z != 0:
                break
            offset = (offset[0] + x, offset[1] + y)
        elif child.tag == "SpriteRender":
            if render_state := motion(child, state):
                yield child, facing, render_state, offset
        elif child.tag not in ("ParticleSystemRender", "ParticleSystemUpdate"):
            break


def burst_rules(data, rules, sprites, resources, assets):
    explicitly_triggered = {
        n.get("name"): label
        for stage, label in (("OnPunchStart", "Punch"), ("OnPunchBegin", "Punch"), ("AddClothingParticles", "Ambient"))
        for n in rules.findall(f"./{stage}/ParticleSystemUpdate")
        if not (set(n.attrib) - {"name"})
    }
    for system in data.findall("./ParticleSystems/ParticleSystem"):
        event = explicitly_triggered.get(system.get("name"))
        if system.get("updateStage") in ("OnPunchStart", "OnPunchBegin") and not system.get("updateState"):
            event = "Punch"
        if system.get("updateStage") == "AddClothingParticles":
            state = system.get("updateState")
            if STATES.get(state) == "Jump":
                event = "Jump"
            elif not state:
                event = "Ambient"
        if not event:
            continue
        emitter = system.find("Emitter")
        particle = system.find("Particle")
        if emitter is None or particle is None or emitter.get("attachment") not in (None, "root", "avatarRoot"):
            continue
        e = {value.get("name"): value.text.strip() for value in emitter.findall("Set") if value.text}
        fields = {value.get("name"): value.text.strip() for value in particle.findall("Set") if value.text}
        sprite = sprites.get(fields.get("sprite"))
        if sprite is None:
            continue
        asset = sprite.get("fileName", "").lstrip("/")
        if "assets/" + asset not in resources or not asset.endswith(".rttex"):
            continue
        keyed = {node.get("name"): [item.text.strip() for item in node.findall("Item") if item.text]
                 for node in particle.findall("Select") if node.get("input") == "particleIndex"}

        def value(key, index, default):
            values = keyed.get(key, [])
            return values[index] if index < len(values) else fields.get(key, default)

        interval = 0.0
        try:
            count = min(8, max(0, int(e.get("particlesPerEmission", "1"))))
            if event == "Ambient":
                random = emitter.find("./Random[@name='emissionInterval']")
                if random is not None:
                    interval = (float(random.get("min")) + float(random.get("max"))) * .5
                else:
                    interval = float(e.get("emissionInterval", "0"))
                if not (0.06 <= interval <= 8.0) or e.get("particlesToEmit"):
                    continue
        except (TypeError, ValueError):
            continue
        for index in range(count):
            try:
                width, height = map(int, pair(sprite.get("textureSize", "32")))
                x, y = map(int, pair(sprite.get("frame", "0,0")))
                ox, oy = pair(e.get("offset", "0,0"))
                dx, dy = pair(value("offset", index, "0,0"))
                vx, vy = pair(value("initialVelocity", index, "0,0"))
                sx, sy = pair(value("initialScale", index, "1,1"))
                lifetime = float(value("lifeTime", index, "0"))
                alpha = float(value("initialAlpha", index, "1"))
                angle = float(value("initialAngle", index, "0"))
                rotation = float(value("initialRotationRate", index, "0"))
            except (ValueError, TypeError):
                continue
            blend = BLEND.get(fields.get("blendingMode", "PREMULTIPLIED_ALPHA"))
            if not blend or not (0.01 <= lifetime <= 8.0 and 8 <= width <= 256 and 8 <= height <= 256):
                continue
            flags = [value(key, index, "false").lower() == "true" for key in ("isBeamParticle", "flipX", "useGravity")]
            flags.append(particle.find("./Curve[@name='initialAlpha']") is not None)
            key = "renderer_" + asset.replace("/", "_")
            assets[key] = "assets/" + asset
            numbers = ", ".join(map(cpp_float, (ox+dx, oy+dy, vx, vy, sx, sy, lifetime, alpha, angle, rotation, interval)))
            yield (f"{{Event::{event}, {json.dumps(key)}, {width}, {height}, {x}, {y}, {numbers}, Blend::{blend}, "
                   + ", ".join(str(flag).lower() for flag in flags) + "}")


def compile_rules(archive, clothing):
    resources = set(archive.namelist())
    mapping = re.findall(r'^ +\{(\d+), "([^"]+\.xml)"\},$', clothing, re.M)
    definitions, rows, assets = [], [], {}
    for item, filename in sorted(mapping, key=lambda entry: int(entry[0])):
        path = "assets/GameData/ItemRenderers/" + filename
        if path not in resources:
            continue
        try:
            root = ET.fromstring(archive.read(path))
        except ET.ParseError:
            continue
        data = root.find("Data")
        rules = root.find("RenderRules")
        if data is None or rules is None:
            continue
        sprites = {node.get("name"): node for node in data.findall("Sprite")}
        sprite_rows = []
        for rule in rules:
            layer = LAYERS.get(rule.tag)
            if not layer:
                continue
            for cmd, facing, state, translate in commands(rule):
                allowed = {"name", "offset", "scale", "angle", "flip", "alignment", "alignmentLeft",
                           "alignmentRight", "blend", "drawShadow", "stretchToTarget", "onState", "onAction"}
                if set(cmd.attrib) - allowed or (truth(cmd, "stretchToTarget") and (layer != "Pet" or state != "Punch")):
                    continue
                sprite = sprites.get(cmd.get("name"))
                if sprite is None:
                    continue
                asset = sprite.get("fileName", "").lstrip("/")
                if "assets/" + asset not in resources or not asset.endswith(".rttex"):
                    continue
                left = cmd.get("alignmentLeft", cmd.get("alignment", "CENTER"))
                right = cmd.get("alignmentRight", cmd.get("alignment", "CENTER"))
                blend = BLEND.get(cmd.get("blend", "NORMAL"))
                if not blend or left not in ALIGNMENT or right not in ALIGNMENT:
                    continue
                try:
                    width, height = map(int, pair(sprite.get("textureSize", "32")))
                    x, y = map(int, pair(sprite.get("frame", "0,0")))
                    dx, dy = pair(cmd.get("offset", "0,0"))
                    sx, sy = pair(cmd.get("scale", "1,1"))
                    fx, fy = pair(cmd.get("flip", "0,0"))
                    angle = float(cmd.get("angle", "0"))
                    clips = list(animation_rows(data, sprite.get("name")))
                except (ValueError, TypeError, AttributeError):
                    continue
                if not (8 <= width <= 256 and 8 <= height <= 256 and 0 <= x <= 255 and 0 <= y <= 255):
                    continue
                key = "renderer_" + asset.replace("/", "_")
                index = f"item_{item}_{len(sprite_rows)}"
                clip_rows = []
                for m, loop, frames in clips:
                    if not all(0 <= i <= 255 and 0 <= j <= 255 for i, j, _ in frames):
                        continue
                    label = f"{index}_frames{len(clip_rows)}"
                    definitions.append(f"constexpr Frame {label}[] = {{" +
                                       ", ".join(f"{{{i}, {j}, {ms}}}" for i, j, ms in frames) + "};")
                    clip_rows.append(f"{{Motion::{m}, {str(loop).lower()}, {label}, {len(frames)}}}")
                label = "nullptr"
                if clip_rows:
                    label = index + "_clips"
                    definitions.append(f"constexpr Clip {label}[] = {{" + ", ".join(clip_rows) + "};")
                geometry = ", ".join(map(cpp_float, (dx + translate[0], dy + translate[1], sx, sy, angle)))
                flags = ", ".join(str(flag).lower() for flag in
                                  (bool(fx), bool(fy), truth(cmd, "drawShadow", True), truth(cmd, "stretchToTarget")))
                sprite_rows.append(f"{{Layer::{layer}, {json.dumps(key)}, {width}, {height}, {x}, {y}, {geometry}, "
                                   f"ALIGNMENT_{left}, ALIGNMENT_{right}, Blend::{blend}, {flags}, {facing}, "
                                   f"Motion::{state}, {label}, {len(clip_rows)}}}")
                assets[key] = "assets/" + asset
        bursts = list(burst_rules(data, rules, sprites, resources, assets))
        sprite_label = burst_label = "nullptr"
        if sprite_rows:
            sprite_label = f"item_{item}"
            definitions.append(f"constexpr SpriteRule {sprite_label}[] = {{\n    " + ",\n    ".join(sprite_rows) + "\n};")
        if bursts:
            burst_label = f"bursts_{item}"
            definitions.append(f"constexpr Burst {burst_label}[] = {{\n    " + ",\n    ".join(bursts) + "\n};")
        if sprite_rows or bursts:
            punch = sorted(row for row in bursts if row.startswith("{Event::Punch,"))
            key = sha256("\n".join(punch).encode()).hexdigest() if punch else ""
            rows.append(f"{{{item}, {sprite_label}, {len(sprite_rows)}, {burst_label}, {len(bursts)}, {json.dumps(key)}}}")
    table = "\n".join(definitions) + "\nconstexpr ItemRules items[] = {\n    " + ",\n    ".join(rows) + "\n};\n"
    return ('''#include "game/imported_item_rules.hpp"
#include <algorithm>
namespace game { namespace imported_preview {
namespace {
''' + table + '''}
const ItemRules* itemRules(int id)
{
    const auto* last = items + sizeof(items) / sizeof(items[0]);
    const auto* item = std::lower_bound(items, last, id, [](const ItemRules& entry, int key) {
        return entry.item < key;
    });
    return item != last && item->item == id ? item : nullptr;
}
} }
''', assets, len(rows))
