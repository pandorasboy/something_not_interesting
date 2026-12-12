#!/usr/bin/env python3
"""Drive the exact ARM64 4.03 stock music clock with synthetic frame deltas."""

import hashlib
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_S9, UC_ARM64_REG_X0,
    UC_ARM64_REG_X19,
)

START, END = 0xD6C41C, 0xD6C4C8
APP_CALL, ADVANCE, CALCULATE = 0x948A40, 0x979380, 0x985930
RENDERER, WORLD, LOCK, EXTRA, APP = (0x2000000 + 4096 * i for i in range(5))
elf_path = Path(sys.argv[1])
assert hashlib.sha256(elf_path.read_bytes()).hexdigest() == (
    "594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
)
machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
machine.mem_map(START & -4096, 4096)
with elf_path.open("rb") as original:
    elf = ELFFile(original)
    symbols = {symbol.name: symbol["st_value"] for symbol in elf.get_section_by_name(".dynsym").iter_symbols()}
    for name, address in {
        "_ZN13WorldRenderer8OnUpdateE7CL_Vec2IfES1_": 0xd6c210,
        "_ZN13WorldRenderer11AdvanceSongEv": 0xd699e4,
        "_ZN13WorldRenderer17CalculateSongEndsEv": 0xd6c064,
        "_ZN18GameLogicComponent16PlaySoundAsMusicESsf": 0xbdeab8,
        "_ZN3App16GetSmartFileNameESs": 0xb33238,
        "_Z19GetTileSheetManagerv": 0xb33ca4,
        "_ZN16TileSheetManager16GetTileSheetByIDEtb": 0xd62c00,
        "_ZN19LevelTouchComponent29HandleTouchAtWorldCoordinatesE7CL_Vec2IfEb": 0xbf78e8,
    }.items():
        assert symbols[name] == address, name
    def instruction(address):
        for segment in elf.iter_segments():
            base = segment["p_vaddr"]
            if segment["p_type"] == "PT_LOAD" and base <= address < base + segment["p_filesz"]:
                original.seek(segment["p_offset"] + address - base)
                return struct.unpack("<I", original.read(4))[0]
        raise AssertionError(f"Missing instruction at {address:#x}")

    # Entry regions protected by the opt-in hooks must match exactly.
    assert tuple(instruction(0xD699E4 + 4*i) for i in range(5)) == (
        0xD10303FF, 0xFD002BE8, 0xA9066FFC, 0xA90767FA, 0xA9085FF8,
    )
    assert tuple(instruction(0xB33238 + 4*i) for i in range(5)) == (
        0xD10243FF, 0xA9055FF8, 0xA90657F6, 0xA9074FF4, 0xA9087BFD,
    )
    # Stock PlaySoundAsMusic calls the App resolver before the audio backend.
    assert instruction(0xBDEBE8) == 0x97F5E272
    # The resolver branches to FileExists on its ordinary path.
    assert instruction(0xB33570) == 0x97F912C0
    for segment in elf.iter_segments():
        base = segment["p_vaddr"]
        if segment["p_type"] == "PT_LOAD" and base <= START < base + segment["p_filesz"]:
            original.seek(segment["p_offset"] + START - base)
            machine.mem_write(START, original.read(END - START))
            break
    else:
        raise AssertionError("Clock instructions are missing from the ELF")

for address in (APP_CALL, ADVANCE, CALCULATE):
    machine.mem_map(address & -4096, 4096)
    machine.mem_write(address, bytes.fromhex("c0035fd6"))  # ret
machine.mem_map(RENDERER, 4096 * 5)

def put(address, fmt, value):
    machine.mem_write(address, struct.pack("<" + fmt, value))

def get(address, fmt):
    return struct.unpack("<" + fmt, machine.mem_read(address, struct.calcsize(fmt)))[0]

put(RENDERER + 8, "Q", WORLD)
put(WORLD + 0x180, "Q", LOCK)
put(LOCK + 0x28, "Q", EXTRA)
put(RENDERER + 0x15C, "i", 0)
put(RENDERER + 0x164, "i", 0)
put(RENDERER + 0x174, "f", 0.100)
put(RENDERER + 0x170, "f", 0.100)
machine.reg_write(UC_ARM64_REG_X19, RENDERER)
machine.reg_write(UC_ARM64_REG_S9, struct.unpack("<I", struct.pack("<f", 1000.0))[0])
events = []

def calls(cpu, address, _size, _data):
    if address == APP_CALL:
        cpu.reg_write(UC_ARM64_REG_X0, APP)
    elif address == ADVANCE:
        excess = get(RENDERER + 0x16C, "f") - get(RENDERER + 0x174, "f")
        events.append(("advance", round(1000 * excess)))
    elif address == CALCULATE:
        events.append(("tempo", 150))
        put(RENDERER + 0x174, "f", 0.150)
    else:
        return
    cpu.reg_write(UC_ARM64_REG_PC, cpu.reg_read(UC_ARM64_REG_LR))

machine.hook_add(UC_HOOK_CODE, calls)

def frame(delta):
    before = len(events)
    put(APP + 0x1E8, "i", delta)
    machine.emu_start(START, END, count=128)
    assert machine.reg_read(UC_ARM64_REG_PC) == END
    return events[before:]

for delta in (16, 16, 16, 16, 16, 16):
    assert frame(delta) == []
assert frame(16) == [("advance", 12), ("tempo", 150)]
assert frame(350) == [("advance", 150)]  # at most one advance, even after a long frame
assert frame(16) == [("advance", 16)]
put(EXTRA + 9, "B", 0x10)
assert frame(250) == []
assert get(RENDERER + 0x164, "i") == get(RENDERER + 0x15C, "i") == -1
print("Exact 4.03 stock clock replay passed: 12 ms overshoot at 16 ms cadence,")
print("150 ms capped overshoot after a 350 ms frame, 100→150 ms tempo change, lock stop.")
print("AdvanceSong and song-end lookup are stubbed here. No Android frame or audio timing.")
