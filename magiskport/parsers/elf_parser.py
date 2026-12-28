from __future__ import annotations

import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
PT_DYNAMIC = 2

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14

EM_MACHINE_ABI = {
    3: "x86",
    40: "armeabi-v7a",
    62: "x86_64",
    183: "arm64-v8a",
}


@dataclass
class ElfMetadata:
    is_valid: bool = False
    is_64bit: bool = False
    abi: str = ""
    soname: str = ""
    needed: List[str] = field(default_factory=list)
    error: Optional[str] = None


def _read_cstr(data: bytes, offset: int, limit: Optional[int] = None) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, limit if limit is not None else len(data))
    if end == -1:
        end = min(len(data), offset + 256)
    return data[offset:end].decode("utf-8", errors="ignore").strip()


def _vaddr_to_offset(vaddr: int, loads: List[Tuple[int, int, int]]) -> Optional[int]:
    """Translate virtual address using (p_vaddr, p_filesz, p_offset) PT_LOAD segments."""
    for p_vaddr, p_filesz, p_offset in loads:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _parse_elf_with_stdlib(data: bytes) -> ElfMetadata:
    if len(data) < 52 or data[:4] != ELF_MAGIC:
        return ElfMetadata(is_valid=False, error="En-tête ELF invalide")

    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian or ei_class not in (1, 2):
        return ElfMetadata(is_valid=False, error="Architecture/endianness ELF non supportée")

    is_64 = ei_class == 2
    if is_64 and len(data) < 64:
        return ElfMetadata(is_valid=False, error="En-tête ELF64 tronqué")

    try:
        if is_64:
            e_machine = struct.unpack_from(endian + "H", data, 18)[0]
            e_phoff = struct.unpack_from(endian + "Q", data, 32)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 54)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 56)[0]
        else:
            e_machine = struct.unpack_from(endian + "H", data, 18)[0]
            e_phoff = struct.unpack_from(endian + "I", data, 28)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 42)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 44)[0]
    except struct.error as exc:
        return ElfMetadata(is_valid=False, error=f"Erreur structure ELF: {exc}")

    abi = EM_MACHINE_ABI.get(e_machine, "arm64-v8a" if is_64 else "armeabi-v7a")
    loads: List[Tuple[int, int, int]] = []
    dyn_off = 0
    dyn_size = 0

    for idx in range(e_phnum):
        ph_pos = e_phoff + idx * e_phentsize
        if is_64:
            if ph_pos + 56 > len(data):
                break
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
                endian + "IIQQQQQQ", data, ph_pos
            )
        else:
            if ph_pos + 32 > len(data):
                break
            p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = struct.unpack_from(
                endian + "IIIIIIII", data, ph_pos
            )
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_filesz, p_offset))
        elif p_type == PT_DYNAMIC:
            dyn_off = p_offset
            dyn_size = p_filesz

    if dyn_off == 0 or dyn_size == 0 or dyn_off + dyn_size > len(data):
        return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi)

    entry_size = 16 if is_64 else 8
    entry_fmt = endian + ("qQ" if is_64 else "iI")

    strtab_vaddr: Optional[int] = None
    strtab_sz: int = 0
    needed_offsets: List[int] = []
    soname_offset: Optional[int] = None

    pos = dyn_off
    end = dyn_off + dyn_size
    while pos + entry_size <= end:
        d_tag, d_val = struct.unpack_from(entry_fmt, data, pos)
        pos += entry_size
        if d_tag == DT_NULL:
            break
        elif d_tag == DT_NEEDED:
            needed_offsets.append(d_val)
        elif d_tag == DT_SONAME:
            soname_offset = d_val
        elif d_tag == DT_STRTAB:
            strtab_vaddr = d_val
        elif d_tag == DT_STRSZ:
            strtab_sz = d_val

    if strtab_vaddr is None:
        return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi)

    strtab_off = _vaddr_to_offset(strtab_vaddr, loads)
    if strtab_off is None:
        # Some stripped/repacked blobs use file offset directly
        if 0 < strtab_vaddr < len(data):
            strtab_off = strtab_vaddr
        else:
            return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi)

    str_limit = min(len(data), strtab_off + strtab_sz) if strtab_sz > 0 else len(data)
    needed: List[str] = []
    seen = set()
    for off in needed_offsets:
        name = _read_cstr(data, strtab_off + off, str_limit)
        if name and name not in seen:
            seen.add(name)
            needed.append(name)

    soname = _read_cstr(data, strtab_off + soname_offset, str_limit) if soname_offset is not None else ""
    return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi, soname=soname, needed=needed)


def _parse_elf_with_readelf(path: Path) -> Optional[ElfMetadata]:
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    try:
        proc = subprocess.run(
            [readelf, "-h", "-d", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return None
        out = proc.stdout
    except (OSError, subprocess.SubprocessError):
        return None

    is_64 = "ELF64" in out
    abi = "arm64-v8a" if is_64 else "armeabi-v7a"
    if "Intel 80386" in out:
        abi = "x86"
    elif "Advanced Micro Devices X86-64" in out:
        abi = "x86_64"
    elif "AArch64" in out:
        abi = "arm64-v8a"
    elif "ARM" in out and not is_64:
        abi = "armeabi-v7a"

    needed: List[str] = []
    soname = ""
    for line in out.splitlines():
        if "(NEEDED)" in line and "[" in line and "]" in line:
            val = line.split("[", 1)[1].split("]", 1)[0].strip()
            if val and val not in needed:
                needed.append(val)
        elif "(SONAME)" in line and "[" in line and "]" in line:
            soname = line.split("[", 1)[1].split("]", 1)[0].strip()
    return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi, soname=soname, needed=needed)


def parse_elf_bytes(data: bytes) -> ElfMetadata:
    return _parse_elf_with_stdlib(data)


def parse_elf_file(path: str | Path) -> ElfMetadata:
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        return ElfMetadata(is_valid=False, error=str(exc))

    # Optional pyelftools acceleration if installed
    try:
        from elftools.elf.dynamic import DynamicSection  # type: ignore
        from elftools.elf.elffile import ELFFile  # type: ignore
        import io

        with io.BytesIO(data) as stream:
            elf = ELFFile(stream)
            is_64 = elf.elfclass == 64
            machine = elf.header.get("e_machine", "")
            abi_map = {
                "EM_AARCH64": "arm64-v8a",
                "EM_ARM": "armeabi-v7a",
                "EM_X86_64": "x86_64",
                "EM_386": "x86",
            }
            abi = abi_map.get(machine, "arm64-v8a" if is_64 else "armeabi-v7a")
            needed: List[str] = []
            soname = ""
            for section in elf.iter_sections():
                if isinstance(section, DynamicSection):
                    for tag in section.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            val = str(tag.needed)
                            if val and val not in needed:
                                needed.append(val)
                        elif tag.entry.d_tag == "DT_SONAME":
                            soname = str(tag.soname)
            return ElfMetadata(is_valid=True, is_64bit=is_64, abi=abi, soname=soname, needed=needed)
    except Exception:
        pass

    meta = _parse_elf_with_stdlib(data)
    if meta.is_valid:
        return meta

    fallback = _parse_elf_with_readelf(p)
    return fallback if fallback is not None else meta
