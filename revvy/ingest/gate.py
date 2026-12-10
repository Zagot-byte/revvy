#!/usr/bin/env python3
"""Magic-byte file-type detection (ELF/PE/Mach-O gate)."""
import struct

def identify(data: bytes) -> dict:
    """
    Identify binary format from magic bytes.
    Returns {kind, bits, endian, machine, type} or {error}.
    See docs/3-facts.md for all rules.
    """
    if len(data) < 4:
        return {"error": "too small"}

    # ELF
    if data[:4] == b"\x7fELF":
        if len(data) < 20:
            return {"error": "ELF header truncated"}
        try:
            ei_class = data[4]  # 1=32, 2=64
            ei_data = data[5]   # 1=LE, 2=BE
            bits = 32 if ei_class == 1 else 64 if ei_class == 2 else 0
            endian = "le" if ei_data == 1 else "be" if ei_data == 2 else "unknown"

            if ei_data == 1:  # little-endian
                e_machine = struct.unpack("<H", data[18:20])[0]
                e_type = struct.unpack("<H", data[16:18])[0]
            else:  # big-endian
                e_machine = struct.unpack(">H", data[18:20])[0]
                e_type = struct.unpack(">H", data[16:18])[0]

            machine_name = _elf_machine_name(e_machine)
            type_name = _elf_type_name(e_type)

            return {
                "kind": "elf",
                "bits": bits,
                "endian": endian,
                "machine": machine_name,
                "type": type_name,
                "e_machine": e_machine,
                "e_type": e_type
            }
        except Exception as e:
            return {"error": f"ELF parse error: {e}"}

    # PE (MZ header)
    if data[:2] == b"MZ":
        if len(data) < 64:
            return {"error": "PE header truncated"}
        try:
            e_lfanew = struct.unpack("<I", data[0x3c:0x40])[0]
            if e_lfanew < 64 or e_lfanew > len(data) - 4:
                return {"error": "PE e_lfanew out of range"}

            pe_sig = data[e_lfanew:e_lfanew+4]
            if pe_sig != b"PE\x00\x00":
                return {"error": "PE signature not found"}

            # COFF header at e_lfanew + 4
            machine = struct.unpack("<H", data[e_lfanew+4:e_lfanew+6])[0]
            characteristics = struct.unpack("<H", data[e_lfanew+22:e_lfanew+24])[0]
            subsystem = struct.unpack("<H", data[e_lfanew+68:e_lfanew+70])[0] if e_lfanew + 70 <= len(data) else 0

            machine_name = _pe_machine_name(machine)
            is_dll = bool(characteristics & 0x2000)
            has_clr = False

            return {
                "kind": "pe",
                "bits": 64 if machine in [0x8664, 0xaa64] else 32,
                "endian": "le",
                "machine": machine_name,
                "type": "dll" if is_dll else "exe",
                "is_dll": is_dll,
                "managed": has_clr
            }
        except Exception as e:
            return {"error": f"PE parse error: {e}"}

    # Mach-O
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        try:
            # Always read magic as LE first to classify byte order
            magic_le = struct.unpack("<I", data[:4])[0]
            # LE files: MH_MAGIC=0xfeedface, MH_MAGIC_64=0xfeedfacf
            # BE files: MH_CIGAM=0xcefaedfe, MH_CIGAM_64=0xcffaedfe (byte-swapped when read as LE)
            is_le = magic_le in (0xfeedface, 0xfeedfacf)
            is_64 = magic_le in (0xfeedfacf, 0xcffaedfe)

            cpu_type = struct.unpack("<I", data[4:8])[0] if is_le else struct.unpack(">I", data[4:8])[0]
            cpu_subtype = struct.unpack("<I", data[8:12])[0] if is_le else struct.unpack(">I", data[8:12])[0]
            filetype = struct.unpack("<I", data[12:16])[0] if is_le else struct.unpack(">I", data[12:16])[0]

            cpu_name = _macho_cpu_name(cpu_type)
            type_name = _macho_type_name(filetype)

            return {
                "kind": "macho",
                "bits": 64 if is_64 else 32,
                "endian": "le" if is_le else "be",
                "machine": cpu_name,
                "type": type_name
            }
        except Exception as e:
            return {"error": f"Mach-O parse error: {e}"}

    # Fat Mach-O
    if data[:4] == b"\xca\xfe\xba\xbe":
        return {
            "kind": "macho_fat",
            "note": "Fat binary; analyse each slice separately"
        }

    # Reject
    if data.startswith(b"\x7fPNG"):
        return {"kind": "image", "detail": "PNG"}
    elif data.startswith(b"\xff\xd8\xff"):
        return {"kind": "image", "detail": "JPEG"}
    elif data.startswith(b"%PDF"):
        return {"kind": "document", "detail": "PDF"}
    else:
        return {"kind": "unknown"}

def _elf_machine_name(m: int) -> str:
    names = {
        0x03: "i386", 0x28: "arm", 0x3e: "x86_64", 0xb7: "aarch64",
        0x02: "sparc", 0x08: "mips", 0x14: "powerpc", 0x32: "ia64"
    }
    return names.get(m, f"elf_machine_{m:#x}")

def _elf_type_name(t: int) -> str:
    names = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
    return names.get(t, f"ET_{t}")

def _pe_machine_name(m: int) -> str:
    names = {
        0x14c: "i386", 0x8664: "x86_64", 0xaa64: "arm64",
        0x1c0: "arm", 0x200: "powerpc", 0x268: "mips"
    }
    return names.get(m, f"PE_{m:#x}")

def _macho_cpu_name(c: int) -> str:
    names = {
        7: "i386", 0x01000007: "x86_64", 0x0c000001: "arm", 0x0100000c: "arm64",
        2: "i386", 18: "powerpc", 11: "i386"
    }
    return names.get(c, f"cpu_{c:#x}")

def _macho_type_name(t: int) -> str:
    names = {1: "object", 2: "execute", 6: "dylib", 7: "bundle"}
    return names.get(t, f"type_{t}")

def main():
    """CLI stub."""
    import sys
    print("ingest.gate — not yet CLI", file=sys.stderr)
    sys.exit(2)

if __name__ == "__main__":
    main()
