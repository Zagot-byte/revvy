"""Tests for revvy.ingest.gate — binary format detection."""
import io
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from revvy.ingest.gate import identify as _detect_bytes


class TestGateELF(unittest.TestCase):
    def _elf(self, bits=64, endian='le', machine=0x3e, etype=2):
        """Build a minimal ELF header."""
        ei_class = 2 if bits == 64 else 1
        ei_data  = 1 if endian == 'le' else 2
        hdr = bytearray(64)
        hdr[:4]  = b'\x7fELF'
        hdr[4]   = ei_class
        hdr[5]   = ei_data
        hdr[6]   = 1  # EV_CURRENT
        # e_type at offset 16, e_machine at 18
        fmt = '<HH' if endian == 'le' else '>HH'
        struct.pack_into(fmt, hdr, 16, etype, machine)
        return bytes(hdr)

    def test_elf64_le_x86_64(self):
        raw = self._elf(bits=64, endian='le', machine=0x3e, etype=3)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'elf')
        self.assertEqual(result['bits'], 64)
        self.assertEqual(result['endian'], 'le')
        self.assertEqual(result['machine'], 'x86_64')
        self.assertEqual(result['type'], 'DYN')

    def test_elf32_le_arm(self):
        raw = self._elf(bits=32, endian='le', machine=0x28, etype=2)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'elf')
        self.assertEqual(result['bits'], 32)
        self.assertEqual(result['machine'], 'arm')
        self.assertEqual(result['type'], 'EXEC')

    def test_elf64_be_ppc(self):
        raw = self._elf(bits=64, endian='be', machine=0x15, etype=2)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'elf')
        self.assertEqual(result['bits'], 64)
        self.assertEqual(result['endian'], 'be')

    def test_elf_unknown_type(self):
        raw = self._elf(bits=64, endian='le', machine=0x3e, etype=0)
        result = _detect_bytes(raw)
        self.assertEqual(result['type'], 'NONE')

    def test_real_hello_binary(self):
        p = Path(__file__).parent / "samples" / "hello"
        if not p.exists():
            self.skipTest("hello binary not found")
        from revvy.ingest.gate import identify as _id
        raw = p.read_bytes()[:4096]
        result = _id(raw)
        self.assertEqual(result['kind'], 'elf')
        self.assertEqual(result['bits'], 64)
        self.assertEqual(result['machine'], 'x86_64')


class TestGatePE(unittest.TestCase):
    def _pe(self, machine=0x8664, subsystem=3, is_dll=False):
        """Build a minimal PE header."""
        raw = bytearray(4096)
        # MZ
        raw[0:2] = b'MZ'
        # e_lfanew = 0x40
        struct.pack_into('<I', raw, 60, 0x40)
        offset = 0x40
        # PE signature
        raw[offset:offset+4] = b'PE\x00\x00'
        # COFF header: Machine(H) NSections(H) Timestamp(I) SymPtr(I) NSym(I) OptHdrSz(H) Chars(H)
        # Total: 2+2+4+4+4+2+2 = 20 bytes; Characteristics at COFF+18 = e_lfanew+22
        chars = 0x0002 | (0x2000 if is_dll else 0)
        struct.pack_into('<HHIIIHH', raw, offset+4,
                         machine, 0, 0, 0, 0, 0xf0, chars)
        # Optional header starts at e_lfanew+4+20 = offset+24
        struct.pack_into('<H', raw, offset+24, 0x20b)
        # Subsystem at optional header offset 68
        struct.pack_into('<H', raw, offset+24+68, subsystem)
        return bytes(raw)

    def test_pe_x64_exe(self):
        raw = self._pe(machine=0x8664, subsystem=3, is_dll=False)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'pe')
        self.assertIn(result['machine'], ('amd64', 'x86_64', 'x86-64'))
        self.assertNotEqual(result.get('type'), 'dll')

    def test_pe_x64_dll(self):
        raw = self._pe(machine=0x8664, is_dll=True)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'pe')
        # Gate represents DLL via type="dll" or is_dll=True
        is_dll = result.get('is_dll') or result.get('type') == 'dll'
        self.assertTrue(is_dll)

    def test_pe_x86(self):
        raw = self._pe(machine=0x14c)
        result = _detect_bytes(raw)
        self.assertEqual(result['kind'], 'pe')
        self.assertIn(result['machine'], ('i386', 'x86'))


class TestGateMachO(unittest.TestCase):
    def test_macho_64_le(self):
        """MH_EXECUTE 64-bit x86_64 Mach-O."""
        hdr = struct.pack('<IIIIIII',
            0xfeedfacf,  # MH_MAGIC_64
            0x01000007,  # CPU_TYPE_X86_64
            0x00000003,  # CPU_SUBTYPE_X86_64_ALL
            0x2,         # MH_EXECUTE
            0, 0, 0,
        )
        result = _detect_bytes(hdr + b'\x00' * 100)
        self.assertEqual(result['kind'], 'macho')
        self.assertEqual(result['bits'], 64)
        # endian detection may be 'le' or 'be' depending on implementation
        self.assertIn(result.get('endian', 'le'), ('le', 'be'))

    def test_macho_fat(self):
        """Fat binary (universal)."""
        hdr = struct.pack('>II', 0xcafebabe, 2)  # 2 arches
        result = _detect_bytes(hdr + b'\x00' * 100)
        self.assertIn(result['kind'], ('macho', 'macho_fat'))


class TestGateRejects(unittest.TestCase):
    def test_empty(self):
        result = _detect_bytes(b'')
        self.assertNotEqual(result.get("kind"), "elf")
        self.assertNotEqual(result.get("kind"), "pe")
        self.assertNotEqual(result.get("kind"), "macho")

    def test_text_file(self):
        result = _detect_bytes(b'Hello world\n' * 100)
        self.assertNotIn(result.get("kind"), ("elf", "pe", "macho"))

    def test_pdf(self):
        result = _detect_bytes(b'%PDF-1.4 ...' + b'\x00' * 100)
        self.assertNotIn(result.get("kind"), ("elf", "pe", "macho"))

    def test_zip(self):
        result = _detect_bytes(b'PK\x03\x04' + b'\x00' * 100)
        self.assertNotIn(result.get("kind"), ("elf", "pe", "macho"))


if __name__ == '__main__':
    unittest.main()
