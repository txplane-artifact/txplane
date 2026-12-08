"""The offline history oracle must reject forged configuration layouts."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from e05_config import decode


def security_history():
    raw=bytearray(256+72+20+12)
    struct.pack_into("<9I",raw,0,int.from_bytes(b"KDCF","little"),1,256,len(raw),0,1,0,2,0)
    # One append, due at height 10, includes exactly security[0] and hook[0].
    struct.pack_into("<4I",raw,116,256,1,1,72)
    struct.pack_into("<4I",raw,180,328,1,1,20)
    struct.pack_into("<4I",raw,196,348,1,1,12)
    struct.pack_into("<Q",raw,256,10)
    struct.pack_into("<2I",raw,256+48,0,1)
    struct.pack_into("<2I",raw,256+56,0,1)
    struct.pack_into("<QQI",raw,328,80,1,0)
    struct.pack_into("<3I",raw,348,1,0,0)
    return raw


class ConfigHistoryOracle(unittest.TestCase):
    def test_future_append_cannot_activate_early(self):
        raw=security_history().hex()
        self.assertEqual(decode(raw,9)["active_security_modules"],[])
        self.assertEqual(decode(raw,10)["active_security_modules"],[(80,0,1,0,0)])
        self.assertEqual(decode(raw,10)["active_system_hooks"],[(1,0,0)])

    def test_rejects_malformed_header_and_padding(self):
        for offset in (0,4,8,12,16,32,228):
            with self.subTest(offset=offset):
                raw=security_history();raw[offset]^=1
                with self.assertRaises(ValueError):decode(raw.hex(),10)

    def test_rejects_table_overlap_capacity_and_stride(self):
        for offset,value in ((180,256),(184,2),(192,16),(196,329)):
            with self.subTest(offset=offset):
                raw=security_history();struct.pack_into("<I",raw,offset,value)
                with self.assertRaises(ValueError):decode(raw.hex(),10)

    def test_rejects_timeline_slice_outside_declared_table(self):
        raw=security_history();struct.pack_into("<I",raw,256+52,2)
        with self.assertRaises(ValueError):decode(raw.hex(),10)

    def test_kdc2_core_table_is_decoded_and_bounded(self):
        raw=security_history()+bytes(8)
        raw[:4]=b'KDC2';struct.pack_into('<I',raw,4,2);struct.pack_into('<I',raw,12,len(raw))
        struct.pack_into('<4I',raw,228,len(raw)-8,1,1,8)
        struct.pack_into('<2I',raw,len(raw)-8,7,3)
        self.assertEqual(decode(raw.hex(),10)['core_services'],[(7,3)])
        struct.pack_into('<I',raw,228,256)
        with self.assertRaisesRegex(ValueError,'bounds'): decode(raw.hex(),10)


if __name__=="__main__":unittest.main()
