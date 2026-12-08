"""Independent fault injection into trap cause, sealed PC and Bind target checks."""
import copy
import json
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from e07_coin_traps import PROBES, USER_FAULT, probe_sites, verify_traps


def fixture(op):
    address = 0xf8002000
    site = dict(pc=0x200, cause=PROBES[op][1], offset=PROBES[op][3])
    context = dict(bpa_sha256='sealed-artifact', sites={str(op): site})
    uid = b'TxPlane/TXUID/v1' + (2).to_bytes(8, 'little') + (1).to_bytes(8, 'little')
    bind = dict(request_hex=(uid+(0x434f0001).to_bytes(4,'little')).hex(),
                view_hex=struct.pack('<6I',2,7,2,address,40,1).hex())
    binds = [dict(request_hex=(bytes(32)+(0x434f0001).to_bytes(4,'little')).hex(),
                  view_hex=bind['view_hex']) for _ in range(4 if op == 25 else 3)] + [bind]
    registers = [0]*32;registers[10]=address;registers[11]=999
    trap = struct.pack('<35I',site['cause'],site['pc'],address+site['offset'],*registers)
    obs = dict(terminal_trap_hex=trap.hex(),domain_layouts=[dict(members=[dict(artifact_id=100,member_base_offset=0)])],
               host_work=dict(coin_bind_views=binds,coin_kcalls=[dict(id=0x434f0101,returned_calls=len(binds))]))
    raw = dict(operation=op,count=1,bpa_sha256='sealed-artifact',transactions=[dict(batch=0,receipt=dict(
        failure=dict(kind='UserTrap',error_code=USER_FAULT,source_frame_id=0,source_contract_handle=0)))])
    save_observation(raw,obs)
    return raw,context,obs


def save_observation(raw, obs):
    raw['transactions'][0]['receipt']['trace']=['txplane-workload-observation-v1;'+json.dumps(obs)]


def sealed_bpa(instruction=None):
    """Minimal ELF32/BPA fixture with exported probes, independent of live builds."""
    elf=bytearray(52)
    elf[:7]=b'\x7fELF\x01\x01\x01'
    struct.pack_into('<H',elf,18,243)
    text=struct.pack('<4I',PROBES[25][2] if instruction is None else instruction,0x8067,PROBES[26][2],0x8067)
    text_offset=len(elf);elf.extend(text)
    names=b'\0reuse_stale_view_fault\0reuse_readonly_view_fault\0'
    names_offset=len(elf);elf.extend(names)
    symbols=bytes(16)+struct.pack('<IIIBBH',1,0x200,8,0x12,0,1)+struct.pack('<IIIBBH',names.index(b'reuse_readonly_view_fault'),0x208,8,0x12,0,1)
    symbols_offset=len(elf);elf.extend(symbols)
    shoff=len(elf)
    sections=[(0,)*10,(0,1,6,0x200,text_offset,len(text),0,0,4,0),
              (0,3,0,0,names_offset,len(names),0,0,1,0),
              (0,11,0,0,symbols_offset,len(symbols),2,0,4,16)]
    for section in sections:elf.extend(struct.pack('<10I',*section))
    struct.pack_into('<I',elf,32,shoff);struct.pack_into('<HH',elf,46,40,len(sections))
    blob=struct.pack('<IBBHIII',0,0,0,0,0,0,len(elf))+elf
    name=b'basic_probe';start=40+4+4+len(name)+4+4+32
    directory=struct.pack('<II',0,len(name))+name+struct.pack('<II',start,len(blob))+bytes(32)
    return struct.pack('<4s9I',b'BPA\0',1,40,0,0,1,40,40,40,start)+directory+blob


class TrapOracleTests(unittest.TestCase):
    def test_expected_read_and_write_faults(self):
        for op in PROBES:
            raw,context,_=fixture(op);verify_traps(raw,context)

    def test_wrong_cause_pc_address_and_probe_arguments_are_rejected(self):
        # Include the previously accepted IllegalInstruction substitution.
        mutations=[(0,16),(0,18),(1,0x204),(2,0),(2,0xf8002000),
                   (2,0xf8002024),(13,0xf8003000),(14,998)]
        for word,value in mutations:
            raw,context,obs=fixture(26)
            words=list(struct.unpack('<35I',bytes.fromhex(obs['terminal_trap_hex'])))
            words[word]=value;obs['terminal_trap_hex']=struct.pack('<35I',*words).hex()
            save_observation(raw,obs)
            with self.subTest(word=word,value=value), self.assertRaises(AssertionError):verify_traps(raw,context)
        # Even a self-consistent register/target pair must match the Bind VIEW.
        raw,context,obs=fixture(26)
        words=list(struct.unpack('<35I',bytes.fromhex(obs['terminal_trap_hex'])))
        words[13]=0xf8003000;words[2]=0xf8003020
        obs['terminal_trap_hex']=struct.pack('<35I',*words).hex();save_observation(raw,obs)
        with self.assertRaises(AssertionError):verify_traps(raw,context)
        raw,context,obs=fixture(25)
        words=list(struct.unpack('<35I',bytes.fromhex(obs['terminal_trap_hex'])));words[0]=19
        obs['terminal_trap_hex']=struct.pack('<35I',*words).hex();save_observation(raw,obs)
        with self.assertRaises(AssertionError):verify_traps(raw,context)

    def test_missing_wrong_or_writable_child_bind_is_rejected(self):
        for field in ('missing','uid','rights','address','duplicate','short','no_trap'):
            raw,context,obs=fixture(26)
            child=obs['host_work']['coin_bind_views'][-1]
            if field=='missing':obs['host_work']['coin_bind_views'].pop()
            elif field=='uid':child['request_hex']='00'*36
            elif field=='duplicate':obs['host_work']['coin_bind_views'][0]=copy.deepcopy(child)
            elif field=='short':child['view_hex']='00'
            elif field=='no_trap':obs['terminal_trap_hex']=''
            else:
                words=list(struct.unpack('<6I',bytes.fromhex(child['view_hex'])))
                words[5 if field=='rights' else 3]=3 if field=='rights' else 0xf8003000
                child['view_hex']=struct.pack('<6I',*words).hex()
            save_observation(raw,obs)
            with self.subTest(field=field), self.assertRaises(AssertionError):verify_traps(raw,context)

    def test_failure_source_status_and_artifact_must_match(self):
        for field,value in [('error_code',1),('source_frame_id',1),('source_contract_handle',1),('kind','UserPanic')]:
            raw,context,_=fixture(26);raw['transactions'][0]['receipt']['failure'][field]=value
            with self.subTest(field=field), self.assertRaises(AssertionError):verify_traps(raw,context)
        raw,context,_=fixture(26);raw['bpa_sha256']='different-artifact'
        with self.assertRaises(AssertionError):verify_traps(raw,context)

    def test_sites_are_resolved_from_executable_elf_symbols(self):
        context=probe_sites(sealed_bpa())
        self.assertEqual(context['sites']['25']['pc'],0x200)
        self.assertEqual(context['sites']['26']['pc'],0x208)
        with self.assertRaises(AssertionError):probe_sites(sealed_bpa(instruction=0x00100073))


if __name__=='__main__':unittest.main()
