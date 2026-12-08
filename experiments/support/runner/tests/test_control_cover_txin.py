"""Verify the TXIN evidence reader: reject forged releases, out-of-bounds observations, and incomplete candidate writes.

Only verify the evidence verification logic; it does not replace the actual Guest in execution. Run in the root directory of the repository:
python3 -B -m unittest discover -s experiments/support/runner/tests -p test_control_cover_txin.py
"""
from pathlib import Path
import sys
import struct
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from control_cover import sha, txin_execution, txin_layout, protocol_layout
from test_control_cover import build_options

GRANT = 0xfc040000
ENTRY = 0xfc010000
PUBLISH = 0xfc011000
ARENA = 0xfc050000
LAYOUT = protocol_layout(build_options())
ABI = struct.pack('<8I', 0, 2, int.from_bytes(b'EAC2', 'little'), 1, 1, 0, 1, 1)
METADATA = b''.join(struct.pack('<8I', handle, entry, tag, *words)
    for handle,entry in ((0,2),(1,0))
    for tag,words in ((int.from_bytes(b'EAC2','little'), (1,1,0,1,1)),
                      (int.from_bytes(b'EAP2','little'), (4,0,4,4,0))))
PREVIOUS = 20480
EXPECTED = dict(first_abi=ABI,metadata=METADATA,previous_end=PREVIOUS,capacity_rows=64)


def positive_input():
    abi_size, plan_size = 4112, 4124
    metadata = bytearray(128 + 2*(abi_size+plan_size))
    struct.pack_into('<8I',metadata,0,32,len(metadata),32,2,0,0,0,0)
    cursor=128
    for index,entry in ((0,2),(1,0)):
        struct.pack_into('<12I',metadata,32+48*index,entry,4,0,0,0,
                         cursor,abi_size,cursor+abi_size,plan_size,0,0,0)
        struct.pack_into('<5I',metadata,cursor,index,entry,1,1,1)
        struct.pack_into('<I',metadata,cursor+16+4*128,1)
        struct.pack_into('<7I',metadata,cursor+abi_size,index,entry,4,0,4,4,0)
        cursor+=abi_size+plan_size
    data=bytearray(180)+metadata
    header=[80,len(data),0,80,96,2,0,0,0,0,0,0,0,0,180,len(metadata),0,0,0,0]
    struct.pack_into('<20I',data,0,*header)
    struct.pack_into('<4I',data,80,0,2,176,4)
    struct.pack_into('<I',data,176,12)
    for i in (0,1): struct.pack_into('<10I',data,96+40*i,100+i,i,0,200+i,i,0,0,0,0,0)
    return data


def fixture(name='entry-zero'):
    entry = name == 'positive' or name.startswith('entry-')
    event = dict(sequence=1, transaction_id=3, kind='EcallEnter', mode='Some(Kernel)',
                 call_id=0x82000001, status=None, pc=0xfc002208, write=None)
    events = [event, dict(event,sequence=2)]
    def append(**fields):
        events.append(dict(event, sequence=len(events) + 1, **fields))
    def store(tag,address,base,data):
        append(kind='KernelMemoryWrite',call_id=None,
               write=dict(tag=tag,address=address,offset=address-base,bytes=list(data)))
    def metadata_store(address,data):
        if ARENA+4 <= address < ARENA+4+len(ABI): tag,base=7,ARENA+4
        elif address < ARENA+4: tag,base=8,ARENA
        else: tag,base=8,ARENA+4+len(ABI)+(address-ARENA-4-len(ABI))//4096*4096
        store(tag,address,base,data)
    prefix = tail = None
    if name == 'positive':
        for offset in range(0,PREVIOUS,4): metadata_store(ARENA+offset,bytes(4))
        seeded=bytes([1])*(PREVIOUS+4)
        prefix=dict(arena_address=ARENA,config_length=0,reserved_bytes=4,
                    reset_write_events=PREVIOUS//4,previous_occupied_bytes=PREVIOUS,
                    final_sha256=sha(bytes(4)),seed_sha256=sha(seeded),
                    every_reserved_byte_zero=True,every_previous_byte_cleared_once_before_entry_import=True)
        tail=dict(arena_address=ARENA,arena_bytes=262144,active_rows=2,capacity_rows=64,
                  cleared_tail_bytes=PREVIOUS-4-len(METADATA),seed_sha256=sha(seeded),
                  final_sha256=sha(METADATA+bytes(PREVIOUS-4-len(METADATA))+bytes([1])*4),
                  live_abi_matches_input=True,unused_tail_zero=True,layout='compact-abi-and-plan',
                  live_metadata_bytes=len(METADATA),previous_occupied_bytes=PREVIOUS-4,
                  guard_after_previous_extent=[1]*4)
    if entry: append(kind='KernelCheckpoint',call_id=101,pc=ENTRY)
    complete=name=='positive' or name.startswith('entry-')
    if complete:
        data=METADATA if name=='positive' else ABI
        for offset in range(0,len(data),4):
            if name=='positive': metadata_store(ARENA+4+offset,data[offset:offset+4])
            else: store(7,ARENA+4+offset,ARENA+4,data[offset:offset+4])
    if name == 'positive':
        append(kind='KernelCheckpoint',call_id=102,pc=PUBLISH)
        append(kind='ContextInstalled',call_id=None)
        append(kind='EcallEnter',call_id=0x84000001)
    first_writes=sum(e['write'] is not None and e['write']['tag']==7 for e in events)
    sample=dict(name=name,transaction_id=3,events=events,
                **{'class':'KernelFault'},exit_code=None,grant_initial=[0]*4,grant_final=[0]*4,
                ledger_terminal='None',profile_config_prefix=prefix,entry_metadata_tail=tail,
                entry_candidate=dict(first_abi_address=ARENA+4,first_abi_sha256=sha(ABI if complete else bytes(len(ABI))),
                    first_abi_matches_input=complete,first_abi_nonzero_write=complete,
                    first_abi_write_events=first_writes,directory_publish_checkpoints=int(name=='positive'),
                    late_root_rejection_with_written_candidate=name in ('entry-one','entry-three')),
                detail='a0=0x00000025; bad entry metadata import' if entry
                    else 'ledger returned invalid tx input: Index (at PC=0xFC002208)')
    if name=='positive':
        sample.update({'class':'Completed','exit_code':144,
                       'ledger_terminal':'Some(Terminal { class: Staged, ... })','detail':''})
    return sample


class TxinProofTests(unittest.TestCase):
    def test_full_wire_layout_derives_compact_occupied_metadata(self):
        data = positive_input()
        self.assertEqual(txin_layout(data, LAYOUT), dict(EXPECTED,root_offset=80))
        for offset in (180+32+6*4, 180+128+16):
            bad = bytearray(data); bad[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                txin_layout(bad, LAYOUT)

    def check(self, sample):
        txin_execution(sample, sample['name'], 3, GRANT, ENTRY, PUBLISH, ARENA, EXPECTED, LAYOUT)

    def test_distinguishes_actual_vm_import_from_kernel_entry_rejection(self):
        self.check(fixture())
        self.check(fixture('handle-count'))
        wrong = fixture('handle-count')
        wrong['detail'] = 'a0=0x00000025; bad entry metadata import'
        with self.assertRaises(ValueError):
            self.check(wrong)

    def test_missing_or_unrelated_kernel_import_is_not_evidence(self):
        for field, value in [('call_id', 1), ('mode', 'Some(User)'), ('transaction_id', 4)]:
            bad = fixture(); bad['events'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(bad)

    def test_entry_label_cannot_replace_actual_checkpoint(self):
        for alteration in ('missing', 'wrong-pc', 'reordered'):
            bad = fixture()
            if alteration == 'missing':
                bad['events'] = [e for e in bad['events'] if e['kind'] != 'KernelCheckpoint']
            elif alteration == 'wrong-pc': bad['events'][2]['pc'] += 4
            else: bad['events'].reverse()
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                self.check(bad)

    def test_transient_grant_or_context_or_stage_prevents_credit(self):
        for kind, call, write in [
            ('ContextInstalled', None, None), ('EcallEnter', 0x84000001, None),
            ('KernelMemoryWrite', None, dict(tag=6,address=0xfc040000,offset=0,bytes=[1,0,0,0])),
        ]:
            bad = fixture()
            bad['events'].append(dict(bad['events'][0], sequence=len(bad['events'])+1, kind=kind,call_id=call,write=write))
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.check(bad)

    def test_complete_candidate_may_be_staged_before_late_root_rejection(self):
        for name in ('positive', 'entry-one', 'entry-three'):
            self.check(fixture(name))
        for alteration in ('missing-byte', 'wrong-byte', 'wrong-range', 'unknown-tag', 'early-write'):
            bad = fixture('entry-one')
            write_event = bad['events'][3]
            if alteration == 'missing-byte': write_event['write']['bytes'].pop()
            elif alteration == 'wrong-byte': write_event['write']['bytes'][0] ^= 1
            elif alteration == 'wrong-range': write_event['write']['address'] += 4
            elif alteration == 'unknown-tag': write_event['write']['tag'] = 9
            else:
                bad['events'][2], bad['events'][3] = bad['events'][3], bad['events'][2]
                for index, event in enumerate(bad['events'], 1): event['sequence'] = index
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                self.check(bad)

    def test_rejection_cannot_publish_candidate_directories(self):
        bad = fixture('entry-one')
        bad['events'].append(dict(bad['events'][0], sequence=len(bad['events'])+1,
                                 kind='KernelCheckpoint', call_id=102, pc=PUBLISH))
        with self.assertRaises(ValueError):
            self.check(bad)

    def test_profile_clearing_requires_complete_zero_stores_in_reserved_prefix(self):
        for alteration in ('nonzero', 'overrun', 'duplicate', 'false-count', 'missing-summary'):
            bad = fixture('positive')
            write = bad['events'][2]['write']
            if alteration == 'nonzero': write['bytes'][0] = 1
            elif alteration == 'overrun': write.update(address=ARENA+PREVIOUS, offset=PREVIOUS)
            elif alteration == 'duplicate': write.update(address=ARENA+4, offset=4)
            elif alteration == 'false-count': bad['profile_config_prefix']['reset_write_events'] -= 1
            else: bad['profile_config_prefix'] = None
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                self.check(bad)


if __name__ == '__main__':
    unittest.main()
