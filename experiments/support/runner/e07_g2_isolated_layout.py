"""Link preserved common objects with one transport; audit actual ELF bytes.

No target executable is run. A failed byte/placement audit is retained and is
never interpreted as admission to performance sampling.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from e05_experiment import require, read, write
from e07_g2_isolated_build import MODES, ROOT, sha
from performance_host import exclusive


class Elf:
    def __init__(self,path):
        self.path=Path(path);self.data=self.path.read_bytes();d=self.data
        require(d[:6]==b'\x7fELF\x02\x01','expected ELF64 little endian')
        kind,machine,version,entry,phoff,_,flags=struct.unpack_from('<HHIQQQI',d,16)
        require(machine==62 and version==1,'expected x86-64 ELF')
        self.loader=dict(kind=kind,machine=machine,entry=entry,phoff=phoff,flags=flags)
        offset=struct.unpack_from('<Q',d,40)[0]
        width,count,strings=struct.unpack_from('<HHH',d,58)
        require(width==64,'ELF section header size')
        rows=[struct.unpack_from('<IIQQQQIIQQ',d,offset+i*width) for i in range(count)]
        string=rows[strings];names=d[string[4]:string[4]+string[5]]
        self.sections={}
        for r in rows:
            name=names[r[0]:].split(b'\0')[0].decode()
            payload=b'' if r[1]==8 else d[r[4]:r[4]+r[5]]
            self.sections[name]=dict(kind=r[1],flags=r[2],address=r[3],offset=r[4],size=r[5],
                align=r[8],sha256=hashlib.sha256(payload).hexdigest())
        offset=struct.unpack_from('<Q',d,32)[0];width,count=struct.unpack_from('<HH',d,54)
        self.loads=[];self.program_headers=[];relro=[]
        for i in range(count):
            kind,flags,off,va,_,size,memsz,align=struct.unpack_from('<IIQQQQQQ',d,offset+i*width)
            self.program_headers.append((kind,flags,off,va,size,memsz,align))
            if kind==1:self.loads.append(dict(flags=flags,address=va,offset=off,size=size,memory_size=memsz,align=align))
            if kind==0x6474e552:relro.append((va,va+memsz))
        row=self.sections.get('.data.rel.ro')
        if row:require(any(a<=row['address'] and row['address']+row['size']<=b for a,b in relro),
            'read-only relocation data lost GNU_RELRO protection')

    def section_bytes(self,name):
        row=self.sections[name]
        return self.data[row['offset']:row['offset']+row['size']]


def unwind_records(elf):
    """Decode actual CIE/FDE pointers; never erase unknown encodings.

    Common instructions and LSDA/personality targets must match after decoding.
    Only FDEs covering the declared transport slot may change semantics.
    """
    raw=elf.section_bytes('.eh_frame');base=elf.sections['.eh_frame']['address']
    def leb(data,pos,signed=False):
        value=shift=0
        while True:
            require(pos<len(data) and shift<64,'invalid DWARF LEB')
            byte=data[pos];pos+=1;value|=(byte&127)<<shift;shift+=7
            if not byte&128:break
        if signed and byte&64:value-=1<<shift
        return value,pos
    def pointer(data,pos,encoding,address,data_base=None,range_only=False):
        enc=encoding&15
        formats={0:('<Q',8),3:('<I',4),4:('<Q',8),11:('<i',4),12:('<q',8)}
        require(enc in formats,'unsupported EH pointer width')
        fmt,width=formats[enc];value=struct.unpack_from(fmt,data,pos)[0];original=pos;pos+=width
        relative=0 if range_only else encoding&0x70
        require(relative in (0,0x10,0x30),'unsupported EH relative encoding')
        if relative==0x10:value+=address+original
        if relative==0x30:
            require(data_base is not None,'EH data base absent');value+=data_base
        return value,pos
    cies={};records={};offset=0
    while offset+4<=len(raw):
        length=struct.unpack_from('<I',raw,offset)[0]
        if length==0:
            require(not any(raw[offset:]),'nonzero data after EH terminator');break
        require(length!=0xffffffff and offset+4+length<=len(raw),'invalid DWARF frame length')
        end=offset+4+length;ident=struct.unpack_from('<I',raw,offset+4)[0];pos=offset+8
        if ident==0:
            version=raw[pos];pos+=1;require(version==1,'unknown CIE version')
            stop=raw.index(0,pos,end);augmentation=raw[pos:stop].decode();pos=stop+1
            code,pos=leb(raw,pos);alignment,pos=leb(raw,pos,True);register,pos=leb(raw,pos)
            require(augmentation.startswith('z'),'unsupported CIE augmentation')
            size,pos=leb(raw,pos);aug_end=pos+size
            fde_encoding=0;lsda_encoding=255;personality=None
            for char in augmentation[1:]:
                if char=='R':fde_encoding=raw[pos];pos+=1
                elif char=='L':lsda_encoding=raw[pos];pos+=1
                elif char=='P':
                    enc=raw[pos];pos+=1;value,pos=pointer(raw,pos,enc,base)
                    personality=dict(encoding=enc,target=value)
                else:raise ValueError('unsupported CIE augmentation '+char)
            require(pos==aug_end,'unparsed CIE augmentation')
            cies[offset]=dict(augmentation=augmentation,code_alignment=code,data_alignment=alignment,
                register=register,fde_encoding=fde_encoding,lsda_encoding=lsda_encoding,personality=personality,
                instructions=raw[pos:end].hex())
        else:
            cie=cies[offset+4-ident]
            start,pos=pointer(raw,pos,cie['fde_encoding'],base)
            size,pos=pointer(raw,pos,cie['fde_encoding'],base,range_only=True)
            aug_size,pos=leb(raw,pos);aug_end=pos+aug_size;lsda=None
            if cie['lsda_encoding']!=255 and aug_size:
                lsda,pos=pointer(raw,pos,cie['lsda_encoding'],base)
            require(pos==aug_end,'unparsed FDE augmentation')
            key=(start,start+size)
            require(key not in records,'duplicate FDE range')
            records[key]=dict(cie=cie,lsda=lsda,instructions=raw[pos:end].hex(),frame_address=base+offset)
        offset=end
    header=elf.section_bytes('.eh_frame_hdr');hb=elf.sections['.eh_frame_hdr']['address']
    require(header[:4]==b'\x01\x1b\x03\x3b','unknown EH search header encoding')
    frame,pos=pointer(header,4,header[1],hb)
    count,pos=pointer(header,pos,header[2],hb)
    require(frame==base and count==len(records),'EH search table count/pointer mismatch')
    by_address={v['frame_address']:k[0] for k,v in records.items()};last=-1
    for _ in range(count):
        pc,pos=pointer(header,pos,header[3],hb,hb)
        fde,pos=pointer(header,pos,header[3],hb,hb)
        require(pc>=last and by_address.get(fde)==pc,'EH search table is inconsistent');last=pc
    require(not any(header[pos:]),'unexpected EH search table tail')
    slot=elf.sections['.e07_transport'];low=slot['address'];high=low+slot['size']
    common={f'{a:x}-{b:x}':{k:v for k,v in value.items() if k!='frame_address'}
        for (a,b),value in records.items() if not low<=a<high}
    return dict(common=common,total_frames=len(records),mechanism_frames=len(records)-len(common),
        search_table_verified=True)


def script(obj,layout):
    # Actual padding INSIDE an output section reserves space. A loose dot
    # assignment between inserted output sections did not reserve the old gap.
    base=0x1000000 if layout=='main' else 0x2000040
    ro=0x800000 if layout=='main' else 0x9000c0
    unwind=0xb00000 if layout=='main' else 0xc00000
    # Restrict each mechanism region to this one selected object, not a wildcard
    # matching public core functions. Unwinding metadata remains genuine.
    return f'''SECTIONS {{
  .e07_transport {base:#x} : {{
    {obj}(.text.g2_selected_transport)
    . = ADDR(.e07_transport) + 0x8000;
    {obj}(.text.g2_selected_label)
    . = ADDR(.e07_transport) + 0x8100;
    {obj}(.text .text.*)
    ASSERT(. - ADDR(.e07_transport) <= 0x10000, "transport slot overflow");
    . = ADDR(.e07_transport) + 0x10000;
  }}
}} INSERT BEFORE .text;
SECTIONS {{
  .e07_rodata {ro:#x} : {{
    {obj}(.rodata.g2_selected_label)
    . = ADDR(.e07_rodata) + 0x100;
    {obj}(.rodata .rodata.* .gcc_except_table .gcc_except_table.*)
    ASSERT(. - ADDR(.e07_rodata) <= 0x10000, "transport data slot overflow");
    . = ADDR(.e07_rodata) + 0x10000;
  }}
}} INSERT BEFORE .rodata;
SECTIONS {{
  .eh_frame_hdr {unwind:#x} : {{ *(.eh_frame_hdr) . = ADDR(.eh_frame_hdr) + 0x20000; }}
  .eh_frame {unwind+0x100000:#x} : {{ KEEP(*(.eh_frame)) . = ADDR(.eh_frame) + 0x100000; }}
}} INSERT BEFORE .e07_transport;
SECTIONS {{
  .data.rel.ro : {{
    {obj}(.data.rel.ro .data.rel.ro.*)
    ASSERT(. - ADDR(.data.rel.ro) <= 0x10000, "transport relro slot overflow");
    . = ADDR(.data.rel.ro) + 0x10000;
    *(.data.rel.ro .data.rel.ro.*)
  }}
}} INSERT BEFORE .dynamic;
SECTIONS {{ .rela.plt 0x100000 : {{ *(.rela.plt) }} }} INSERT BEFORE .e07_rodata;
'''


def relocation_records(elf):
    data=elf.section_bytes('.rela.dyn')
    require(len(data)%24==0,'invalid dynamic relocation width')
    records=[struct.unpack_from('<QQq',data,i) for i in range(0,len(data),24)]
    slot=elf.sections['.data.rel.ro'];lo=slot['address'];hi=lo+0x10000
    common=[r for r in records if not lo<=r[0]<hi]
    mechanism=[r for r in records if lo<=r[0]<hi]
    ro=elf.sections['.e07_rodata']
    require(all(info==8 and ro['address']<=addend<ro['address']+ro['size']
        for address,info,addend in mechanism),'unexplained mechanism relocation')
    raw=elf.section_bytes('.dynamic');require(len(raw)%16==0,'invalid dynamic table')
    entries=[struct.unpack_from('<qQ',raw,i) for i in range(0,len(raw),16)]
    tags=dict(entries)
    require(tags.get(7)==elf.sections['.rela.dyn']['address'] and tags.get(8)==len(data),
        'dynamic relocation descriptor mismatch')
    relative=tags.get(0x6ffffff9,0)
    require(all(r[1]==8 for r in records[:relative]) and
        all(r[1]!=8 for r in records[relative:]),'relative relocation count mismatch')
    return dict(common=common,mechanism=mechanism,
        common_dynamic=[r for r in entries if r[0] not in (8,0x6ffffff9)],
        dynamic_counts_verified=True)


def got_roots(objects,out):
    """Reserve the union of relocation targets using one common inert object.

    None of these instructions execute. Non-relaxable GOTPCREL relocations
    create identical slots before the selected object is visited by the linker.
    No unselected transport implementation is included.
    """
    names=set()
    for value in objects.values():
        text=subprocess.check_output(['nm','-u',value['path']],text=True)
        for line in text.splitlines():
            fields=line.split()
            if fields and fields[0]=='U':names.add(fields[-1])
    require(all(n and all(c.isalnum() or c in '_.$' for c in n) for n in names),'unsafe relocation symbol')
    source=out/'common-got-roots.s'
    source.write_text('.section .text.g2_common_got_roots,"ax",@progbits\n'
        '.local g2_common_got_roots\ng2_common_got_roots:\n'+
        ''.join(f'  mov {n}@GOTPCREL(%rip), %rax\n' for n in sorted(names))+
        '  ret\n.section .note.GNU-stack,"",@progbits\n')
    obj=out/'common-got-roots.o'
    argv=['as','--64','-mrelax-relocations=no',str(source),'-o',str(obj)]
    result=subprocess.run(argv,capture_output=True,text=True)
    write(out/'got-roots.json',dict(argv=argv,returncode=result.returncode,stdout=result.stdout,stderr=result.stderr,
        undefined_targets=sorted(names),object_sha256=sha(obj) if obj.exists() else None,
        execution='unreferenced; never called; same object in all variants'))
    require(result.returncode==0,'GOT root assembly failed')
    return obj


def link(build,out,layout,*,lease=None):
    require(not out.exists(),'preserve previous layout attempt')
    out.mkdir(parents=True)
    plan=read(build/'plan.json');result=read(build/'result.json')
    require(result['status']=='BUILT_NOT_ADMITTED','build incomplete')
    command=read(build/'link/command.json');objects=result['objects']
    for mode,obj in objects.items():require(sha(obj['path'])==obj['sha256'],'transport object changed')
    common=[]
    for original,durable in zip(command['original_argv'],command['durable_argv'],strict=True):
        if original==objects['copy']['path']:continue
        if original in command['input_hashes']:
            require(sha(durable)==command['input_hashes'][original],'common link input changed: '+original)
            common.append(dict(path=durable,sha256=sha(durable)))
    write(out/'plan.json',dict(schema='txplane.g2.isolated-layout.v1',build=str(build),
        build_result_sha256=sha(build/'result.json'),layout=layout,backend=plan['backend'],probe=plan['probe'],common_inputs=common,
        garbage_collection='disabled identically to retain the same common native input sections',
        new_performance_sequences=0))
    variants={}
    with exclusive(lease=lease):
        roots=got_roots(objects,out)
        from intra_execution import parallel_map
        def link_mode(mode):
            folder=out/mode;folder.mkdir()
            obj=Path(objects[mode]['path'])
            ld=folder/'layout.ld';ld.write_text(script(obj,layout))
            argv=[]
            for original,durable in zip(command['original_argv'],command['durable_argv'],strict=True):
                if original==objects['copy']['path']:argv.append(str(roots))
                argv.append(str(obj) if original==objects['copy']['path'] else durable.replace('--gc-sections','--no-gc-sections'))
            oi=argv.index('-o');argv[oi+1]=str(folder/'driver')
            argv.extend(['-Wl,-T,'+str(ld),'-Wl,-Map,'+str(folder/'link.map')])
            write(folder/'command.json',dict(argv=[command['linker'],*argv]))
            with (folder/'stdout').open('x') as stdout,(folder/'stderr').open('x') as stderr:
                proc=subprocess.run([command['linker'],*argv],cwd=ROOT,stdout=stdout,stderr=stderr)
            write(folder/'exit.json',dict(returncode=proc.returncode))
            require(proc.returncode==0,'link failed; retained '+str(folder))
            elf=Elf(folder/'driver')
            variant=dict(sha256=sha(folder/'driver'),sections=elf.sections,loads=elf.loads)
            (folder/'readelf.txt').write_text(subprocess.check_output(['readelf','-lSW',folder/'driver'],text=True))
            print('LINK',plan['backend'],layout,mode,'PASS',flush=True)
            return mode, variant
        variants=dict(parallel_map('G2-static-layout', MODES[plan['backend']], link_mode, phase='build', out=out))
    report=audit(out,variants)
    return report['status']=='PASS'


def audit(out,variants=None,*,save=True):
    out=Path(out)
    if variants is None:
        layout=read(out/'plan.json')
        build={'backend':layout['backend']} if 'backend' in layout else read(Path(layout['build'])/'plan.json')
        variants={}
        for mode in MODES[build['backend']]:
            elf=Elf(out/mode/'driver')
            variants[mode]=dict(sha256=sha(out/mode/'driver'),sections=elf.sections,loads=elf.loads)
    # Metadata exceptions need separate structural proof before admission.
    # This initial strict report does not silently exempt all unwind/reloc data.
    baseline=variants['copy'];comparisons={}
    for mode,value in variants.items():
        if mode=='copy':continue
        left_elf=Elf(out/'copy/driver');right_elf=Elf(out/mode/'driver')
        names=set(baseline['sections'])|set(value['sections'])
        changes=[]
        for name in sorted(names):
            a=baseline['sections'].get(name);b=value['sections'].get(name)
            if not ((a and a['flags']&2) or (b and b['flags']&2)):continue
            if a!=b:
                fields=[k for k in ('kind','flags','address','size','align','sha256') if (a or {}).get(k)!=(b or {}).get(k)]
                if fields:changes.append(dict(section=name,fields=fields,baseline=a,candidate=b,
                    declared_mechanism_region=name in ('.e07_transport','.e07_rodata')
                        and fields==['sha256']))
        # Common CFI/LSDA/personality semantics must be identical; byte changes
        # may only encode frame-table offsets caused by the selected mechanism.
        left_unwind=unwind_records(Elf(out/'copy/driver'))
        right_unwind=unwind_records(Elf(out/mode/'driver'))
        unwind_equal=left_unwind['common']==right_unwind['common']
        left_reloc=relocation_records(Elf(out/'copy/driver'))
        right_reloc=relocation_records(Elf(out/mode/'driver'))
        reloc_equal=left_reloc['common']==right_reloc['common'] and left_reloc['common_dynamic']==right_reloc['common_dynamic']
        for row in changes:
            if row['section']=='.e07_rodata':
                a,b=row['baseline'],row['candidate']
                row['declared_mechanism_region']=(set(row['fields'])<={'sha256','align','flags'}
                    and (a['flags']^b['flags'])&~0x30==0
                    and all(0<s['align']<=16 and s['align']&(s['align']-1)==0
                        and s['address']%s['align']==0 for s in (a,b)))
                row['proof']='selected-object constants only; MERGE/STRINGS flags and natural alignment may differ, while address/extent and loader protections are identical'
            if row['section'] in ('.eh_frame','.eh_frame_hdr'):
                row['declared_mechanism_region']=row['fields']==['sha256'] and unwind_equal
                row['proof']='decoded common CFI, LSDA/personality targets and validated search table'
            if row['section']=='.note.gnu.build-id':
                a=Elf(out/'copy/driver').section_bytes('.note.gnu.build-id')
                b=Elf(out/mode/'driver').section_bytes('.note.gnu.build-id')
                row['declared_mechanism_region']=row['fields']==['sha256'] and a[:16]==b[:16] and a[12:16]==b'GNU\0'
                row['proof']='build identity note only; mapping/size/flags unchanged'
            if row['section'] in ('.rela.dyn','.dynamic'):
                row['declared_mechanism_region']=set(row['fields'])<={'size','sha256'} and reloc_equal
                row['proof']='identical common relocations/dynamic tags; only verified mechanism RELATIVE entries and their counts differ'
            if row['section']=='.data.rel.ro':
                a=Elf(out/'copy/driver').section_bytes('.data.rel.ro')
                b=Elf(out/mode/'driver').section_bytes('.data.rel.ro')
                row['declared_mechanism_region']=row['fields']==['sha256'] and a[0x10000:]==b[0x10000:] and reloc_equal
                row['proof']='only the first fixed 64 KiB belongs to the selected object; complete common tail identical'
        comparisons[mode]=dict(changes=changes,unexpected=[r for r in changes if not r['declared_mechanism_region']],
            common_unwind_equal=unwind_equal,common_unwind_frames=len(left_unwind['common']),
            common_relocations_equal=reloc_equal,
            loader_headers_equal=left_elf.loader==right_elf.loader and left_elf.program_headers==right_elf.program_headers,
            load_mapping_equal=baseline['loads']==value['loads'])
    passed=all(not v['unexpected'] and v['load_mapping_equal'] and v['loader_headers_equal'] for v in comparisons.values())
    report=dict(status='PASS' if passed else 'STATIC_MISMATCH',variants=variants,
        comparisons=comparisons,new_performance_sequences=0)
    if save: write(out/'audit.json',report)
    print('STATIC', 'PASS' if passed else 'MISMATCH',
        {k:[r['section'] for r in v['unexpected']] for k,v in comparisons.items()},flush=True)
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--layout',choices=('main','alternate'),required=True)
    args=parser.parse_args()
    link(args.build.resolve(),args.output.resolve(),args.layout)
