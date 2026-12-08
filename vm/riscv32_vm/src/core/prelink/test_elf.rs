//! Hand-built RV32 ELF32 images for prelink tests (no toolchain required).

/// One `PT_DYNAMIC` `(d_tag, d_val)` pair.
#[derive(Debug, Clone, Copy)]
pub struct DynEntry {
    pub tag: u32,
    pub val: u32,
}

impl DynEntry {
    pub fn new(tag: u32, val: u32) -> Self {
        Self { tag, val }
    }
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_RX: u32 = 5;
const PF_RW: u32 = 6;

struct Segment {
    kind: u32,
    vaddr: u32,
    bytes: Vec<u8>,
}

/// Builds a minimal RISC-V ELF32 with one code `PT_LOAD` plus optional extra
/// segments and a `PT_DYNAMIC`.
pub struct ElfBuilder {
    code_vaddr: u32,
    code: Vec<u8>,
    dynamic: Vec<DynEntry>,
    extra: Vec<Segment>,
}

impl ElfBuilder {
    /// `code_vaddr` is an ORIGIN-0 RVA: the loader resolves it against the map base.
    pub fn new(code_vaddr: u32) -> Self {
        Self {
            code_vaddr,
            code: Vec::new(),
            dynamic: Vec::new(),
            extra: Vec::new(),
        }
    }

    pub fn with_code(mut self, words: &[u32]) -> Self {
        self.code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self
    }

    pub fn with_dynamic(mut self, entries: &[DynEntry]) -> Self {
        self.dynamic = entries.to_vec();
        self
    }

    /// Extra `PT_LOAD` segment, e.g. a `.init_array` holding function pointers.
    pub fn with_segment(mut self, vaddr: u32, bytes: Vec<u8>) -> Self {
        self.extra.push(Segment {
            kind: PT_LOAD,
            vaddr,
            bytes,
        });
        self
    }

    /// Extra `PT_LOAD` segment of words (function pointer arrays).
    pub fn with_word_segment(self, vaddr: u32, words: &[u32]) -> Self {
        let bytes = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.with_segment(vaddr, bytes)
    }

    pub fn build(self) -> Vec<u8> {
        let mut segments = vec![Segment {
            kind: PT_LOAD,
            vaddr: self.code_vaddr,
            bytes: self.code,
        }];
        segments.extend(self.extra);
        if !self.dynamic.is_empty() {
            let mut bytes = Vec::with_capacity((self.dynamic.len() + 1) * 8);
            for e in &self.dynamic {
                bytes.extend_from_slice(&e.tag.to_le_bytes());
                bytes.extend_from_slice(&e.val.to_le_bytes());
            }
            bytes.extend_from_slice(&[0u8; 8]); // DT_NULL
            segments.push(Segment {
                kind: PT_DYNAMIC,
                vaddr: 0,
                bytes,
            });
        }

        let phoff = 52u32;
        let phnum = segments.len() as u32;
        let mut data_offset = phoff + phnum * 32;

        let mut headers = Vec::new();
        let mut blob = Vec::new();
        for seg in &segments {
            data_offset = (data_offset + 3) & !3;
            while (phoff + phnum * 32 + blob.len() as u32) < data_offset {
                blob.push(0);
            }
            let len = seg.bytes.len() as u32;
            headers.push((seg.kind, data_offset, seg.vaddr, len));
            blob.extend_from_slice(&seg.bytes);
            data_offset += len;
        }

        let mut out = Vec::with_capacity(data_offset as usize);
        out.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
        out.push(1); // ELFCLASS32
        out.push(1); // ELFDATA2LSB
        out.push(1); // EV_CURRENT
        out.push(0); // System V
        out.push(0); // ABI version
        out.extend_from_slice(&[0u8; 7]); // padding
        out.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        out.extend_from_slice(&0xF3u16.to_le_bytes()); // EM_RISCV
        out.extend_from_slice(&1u32.to_le_bytes()); // version
        out.extend_from_slice(&self.code_vaddr.to_le_bytes()); // e_entry
        out.extend_from_slice(&phoff.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // e_shoff
        out.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        out.extend_from_slice(&52u16.to_le_bytes()); // e_ehsize
        out.extend_from_slice(&32u16.to_le_bytes()); // e_phentsize
        out.extend_from_slice(&(phnum as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
        out.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
        out.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx

        for (kind, offset, vaddr, len) in headers {
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&vaddr.to_le_bytes());
            out.extend_from_slice(&vaddr.to_le_bytes()); // p_paddr
            out.extend_from_slice(&len.to_le_bytes()); // p_filesz
            out.extend_from_slice(&len.to_le_bytes()); // p_memsz
            let flags = if kind == PT_LOAD && vaddr == self.code_vaddr {
                PF_RX
            } else {
                PF_RW
            };
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&4u32.to_le_bytes()); // p_align
        }
        out.extend_from_slice(&blob);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::elf_loader::ElfParser;

    #[test]
    fn builder_produces_parseable_elf() {
        let bytes = ElfBuilder::new(0x1000)
            .with_code(&[0x0000_0073])
            .with_word_segment(0x2000, &[0xDEAD_BEEF])
            .with_dynamic(&[DynEntry::new(25, 0x2000), DynEntry::new(27, 4)])
            .build();

        let elf = ElfParser::parse_data(&bytes).unwrap();
        assert_eq!(elf.entry_raw(), 0x1000);
        assert_eq!(elf.program_headers.len(), 3);
        let code = &elf.program_headers[0];
        let start = code.offset as usize;
        assert_eq!(
            &elf.data()[start..start + 4],
            &0x0000_0073u32.to_le_bytes(),
            "code segment points at the ecall word"
        );
    }
}
