//! Read contract executables from TxPlane BPA bundles or bare RV32 ELF bytes.
//!
//! BPA is the container the SDK toolchain emits; only the embedded ELF image is
//! needed for prelink / VM tests.

const MAGIC: [u8; 4] = *b"BPA\0";
const HEADER_BYTES: usize = 40;
const PAYLOAD_HEADER_BYTES: usize = 20;

const FLAG_LAYOUT_IS_REF: u16 = 1 << 0;
const FLAG_ELF_IS_REF: u16 = 1 << 1;

struct Header {
    directory_offset: usize,
    module_count: usize,
}

/// Whether `bytes` looks like a BPA bundle rather than a bare executable.
pub fn is_bpa(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == MAGIC
}

/// Return the contract image from either a BPA bundle or a bare executable.
pub fn read_image_from_artifact(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if is_bpa(bytes) {
        return read_single_module(bytes).map(|module| module.elf);
    }
    Ok(bytes.to_vec())
}

struct BpaModule {
    elf: Vec<u8>,
}

fn read_single_module(bytes: &[u8]) -> Result<BpaModule, String> {
    let mut modules = read_modules(bytes)?;
    if modules.len() != 1 {
        return Err(format!(
            "expected exactly one module in the bundle, found {}",
            modules.len()
        ));
    }
    Ok(modules.remove(0))
}

fn read_modules(bytes: &[u8]) -> Result<Vec<BpaModule>, String> {
    let header = Header::parse(bytes)?;
    let mut cursor = Cursor::at(bytes, header.directory_offset);

    let mut entries = Vec::with_capacity(header.module_count);
    for _ in 0..header.module_count {
        cursor.u32()?;
        cursor.string()?;
        let offset = cursor.usize()?;
        let size = cursor.usize()?;
        cursor.skip(32)?;
        entries.push((offset, size));
    }

    entries
        .into_iter()
        .map(|(offset, size)| {
            let blob = bytes
                .get(offset..offset.saturating_add(size))
                .ok_or_else(|| "module blob runs past the end of the bundle".to_string())?;
            Ok(BpaModule {
                elf: read_image(blob)?,
            })
        })
        .collect()
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < HEADER_BYTES {
            return Err("bundle is shorter than its header".into());
        }
        if bytes[0..4] != MAGIC {
            return Err("missing BPA magic".into());
        }
        let mut cursor = Cursor::at(bytes, 4);
        let version = cursor.u32()?;
        if version != 1 {
            return Err(format!(
                "unsupported bundle version {version}; this reader handles version 1"
            ));
        }
        if cursor.usize()? != HEADER_BYTES {
            return Err("unexpected header size".into());
        }
        cursor.u32()?;
        cursor.u32()?;
        let module_count = cursor.usize()?;
        cursor.u32()?;
        cursor.u32()?;
        let directory_offset = cursor.usize()?;
        if directory_offset > bytes.len() {
            return Err("module directory starts past the end of the file".into());
        }
        Ok(Self {
            directory_offset,
            module_count,
        })
    }
}

fn read_image(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < PAYLOAD_HEADER_BYTES {
        return Err("module blob is shorter than its payload header".into());
    }
    let mut cursor = Cursor::at(blob, 4);
    cursor.skip(2)?;
    let flags = cursor.u16()?;
    if flags & (FLAG_LAYOUT_IS_REF | FLAG_ELF_IS_REF) != 0 {
        return Err("bundle uses shared assets; repack without --dedup_assets".into());
    }
    let abi_len = cursor.usize()?;
    let layout_len = cursor.usize()?;
    let elf_len = cursor.usize()?;

    let start = PAYLOAD_HEADER_BYTES
        .checked_add(abi_len)
        .and_then(|value| value.checked_add(layout_len))
        .ok_or_else(|| "payload lengths overflow".to_string())?;
    let end = start
        .checked_add(elf_len)
        .ok_or_else(|| "payload lengths overflow".to_string())?;
    blob.get(start..end)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| "module image runs past the end of its blob".into())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn at(bytes: &'a [u8], offset: usize) -> Self {
        Self { bytes, offset }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| "bundle offset overflow".to_string())?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "bundle is truncated".to_string())?;
        self.offset = end;
        Ok(value)
    }

    fn skip(&mut self, len: usize) -> Result<(), String> {
        self.take(len).map(|_| ())
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| "invalid u16".to_string())?,
        ))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| "invalid u32".to_string())?,
        ))
    }

    fn usize(&mut self) -> Result<usize, String> {
        usize::try_from(self.u32()?).map_err(|_| "length exceeds this platform".into())
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.usize()?;
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| "module name is not valid UTF-8".into())
    }
}

#[cfg(test)]
mod tests {
    use super::super::contract_fixtures::{ENTRY_BUNDLE, artifact_bytes};
    use super::*;

    #[test]
    fn unpacks_entry_bundle_to_riscv_elf() {
        let raw = artifact_bytes(ENTRY_BUNDLE);
        assert!(is_bpa(raw));
        let elf = read_image_from_artifact(raw).expect("bundle parses");
        assert_eq!(&elf[0..4], b"\x7fELF");
        assert_eq!(elf[4], 1);
        assert_eq!(elf[5], 1);
        assert_eq!(u16::from_le_bytes([elf[18], elf[19]]), 0xF3);
    }

    #[test]
    fn bare_elf_passes_through() {
        let elf = read_image_from_artifact(artifact_bytes(ENTRY_BUNDLE)).expect("bundle");
        let again = read_image_from_artifact(&elf).expect("bare image");
        assert_eq!(elf, again);
        assert!(!is_bpa(&elf));
    }
}
