use std::io::{Read, Write};

use anyhow::{bail, Context, Result};

use crate::format::{
    AbiEncoding, DatatypeKind, FileHeaderV1, LayoutEncoding, ModuleEntry, ModulePayloadHeader,
    TypeDeclaration, BPA_MAGIC, BPA_VERSION_V1, BPA_VERSION_V2, FILE_HEADER_SIZE,
};

pub(crate) fn serialized_type_decl_size(ty: &TypeDeclaration) -> usize {
    4 + 1 + 3 + 4 + ty.logic_module_name.len() + 4 + ty.datatype_name.len()
}

pub(crate) fn serialized_module_entry_size(entry: &ModuleEntry) -> usize {
    4 + 4 + entry.module_name.len() + 4 + 4 + 32
}

pub(crate) fn write_header(mut writer: impl Write, header: &FileHeaderV1) -> Result<()> {
    writer.write_all(&header.magic)?;
    write_u32(&mut writer, header.version)?;
    write_u32(&mut writer, header.header_size)?;
    write_u32(&mut writer, header.dependency_count)?;
    write_u32(&mut writer, header.type_count)?;
    write_u32(&mut writer, header.module_count)?;
    write_u32(&mut writer, header.dependency_offset)?;
    write_u32(&mut writer, header.type_offset)?;
    write_u32(&mut writer, header.directory_offset)?;
    write_u32(&mut writer, header.module_data_offset)?;
    Ok(())
}

pub(crate) fn read_header(mut reader: impl Read) -> Result<FileHeaderV1> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    Ok(FileHeaderV1 {
        magic,
        version: read_u32(&mut reader)?,
        header_size: read_u32(&mut reader)?,
        dependency_count: read_u32(&mut reader)?,
        type_count: read_u32(&mut reader)?,
        module_count: read_u32(&mut reader)?,
        dependency_offset: read_u32(&mut reader)?,
        type_offset: read_u32(&mut reader)?,
        directory_offset: read_u32(&mut reader)?,
        module_data_offset: read_u32(&mut reader)?,
    })
}

pub(crate) fn validate_header(header: &FileHeaderV1, file_len: usize) -> Result<()> {
    if header.magic != BPA_MAGIC {
        bail!(
            "invalid magic: expected {:?}, got {:?}",
            BPA_MAGIC,
            header.magic
        );
    }
    if header.version != BPA_VERSION_V1 && header.version != BPA_VERSION_V2 {
        bail!(
            "unsupported BPA version: expected {} or {}, got {}",
            BPA_VERSION_V1,
            BPA_VERSION_V2,
            header.version
        );
    }
    if header.header_size != FILE_HEADER_SIZE {
        bail!(
            "unexpected header_size: expected {}, got {}",
            FILE_HEADER_SIZE,
            header.header_size
        );
    }
    if header.dependency_offset != header.header_size {
        bail!(
            "unexpected dependency_offset: expected {}, got {}",
            header.header_size,
            header.dependency_offset
        );
    }

    let file_len_u32 = u32::try_from(file_len).context("input too large (>u32)")?;
    if header.dependency_offset > header.type_offset
        || header.type_offset > header.directory_offset
        || header.directory_offset > header.module_data_offset
        || header.module_data_offset > file_len_u32
    {
        bail!(
            "invalid header offsets: dep={} type={} dir={} data={} file_size={}",
            header.dependency_offset,
            header.type_offset,
            header.directory_offset,
            header.module_data_offset,
            file_len_u32
        );
    }
    Ok(())
}

pub(crate) fn print_header(header: &FileHeaderV1) {
    println!("FileHeaderV1:");
    println!("  magic: {:?}", header.magic);
    println!("  version: {}", header.version);
    println!("  header_size: {}", header.header_size);
    println!("  dependency_count: {}", header.dependency_count);
    println!("  type_count: {}", header.type_count);
    println!("  module_count: {}", header.module_count);
    println!("  dependency_offset: {}", header.dependency_offset);
    println!("  type_offset: {}", header.type_offset);
    println!("  directory_offset: {}", header.directory_offset);
    println!("  module_data_offset: {}", header.module_data_offset);
}

pub(crate) fn write_type_decl(mut writer: impl Write, ty: &TypeDeclaration) -> Result<()> {
    write_u32(&mut writer, ty.owner_unit_index)?;
    write_u8(&mut writer, ty.kind.to_u8())?;
    writer.write_all(&[0u8; 3])?;
    write_string(&mut writer, &ty.logic_module_name)?;
    write_string(&mut writer, &ty.datatype_name)?;
    Ok(())
}

pub(crate) fn read_type_decl(mut reader: impl Read) -> Result<TypeDeclaration> {
    let owner_unit_index = read_u32(&mut reader)?;
    let kind = DatatypeKind::from_u8(read_u8(&mut reader)?)?;
    let mut reserved = [0u8; 3];
    reader.read_exact(&mut reserved)?;
    Ok(TypeDeclaration {
        owner_unit_index,
        kind,
        logic_module_name: read_string(&mut reader)?,
        datatype_name: read_string(&mut reader)?,
    })
}

pub(crate) fn write_module_entry(mut writer: impl Write, entry: &ModuleEntry) -> Result<()> {
    write_u32(&mut writer, entry.unit_index)?;
    write_string(&mut writer, &entry.module_name)?;
    write_u32(&mut writer, entry.offset)?;
    write_u32(&mut writer, entry.size)?;
    writer.write_all(&entry.hash)?;
    Ok(())
}

pub(crate) fn read_module_entry(mut reader: impl Read) -> Result<ModuleEntry> {
    let unit_index = read_u32(&mut reader)?;
    let module_name = read_string(&mut reader)?;
    let offset = read_u32(&mut reader)?;
    let size = read_u32(&mut reader)?;
    let mut hash = [0u8; 32];
    reader.read_exact(&mut hash)?;
    Ok(ModuleEntry {
        unit_index,
        module_name,
        offset,
        size,
        hash,
    })
}

pub(crate) fn write_module_payload_header(
    mut writer: impl Write,
    header: &ModulePayloadHeader,
) -> Result<()> {
    write_u32(&mut writer, header.unit_index)?;
    write_u8(&mut writer, header.abi_encoding.to_u8())?;
    write_u8(&mut writer, header.layout_encoding.to_u8())?;
    write_u16(&mut writer, header.flags)?;
    write_u32(&mut writer, header.abi_len)?;
    write_u32(&mut writer, header.layout_len)?;
    write_u32(&mut writer, header.elf_len)?;
    Ok(())
}

pub(crate) fn read_module_payload_header(mut reader: impl Read) -> Result<ModulePayloadHeader> {
    let unit_index = read_u32(&mut reader)?;
    let abi_encoding = AbiEncoding::from_u8(read_u8(&mut reader)?)?;
    let layout_encoding = LayoutEncoding::from_u8(read_u8(&mut reader)?)?;
    let flags = read_u16(&mut reader)?;
    Ok(ModulePayloadHeader {
        unit_index,
        abi_encoding,
        layout_encoding,
        flags,
        abi_len: read_u32(&mut reader)?,
        layout_len: read_u32(&mut reader)?,
        elf_len: read_u32(&mut reader)?,
    })
}

pub(crate) fn write_string(mut writer: impl Write, value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    write_u32(
        &mut writer,
        u32::try_from(bytes.len()).context("string too long (>u32)")?,
    )?;
    writer.write_all(bytes)?;
    Ok(())
}

pub(crate) fn read_string(mut reader: impl Read) -> Result<String> {
    let len = read_u32(&mut reader)? as usize;
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    String::from_utf8(bytes).context("string field is not valid UTF-8")
}

pub(crate) fn write_u8(mut writer: impl Write, value: u8) -> Result<()> {
    writer.write_all(&[value])?;
    Ok(())
}

pub(crate) fn write_u16(mut writer: impl Write, value: u16) -> Result<()> {
    writer.write_all(&value.to_le_bytes())?;
    Ok(())
}

pub(crate) fn write_u32(mut writer: impl Write, value: u32) -> Result<()> {
    writer.write_all(&value.to_le_bytes())?;
    Ok(())
}

pub(crate) fn read_u8(mut reader: impl Read) -> Result<u8> {
    let mut buf = [0u8; 1];
    reader.read_exact(&mut buf)?;
    Ok(buf[0])
}

pub(crate) fn read_u16(mut reader: impl Read) -> Result<u16> {
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

pub(crate) fn read_u32(mut reader: impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub(crate) fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
