//! ABI parallel image (v1) for the `with_abi` prelink entry.
//!
//! Host builds a self-describing image inside the guest reservation at
//! [`ABI_RESERVATION_BASE`], the guest reads arguments through it and writes the
//! primary return plus mutable-argument writebacks back into it. The host then
//! reads results through the descriptors ([`collect_guest_readback_v1`]) instead
//! of scanning raw memory.
//!
//! Image layout (all little endian, all offsets relative to the image base):
//!
//! ```text
//! +0x00 header          magic "ABI1" | version | image_size | arg_count
//!                       arg_desc_off | return_desc_off | writeback_index_off | flags
//! ....  arg descriptors  type_layout_id | pass_mode | data_ptr | data_len
//! ....  return desc      capacity | len (guest) | ptr | status (guest)
//! ....  writeback index  count, then: arg_index | ptr | capacity | len (guest)
//! ....  payload blob     argument bytes, return buffer, scratch
//! ```

use crate::core::vm_state::VMState;

use super::PrelinkedRunError;

/// Guest base address of the ABI reservation.
pub const ABI_RESERVATION_BASE: u32 = 0x0100_0000;
/// Upper bound of the ABI reservation; a larger image is rejected before load.
pub const ABI_RESERVATION_SIZE: u32 = 0x0150_0000;
/// Image format version written into the header.
pub const ABI_IMAGE_VERSION: u32 = 1;
/// Header magic (`b"ABI1"`).
pub const ABI_IMAGE_MAGIC: u32 = u32::from_le_bytes(*b"ABI1");

pub const ABI_HEADER_SIZE: u32 = 32;
pub const ABI_ARG_DESC_SIZE: u32 = 16;
pub const ABI_RETURN_DESC_SIZE: u32 = 16;
pub const ABI_WRITEBACK_ENTRY_SIZE: u32 = 16;

/// `flags` bit set when the image carries real arguments (not a reservation stub).
pub const ABI_FLAG_POPULATED: u32 = 1;

/// Environment gate for the ABI parallel image (see `TXPLANE_ENABLE_ABI_PARALLEL`).
pub const ABI_PARALLEL_ENV: &str = "TXPLANE_ENABLE_ABI_PARALLEL";

pub const DEFAULT_MAX_PRIMARY_RETURN_BYTES: u32 = 4096;
pub const DEFAULT_SCRATCH_BYTES: u32 = 4096;

/// How an argument is handed to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiPassMode {
    /// By value; guest may not write back.
    Value,
    /// By shared reference; guest may not write back.
    Ref,
    /// By mutable reference; guest may write back through the writeback index.
    MutRef,
}

impl AbiPassMode {
    pub fn as_u32(self) -> u32 {
        match self {
            AbiPassMode::Value => 0,
            AbiPassMode::Ref => 1,
            AbiPassMode::MutRef => 2,
        }
    }

    pub fn is_writeback(self) -> bool {
        matches!(self, AbiPassMode::MutRef)
    }
}

/// One call argument as staged by the host.
#[derive(Debug, Clone)]
pub struct AbiCallArgument {
    /// Opaque host-side layout id (e.g. `ABI_PROBE_TYPE_LAYOUT_TX_CONTEXT`).
    pub type_layout_id: u32,
    pub pass_mode: AbiPassMode,
    pub data: Vec<u8>,
    /// Extra bytes reserved past `data` so the guest can grow a mutable argument.
    pub writeback_capacity: u32,
}

impl AbiCallArgument {
    pub fn value(type_layout_id: u32, data: Vec<u8>) -> Self {
        Self {
            type_layout_id,
            pass_mode: AbiPassMode::Value,
            data,
            writeback_capacity: 0,
        }
    }

    pub fn reference(type_layout_id: u32, data: Vec<u8>) -> Self {
        Self {
            type_layout_id,
            pass_mode: AbiPassMode::Ref,
            data,
            writeback_capacity: 0,
        }
    }

    pub fn mut_reference(type_layout_id: u32, data: Vec<u8>, writeback_capacity: u32) -> Self {
        Self {
            type_layout_id,
            pass_mode: AbiPassMode::MutRef,
            data,
            writeback_capacity,
        }
    }

    /// Bytes reserved for this argument's payload region.
    pub fn capacity(&self) -> u32 {
        let len = self.data.len() as u32;
        if self.pass_mode.is_writeback() {
            len.saturating_add(self.writeback_capacity)
        } else {
            len
        }
    }
}

#[derive(Debug, Clone)]
pub struct AbiBuildOptions {
    /// Guest scratch area appended after the return buffer.
    pub scratch_bytes: u32,
}

impl Default for AbiBuildOptions {
    fn default() -> Self {
        Self {
            scratch_bytes: DEFAULT_SCRATCH_BYTES,
        }
    }
}

/// Host-side description of one guest call.
#[derive(Debug, Clone)]
pub struct AbiCallInput {
    pub arguments: Vec<AbiCallArgument>,
    pub build_options: AbiBuildOptions,
    pub max_primary_return_bytes: u32,
}

impl AbiCallInput {
    pub fn new(arguments: Vec<AbiCallArgument>) -> Self {
        Self {
            arguments,
            build_options: AbiBuildOptions::default(),
            max_primary_return_bytes: DEFAULT_MAX_PRIMARY_RETURN_BYTES,
        }
    }

    pub fn with_max_primary_return_bytes(mut self, bytes: u32) -> Self {
        self.max_primary_return_bytes = bytes;
        self
    }
}

impl Default for AbiCallInput {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

/// A `[addr, addr + len)` span inside the ABI image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbiRegion {
    pub addr: u32,
    pub len: u32,
}

/// Resolved placement of a single argument.
#[derive(Debug, Clone, Copy)]
pub struct AbiArgLayout {
    pub type_layout_id: u32,
    pub pass_mode: AbiPassMode,
    pub desc_addr: u32,
    /// Payload span; `len` is the initial data length, `capacity` the reserved size.
    pub data: AbiRegion,
    pub capacity: u32,
}

/// Resolved placement of the whole image.
#[derive(Debug, Clone)]
pub struct AbiImageLayout {
    pub base: u32,
    pub total_size: u32,
    pub header_addr: u32,
    pub arg_desc_addr: u32,
    pub return_desc_addr: u32,
    pub return_buffer: AbiRegion,
    pub writeback_index_addr: u32,
    pub scratch: AbiRegion,
    pub args: Vec<AbiArgLayout>,
    /// Argument indices with `MutRef` pass mode, in writeback index order.
    pub writeback_args: Vec<u32>,
}

impl AbiImageLayout {
    pub fn arg_count(&self) -> u32 {
        self.args.len() as u32
    }

    pub fn writeback_count(&self) -> u32 {
        self.writeback_args.len() as u32
    }

    pub fn arg(&self, index: usize) -> Option<&AbiArgLayout> {
        self.args.get(index)
    }
}

/// What the guest wrote back through the ABI image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbiReadback {
    /// Guest-provided status word from the return descriptor (0 = success).
    pub status: u32,
    pub primary_return: Vec<u8>,
    pub writebacks: Vec<AbiWriteback>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiWriteback {
    pub arg_index: u32,
    pub data: Vec<u8>,
}

#[inline]
fn align8(addr: u32) -> u32 {
    (addr.wrapping_add(7)) & !7
}

/// Parse the ABI parallel gate value (`1` / `true` / `yes`, case insensitive).
pub fn parse_env_flag(value: Option<&str>) -> bool {
    match value {
        Some(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        None => false,
    }
}

/// Whether `TXPLANE_ENABLE_ABI_PARALLEL` enables the ABI image for this process.
pub fn abi_parallel_enabled() -> bool {
    parse_env_flag(std::env::var(ABI_PARALLEL_ENV).ok().as_deref())
}

/// Resolve addresses for every part of the image without touching guest memory.
pub fn build_image_layout_v1(input: &AbiCallInput) -> Result<AbiImageLayout, PrelinkedRunError> {
    build_image_layout_v1_at(ABI_RESERVATION_BASE, input)
}

/// [`build_image_layout_v1`] at an explicit base (tests / alternative reservations).
pub fn build_image_layout_v1_at(
    base: u32,
    input: &AbiCallInput,
) -> Result<AbiImageLayout, PrelinkedRunError> {
    let arg_count = input.arguments.len() as u32;
    let writeback_args: Vec<u32> = input
        .arguments
        .iter()
        .enumerate()
        .filter(|(_, arg)| arg.pass_mode.is_writeback())
        .map(|(i, _)| i as u32)
        .collect();

    let mut cursor = base;
    let header_addr = cursor;
    cursor = cursor.wrapping_add(ABI_HEADER_SIZE);

    let arg_desc_addr = cursor;
    cursor = cursor.wrapping_add(arg_count.wrapping_mul(ABI_ARG_DESC_SIZE));

    let return_desc_addr = cursor;
    cursor = cursor.wrapping_add(ABI_RETURN_DESC_SIZE);

    let writeback_index_addr = cursor;
    cursor = cursor
        .wrapping_add(4)
        .wrapping_add((writeback_args.len() as u32).wrapping_mul(ABI_WRITEBACK_ENTRY_SIZE));

    let mut args = Vec::with_capacity(input.arguments.len());
    for (index, arg) in input.arguments.iter().enumerate() {
        let capacity = arg.capacity();
        cursor = align8(cursor);
        args.push(AbiArgLayout {
            type_layout_id: arg.type_layout_id,
            pass_mode: arg.pass_mode,
            desc_addr: arg_desc_addr.wrapping_add((index as u32).wrapping_mul(ABI_ARG_DESC_SIZE)),
            data: AbiRegion {
                addr: cursor,
                len: arg.data.len() as u32,
            },
            capacity,
        });
        cursor = cursor.wrapping_add(capacity);
    }

    cursor = align8(cursor);
    let return_buffer = AbiRegion {
        addr: cursor,
        len: input.max_primary_return_bytes,
    };
    cursor = cursor.wrapping_add(input.max_primary_return_bytes);

    cursor = align8(cursor);
    let scratch = AbiRegion {
        addr: cursor,
        len: input.build_options.scratch_bytes,
    };
    cursor = cursor.wrapping_add(input.build_options.scratch_bytes);

    let total_size = cursor.wrapping_sub(base);
    if cursor < base || total_size > ABI_RESERVATION_SIZE {
        return Err(PrelinkedRunError::AbiImageTooLarge {
            needed: total_size,
            available: ABI_RESERVATION_SIZE,
        });
    }

    Ok(AbiImageLayout {
        base,
        total_size,
        header_addr,
        arg_desc_addr,
        return_desc_addr,
        return_buffer,
        writeback_index_addr,
        scratch,
        args,
        writeback_args,
    })
}

fn write_word(state: &mut VMState, addr: u32, value: u32) -> Result<(), PrelinkedRunError> {
    state
        .store_word(addr, value)
        .map_err(|e| PrelinkedRunError::Memory(format!("abi image write at 0x{addr:08X}: {e}")))
}

fn read_word(state: &VMState, addr: u32) -> Result<u32, PrelinkedRunError> {
    state
        .load_word(addr)
        .map_err(|e| PrelinkedRunError::Memory(format!("abi image read at 0x{addr:08X}: {e}")))
}

fn write_header(
    state: &mut VMState,
    layout: &AbiImageLayout,
    flags: u32,
) -> Result<(), PrelinkedRunError> {
    let h = layout.header_addr;
    write_word(state, h, ABI_IMAGE_MAGIC)?;
    write_word(state, h + 4, ABI_IMAGE_VERSION)?;
    write_word(state, h + 8, layout.total_size)?;
    write_word(state, h + 12, layout.arg_count())?;
    write_word(
        state,
        h + 16,
        layout.arg_desc_addr.wrapping_sub(layout.base),
    )?;
    write_word(
        state,
        h + 20,
        layout.return_desc_addr.wrapping_sub(layout.base),
    )?;
    write_word(
        state,
        h + 24,
        layout.writeback_index_addr.wrapping_sub(layout.base),
    )?;
    write_word(state, h + 28, flags)?;
    Ok(())
}

/// Write the full image (header, descriptors, payload) into guest memory.
pub fn populate_abi_image_layout_v1(
    state: &mut VMState,
    layout: &AbiImageLayout,
    input: &AbiCallInput,
) -> Result<(), PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::populate_abi_image_layout_v1")
        .map_err(PrelinkedRunError::Memory)?;
    write_header(state, layout, ABI_FLAG_POPULATED)?;

    for (arg, placed) in input.arguments.iter().zip(layout.args.iter()) {
        let d = placed.desc_addr;
        write_word(state, d, placed.type_layout_id)?;
        write_word(state, d + 4, placed.pass_mode.as_u32())?;
        write_word(state, d + 8, placed.data.addr)?;
        write_word(state, d + 12, placed.data.len)?;
        if !arg.data.is_empty() {
            state
                .memory
                .write_bytes(placed.data.addr, &arg.data)
                .map_err(|e| {
                    PrelinkedRunError::Memory(format!(
                        "abi payload write at 0x{:08X}: {e}",
                        placed.data.addr
                    ))
                })?;
        }
    }

    let r = layout.return_desc_addr;
    write_word(state, r, layout.return_buffer.len)?;
    write_word(state, r + 4, 0)?; // len, guest writes
    write_word(state, r + 8, layout.return_buffer.addr)?;
    write_word(state, r + 12, 0)?; // status, guest writes

    write_word(state, layout.writeback_index_addr, layout.writeback_count())?;
    for (slot, &arg_index) in layout.writeback_args.iter().enumerate() {
        let entry = layout
            .writeback_index_addr
            .wrapping_add(4)
            .wrapping_add((slot as u32).wrapping_mul(ABI_WRITEBACK_ENTRY_SIZE));
        let placed = &layout.args[arg_index as usize];
        write_word(state, entry, arg_index)?;
        write_word(state, entry + 4, placed.data.addr)?;
        write_word(state, entry + 8, placed.capacity)?;
        write_word(state, entry + 12, 0)?; // len, guest writes
    }

    Ok(())
}

/// Gate enabled but no call input: only reserve the image so the guest sees a valid,
/// empty header instead of zeroed memory.
pub fn populate_parallel_abi_v1_stub(
    state: &mut VMState,
) -> Result<AbiImageLayout, PrelinkedRunError> {
    state
        .ensure_bootstrap_memory("prelink::populate_parallel_abi_v1_stub")
        .map_err(PrelinkedRunError::Memory)?;
    let layout = build_image_layout_v1(&AbiCallInput::default())?;
    write_header(state, &layout, 0)?;
    write_word(state, layout.return_desc_addr, layout.return_buffer.len)?;
    write_word(state, layout.return_desc_addr + 4, 0)?;
    write_word(
        state,
        layout.return_desc_addr + 8,
        layout.return_buffer.addr,
    )?;
    write_word(state, layout.return_desc_addr + 12, 0)?;
    write_word(state, layout.writeback_index_addr, 0)?;
    Ok(layout)
}

fn read_region(state: &VMState, addr: u32, len: u32) -> Result<Vec<u8>, PrelinkedRunError> {
    let mut out = Vec::with_capacity(len as usize);
    for i in 0..len {
        let byte = state.load_byte(addr.wrapping_add(i)).map_err(|e| {
            PrelinkedRunError::Memory(format!("abi readback at 0x{:08X}: {e}", addr + i))
        })?;
        out.push(byte as u8);
    }
    Ok(out)
}

/// Read the primary return and mutable-argument writebacks through the descriptors.
pub fn collect_guest_readback_v1(
    state: &VMState,
    layout: &AbiImageLayout,
) -> Result<AbiReadback, PrelinkedRunError> {
    let r = layout.return_desc_addr;
    let capacity = read_word(state, r)?;
    let len = read_word(state, r + 4)?;
    let ptr = read_word(state, r + 8)?;
    let status = read_word(state, r + 12)?;
    if len > capacity {
        return Err(PrelinkedRunError::AbiReadback(format!(
            "return len {len} exceeds capacity {capacity}"
        )));
    }
    let primary_return = read_region(state, ptr, len)?;

    let count = read_word(state, layout.writeback_index_addr)?;
    if count != layout.writeback_count() {
        return Err(PrelinkedRunError::AbiReadback(format!(
            "writeback count {count} does not match staged {}",
            layout.writeback_count()
        )));
    }

    let mut writebacks = Vec::with_capacity(count as usize);
    for slot in 0..count {
        let entry = layout
            .writeback_index_addr
            .wrapping_add(4)
            .wrapping_add(slot.wrapping_mul(ABI_WRITEBACK_ENTRY_SIZE));
        let arg_index = read_word(state, entry)?;
        let ptr = read_word(state, entry + 4)?;
        let entry_capacity = read_word(state, entry + 8)?;
        let entry_len = read_word(state, entry + 12)?;
        if entry_len == 0 {
            continue;
        }
        if entry_len > entry_capacity {
            return Err(PrelinkedRunError::AbiReadback(format!(
                "writeback arg {arg_index} len {entry_len} exceeds capacity {entry_capacity}"
            )));
        }
        writebacks.push(AbiWriteback {
            arg_index,
            data: read_region(state, ptr, entry_len)?,
        });
    }

    Ok(AbiReadback {
        status,
        primary_return,
        writebacks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> AbiCallInput {
        AbiCallInput::new(vec![
            AbiCallArgument::value(7, vec![1, 2, 3, 4]),
            AbiCallArgument::mut_reference(9, vec![0xAA; 8], 8),
        ])
        .with_max_primary_return_bytes(64)
    }

    #[test]
    fn env_gate_accepts_documented_values() {
        for v in ["1", "true", "TRUE", "yes", " Yes "] {
            assert!(parse_env_flag(Some(v)), "{v} should enable");
        }
        for v in ["0", "false", "no", ""] {
            assert!(!parse_env_flag(Some(v)), "{v} should not enable");
        }
        assert!(!parse_env_flag(None));
    }

    #[test]
    fn layout_regions_are_ordered_and_non_overlapping() {
        let layout = build_image_layout_v1(&sample_input()).unwrap();
        assert_eq!(layout.base, ABI_RESERVATION_BASE);
        assert_eq!(layout.header_addr, ABI_RESERVATION_BASE);
        assert_eq!(layout.arg_desc_addr, ABI_RESERVATION_BASE + ABI_HEADER_SIZE);
        assert_eq!(layout.arg_count(), 2);
        assert_eq!(layout.writeback_args, vec![1]);

        let arg0 = layout.arg(0).unwrap();
        let arg1 = layout.arg(1).unwrap();
        assert!(arg0.data.addr >= layout.writeback_index_addr);
        assert!(arg1.data.addr >= arg0.data.addr + arg0.capacity);
        assert_eq!(arg1.capacity, 16, "mut ref reserves data + writeback");
        assert!(layout.return_buffer.addr >= arg1.data.addr + arg1.capacity);
        assert!(layout.scratch.addr >= layout.return_buffer.addr + layout.return_buffer.len);
        assert_eq!(
            layout.total_size,
            layout.scratch.addr + layout.scratch.len - layout.base
        );
    }

    #[test]
    fn oversized_image_is_rejected() {
        let input = AbiCallInput::new(vec![]).with_max_primary_return_bytes(ABI_RESERVATION_SIZE);
        let err = build_image_layout_v1(&input).unwrap_err();
        assert!(
            matches!(err, PrelinkedRunError::AbiImageTooLarge { .. }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn populate_writes_header_descriptors_and_payload() {
        let input = sample_input();
        let layout = build_image_layout_v1(&input).unwrap();
        let mut state = VMState::new(1usize << 32);
        populate_abi_image_layout_v1(&mut state, &layout, &input).unwrap();

        assert_eq!(
            state.load_word(layout.header_addr).unwrap(),
            ABI_IMAGE_MAGIC
        );
        assert_eq!(
            state.load_word(layout.header_addr + 4).unwrap(),
            ABI_IMAGE_VERSION
        );
        assert_eq!(state.load_word(layout.header_addr + 12).unwrap(), 2);
        assert_eq!(
            state.load_word(layout.header_addr + 28).unwrap(),
            ABI_FLAG_POPULATED
        );

        let arg0 = layout.arg(0).unwrap();
        assert_eq!(state.load_word(arg0.desc_addr).unwrap(), 7);
        assert_eq!(
            state.load_word(arg0.desc_addr + 4).unwrap(),
            AbiPassMode::Value.as_u32()
        );
        assert_eq!(state.load_word(arg0.desc_addr + 8).unwrap(), arg0.data.addr);
        assert_eq!(state.load_word(arg0.desc_addr + 12).unwrap(), 4);
        assert_eq!(state.load_word(arg0.data.addr).unwrap(), 0x0403_0201);

        assert_eq!(state.load_word(layout.writeback_index_addr).unwrap(), 1);
        assert_eq!(state.load_word(layout.writeback_index_addr + 4).unwrap(), 1);
    }

    #[test]
    fn stub_writes_empty_header_only() {
        let mut state = VMState::new(1usize << 32);
        let layout = populate_parallel_abi_v1_stub(&mut state).unwrap();
        assert_eq!(
            state.load_word(layout.header_addr).unwrap(),
            ABI_IMAGE_MAGIC
        );
        assert_eq!(state.load_word(layout.header_addr + 12).unwrap(), 0);
        assert_eq!(state.load_word(layout.header_addr + 28).unwrap(), 0);
    }

    #[test]
    fn readback_returns_guest_written_bytes() {
        let input = sample_input();
        let layout = build_image_layout_v1(&input).unwrap();
        let mut state = VMState::new(1usize << 32);
        populate_abi_image_layout_v1(&mut state, &layout, &input).unwrap();

        // Stand in for the guest: primary return + one mutable writeback.
        state
            .memory
            .write_bytes(layout.return_buffer.addr, b"ok")
            .unwrap();
        state.store_word(layout.return_desc_addr + 4, 2).unwrap();
        state.store_word(layout.return_desc_addr + 12, 0).unwrap();

        let arg1 = layout.arg(1).unwrap();
        state
            .memory
            .write_bytes(arg1.data.addr, b"written")
            .unwrap();
        state
            .store_word(layout.writeback_index_addr + 4 + 12, 7)
            .unwrap();

        let readback = collect_guest_readback_v1(&state, &layout).unwrap();
        assert_eq!(readback.status, 0);
        assert_eq!(readback.primary_return, b"ok".to_vec());
        assert_eq!(readback.writebacks.len(), 1);
        assert_eq!(readback.writebacks[0].arg_index, 1);
        assert_eq!(readback.writebacks[0].data, b"written".to_vec());
    }

    #[test]
    fn readback_rejects_len_past_capacity() {
        let input = sample_input();
        let layout = build_image_layout_v1(&input).unwrap();
        let mut state = VMState::new(1usize << 32);
        populate_abi_image_layout_v1(&mut state, &layout, &input).unwrap();
        state
            .store_word(layout.return_desc_addr + 4, layout.return_buffer.len + 1)
            .unwrap();

        let err = collect_guest_readback_v1(&state, &layout).unwrap_err();
        assert!(
            matches!(err, PrelinkedRunError::AbiReadback(_)),
            "unexpected error: {err}"
        );
    }
}
