use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use txplane_chain::abi::TransactionReceipt;

pub const RUNTIME_PRINT_EVENT_TYPE: u32 = 1;
pub const RUNTIME_PRINT_EVENT_TOPICS: &[u8] = b"txplane-runtime.println";

/// Appends every `txplane_runtime::print!`/`println!` event in `receipt` to
/// `output`, creating its parent directory when necessary.
pub fn write_runtime_events(
    receipt: &TransactionReceipt,
    output: impl AsRef<Path>,
    event_type: u32,
    event_topic: Vec<u8>,
) -> std::io::Result<()> {
    let output = output.as_ref();
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(output)?;

    for event in &receipt.event_materials {
        if event.event_type == event_type && event.topics.as_slice() == event_topic {
            file.write_all(&event.payload)?;
        }
    }

    Ok(())
}
