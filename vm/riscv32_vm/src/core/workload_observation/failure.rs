//! Diagnostic clock only. Never injected into guest state, receipts or Gas.
use std::time::Instant;

#[derive(Debug)]
pub struct FailureObservation {
    clock: Instant,
    pub markers: Vec<(&'static str, u32, u64)>,
    pub discard_labels: Option<(u32, u32)>,
    pub error: Option<&'static str>,
    discard_return: Option<u32>,
}

impl Default for FailureObservation {
    fn default() -> Self {
        Self {
            clock: Instant::now(),
            markers: Vec::new(),
            discard_labels: None,
            error: None,
            discard_return: None,
        }
    }
}

impl FailureObservation {
    pub fn mark(&mut self, name: &'static str, pc: u32) {
        if self.markers.len() >= 16 {
            self.error = Some("failure marker capacity exceeded");
            return;
        }
        self.markers.push((
            name,
            pc,
            self.clock
                .elapsed()
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX),
        ));
    }

    pub(super) fn observe_pc(&mut self, pc: u32, return_pc: u32) {
        if self.discard_return == Some(pc) {
            self.mark("guest.discard.end", pc);
            self.discard_return = None;
        }
        if let Some((begin, _end)) = self.discard_labels {
            if pc == begin {
                self.mark("guest.discard.begin", pc);
                self.discard_return = Some(return_pc);
            }
        }
    }

    /// Resolve the safe discard routine in RX load ranges. Older images have
    /// no labels and remain explicitly unobserved, never inferred from names/PCs.
    pub fn configure(&mut self, elf: &[u8]) {
        self.discard_labels = labels(elf);
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn half(bytes: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    )))
}
fn section(bytes: &[u8], base: usize, size: usize, index: usize) -> Option<&[u8]> {
    let at = base.checked_add(size.checked_mul(index)?)?;
    bytes.get(at..at.checked_add(size)?)
}
fn payload<'a>(elf: &'a [u8], header: &[u8]) -> Option<&'a [u8]> {
    let start = word(header, 16)? as usize;
    elf.get(start..start.checked_add(word(header, 20)? as usize)?)
}
fn labels(elf: &[u8]) -> Option<(u32, u32)> {
    if elf.get(..6)? != b"\x7fELF\x01\x01" {
        return None;
    }
    let base = word(elf, 32)? as usize;
    let size = half(elf, 46)?;
    let count = half(elf, 48)?;
    if size < 40 || count > 4096 {
        return None;
    }
    let mut found = None;
    for index in 0..count {
        let sh = section(elf, base, size, index)?;
        if word(sh, 4)? != 2 {
            continue;
        } // SHT_SYMTAB, not arbitrary strings
        let link = word(sh, 24)? as usize;
        if link >= count {
            return None;
        }
        let strings = payload(elf, section(elf, base, size, link)?)?;
        let stride = word(sh, 36)? as usize;
        if stride < 16 {
            return None;
        }
        let symbols = payload(elf, sh)?;
        if symbols.len() % stride != 0 {
            return None;
        }
        for symbol in symbols.chunks_exact(stride) {
            let tail = strings.get(word(symbol, 0)? as usize..)?;
            let name = tail.get(..tail.iter().position(|b| *b == 0)?)?;
            if name.starts_with(b"_R")
                && name
                    .windows(b"minikernel".len())
                    .any(|w| w == b"minikernel")
                && name.ends_with(b"22discard_failed_effects")
            {
                let target = half(symbol, 14)?;
                if target == 0 || target >= count || found.is_some() || symbol[12] & 0xf != 2 {
                    return None;
                }
                let address = word(symbol, 4)?;
                let end = address.checked_add(word(symbol, 8)?)?;
                if end <= address {
                    return None;
                }
                let phbase = word(elf, 28)? as usize;
                let phsize = half(elf, 42)?;
                let phcount = half(elf, 44)?;
                if phsize < 32 || phcount > 4096 {
                    return None;
                }
                let mut rx = false;
                for p in 0..phcount {
                    let h = section(elf, phbase, phsize, p)?;
                    let start = word(h, 8)?;
                    rx |= word(h, 0)? == 1
                        && word(h, 24)? & 7 == 5
                        && (start..start.checked_add(word(h, 20)?)?).contains(&address)
                        && end <= start.checked_add(word(h, 20)?)?;
                }
                if !rx {
                    return None;
                }
                found = Some((address, end));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    fn elf() -> Vec<u8> {
        let mut bytes = vec![0; 512];
        bytes[..6].copy_from_slice(b"\x7fELF\x01\x01");
        for (at, value) in [
            (28, 64u32),
            (32, 128),
            (64, 1),
            (72, 0x1000),
            (84, 0x100),
            (88, 5),
            (172, 2),
            (184, 256),
            (188, 16),
            (192, 2),
            (204, 16),
            (224, 272),
            (228, 100),
            (256, 0),
            (260, 0x1010),
            (264, 32),
        ] {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (at, value) in [(42, 32u16), (44, 1), (46, 40), (48, 3), (270, 1)] {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        bytes[268] = 2;
        let name = b"_RNv10minikernel22discard_failed_effects\0";
        bytes[272..272 + name.len()].copy_from_slice(name);
        bytes
    }

    #[test]
    fn symbols_must_be_defined_functions_in_rx_and_complete() {
        let bytes = elf();
        assert_eq!(labels(&bytes), Some((0x1010, 0x1030)));
        for (at, value) in [(88, 6u32), (264, 0), (264, u32::MAX), (192, 9)] {
            let mut bad = bytes.clone();
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(labels(&bad).is_none());
        }
        for length in 0..bytes.len() {
            // Truncation is rejected, never panics or reads outside the image.
            let _ = labels(&bytes[..length]);
        }
    }

    #[test]
    fn missing_symbols_are_not_fabricated_and_markers_are_bounded() {
        let mut observer = FailureObservation::default();
        observer.configure(&[]);
        assert!(observer.discard_labels.is_none());
        observer.observe_pc(100, 300);
        assert!(observer.markers.is_empty());
        observer.discard_labels = Some((100, 200));
        observer.observe_pc(100, 300);
        observer.observe_pc(300, 0);
        assert_eq!(observer.markers[0].0, "guest.discard.begin");
        assert_eq!(observer.markers[1].0, "guest.discard.end");
        for _ in 0..20 {
            observer.mark("panic", 1);
        }
        assert_eq!(observer.markers.len(), 16);
        assert!(observer.error.is_some());
    }
}
