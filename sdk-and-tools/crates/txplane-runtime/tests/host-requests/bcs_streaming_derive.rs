use crate::abilities;
use crate::codec::{BcsError, BcsResult, BcsSerializable, BcsWriter};

#[abilities(copy, drop)]
struct WriterNames {
    writer: u8,
    __txplane_bcs_writer: u16,
}

#[abilities(copy, drop)]
enum WriterChoice {
    Empty,
    Named {
        writer: u8,
        __txplane_bcs_writer: u16,
        __txplane_bcs_value_0: u8,
    },
    Tuple(u8, u16),
}

struct FixedWriter {
    bytes: [u8; 16],
    len: usize,
    limit: usize,
    calls: usize,
}

impl FixedWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: [0; 16],
            len: 0,
            limit,
            calls: 0,
        }
    }
}

impl BcsWriter for FixedWriter {
    fn write(&mut self, bytes: &[u8]) -> BcsResult<()> {
        self.calls += 1;
        if self.len + bytes.len() > self.limit {
            return Err(BcsError::Custom);
        }
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

#[test]
fn derived_writers_preserve_fields_named_like_macro_bindings() {
    let mut sink = FixedWriter::new(16);
    let dynamic_sink: &mut dyn BcsWriter = &mut sink;
    WriterNames {
        writer: 7,
        __txplane_bcs_writer: 0x1234,
    }
    .write_bcs(dynamic_sink)
    .unwrap();
    assert_eq!(&sink.bytes[..sink.len], &[7, 0x34, 0x12]);

    for (value, expected) in [
        (WriterChoice::Empty, &[0, 0, 0, 0][..]),
        (
            WriterChoice::Named {
                writer: 7,
                __txplane_bcs_writer: 0x1234,
                __txplane_bcs_value_0: 9,
            },
            &[1, 0, 0, 0, 7, 0x34, 0x12, 9][..],
        ),
        (
            WriterChoice::Tuple(7, 0x1234),
            &[2, 0, 0, 0, 7, 0x34, 0x12][..],
        ),
    ] {
        let mut sink = FixedWriter::new(16);
        value.write_bcs(&mut sink).unwrap();
        assert_eq!(&sink.bytes[..sink.len], expected);
    }
}

#[test]
fn derived_writers_stop_on_the_first_sink_error() {
    let mut sink = FixedWriter::new(0);
    let result = WriterNames {
        writer: 7,
        __txplane_bcs_writer: 9,
    }
    .write_bcs(&mut sink);
    assert!(matches!(result, Err(BcsError::Custom)));
    assert_eq!((sink.len, sink.calls), (0, 1));

    for limit in [0, 4] {
        let mut sink = FixedWriter::new(limit);
        let result = WriterChoice::Tuple(7, 9).write_bcs(&mut sink);
        assert!(matches!(result, Err(BcsError::Custom)));
        assert_eq!(sink.len, limit);
        assert_eq!(sink.calls, if limit == 0 { 1 } else { 2 });
    }
}
