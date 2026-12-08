#![allow(unused_variables)]

use crate::call;
use core::fmt::{self, Write};
use core::marker::PhantomData;

/// Event type used by the source-compatible `print!`/`println!` macros.
pub const PRINT_EVENT_TYPE: u32 = 1;

/// Topic used to distinguish runtime text output from application events.
pub const PRINT_EVENT_TOPICS: &[u8] = b"txplane-runtime.println";

const PRINT_EVENT_ERROR_CODE: u32 = 0xF020;
const PRINT_EVENT_ERROR_MESSAGE: &[u8] = b"runtime println event failed";
const PRINT_OUTPUT_CAPACITY: usize = 128;

const PIC_ARG_STR: u32 = 0;
const PIC_ARG_U64: u32 = 1;
const PIC_ARG_I64: u32 = 2;
const PIC_ARG_BOOL: u32 = 3;

/// Compact format argument for bare contracts.
///
/// Formatting is kept source-compatible and is published as a formal event:
/// CallGate deliberately exposes no Host debug ecall. The event payload is the
/// formatted text, and `println!` appends one newline before emitting it.
/// Text arguments retain their source borrow until formatting completes;
/// storing a `PicArg` cannot extend the lifetime of the borrowed text.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PicArg<'a> {
    kind: u32,
    value: u64,
    text_ptr: usize,
    text_len: usize,
    _borrow: PhantomData<&'a str>,
}

impl<'a> From<&'a str> for PicArg<'a> {
    #[inline]
    fn from(value: &'a str) -> Self {
        Self {
            kind: PIC_ARG_STR,
            value: 0,
            text_ptr: value.as_ptr() as usize,
            text_len: value.len(),
            _borrow: PhantomData,
        }
    }
}

impl<'a> From<&'a [u8]> for PicArg<'a> {
    #[inline]
    fn from(value: &'a [u8]) -> Self {
        match core::str::from_utf8(value) {
            Ok(s) => Self::from(s),
            Err(_) => Self::from("<bin>"),
        }
    }
}

macro_rules! pic_arg_from_unsigned {
    ($($t:ty),+ $(,)?) => {$(
        impl<'a> From<$t> for PicArg<'a> {
            #[inline]
            fn from(value: $t) -> Self {
                Self {
                    kind: PIC_ARG_U64,
                    value: value as u64,
                    text_ptr: 0,
                    text_len: 0,
                    _borrow: PhantomData,
                }
            }
        }
    )+};
}

macro_rules! pic_arg_from_signed {
    ($($t:ty),+ $(,)?) => {$(
        impl<'a> From<$t> for PicArg<'a> {
            #[inline]
            fn from(value: $t) -> Self {
                Self {
                    kind: PIC_ARG_I64,
                    value: value as i64 as u64,
                    text_ptr: 0,
                    text_len: 0,
                    _borrow: PhantomData,
                }
            }
        }
    )+};
}

pic_arg_from_unsigned!(u8, u16, u32, u64, usize);
pic_arg_from_signed!(i8, i16, i32, i64, isize);

impl<'a> From<bool> for PicArg<'a> {
    #[inline]
    fn from(value: bool) -> Self {
        Self {
            kind: PIC_ARG_BOOL,
            value: value as u64,
            text_ptr: 0,
            text_len: 0,
            _borrow: PhantomData,
        }
    }
}

impl PicArg<'_> {
    fn write_to<W: Write>(self, writer: &mut W) -> fmt::Result {
        match self.kind {
            PIC_ARG_STR => {
                // SAFETY: the private constructors accept valid UTF-8 only, and
                // the lifetime marker keeps that immutable borrow alive. Numeric
                // constructors never select PIC_ARG_STR.
                let bytes = unsafe {
                    core::slice::from_raw_parts(self.text_ptr as *const u8, self.text_len)
                };
                let text = unsafe { core::str::from_utf8_unchecked(bytes) };
                writer.write_str(text)
            }
            PIC_ARG_U64 => write_dec_u64(writer, self.value),
            PIC_ARG_I64 => write_dec_i64(writer, self.value as i64),
            PIC_ARG_BOOL => writer.write_str(if self.value != 0 { "true" } else { "false" }),
            _ => writer.write_str("<fmt>"),
        }
    }
}

fn write_dec_u64<W: Write>(writer: &mut W, mut n: u64) -> fmt::Result {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if n == 0 {
        return writer.write_str("0");
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    writer.write_str(unsafe { core::str::from_utf8_unchecked(&buf[i..]) })
}

fn write_dec_i64<W: Write>(writer: &mut W, n: i64) -> fmt::Result {
    if n == i64::MIN {
        return writer.write_str("-9223372036854775808");
    }
    if n < 0 {
        writer.write_str("-")?;
        return write_dec_u64(writer, (-n) as u64);
    }
    write_dec_u64(writer, n as u64)
}

/// Formats `fmt` with `{}` placeholders only (plus `{{` / `}}` escapes).
///
/// Unsupported specs such as `{:x}` emit the literal `<fmt>` for that placeholder.
fn write_pic_format<W: Write>(writer: &mut W, fmt: &str, args: &[PicArg<'_>]) -> fmt::Result {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut arg_i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    writer.write_str("{")?;
                    i += 2;
                    continue;
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    let arg = args
                        .get(arg_i)
                        .copied()
                        .unwrap_or_else(|| PicArg::from("<fmt>"));
                    arg.write_to(writer)?;
                    arg_i += 1;
                    i += 2;
                    continue;
                }
                // `{:…}` or malformed — skip to closing `}` and emit placeholder.
                writer.write_str("<fmt>")?;
                arg_i += 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b'}' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    writer.write_str("}")?;
                    i += 2;
                } else {
                    writer.write_str("}")?;
                    i += 1;
                }
            }
            _ => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'{' && bytes[i] != b'}' {
                    i += 1;
                }
                writer.write_str(unsafe { core::str::from_utf8_unchecked(&bytes[start..i]) })?;
            }
        }
    }
    let _ = arg_i;
    Ok(())
}

struct EventWriter {
    bytes: [u8; PRINT_OUTPUT_CAPACITY],
    len: usize,
}

impl EventWriter {
    #[inline]
    fn new() -> Self {
        Self {
            bytes: [0u8; PRINT_OUTPUT_CAPACITY],
            len: 0,
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Write for EventWriter {
    #[inline]
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let end = self.len.checked_add(value.len()).ok_or(fmt::Error)?;
        if end > self.bytes.len() {
            return Err(fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(value.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[inline(never)]
fn emit_output(output: &[u8]) {
    if call::emit_event(PRINT_EVENT_TYPE, PRINT_EVENT_TOPICS, output).is_err() {
        call::panic(PRINT_EVENT_ERROR_CODE, PRINT_EVENT_ERROR_MESSAGE);
    }
}

#[inline(never)]
fn emit_text(text: &str, newline: bool) {
    let mut writer = EventWriter::new();
    if writer.write_str(text).is_err() || (newline && writer.write_str("\n").is_err()) {
        call::panic(PRINT_EVENT_ERROR_CODE, b"runtime println output too long");
    }
    emit_output(writer.as_bytes());
}

#[inline(never)]
fn emit_pic_format(fmt: &str, args: &[PicArg<'_>], newline: bool) {
    let mut writer = EventWriter::new();
    if write_pic_format(&mut writer, fmt, args).is_err()
        || (newline && writer.write_str("\n").is_err())
    {
        call::panic(PRINT_EVENT_ERROR_CODE, b"runtime println output too long");
    }
    emit_output(writer.as_bytes());
}

#[doc(hidden)]
pub fn _print_str(s: &str) {
    emit_text(s, false);
}

#[doc(hidden)]
#[inline(always)]
// Keep borrowed formatting on the caller's generic SDK path. The metadata
// collector cannot describe PicArg's lifetime argument in a published function
// signature; a monomorphic facade would be omitted while callers still require
// its dependency ABI index. AsRef accepts the existing arrays and slices, and
// preserves their text borrows through synchronous formatting.
pub fn _print_fmt<'a>(fmt: &str, args: impl AsRef<[PicArg<'a>]>) {
    emit_pic_format(fmt, args.as_ref(), false);
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    // Prefer `_print_fmt` / `_println_fmt` for values. This fallback keeps the
    // PIC-safe behavior for formatting forms that cannot be represented by
    // `PicArg`; those forms remain an explicit placeholder.
    if let Some(s) = args.as_str() {
        emit_text(s, false);
    } else {
        emit_text("<fmt>", false);
    }
}

#[doc(hidden)]
pub fn _println_str(s: &str) {
    emit_text(s, true);
}

#[doc(hidden)]
#[inline(always)]
// Use the same caller-instantiated boundary as `_print_fmt`.
pub fn _println_fmt<'a>(fmt: &str, args: impl AsRef<[PicArg<'a>]>) {
    emit_pic_format(fmt, args.as_ref(), true);
}

#[doc(hidden)]
pub fn _println(args: fmt::Arguments) {
    // Keep this fallback allocation-free and PIC-safe, matching `_print`.
    if let Some(s) = args.as_str() {
        emit_text(s, true);
    } else {
        emit_text("<fmt>", true);
    }
}

#[macro_export]
macro_rules! print {
    () => {};
    ($lit:literal) => {
        $crate::_print_str($lit);
    };
    ($lit:literal, $($arg:expr),+ $(,)?) => {
        $crate::_print_fmt($lit, &[$($crate::PicArg::from($arg)),+]);
    };
    ($($arg:tt)*) => {
        $crate::_print(core::format_args!($($arg)*));
    };
}

#[macro_export]
macro_rules! println {
    () => {
        $crate::_println_str("");
    };
    ($lit:literal) => {{
        $crate::_println_str($lit);
    }};
    ($lit:literal, $($arg:expr),+ $(,)?) => {{
        $crate::_println_fmt($lit, &[$($crate::PicArg::from($arg)),+]);
    }};
    ($($arg:tt)*) => {{
        $crate::_println(core::format_args!($($arg)*));
    }};
}
