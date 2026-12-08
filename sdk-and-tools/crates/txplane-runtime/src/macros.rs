#[macro_export]
macro_rules! num_max {
    ($x:expr, $y:expr) => {{
        let __x = $x;
        let __y = $y;
        if __x > __y { __x } else { __y }
    }};
}

#[macro_export]
macro_rules! num_min {
    ($x:expr, $y:expr) => {{
        let __x = $x;
        let __y = $y;
        if __x < __y { __x } else { __y }
    }};
}

#[macro_export]
macro_rules! num_diff {
    ($x:expr, $y:expr) => {{
        let __x = $x;
        let __y = $y;
        if __x > __y { __x - __y } else { __y - __x }
    }};
}

#[macro_export]
macro_rules! num_divide_and_round_up {
    ($x:expr, $y:expr) => {{
        let __x = $x;
        let __y = $y;
        if __x % __y == 0 {
            __x / __y
        } else {
            __x / __y + 1
        }
    }};
}

#[macro_export]
macro_rules! num_pow {
    ($base:expr, $exponent:expr) => {{
        let mut __base = $base;
        let mut __exp: u8 = $exponent;
        let mut __res = 1;
        while __exp >= 1 {
            if __exp % 2 == 0 {
                __base = __base * __base;
                __exp /= 2;
            } else {
                __res *= __base;
                __exp -= 1;
            }
        }
        __res
    }};
}

#[macro_export]
macro_rules! num_sqrt {
    ($x:expr, $u:ty) => {{
        let mut x: $u = $x as $u;
        let mut res: $u = 0;

        let mut bit: $u = 1;
        let mut tmp = x;
        while tmp >= 4 {
            tmp >>= 2;
            bit <<= 2;
        }

        while bit != 0 {
            if x >= res + bit {
                x -= res + bit;
                res = (res >> 1) + bit;
            } else {
                res >>= 1;
            }
            bit >>= 2;
        }
        res
    }};
}

#[macro_export]
macro_rules! num_to_string {
    ($x:expr) => {{
        let mut __x = $x;
        let mut __buf = $crate::vector::Vec::<u8>::new();

        if __x == 0 {
            __buf.push(b'0');
        } else {
            while __x != 0 {
                let __digit = (48u8 + (__x % 10) as u8) as u8;
                __buf.push(__digit);
                __x /= 10;
            }
            __buf.reverse();
        }

        $crate::string::utf8(__buf)
    }};
}

#[macro_export]
macro_rules! range_do {
    ($start:expr, $stop:expr, $f:expr) => {{
        let mut __i = $start;
        let __stop = $stop;
        while __i < __stop {
            $f(__i);
            __i += 1;
        }
    }};
}

#[macro_export]
macro_rules! range_do_eq {
    ($start:expr, $stop:expr, $f:expr) => {{
        let mut __i = $start;
        let __stop = $stop;
        if __i > __stop {
            return;
        }
        loop {
            $f(__i);
            if __i >= __stop {
                break;
            }
            __i += 1;
        }
    }};
}

#[macro_export]
macro_rules! do_ {
    ($stop:expr, $f:expr) => {
        $crate::range_do!(0, $stop, $f)
    };
}

#[macro_export]
macro_rules! do_eq {
    ($stop:expr, $f:expr) => {
        $crate::range_do_eq!(0, $stop, $f)
    };
}

#[macro_export]
macro_rules! try_as_u8 {
    ($x:expr) => {{
        let __x = $x;
        if __x > 0xFFu128 {
            option::none()
        } else {
            option::some(__x as u8)
        }
    }};
}

#[macro_export]
macro_rules! try_as_u16 {
    ($x:expr) => {{
        let __x = $x;
        if __x > 0xFFFFu128 {
            option::none()
        } else {
            option::some(__x as u16)
        }
    }};
}

#[macro_export]
macro_rules! try_as_u32 {
    ($x:expr) => {{
        let __x = $x;
        if __x > 0xFFFF_FFFFu128 {
            option::none()
        } else {
            option::some(__x as u32)
        }
    }};
}

#[macro_export]
macro_rules! try_as_u64 {
    ($x:expr) => {{
        let __x = $x;
        if __x > 0xFFFF_FFFF_FFFF_FFFFu128 {
            option::none()
        } else {
            option::some(__x as u64)
        }
    }};
}

/// Declares an ObjectValue VIEW shape for [`txplane_domain_entry!`].
///
/// This is a shape marker consumed by `txplane_domain_entry!`; it is not a
/// runtime function and should only appear inside that macro's `entries` table.
/// The explicit `txplane_runtime::object_view!(...)` path makes the source of
/// the entry ABI rule visible at the contract call site.
#[macro_export]
macro_rules! object_view {
    ($($tokens:tt)*) => {
        compile_error!("txplane_runtime::object_view! is only valid inside txplane_domain_entry!");
    };
}

/// Defines the formal TxPlane domain entry point for a contract module.
///
/// The VM passes a private call-envelope prefix followed by the invocation
/// payload. Scalar/dynamic root calls use `module\0function\0payload`; fixed
/// byte entries receive the canonical value after the chain removes that
/// selector. Nested calls pass the ABI payload directly and identify the entry
/// with the `entry_id` argument. Contracts only need to provide the two dispatch
/// functions; this macro owns the protocol bootstrap, envelope handling, and
/// selector dispatch. The `entries { ... }` form below is the normal API; the
/// lower-level handler form remains available for custom payload protocols.
///
/// Entry arguments are written like Rust function signatures:
/// `handler()`, `handler(u32, ...)` up to the shared scalar position budget,
/// or `handler(bytes)`. An object view is explicit
/// as `handler(txplane_runtime::object_view!(u32 => view_handler))`; when a root entry accepts
/// both a plain transaction argument and a nested object-view argument, declare
/// the two wire shapes as fields:
/// `handler { transaction: u32, external: txplane_runtime::object_view!(u32) }`.
/// A Kernel-projected object packet can use an SDK adapter:
/// `handler { with: txplane_runtime::governance::with_object_inputs }`.
/// It invokes the zero-argument handler in an entry-local object scope and
/// returns before KCALL_RETURN terminates the frame.
/// A custom decoder for a `fn(u32) -> u32` handler must explicitly declare
/// `handler { with: decode, parameters: (u32) }`; the metadata collector checks
/// that declaration against the handler instead of inferring an empty signature.
/// The lower-level handler form takes a transaction handler with signature
/// `fn(&[u8])` and an external handler with signature `fn(u32, &[u8])`.
///
/// Add `mode = independent,` after `module` to generate one CallEnvelope
/// adapter per entry. `mode = shared,` (the default) emits one a3 dispatcher.
/// Both modes derive metadata from this table and require the root selector
/// to agree with the Kernel-selected EntryID. Neither mode falls back to the
/// ELF header entry or an ordinary `entry_*` business-ABI wrapper.
#[macro_export]
macro_rules! txplane_domain_entry {
    (
        module = $module:literal,
        entries {
            $( $entry_id:literal => $handler:ident $spec:tt ),+ $(,)?
        }
    ) => {
        $crate::txplane_domain_entry!(
            module = $module,
            mode = shared,
            entries { $( $entry_id => $handler $spec ),+ }
        );
    };
    (
        module = $module:literal,
        mode = $mode:ident,
        entries {
            $( $entry_id:literal => $handler:ident $spec:tt ),+ $(,)?
        }
    ) => {
        #[inline]
        fn __txplane_generated_fail(code: u32, message: &[u8]) -> ! {
            $crate::call::panic(code, message)
        }

        #[inline]
        fn __txplane_generated_decode_u32(bytes: &[u8]) -> u32 {
            if bytes.len() != 4 {
                __txplane_generated_fail(0xF001, b"invalid u32 argument");
            }
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        }

        #[inline]
        fn __txplane_generated_decode_object_view_u32(
            arguments: &[u8],
        ) -> (u32, u32, u32, u32) {
            let slot_len = $crate::call::ObjectValueSlotV1::BYTE_LEN as usize;
            if arguments.len() != slot_len + 4 {
                __txplane_generated_fail(0xF009, b"invalid object argument");
            }
            let bytes = arguments[..slot_len]
                .try_into()
                .unwrap_or_else(|_| __txplane_generated_fail(0xF009, b"invalid object value"));
            let view = $crate::call::ObjectValueSlotV1::from_le_bytes(bytes);
            if !view.is_well_formed_view() {
                __txplane_generated_fail(0xF009, b"invalid object kind");
            }
            (
                __txplane_generated_decode_u32(&arguments[slot_len..]),
                view.word0,
                view.word2,
                view.word3,
            )
        }

        #[inline]
        fn __txplane_generated_require_empty(
            arguments: &[u8],
            error_code: u32,
            message: &[u8],
        ) {
            if !arguments.is_empty() {
                __txplane_generated_fail(error_code, message);
            }
        }

        #[inline]
        fn __txplane_generated_invoke_entry(
            entry_id: u32,
            arguments: &[u8],
            _no_args_error_code: u32,
        ) -> ! {
            match entry_id {
                $(
                    $entry_id => $crate::txplane_domain_entry!(@invoke
                        $handler, $spec, arguments, stringify!($handler), _no_args_error_code
                    ),
                )+
                _ => __txplane_generated_fail(0xF002, b"unknown entry id"),
            }
        }

        #[inline]
        unsafe fn __txplane_generated_arguments<'a>(
            envelope_ptr: u32, envelope_len: u32, entry_id: u32,
        ) -> &'a [u8] {
            if envelope_ptr == 0 || envelope_len < 4 {
                __txplane_generated_fail(0xF009, b"invalid entry envelope");
            }
            // SAFETY: only the generated ABI stubs call this helper, with the
            // active frame-private packet supplied by TxPlane kernel.
            let packet = unsafe { ::core::slice::from_raw_parts(envelope_ptr as *const u8, envelope_len as usize) };
            match entry_id {
                $( $entry_id => $crate::txplane_domain_entry!(@arguments $spec,
                    packet, $module.as_bytes(), stringify!($handler).as_bytes()), )+
                _ => __txplane_generated_fail(0xF002, b"unknown entry id"),
            }
        }

        $crate::txplane_domain_entry!(@emit $mode, $module, { $( $entry_id => $handler $spec ),+ });
    };
    (@emit shared, $module:literal, { $( $entry_id:literal => $handler:ident $spec:tt ),+ }) => {
        #[no_mangle]
        #[inline(never)]
        extern "C" fn __txplane_domain_entry(envelope_ptr: u32, envelope_len: u32, _member: u32, entry_id: u32) -> ! {
            $crate::arena_init();
            let arguments = unsafe { __txplane_generated_arguments(envelope_ptr, envelope_len, entry_id) };
            __txplane_generated_invoke_entry(entry_id, arguments, 0xF00A)
        }
    };
    (@emit independent, $module:literal, { $( $entry_id:literal => $handler:ident $spec:tt ),+ }) => {
        $(
            const _: () = {
                #[export_name = concat!("__txplane_entry_", $module, "_", stringify!($handler))]
                #[inline(never)]
                extern "C" fn adapter(envelope_ptr: u32, envelope_len: u32, _member: u32, entry_id: u32) -> ! {
                    $crate::arena_init();
                    if entry_id != $entry_id {
                        __txplane_generated_fail(0xF00C, b"entry adapter id mismatch");
                    }
                    let arguments = unsafe { __txplane_generated_arguments(envelope_ptr, envelope_len, $entry_id) };
                    let _no_args_error = 0xF00A;
                    $crate::txplane_domain_entry!(@invoke $handler, $spec, arguments, stringify!($handler), _no_args_error);
                }
            };
        )+
    };
    (@emit $mode:ident, $module:literal, $entries:tt) => {
        compile_error!("txplane_domain_entry mode must be shared or independent");
    };
    (@arguments ([u8; $length:literal]), $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::projected_arguments($packet)
    };
    (@arguments ([[u8; 256]; $count:literal]), $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::projected_arguments($packet)
    };
    (@arguments (bounded_bytes!($maximum:literal)), $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::projected_arguments($packet)
    };
    (@arguments { with: $adapter:path, parameters: ($($types:tt)*) $(,)? }, $packet:ident, $module:expr, $name:expr) => {
        $crate::txplane_domain_entry!(@typed_arguments [$($types)*], $packet, $module, $name)
    };
    // Consume scalar runs in chunks so the supported 128-position signature
    // also expands under a consumer crate's default recursion limit. Keep the
    // single-item rule for short runs and mixed signatures; routing still
    // depends on declared types, never on payload contents.
    (@typed_arguments [u32, u32, u32, u32, u32, u32, u32, u32 $(, $($rest:tt)*)?], $packet:ident, $module:expr, $name:expr) => {
        $crate::txplane_domain_entry!(@typed_arguments [$($($rest)*)?], $packet, $module, $name)
    };
    (@typed_arguments [u32 $(, $($rest:tt)*)?], $packet:ident, $module:expr, $name:expr) => {
        $crate::txplane_domain_entry!(@typed_arguments [$($($rest)*)?], $packet, $module, $name)
    };
    (@typed_arguments [], $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::arguments($packet, $module, $name)
    };
    (@typed_arguments [$($typed:tt)+], $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::projected_arguments($packet)
    };
    (@arguments (bytes), $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::arguments($packet, $module, $name)
    };
    (@arguments (txplane_runtime::object_view!($($shape:tt)*)), $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::arguments($packet, $module, $name)
    };
    (@arguments ($($types:tt)*), $packet:ident, $module:expr, $name:expr) => {
        $crate::txplane_domain_entry!(@typed_arguments [$($types)*], $packet, $module, $name)
    };
    (@arguments $spec:tt, $packet:ident, $module:expr, $name:expr) => {
        $crate::entry_adapter::arguments($packet, $module, $name)
    };
    (@invoke $handler:ident, (), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        $crate::txplane_domain_entry!(@invoke
            $handler, none, $arguments, $name, $no_args_error_code
        );
    }};
    (@invoke $handler:ident, (u32), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        $crate::txplane_domain_entry!(@invoke
            $handler, u32, $arguments, $name, $no_args_error_code
        );
    }};
    (@invoke $handler:ident, (bytes), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        $crate::txplane_domain_entry!(@invoke
            $handler, bytes, $arguments, $name, $no_args_error_code
        );
    }};
    (@invoke $handler:ident, ([u8; $length:literal]), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        const { assert!($length > 0 && $length <= $crate::call::ENTRY_FIXED_BYTE_LIMIT * 256); }
        if $arguments.len() != $length {
            $crate::call::panic(0xF001, b"entry fixed byte argument length mismatch");
        }
        // SAFETY: exact length, alignment one, borrowed from the entry packet.
        let value = unsafe { &*$arguments.as_ptr().cast::<[u8; $length]>() };
        $crate::call::return_entry($handler(value));
    }};
    (@invoke $handler:ident, (bounded_bytes!($maximum:literal)), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        const { assert!($maximum <= $crate::call::ENTRY_FIXED_BYTE_LIMIT * 256); }
        let value = $crate::entry_adapter::bounded_bytes_arguments($arguments, $maximum);
        $crate::call::return_entry($handler(value));
    }};
    (@invoke $handler:ident, ([[u8; 256]; $count:literal]), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        const { assert!($count > 0 && $count <= $crate::call::ENTRY_FIXED_BYTE_LIMIT); }
        if $arguments.len() != $count * 256 {
            $crate::call::panic(0xF001, b"entry fixed byte argument length mismatch");
        }
        // SAFETY: exact length, alignment one, borrowed from the entry packet.
        let value = unsafe { &*$arguments.as_ptr().cast::<[[u8; 256]; $count]>() };
        $crate::call::return_entry($handler(value));
    }};
    (@invoke
        $handler:ident,
        {
            transaction: u32,
            external: txplane_runtime::object_view!(u32),
        },
        $arguments:ident,
        $name:expr,
        $no_args_error_code:ident
    ) => {{
        let __scenario = if $arguments.len()
            == $crate::call::ObjectValueSlotV1::BYTE_LEN as usize + 4
        {
            let (__scenario, _, _, _) =
                __txplane_generated_decode_object_view_u32($arguments);
            __scenario
        } else {
            __txplane_generated_decode_u32($arguments)
        };
        $crate::call::return_entry($handler(__scenario));
    }};
    (@invoke
        $handler:ident,
        (txplane_runtime::object_view!(u32 => $target:ident)),
        $arguments:ident,
        $name:expr,
        $no_args_error_code:ident
    ) => {{
        let (__scenario, __grant_id, __address, __length) =
            __txplane_generated_decode_object_view_u32($arguments);
        $crate::txplane_domain_entry!(@call_four
            $handler,
            __scenario,
            __grant_id,
            __address,
            __length,
            $target
        );
    }};
    (@invoke $handler:ident, { with: $adapter:path, parameters: (u32) $(,)? }, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        let handler: fn(u32) -> u32 = $handler;
        // SAFETY: the custom adapter validates the Kernel-projected object
        // packet before decoding the declared scalar and invoking the handler.
        let result = unsafe { $adapter($arguments, handler) };
        $crate::call::return_entry(result);
    }};
    (@invoke $handler:ident, { with: $adapter:path, parameters: ($($parameter:ty),+ $(,)?) $(,)? }, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        // SAFETY: the explicit decoder consumes the admitted entry packet;
        // actual handler types remain checked by Rust and metadata collection.
        let result = unsafe { $adapter($arguments, $handler) };
        $crate::call::return_entry(result);
    }};
    (@invoke $handler:ident, { with: $adapter:path $(,)? }, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        // SAFETY: the envelope decoder supplies the active Kernel-owned entry
        // packet; the adapter validates its shape before accessing VIEWs.
        let result = unsafe { $adapter($arguments, $handler) };
        $crate::call::return_entry(result);
    }};
    (@invoke $handler:ident, none, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        __txplane_generated_require_empty(
            $arguments,
            $no_args_error_code,
            concat!($name, " expects no arguments").as_bytes(),
        );
        $crate::call::return_entry($handler());
    }};
    (@invoke $handler:ident, u32, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        $crate::call::return_entry($handler(__txplane_generated_decode_u32($arguments)));
    }};
    (@invoke $handler:ident, bytes, $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        $crate::call::return_entry($handler($arguments));
    }};
    (@invoke $handler:ident, ($($value:ty),+ $(,)?), $arguments:ident, $name:expr, $no_args_error_code:ident) => {{
        const POSITIONS: usize = <[()]>::len(&[$($crate::txplane_domain_entry!(@position $value)),+]);
        const _: () = assert!(POSITIONS <= $crate::call::ENTRY_SCALAR_LIMIT, "entry argument budget exceeded");
        let mut remaining = $arguments;
        let valid = true $(&&  $crate::entry_adapter::input_is_valid::<$value>(&mut remaining))+;
        if !valid || !remaining.is_empty() {
            let message = match POSITIONS {
                2 => concat!($name, " expects two u32 arguments"),
                3 => concat!($name, " expects three u32 arguments"),
                4 => concat!($name, " expects four u32 arguments"),
                _ => concat!($name, " has invalid entry argument bytes"),
            };
            __txplane_generated_fail($no_args_error_code, message.as_bytes());
        }
        let mut remaining = $arguments;
        $crate::call::return_entry($handler( $($crate::entry_adapter::decode_input::<$value>(&mut remaining)),+));
    }};
    (@position $value:ty) => { () };
    (@call_four $handler:ident, $arg0:expr, $arg1:expr, $arg2:expr, $arg3:expr, $target:ident) => {{
        // Custom VIEW handlers may issue KCALL_RETURN themselves (-> !).
        // Preserve that API without relying on never-type coercion into EntryReturn.
        #[allow(unreachable_code)]
        {
            $target($arg0, $arg1, $arg2, $arg3);
            $crate::call::return_value(&[])
        }
    }};
    (
        module = $module:literal,
        transaction = $transaction:path,
        external = $external:path $(,)?
    ) => {
        $crate::txplane_domain_entry!(
            module = $module,
            transaction = $transaction,
            external = $external,
            envelope_error = (0xF009, concat!($module, " envelope").as_bytes()),
        );
    };
    (
        module = $module:literal,
        transaction = $transaction:path,
        external = $external:path,
        envelope_error = ($envelope_error_code:expr, $envelope_error_message:expr $(,)?) $(,)?
    ) => {
        #[no_mangle]
        #[inline(never)]
        extern "C" fn __txplane_domain_entry(
            envelope_ptr: u32,
            envelope_len: u32,
            _member_index: u32,
            entry_id: u32,
        ) -> ! {
            $crate::arena_init();

            const __TXPLANE_CALL_ENVELOPE_BYTES: usize = 4;
            if envelope_ptr == 0
                || envelope_len < __TXPLANE_CALL_ENVELOPE_BYTES as u32
            {
                $crate::call::panic($envelope_error_code, $envelope_error_message);
            }

            // SAFETY: TxPlane kernel owns the frame-private packet for this
            // synchronous invocation and validates its range before entering
            // USER mode.
            let packet = unsafe {
                ::core::slice::from_raw_parts(
                    envelope_ptr as *const u8,
                    envelope_len as usize,
                )
            };
            let arguments = &packet[__TXPLANE_CALL_ENVELOPE_BYTES..];
            if arguments.starts_with(concat!($module, "\0").as_bytes()) {
                $transaction(arguments);
            } else {
                $external(entry_id, arguments);
            }
            $crate::call::return_value(&[])
        }
    };
}
