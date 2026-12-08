pub trait GrAssertFailureArg {
    fn report_and_exit(self, file: &str, line: u32) -> !;
}

macro_rules! impl_gr_assert_failure_code {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl GrAssertFailureArg for $ty {
                fn report_and_exit(self, file: &str, line: u32) -> ! {
                    let code = self as u32;
                    crate::print!("\n\n[assert] ");
                    crate::print!("{}", file);
                    crate::print!(":");
                    crate::print!("{}", line);
                    crate::print!(": error code: ");
                    crate::println!("{}", code);
                    crate::runtime::exit(code);
                }
            }
        )+
    };
}

impl_gr_assert_failure_code!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

impl GrAssertFailureArg for &str {
    fn report_and_exit(self, file: &str, line: u32) -> ! {
        crate::print!("\n\n[assert] ");
        crate::print!("{}", file);
        crate::print!(":");
        crate::print!("{}", line);
        crate::print!(": ");
        crate::println!("{:?}", self);
        crate::runtime::exit(1);
    }
}

#[macro_export]
macro_rules! gr_assert {
    ($cond:expr $(,)?) => {
        if !$cond {
            $crate::print!("\n\n[assert] ");
            $crate::print!("{}", file!());
            $crate::print!(":");
            $crate::print!("{}", line!() as u32);
            $crate::print!(":");
            $crate::print!("{}", column!() as u32);
            $crate::println!(": assertion failed\n");
            $crate::runtime::exit(1);
        }
    };
    ($cond:expr, $msg:expr $(,)?) => {{
        if !$cond {
            $crate::runtime::assert::gr_assert::GrAssertFailureArg::report_and_exit(
                $msg,
                file!(),
                line!() as u32,
            );
        }
    }};
}

#[macro_export]
macro_rules! gr_assert_err {
    ($cond:expr, $code:expr $(,)?) => {{
        $crate::gr_assert!($cond, $code);
    }};
}

#[macro_export]
macro_rules! gr_assert_eq {
    ($left:expr, $right:expr $(,)?) => {{
        let l_val = &$left;
        let r_val = &$right;
        let equal = $crate::runtime::assert::assert_helper::eq_assert(l_val, r_val);
        if !equal {
            $crate::print!("\n\n[assert_eq] ");
            $crate::print!("{}", file!());
            $crate::print!(":");
            $crate::print!("{}", line!() as u32);
            $crate::print!(": ");
            $crate::print!("left: ");
            $crate::print!("{}", stringify!($left));
            $crate::print!(", right: ");
            $crate::print!("{}", stringify!($right));
            $crate::println!(" -> not equal\n");
            #[cfg(test)]
            panic!("assert_eq failed");
            #[cfg(not(test))]
            $crate::runtime::exit(1);
        }
    }};
    ($left:expr, $right:expr, $msg:expr $(,)?) => {{
        let l_val = &$left;
        let r_val = &$right;
        let equal = $crate::runtime::assert::assert_helper::eq_assert(l_val, r_val);
        if !equal {
            $crate::print!("\n\n[assert_eq] ");
            $crate::print!("{}", file!());
            $crate::print!(":");
            $crate::print!("{}", line!() as u32);
            $crate::print!(": ");
            $crate::println!("{}", $msg);
            #[cfg(test)]
            panic!("assert_eq failed");
            #[cfg(not(test))]
            $crate::runtime::exit(1);
        }
    }};
}

#[macro_export]
macro_rules! gr_assert_eq_bytes {
    ($left:expr, $right:expr $(,)?) => {{
        let l_val = &$left;
        let r_val = &$right;
        let equal = $crate::runtime::assert::assert_helper::eq_bytes(l_val, r_val);
        if !equal {
            $crate::print!("\n\n[assert_eq_bytes] ");
            $crate::print!("{}", file!());
            $crate::print!(":");
            $crate::print!("{}", line!() as u32);
            $crate::print!(": ");
            $crate::print!("left: ");
            $crate::print!("{}", stringify!($left));
            $crate::print!(", right: ");
            $crate::print!("{}", stringify!($right));
            $crate::println!(" -> not equal\n");
            #[cfg(test)]
            panic!("assert_eq_bytes failed");
            #[cfg(not(test))]
            $crate::runtime::exit(1);
        }
    }};
    ($left:expr, $right:expr, $msg:expr $(,)?) => {{
        let l_val = &$left;
        let r_val = &$right;
        let equal = $crate::runtime::assert::assert_helper::eq_bytes(l_val, r_val);
        if !equal {
            $crate::print!("\n\n[assert_eq_bytes] ");
            $crate::print!("{}", file!());
            $crate::print!(":");
            $crate::print!("{}", line!() as u32);
            $crate::print!(": ");
            $crate::println!("{}", $msg);
            #[cfg(test)]
            panic!("assert_eq_bytes failed");
            #[cfg(not(test))]
            $crate::runtime::exit(1);
        }
    }};
}
