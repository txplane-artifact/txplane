//! Read the existing production execution clocks after run_next has stopped.
//! Each session is thread-bound and writes once, after the submitted sequence.
use crate::chain::runner::ExecutionCosts;
use std::{cell::RefCell, error::Error, fs::File, io::BufWriter, path::PathBuf, time::Instant};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
#[derive(serde::Serialize)]
struct Row {
    tx: u64,
    service_ns: u64,
    costs: ExecutionCosts,
    vm_interval_ns: Option<[u64; 2]>,
    #[cfg(feature = "e06-sparse")]
    sparse: riscv32_vm::core::e06_sparse::Trace,
}
thread_local! { static ROWS: RefCell<Option<Vec<Row>>> = const { RefCell::new(None) }; }
pub(crate) fn active() -> bool {
    ROWS.with_borrow(Option::is_some)
}
pub(crate) fn begin() {
    #[cfg(feature = "e06-sparse")]
    riscv32_vm::core::e06_sparse::begin();
}
pub(crate) fn record(
    tx: u64,
    start: Instant,
    end: Instant,
    costs: ExecutionCosts,
    vm: Option<(Instant, Instant)>,
) {
    let ns = |t: Instant| t.duration_since(start).as_nanos() as u64;
    let row = Row {
        tx,
        service_ns: ns(end),
        costs,
        vm_interval_ns: vm.map(|(a, b)| [ns(a), ns(b)]),
        #[cfg(feature = "e06-sparse")]
        sparse: riscv32_vm::core::e06_sparse::finish(),
    };
    ROWS.with_borrow_mut(|r| r.as_mut().expect("E06 session").push(row));
}
pub fn with_capture<T>(run: impl FnOnce() -> Result<T>) -> Result<T> {
    let Some(path) = std::env::var_os("TXPLANE_E06_CLOCKS") else {
        return run();
    };
    let writer = BufWriter::new(File::create_new(PathBuf::from(path))?);
    #[cfg(feature = "e06-sparse")]
    riscv32_vm::core::e06_sparse::configure()?;
    if ROWS.with_borrow(Option::is_some) {
        return Err("nested E06 clock capture".into());
    }
    ROWS.with_borrow_mut(|r| *r = Some(Vec::new()));
    #[cfg(feature = "transaction-breakdown")]
    let fine = std::env::var_os("TXPLANE_E06_FINE")
        .map(|path| {
            let symbols =
                std::env::var_os("TXPLANE_E06_SYMBOLS").ok_or("missing E06 symbol ELF")?;
            crate::transaction_breakdown::Session::start(
                std::path::Path::new(&path),
                None,
                Some(std::path::Path::new(&symbols)),
                true,
            )
        })
        .transpose()?;
    let result = run();
    #[cfg(feature = "transaction-breakdown")]
    if let Some(session) = fine {
        session.finish()?;
    }
    let rows = ROWS.with_borrow_mut(Option::take).expect("E06 session");
    use std::io::Write;
    let mut writer = writer;
    serde_json::to_writer(&mut writer, &rows)?;
    writer.flush()?;
    result
}
