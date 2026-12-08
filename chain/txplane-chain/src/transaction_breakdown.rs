//! Public, synchronous transaction capture for CLI and other TransactionRunner hosts.
//! Writes one JSONL record per selected transaction, outside its service clock.
use crate::{
    abi::{ExecutionPackage, Transaction, TransactionPayload, TransactionReceipt},
    chain::runner::ExecutionCosts,
};
use riscv32_vm::core::{
    VmExitClass, transaction_breakdown as vm, vm_state::VMState,
    workload_observation::guest::BreakdownSymbols,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    error::Error,
    fs::File,
    io::{BufWriter, Write},
    marker::PhantomData,
    path::Path,
    rc::Rc,
    time::Instant,
};
use txplane_abi::suite::stable_v1::{core::FRAME_ID_NONE, frame_history::FrameHistoryV2};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
struct Output {
    file: BufWriter<File>,
    filter: Option<u64>,
    symbols: Option<BreakdownSymbols>,
    fine: bool,
    count: usize,
    error: Option<String>,
    active: bool,
    terminal: Option<Value>,
    start: Instant,
    spans: Vec<HostSpan>,
    stack: Vec<usize>,
}
thread_local! { static OUTPUT: RefCell<Option<Output>> = const { RefCell::new(None) }; }

fn line(out: &mut BufWriter<File>, row: &Value) -> Result<()> {
    serde_json::to_writer(&mut *out, row)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Captures matching synchronous transactions on the current thread. Call finish
/// to flush the file and check capture errors, including an unmatched selector.
pub struct Session(PhantomData<Rc<()>>);
impl Session {
    pub fn start(
        output: &Path,
        filter: Option<u64>,
        symbols: Option<&Path>,
        fine: bool,
    ) -> Result<Self> {
        if OUTPUT.with_borrow(Option::is_some) {
            return Err("a breakdown session is already active".into());
        }
        if fine && symbols.is_none() {
            return Err("symbol detail requires --kernel-symbols".into());
        }
        let bytes = symbols.map(std::fs::read).transpose()?;
        let symbols = bytes.as_deref().map(BreakdownSymbols::parse).transpose()?;
        let registry: Vec<_> = symbols
            .iter()
            .flat_map(|s| s.registry())
            .map(|s| json!({"id":s.id,"name":s.symbol,"start":s.start,"end":s.end}))
            .collect();
        let driver_digest = std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::read(exe).ok())
            .map(|b| format!("{:x}", Sha256::digest(b)));
        let mut file = BufWriter::new(File::create(output)?);
        line(
            &mut file,
            &json!({"schema":"txplane.transaction-breakdown.v1","record":"header",
            "clock":"monotonic-wall-ns","scope":"diagnostic synchronous execution","driver_sha256":driver_digest,
            "detail":if fine {"symbols"} else {"gates"}, "transaction_filter":filter,
            "symbols_sha256":bytes.as_ref().map(|b| format!("{:x}",Sha256::digest(b))),"symbols":registry}),
        )?;
        OUTPUT.with_borrow_mut(|o| {
            *o = Some(Output {
                file,
                filter,
                symbols,
                fine,
                count: 0,
                error: None,
                active: false,
                terminal: None,
                start: Instant::now(),
                spans: Vec::new(),
                stack: Vec::new(),
            })
        });
        Ok(Self(PhantomData))
    }

    pub fn finish(self) -> Result<usize> {
        let mut out = OUTPUT
            .with_borrow_mut(Option::take)
            .ok_or("missing breakdown session")?;
        out.file.flush()?;
        if let Some(err) = out.error {
            return Err(err.into());
        }
        if out.count == 0 {
            return Err("no synchronous transaction matched the capture".into());
        }
        Ok(out.count)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        OUTPUT.with_borrow_mut(|o| *o = None);
    }
}

pub(crate) struct TransactionCapture {
    inner: vm::Capture,
    start: Instant,
}

pub(crate) fn begin(id: u64) -> Option<TransactionCapture> {
    OUTPUT.with_borrow_mut(|o| {
        let o = o.as_mut()?;
        if o.filter.is_some_and(|f| f != id) {
            return None;
        }
        o.active = true;
        o.terminal = None;
        o.start = Instant::now();
        Some(TransactionCapture {
            inner: vm::Capture::start(o.start, o.symbols.clone(), o.fine),
            start: o.start,
        })
    })
}

impl TransactionCapture {
    pub(crate) fn finish(
        self,
        tx: &Transaction,
        receipt: &TransactionReceipt,
        costs: ExecutionCosts,
    ) {
        let service_ns = self.start.elapsed().as_nanos() as u64;
        let trace = self.inner.finish();
        let kind = match tx.payload {
            TransactionPayload::Deploy { .. } => "deploy",
            TransactionPayload::Invoke { .. } => "invoke",
        };
        OUTPUT.with_borrow_mut(|o| {
            let o = o.as_mut().expect("active breakdown session");
            o.active = false;
            if !o.stack.is_empty() {
                o.error = Some("unclosed host span at transaction end".into());
                o.stack.clear();
            }
            o.count += 1;
            if let Some(err)=trace["error"].as_str() { o.error=Some(err.into()); }
            let input_digest = crate::abi::encode_transaction(tx).ok().map(|b| format!("{:x}", Sha256::digest(b)));
            let row=json!({"record":"transaction","ordinal":o.count,"id":tx.id,"kind":kind,"input_sha256":input_digest,
                "receipt":format!("{:?}",receipt.status),"gas":receipt.resource_usage.gas_consumed,
                "instructions":receipt.resource_usage.native_instructions,"service_ns":service_ns,
                "host_stages_ns":costs, "host_spans":std::mem::take(&mut o.spans),"terminal":o.terminal.take(),"vm":trace});
            if let Err(err)=line(&mut o.file,&row) { o.error=Some(err.to_string()); }
        });
    }
}

/// Read the Kernel's terminal publication only after the measured run. An early
/// fault may never publish the table; keep this distinct from a zero-frame tree.
pub(crate) fn terminal(
    state: &VMState,
    package: &ExecutionPackage,
    class: VmExitClass,
    cache: impl FnOnce() -> Value,
) {
    OUTPUT.with_borrow_mut(|o| {
        let Some(o)=o.as_mut().filter(|o| o.active) else {return};
        let (frames, history_error) = match frame_history(state,package) {
            Ok(rows) => (Some(rows), None),
            Err(e) => (None,Some(e)),
        };
        o.terminal=Some(json!({"exit":format!("{class:?}"),"frames":frames,"history_error":history_error,
            "artifact_cache":cache(),"entry_artifact":package.entry_artifact.id,"entry_digest":package.entry_artifact.digest}));
    });
}
fn frame_history(
    state: &VMState,
    package: &ExecutionPackage,
) -> std::result::Result<Vec<Value>, String> {
    let base = FrameHistoryV2::metadata_page_address();
    let mut header = [0; 24];
    for (i, word) in header.chunks_exact_mut(4).enumerate() {
        word.copy_from_slice(&state.load_word(base + 4 * i as u32)?.to_le_bytes());
    }
    let count = FrameHistoryV2::header_count(&header)
        .ok_or("Kernel did not publish a valid frame history")?;
    (0..count).map(|id| {
        let row=base+FrameHistoryV2::HEADER_LEN as u32+id*16;
        let parent=state.load_word(row)?;
        let handle=state.load_word(row+4)?;
        let entry=state.load_word(row+8)?;
        let manifest=package.contract_manifests.get(handle as usize);
        let signature=manifest.and_then(|m|m.prelink_entry_signatures.iter().find(|s|s.entry_id==entry));
        Ok(json!({"id":id,"parent":(parent!=FRAME_ID_NONE).then_some(parent),"handle":handle,
            "entry":entry,"state":state.load_word(row+12)?,
            "artifact":manifest.map(|m|m.contract_artifact_id),"domain":package.contract_imports.get(handle as usize).map(|c|c.domain_id),
            "module":signature.map(|s|&s.module),"function":signature.map(|s|&s.function)}))
    }).collect()
}

#[derive(serde::Serialize)]
struct HostSpan {
    name: &'static str,
    parent: Option<usize>,
    start_ns: u64,
    end_ns: u64,
}
pub(crate) fn host_enter(name: &'static str) -> Option<usize> {
    OUTPUT.with_borrow_mut(|o| {
        let o = o.as_mut().filter(|o| o.active)?;
        let id = o.spans.len();
        o.spans.push(HostSpan {
            name,
            parent: o.stack.last().copied(),
            start_ns: o.start.elapsed().as_nanos() as u64,
            end_ns: 0,
        });
        o.stack.push(id);
        Some(id)
    })
}
pub(crate) fn host_leave(id: usize) {
    OUTPUT.with_borrow_mut(|o| {
        if let Some(o) = o.as_mut().filter(|o| o.active) {
            if o.stack.pop() != Some(id) {
                o.error = Some("host spans are not nested".into());
            }
            o.spans[id].end_ns = o.start.elapsed().as_nanos() as u64;
        }
    });
}
