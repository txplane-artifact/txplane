//! Measurement overlay only. No guest memory, registers, Gas or control-flow writes.
use std::{cell::RefCell,collections::BTreeMap,time::Instant};
#[derive(Default)]
struct Profile { mode:Option<String>, pcs:BTreeMap<u32,(u64,u64)>, last:Option<(u32,Instant)>, start:Option<Instant>, steps:u64 }
thread_local! { static PROFILE:RefCell<Profile>=RefCell::new(Profile::default()); }
pub fn step(pc:u32,active:bool) {
    PROFILE.with_borrow_mut(|p| {
        let mode=p.mode.get_or_insert_with(||std::env::var("E07_BC_PROFILE").unwrap_or_default());
        if mode!="count" && mode!="timed" { return; }
        let timed=mode=="timed";
        let now=timed.then(Instant::now);
        if let Some((previous,begin))=p.last.take() {
            p.pcs.get_mut(&previous).unwrap().1+=u64::try_from(now.unwrap().duration_since(begin).as_nanos()).unwrap();
        }
        if active {
            if p.steps==0 { p.start=Some(Instant::now()); }
            p.steps+=1;
            p.pcs.entry(pc).or_default().0+=1;
            // The map update and most observer work are outside residence_ns.
            if timed { p.last=Some((pc,Instant::now())); }
        } else if p.steps!=0 {
            let elapsed=p.start.take().unwrap().elapsed().as_nanos();
            eprintln!("BC_PROFILE {}",serde_json::json!({"mode":p.mode,"steps":p.steps,"inclusive_ns":elapsed,"pcs":p.pcs.iter().map(|(pc,(steps,ns))|[*pc as u64,*steps,*ns]).collect::<Vec<_>>()}));
            p.steps=0;p.pcs.clear();
        }
    });
}
