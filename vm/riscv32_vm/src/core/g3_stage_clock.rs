//! Exclusive diagnostic intervals. Callers supply a monotonic clock; tests use
//! integer timestamps. No instruction-count-to-time conversion occurs here.
use std::collections::BTreeMap;
#[derive(Debug, Clone, Default)]
pub struct StageClock {
    pub exclusive_ns: BTreeMap<u8, u64>,
    pub entries: BTreeMap<u8, u64>,
    pub stack: Vec<u8>,
    pub errors: Vec<String>,
    pub marker_count: u64,
    pub counters: BTreeMap<u8, u64>,
    pub counter_samples: BTreeMap<u8, u64>,
    pub counter_marker_count: u64,
    pub first_ns: Option<u64>,
    pub last_ns: Option<u64>,
}
impl StageClock {
    pub fn count(&mut self, id: u8, value: u32) {
        if !(1..=8).contains(&id) {self.errors.push("unknown counter tag".into());return;}
        let total=self.counters.entry(id).or_default();
        let Some(next)=total.checked_add(u64::from(value)) else {self.errors.push("counter overflow".into());return;};
        *total=next;
        *self.counter_samples.entry(id).or_default()+=1;
        self.counter_marker_count+=1;
    }
    fn advance(&mut self, now: u64) {
        if let Some(last) = self.last_ns {
            if now < last { self.errors.push("nonmonotonic clock".into()); return; }
            *self.exclusive_ns.entry(*self.stack.last().unwrap_or(&0)).or_default() += now-last;
        } else { self.first_ns = Some(now); }
        self.last_ns = Some(now);
    }
    pub fn begin(&mut self, id: u8, now: u64) {
        self.advance(now);
        if !(1..=14).contains(&id) { self.errors.push("unknown stage".into()); return; }
        if self.stack.len() >= 64 { self.errors.push("stage stack overflow".into()); return; }
        self.stack.push(id);
        *self.entries.entry(id).or_default() += 1;
    }
    pub fn end(&mut self, id: u8, now: u64) {
        self.advance(now);
        if self.stack.last().copied() != Some(id) {
            self.errors.push(format!("mismatched end {id}, stack {:?}",self.stack));
            return;
        }
        self.stack.pop();
    }
    pub fn marker(&mut self, instruction: u32, now: u64) {
        let Some((begin,id))=decode_marker(instruction) else{return};
        self.marker_count+=1;
        if begin {self.begin(id,now)} else {self.end(id,now)}
    }
}
pub fn decode_marker(word: u32) -> Option<(bool,u8)> {
    if word & 0x000f_ffff != 0x13 { return None; }
    let imm=word>>20;
    if (0x601..=0x60a).contains(&imm) {Some((true,(imm-0x600) as u8))}
    else if (0x681..=0x68a).contains(&imm) {Some((false,(imm-0x680) as u8))}
    else {None}
}
/// ADDI rd=x0, funct3=0, source register arbitrary, explicit counter tags.
/// Both register x0 (actual zero count) and nonzero registers are legal.
pub fn decode_counter(word:u32)->Option<u8> {
    if word & 0x0000_7fff != 0x13 {return None;}
    let imm=word>>20;
    (0x701..=0x708).contains(&imm).then_some((imm.wrapping_sub(0x700)) as u8)
}
#[cfg(test)]
mod tests {
 use super::*;
 #[test] fn counters_are_actual_values_not_stage_time() {
  let mut c=StageClock::default();c.begin(2,10);c.count(2,3);c.count(2,0);c.count(2,5);c.end(2,20);
  assert_eq!(c.counters[&2],8);assert_eq!(c.counter_samples[&2],3);assert_eq!(c.counter_marker_count,3);
  assert_eq!(c.exclusive_ns[&2],10);assert_eq!(c.entries[&2],1);
  assert!(!c.counters.contains_key(&3));
  c.counters.insert(1,u64::MAX);c.count(1,1);assert_eq!(c.errors.len(),1);
 }
 #[test] fn only_counter_hints_decode() {
  assert_eq!(decode_counter(0x70150013),Some(1));assert_eq!(decode_counter(0x70800013),Some(8));
  assert_eq!(decode_counter(0x70150093),None);assert_eq!(decode_counter(0x70151013),None);
  assert_eq!(decode_counter(0x70950013),None);assert_eq!(decode_marker(0x70150013),None);
 }

 #[test] fn nested_scopes_are_exclusive_and_residual_retained() {
  let mut c=StageClock::default();c.begin(3,10);c.begin(4,20);c.begin(5,30);c.end(5,50);c.end(4,60);c.end(3,70);c.begin(6,80);c.end(6,90);
  assert_eq!(c.exclusive_ns.values().sum::<u64>(),80);
  assert_eq!(c.exclusive_ns[&3],20);assert_eq!(c.exclusive_ns[&4],20);assert_eq!(c.exclusive_ns[&5],20);assert_eq!(c.exclusive_ns[&0],10);assert!(c.stack.is_empty());
 }
 #[test] fn mismatched_and_unclosed_are_not_silently_zero() {
  let mut c=StageClock::default();c.begin(1,10);c.end(2,20);assert_eq!(c.stack,vec![1]);assert_eq!(c.errors.len(),1);assert_eq!(c.exclusive_ns[&1],10);
 }
 #[test] fn host_children_do_not_double_count_roundtrip() {
  let mut c=StageClock::default();c.begin(8,0);for id in 11..=14 {c.begin(id,(id as u64-10)*10);c.end(id,(id as u64-10)*10+5);}c.end(8,50);
  assert_eq!(c.exclusive_ns.values().sum::<u64>(),50);assert_eq!(c.exclusive_ns[&8],30);
 }
 #[test] fn only_exact_hints_are_markers() {
  assert_eq!(decode_marker(0x60500013),Some((true,5)));assert_eq!(decode_marker(0x68500013),Some((false,5)));
  assert_eq!(decode_marker(0x60500093),None);assert_eq!(decode_marker(0x013),None);assert_eq!(decode_marker(0x67f00013),None);
 }
}
