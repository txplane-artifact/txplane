use txplane_runtime::call;
fn stop(code:u32)->! { call::panic(code,b"E07"); }
#[cfg(feature="static-rule")]
include!("rule.rs");
#[cfg(feature="static-rule")]
fn guard() {
    let mut bytes=[0u8;268];
    let mut status=if cfg!(feature="forge-target") && ROLE!=0 {0xdeadbeefu32} else {0u32};
    let mut length=0u32;
    unsafe { core::arch::asm!("ecall",inlateout("a0") status, inlateout("a1") length,
        in("a2") bytes.as_mut_ptr() as u32,in("a3") 268u32,in("a7") 0x707u32,options(nostack)); }
    let word=|i:usize| u32::from_le_bytes(bytes[i..i+4].try_into().unwrap());
    if status!=0 || length<12 || word(0)!=1 || word(8)>64 || length!=12+word(8)*4 {stop(78)}
    if !allows(word(4),(0..word(8) as usize).map(|i|word(12+i*4))) {stop(77)}
}
fn child(import:u32,op:u32)->u32 {
    let mut result=[0u8;4];
    call::invoke(import,&op.to_le_bytes(),&mut result).unwrap_or_else(|_|stop(901));
    u32::from_le_bytes(result)
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr:u32,len:u32,_:u32,_:u32)->! {
    txplane_runtime::arena_init();
    #[cfg(all(feature="static-rule",not(feature="bypass-rule")))]
    guard();
    if ptr==0 || len<8 {stop(902)}
    let packet=unsafe {core::slice::from_raw_parts(ptr as *const u8,len as usize)};
    // Root dynamic entry names precede the one frozen u32 argument; nested
    // calls carry selector+argument. Both formats end in the same payload.
    let op=u32::from_le_bytes(packet[packet.len()-4..].try_into().unwrap());
    let result=if ROLE==0 && (300..=302).contains(&op) {
        if packet.len()<28 {stop(904)}
        let view=call::ObjectValueSlotV1::from_le_bytes(packet[packet.len()-28..packet.len()-4].try_into().unwrap());
        if !view.is_well_formed_view() || view.word3!=4 {stop(905)}
        let before=unsafe {(view.word2 as *const u32).read_volatile()};
        if op==301 {before} else {
            let value=if op==302 {42} else {before.checked_add(1).unwrap_or_else(||stop(906))};
            unsafe {(view.word2 as *mut u32).write_volatile(value)};
            if unsafe {(view.word2 as *const u32).read_volatile()}!=value {stop(907)}
            if op==302 {child(0,110)} else {value}
        }
    } else if ROLE==0 {
        if op==100 { child(0,110) }
        else if op==101 { child(0,101) }
        else if op==200 { 7 }
        else if (211..=214).contains(&op) {child(op-211,200)}
        else {
            let (n,multi)=match op {1=>(1,false),8=>(8,false),64=>(64,false),18=>(8,true),_=>(0,false)};
            if n==0 {stop(903)}
            let mut sum=0;
            for i in 0..n {sum+=child(if multi {i%4} else {0},0);}
            sum
        }
    } else if op==110 {child(0,200)} else if op==100 {child(0,210+ROLE)} else if op==101 {stop(79)} else {7};
    call::return_value(&result.to_le_bytes())
}
