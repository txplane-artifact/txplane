use txplane_runtime::call;
#[cfg(feature="static-rule")]
include!("rule.rs");
fn fail(code:u32)->! {call::panic(code,b"G3 synthetic");}
#[cfg(feature="static-rule")]
fn guard() {
    let mut packet=[0u8;24+PAYLOAD_BYTES];let mut status=0u32;let mut length=0u32;
    unsafe {core::arch::asm!("ecall",inlateout("a0") status,inlateout("a1") length,
        in("a2") packet.as_mut_ptr() as u32,in("a3") packet.len() as u32,in("a7") 0x709u32,options(nostack));}
    if status!=0 || length as usize!=packet.len() || !synthetic_guard(&packet) {fail(77)}
}
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr:u32,len:u32,_member:u32,_entry:u32)->! {
    txplane_runtime::arena_init();
    #[cfg(feature="static-rule")]
    if ROLE==1 {guard();}
    let size=24+if ROLE==0 {64}else{24}+PAYLOAD_BYTES;
    if ptr==0 || (len as usize)<size {fail(990)}
    let packet=unsafe {core::slice::from_raw_parts(ptr as *const u8,len as usize)};
    let args=&packet[packet.len()-size..];
    let view=call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3!=4 {fail(991)}
    let word=|p|u32::from_le_bytes(args[p..p+4].try_into().unwrap());
    if ROLE==0 {
        let s=word(24);let rounds=word(28);let seed=word(32);let n=word(36);
        if s as usize!=PAYLOAD_BYTES || !(1..=12).contains(&n) || !(1..=4096).contains(&rounds) {fail(992)}
        let mut child=[0u8;48+PAYLOAD_BYTES];
        child[..24].copy_from_slice(&call::ObjectValueSlotV1::request(view.word0,3).to_le_bytes());
        let mut result=[0u8;4];
        for i in 0..n {
            let words=[1,s,rounds,seed.wrapping_add(i),word(40+i as usize*4),i];
            for (j,w) in words.into_iter().enumerate(){child[24+j*4..28+j*4].copy_from_slice(&w.to_le_bytes());}
            for j in 0..PAYLOAD_BYTES {child[48+j]=args[88+j]^(i as u8);}
            if call::invoke(0,&child,&mut result).unwrap_or_else(|_|fail(993))!=4 {fail(994)}
        }
        call::return_value(&result)
    } else {
        let address=view.word2 as *mut u32;
        let value=unsafe {core::ptr::read_volatile(address)}.checked_add(1).unwrap_or_else(||fail(995));
        unsafe {core::ptr::write_volatile(address,value)};
        call::return_value(&value.to_le_bytes())
    }
}
