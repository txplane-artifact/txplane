use txplane_runtime::call;
#[cfg(feature="static-rule")]
include!("rule.rs");
#[cfg(feature="static-rule")]
fn guard() {
    let mut bytes=[0u8;2320];let mut status=0u32;let mut length=0u32;
    unsafe {core::arch::asm!("ecall",inlateout("a0") status,inlateout("a1") length,
        in("a2") bytes.as_mut_ptr() as u32,in("a3") 2320u32,in("a7") 0x708u32,options(nostack));}
    if status!=0 || length>2320 || !gs_packet(&bytes[..length as usize]) {call::panic(77,b"GS");}
}
fn fail()->! { call::panic(990,b"OPT009"); }
#[no_mangle]
#[inline(never)]
extern "C" fn __txplane_domain_entry(ptr:u32,len:u32,_member:u32,entry:u32)->! {
    txplane_runtime::arena_init();
    #[cfg(feature="static-rule")]
    if ROLE==1 {guard();}
    let k=match entry {0=>64usize,1=>16usize,2=>4usize,3=>2usize,_=>fail()};
    if ptr==0 || len < (k*24+8) as u32 {fail()}
    let packet=unsafe {core::slice::from_raw_parts(ptr as *const u8,len as usize)};
    let args=&packet[packet.len()-(k*24+4)..];
    let control=u32::from_le_bytes(args[k*24..].try_into().unwrap());
    let op=control & 0xffff;
    let fault=control >> 16;
    if op==0 || op>12 || fault>3 {fail()}
    let mut views=[call::ObjectValueSlotV1::default();64];
    for i in 0..k {
        views[i]=call::ObjectValueSlotV1::from_le_bytes(args[i*24..(i+1)*24].try_into().unwrap());
        if !views[i].is_well_formed_view() || views[i].word3 != 4 {fail()}
    }
    if ROLE==0 {
        let mut child=[0u8;1540];
        for i in 0..k {
            let rights = if i < k/2 {3} else {1};
            child[i*24..(i+1)*24].copy_from_slice(&call::ObjectValueSlotV1::request(views[i].word0,rights).to_le_bytes());
        }
        child[k*24..k*24+4].copy_from_slice(&op.to_le_bytes());
        let import_id=import_for(entry);
        let mut result=[0u8;4];
        if fault != 0 {
            // First let B update its own objects. The next CALL voluntarily
            // requests read-only access to one state slot, so the business
            // rule rejects it and the transaction rolls back B's updates.
            if call::invoke(import_id,&child[..k*24+4],&mut result).unwrap_or_else(|_|fail()) != 4 {fail()}
            let slot = match fault {1=>0,2=>k/4,_=>k/2-1};
            child[slot*24..(slot+1)*24].copy_from_slice(&call::ObjectValueSlotV1::request(views[slot].word0,1).to_le_bytes());
        }
        for _ in 0..op { if call::invoke(import_id,&child[..k*24+4],&mut result).unwrap_or_else(|_|fail())!=4 {fail()} }
        call::return_value(&result)
    } else {
        let mut checksum=0u32;
        for i in 0..k/2 {
            let config=unsafe {core::ptr::read_volatile(views[i+k/2].word2 as *const u32)};
            let address=views[i].word2 as *mut u32;
            let mut value=unsafe {core::ptr::read_volatile(address)};
            value=value.wrapping_add(config);
            unsafe{core::ptr::write_volatile(address,value)}
            checksum=checksum.wrapping_add(value).wrapping_add(config);
        }
        call::return_value(&checksum.to_le_bytes())
    }
}
