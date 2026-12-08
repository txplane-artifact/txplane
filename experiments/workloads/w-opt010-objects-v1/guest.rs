use txplane_runtime::{call, object};
fn fail() -> ! { call::panic(0xC301, b"OPT010 object lifecycle") }
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap_or_else(|_| fail()))
}
fn exercise(address: u32, length: u32, same: bool) {
    if length == 0 { fail() }
    for offset in [0, length - 1, 4095.min(length - 1), 4096.min(length - 1)] {
        unsafe {
            let p = (address + offset) as *mut u8;
            let old = core::ptr::read_volatile(p);
            core::ptr::write_volatile(p, if same { old } else { 0xA7 });
            if core::ptr::read_volatile(p) != if same { old } else { 0xA7 } { fail() }
        }
    }
}
fn borrow(grant: u32, length: u32) -> u32 {
    let mut args = [0u8; 28];
    args[..24].copy_from_slice(&call::ObjectValueSlotV1::request(grant, 3).to_le_bytes());
    args[24..].copy_from_slice(&length.to_le_bytes());
    let mut output = [0u8; 28];
    if call::invoke(0, &args, &mut output).unwrap_or_else(|_| fail()) != 28 { fail() }
    let view = call::ObjectValueSlotV1::from_le_bytes(output[..24].try_into().unwrap());
    if !view.is_well_formed_view() || view.word3 != length || word(&output,24) != length { fail() }
    exercise(view.word2, length, true);
    view.word0
}
fn call_views(import: u32, views: &[call::ObjectValueSlotV1], rights: u32, value: u32) {
    let mut request=[0u8;1540];
    let n=views.len()*24;
    for (i,v) in views.iter().enumerate() {
        let requested=if rights==3 && i>=32 {1} else {rights};
        request[i*24..i*24+24].copy_from_slice(&call::ObjectValueSlotV1::request(v.word0,requested).to_le_bytes());
    }
    request[n..n+4].copy_from_slice(&value.to_le_bytes());
    let mut output=[0u8;4];
    if call::invoke(import,&request[..n+4],&mut output).unwrap_or_else(|_|fail())!=4
        || word(&output,0)!=value {fail()}
}
// Independent event budgets with a real nonempty write set before rejection.
#[inline(never)]
fn events(args: &[u8]) -> ! {
    if args.len()!=16 { fail() }
    let count=word(args,0); let topics_len=word(args,4) as usize;
    let payload_len=word(args,8) as usize; let mode=word(args,12);
    if count>65 || topics_len>129 || payload_len>16_385 { fail() }
    if mode!=0 && ROLE==0 {
        let created=object::create(bound_type(7),4);
        created.write_at(0,&[1,2,3,4]);
    }
    let topics=[0x3c;129];
    let payload=[0x6d;16_385];
    let mut scratch=[0u8;12+129+16_385];
    for index in 0..count {
        let payload_len=if mode==4 && index+1==count {1} else {payload_len};
        if call::emit_event_with_scratch(if mode==5 || mode==7 {65} else if mode==6 {66} else {1},&topics[..topics_len],&payload[..payload_len],&mut scratch).is_err() { fail() }
    }
    if mode==7 && ROLE==0 {
        let mut request=[0u8;16];
        for (i,v) in [1u32,0,4,5].iter().enumerate() {request[i*4..i*4+4].copy_from_slice(&v.to_le_bytes());}
        let mut result=[0u8;4];
        if call::invoke(6,&request,&mut result).unwrap_or_else(|_|fail())!=4 || word(&result,0)!=1 {fail()}
    }
    if mode==1 { fail() }
    call::return_value(&count.to_le_bytes())
}
// FUNCTION acceptance: produce a nonempty write set first. The existing USER boundary must reject the aliasing
// case.
fn function_request(args: &[u8]) -> ! {
    let len=word(args,0) as usize;let mode=word(args,4);
    if len==0 || len>16_385 {fail()}
    let created=object::create(bound_type(7),4);
    created.write_at(0,&[1,2,3,4]);
    let mut input=[3u8;16_385];
    if mode==1 {input[0]=0xdd;}
    let mut output=[0u8;4];
    let ptr=if mode==2 {input.as_mut_ptr()} else {output.as_mut_ptr()};
    let status:u32;let written:u32;
    unsafe {core::arch::asm!("ecall",in("a7") 0x710u32,
        inlateout("a0") input.as_ptr() as u32 => status,
        inlateout("a1") len as u32 => written,
        in("a2") ptr as u32,in("a3") 4u32,options(nostack));}
    if status!=0 || written!=4 {fail()}
    let value=if mode==2 {word(&input,0)} else {word(&output,0)};
    if value != len as u32 * 3 {fail()}
    call::return_value(&value.to_le_bytes())
}

// Shared cumulative admission across ordinary objects and basic Coin services.
fn mixed_coin(args: &[u8]) -> ! {
    use txplane_runtime::{coin, option, tx_coin, transfer};
    if args.len()!=8 {fail()}
    let pairs=word(args,0);let mode=word(args,4);
    if pairs>30 {fail()}
    let mut ctx=txplane_runtime::tx_context::context_with_valid_sender();
    let (mut cap,_metadata)=coin::create_currency(tx_coin::TXCOIN,9,b"TX".to_vec(),b"Tx".to_vec(),b"mixed".to_vec(),option::none(),&mut ctx);
    let mut base=coin::mint(&mut cap,100,&mut ctx);
    // Return a newly minted Coin from another domain before split/join reuse.
    let view=base.object_view();
    let mut args=[0u8;28];
    args[..24].copy_from_slice(&call::ObjectValueSlotV1::request(view.grant_id(),3).to_le_bytes());
    args[24..].copy_from_slice(&100u32.to_le_bytes());
    let mut output=[0u8;28];
    if call::invoke(6,&args,&mut output).unwrap_or_else(|_|fail())!=28
        || word(&output,24)!=100 {fail()}
    let returned=call::ObjectValueSlotV1::from_le_bytes(output[..24].try_into().unwrap());
    if !returned.is_well_formed_view() || returned.word3!=40 {fail()}
    // Register creates treasury/metadata/registry; mint adds a fourth identity.
    for _ in 0..pairs {
        let ordinary=object::create(bound_type(7),4);
        ordinary.write_at(0,&[0xA7;4]);
        // Cross-domain return before the next Coin operation.
        let grant=borrow(ordinary.grant_id(),4);

        let child=base.split(1,&mut ctx);
        assert_eq!(child.value(),1);assert_eq!(base.value(),99);
        base.join(child);
        assert_eq!(base.value(),100);assert_eq!(cap.total_supply(),100);
        call::object_delete(grant).unwrap_or_else(|_|fail());
    }
    if mode==1 {let _=object::create(bound_type(7),4);}
    if mode==2 {let _=base.split(1,&mut ctx);}
    if mode==3 {fail()}
    transfer::public_transfer(base,ctx.sender());
    call::return_value(&(4+2*pairs).to_le_bytes())
}
fn policy_call(args: &[u8]) -> ! {
    let count=word(args,0);
    if ROLE==0 {
        let mode=word(args,4);
        let object=object::create(bound_type(7),4);
        object.write_at(0,&[0xA7;4]);
        // No root event: the 65th policy candidate is tested below the 64-event cap.
        for i in 0..count {
            let child_count=if mode==1 && i==count-1 {2u32} else {1u32};
            let mut output=[0u8;4];
            if call::invoke(6,&child_count.to_le_bytes(),&mut output).unwrap_or_else(|_|fail())!=4 {fail()}
        }
    } else {
        for _ in 0..count {call::emit_event(1,&[],&[]).unwrap_or_else(|_|fail());}
    }
    call::return_value(&count.to_le_bytes())
}
#[no_mangle]
extern "C" fn __txplane_domain_entry(ptr: u32, len: u32, _: u32, entry: u32) -> ! {
    txplane_runtime::arena_init();
    if ptr == 0 { fail() }
    let packet = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    if ROLE==0 && entry==WRITER_BASE {
        let count=1;
        if packet.len()<count*24+4 {fail()}
        let args=&packet[packet.len()-count*24-4..];
        let value=word(args,count*24);
        for i in 0..count {
            let view=call::ObjectValueSlotV1::from_le_bytes(args[i*24..i*24+24].try_into().unwrap());
            if !view.is_well_formed_view() {fail()}
            exercise(view.word2,view.word3,true);
        }
        call::return_value(&value.to_le_bytes())
    }
    if ROLE==0 && entry==10 && (FUNCTION_FIXTURE || COIN_FIXTURE || POLICY_FIXTURE) {
        if FUNCTION_FIXTURE {function_request(txplane_runtime::entry_adapter::arguments(packet,b"objects_root",b"function_request"));}
        if COIN_FIXTURE {mixed_coin(txplane_runtime::entry_adapter::arguments(packet,b"objects_root",b"mixed_coin"));}
        if POLICY_FIXTURE {policy_call(txplane_runtime::entry_adapter::arguments(packet,b"objects_root",b"policy_root"));}
        fail()

    }
    if COIN_FIXTURE && ROLE==1 && entry==7 {
        if packet.len()<28 {fail()}
        let args=&packet[packet.len()-28..];
        let view=call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        if !view.is_well_formed_view() || view.word3!=40 {fail()}
        let bytes=unsafe{core::slice::from_raw_parts(view.word2 as *const u8,40)};
        let coin=txplane_runtime::coin::Coin::load(object::ID::from_bytes(bytes[..32].try_into().unwrap()));
        if coin.value()!=word(args,24) as u64 {fail()}
        let mut output=[0u8;28];
        output[..24].copy_from_slice(&call::ObjectValueSlotV1::return_ref(view.word0).to_le_bytes());
        output[24..].copy_from_slice(&word(args,24).to_le_bytes());
        call::return_value(&output)
    }
    if POLICY_FIXTURE && ROLE==1 && entry==7 {policy_call(txplane_runtime::entry_adapter::arguments(packet,b"objects_child",b"policy_child"));}
    if (ROLE==0 && entry==9) || (ROLE==1 && entry==7 && !COIN_FIXTURE && !POLICY_FIXTURE) {
        events(txplane_runtime::entry_adapter::arguments(packet,if ROLE==0 {b"objects_root"} else {b"objects_child"},b"events"));
    }
    let chain_base=if ROLE==0 {4} else {3};
    if entry>=chain_base {
        let kind=entry-chain_base;
        if kind>4 || (ROLE==1 && kind>3) {fail()}
        let count=if kind==1 || kind==3 {1} else {64};
        let n=count*24+4;
        if packet.len()<n {fail()}
        let args=&packet[packet.len()-n..];
        let views: [call::ObjectValueSlotV1;64]=core::array::from_fn(|i|
            if i<count {call::ObjectValueSlotV1::from_le_bytes(args[i*24..i*24+24].try_into().unwrap())}
            else {call::ObjectValueSlotV1::request(0,0)});
        let views=&views[..count];
        for v in views {
            if !v.is_well_formed_view() || v.word3!=4 {fail()}
            if unsafe {core::ptr::read_volatile(v.word2 as *const u32)}!=0x19191919 {fail()}
        }
        let value=word(args,count*24);
        let base=if ROLE==0 {2} else {0};
        if kind==4 {
            for index in 0..value {
                if index<3 {call_views(base+2,views,1,0)}
                else {call_views(base+3,&views[..1],1,0)}
            }
        } else if kind==0 || kind==2 {
            let import=base+kind;
            let rights=if kind==0 {3} else {1};
            if value&255!=0 {call_views(import,views,rights,value-1)}
            else if value&256!=0 {call_views(import+1,&views[..1],rights,0)}
        }
        call::return_value(&value.to_le_bytes())
    }
    if (ROLE == 0 && entry == 3) || (ROLE == 1 && entry == 2) {
        let count=if ROLE==0 {8} else {1};
        if packet.len() < count*24+4 { fail() }
        let args=&packet[packet.len()-count*24-4..];
        let storage: [call::ObjectValueSlotV1;8] = core::array::from_fn(|i|
            if i<count {call::ObjectValueSlotV1::from_le_bytes(args[i*24..i*24+24].try_into().unwrap())}
            else {call::ObjectValueSlotV1::default()});
        let views=&storage[..count];
        if views.iter().any(|v| !v.is_well_formed_view()) { fail() }
        let target=word(args,count*24);
        if ROLE == 1 {
            call_views(4,views,3,target);
        } else {
            // Suspend eight writable root projections; B delegates only one
            // object back to defining A. Each iteration creates nine write
            // intervals but only two grants: isolate WriteEpoch capacity from
            // the independent 256-Grant and 65-Frame limits.
            let loops=if target>=251 {27} else {0};
            for _ in 0..loops {
                let mut request=[0u8;28];
                for v in views {exercise(v.word2,v.word3,true);}
                request[..24].copy_from_slice(&call::ObjectValueSlotV1::request(views[0].word0,3).to_le_bytes());
                request[24..].copy_from_slice(&target.to_le_bytes());
                let mut output=[0u8;4];
                if call::invoke(1,&request,&mut output).unwrap_or_else(|_|fail())!=4
                    || word(&output,0)!=target {fail()}
            }
            for v in views { exercise(v.word2,v.word3,true); }
            for _ in (8+loops*9)..target {
                let created=object::create(bound_type(7),1);
                created.write_at(0,&[0xA7]);
            }
        }
        call::return_value(&target.to_le_bytes())
    }
    if ROLE == 1 && entry == 0 {
        if packet.len() < 28 { fail() }
        let args = &packet[packet.len()-28..];
        let view = call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        if !view.is_well_formed_view() || view.word3 != word(args,24) { fail() }
        call_views(4,core::slice::from_ref(&view),3,view.word3);
        let mut result=[0u8;28];
        result[..24].copy_from_slice(&call::ObjectValueSlotV1::return_ref(view.word0).to_le_bytes());
        result[24..].copy_from_slice(&view.word3.to_le_bytes());
        call::return_value(&result)
    }
    if ROLE == 0 && entry == 1 {
        if packet.len() < 28 { fail() }
        let args=&packet[packet.len()-28..];
        let view=call::ObjectValueSlotV1::from_le_bytes(args[..24].try_into().unwrap());
        if !view.is_well_formed_view() { fail() }
        let mode=word(args,24);
        exercise(view.word2,view.word3,mode==1);
        if mode==2 { borrow(view.word0,view.word3); }
        if mode==4 {
            let mut grant=view.word0;
            // 32 B calls + 32 A writer callbacks + the root = 65 frames.
            for _ in 0..32 { grant=borrow(grant,view.word3); }
        }
        if mode==3 { fail() }
        call::return_value(&view.word3.to_le_bytes())
    }
    let name = if ROLE == 0 { b"objects_root" as &[u8] } else { b"objects_child" as &[u8] };
    let function = if ROLE == 0 && entry == 0 { b"lifecycle" as &[u8] } else { b"type_probe" as &[u8] };
    let args=txplane_runtime::entry_adapter::arguments(packet,name,function);
    if function == b"type_probe" {
        if args.len()!=4 { fail() }
        let object=object::create(bound_type(word(args,0)),1);
        object.write_at(0,&[0xA7]);
        call::return_value(&word(args,0).to_le_bytes())
    }
    if args.len()!=12 { fail() }
    let length=word(args,0); let mode=word(args,4); let count=word(args,8);
    if mode>=6 {
        for _ in 0..count {
            let object=object::create(bound_type(7),1);
            object.write_at(0,&[0xA7]);
            if mode==6 { object.delete(); }
        }
        call::return_value(&count.to_le_bytes())
    }
    let object=object::create(bound_type(7),length);
    // Full frozen capacity must be zero initially, including a logical 1 B object.
    for offset in [0, length-1] {
        let mut value=[0xFF]; object.read_at(offset,&mut value);
        if value != [0] { fail() }
    }
    if count < length { fail() }
    if unsafe { core::ptr::read_volatile((object.address()+count-1) as *const u8) } != 0 { fail() }
    exercise(object.address(),length,false);
    match mode {
        1 => object.delete(),
        2 => object.transfer_to_account(43),
        3 => fail(),
        4 => { borrow(object.grant_id(),length); },
        _ => {}
    }
    call::return_value(&length.to_le_bytes())
}
