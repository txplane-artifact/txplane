#![no_std]
#![no_main]
// Exported single-instruction probes let the Host oracle resolve the exact
// fault PC from the sealed USER ELF, independently of the terminal trap.
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn reuse_stale_view_fault(_address: u32) {
    core::arch::naked_asm!("lw a0, 0(a0)", "ret");
}
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn reuse_readonly_view_fault(_address: u32, _value: u32) {
    core::arch::naked_asm!("sw a1, 32(a0)", "ret");
}
mod basic_probe {
    /// Ten-service basic Coin lifecycle; no deferred product extension.
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn basic_coin_probe() {
        use txplane_runtime::{coin,option,transfer,tx_coin};
        let mut ctx=txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap,metadata)=coin::create_currency(tx_coin::TXCOIN,9,b"TX".to_vec(),b"Tx".to_vec(),b"basic".to_vec(),option::none(),&mut ctx);
        let _=metadata;
        coin::zero(&mut ctx).destroy_zero();
        let mut source=coin::mint(&mut cap,100,&mut ctx);
        // Reload through the authenticated read-only Bind service.
        let loaded=source.object_view();
        let mut amount_bytes=[0u8;8];
        loaded.read_at(32,&mut amount_bytes);
        txplane_runtime::gr_assert!(u64::from_le_bytes(amount_bytes)==100,"basic bind/amount");
        let child=source.split(30,&mut ctx);
        txplane_runtime::gr_assert!(source.value()==70 && child.value()==30,"basic split");
        source.join(child);
        txplane_runtime::gr_assert!(source.value()==100 && cap.total_supply()==100,"basic join/supply");
        // A second split must resolve the merged object through the object plane.
        let second_child=source.split(20,&mut ctx);
        txplane_runtime::gr_assert!(source.value()==80 && second_child.value()==20,"basic split after join");
        source.join(second_child);
        txplane_runtime::gr_assert!(coin::burn(&mut cap,source)==100 && cap.total_supply()==0,"basic burn");
        let payment=coin::mint(&mut cap,50,&mut ctx);
        transfer::public_transfer(payment,ctx.sender());
        txplane_runtime::gr_assert!(cap.total_supply()==50,"basic transfer/supply");
        txplane_runtime::println!("TX basic Coin lifecycle PASS");
    }


    fn funded() -> (txplane_runtime::coin::TreasuryCap,txplane_runtime::coin::Coin,txplane_runtime::tx_context::TxContext) {
        use txplane_runtime::{coin,option,tx_coin};
        let mut ctx=txplane_runtime::tx_context::context_with_valid_sender();
        let (mut cap,_)=coin::create_currency(tx_coin::TXCOIN,9,b"TX".to_vec(),b"Tx".to_vec(),b"".to_vec(),option::none(),&mut ctx);
        let cash=coin::mint(&mut cap,100,&mut ctx);
        (cap,cash,ctx)
    }
    /// Runner fixture: deploy tx=1, then repeat this entry as tx=2/3/4.
    /// Later transactions must reload the persisted cap through a real Grant.
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn persisted_probe() {
        use txplane_runtime::{coin,transfer,object::ID,tx_context};
        let mut environment=[0;64];
        txplane_runtime::call::invoke_function_dynamic(0x54580101,&[],&mut environment).unwrap();
        if u64::from_le_bytes(environment[48..56].try_into().unwrap())==2 {
            basic_coin_probe();
            return;
        }
        let cap_id=tx_context::derive_id(2u64.to_le_bytes().to_vec(),1);
        let mut cap=coin::TreasuryCap::load(ID::from_bytes(cap_id.0));
        let previous=cap.total_supply();
        let mut ctx=tx_context::context_with_valid_sender();
        let mut cash=coin::mint(&mut cap,100,&mut ctx);
        let part=cash.split(30,&mut ctx);
        cash.join(part);
        txplane_runtime::gr_assert!(coin::burn(&mut cap,cash)==100,"persisted burn");
        let payment=coin::mint(&mut cap,50,&mut ctx);
        transfer::public_transfer(payment,ctx.sender());
        txplane_runtime::gr_assert!(cap.total_supply()==previous+50,"persisted supply");
        txplane_runtime::println!("TX persisted Coin lifecycle PASS");
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn raw_write_probe() {
        let (_,cash,_)=funded();
        let view=cash.object_view();
        unsafe {core::ptr::write_volatile((view.address()+32) as *mut u32,999);}
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn insufficient_probe() {
        let (_,mut cash,mut ctx)=funded();
        let _=cash.split(101,&mut ctx);
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn overflow_probe() {
        let (mut cap,_,mut ctx)=funded();
        let _=txplane_runtime::coin::mint(&mut cap,u64::MAX,&mut ctx);
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn destroy_nonzero_probe() {
        let (_,cash,_)=funded();
        cash.destroy_zero();
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn generic_create_probe() {
        let _=txplane_runtime::object::create(0x434f0001,40);
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn forged_cap_probe() {
        let mut cap=txplane_runtime::coin::TreasuryCap::load(txplane_runtime::object::ID::from_bytes([7;32]));
        let mut ctx=txplane_runtime::tx_context::context_with_valid_sender();
        let _=txplane_runtime::coin::mint(&mut cap,1,&mut ctx);
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn output_alias_probe() {
        let (_,cash,_)=funded();
        let view=cash.object_view();
        let mut request=[0u8;36];
        view.read_at(0,&mut request[..32]);
        request[32..].copy_from_slice(&0x434f0001u32.to_le_bytes());
        // Construct the raw ecall so no SDK writable-view check can hide the
        // actual VM/Kernel output-buffer validation.
        unsafe {core::arch::asm!("ecall",inlateout("a0")request.as_ptr() as u32=>_,inlateout("a1")36u32=>_,in("a2")view.address()+32,in("a3")8u32,in("a7")0x434f010au32);}
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn generic_delete_probe() {
        let (_,cash,_)=funded();
        cash.object_view().delete();
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn generic_transfer_probe() {
        let (_,cash,_)=funded();
        cash.object_view().transfer_to_account(42);
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn raw_supply_write_probe() {
        use txplane_runtime::bcs::BcsSerializable;
        let (cap,_,_)=funded();
        let cap_bytes=cap.to_bcs_bytes();
        let mut request=[0u8;36];
        request[..32].copy_from_slice(&cap_bytes[..32]);
        request[32..].copy_from_slice(&0x434f0002u32.to_le_bytes());
        let mut output=[0u8;24];
        txplane_runtime::call::invoke_function_dynamic(0x434f0101,&request,&mut output).unwrap();
        let address=u32::from_le_bytes(output[8..12].try_into().unwrap());
        unsafe {core::ptr::write_volatile((address+32) as *mut u32,999);}
    }
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn stale_view_probe() {
        let (_,cash,ctx)=funded();
        let old=cash.object_view();
        txplane_runtime::transfer::public_transfer(cash,ctx.sender());
        // The original USER alias must be inaccessible after ownership is
        // consumed, even though the transfer is not committed yet.
        unsafe {let _=core::ptr::read_volatile(old.address() as *const u32);}
    }
    /// Frozen G4 input v1: genesis assets are consumed once, never reset.
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn g4_run(operation: u32, count: u32, batch: u32) -> u32 {
        fn uid(batch: u32, slot: u32) -> [u8;32] {
            let mut id=[0u8;32]; id[..4].copy_from_slice(b"E7G4");
            id[4..8].copy_from_slice(&batch.to_le_bytes());
            id[8..12].copy_from_slice(&slot.to_le_bytes()); id
        }
        fn fib(n:u32)->u32 { if n<2 {n} else {fib(n-1)+fib(n-2)} }
        if operation==0 {return fib(core::hint::black_box(10));}
        let mut output=[0u8;80];
        for i in 0..count {
            let mut request=[0u8;64];
            let (service,size)=match operation {
                1=>{request[..32].copy_from_slice(&uid(batch,i));
                    request[32..40].copy_from_slice(&43u64.to_le_bytes()); (0x434f0107,64)},
                2|10=>{request[..32].copy_from_slice(&uid(batch,0));
                    let amount=if operation==10 && i==count/2 {u64::MAX} else {1};
                    request[32..40].copy_from_slice(&amount.to_le_bytes());(0x434f0104,40)},
                3|11=>{request[..32].copy_from_slice(&uid(batch,0));
                    request[32..64].copy_from_slice(&uid(batch,if operation==11 {0}else{i+1}));(0x434f0105,64)},
                _=>panic!("G4 operation"),
            };
            let capacity=match service {0x434f0107=>0,0x434f0104=>80,_=>40};
            txplane_runtime::call::invoke_function_dynamic(service,&request[..size],&mut output[..capacity]).unwrap();
        }
        count
    }

    /// Independent composition/atomicity suite; deliberately outside G4 timings.
    #[txplane_runtime::entry(module = basic_probe)]
    pub fn split_join_reuse(operation: u32, count: u32, batch: u32) -> u32 {
        use txplane_runtime::{coin::Coin, object::ID, bcs::BcsSerializable};
        fn read(coin: &Coin, amount: u64) -> (txplane_runtime::object::ObjectHandle, [u8;32]) {
            let view=coin.object_view();
            assert_eq!(view.rights(),1,"Coin projection must be read-only");
            assert_eq!(view.length(),40);
            let mut bytes=[0;40];view.read_at(0,&mut bytes);
            assert_eq!(&bytes[..32],&coin.to_bcs_bytes()[..32]);
            assert_eq!(u64::from_le_bytes(bytes[32..].try_into().unwrap()),amount);
            assert_eq!(coin.value(),amount);
            (view,bytes[..32].try_into().unwrap())
        }
        let mut initial=[0;32];initial[..4].copy_from_slice(b"E7G4");
        initial[4..8].copy_from_slice(&batch.to_le_bytes());
        let mut base=Coin::load(ID::from_bytes(initial));
        let mut ctx=txplane_runtime::tx_context::context_with_valid_sender();
        let mut environment=[0;64];
        txplane_runtime::call::invoke_function_dynamic(0x54580101,&[],&mut environment).unwrap();
        let transaction=&environment[48..56];
        let base_id=read(&base,1000).0.object_id();
        let mut previous_id=base_id;
        for i in 0..count {
            let child=base.split(1,&mut ctx);
            let (view,uid)=read(&child,1);
            assert_eq!(&uid[..16],b"TxPlane/TXUID/v1");
            assert_eq!(&uid[16..24],transaction);
            assert_eq!(u64::from_le_bytes(uid[24..].try_into().unwrap()),u64::from(i)+1);
            assert!(view.object_id()>previous_id);
            previous_id=view.object_id();
            assert_ne!(view.object_id(),base_id);
            assert_eq!(read(&base,999).0.object_id(),base_id);
            if operation==26 && i+1==count {
                txplane_runtime::println!("REUSE permission raw-write reached");
                unsafe {super::reuse_readonly_view_fault(view.address(),999);}
                txplane_runtime::call::panic(0x5255ffff,b"raw write was accepted");
            }
            base.join(child);
            assert_eq!(read(&base,1000).0.object_id(),base_id);
            if i+1==count {
                match operation {
                    23=>{
                        txplane_runtime::println!("REUSE permission rebind reached");
                        let _=Coin::load(ID::from_bytes(uid));
                    },
                    24=>{
                        txplane_runtime::println!("REUSE permission consume reached");
                        let mut request=[0;64];request[..32].copy_from_slice(&initial);request[32..].copy_from_slice(&uid);
                        txplane_runtime::call::invoke_function_dynamic(0x434f0105,&request,&mut [0;40]).unwrap();
                    },
                    25=>{
                        txplane_runtime::println!("REUSE permission stale-view reached");
                        unsafe {super::reuse_stale_view_fault(view.address());}
                    },
                    27=>{
                        txplane_runtime::println!("REUSE permission forged-uid reached");
                        let mut forged=uid;forged[0]^=1;
                        let _=Coin::load(ID::from_bytes(forged));
                    },
                    _=>{},
                }
                if operation>=23 {txplane_runtime::call::panic(0x5255ffff,b"permission check was accepted");}
            }
        }
        if operation==22 {
            let child=base.split(1,&mut ctx);
            read(&child,1);read(&base,999);
        }
        if operation==21 || operation==22 {
            txplane_runtime::call::panic(0x52550001,b"split_join_reuse deliberate abort");
        }
        count
    }

    txplane_runtime::txplane_domain_entry!(module="basic_probe",entries {
        0=>basic_coin_probe(),1=>raw_write_probe(),2=>insufficient_probe(),3=>overflow_probe(),
        4=>destroy_nonzero_probe(),5=>generic_create_probe(),6=>forged_cap_probe(),7=>output_alias_probe(),8=>generic_delete_probe(),9=>generic_transfer_probe(),10=>raw_supply_write_probe(),11=>stale_view_probe(),12=>persisted_probe(),13=>g4_run(u32,u32,u32),14=>split_join_reuse(u32,u32,u32)
    });
}
