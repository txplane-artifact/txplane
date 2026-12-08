//! L06-L10 through real source-built Rust/BPA, Kernel, VM and chain settlement.
use super::*;
use super::opt010_l02::{ObservedFactory, Probe, assert_real_execution, assert_returned};
use sha2::{Digest,Sha256};
use txplane_chain::abi::AccessMode;
use txplane_chain::chain::ledger::LedgerSnapshot;
const LIMIT: u64 = 500_000_000;
fn fixture(count: usize) -> (Vec<u8>, Vec<u32>) {
    let path=PathBuf::from(std::env::var_os("TXPLANE_OPT010_OBJECT_FIXTURE").expect("prepare opt010_objects.py"));
    let manifest:serde_json::Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(manifest["schema"],"txplane.opt010.objects.v1");
    let kernel=PathBuf::from(std::env::var_os("TXPLANE_RISCV32_KERNEL").expect("source-built kernel"));
    assert_eq!(format!("{:x}",Sha256::digest(std::fs::read(kernel).unwrap())),manifest["kernel"]["sha256"]);
    let name=format!("objects-{}.bpa",count.min(64));
    let bytes=std::fs::read(path.parent().unwrap().join(&name)).unwrap();
    assert_eq!(format!("{:x}",Sha256::digest(&bytes)),manifest["files"][&name]);
    let ids=manifest["type_ids"].as_array().unwrap()[..count].iter().map(|n|n.as_u64().unwrap() as u32).collect();
    (bytes,ids)
}
pub(super) fn setup(count: usize,max: u32) -> (TransactionRunner<ObservedFactory>,BTreeMap<String,u64>,Probe) {
    setup_with_factory(count, max, TxPlaneRv32Factory::from_environment().unwrap())
}
fn setup_with_factory(count: usize,max: u32,inner: TxPlaneRv32Factory)
    -> (TransactionRunner<ObservedFactory>,BTreeMap<String,u64>,Probe) {
    let (bytes,types)=fixture(count);
    let package=txplane_chain::bpa::read_verified_package(&bytes).unwrap();
    let ids=txplane_chain::bpa_artifact_ids(&package,10).unwrap();
    let probe=Probe::default();
    let factory=ObservedFactory{inner,probe:probe.clone()};
    let rules=types.into_iter().map(|id|ObjectTypeRuntimeEntryV1 {
        object_type_id:id,object_layout_ref:1,owner_access_rights:3,transfer_flags:0,
        delete_policy:OBJECT_DELETE_OWNER,effect_projection:0,
        max_logical_length:if id==7 {max} else {4096},
        capacity_length:if id==7 {max.div_ceil(4096)*4096} else {4096},
    }).collect::<Vec<_>>();
    let runner=runner_with_factory_and_types(bytes,factory,LIMIT,100_000_000_000,&rules,true).unwrap();
    (runner,ids,probe)
}
pub(super) fn invoke(r: &mut TransactionRunner<ObservedFactory>,ids: &BTreeMap<String,u64>,p: &Probe,
    module:&str,function:&str,args:&[u32],nonce:u64,object:Option<u64>) -> TransactionReceipt {
    invoke_objects(r,ids,p,module,function,args,nonce,&object.into_iter().collect::<Vec<_>>())
}
fn invoke_objects(r: &mut TransactionRunner<ObservedFactory>,ids: &BTreeMap<String,u64>,p: &Probe,
    module:&str,function:&str,args:&[u32],nonce:u64,objects:&[u64]) -> TransactionReceipt {
    let gas=r.gas_object(90).unwrap().clone();
    let payload=args.iter().flat_map(|n|n.to_le_bytes()).collect::<Vec<_>>();
    let mut tx=TransactionBuilder::new(nonce,ids[module]).caller(42).resource_limit(LIMIT)
        .gas_payment(90,1).expected_gas_version(gas.version)
        .arguments(txplane_chain::sdk::encode_dynamic_entry_arguments(module,function,&payload));
    for id in r.contract_dependency_ids(ids[module]).unwrap() { tx=tx.contract_dependency(id); }
    let access=if function.starts_with("read_") || function=="grant_history" {AccessMode::Read} else {AccessMode::Write};
    for (index,&id) in objects.iter().enumerate() {
        let access=if function.starts_with("borrow_") && index>=32 {AccessMode::Read} else {access};
        tx=tx.object(id,r.object(id).unwrap().version,access);
    }
    r.submit_transaction(&tx.encode().unwrap()).unwrap();
    let receipt=r.run_next().unwrap();
    if let Some(fee)=&receipt.fee_settlement {
        assert_eq!(fee.gas_used,receipt.resource_usage.gas_consumed);
        assert_eq!(fee.fee_amount,fee.gas_used);
        assert_eq!(r.gas_object(90).unwrap().balance,gas.balance-fee.fee_amount);
        assert_eq!(r.gas_object(90).unwrap().version,gas.version+1);
    } else {assert_eq!(r.gas_object(90).unwrap(),&gas);}
    assert_real_execution(p,&receipt);
    println!("OPT010_OBJECT_RESULT {}",serde_json::json!({"transaction":nonce,"function":function,"args":args,
        "status":format!("{:?}",receipt.status),"gas":receipt.resource_usage.gas_consumed,
        "instructions":receipt.resource_usage.native_instructions,"created":receipt.created_objects,
        "changed":receipt.changed_objects,"deleted":receipt.deleted_objects,
        "capacity":format!("{:?}",p.0.lock().unwrap().capacity.get(&nonce))}));
    receipt
}

#[test]
fn independent_borrow_128_projection_128_and_grant_256_boundaries_recover() {
    let (mut r,ids,p)=setup(4,4096);
    let objects=(1000..1064).collect::<Vec<_>>();
    for &id in &objects {
        r.put_genesis_object(LedgerObject{id,version:0,owner:OwnerIdentity::Account(42),
            object_type_id:r.declared_object_type(ids["objects_root"],7).unwrap(),data:vec![0x19;4]}).unwrap();
    }
    // Nested 32-RW/32-RO loans retain 64+64 Borrow rows, 128 projections,
    // 192 historical Grants and 96 defining-domain execution intervals. Borrow 129
    // targets an RW object: its parent projection is revoked, so it would
    // retain 128 projections and cannot hit that independent bound.
    // Read-only loans reach 128 projections with only 64 active Borrows.
    // Serial read-only calls reach 256 Grants with <=64 Borrows, <=128
    // projections, and no WriteEpoch rows.
    for (index,(function,value,success,frames,grants)) in [
        ("borrow_chain",2,true,3,192), ("borrow_chain",0x102,false,0,0), ("borrow_chain",0,true,1,64),
        ("read_chain",1,true,2,128), ("read_chain",0x101,false,0,0), ("read_chain",0,true,1,64),
        ("grant_history",3,true,4,256), ("grant_history",4,false,0,0), ("grant_history",1,true,2,128),
    ].into_iter().enumerate() {
        let before=r.snapshot();
        let nonce=3000+index as u64;
        let receipt=invoke_objects(&mut r,&ids,&p,"objects_root",function,&[value],nonce,&objects);
        if !success {
            unchanged_on_failure(&r,&receipt,&before);
            if function=="grant_history" {
                let failure=receipt.failure.as_ref().expect("terminal Grant admission refusal");
                assert_eq!(failure.kind,txplane_chain::abi::FailureKind::SemanticError);
                assert_eq!(failure.error_code,u32::MAX);
                let observed=p.0.lock().unwrap();
                assert_eq!(observed.capacity[&nonce].grants,Some(256));
                assert_eq!(observed.capacity[&nonce].write_epochs,Some(0));
                assert_eq!(observed.capacity[&nonce].frames,Some(5));
            } else {
                assert!(receipt.trace.iter().any(|line|line.contains("event=candidate_abort_grant_prepare ")),"wrong boundary: {receipt:#?}");
            }
            continue;
        }
        assert_returned(&p,&receipt,&value.to_le_bytes());
        assert!(receipt.changed_objects.is_empty());
        let observed=p.0.lock().unwrap();
        assert_eq!(observed.capacity[&nonce].frames,Some(frames));
        assert_eq!(observed.capacity[&nonce].grants,Some(grants));
        if function=="borrow_chain" && value==2 {assert_eq!(observed.capacity[&nonce].write_epochs,Some(96));}
        if function!="borrow_chain" {assert_eq!(observed.capacity[&nonce].write_epochs,Some(0));}
    }
}

#[cfg(feature="foundation-e2e")]
#[test]
fn real_same_value_intervals_255_256_257_and_same_object_33_recover() {
    let observer=txplane_chain::vm::TxPlaneRv32Observer::new();
    let (mut r,ids,p)=setup_with_factory(4,4096,
        TxPlaneRv32Factory::from_environment().unwrap().with_observer(observer.clone()));
    for id in 1000..1008 {
        r.put_genesis_object(LedgerObject{id,version:0,owner:OwnerIdentity::Account(42),
            object_type_id:r.declared_object_type(ids["objects_root"],7).unwrap(),data:vec![0x19;4]}).unwrap();
    }
    for (nonce,target) in [(2000,255u32),(2001,256),(2002,257),(2003,8)] {
        let before=r.snapshot();
        let receipt=invoke_objects(&mut r,&ids,&p,"objects_root","epochs",&[target],nonce,&[1000,1001,1002,1003,1004,1005,1006,1007]);
        if target==257 {
            unchanged_on_failure(&r,&receipt,&before);
            let failure=receipt.failure.as_ref().expect("terminal CREATE refusal");
            assert_eq!(failure.kind,txplane_chain::abi::FailureKind::UserTrap);
            assert_eq!(failure.error_code,u32::MAX); // STATUS_EPERM, frozen terminal KCALL semantics.
            let observed=p.0.lock().unwrap();
            assert_eq!(observed.capacity[&nonce].write_epochs,Some(256));
            assert_eq!(observed.capacity[&nonce].grants,Some(67));
            assert_eq!(observed.capacity[&nonce].frames,Some(55));
            // 13 distinct objects, 67 Grants and 55 Frames are below their
            // bounds; only the 257th write epoch can fail this CREATE.
            continue;
        }
        assert_returned(&p,&receipt,&target.to_le_bytes());
        assert_eq!(p.0.lock().unwrap().capacity[&nonce].write_epochs,Some(target));
        let snapshots=observer.grant_snapshots();
        let snapshot=snapshots.iter().find(|s|s.transaction_id==nonce).expect("real sealed authority");
        let dirty=snapshot.dirty.as_ref().expect("each row verified against Host receipt");
        assert_eq!(dirty.len(),target as usize);
        assert_eq!(dirty.iter().map(|r|r.dirty_set_handle).collect::<std::collections::BTreeSet<_>>().len(),dirty.len());
        assert!(dirty.iter().all(|r|r.dirty_set_handle!=0));
        let mut changed=vec![1000,1001,1002,1003,1004,1005,1006,1007];
        changed.extend_from_slice(&receipt.created_objects);
        changed.sort_unstable();
        assert_eq!(receipt.changed_objects,changed);
        assert_eq!(receipt.created_objects.len(),if target>=251 {(target-251) as usize} else {0});
        println!("OPT010_EPOCH_RESULT transaction={nonce} epochs={target} dirty_rows={}",dirty.len());
    }
    let receipt=invoke(&mut r,&ids,&p,"objects_root","imported",&[4],2004,Some(1000));
    assert_returned(&p,&receipt,&4u32.to_le_bytes());
    let epochs=p.0.lock().unwrap().capacity[&2004].write_epochs.unwrap();
    assert!(epochs>33);
    let snapshots=observer.grant_snapshots();
    let dirty=snapshots.iter().find(|s|s.transaction_id==2004).unwrap().dirty.as_ref().unwrap();
    assert!(dirty.len()>33);
    assert_eq!(dirty.iter().map(|r|r.object_id).collect::<std::collections::BTreeSet<_>>().len(),1);
    println!("OPT010_EPOCH_RESULT transaction=2004 epochs={epochs} dirty_rows={}",dirty.len());
}
pub(super) fn unchanged_on_failure(r:&TransactionRunner<ObservedFactory>,receipt:&TransactionReceipt,before:&LedgerSnapshot) {
    assert_ne!(receipt.status,ReceiptStatus::Committed,"{receipt:#?}");
    assert!(receipt.created_objects.is_empty() && receipt.changed_objects.is_empty() && receipt.deleted_objects.is_empty());
    assert!(before.rollback_state_eq(&r.snapshot()), "failed candidate changed business state");
}
#[test]
fn multipage_create_import_borrow_return_delete_transfer_and_abort_recover() {
    for max in [4096,4097,65536,65552,1_048_576] {
        let (mut r,ids,p)=setup(4,max);
        let capacity=max.div_ceil(4096)*4096;
        let mut nonce=1;
        for (length,mode) in [(1,0),(max,0),(max,4),(max,1),(max,2),(max,3),(1,0),(max+1,0),(1,0)] {
            let before=r.snapshot();
            let receipt=invoke(&mut r,&ids,&p,"objects_root","lifecycle",&[length,mode,capacity],nonce,None);nonce+=1;
            if mode==3 || length>max {unchanged_on_failure(&r,&receipt,&before);continue;}
            assert_returned(&p,&receipt,&length.to_le_bytes());
            if mode==1 {assert!(receipt.created_objects.is_empty());continue;}
            assert_eq!(receipt.created_objects.len(),1);
            let obj=r.object(receipt.created_objects[0]).unwrap();
            assert_eq!(obj.data.len(),length as usize);
            for off in [0,length-1,4095.min(length-1),4096.min(length-1)] {assert_eq!(obj.data[off as usize],0xA7);}
            if mode==2 {assert_ne!(obj.owner,OwnerIdentity::Contract(ids["objects_root"]));}
        }
        r.put_genesis_object(LedgerObject{id:1000,version:0,owner:OwnerIdentity::Account(42),object_type_id:r.declared_object_type(ids["objects_root"],7).unwrap(),data:vec![0x19;max as usize]}).unwrap();
        for mode in [0,1,2,3,1] {
            let before=r.object(1000).unwrap().clone();
            let snapshot=r.snapshot();
            let receipt=invoke(&mut r,&ids,&p,"objects_root","imported",&[mode],nonce,Some(1000));nonce+=1;
            if mode==3 {unchanged_on_failure(&r,&receipt,&snapshot);continue;}
            assert_returned(&p,&receipt,&max.to_le_bytes());
            assert_eq!(receipt.changed_objects,vec![1000],"same-value stores remain writes");
            assert_eq!(r.object(1000).unwrap().version,before.version+1);
            assert_eq!(r.object(1000).unwrap().data.len(),max as usize);
        }
    }
}
#[test]
fn type_directories_4_17_64_sparse_ids_and_domain_creation_isolation_execute() {
    for count in [4,17,64] {
        let (mut r,ids,p)=setup(count,4096);
        let (_,types)=fixture(count);
        for (index,(module,type_id,success)) in [
            ("objects_root",types[count-1],true),
            ("objects_child",types[count.min(32)-1],false),
            ("objects_child",types[count-1],false),
            ("objects_root",999999,false),
            ("objects_root",65,true),
        ].into_iter().enumerate() {
            let before=r.snapshot();
            let receipt=invoke(&mut r,&ids,&p,module,"type_probe",&[type_id],100+index as u64,None);
            if success {assert_returned(&p,&receipt,&type_id.to_le_bytes());assert_eq!(receipt.created_objects.len(),1);}
            else {unchanged_on_failure(&r,&receipt,&before);}
        }
    }
}
#[test]
fn sixty_four_creates_and_deleted_identities_do_not_refund_the_65th() {
    let (mut r,ids,p)=setup(4,4096);
    for (index,(mode,count)) in [(6,64),(6,65),(6,1),(7,64),(7,65),(7,1)].into_iter().enumerate() {
        let before=r.snapshot();
        let receipt=invoke(&mut r,&ids,&p,"objects_root","lifecycle",&[1,mode,count],1000+index as u64,None);
        if count==65 {unchanged_on_failure(&r,&receipt,&before);continue;}
        assert_returned(&p,&receipt,&count.to_le_bytes());
        assert_eq!(receipt.created_objects.len(),if mode==6 {0} else {count as usize});
    }
}
