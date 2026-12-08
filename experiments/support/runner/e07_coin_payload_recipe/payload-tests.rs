
#[test]
fn payload_all_lengths_roundtrip_and_reuse() {
    for length in 0..=1640usize {
        for salt in [0u32,1,255] {
            let mut ext=std::vec![0u8;8+length];
            ext[..4].copy_from_slice(&(length as u32).to_le_bytes());
            let mut independent_sum=0u32;
            for i in 0..length {let v=((i as u32*17+salt+3)%256) as u8;ext[8+i]=v;independent_sum+=u32::from(v);}
            ext[4..8].copy_from_slice(&independent_sum.to_le_bytes());
            let (mut state,_,base)=funded();
            let request=Request::Split{coin:base,amount:1,extension:&ext};
            let mut bytes=std::vec![0;request.byte_len()];assert_eq!(request.encode(&mut bytes),Some(48+length));
            assert_eq!(Request::decode(request.service() as u32,&bytes),Some(request));
            let child=uid(&state.run(request).unwrap());assert_eq!(state.amount(base),99);assert_eq!(state.amount(child),1);
            let join=Request::Join{target:base,source:child,extension:&ext};
            let mut bytes=std::vec![0;join.byte_len()];assert_eq!(join.encode(&mut bytes),Some(72+length));
            assert_eq!(Request::decode(join.service() as u32,&bytes),Some(join));
            state.run(join).unwrap();assert_eq!(state.amount(base),100);assert!(!state.objects.contains_key(&child));
        }
    }
}
#[test]
fn payload_corruption_and_packet_boundaries() {
    use txplane_abi::suite::stable_v1::coin::bridge::{self,Material,Context};
    for length in [0usize,1,256,512,1024,1536,1640] {
        let mut ext=std::vec![0u8;8+length];ext[..4].copy_from_slice(&(length as u32).to_le_bytes());
        let context=Context{sender:[0;32],sender_error:0,registration_error:0,registered:false,treasury:[0;32],metadata:[0;32],identity:9,ids_created:0};
        let mut buf=[0u8;2048];
        let (mut state,_,base)=funded();
        let split=Request::Split{coin:base,amount:1,extension:&ext};
        assert_eq!(bridge::encode_input(&mut buf,context,split,80,&[Material::EMPTY]),Some(296+length));
        assert!(bridge::Input::decode(&buf[..296+length]).is_some());
        let child=uid(&state.run(split).unwrap());
        let join=Request::Join{target:base,source:child,extension:&ext};
        assert_eq!(bridge::encode_input(&mut buf,context,join,40,&[Material::EMPTY;2]),Some(408+length));
        assert!(bridge::Input::decode(&buf[..408+length]).is_some());
        for bad in 0..4 {
            let mut wrong=ext.clone();
            match bad {0=>wrong[4]^=1,1=>wrong[..4].copy_from_slice(&((length+1)as u32).to_le_bytes()),2=>{wrong.pop();},_=>wrong.push(0)}
            let mut candidate=state.clone();let before_next=candidate.next;let before_count=candidate.objects.len();
            assert!(execute(&mut candidate,Request::Split{coin:base,amount:1,extension:&wrong},80).is_err());
            assert!(execute(&mut candidate,Request::Join{target:base,source:child,extension:&wrong},40).is_err());
            assert_eq!(candidate.amount(base),99);assert_eq!(candidate.amount(child),1);assert_eq!(candidate.next,before_next);assert_eq!(candidate.objects.len(),before_count);
        }
        // Every payload byte must influence acceptance, including the last byte.
        for pos in 8..ext.len() {
            let mut wrong=ext.clone();wrong[pos]=1;
            assert_eq!(execute(&mut state,Request::Join{target:base,source:child,extension:&wrong},40).err(),Some(INVALID));
        }
        for service in [Request::Split{coin:base,amount:1,extension:&ext},join] {
            let mut bytes=std::vec![0;service.byte_len()];service.encode(&mut bytes).unwrap();bytes.push(0);
            assert!(Request::decode(service.service()as u32,&bytes).is_none());
        }
    }
    let mut oversized=std::vec![0u8;8+1641];oversized[..4].copy_from_slice(&1641u32.to_le_bytes());
    let mut bytes=std::vec![0u8;64];bytes.extend_from_slice(&oversized);
    assert!(Request::decode(txplane_abi::suite::stable_v1::coin::basic::Service::Join as u32,&bytes).is_none());
}
