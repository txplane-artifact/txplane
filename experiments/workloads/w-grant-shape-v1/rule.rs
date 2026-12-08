// Experimental G3 decision core, shared by four adapters; the oracle is independent.
// Row order is ProposedGrantViewV2. Its receiver Frame tag is 1;
// the distinct GrantAuthoritySnapshot subject-kind Frame tag is 2.
// This fixture starts a new ledger. B registers the state followed by the
// configuration. The independent oracle checks the allocation against B's code.
const GS_STATE_TYPE: u32 = 0x8000_0000;
const GS_CONFIG_TYPE: u32 = 0x8000_0001;

fn gs_allows(entry: u32, count: u32, mut row: impl FnMut(u32) -> Option<[u32; 9]>) -> bool {
    let k = match entry { 0 => 64, 1 => 16, 2 => 4, 3 => 2, _ => return false };
    if count != k { return false; }
    for i in 0..k {
        let Some(r) = row(i) else { return false; };
        let rw = i < k / 2;
        if r[0] != 3 || r[1] == u32::MAX || r[2] == u32::MAX
            || r[4] != if rw { 3 } else { 1 } || r[5] != 1
            || r[6] != if rw { 2 } else { 1 } || r[7] != if rw { 2 } else { 1 }
            || r[8] != if rw { GS_STATE_TYPE } else { GS_CONFIG_TYPE } { return false; }
    }
    true
}
#[allow(dead_code)] // Packet adapters are absent from the builtin path.
fn gs_packet(bytes: &[u8]) -> bool {
    let word = |p: usize| bytes.get(p..p+4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
    if word(0) != Some(2) || matches!(word(12),None|Some(0)|Some(u32::MAX)) { return false; }
    let (Some(entry),Some(count)) = (word(4),word(8)) else { return false; };
    if count > 64 || bytes.len() != 16 + count as usize * 36 { return false; }
    gs_allows(entry,count,|i| {
        let mut r=[0;9];
        for j in 0..9 { r[j]=word(16+i as usize*36+j*4)?; }
        Some(r)
    })
}

#[cfg(test)]
mod grant_shape_core_tests {
    use super::*;
    fn valid(i:u32,k:u32)->[u32;9] {
        let rw=i<k/2;
        [3,i+64,i,i+101,if rw{3}else{1},1,if rw{2}else{1},if rw{2}else{1},if rw{GS_STATE_TYPE}else{GS_CONFIG_TYPE}]
    }
    #[test]
    fn actual_role_shapes_and_config_types() {
        for (entry,k) in [(2,4),(1,16),(0,64),(3,2)] {
            assert!(gs_allows(entry,k,|i|Some(valid(i,k))));
            assert!(!gs_allows(entry,k-1,|i|Some(valid(i,k))));
            for position in [0,k/2,k-1] {
                for field in [0,4,5,6,7,8] {
                    assert!(!gs_allows(entry,k,|i|{let mut r=valid(i,k);if i==position {r[field]^=1;}Some(r)}));
                }
            }
            assert!(!gs_allows(entry,k,|i|if i==k-1{None}else{Some(valid(i,k))}));
        }
    }
    #[test]
    fn context_packet_rejects_truncation_old_schema_and_invalid_frame() {
        let mut b=std::vec::Vec::new();
        for word in [2u32,2,4,1] {b.extend_from_slice(&word.to_le_bytes());}
        for i in 0..4 {for word in valid(i,4){b.extend_from_slice(&word.to_le_bytes());}}
        assert!(gs_packet(&b));
        assert!(!gs_packet(&b[..b.len()-4]));
        b[12..16].fill(0);assert!(!gs_packet(&b));
        b[12..16].copy_from_slice(&1u32.to_le_bytes());
        b[0..4].copy_from_slice(&1u32.to_le_bytes());assert!(!gs_packet(&b));
    }
}
