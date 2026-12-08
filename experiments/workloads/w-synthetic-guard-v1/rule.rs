// SyntheticMixV1, E07 §10.1.0. Shared RV32/native pure core; oracle is independent.
pub fn synthetic_mix_v1(payload: &[u8], seed: u32, rounds: u32) -> u32 {
    let mut x = seed;
    for &b in payload { x = (x ^ u32::from(b)).rotate_left(5).wrapping_mul(0x9e3779b1); }
    for r in 0..rounds { x = x.wrapping_add(0x7f4a7c15).wrapping_add(r).rotate_left(7) ^ 0x85ebca6b; }
    x
}
// Packet is the ordinary parameter suffix, without the normalized object slot.
pub fn synthetic_guard(bytes: &[u8]) -> bool {
    if bytes.len() < 24 { return false; }
    let word = |p| u32::from_le_bytes(bytes[p..p+4].try_into().unwrap());
    let s=word(4) as usize; let rounds=word(8);
    if word(0)!=1 || !(64..=8192).contains(&s) || s%4!=0
        || !(1..=4096).contains(&rounds) || word(20)>=12 || bytes.len()!=24+s {return false;}
    synthetic_mix_v1(&bytes[24..],word(12),rounds)==word(16)
}

#[cfg(test)]
mod synthetic_core_tests {
    extern crate std;
    use self::std::vec::Vec;
    use super::*;
    #[test]
    fn independent_vectors_and_mutations() {
        assert_eq!(synthetic_mix_v1(&[],0,1),0x20d5c0d4);
        let p:Vec<u8>=(0..64).collect();
        assert_eq!(synthetic_mix_v1(&p,0,64),0x8e83ce71);
        assert_eq!(synthetic_mix_v1(&(0..=255).collect::<Vec<u8>>(),u32::MAX,1),0xc1a4182f);
        assert_eq!(synthetic_mix_v1(&[255;1024],0x12345678,4096),0xe84c47c0);
        let mut packet=Vec::new();
        for w in [1u32,64,64,0,0x8e83ce71,0] {packet.extend(w.to_le_bytes());}
        packet.extend(p);assert!(synthetic_guard(&packet));
        let mut bad=packet.clone();*bad.last_mut().unwrap()^=1;assert!(!synthetic_guard(&bad));
        let mut bad=packet.clone();bad[8..12].copy_from_slice(&63u32.to_le_bytes());assert!(!synthetic_guard(&bad));
        assert!(!synthetic_guard(&packet[..packet.len()-1]));
        packet[20..24].copy_from_slice(&12u32.to_le_bytes());assert!(!synthetic_guard(&packet));
    }
}
