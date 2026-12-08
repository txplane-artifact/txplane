use crate::{call, vector::Vec};

/// Hash bytes through the formal compute service.
#[allow(dead_code)]
pub fn sha2_256(data: &Vec<u8>) -> Vec<u8> {
    let mut digest = [0u8; 32];
    if let Err(error) = call::service_compute_sha256(data.as_slice(), &mut digest) {
        crate::runtime::unsupported::abort_status(b"hash::sha2_256", error.status);
    }
    digest.to_vec()
}
