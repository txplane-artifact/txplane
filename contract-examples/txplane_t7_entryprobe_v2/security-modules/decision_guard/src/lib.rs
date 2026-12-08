#![no_std]

use txplane_security_sdk::{typed, TypedHookContext};

#[cfg(all(feature = "deny", not(feature = "profile-error")))]
const DENY_ERROR: u32 = 77;
#[cfg(all(feature = "deny", feature = "profile-error"))]
const DENY_ERROR: u32 = 0x8303;

fn decide(_context: &TypedHookContext) -> typed::SecurityHookOutputV1 {
    #[cfg(feature = "deny")]
    {
        typed::deny(DENY_ERROR)
    }
    #[cfg(not(feature = "deny"))]
    {
        typed::allow()
    }
}

txplane_security_sdk::typed_security_module!(decide);
