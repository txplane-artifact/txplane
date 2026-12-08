//! Minimal object lifecycle contract for the demo chain.
//!
//! The chain stores object bytes in the object plane and authorizes lifecycle
//! operations with a Grant. A Rust value such as `Counter` is therefore only
//! the application payload; the `ObjectHandle` returned by the runtime is the
//! authoritative VIEW used to write, transfer, or delete that payload.

#![no_std]
#![no_main]

mod counter {
    txplane_runtime::declare_object_type!(object_type, 7);
    use txplane_runtime::object::{self, ObjectHandle};
    use txplane_runtime::println;

    /// Test recipient used only by the transfer entry.
    const RECEIVER_ACCOUNT: u64 = 0x12_345;

    /// Application bytes written to the chain object. The UID/Grant is kept
    /// separately as `ObjectHandle`; it is not guessed from this payload.
    struct Counter {
        value: u64,
    }

    impl Counter {
        fn encode(&self) -> [u8; 8] {
            self.value.to_le_bytes()
        }
    }

    fn create_counter(value: u64) -> ObjectHandle {
        let payload = Counter { value }.encode();
        object::create_with_bytes(object_type(), &payload)
    }

    fn update_counter(object: &ObjectHandle, value: u64) {
        let payload = Counter { value }.encode();
        object.write_exact(&payload);
    }

    /// Create and leave an object owned by this contract.
    #[txplane_runtime::entry(module = counter)]
    pub fn create() {
        let object = create_counter(0);
        println!(
            "created counter grant={} address={} length={}",
            object.grant_id(),
            object.address(),
            object.length()
        );
    }

    /// Create, update, and transfer an object to a native account.
    #[txplane_runtime::entry(module = counter)]
    pub fn create_and_transfer() {
        let object = create_counter(0);
        update_counter(&object, 1);
        object.transfer_to_account(RECEIVER_ACCOUNT);
        println!("counter transferred to account {}", RECEIVER_ACCOUNT);
    }

    /// Create and delete an object in the same transaction. The Kernel emits
    /// no final CREATE material for a create-then-delete row, but the DELETE
    /// KCALL still exercises the real full-object Delete Grant path.
    #[txplane_runtime::entry(module = counter)]
    pub fn create_and_delete() {
        let object = create_counter(0);
        object.delete();
        println!("counter deleted");
    }

    /// Run all three lifecycle operations in one invocation.
    #[txplane_runtime::entry(module = counter)]
    pub fn counter_all_test() {
        create();
        create_and_transfer();
        create_and_delete();
        println!("counter object lifecycle OK");
    }

    txplane_runtime::txplane_domain_entry!(
        module = "counter",
        entries {
            0 => create(),
            1 => create_and_transfer(),
            2 => create_and_delete(),
            3 => counter_all_test(),
        }
    );
}
