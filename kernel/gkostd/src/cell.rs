// SPDX-License-Identifier: MPL-2.0

//! Borrow-checked storage for state owned by the single guest hart.

#[cfg(target_has_atomic = "8")]
use core::sync::atomic::{AtomicU8, Ordering};
use core::{cell::UnsafeCell, mem::MaybeUninit};

const FREE: u8 = 0;
const BORROWED: u8 = 1;

/// Stack capacity whose unused tail is never initialized or exposed.
/// Copy elements cannot own resources requiring destruction.
pub struct InitializedPrefix<T: Copy, const N: usize> {
    values: [MaybeUninit<T>; N],
    len: usize,
}

impl<T: Copy, const N: usize> InitializedPrefix<T, N> {
    pub const fn new() -> Self {
        Self {
            values: [MaybeUninit::uninit(); N],
            len: 0,
        }
    }

    pub fn push(&mut self, value: T) {
        assert!(self.len < N, "initialized prefix capacity exceeded");
        self.values[self.len].write(value);
        self.len += 1;
    }

    pub fn as_slice(&self) -> &[T] {
        // SAFETY: only push grows len, after initializing that element. The
        // borrow prevents mutation; MaybeUninit<T> has T's layout/alignment.
        unsafe { core::slice::from_raw_parts(self.values.as_ptr().cast::<T>(), self.len) }
    }
}

/// A reentrant borrow of a [`SingleHartCell`] was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorrowError;

struct BorrowFlag {
    #[cfg(target_has_atomic = "8")]
    state: AtomicU8,
    #[cfg(not(target_has_atomic = "8"))]
    state: UnsafeCell<u8>,
}

impl BorrowFlag {
    const fn new() -> Self {
        Self {
            #[cfg(target_has_atomic = "8")]
            state: AtomicU8::new(FREE),
            #[cfg(not(target_has_atomic = "8"))]
            state: UnsafeCell::new(FREE),
        }
    }

    #[inline(always)]
    fn try_acquire(&self) -> Result<BorrowGuard<'_>, BorrowError> {
        #[cfg(target_has_atomic = "8")]
        let acquired = self
            .state
            .compare_exchange(FREE, BORROWED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
        #[cfg(not(target_has_atomic = "8"))]
        let acquired = {
            // SAFETY: The RV32IM guest has one hart. Reentrant trap access is
            // serialized by this flag and rejected before the value is exposed.
            unsafe {
                if *self.state.get() == FREE {
                    *self.state.get() = BORROWED;
                    true
                } else {
                    false
                }
            }
        };
        if acquired {
            Ok(BorrowGuard { flag: self })
        } else {
            Err(BorrowError)
        }
    }

    #[inline(always)]
    fn release(&self) {
        #[cfg(target_has_atomic = "8")]
        self.state.store(FREE, Ordering::Release);
        #[cfg(not(target_has_atomic = "8"))]
        {
            // SAFETY: Paired with the successful single-hart acquisition above.
            unsafe { *self.state.get() = FREE };
        }
    }
}

// SAFETY: Atomic targets synchronize the flag. Non-atomic targets are the
// single-hart RV32IM guest, where the flag also rejects reentrant access.
unsafe impl Sync for BorrowFlag {}

struct BorrowGuard<'a> {
    flag: &'a BorrowFlag,
}

impl Drop for BorrowGuard<'_> {
    fn drop(&mut self) {
        self.flag.release();
    }
}

/// Interior-mutable state with a non-escaping, runtime-checked borrow.
///
/// On the RV32IM guest the machine invariant is one hart. On host targets the
/// borrow flag uses an atomic operation, so tests cannot create concurrent Rust
/// references. Both shared and mutable operations are exclusive by design;
/// nested access is reported as [`BorrowError`].
#[repr(C)]
pub struct SingleHartCell<T> {
    borrow: BorrowFlag,
    value: UnsafeCell<T>,
}

impl<T> SingleHartCell<T> {
    /// Creates initialized single-hart storage.
    pub const fn new(value: T) -> Self {
        Self {
            borrow: BorrowFlag::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Runs `f` with an exclusive shared borrow that cannot escape the call.
    #[inline(always)]
    pub fn try_with<R>(&self, f: impl FnOnce(&T) -> R) -> Result<R, BorrowError> {
        let _guard = self.borrow.try_acquire()?;
        // SAFETY: The guard excludes every other shared or mutable access.
        Ok(f(unsafe { &*self.value.get() }))
    }

    /// Runs `f` with an exclusive mutable borrow that cannot escape the call.
    #[inline(always)]
    pub fn try_with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> Result<R, BorrowError> {
        let _guard = self.borrow.try_acquire()?;
        // SAFETY: The guard excludes every other shared or mutable access.
        Ok(f(unsafe { &mut *self.value.get() }))
    }

    /// Runs a non-reentrant shared access, aborting through the guest panic path
    /// if an invariant violation attempts a nested borrow.
    #[inline(always)]
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        self.try_with(f)
            .unwrap_or_else(|_| panic!("reentrant SingleHartCell borrow"))
    }

    /// Runs a non-reentrant mutable access, aborting through the guest panic
    /// path if an invariant violation attempts a nested borrow.
    #[inline(always)]
    pub fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.try_with_mut(f)
            .unwrap_or_else(|_| panic!("reentrant SingleHartCell borrow"))
    }
}

impl<T: Copy> SingleHartCell<T> {
    /// Copies the current value without exposing a reference.
    #[inline(always)]
    pub fn get(&self) -> T {
        self.with(|value| *value)
    }

    /// Replaces the current value without exposing a reference.
    #[inline(always)]
    pub fn set(&self, value: T) {
        self.with_mut(|slot| *slot = value);
    }
}

// SAFETY: Access to `T` is possible only while the borrow guard is held. `T`
// must be movable between execution contexts just like the value behind a Mutex.
unsafe impl<T: Send> Sync for SingleHartCell<T> {}

/// Fixed-size single-hart storage that exposes elements only by value.
///
/// Unlike [`SingleHartCell`], this type never lends a reference to its backing
/// array. That makes indexed `Copy` reads and writes reentrancy-safe without a
/// per-access borrow flag on the RV32 guest. Host tests retain the flag so
/// concurrent test threads cannot race the backing storage.
pub struct LocalArray<T: Copy, const N: usize> {
    #[cfg(not(target_arch = "riscv32"))]
    borrow: BorrowFlag,
    value: UnsafeCell<[T; N]>,
}

impl<T: Copy, const N: usize> LocalArray<T, N> {
    /// Creates initialized indexed storage.
    pub const fn new(value: [T; N]) -> Self {
        Self {
            #[cfg(not(target_arch = "riscv32"))]
            borrow: BorrowFlag::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Copies one element without exposing a reference to static storage.
    #[inline(always)]
    pub fn get(&self, index: usize) -> T {
        assert!(index < N, "LocalArray index out of bounds");
        #[cfg(not(target_arch = "riscv32"))]
        let _guard = self
            .borrow
            .try_acquire()
            .unwrap_or_else(|_| panic!("reentrant LocalArray access"));
        // SAFETY: The bounds check selects an initialized element. No reference
        // escapes. RV32 has one hart; host access is serialized by the guard.
        unsafe { core::ptr::read_volatile(self.value.get().cast::<T>().add(index)) }
    }

    /// Replaces one element without exposing a reference to static storage.
    #[inline(always)]
    pub fn set(&self, index: usize, value: T) {
        assert!(index < N, "LocalArray index out of bounds");
        #[cfg(not(target_arch = "riscv32"))]
        let _guard = self
            .borrow
            .try_acquire()
            .unwrap_or_else(|_| panic!("reentrant LocalArray access"));
        // SAFETY: Same initialized, exclusive element contract as `get`.
        unsafe { core::ptr::write_volatile(self.value.get().cast::<T>().add(index), value) };
    }
}

// SAFETY: RV32 is a one-hart guest and the API exposes no references. Host
// targets serialize accesses with BorrowFlag. Copy values cannot retain a
// borrow of the backing array.
unsafe impl<T: Copy + Send, const N: usize> Sync for LocalArray<T, N> {}

/// Address-stable storage for buffers shared synchronously with assembly or
/// the VM. Access remains borrow checked and references cannot escape a closure.
#[repr(transparent)]
pub struct PinnedBuffer<T>(SingleHartCell<T>);

impl<T> PinnedBuffer<T> {
    /// Creates initialized pinned storage.
    pub const fn new(value: T) -> Self {
        Self(SingleHartCell::new(value))
    }

    /// Returns the stable guest address of the contained value without creating
    /// a Rust reference to its bytes.
    #[inline(always)]
    pub fn address(&self) -> usize {
        self.0.value.get().addr()
    }

    /// Runs a checked shared borrow.
    #[inline(always)]
    pub fn with<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        self.0.with(f)
    }

    /// Runs a checked mutable borrow.
    #[inline(always)]
    pub fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        self.0.with_mut(f)
    }

    /// Holds an exclusive borrow while `f` passes the stable address to a
    /// synchronous machine boundary. No Rust reference to `T` is live in `f`.
    #[inline(always)]
    pub fn with_address<R>(&self, f: impl FnOnce(usize) -> R) -> R {
        let _guard = self
            .0
            .borrow
            .try_acquire()
            .unwrap_or_else(|_| panic!("reentrant PinnedBuffer borrow"));
        f(self.0.value.get().addr())
    }
}

// SAFETY: `PinnedBuffer` exposes the same guarded access as SingleHartCell and
// never moves the contained value after static initialization.
unsafe impl<T: Send> Sync for PinnedBuffer<T> {}

/// Address-stable storage whose layout is exactly `T` and whose contents are
/// accessed only through the guest-memory byte/word primitives.
///
/// Unlike [`PinnedBuffer`], this type intentionally creates no Rust reference
/// after initialization. It is suitable for fixed linker reservations whose
/// frozen size cannot include a borrow flag and which are shared synchronously
/// with assembly or the VM.
#[repr(transparent)]
pub struct PinnedStorage<T: Copy>(UnsafeCell<MaybeUninit<T>>);

impl<T: Copy> PinnedStorage<T> {
    /// Creates initialized, address-only storage.
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(MaybeUninit::new(value)))
    }

    /// Returns the stable address without borrowing the contained value.
    #[inline(always)]
    pub fn address(&self) -> usize {
        self.0.get().addr()
    }
}

// SAFETY: The type exposes no references to `T`. The backing bytes live in
// MaybeUninit, so a synchronous Host write cannot create an invalid Rust
// value. Reads and writes are issued by the single-hart guest through
// gkOSTD's volatile guest-memory primitives.
unsafe impl<T: Copy + Send> Sync for PinnedStorage<T> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialized_prefix_exposes_only_written_borrowed_values() {
        let bytes = [7u8, 8, 9];
        let mut prefix = InitializedPrefix::<&[u8], 2>::new();
        assert!(prefix.as_slice().is_empty());
        prefix.push(&bytes[..1]);
        assert_eq!(prefix.as_slice(), [&bytes[..1]]);
        prefix.push(&bytes[1..]);
        assert_eq!(prefix.as_slice(), [&bytes[..1], &bytes[1..]]);
        assert!(InitializedPrefix::<u32, 0>::new().as_slice().is_empty());
    }

    #[test]
    #[should_panic(expected = "initialized prefix capacity exceeded")]
    fn initialized_prefix_rejects_overflow() {
        let mut prefix = InitializedPrefix::<u32, 1>::new();
        prefix.push(1);
        prefix.push(2);
    }

    #[test]
    fn single_hart_cell_mutates_without_escaping_a_reference() {
        let cell = SingleHartCell::new([1u32, 2, 3]);
        cell.with_mut(|values| values[1] = 9);
        assert_eq!(cell.with(|values| *values), [1, 9, 3]);
    }

    #[test]
    fn nested_access_is_rejected_while_the_outer_guard_is_live() {
        let cell = SingleHartCell::new(7u32);
        cell.with(|value| {
            assert_eq!(*value, 7);
            assert_eq!(cell.try_with(|nested| *nested), Err(BorrowError));
            assert_eq!(cell.try_with_mut(|nested| *nested = 8), Err(BorrowError));
        });
        assert_eq!(cell.get(), 7);
    }

    #[test]
    fn pinned_buffer_address_is_stable_across_checked_borrows() {
        let buffer = PinnedBuffer::new([0u8; 16]);
        let address = buffer.address();
        buffer.with_mut(|bytes| bytes[3] = 0x5a);
        assert_eq!(buffer.address(), address);
        assert_eq!(buffer.with(|bytes| bytes[3]), 0x5a);
        assert_eq!(buffer.with_address(|current| current), address);
    }

    #[test]
    fn local_array_copies_elements_without_exposing_storage() {
        let values = LocalArray::new([1u32, 2, 3]);
        assert_eq!(values.get(1), 2);
        values.set(1, 9);
        assert_eq!(values.get(1), 9);
    }

    #[test]
    fn pinned_storage_exposes_only_its_stable_address() {
        let storage = PinnedStorage::new([0u32; 4]);
        let address = storage.address();
        assert_eq!(storage.address(), address);
        assert_eq!(address % align_of::<u32>(), 0);
    }
}
