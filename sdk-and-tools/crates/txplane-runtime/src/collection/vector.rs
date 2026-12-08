extern crate alloc;
// use crate::bcs;
pub use alloc::vec::Vec;
use core::cmp;
// use crate::panic;

pub trait VectorExt<T> {
    // Basic operations
    fn empty() -> Self;
    fn length(&self) -> usize;
    fn borrow(&self, i: usize) -> &T;
    fn borrow_mut(&mut self, i: usize) -> &mut T;
    fn push_back(&mut self, elem: T);
    fn pop_back(&mut self) -> T;
    fn destroy_empty(self);
    fn from_bytes(slice: &[T]) -> Self
    where
        T: Clone;

    fn skip(&self, n: usize) -> Vec<T>
    where
        T: Clone;
    fn take(&self, n: usize) -> Vec<T>
    where
        T: Clone;
    fn partition<F>(self, f: F) -> (Vec<T>, Vec<T>)
    where
        F: FnMut(&T) -> bool;

    fn sort(&mut self)
    where
        T: Ord;
}

impl<T> VectorExt<T> for Vec<T> {
    fn empty() -> Self {
        Vec::new()
    }

    fn length(&self) -> usize {
        self.len()
    }

    fn borrow(&self, i: usize) -> &T {
        self.get(i).expect("vector::borrow - out of index")
    }

    fn borrow_mut(&mut self, i: usize) -> &mut T {
        self.get_mut(i).expect("vector::borrow_mut - out of index")
    }

    fn push_back(&mut self, elem: T) {
        self.push(elem);
    }

    fn pop_back(&mut self) -> T {
        self.pop().expect("vector::pop_back - empty vector")
    }

    fn destroy_empty(mut self) {
        self.clear();
    }

    fn from_bytes(slice: &[T]) -> Self
    where
        T: Clone,
    {
        slice.to_vec()
    }

    fn skip(&self, n: usize) -> Vec<T>
    where
        T: Clone,
    {
        if n > self.len() {
            panic!("vector::skip - out of index");
        }

        self.iter().skip(n).cloned().collect()
    }

    fn take(&self, n: usize) -> Vec<T>
    where
        T: Clone,
    {
        if n > self.len() {
            panic!("vector::take - out of index");
        }

        self.iter().take(n).cloned().collect()
    }

    fn partition<F>(mut self, mut f: F) -> (Vec<T>, Vec<T>)
    where
        F: FnMut(&T) -> bool,
    {
        let mut v_true = Vec::new();
        let mut v_false = Vec::new();

        while let Some(e) = self.pop() {
            if f(&e) {
                v_true.push(e);
            } else {
                v_false.push(e);
            }
        }

        reverse(&mut v_true);
        reverse(&mut v_false);
        (v_true, v_false)
    }

    fn sort(&mut self)
    where
        T: Ord,
    {
        if self.len() <= 1 {
            return;
        }

        for i in 0..self.len() {
            for j in 0..self.len() - i - 1 {
                if self[j].cmp(&self[j + 1]) == cmp::Ordering::Greater {
                    self.swap(j, j + 1);
                }
            }
        }
    }
}

pub fn reverse<T>(v: &mut [T]) {
    let len = v.len();
    for i in 0..len / 2 {
        v.swap(i, len - i - 1);
    }
}

pub fn singleton<T>(e: T) -> Vec<T> {
    Vec::from([e])
    // let mut v = Vec::new();
    // v.push(e);
    // v
}

pub fn index_of<T: PartialEq>(v: &Vec<T>, e: &T) -> (bool, u64) {
    // Prefer an explicit loop over `Iterator::find` (style / readability).
    // Note: using `.find()` here would still be fine for Move ABI layering —
    // that path stays in Rust `core::option`, not `0x1::option`.
    for i in 0..v.length() {
        if v.borrow(i) == e {
            return (true, i as u64);
        }
    }
    (false, 0)
}

pub fn map<T, U, F: FnMut(T) -> U>(mut v: Vec<T>, mut f: F) -> Vec<U> {
    let mut r = Vec::new();
    while v.length() > 0 {
        let e = v.pop_back();
        r.push_back(f(e));
    }
    r.reverse();
    r
}

pub fn map_ref<T, U, F: FnMut(&T) -> U>(v: &Vec<T>, mut f: F) -> Vec<U> {
    let mut r = Vec::new();
    for i in 0..v.length() {
        r.push_back(f(v.borrow(i)));
    }
    r
}

pub fn filter<T, F: FnMut(&T) -> bool>(mut v: Vec<T>, mut f: F) -> Vec<T> {
    let mut r = Vec::new();
    while v.length() > 0 {
        let e = v.pop_back();
        if f(&e) {
            r.push_back(e);
        }
    }
    r.reverse();
    r
}

pub fn fold<T, Acc, F: FnMut(Acc, T) -> Acc>(mut v: Vec<T>, init: Acc, mut f: F) -> Acc {
    let mut acc = init;
    while v.length() > 0 {
        let e = v.pop_back();
        acc = f(acc, e);
    }
    acc
}

pub fn any<T, F: FnMut(&T) -> bool>(v: &Vec<T>, mut f: F) -> bool {
    for i in 0..v.length() {
        if f(v.borrow(i)) {
            return true;
        }
    }
    false
}

pub fn all<T, F: FnMut(&T) -> bool>(v: &Vec<T>, mut f: F) -> bool {
    for i in 0..v.length() {
        if !f(v.borrow(i)) {
            return false;
        }
    }
    true
}

pub fn find_index<T, F: FnMut(&T) -> bool>(v: &Vec<T>, mut f: F) -> (bool, u64) {
    // Prefer an explicit loop over `Iterator::find` (style / readability).
    // Note: using `.find()` here would still be fine for Move ABI layering —
    // that path stays in Rust `core::option`, not `0x1::option`.
    for i in 0..v.length() {
        if f(v.borrow(i)) {
            return (true, i as u64);
        }
    }
    (false, 0)
}

pub fn find_indices<T, F: FnMut(&T) -> bool>(v: &Vec<T>, mut f: F) -> Vec<usize> {
    let mut indices = Vec::new();
    for i in 0..v.length() {
        if f(v.borrow(i)) {
            indices.push_back(i);
        }
    }
    indices
}

pub fn count<T, F: FnMut(&T) -> bool>(v: &Vec<T>, mut f: F) -> usize {
    let mut cnt = 0;
    for i in 0..v.length() {
        if f(v.borrow(i)) {
            cnt += 1;
        }
    }
    cnt
}

pub fn flatten<T>(mut vv: Vec<Vec<T>>) -> Vec<T> {
    let mut out = Vec::new();
    while vv.length() > 0 {
        let mut inner = vv.pop_back();
        while inner.length() > 0 {
            out.push_back(inner.pop_back());
        }
    }
    reverse(&mut out);
    out
}

pub fn zip_map<A, B, C, F>(v1: Vec<A>, v2: Vec<B>, mut f: F) -> Vec<C>
where
    F: FnMut(A, B) -> C,
{
    let mut out = Vec::new();
    let mut v1 = v1;
    let mut v2 = v2;
    while v1.length() > 0 && v2.length() > 0 {
        let a = v1.pop_back();
        let b = v2.pop_back();
        out.push_back(f(a, b));
    }
    reverse(&mut out);
    out
}

pub fn zip_for_each<A, B, F>(v1: &Vec<A>, v2: &Vec<B>, mut f: F)
where
    F: FnMut(&A, &B),
{
    let len = cmp::min(v1.length(), v2.length());
    for i in 0..len {
        f(v1.borrow(i), v2.borrow(i));
    }
}

pub fn zip_fold<A, B, Acc, F>(v1: Vec<A>, v2: Vec<B>, init: Acc, mut f: F) -> Acc
where
    F: FnMut(Acc, A, B) -> Acc,
{
    let mut acc = init;
    let mut v1 = v1;
    let mut v2 = v2;
    while v1.length() > 0 && v2.length() > 0 {
        let a = v1.pop_back();
        let b = v2.pop_back();
        acc = f(acc, a, b);
    }
    acc
}
