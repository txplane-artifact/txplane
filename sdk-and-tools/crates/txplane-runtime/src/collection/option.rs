use crate::bcs;
use crate::vector;
use crate::vector::VectorExt;
// use crate::panic;

#[derive(PartialEq, Eq, Clone)]
pub struct Option<T> {
    pub vec: vector::Vec<T>,
}

pub const EOPTION_IS_SET: u64 = 0x40000;
pub const EOPTION_NOT_SET: u64 = 0x40001;

// constructors
pub fn none<T>() -> Option<T> {
    Option {
        vec: vector::Vec::new(),
    }
}

pub fn some<T>(e: T) -> Option<T> {
    Option {
        vec: vector::singleton(e),
    }
}

// Default implementation
impl<T> Default for Option<T> {
    fn default() -> Self {
        none()
    }
}

impl<T: bcs::BcsSerializable + bcs::BcsDeserializable> Option<T> {
    // predicates
    #[crate::entry_method]
    pub fn is_none(&self) -> bool {
        self.vec.is_empty()
    }
}

impl<T> Option<T> {
    pub fn is_some(&self) -> bool {
        !self.vec.is_empty()
    }

    pub fn contains(&self, e_ref: &T) -> bool
    where
        T: PartialEq,
    {
        self.vec.contains(e_ref)
        // crate::vector::contains(&t.vec, e_ref)
    }

    // borrows (immutable)
    pub fn borrow(&self) -> &T {
        if self.vec.is_empty() {
            //panic!("Option::borrow - not set (code {})", EOPTION_NOT_SET);
            panic!("Option::borrow - not set in borrow");
        }
        // safe because we asserted not empty
        &self.vec[0]
    }

    //pub fn borrow_with_default<T>(t: &Option<T>, default_ref: &T) -> &T {
    pub fn borrow_with_default<'a>(&'a self, default_ref: &'a T) -> &'a T {
        if self.vec.is_empty() {
            default_ref
        } else {
            &self.vec[0]
        }
    }

    // get by value with default: require T: Clone (or Copy).
    pub fn get_with_default(&self, default: T) -> T
    where
        T: Copy,
    {
        if self.vec.is_empty() {
            default
        } else {
            self.vec[0]
        }
    }

    pub fn fill(&mut self, e: T) {
        if self.vec.is_empty() {
            self.vec.push_back(e)
        } else {
            //panic!("Option::fill - already set (code {})", EOPTION_IS_SET);
            panic!("Option::fill - already set in fill");
        }
    }

    // extract - pop the inner value, panic if none
    pub fn extract(&mut self) -> T {
        if self.vec.is_empty() {
            //panic!("Option::extract - not set (code {})", EOPTION_NOT_SET);
            panic!("Option::extract - not set in extract");
        }
        self.vec.pop_back()
    }

    // mutable borrow
    pub fn borrow_mut(&mut self) -> &mut T {
        if self.vec.is_empty() {
            //panic!("Option::borrow_mut - not set (code {})", EOPTION_NOT_SET);
            panic!("Option::borrow_mut - not set in borrow_mut");
        }
        &mut self.vec[0]
    }

    // swap: replace existing value with e, return old value. panic if none.
    pub fn swap(&mut self, e: T) -> T {
        if self.vec.is_empty() {
            //panic!("Option::swap - not set (code {})", EOPTION_NOT_SET);
            panic!("Option::swap - not set in swap ");
        }
        let old = self.vec.pop_back();
        self.vec.push_back(e);
        old
    }

    // swap_or_fill: if none -> fill and return none(); else swap and return some(old)
    pub fn swap_or_fill(&mut self, e: T) -> Option<T> {
        if self.vec.is_empty() {
            // none case
            self.vec.push_back(e);
            none()
        } else {
            let old = self.vec.pop_back();
            self.vec.push_back(e);
            some(old)
        }
    }

    // destroy_with_default: consume Option, return inner value if present, else default
    // require T: Clone? no, we own the Option so we can consume/return T directly.
    pub fn destroy_with_default(self, default: T) -> T {
        let Option { mut vec } = self;
        if vec.is_empty() {
            default
        } else {
            vec.pop_back()
        }
    }

    // destroy_some: consume Option and return inner value, panic if none
    pub fn destroy_some(self) -> T {
        let Option { mut vec } = self;
        if vec.is_empty() {
            //panic!("Option::destroy_some - not set (code {})", EOPTION_NOT_SET);
            panic!("Option::destroy_some - not set in destroy_some ");
        }
        let elem = vec.pop_back();
        // ensure vector is empty and destroyed
        vec.destroy_empty();
        elem
    }

    // destroy_none: consume Option and assert it's none
    pub fn destroy_none(self) {
        let Option { vec } = self;
        if !vec.is_empty() {
            //panic!("Option::destroy_none - is set (code {})", EOPTION_IS_SET);
            panic!("Option::destroy_none - not set in destroy_none");
        }
        vec.destroy_empty();
    }

    // to_vec: consume Option and return inner vector
    pub fn to_vec(self) -> vector::Vec<T> {
        let Option { vec } = self;
        vec
    }

    pub fn destroy_with<R, F>(self, f: F) -> Option<R>
    where
        F: FnOnce(T) -> R,
    {
        if self.is_some() {
            let v = self.destroy_some();
            some(f(v))
        } else {
            self.destroy_none();
            none()
        }
    }

    pub fn do_<R, F>(self, f: F)
    where
        F: FnOnce(T) -> R,
    {
        if self.is_some() {
            let v = self.destroy_some();
            let _ = f(v);
        } else {
            self.destroy_none();
        }
    }

    pub fn do_ref<R, F>(&self, f: F)
    where
        F: FnOnce(&T) -> R,
    {
        if self.is_some() {
            f(self.borrow());
        }
    }

    pub fn do_mut<R, F>(&mut self, mut f: F)
    where
        F: FnMut(&mut T) -> R,
    {
        if self.is_some() {
            f(self.borrow_mut());
        }
    }

    pub fn or_(self, default: Option<T>) -> Option<T> {
        if self.is_some() {
            self
        } else {
            self.destroy_none();
            default
        }
    }

    pub fn and_then<U, F>(self, f: F) -> Option<U>
    where
        F: FnOnce(T) -> Option<U>,
    {
        if self.is_some() {
            let v = self.destroy_some();
            f(v)
        } else {
            self.destroy_none();
            none()
        }
    }

    pub fn and_ref<U, F>(&self, f: F) -> Option<U>
    where
        F: FnOnce(&T) -> Option<U>,
    {
        if self.is_some() {
            f(self.borrow())
        } else {
            none()
        }
    }

    pub fn map<U, F>(self, f: F) -> Option<U>
    where
        F: FnOnce(T) -> U,
    {
        if self.is_some() {
            let v = self.destroy_some();
            some(f(v))
        } else {
            self.destroy_none();
            none()
        }
    }

    pub fn map_ref<U, F>(&self, f: F) -> Option<U>
    where
        F: FnOnce(&T) -> U,
    {
        if self.is_some() {
            some(f(self.borrow()))
        } else {
            none()
        }
    }

    pub fn filter_<F>(self, predicate: F) -> Option<T>
    where
        F: FnOnce(&T) -> bool,
    {
        if self.is_some() && predicate(self.borrow()) {
            self
        } else if self.is_some() {
            self.destroy_some();
            none()
        } else {
            self.destroy_none();
            none()
        }
    }

    pub fn is_some_and<F>(&self, f: F) -> bool
    where
        F: FnOnce(&T) -> bool,
    {
        self.is_some() && f(self.borrow())
    }

    pub fn destroy_or(self, default: T) -> T {
        if self.is_some() {
            self.destroy_some()
        } else {
            self.destroy_none();
            default
        }
    }

    /// Serialize an Option value to BCS format
    pub fn serialize_option<F>(&self, serialize_item: F) -> vector::Vec<u8>
    where
        F: Fn(&T) -> vector::Vec<u8>,
    {
        let mut result = vector::Vec::new();

        if self.vec.is_empty() {
            // None
            result.push(0);
        } else {
            // Some
            result.push(1);
            if let Some(item) = self.vec.first() {
                result.extend_from_slice(&serialize_item(item));
            }
        }

        result
    }
}

/// Deserialize an Option from BCS format
pub fn deserialize_option<T>(bytes: &[u8]) -> bcs::BcsResult<Option<T>>
where
    T: bcs::BcsDeserializable,
{
    <Option<T> as bcs::BcsDeserializable>::from_bcs_bytes(bytes)
}

impl<T> bcs::BcsSerializable for Option<T>
where
    T: bcs::BcsSerializable,
{
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        match self.vec.first() {
            None => writer.write(&[0]),
            Some(value) => {
                writer.write(&[1])?;
                value.write_bcs(writer)
            }
        }
    }
}

impl<T> bcs::BcsDeserializable for Option<T>
where
    T: bcs::BcsDeserializable,
{
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        match reader.take(1)?[0] {
            0 => Ok(none()),
            1 => Ok(some(T::read_bcs(reader)?)),
            _ => Err(bcs::BcsError::InvalidOption),
        }
    }
}
