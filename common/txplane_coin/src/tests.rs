extern crate std;
use super::*;
use std::{collections::BTreeMap, vec::Vec};

#[derive(Clone)]
struct Stored {
    kind: u32,
    body: Vec<u8>,
    writable: bool,
    owned: bool,
}
#[derive(Clone, Default)]
struct Memory {
    sender: [u8; 32],
    next: u64,
    objects: BTreeMap<Uid, Stored>,
    moved: BTreeMap<Uid, [u8; 32]>,
    fail_write: bool,
}
impl Memory {
    fn run(&mut self, request: Request<'_>) -> Result<Output> {
        // Model the enclosing transaction's publish-on-success boundary.
        let mut candidate = self.clone();
        let out = execute(&mut candidate, request, request.service().result_bytes())?;
        *self = candidate;
        Ok(out)
    }
    fn amount(&self, uid: Uid) -> u64 {
        u64::from_le_bytes(self.objects[&uid].body[..8].try_into().unwrap())
    }
}
impl Objects for Memory {
    type Handle = Uid;
    fn sender(&self) -> Result<[u8; 32]> {
        Ok(self.sender)
    }
    fn registration(&mut self) -> Result<Option<Registration>> {
        let mut matches = self
            .objects
            .values()
            .filter(|o| o.kind == CURRENCY_REGISTRY_TYPE);
        let Some(reg) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() || reg.body.len() != 130 {
            return Err(INVALID);
        }
        Ok(Some(Registration {
            treasury: reg.body[..32].try_into().unwrap(),
            metadata: reg.body[32..64].try_into().unwrap(),
        }))
    }
    fn resolve(&mut self, uid: Uid, access: Access) -> Result<Object<Uid>> {
        let o = self.objects.get(&uid).ok_or(AUTHORITY)?;
        if self.moved.contains_key(&uid)
            || (access != Access::Read && !o.writable)
            || (access == Access::Consume && !o.owned)
        {
            return Err(AUTHORITY);
        }
        let mut record = [0; 40];
        record[..32].copy_from_slice(&uid);
        let n = o.body.len().min(8);
        record[32..32 + n].copy_from_slice(&o.body[..n]);
        Ok(Object {
            handle: uid,
            object_type: o.kind,
            logical_length: (32 + o.body.len()) as u32,
            record,
        })
    }
    fn bind(&mut self, uid: Uid, kind: u32) -> Result<[u8; 24]> {
        if self.resolve(uid, Access::Read)?.object_type != kind {
            return Err(AUTHORITY);
        }
        Ok([0; 24])
    }
    fn fresh_uid(&mut self) -> Result<Uid> {
        self.next += 1;
        Ok(coin::transaction_uid(9, self.next))
    }
    fn create(&mut self, kind: u32, uid: Uid, body: &[u8]) -> Result<()> {
        if self.objects.contains_key(&uid) {
            return Err(AUTHORITY);
        }
        self.objects.insert(
            uid,
            Stored {
                kind,
                body: body.to_vec(),
                writable: true,
                owned: true,
            },
        );
        Ok(())
    }
    fn write(&mut self, uid: Uid, offset: u32, bytes: &[u8]) -> Result<()> {
        if self.fail_write {
            return Err(AUTHORITY);
        }
        let o = self.objects.get_mut(&uid).ok_or(AUTHORITY)?;
        if !o.writable || offset < 32 {
            return Err(AUTHORITY);
        }
        o.body
            .get_mut(offset as usize - 32..offset as usize - 32 + bytes.len())
            .ok_or(INVALID)?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn delete(&mut self, uid: Uid) -> Result<()> {
        self.resolve(uid, Access::Consume)?;
        self.objects.remove(&uid);
        Ok(())
    }
    fn transfer(&mut self, uid: Uid, recipient: [u8; 32]) -> Result<()> {
        self.resolve(uid, Access::Consume)?;
        self.moved.insert(uid, recipient);
        Ok(())
    }
}
fn uid(out: &Output) -> Uid {
    out.as_bytes()[..32].try_into().unwrap()
}
fn funded() -> (Memory, Uid, Uid) {
    let mut state = Memory::default();
    // Independent constant BCS for decimals + three empty strings + None URL.
    let cap = uid(&state
        .run(Request::Register {
            metadata: &[9, 0, 0, 0, 0],
        })
        .unwrap());
    let coin = uid(&state
        .run(Request::Mint {
            treasury: cap,
            amount: 100,
        })
        .unwrap());
    (state, cap, coin)
}

#[test]
fn full_lifecycle_covers_all_ten_services() {
    let (mut state, cap, source) = funded();
    assert_eq!(state.amount(cap), 100);
    assert_eq!(
        state
            .run(Request::Bind {
                uid: source,
                object_type: TX_COIN_TYPE
            })
            .unwrap()
            .as_bytes()
            .len(),
        24
    );
    assert_eq!(
        state
            .run(Request::Amount {
                uid: source,
                object_type: TX_COIN_TYPE
            })
            .unwrap()
            .as_bytes(),
        &100u64.to_le_bytes()
    );
    let split = state
        .run(Request::Split {
            coin: source,
            amount: 30,
        })
        .unwrap();
    let child = uid(&split);
    assert_eq!(
        (state.amount(source), state.amount(child), state.amount(cap)),
        (70, 30, 100)
    );
    state
        .run(Request::Join {
            target: source,
            source: child,
        })
        .unwrap();
    assert!(!state.objects.contains_key(&child));
    assert_eq!(state.amount(source), 100);
    let zero = uid(&state.run(Request::Zero).unwrap());
    state.run(Request::DestroyZero { coin: zero }).unwrap();
    assert!(!state.objects.contains_key(&zero));
    let to_burn = uid(&state
        .run(Request::Split {
            coin: source,
            amount: 20,
        })
        .unwrap());
    state
        .run(Request::Burn {
            treasury: cap,
            coin: to_burn,
        })
        .unwrap();
    assert_eq!((state.amount(cap), state.amount(source)), (80, 80));
    state
        .run(Request::Transfer {
            coin: source,
            recipient: [8; 32],
        })
        .unwrap();
    assert_eq!(state.moved[&source], [8; 32]);
    assert_eq!(
        state.run(Request::Split {
            coin: source,
            amount: 1
        }),
        Err(AUTHORITY)
    );
}

#[test]
fn insufficient_overflow_alias_and_nonzero_destroy_are_rejected() {
    let (mut state, cap, source) = funded();
    assert_eq!(
        state.run(Request::Split {
            coin: source,
            amount: 101
        }),
        Err(AUTHORITY)
    );
    assert_eq!(
        state.run(Request::Join {
            target: source,
            source
        }),
        Err(INVALID)
    );
    assert_eq!(
        state.run(Request::DestroyZero { coin: source }),
        Err(AUTHORITY)
    );
    assert_eq!(
        state.run(Request::Mint {
            treasury: cap,
            amount: u64::MAX
        }),
        Err(SUPPLY)
    );
    assert_eq!(state.amount(source), 100);
    let other = uid(&state.run(Request::Zero).unwrap());
    state
        .objects
        .get_mut(&other)
        .unwrap()
        .body
        .copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        state.run(Request::Join {
            target: other,
            source
        }),
        Err(SUPPLY)
    );
    assert!(state.objects.contains_key(&source));
}

#[test]
fn permissions_and_actual_types_are_not_sdk_evidence() {
    let (mut state, cap, source) = funded();
    assert_eq!(
        state.run(Request::Split {
            coin: cap,
            amount: 1
        }),
        Err(AUTHORITY)
    );
    assert_eq!(
        state.run(Request::Mint {
            treasury: source,
            amount: 1
        }),
        Err(AUTHORITY)
    );
    state.objects.get_mut(&source).unwrap().writable = false;
    assert!(
        state
            .run(Request::Amount {
                uid: source,
                object_type: TX_COIN_TYPE
            })
            .is_ok()
    );
    assert_eq!(
        state.run(Request::Split {
            coin: source,
            amount: 1
        }),
        Err(AUTHORITY)
    );
    state.objects.get_mut(&source).unwrap().writable = true;
    state.objects.get_mut(&source).unwrap().owned = false;
    assert_eq!(
        state.run(Request::Transfer {
            coin: source,
            recipient: [4; 32]
        }),
        Err(AUTHORITY)
    );
}

#[test]
fn registration_requires_system_and_is_unique() {
    let mut state = Memory {
        sender: [1; 32],
        ..Memory::default()
    };
    assert_eq!(
        state.run(Request::Register {
            metadata: &[9, 0, 0, 0, 0]
        }),
        Err(AUTHORITY)
    );
    assert!(state.objects.is_empty());
    state.sender = [0; 32];
    state
        .run(Request::Register {
            metadata: &[9, 0, 0, 0, 0],
        })
        .unwrap();
    assert_eq!(
        state.run(Request::Register {
            metadata: &[9, 0, 0, 0, 0]
        }),
        Err(REGISTERED)
    );
}

#[test]
fn capacity_precedes_mutation_and_failure_discards_transaction() {
    let (mut state, _, source) = funded();
    let before = state.next;
    assert_eq!(
        execute(
            &mut state,
            Request::Split {
                coin: source,
                amount: 30
            },
            79
        ),
        Err(INVALID)
    );
    assert_eq!(state.next, before);
    let count = state.objects.len();
    state.fail_write = true;
    assert_eq!(
        state.run(Request::Split {
            coin: source,
            amount: 30
        }),
        Err(AUTHORITY)
    );
    assert_eq!(state.objects.len(), count);
    assert_eq!(state.next, before);
    assert_eq!(state.amount(source), 100);
    state.fail_write = false;
    let child = uid(&state
        .run(Request::Split {
            coin: source,
            amount: 0,
        })
        .unwrap());
    assert_eq!(state.amount(child), 0);
    state
        .run(Request::Join {
            target: source,
            source: child,
        })
        .unwrap();
    let all = uid(&state
        .run(Request::Split {
            coin: source,
            amount: 100,
        })
        .unwrap());
    assert_eq!((state.amount(source), state.amount(all)), (0, 100));
}
