//! Native execution over authenticated snapshots. Mutations are an ordered plan;
//! this backend never owns a ledger or calls back into the guest.
use crate::{AUTHORITY, Access, Error, INVALID, Object, Objects, Registration, Result};
use txplane_abi::suite::stable_v1::coin::{
    basic::Uid,
    bridge::{self, Input, Material, PlanBuilder},
    transaction_uid,
};
struct Native<'a, 'b> {
    input: &'a Input<'b>,
    plan: &'a mut PlanBuilder,
    allocated: u32,
}
fn access(access: Access) -> u32 {
    match access {
        Access::Read => 1,
        Access::Write => 2,
        Access::Consume => 3,
    }
}
impl Native<'_, '_> {
    fn material(&self, uid: Uid, mode: Access) -> Result<(u32, Material)> {
        for i in 0..bridge::MAX_MATERIALS {
            if let Some(m) = self.input.material(i) {
                if m.uid == uid && m.access == access(mode) {
                    if m.error != 0 {
                        return Err(Error(m.error));
                    }
                    return Ok((i as u32, m));
                }
            }
        }
        Err(AUTHORITY)
    }
    fn push(&mut self, tag: u32, target: u32, offset: u32, data: &[u8]) -> Result<()> {
        if self.plan.push(tag, target, offset, data) {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}
impl Objects for Native<'_, '_> {
    type Handle = u32;
    fn sender(&self) -> Result<[u8; 32]> {
        let c = self.input.context;
        if c.sender_error != 0 {
            Err(Error(c.sender_error))
        } else {
            Ok(c.sender)
        }
    }
    fn registration(&mut self) -> Result<Option<Registration>> {
        let c = self.input.context;
        if c.registration_error != 0 {
            return Err(Error(c.registration_error));
        }
        Ok(c.registered.then_some(Registration {
            treasury: c.treasury,
            metadata: c.metadata,
        }))
    }
    fn resolve(&mut self, uid: Uid, mode: Access) -> Result<Object<u32>> {
        let (handle, m) = self.material(uid, mode)?;
        Ok(Object {
            handle,
            object_type: m.object_type,
            logical_length: m.logical_length,
            record: m.record,
        })
    }
    fn bind(&mut self, uid: Uid, kind: u32) -> Result<[u8; 24]> {
        let (index, m) = self.material(uid, Access::Read)?;
        if m.object_type != kind {
            return Err(AUTHORITY);
        }
        self.push(bridge::BIND, index, 0, &kind.to_le_bytes())?;
        // Real Grant projection is produced by Kernel when applying BIND.
        Ok([0; 24])
    }
    fn fresh_uid(&mut self) -> Result<Uid> {
        let ordinal = self
            .input
            .context
            .ids_created
            .checked_add(u64::from(self.allocated) + 1)
            .filter(|n| *n <= 64)
            .ok_or(AUTHORITY)?;
        if self.allocated >= 3 {
            return Err(INVALID);
        }
        let uid = transaction_uid(self.input.context.identity, ordinal);
        self.push(bridge::FRESH, self.allocated, 0, &uid)?;
        self.allocated += 1;
        Ok(uid)
    }
    fn create(&mut self, kind: u32, uid: Uid, body: &[u8]) -> Result<()> {
        let mut data = [0; 32 + txplane_abi::suite::stable_v1::coin::MAX_METADATA_BYTES];
        if body.len() > data.len() - 32 {
            return Err(INVALID);
        }
        data[..32].copy_from_slice(&uid);
        data[32..32 + body.len()].copy_from_slice(body);
        self.push(bridge::CREATE, kind, 0, &data[..32 + body.len()])
    }
    fn write(&mut self, object: u32, offset: u32, bytes: &[u8]) -> Result<()> {
        self.push(bridge::WRITE, object, offset, bytes)
    }
    fn delete(&mut self, object: u32) -> Result<()> {
        self.push(bridge::DELETE, object, 0, &[])
    }
    fn transfer(&mut self, object: u32, recipient: [u8; 32]) -> Result<()> {
        self.push(bridge::TRANSFER, object, 0, &recipient)
    }
}
/// Transport/framing failure is None; business failure is encoded in the plan.
/// No mutation is returned on business failure, even after provisional actions.
pub fn execute(packet: &[u8], out: &mut [u8]) -> Option<usize> {
    let input = Input::decode(packet)?;
    let mut plan = PlanBuilder::default();
    let result = crate::execute(
        &mut Native {
            input: &input,
            plan: &mut plan,
            allocated: 0,
        },
        input.request,
        input.capacity as usize,
    );
    let length = match result {
        Ok(result) => plan.finish(0, result.as_bytes())?,
        Err(error) => plan.finish(error.0, &[])?,
    };
    out.get_mut(..length)?
        .copy_from_slice(&plan.bytes[..length]);
    Some(length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use txplane_abi::suite::stable_v1::coin::{
        TX_COIN_TYPE,
        basic::Request,
        bridge::{Context, Plan},
    };
    #[test]
    fn native_split_has_independent_plan_and_failure_oracle() {
        let uid = [7; 32];
        let mut material = Material::EMPTY;
        material.uid = uid;
        material.access = 2;
        material.object_type = TX_COIN_TYPE;
        material.logical_length = 40;
        material.record[..32].copy_from_slice(&uid);
        material.record[32..].copy_from_slice(&100u64.to_le_bytes());
        let context = Context {
            sender: [0; 32],
            sender_error: 0,
            registration_error: 0,
            registered: false,
            treasury: [0; 32],
            metadata: [0; 32],
            identity: 2,
            ids_created: 0,
        };
        for (amount, capacity, error) in [(30, 80, 0), (101, 80, AUTHORITY.0), (30, 79, INVALID.0)]
        {
            let mut input = [0; bridge::MAX_PACKET];
            let n = bridge::encode_input(
                &mut input,
                context,
                Request::Split { coin: uid, amount },
                capacity,
                &[material],
            )
            .unwrap();
            let frozen = input;
            let mut out = [0; bridge::MAX_PACKET];
            let size = execute(&input[..n], &mut out).unwrap();
            assert_eq!(input, frozen);
            let plan = Plan::decode(&out[..size]).unwrap();
            assert_eq!(plan.error, error);
            if error != 0 {
                assert!(plan.output.is_empty());
                assert_eq!(plan.actions().count(), 0);
                continue;
            }
            assert_eq!(&plan.output[..32], &transaction_uid(2, 1));
            assert_eq!(&plan.output[32..40], &30u64.to_le_bytes());
            assert_eq!(&plan.output[72..80], &70u64.to_le_bytes());
            let mut actions = plan.actions();
            assert_eq!(actions.next().unwrap().tag, bridge::FRESH);
            let create = actions.next().unwrap();
            assert_eq!(create.tag, bridge::CREATE);
            assert_eq!(create.target, TX_COIN_TYPE);
            assert_eq!(&create.data[32..], &30u64.to_le_bytes());
            let write = actions.next().unwrap();
            assert_eq!(write.tag, bridge::WRITE);
            assert_eq!(write.target, 0);
            assert_eq!(write.offset, 32);
            assert_eq!(write.data, &70u64.to_le_bytes());
            assert!(actions.next().is_none());
        }
    }
}
