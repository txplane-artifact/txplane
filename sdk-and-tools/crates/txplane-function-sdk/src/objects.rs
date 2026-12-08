//! Typed v2 service ABI. Business semantics remain in txplane-coin.
use txplane_coin::{Access,Error,Object,Objects,Registration,Result,INVALID};
use txplane_abi::suite::stable_v1::{coin::basic::Uid,context::object_services as abi};
pub struct CoreObjects;
/// Resolve the current invocation's Grant through an explicitly admitted
/// BORROW_GRANT import. The returned descriptor grants no direct write access.
pub fn borrow_grant(import: u32, grant: u32, writable: bool) -> Result<abi::BorrowedObjectV1> {
    call(import, grant, if writable { 2 } else { 1 }, 0, 0)
}

/// Use the existing WRITE service for a handle from the active invocation.
pub fn write_handle(import: u32, handle: u32, offset: u32, bytes: &[u8]) -> Result<()> {
    call(import, handle, offset, bytes.as_ptr() as usize as u32, bytes.len() as u32)
}
#[inline(always)]
fn call<T:Copy>(import:u32,arg0:u32,arg1:u32,arg2:u32,arg3:u32)->Result<T>{
    let mut output=core::mem::MaybeUninit::<T>::uninit();
    let n=core::mem::size_of::<T>() as u32;
    #[cfg(target_arch="riscv32")]
    let pair={
        // SAFETY: the admitted v2 import and selected immutable Kernel bind
        // this exact gate. It checks the live invocation and all pointers.
        let gate:abi::TypedGateV2=unsafe{core::mem::transmute((txplane_abi::suite::stable_v1::layout::POOL_KERNEL_BASE+abi::TYPED_GATE_OFFSET) as usize)};
        gate(import,arg0,arg1,if n==0{0}else{output.as_mut_ptr() as u32},n,arg2,arg3)
    };
    #[cfg(not(target_arch="riscv32"))]
    let pair={let _=(import,arg0,arg1,arg2,arg3,&mut output,n);return Err(INVALID);#[allow(unreachable_code)] 0u64};
    if pair as u32!=0{return Err(Error(pair as u32));}
    if (pair>>32)!=n as u64{return Err(INVALID);}
    // SAFETY: successful v2 calls initialize every byte of the fixed result.
    // All T used below contain only integers/byte arrays, or are unit.
    Ok(unsafe{output.assume_init()})
}
impl Objects for CoreObjects{
    type Handle=u32;
    fn sender(&self)->Result<[u8;32]>{call(1,0,0,0,0)}
    fn registration(&mut self)->Result<Option<Registration>>{
        let value:abi::RegistrationResultV2=call(2,0,0,0,0)?;
        match value.present{0=>Ok(None),1=>Ok(Some(Registration{treasury:value.treasury,metadata:value.metadata})),_=>Err(INVALID)}
    }
    fn resolve(&mut self,uid:Uid,access:Access)->Result<Object<u32>>{
        let value:abi::ResolveResultV2=call(3,uid.as_ptr() as usize as u32,match access{Access::Read=>1,Access::Write=>2,Access::Consume=>3},0,0)?;
        Ok(Object{handle:value.handle,object_type:value.object_type,logical_length:value.logical_length,record:value.record})
    }
    fn bind(&mut self,uid:Uid,object_type:u32)->Result<[u8;24]>{
        call(4,uid.as_ptr() as usize as u32,object_type,0,0)
    }
    fn fresh_uid(&mut self)->Result<Uid>{call(5,0,0,0,0)}
    fn create(&mut self,object_type:u32,uid:Uid,body:&[u8])->Result<()>{
        call(6,object_type,uid.as_ptr() as usize as u32,body.as_ptr() as usize as u32,body.len() as u32)
    }
    fn write(&mut self,handle:u32,offset:u32,bytes:&[u8])->Result<()>{
        call(7,handle,offset,bytes.as_ptr() as usize as u32,bytes.len() as u32)
    }
    fn delete(&mut self,handle:u32)->Result<()>{call(8,handle,0,0,0)}
    fn transfer(&mut self,handle:u32,recipient:[u8;32])->Result<()>{call(9,handle,recipient.as_ptr() as usize as u32,0,0)}
}
