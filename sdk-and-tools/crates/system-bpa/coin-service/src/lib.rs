#![no_std]
use txplane_abi::suite::stable_v1::coin::basic::{Request,Service};
use txplane_function_sdk::{self as sdk,objects::CoreObjects};
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>)->! { loop { core::hint::spin_loop(); } }
#[inline(always)]
fn run(service:Service,input:u32,length:u32,output:u32,capacity:u32)->u64 {
    // The FUNCTION dispatcher validates live USER ranges and non-aliasing.
    let Some(bytes)=(unsafe{sdk::request_slice(input,length)}) else{return sdk::error(txplane_coin::INVALID.0);};
    let Some(request)=Request::decode(service as u32,bytes) else{return sdk::error(txplane_coin::INVALID.0);};
    match txplane_coin::execute(&mut CoreObjects,request,capacity as usize) {
        Err(error)=>sdk::error(error.0),
        Ok(result)=>{
            let Some(out)=(unsafe{sdk::result_slice(output,capacity)}) else{return sdk::error(txplane_coin::INVALID.0);};
            let n=service.result_bytes();
            if result.as_bytes().len()!=n{return sdk::error(txplane_coin::INVALID.0);}
            out[..n].copy_from_slice(result.as_bytes());sdk::ok(n as u32)
        }
    }
}
#[no_mangle]
pub extern "C" fn tx_coin_bind(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Bind,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_register(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Register,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_mint(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Mint,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_split(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Split,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_join(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Join,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_burn(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Burn,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_transfer(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Transfer,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_destroy_zero(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::DestroyZero,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_zero(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Zero,input,length,output,capacity)}
#[no_mangle]
pub extern "C" fn tx_coin_amount(input:u32,length:u32,output:u32,capacity:u32)->u64 {run(Service::Amount,input,length,output,capacity)}
