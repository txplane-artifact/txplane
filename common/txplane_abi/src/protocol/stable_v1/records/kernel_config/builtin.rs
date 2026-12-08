//! Explicit KDC4 extension with global ScheduleSeq. V2 has none.
//! Prototype KDC3 used this row word as reserved; it is deliberately rejected.
use super::*;
use crate::protocol::stable_v1::records::hook::provider::{SecurityProviderActivationV2, KERNEL_BUILTIN};
pub const KERNEL_DOMAIN_CONFIG_V4_MAGIC:u32=u32::from_le_bytes(*b"KDC4");
pub const KERNEL_DOMAIN_CONFIG_V4_VERSION:u32=4;
pub const BUILTIN_RECORD_HEADER_BYTES:usize=80;
#[derive(Clone,Copy,Debug)]
pub struct SecurityBuiltinViewV4<'a> {
    pub activate_at_height:u64,
    pub schedule_seq:u32,
    pub activation:SecurityProviderActivationV2,
    configs:&'a [u8], errors:&'a [u8], kcalls:&'a [u8], hooks:&'a [u8],
}
#[inline]
fn word(b:&[u8],at:usize)->u32 {u32::from_le_bytes(b[at..at+4].try_into().unwrap())}
impl<'a> SecurityBuiltinViewV4<'a> {
    #[inline]
    pub fn configs(&self)->impl Iterator<Item=&'a [u8]> { Configs{bytes:self.configs} }
    #[inline]
    pub fn error_codes(&self)->impl Iterator<Item=ActivatedErrorCodeV1>+'_ {self.errors.chunks_exact(12).map(|b|ActivatedErrorCodeV1::from_le_bytes(b).unwrap())}
    #[inline]
    pub fn kcall_bindings(&self)->impl Iterator<Item=KCallSecurityBindingV1>+'_ {self.kcalls.chunks_exact(12).map(|b|KCallSecurityBindingV1::from_le_bytes(b).unwrap())}
    #[inline]
    pub fn system_hooks(&self)->impl Iterator<Item=SystemHookBindingV1>+'_ {self.hooks.chunks_exact(12).map(|b|SystemHookBindingV1::from_le_bytes(b).unwrap())}
}
struct Configs<'a>{bytes:&'a [u8]}
impl<'a> Iterator for Configs<'a>{type Item=&'a [u8];#[inline]
fn next(&mut self)->Option<Self::Item>{if self.bytes.is_empty(){return None} let n=word(self.bytes,0)as usize;let value=&self.bytes[4..4+n];self.bytes=&self.bytes[4+((n+3)&!3)..];Some(value)}}
pub struct SecurityBuiltinsV4<'a>{bytes:&'a [u8],height:u64}
impl<'a> Iterator for SecurityBuiltinsV4<'a>{type Item=SecurityBuiltinViewV4<'a>;#[inline]
fn next(&mut self)->Option<Self::Item>{while !self.bytes.is_empty(){let n=word(self.bytes,0)as usize;let row=parse(&self.bytes[..n]).ok()?;self.bytes=&self.bytes[n..];if row.activate_at_height<=self.height{return Some(row)}}None}}
#[inline]
fn parse(b:&[u8])->Result<SecurityBuiltinViewV4<'_>,ConfigError>{
    let bad=ConfigError::InvalidHeader;
    if b.len()<BUILTIN_RECORD_HEADER_BYTES || word(b,0)as usize!=b.len() || b.len()%4!=0{return Err(bad)}
    let activation=SecurityProviderActivationV2::from_le_bytes(&b[32..80],64).ok_or(bad)?;
    if activation.provider_kind!=KERNEL_BUILTIN || activation.builtin_config_first!=0 || activation.builtin_config_count>64{return Err(bad)}
    let config_len=word(b,12)as usize;
    let mut end=80usize.checked_add(config_len).ok_or(ConfigError::ArithmeticOverflow)?;
    let configs=b.get(80..end).ok_or(bad)?;
    let mut rest=configs;let mut count=0;
    while !rest.is_empty(){if rest.len()<4{return Err(bad)}let n=word(rest,0)as usize;if n>16384{return Err(bad)}let padded=n.checked_add(3).ok_or(bad)?&!3;let row=rest.get(..4+padded).ok_or(bad)?;if row[4+n..].iter().any(|x|*x!=0){return Err(ConfigError::NonZeroPadding)}rest=&rest[row.len()..];count+=1;}
    if count!=activation.builtin_config_count{return Err(bad)}
    let mut take=|index|->Result<&[u8],ConfigError>{let bytes=(word(b,index)as usize).checked_mul(12).ok_or(bad)?;let next=end.checked_add(bytes).ok_or(bad)?;let slice=b.get(end..next).ok_or(bad)?;end=next;Ok(slice)};
    let errors=take(16)?;let kcalls=take(20)?;let hooks=take(24)?;
    if end!=b.len(){return Err(bad)}
    for row in errors.chunks_exact(12){ActivatedErrorCodeV1::from_le_bytes(row).ok_or(bad)?;}
    for row in kcalls.chunks_exact(12){let row=KCallSecurityBindingV1::from_le_bytes(row).ok_or(bad)?;if row.security_module_index!=0 || row.module_config_index>=count{return Err(bad)}}
    for row in hooks.chunks_exact(12){let row=SystemHookBindingV1::from_le_bytes(row).ok_or(bad)?;if row.security_module_index!=0 || row.module_config_index>=count || !matches!(row.event_kind,1|3){return Err(bad)}}
    Ok(SecurityBuiltinViewV4{schedule_seq:word(b,28),activate_at_height:u64::from(word(b,4))|(u64::from(word(b,8))<<32),activation,configs,errors,kcalls,hooks})
}
impl KernelDomainConfigV2 {
    #[inline]
    pub fn security_builtins<'a>(&self,blob:&'a [u8],height:u64)->Result<SecurityBuiltinsV4<'a>,ConfigError>{
        if self.version==KERNEL_DOMAIN_CONFIG_V2_VERSION{return Ok(SecurityBuiltinsV4{bytes:&[],height})}
        let [offset,length,count]=self.reserved;
        if self.version!=KERNEL_DOMAIN_CONFIG_V4_VERSION || self.magic!=KERNEL_DOMAIN_CONFIG_V4_MAGIC || count==0 || count>16 || offset<256 || offset%4!=0 || length%4!=0{return Err(ConfigError::InvalidHeader)}
        let end=offset.checked_add(length).ok_or(ConfigError::ArithmeticOverflow)?;
        let bytes=blob.get(offset as usize..end as usize).ok_or(ConfigError::InvalidHeader)?;
        let total=self.scheduled_updates.count.checked_add(count).ok_or(ConfigError::ArithmeticOverflow)?;
        let mut rest=bytes;let mut seen=0;let mut ids=[0u32;16];let mut sequences=[0u32;16];
        while !rest.is_empty(){if rest.len()<4{return Err(ConfigError::InvalidHeader)}let n=word(rest,0)as usize;let row=parse(rest.get(..n).ok_or(ConfigError::InvalidHeader)?)?;
            if seen>=16 || ids[..seen].contains(&row.activation.module_id) || row.schedule_seq>=total || (seen>0 && sequences[seen-1]>=row.schedule_seq){return Err(ConfigError::InvalidHeader)}
            ids[seen]=row.activation.module_id;sequences[seen]=row.schedule_seq;seen+=1;rest=&rest[n..];}
        if seen!=count as usize{return Err(ConfigError::InvalidHeader)}
        Ok(SecurityBuiltinsV4{bytes,height})
    }
}

/// Append order shared by legacy scheduled batches and KDC4 builtin batches.
/// Base bindings precede this iterator; rows inside one batch keep wire order.
pub enum SecurityConfigUpdateV4<'a> {
    Scheduled { index:u32, update:ScheduledConfigUpdateV1 },
    Builtin(SecurityBuiltinViewV4<'a>),
}
pub struct OrderedSecurityUpdatesV4<'a> {
    config:KernelDomainConfigV2,blob:&'a[u8],builtins:core::iter::Peekable<SecurityBuiltinsV4<'a>>,
    sequence:u32,legacy:u32,total:u32,height:u64,
}
impl<'a> Iterator for OrderedSecurityUpdatesV4<'a> {
    type Item=SecurityConfigUpdateV4<'a>;
    #[inline]
    fn next(&mut self)->Option<Self::Item>{
        while self.sequence<self.total {
            let seq=self.sequence;self.sequence+=1;
            if self.builtins.peek().is_some_and(|row|row.schedule_seq==seq){
                let row=self.builtins.next()?;if row.activate_at_height<=self.height{return Some(SecurityConfigUpdateV4::Builtin(row))}
            }else{
                let index=self.legacy;self.legacy+=1;
                let update=scheduled_update_at(self.blob,self.config,index)?;
                if update.activate_at_height<=self.height{return Some(SecurityConfigUpdateV4::Scheduled{index,update})}
            }
        }
        None
    }
}
impl KernelDomainConfigV2 {
    #[inline]
    pub fn ordered_security_updates<'a>(&self,blob:&'a[u8],height:u64)->Result<OrderedSecurityUpdatesV4<'a>,ConfigError>{
        let builtins=self.security_builtins(blob,u64::MAX)?.peekable();
        let count=if self.version==KERNEL_DOMAIN_CONFIG_V4_VERSION{self.reserved[2]}else{0};
        let total=self.scheduled_updates.count.checked_add(count).ok_or(ConfigError::ArithmeticOverflow)?;
        Ok(OrderedSecurityUpdatesV4{config:*self,blob,builtins,sequence:0,legacy:0,total,height})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->(KernelDomainConfigV2,[u8;512]) {
        let reference=ArtifactRefV1::new(1,1);
        let mut header=KernelDomainConfigV2::new(1,KernelReleaseRefV1::new(1,1),reference,reference,reference,1,[ConfigTableRefV1::empty();9],512);
        let mut blob=[0;512];header.encode_fixed(&mut blob,[&[];9]).unwrap();
        header.magic=KERNEL_DOMAIN_CONFIG_V4_MAGIC;header.version=KERNEL_DOMAIN_CONFIG_V4_VERSION;header.reserved=[256,84,1];
        blob[..256].copy_from_slice(&header.to_le_bytes());
        for (i,w) in [84u32,7,0,4,0,0,0,0].into_iter().enumerate(){blob[256+i*4..260+i*4].copy_from_slice(&w.to_le_bytes());}
        let row=SecurityProviderActivationV2{version:2,row_size:48,module_id:91,provider_kind:KERNEL_BUILTIN,rule_contract_version:1,contract_selectable:1,builtin_config_count:1,..Default::default()};
        blob[288..336].copy_from_slice(&row.to_le_bytes());
        (header,blob)
    }
    #[test]
    fn explicit_version_and_activation_height() {
        let (header,blob)=fixture();header.validate(&blob).unwrap();
        assert_eq!(header.security_builtins(&blob,6).unwrap().count(),0);
        let row=header.security_builtins(&blob,7).unwrap().next().unwrap();
        assert_eq!(row.activation.module_id,91);assert_eq!(row.configs().next(),Some(&[][..]));
        let mut old=header;old.magic=KERNEL_DOMAIN_CONFIG_V2_MAGIC;old.version=2;
        assert!(old.validate(&blob).is_err());
    }
    #[test]
    fn prototype_v3_and_mixed_versions_fail_closed() {
        let (header,mut blob)=fixture();
        for (magic,version) in [(u32::from_le_bytes(*b"KDC3"),3),
            (u32::from_le_bytes(*b"KDC3"),4),(KERNEL_DOMAIN_CONFIG_V4_MAGIC,3),
            (KERNEL_DOMAIN_CONFIG_V2_MAGIC,4),(KERNEL_DOMAIN_CONFIG_V4_MAGIC,2)] {
            let mut bad=header;bad.magic=magic;bad.version=version;
            blob[..256].copy_from_slice(&bad.to_le_bytes());
            assert!(KernelDomainConfigV2::decode_and_validate(&blob).is_err());
        }
    }
    #[test]
    fn malformed_extension_fails_closed() {
        let (header,blob)=fixture();
        for offset in [256,268,284,288,292,300,316,336] {
            let mut bad=blob;bad[offset..offset+4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(header.validate(&bad).is_err(),"offset {offset}");
        }
        let mut bad=header;bad.reserved[0]=u32::MAX;assert!(bad.validate(&blob).is_err());
        let mut bad=blob;bad[511]=1;assert!(header.validate(&bad).is_err());
    }
}
