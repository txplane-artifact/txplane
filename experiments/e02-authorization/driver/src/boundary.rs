//! Registered counterfactuals modify real host inputs, never output evidence.
use chain_vm_api::{PreparedExecutionMaterials, CandidateActivation, RuntimeCandidate};
use serde_json::{json, Value};
use std::{cell::RefCell, rc::Rc};
use txplane_chain::{
    abi::ExecutionPackage,
    vm::{VmFactory, VmInstance},
    ChainError, TxPlaneRv32Factory,
};
use txplane_experiment_driver::sha;

#[derive(Default)]
pub struct Control {
    pub request: String,
    pub record: Value,
    pub engines: (u64, u64),
    pub sources: Vec<(u32, u32, chain_vm_api::PreparedObjectPages, Vec<String>)>,
}
impl Control {
    pub fn source_evidence(&self) -> Value {
        json!(self.sources.iter().map(|(object,handle,pages,before)|
        json!({"object":object,"handle":handle,"before":before,"after":pages.iter().map(|p|sha(p.as_ref())).collect::<Vec<_>>()})).collect::<Vec<_>>())
    }
}
pub type Shared = Rc<RefCell<Control>>;
pub struct Factory {
    pub inner: TxPlaneRv32Factory,
    pub control: Shared,
}
fn state(p: &ExecutionPackage) -> Value {
    json!({"objects":format!("{:?}",p.object_imports),"bound":format!("{:?}",p.bound_state_access),
        "arguments":format!("{:?}",p.root_argument_access),
        "directory":p.kernel_config.as_ref().map(|c|c.referenced_objects.iter().map(|o|json!([o.object_id,sha(&o.data)])).collect::<Vec<_>>())})
}
impl VmFactory for Factory {
    fn create_preloaded(
        &mut self,
        original: &ExecutionPackage,
        mut materials: PreparedExecutionMaterials,
    ) -> Result<Box<dyn VmInstance>, ChainError> {
        let name = std::mem::take(&mut self.control.borrow_mut().request);
        let mut package = original.clone();
        let before = state(&package);
        let mut transport = Value::Null;
        match name.as_str() {
            "" => (),
            "version" => package.object_imports[0].input_version += 1,
            "range" => package.object_imports[0].logical_length += 4096,
            "duplicate_binding" => package
                .bound_state_access
                .push(package.bound_state_access[0].clone()),
            "zero_key" => package.bound_state_access[0].bound_state_key = 0,
            "rights" => package.bound_state_access[0].rights.0 |= 0x80000000,
            "wrong_contract" => package.bound_state_access[0].contract_handle = u32::MAX,
            "remove_binding" => package.bound_state_access.clear(),
            "transfer" => package.root_argument_access[0].rights.0 |= 4,
            "revoke" => {
                let a = package.root_argument_access.remove(0);
                package
                    .bound_state_access
                    .push(txplane_chain::abi::BoundStateAccess {
                        object_import_ref: a.object_import_ref,
                        contract_handle: 0,
                        bound_state_key: 1,
                        rights: a.rights,
                    });
            }
            "type_directory" => {
                let c = package.kernel_config.as_mut().unwrap();
                let o = c
                    .referenced_objects
                    .iter_mut()
                    .find(|o| o.object_id == 94)
                    .unwrap();
                o.data[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
            }
            "copy" => {
                let o = &mut materials.objects[0];
                let input = o.backing.bytes();
                let mut unaligned = vec![0xa5; input.len() + 8192];
                let offset = 4096 - (unaligned.as_ptr() as usize % 4096) + 1;
                unaligned[offset..offset + input.len()].copy_from_slice(input);
                let bytes = &unaligned[offset..offset + input.len()];
                let mut cache = txplane_chain::object_cache::ObjectBackingCache::new(0);
                o.canonical_pages = cache
                    .canonical_pages(&o.key, bytes)
                    .expect("valid transport");
                transport = json!({"source_offset":bytes.as_ptr() as usize%4096,"copied_pages":cache.materialized_page_count(),
                    "input_hash":sha(bytes),"pages":o.canonical_pages.iter().map(|b|sha(b.as_ref())).collect::<Vec<_>>()});
            }
            _ => panic!("unregistered boundary: {name}"),
        }
        self.control.borrow_mut().sources = materials
            .objects
            .iter()
            .map(|o| {
                (
                    o.object_id,
                    o.host_object_handle,
                    o.canonical_pages.clone(),
                    o.canonical_pages.iter().map(|p| sha(p.as_ref())).collect(),
                )
            })
            .collect();
        let result = self.inner.create_preloaded(&package, materials);
        let mut control = self.control.borrow_mut();
        control.engines = self.inner.engine_counts();
        if !name.is_empty() {
            let after = if name == "copy" {
                transport.clone()
            } else {
                state(&package)
            };
            control.record = json!({"name":name,"boundary":if name=="copy"{"transport"}else{"package"},"hit_count":1,
                "before":before,"after":after,"transport":transport,"rejection":result.as_ref().err().map(|e|format!("{e:?}"))});
        }
        result
    }
    fn create(&mut self, p: &ExecutionPackage) -> Result<Box<dyn VmInstance>, ChainError> {
        self.inner.create(p)
    }
    fn prepare_candidate(&mut self, s: u32, c: RuntimeCandidate) -> Result<(), ChainError> {
        self.inner.prepare_candidate(s, c)
    }
    fn activate_candidate(
        &mut self,
        s: u32,
        c: &RuntimeCandidate,
    ) -> Result<CandidateActivation, ChainError> {
        self.inner.activate_candidate(s, c)
    }
    fn cancel_candidate(&mut self) {
        self.inner.cancel_candidate()
    }
    fn clear_cached_materials(&mut self) {
        self.inner.clear_cached_materials()
    }
}
