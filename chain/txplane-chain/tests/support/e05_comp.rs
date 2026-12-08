//! E05 producer: fresh real T9 deployments, raw observations only.
use super::*;
#[cfg(feature = "workload-measurement")]
use serde_json::{Value, json};
#[cfg(feature = "workload-measurement")]
#[path = "../../../../experiments/support/transaction-driver/src/receipt_projection.rs"]
mod receipt_projection;
#[cfg(feature = "workload-measurement")]
#[allow(unexpected_cfgs, reason = "the shared projector also supports experiment-driver trace features")]
#[path = "../../../../experiments/support/transaction-driver/src/observations.rs"]
mod observations;

pub(super) fn install_watches(_kernel: &[u8], symbols: &str, controller: &TxPlaneTestController) {
    if std::env::var_os("TXPLANE_E05_COMP_REQUEST").is_none() {
        return;
    }
    controller.enable_functional_evidence();
    for (tag, name, memory) in [
        (
            50,
            "minikernel::effect_check_facts::EFFECT_CHECK_FACTS",
            true,
        ),
        (51, "gkostd::module::enter", false),
        (52, "minikernel::security_evidence::effect_check_end", false),
    ] {
        let rows: Vec<_> = symbols
            .lines()
            .filter(|line| line.ends_with(name))
            .collect();
        assert_eq!(rows.len(), 1, "E05 symbol {name}");
        let fields: Vec<_> = rows[0].split_whitespace().collect();
        let address = u32::from_str_radix(fields[0], 16).unwrap();
        if memory {
            let size = u32::from_str_radix(fields[1], 16).unwrap();
            assert_eq!(
                size,
                txplane_abi::suite::stable_v1::resource_budget::EFFECT_FACTS_BYTES,
                "E05 effect facts must match the executed configuration"
            );
            controller.watch_kernel_memory(address, size, tag);
        } else {
            controller.watch_kernel_instruction(address, tag);
        }
    }
}

#[cfg(feature = "workload-measurement")]
fn gas(runner: &TransactionRunner<VmRouter>) -> Value {
    let g = runner.gas_object(GAS).unwrap();
    json!({"id":g.id,"version":g.version,"owner":g.owner,"balance":g.balance})
}

#[cfg(feature = "workload-measurement")]
fn state(runner: &TransactionRunner<VmRouter>) -> Value {
    json!((59001..=59008).chain([59015]).map(|id|json!({"id":id,"value":runner.object(id).map(|o|
        json!({"version":o.version,"owner":o.owner.to_string(),"type":o.object_type_id,"bytes":o.data}))})).collect::<Vec<_>>())
}

#[test]
#[ignore = "E05 explicit immutable request/output required"]
#[cfg(feature = "workload-measurement")]
fn emit_composition_raw() {
    let request_path = PathBuf::from(std::env::var_os("TXPLANE_E05_COMP_REQUEST").unwrap());
    let output = PathBuf::from(std::env::var_os("TXPLANE_E05_COMP_OUTPUT").unwrap());
    let request: Value = serde_json::from_slice(&std::fs::read(&request_path).unwrap()).unwrap();
    let kernel_sha256 =
        receipt_projection::sha(&std::fs::read(std::env::var_os("TXPLANE_RISCV32_KERNEL").unwrap()).unwrap());
    let producer_sha256 = receipt_projection::sha(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
    let security_root = PathBuf::from(std::env::var_os("TXPLANE_T9_SECURITY_DIR").unwrap());
    let security_sha256: BTreeMap<_, _> = [
        "no_reentry",
        "callback_topology_guard",
        "grant_shape_guard",
        "effect_commitment_guard",
        "fault_probe",
    ]
    .into_iter()
    .map(|name| {
        (
            name,
            receipt_projection::sha(&std::fs::read(security_root.join(format!("{name}.txar"))).unwrap()),
        )
    })
    .collect();
    let proofs = txplane_chain::vm::SharedImmutableRuntimeCache::default();
    let admissions = txplane_chain::chain::ledger::SharedSecurityAdmissionCache::default();
    for row in request["samples"].as_array().unwrap() {
        let package = std::fs::read(row["bpa_path"].as_str().unwrap()).unwrap();
        let fault = row["binding"] == "invalid-return";
        let binding = Some((
            t9_validation_contracts::Scope::Domain,
            &[][..],
            if fault {
                TopologyBinding::FaultProbe
            } else {
                TopologyBinding::Disabled
            },
        ));
        let amount = 25 + row["seed"].as_u64().unwrap() as u32;
        let (mut runner, ids, observer) = setup_with_runtime_suite(
            amount,
            binding,
            TraceLevel::Lineage,
            "lending_market",
            true,
            true,
            false,
            Some(&proofs),
            Some(&admissions),
            Some(&package),
        );
        observer.clear();
        if row["root_module"].as_str().is_some() {
            runner
                .put_genesis_object(LedgerObject {
                    id: 59005,
                    version: 1,
                    owner: OwnerIdentity::Account(CALLER),
                    object_type_id: T9_POSITION_TYPE,
                    data: [100u32.to_le_bytes(), 0u32.to_le_bytes()].concat(),
                })
                .unwrap();
        }
        let before = state(&runner);
        let gas_before = gas(&runner);
        let tx_id = 9850;
        let mode = row["mode"].as_u64().unwrap() as u32;
        let root_name = row["root_module"].as_str().unwrap_or("lending_market");
        let entry = row["root_entry"].as_str().unwrap_or("liquidate");
        let mut tx = TransactionBuilder::new(tx_id, ids[root_name])
            .caller(CALLER)
            .arguments(encode_prelink_call_arguments(
                root_name,
                entry,
                &mode.to_le_bytes(),
            ))
            .gas_payment(GAS, 1)
            .expected_gas_version(runner.gas_object(GAS).unwrap().version)
            .resource_limit(row["limit"].as_u64().unwrap());
        if root_name == "liquidation_adapter" {
            tx = tx.object(59005, 1, txplane_chain::abi::AccessMode::Read);
        }
        for (name, id) in &ids {
            if name != root_name {
                tx = tx.contract_dependency(*id);
            }
        }
        let input = tx.encode().unwrap();
        let started = Instant::now();
        runner.submit_transaction(&input).unwrap();
        let receipt = runner.run_next().unwrap();
        let raw = json!({"schema":"txplane.e05-comp-raw.v3","sample":row,
            "input":input,"bpa_sha256":receipt_projection::sha(&package),"kernel_sha256":kernel_sha256,
            "producer_sha256":producer_sha256,"security_sha256":security_sha256,
            "before":before,"after":state(&runner),"gas_before":gas_before,"gas_after":gas(&runner),
            "receipt":receipt_projection::receipt(&receipt),
            "observations":observations::observed(&observer),
            "vm_terminal_workloads":observer.terminal_workloads().into_iter()
                .filter(|(id,_)| *id == 9850).map(|(_,value)| value).collect::<Vec<_>>(),
            "elapsed_ns":started.elapsed().as_nanos()});
        let path = output.join(format!("{}.json", row["id"].as_str().unwrap()));
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(&serde_json::to_vec(&raw).unwrap()).unwrap();
        eprintln!("E05_SAMPLE {} {:?}", path.display(), receipt.status);
    }
}
