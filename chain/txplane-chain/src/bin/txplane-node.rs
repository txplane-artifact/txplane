use std::{
    collections::BTreeMap,
    error::Error,
    fs::OpenOptions,
    io::{self, BufRead, BufReader, IsTerminal, Write},
    path::Path,
    process::ExitCode,
};

use chain_vm_mock::FakeVmFactory;
use riscv32_vm::core::MemoryBackendKind;
use txplane_chain::vm::TxPlaneRv32Factory;
use txplane_chain::{
    ChainError, ErrorCode, RunnerConfig, TransactionRunner,
    abi::{
        AccessMode, ArgumentLayout, Artifact, ArtifactFormat, ArtifactKind, BoundObject,
        ContractManifest, EffectAuthority, EntryAbi, EntryAbiAccessPlan, EntryLoader,
        ExecutionProfile, ExecutionTarget, FeeTerms, LedgerObject, ObjectInput, ObjectType,
        OwnerIdentity, ReceiptStatus, TransactionReceipt, VmKind,
    },
    chain::ledger::{GasObject, LedgerSnapshot},
    sdk::TransactionBuilder,
    vm::VmRouter,
};
const KERNEL_ID: u64 = 1;
const CONTRACT_ID: u64 = 2;
const PROFILE_ID: u64 = 1;
const OBJECT_ID: u64 = 7;
const TRANSACTION_ID: u64 = 1;
const REGISTERED_BACKENDS: &str = "fake-vm,txplane-rv32";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("txplane-node failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let command = arguments.next();
    match command.as_deref() {
        None | Some("demo") => run_demo(),
        Some("run") => run_interactive(),
        Some("fixture-contract") => {
            let path = arguments
                .next()
                .ok_or("fixture-contract requires an output path")?;
            write_fixture_contract(Path::new(&path))
        }
        Some("serve") => {
            let path = arguments
                .next()
                .ok_or("serve requires a command-pipe path")?;
            run_command_pipe(Path::new(&path))
        }
        Some("-h" | "--help") => {
            print_help();
            Ok(())
        }
        Some(other) => Err(format!("unknown command `{other}`; use --help").into()),
    }
}

/// Writes the fixture user contract a `TxPlaneRv32` deploy needs.
///
/// The scripted kernel never executes it, but deploy and profile checks insist
/// on a well-formed RV32 ELF, and a benchmark script has no other way to
/// produce one without a cross compiler.
fn write_fixture_contract(path: &Path) -> Result<(), Box<dyn Error>> {
    let bytes = txplane_chain::stub_rv32_elf();
    std::fs::write(path, &bytes)?;
    println!(
        "ok fixture-contract={} bytes={}",
        path.display(),
        bytes.len()
    );
    Ok(())
}

fn print_help() {
    println!(
        "txplane-node - TxPlane transaction-driven experiment node\n\n\
         Usage:\n  txplane-node [demo|run]\n\n\
         Commands:\n  demo        Run one deterministic transaction with the fake VM (default)\n  \
         run         Start the persistent interactive experiment node\n\n\
         This prototype has no network, consensus or blocks."
    );
}

fn run_demo() -> Result<(), Box<dyn Error>> {
    let mut runner = demo_runner()?;
    let transaction = TransactionBuilder::new(TRANSACTION_ID, CONTRACT_ID)
        .caller(42)
        .arguments(b"updated-by-fake-vm".to_vec())
        .resource_limit(10_000)
        .encode()?;
    runner.submit_transaction(&transaction)?;
    let receipt = runner.run_next().ok_or_else(|| {
        ChainError::new(ErrorCode::InvalidTransaction, "transaction queue is empty")
    })?;
    let object = runner
        .object(OBJECT_ID)
        .ok_or_else(|| ChainError::new(ErrorCode::ObjectNotFound, "demo object is missing"))?;

    println!("txplane-node mode=fake-vm");
    print_receipt(&receipt);
    print_object(object);

    if receipt.status != ReceiptStatus::Committed {
        return Err("fake-VM demo transaction was not committed".into());
    }
    Ok(())
}

/// Instruction budget for contracts invoked from the interactive node.
const REPL_RESOURCE_LIMIT: u64 = 10_000_000;

fn build_vm_router() -> Result<VmRouter, ChainError> {
    let memory_backend = MemoryBackendKind::resolve_environment()
        .map_err(|error| ChainError::new(ErrorCode::VmBackendUnavailable, error))?;
    let txplane_factory = TxPlaneRv32Factory::new_with_memory_backend(memory_backend)?;
    let router = VmRouter::new().with_backend(VmKind::FakeTest, FakeVmFactory);
    let router = router
        .with_backend(VmKind::TxPlaneRv32, txplane_factory);
    println!(
        "TXPLANE_MEMORY_BACKEND_BUILD policy={} configured={memory_backend}",
        MemoryBackendKind::compiled_policy(),
    );
    println!("TXPLANE_NODE_MEMORY_BACKEND configured={memory_backend}");
    Ok(router)
}

/// Observable chain context for this node process.
///
/// Initial node environment. Subsequent epochs are explicit system transactions;
/// timestamps use milliseconds. This prototype has no consensus clock.
fn node_environment() -> (u64, u64, u64) {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_millis().try_into().unwrap_or(u64::MAX)
        });
    (1, 1, timestamp)
}

fn empty_runner_with_limit(
    max_resource_limit: u64,
) -> Result<TransactionRunner<VmRouter>, ChainError> {
    let (block_height, epoch, timestamp) = node_environment();
    TransactionRunner::new(
        build_vm_router()?,
        RunnerConfig {
            max_resource_limit,
            block_height,
            epoch,
            timestamp,
        },
    )
}

fn empty_runner() -> Result<TransactionRunner<VmRouter>, ChainError> {
    empty_runner_with_limit(REPL_RESOURCE_LIMIT)
}

fn demo_runner() -> Result<TransactionRunner<VmRouter>, ChainError> {
    let mut runner = empty_runner()?;
    runner.register_artifact(Artifact::new(
        KERNEL_ID,
        ArtifactKind::KernelImage,
        ArtifactFormat::FakeBytesV1,
        b"fake-kernel-image".to_vec(),
    ))?;
    runner.register_artifact(Artifact::new(
        CONTRACT_ID,
        ArtifactKind::UserContract,
        ArtifactFormat::FakeBytesV1,
        b"fake-contract-image".to_vec(),
    ))?;
    runner.register_contract_manifest(ContractManifest {
        event_types: Vec::new(),
        contract_artifact_id: CONTRACT_ID,
        entry_abi: EntryAbi {
            abi_version: 1,
            argument_layout: ArgumentLayout::RawBytes {
                min_len: 1,
                max_len: 1_024,
            },

            loader: EntryLoader::SingleElf,
            ..EntryAbi::default()
        },
        dependencies: Vec::new(),
        bound_state_slots: Vec::new(),
        bound_objects: vec![BoundObject {
            object_id: OBJECT_ID,
            bound_state_key: 1,
            access_mode: AccessMode::Write,
        }],
        entry_hooks: Vec::new(),
        effect_bindings: Vec::new(),
        creatable_object_types: Vec::new(),
        prelink_entry_signatures: Vec::new(),
        call_imports: Vec::new(),
    })?;
    runner.register_profile(ExecutionProfile {
        id: PROFILE_ID,
        target: ExecutionTarget {
            vm_kind: VmKind::FakeTest,
            vm_abi_version: 1,
            effect_authority: EffectAuthority::FakeTest,
        },

        kernel_artifact_id: Some(KERNEL_ID),
        service_artifact_ids: Vec::new(),
        security_module_ids: Vec::new(),
        kcall_catalog: BTreeMap::new(),
        error_catalog: BTreeMap::new(),
        cost_schedule: BTreeMap::new(),
        ..ExecutionProfile::default()
    })?;
    runner.activate_profile(PROFILE_ID)?;
    runner.put_genesis_object(LedgerObject {
        id: OBJECT_ID,
        version: 0,
        owner: OwnerIdentity::Account(42),
        object_type_id: 0,
        data: b"genesis".to_vec(),
    })?;
    Ok(runner)
}

fn run_interactive() -> Result<(), Box<dyn Error>> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    run_command_loop(stdin.lock(), interactive)
}

fn run_command_pipe(path: &Path) -> Result<(), Box<dyn Error>> {
    let pipe = OpenOptions::new().read(true).write(true).open(path)?;
    run_command_loop(BufReader::new(pipe), false)
}

fn run_command_loop(reader: impl BufRead, interactive: bool) -> Result<(), Box<dyn Error>> {
    let mut node = InteractiveNode::new()?;

    println!("txplane-node ready mode={REGISTERED_BACKENDS}");
    println!("type `help` for commands; state is in memory until `exit`");
    if interactive {
        print_prompt()?;
    }

    for line in reader.lines() {
        let line = line?;
        if !line.trim().is_empty() {
            match node.execute(&line) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(error) => println!("error {error}"),
            }
            io::stdout().flush()?;
        }
        if interactive {
            print_prompt()?;
        }
    }
    Ok(())
}

fn print_prompt() -> io::Result<()> {
    print!("txplane> ");
    io::stdout().flush()
}

struct InteractiveNode {
    runner: TransactionRunner<VmRouter>,
    snapshots: BTreeMap<String, LedgerSnapshot>,
}

impl InteractiveNode {
    fn new() -> Result<Self, ChainError> {
        Ok(Self {
            runner: empty_runner()?,
            snapshots: BTreeMap::new(),
        })
    }

    fn execute(&mut self, line: &str) -> Result<bool, String> {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let command = fields.first().copied().unwrap_or_default();
        match command {
            "help" => print_repl_help(),
            "bootstrap" => {
                self.runner = chain(demo_runner())?;
                self.snapshots.clear();
                println!("ok bootstrapped");
            }
            "register-artifact" => self.register_artifact(&fields)?,
            "register-manifest" => self.register_manifest(&fields)?,
            "register-ledger-manifest" => self.register_ledger_manifest(&fields)?,
            "register-object-type" => self.register_object_type(&fields)?,
            "register-fee-terms" => self.register_fee_terms(&fields)?,
            "register-profile" => self.register_profile(&fields)?,
            "activate-profile" => self.activate_profile(&fields)?,
            "put-object" => self.put_object(&fields)?,
            "put-typed-object" => self.put_typed_object(&fields)?,
            "put-gas-object" => self.put_gas_object(&fields)?,
            "gas-object" => self.show_gas_object(&fields)?,
            "submit-gas" => self.submit_gas(&fields)?,
            "deploy" => self.deploy(&fields)?,
            "deploy-ledger" => self.deploy_ledger(&fields)?,
            "submit" => self.submit(&fields)?,
            "submit-epoch-system" => {
                require_fields(
                    &fields,
                    3,
                    "submit-epoch-system SYSTEM_ACTOR TRANSACTION_FILE",
                )?;
                let bytes = std::fs::read(fields[2]).map_err(|e| e.to_string())?;
                let id =
                    chain(self.runner.submit_epoch_system_contract(
                        parse_u64(fields[1], "system actor")?,
                        &bytes,
                    ))?;
                println!("ok queued epoch-system contract transaction={id}");
            }
            "run-next" => self.run_next(),
            "run-all" => self.run_all(),
            "pending" => println!("pending={}", self.runner.pending_len()),
            "object" => self.show_object(&fields)?,
            "receipt" => self.show_receipt(&fields)?,
            "migrate-coin" => {
                require_fields(&fields, 3, "migrate-coin SYSTEM_ACTOR PLAN_JSON")?;
                let plan =
                    serde_json::from_slice(&std::fs::read(fields[2]).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                let report = chain(
                    self.runner
                        .migrate_legacy_coin(parse_u64(fields[1], "system actor")?, plan),
                )?;
                println!("ok coin-migration {report:?}");
            }
            "upgrade-coin-roles" => {
                require_fields(&fields, 3, "upgrade-coin-roles SYSTEM_ACTOR TX_ID")?;
                let report = chain(self.runner.upgrade_legacy_coin_roles(
                    parse_u64(fields[1], "system actor")?,
                    parse_u64(fields[2], "tx id")?,
                ))?;
                println!("ok coin-role-upgrade {report:?}");
            }
            "native-genesis" => {
                require_fields(&fields, 3, "native-genesis SYSTEM_ACTOR CONFIG_JSON")?;
                let config =
                    serde_json::from_slice(&std::fs::read(fields[2]).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                let ids = chain(
                    self.runner
                        .initialize_native_coin(parse_u64(fields[1], "system actor")?, config),
                )?;
                println!("ok native-genesis allocations={ids:?}");
            }
            "native-economy" => {
                println!("native-economy={:?}", self.runner.native_coin_economy());
            }
            "coin-to-gas" => {
                require_fields(&fields, 6, "coin-to-gas ACTOR TX_ID COIN_ID VERSION GAS_ID")?;
                let value = chain(self.runner.deposit_coin_to_gas(
                    parse_u64(fields[1], "actor")?,
                    parse_u64(fields[2], "tx id")?,
                    parse_u64(fields[3], "coin")?,
                    parse_u64(fields[4], "version")?,
                    parse_u64(fields[5], "gas")?,
                ))?;
                println!("ok coin-to-gas amount={value}");
            }
            "gas-to-coin" => {
                require_fields(&fields, 6, "gas-to-coin ACTOR TX_ID GAS_ID VERSION AMOUNT")?;
                let id = chain(self.runner.withdraw_gas_to_coin(
                    parse_u64(fields[1], "actor")?,
                    parse_u64(fields[2], "tx id")?,
                    parse_u64(fields[3], "gas")?,
                    parse_u64(fields[4], "version")?,
                    parse_u64(fields[5], "amount")?,
                ))?;
                println!("ok gas-to-coin object={id}");
            }
            "stake-coin" => {
                require_fields(&fields, 5, "stake-coin ACTOR TX_ID COIN_ID VERSION")?;
                let value = chain(self.runner.stake_native_coin(
                    parse_u64(fields[1], "actor")?,
                    parse_u64(fields[2], "tx id")?,
                    parse_u64(fields[3], "coin")?,
                    parse_u64(fields[4], "version")?,
                ))?;
                println!("ok stake-coin amount={value}");
            }
            "unstake-coin" => {
                require_fields(&fields, 4, "unstake-coin ACTOR TX_ID AMOUNT")?;
                let id = chain(self.runner.unstake_native_coin(
                    parse_u64(fields[1], "actor")?,
                    parse_u64(fields[2], "tx id")?,
                    parse_u64(fields[3], "amount")?,
                ))?;
                println!("ok unstake-coin object={id}");
            }
            "epoch" => {
                let (epoch, time, start) = self.runner.epoch_environment();
                println!("epoch={epoch} timestamp_ms={time} epoch_start_ms={start}");
            }
            "advance-epoch" => {
                require_fields(
                    &fields,
                    5,
                    "advance-epoch SYSTEM_ACTOR TX_ID NEXT_EPOCH TIMESTAMP_MS",
                )?;
                let transition = chain(self.runner.apply_epoch_system_transaction(
                    parse_u64(fields[1], "system actor")?,
                    parse_u64(fields[2], "transaction id")?,
                    parse_u64(fields[3], "epoch")?,
                    parse_u64(fields[4], "timestamp")?,
                ))?;
                println!(
                    "ok epoch-system transaction={} epoch={} timestamp_ms={} height={}",
                    transition.transaction_id,
                    transition.next_epoch,
                    transition.timestamp_ms,
                    transition.block_height
                );
            }
            "snapshot" => self.snapshot(&fields)?,
            "restore" => self.restore(&fields)?,
            "exit" | "quit" => return Ok(false),
            _ => return Err(format!("unknown command `{command}`; type `help`")),
        }
        Ok(true)
    }

    fn register_artifact(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 5, "register-artifact ID KIND FORMAT CONTENT_HEX")?;
        let id = parse_u64(fields[1], "artifact ID")?;
        let kind = parse_artifact_kind(fields[2])?;
        let format = parse_artifact_format(fields[3])?;
        let content = decode_hex(fields[4])?;
        chain(
            self.runner
                .register_artifact(Artifact::new(id, kind, format, content)),
        )?;
        println!("ok artifact={id}");
        Ok(())
    }

    fn register_manifest(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            7,
            "register-manifest CONTRACT ABI MIN MAX DEPS BINDINGS",
        )?;
        let contract_artifact_id = parse_u64(fields[1], "contract ID")?;
        let abi_version = parse_u16(fields[2], "ABI version")?;
        let min_len = parse_u32(fields[3], "minimum argument length")?;
        let max_len = parse_u32(fields[4], "maximum argument length")?;
        let dependencies = parse_id_list(fields[5])?;
        let bound_objects = parse_bindings(fields[6])?;
        chain(self.runner.register_contract_manifest(ContractManifest {
            event_types: Vec::new(),
            contract_artifact_id,
            entry_abi: EntryAbi {
                abi_version,
                argument_layout: ArgumentLayout::RawBytes { min_len, max_len },
                loader: EntryLoader::SingleElf,
                ..EntryAbi::default()
            },
            dependencies,
            entry_hooks: Vec::new(),
            effect_bindings: Vec::new(),
            bound_state_slots: Vec::new(),
            bound_objects,
            creatable_object_types: Vec::new(),
            prelink_entry_signatures: Vec::new(),
            call_imports: Vec::new(),
        }))?;
        println!("ok manifest={contract_artifact_id}");
        Ok(())
    }

    /// A manifest carrying the entry ABI access plan the ledger protocol needs.
    ///
    /// `register-manifest` cannot express it and is left alone: changing its
    /// arity would break every existing script that drives this REPL.
    fn register_ledger_manifest(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            11,
            "register-ledger-manifest CONTRACT ABI MIN MAX DEPS BINDINGS ENTRY ARG_PATHS \
             RET_PATHS CREATABLE",
        )?;
        let contract_artifact_id = parse_u64(fields[1], "contract ID")?;
        let abi_version = parse_u16(fields[2], "ABI version")?;
        let min_len = parse_u32(fields[3], "minimum argument length")?;
        let max_len = parse_u32(fields[4], "maximum argument length")?;
        let dependencies = parse_id_list(fields[5])?;
        let bound_objects = parse_bindings(fields[6])?;
        let entry_id = parse_u32(fields[7], "entry ID")?;
        let argument_object_paths = parse_u32_list(fields[8], "argument path")?;
        let return_object_paths = parse_u32_list(fields[9], "return path")?;
        let creatable_object_types = parse_u32_list(fields[10], "creatable object type")?;
        chain(self.runner.register_contract_manifest(ContractManifest {
            event_types: Vec::new(),
            contract_artifact_id,
            entry_abi: EntryAbi {
                abi_version,
                entry_id,
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths,
                    return_object_paths,
                    object_bindings: Vec::new(),
                },
                argument_layout: ArgumentLayout::RawBytes { min_len, max_len },
                loader: EntryLoader::SingleElf,
            },
            dependencies,
            entry_hooks: Vec::new(),
            effect_bindings: Vec::new(),
            bound_state_slots: Vec::new(),
            bound_objects,
            creatable_object_types,
            prelink_entry_signatures: Vec::new(),
            call_imports: Vec::new(),
        }))?;
        println!("ok manifest={contract_artifact_id}");
        Ok(())
    }

    fn register_object_type(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 4, "register-object-type ID LAYOUT_REF MAX_LEN")?;
        let id = parse_u32(fields[1], "object type ID")?;
        let layout_ref = parse_u32(fields[2], "layout ref")?;
        let max_logical_length = parse_u32(fields[3], "maximum logical length")?;
        chain(self.runner.register_object_type(ObjectType {
            id,
            layout_ref,
            max_logical_length,
            transfer_policy: Default::default(),
        }))?;
        println!("ok object-type={id}");
        Ok(())
    }

    fn register_fee_terms(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 4, "register-fee-terms ID GAS_PRICE FEE_ASSET")?;
        let id = parse_u32(fields[1], "fee terms handle")?;
        let gas_price = parse_u64(fields[2], "gas price")?;
        let fee_asset = parse_u32(fields[3], "fee asset")?;
        chain(self.runner.register_fee_terms(FeeTerms {
            id,
            gas_price,
            fee_asset,
        }))?;
        println!("ok fee-terms={id}");
        Ok(())
    }

    fn put_gas_object(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 6, "put-gas-object ID VERSION OWNER BALANCE TYPE")?;
        let id = parse_u64(fields[1], "gas object ID")?;
        let version = parse_u64(fields[2], "version")?;
        let owner = parse_u64(fields[3], "owner")?;
        let balance = parse_u64(fields[4], "balance")?;
        let object_type_id = parse_u32(fields[5], "object type ID")?;
        chain(self.runner.put_gas_object(GasObject {
            id,
            version,
            owner,
            balance,
            object_type_id,
        }))?;
        println!("ok gas-object={id}");
        Ok(())
    }

    fn show_gas_object(&self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "gas-object ID")?;
        let id = parse_u64(fields[1], "gas object ID")?;
        let object = self
            .runner
            .gas_object(id)
            .ok_or_else(|| format!("ObjectNotFound gas-object={id}"))?;
        println!(
            "gas-object={} version={} owner={} balance={} object_type_id={}",
            object.id, object.version, object.owner, object.balance, object.object_type_id
        );
        Ok(())
    }

    fn register_profile(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            8,
            "register-profile ID VM VM_ABI AUTHORITY KERNEL SERVICES SECURITY_MODULES",
        )?;
        let id = parse_u64(fields[1], "profile ID")?;
        let vm_kind = parse_vm_kind(fields[2])?;
        let vm_abi_version = parse_u16(fields[3], "VM ABI version")?;
        let effect_authority = parse_effect_authority(fields[4])?;
        let kernel_artifact_id = parse_optional_id(fields[5], "kernel artifact ID")?;
        let service_artifact_ids = parse_id_list(fields[6])?;
        let security_module_ids = parse_id_list(fields[7])?;
        chain(self.runner.register_profile(ExecutionProfile {
            id,
            target: ExecutionTarget {
                vm_kind,
                vm_abi_version,
                effect_authority,
            },
            kernel_artifact_id,
            service_artifact_ids,
            security_module_ids,
            kcall_catalog: BTreeMap::new(),
            error_catalog: BTreeMap::new(),
            cost_schedule: BTreeMap::new(),
            ..ExecutionProfile::default()
        }))?;
        println!("ok profile={id}");
        Ok(())
    }

    fn activate_profile(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "activate-profile ID")?;
        let id = parse_u64(fields[1], "profile ID")?;
        chain(self.runner.activate_profile(id))?;
        println!("ok active-profile={id}");
        Ok(())
    }

    fn put_object(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 5, "put-object ID VERSION OWNER DATA_HEX")?;
        let object = LedgerObject {
            id: parse_u64(fields[1], "object ID")?,
            version: parse_u64(fields[2], "object version")?,
            owner: OwnerIdentity::Account(parse_u64(fields[3], "object owner")?),
            object_type_id: 0,
            data: decode_hex(fields[4])?,
        };
        let id = object.id;
        chain(self.runner.put_genesis_object(object))?;
        println!("ok object={id}");
        Ok(())
    }

    /// A genesis object that declares its object type.
    ///
    /// `put-object` leaves the type at zero, which the ledger reads as
    /// "untyped". The ledger protocol wants real types, and changing
    /// `put-object` would break every script already driving this REPL.
    fn put_typed_object(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 6, "put-typed-object ID VERSION OWNER TYPE DATA_HEX")?;
        let object = LedgerObject {
            id: parse_u64(fields[1], "object ID")?,
            version: parse_u64(fields[2], "object version")?,
            owner: OwnerIdentity::Account(parse_u64(fields[3], "object owner")?),
            object_type_id: parse_u32(fields[4], "object type ID")?,
            data: decode_hex(fields[5])?,
        };
        let id = object.id;
        chain(self.runner.put_genesis_object(object))?;
        println!("ok object={id}");
        Ok(())
    }

    /// Queues a deploy transaction that publishes code read from a file.
    ///
    /// The code comes from a path rather than a hex field because a real contract image
    /// is kilobytes long, and a `.bpa` bundle is unpacked here so the chain only ever
    /// sees a plain executable.
    fn deploy(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            12,
            "deploy TX CALLER CONTRACT RESOURCE FORMAT ABI MIN MAX DEPS BINDINGS PATH",
        )?;
        let transaction_id = parse_u64(fields[1], "transaction ID")?;
        let caller = parse_u64(fields[2], "caller")?;
        let contract = parse_u64(fields[3], "contract ID")?;
        let resource_limit = parse_u64(fields[4], "resource limit")?;
        let format = parse_artifact_format(fields[5])?;
        let abi_version = parse_u16(fields[6], "ABI version")?;
        let min_len = parse_u32(fields[7], "minimum argument length")?;
        let max_len = parse_u32(fields[8], "maximum argument length")?;
        let dependencies = parse_id_list(fields[9])?;
        let bindings = parse_bindings(fields[10])?;

        let bytes = std::fs::read(fields[11])
            .map_err(|error| format!("cannot read contract at {}: {error}", fields[11]))?;
        let code = chain(txplane_chain::bpa::read_image_from_artifact(&bytes))?;
        let code_len = code.len();

        let mut builder = TransactionBuilder::deploy(
            transaction_id,
            contract,
            format,
            code,
            EntryAbi {
                abi_version,
                argument_layout: ArgumentLayout::RawBytes { min_len, max_len },
                loader: EntryLoader::SingleElf,
                ..EntryAbi::default()
            },
        )
        .caller(caller)
        .resource_limit(resource_limit);
        for dependency in dependencies {
            builder = builder.contract_dependency(dependency);
        }
        for binding in bindings {
            builder = builder.bound_object(
                binding.object_id,
                binding.bound_state_key,
                binding.access_mode,
            );
        }

        let encoded = chain(builder.encode())?;
        let id = chain(self.runner.submit_transaction(&encoded))?;
        println!("ok deployed={id} contract={contract} bytes={code_len}");
        Ok(())
    }

    /// Like [`Self::deploy`], but publishes the entry ABI access plan too.
    ///
    /// Without a plan the ledger has nothing to validate root argument and
    /// return positions against, so a `TxPlaneRv32` invoke that projects a root
    /// object would be rejected.
    fn deploy_ledger(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            15,
            "deploy-ledger TX CALLER CONTRACT RESOURCE FORMAT ABI MIN MAX DEPS BINDINGS ENTRY \
             ARG_PATHS RET_PATHS PATH",
        )?;
        let transaction_id = parse_u64(fields[1], "transaction ID")?;
        let caller = parse_u64(fields[2], "caller")?;
        let contract = parse_u64(fields[3], "contract ID")?;
        let resource_limit = parse_u64(fields[4], "resource limit")?;
        let format = parse_artifact_format(fields[5])?;
        let abi_version = parse_u16(fields[6], "ABI version")?;
        let min_len = parse_u32(fields[7], "minimum argument length")?;
        let max_len = parse_u32(fields[8], "maximum argument length")?;
        let dependencies = parse_id_list(fields[9])?;
        let bindings = parse_bindings(fields[10])?;
        let entry_id = parse_u32(fields[11], "entry ID")?;
        let argument_object_paths = parse_u32_list(fields[12], "argument path")?;
        let return_object_paths = parse_u32_list(fields[13], "return path")?;

        let bytes = std::fs::read(fields[14])
            .map_err(|error| format!("cannot read contract at {}: {error}", fields[14]))?;
        let code = chain(txplane_chain::bpa::read_image_from_artifact(&bytes))?;
        let code_len = code.len();

        let mut builder = TransactionBuilder::deploy(
            transaction_id,
            contract,
            format,
            code,
            EntryAbi {
                abi_version,
                entry_id,
                access_plan: EntryAbiAccessPlan {
                    argument_object_paths,
                    return_object_paths,
                    object_bindings: Vec::new(),
                },
                argument_layout: ArgumentLayout::RawBytes { min_len, max_len },
                loader: EntryLoader::SingleElf,
            },
        )
        .caller(caller)
        .resource_limit(resource_limit);
        for dependency in dependencies {
            builder = builder.contract_dependency(dependency);
        }
        for binding in bindings {
            builder = builder.bound_object(
                binding.object_id,
                binding.bound_state_key,
                binding.access_mode,
            );
        }

        let encoded = chain(builder.encode())?;
        let id = chain(self.runner.submit_transaction(&encoded))?;
        println!("ok deployed={id} contract={contract} bytes={code_len}");
        Ok(())
    }

    fn submit(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            8,
            "submit TX CALLER ENTRY RESOURCE DEPS OBJECTS ARG_HEX",
        )?;
        let transaction_id = parse_u64(fields[1], "transaction ID")?;
        let caller = parse_u64(fields[2], "caller")?;
        let entry = parse_u64(fields[3], "entry contract")?;
        let resource_limit = parse_u64(fields[4], "resource limit")?;
        let dependencies = parse_id_list(fields[5])?;
        let objects = parse_object_inputs(fields[6])?;
        let arguments = decode_hex(fields[7])?;

        let mut builder = TransactionBuilder::new(transaction_id, entry)
            .caller(caller)
            .arguments(arguments)
            .resource_limit(resource_limit);
        for dependency in dependencies {
            builder = builder.contract_dependency(dependency);
        }
        for object in objects {
            builder = builder.object(object.object_id, object.version, object.access_mode);
        }
        let encoded = chain(builder.encode())?;
        chain(self.runner.submit_transaction(&encoded))?;
        println!("ok submitted={transaction_id}");
        Ok(())
    }

    /// An invoke that pays with a chain-native gas object.
    ///
    /// `TxPlaneRv32` rejects a transaction without one, so this is the only way
    /// to reach that backend from the REPL. `submit` is left alone for the
    /// backends that predate the gas object.
    fn submit_gas(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(
            fields,
            11,
            "submit-gas TX CALLER ENTRY RESOURCE DEPS OBJECTS ARG_HEX GAS_OBJECT FEE_TERMS \
             GAS_VERSION",
        )?;
        let transaction_id = parse_u64(fields[1], "transaction ID")?;
        let caller = parse_u64(fields[2], "caller")?;
        let entry = parse_u64(fields[3], "entry contract")?;
        let resource_limit = parse_u64(fields[4], "resource limit")?;
        let dependencies = parse_id_list(fields[5])?;
        let objects = parse_object_inputs(fields[6])?;
        let arguments = decode_hex(fields[7])?;
        let gas_object_id = parse_u64(fields[8], "gas object ID")?;
        let fee_terms_handle = parse_u32(fields[9], "fee terms handle")?;
        let expected_version = parse_u64(fields[10], "expected gas object version")?;

        let mut builder = TransactionBuilder::new(transaction_id, entry)
            .caller(caller)
            .arguments(arguments)
            .resource_limit(resource_limit)
            .gas_payment(gas_object_id, fee_terms_handle)
            .expected_gas_version(expected_version);
        for dependency in dependencies {
            builder = builder.contract_dependency(dependency);
        }
        for object in objects {
            builder = builder.object(object.object_id, object.version, object.access_mode);
        }
        let encoded = chain(builder.encode())?;
        chain(self.runner.submit_transaction(&encoded))?;
        println!("ok submitted={transaction_id}");
        Ok(())
    }

    fn run_next(&mut self) {
        if let Some(receipt) = self.runner.run_next() {
            print_receipt(&receipt);
        } else {
            println!("empty");
        }
    }

    fn run_all(&mut self) {
        let receipts = self.runner.run_all();
        println!("executed={}", receipts.len());
        for receipt in receipts {
            print_receipt(&receipt);
        }
    }

    fn show_object(&self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "object ID")?;
        let id = parse_u64(fields[1], "object ID")?;
        let object = self
            .runner
            .object(id)
            .ok_or_else(|| format!("ObjectNotFound object={id}"))?;
        print_object(object);
        Ok(())
    }

    fn show_receipt(&self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "receipt TRANSACTION_ID")?;
        let id = parse_u64(fields[1], "transaction ID")?;
        let receipt = self
            .runner
            .receipt(id)
            .ok_or_else(|| format!("receipt not found transaction={id}"))?;
        print_receipt(receipt);
        Ok(())
    }

    fn snapshot(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "snapshot NAME")?;
        self.snapshots
            .insert(fields[1].to_owned(), self.runner.snapshot());
        println!("ok snapshot={}", fields[1]);
        Ok(())
    }

    fn restore(&mut self, fields: &[&str]) -> Result<(), String> {
        require_fields(fields, 2, "restore NAME")?;
        let snapshot = self
            .snapshots
            .get(fields[1])
            .cloned()
            .ok_or_else(|| format!("snapshot not found name={}", fields[1]))?;
        chain(self.runner.restore(&snapshot))?;
        println!("ok restored={}", fields[1]);
        Ok(())
    }
}

fn print_repl_help() {
    println!(
        "commands:\n\
         epoch / advance-epoch SYSTEM_ACTOR TX_ID NEXT_EPOCH TIMESTAMP_MS\n\
         native-genesis SYSTEM_ACTOR CONFIG_JSON / native-economy\n\
         coin-to-gas ACTOR TX_ID COIN_ID VERSION GAS_ID\n\
         gas-to-coin ACTOR TX_ID GAS_ID VERSION AMOUNT\n\
         stake-coin ACTOR TX_ID COIN_ID VERSION / unstake-coin ACTOR TX_ID AMOUNT\n\
         migrate-coin SYSTEM_ACTOR PLAN_JSON / upgrade-coin-roles SYSTEM_ACTOR TX_ID\n\
         submit-epoch-system SYSTEM_ACTOR TRANSACTION_FILE\n\
         bootstrap\n\
         register-artifact ID KIND FORMAT CONTENT_HEX\n\
         register-manifest CONTRACT ABI MIN MAX DEPS BINDINGS\n\
         register-ledger-manifest CONTRACT ABI MIN MAX DEPS BINDINGS ENTRY ARG_PATHS RET_PATHS CREATABLE\n\
         register-object-type ID LAYOUT_REF MAX_LEN\n\
         register-fee-terms ID GAS_PRICE FEE_ASSET\n\
         register-profile ID VM VM_ABI AUTHORITY KERNEL SERVICES SECURITY_MODULES\n\
         activate-profile ID\n\
         put-object ID VERSION OWNER DATA_HEX\n\
         put-typed-object ID VERSION OWNER TYPE DATA_HEX\n\
         put-gas-object ID VERSION OWNER BALANCE TYPE\n\
         gas-object ID\n\
         deploy TX CALLER CONTRACT RESOURCE FORMAT ABI MIN MAX DEPS BINDINGS PATH\n\
         deploy-ledger TX CALLER CONTRACT RESOURCE FORMAT ABI MIN MAX DEPS BINDINGS ENTRY ARG_PATHS RET_PATHS PATH\n\
         submit TX CALLER ENTRY RESOURCE DEPS OBJECTS ARG_HEX\n\
         submit-gas TX CALLER ENTRY RESOURCE DEPS OBJECTS ARG_HEX GAS_OBJECT FEE_TERMS GAS_VERSION\n\
         run-next | run-all | pending\n\
         object ID | receipt TX\n\
         snapshot NAME | restore NAME\n\
         exit\n\n\
         KIND: contract|kernel|service|security|prelinked|manifest\n\
         FORMAT: fake-v1|riscv-elf32-le\n\
         VM: fake|txplane-rv32\n\
         AUTHORITY: fake|host-collected|guest-sealed\n\
         DEPS/SERVICES/SECURITY_MODULES: comma-separated IDs or '-'\n\
         ARG_PATHS/RET_PATHS/CREATABLE: comma-separated u32 or '-'\n\
         BINDINGS: comma-separated OBJECT:STATE_KEY:r|w|wd or '-'\n\
         OBJECTS: comma-separated OBJECT:VERSION:r|w or '-'\n\
         PATH is a BPA bundle or a bare executable; bundles are unpacked here.\n\
         Binary fields use lowercase or uppercase hexadecimal."
    );
}

fn print_receipt(receipt: &TransactionReceipt) {
    println!(
        "transaction={} status={} effect_authority={:?} changed={:?}",
        receipt.transaction_id,
        receipt_status(&receipt.status),
        receipt.effect_authority,
        receipt.changed_objects
    );
    println!(
        "resources native_unit={:?} native_instructions={} gas_consumed={} kcalls={} hcalls={} copied_bytes={}",
        receipt.resource_usage.native_unit,
        receipt.resource_usage.native_instructions,
        receipt.resource_usage.gas_consumed,
        receipt.resource_usage.kcalls,
        receipt.resource_usage.hcalls,
        receipt.resource_usage.copied_bytes
    );
    if let Some(failure) = &receipt.failure {
        println!(
            "failure kind={:?} error_code={} message={}",
            failure.kind,
            failure.error_code,
            String::from_utf8_lossy(&failure.message)
        );
    }
    for entry in &receipt.trace {
        println!("trace {entry}");
    }
    // Only the gas-object path settles a fee, so printing this unconditionally
    // would add a meaningless line to every legacy receipt.
    if let Some(fee) = &receipt.fee_settlement {
        println!(
            "fee gas_object={} gas_used={} fee_amount={}",
            fee.gas_object_id, fee.gas_used, fee.fee_amount
        );
    }
}

fn print_object(object: &LedgerObject) {
    println!(
        "object={} version={} owner={} data_hex={} data_utf8={}",
        object.id,
        object.version,
        object.owner,
        encode_hex(&object.data),
        String::from_utf8_lossy(&object.data)
    );
}

fn receipt_status(status: &ReceiptStatus) -> String {
    match status {
        ReceiptStatus::Committed => "committed".to_owned(),
        ReceiptStatus::Rejected(code) => format!("rejected:{code:?}"),
    }
}

fn chain<T>(result: Result<T, ChainError>) -> Result<T, String> {
    result.map_err(|error| format!("{:?} {}", error.code, error.message))
}

fn require_fields(fields: &[&str], expected: usize, usage: &str) -> Result<(), String> {
    if fields.len() != expected {
        return Err(format!("usage: {usage}"));
    }
    Ok(())
}

/// A comma-separated `u32` list, or `-` for none.
fn parse_u32_list(value: &str, name: &str) -> Result<Vec<u32>, String> {
    if value == "-" {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|entry| parse_u32(entry, name))
        .collect()
}

fn parse_u64(value: &str, name: &str) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {name}: `{value}`"))
}

fn parse_u32(value: &str, name: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {name}: `{value}`"))
}

fn parse_u16(value: &str, name: &str) -> Result<u16, String> {
    value
        .parse()
        .map_err(|_| format!("invalid {name}: `{value}`"))
}

fn parse_artifact_kind(value: &str) -> Result<ArtifactKind, String> {
    match value {
        "contract" => Ok(ArtifactKind::UserContract),
        "kernel" => Ok(ArtifactKind::KernelImage),
        "service" => Ok(ArtifactKind::Service),
        "security" => Ok(ArtifactKind::SecurityModule),
        "prelinked" => Ok(ArtifactKind::PrelinkedImage),
        "manifest" => Ok(ArtifactKind::Manifest),
        _ => Err(format!("unknown artifact kind `{value}`")),
    }
}

fn parse_artifact_format(value: &str) -> Result<ArtifactFormat, String> {
    match value {
        "fake-v1" => Ok(ArtifactFormat::FakeBytesV1),
        "riscv-elf32-le" => Ok(ArtifactFormat::RiscvElf32Le),
        _ => Err(format!("unknown artifact format `{value}`")),
    }
}

fn parse_vm_kind(value: &str) -> Result<VmKind, String> {
    match value {
        "fake" => Ok(VmKind::FakeTest),
        "txplane-rv32" => Ok(VmKind::TxPlaneRv32),
        _ => Err(format!("unknown VM kind `{value}`")),
    }
}

fn parse_effect_authority(value: &str) -> Result<EffectAuthority, String> {
    match value {
        "fake" => Ok(EffectAuthority::FakeTest),
        "host-collected" => Ok(EffectAuthority::HostCollected),
        "guest-sealed" => Ok(EffectAuthority::TxPlaneGuestSealed),
        _ => Err(format!("unknown effect authority `{value}`")),
    }
}

fn parse_optional_id(value: &str, name: &str) -> Result<Option<u64>, String> {
    if value == "-" {
        Ok(None)
    } else {
        parse_u64(value, name).map(Some)
    }
}

fn parse_id_list(value: &str) -> Result<Vec<u64>, String> {
    if value == "-" {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|item| parse_u64(item, "artifact ID"))
        .collect()
}

fn parse_access_mode(value: &str) -> Result<AccessMode, String> {
    match value {
        "r" => Ok(AccessMode::Read),
        "w" => Ok(AccessMode::Write),
        "wd" => Ok(AccessMode::WriteDelete),
        _ => Err(format!("invalid access mode `{value}`")),
    }
}

fn parse_bindings(value: &str) -> Result<Vec<BoundObject>, String> {
    if value == "-" {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|item| {
            let mut fields = item.split(':');
            let object_id = parse_u64(
                fields.next().ok_or("binding object ID is missing")?,
                "binding object ID",
            )?;
            let bound_state_key = parse_u32(
                fields.next().ok_or("binding state key is missing")?,
                "binding state key",
            )?;
            let access_mode =
                parse_access_mode(fields.next().ok_or("binding access mode is missing")?)?;
            if fields.next().is_some() {
                return Err(format!("invalid binding `{item}`"));
            }
            Ok(BoundObject {
                object_id,
                bound_state_key,
                access_mode,
            })
        })
        .collect()
}

fn parse_object_inputs(value: &str) -> Result<Vec<ObjectInput>, String> {
    if value == "-" {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|item| {
            let mut fields = item.split(':');
            let object_id = parse_u64(
                fields.next().ok_or("object input ID is missing")?,
                "object input ID",
            )?;
            let version = parse_u64(
                fields.next().ok_or("object input version is missing")?,
                "object input version",
            )?;
            let access_mode =
                parse_access_mode(fields.next().ok_or("object input access mode is missing")?)?;
            if fields.next().is_some() {
                return Err(format!("invalid object input `{item}`"));
            }
            Ok(ObjectInput {
                object_id,
                version,
                access_mode,
            })
        })
        .collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value == "-" {
        return Ok(Vec::new());
    }
    if !value.len().is_multiple_of(2) {
        return Err("hex input must contain an even number of digits".to_owned());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text =
                std::str::from_utf8(pair).map_err(|_| "hex input is not ASCII".to_owned())?;
            u8::from_str_radix(text, 16).map_err(|_| format!("invalid hex byte `{text}`"))
        })
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to String cannot fail");
            output
        },
    )
}
