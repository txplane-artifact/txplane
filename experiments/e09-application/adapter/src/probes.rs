//! The production build contains no workload counters or diagnostic observer.
use super::*;
use txplane_chain::abi::TransactionReceipt;
#[cfg(feature = "diagnostics")]
use txplane_chain::vm::{TxPlaneRv32Observer, TxPlaneTestController};

pub(super) struct Probes {
    #[cfg(feature = "diagnostics")]
    observer: Option<TxPlaneRv32Observer>,
}

impl Probes {
    pub(super) fn runner(config: RunnerConfig, trace: bool, full: bool) -> Result<(Runner, Self)> {
        let factory = TxPlaneRv32Factory::default();
        #[cfg(feature = "diagnostics")]
        {
            if trace {
                let observer = TxPlaneRv32Observer::new();
                let controller = TxPlaneTestController::new();
                controller.enable_functional_evidence();
                let mut factory = factory
                    .with_observer(observer.clone())
                    .with_test_controller(controller.clone());
                if full {
                    factory = factory.with_full_workload_observations();
                }
                let mut runner = Runner::new(factory, config)?;
                runner.install_foundation_test_support(observer.clone(), controller);
                return Ok((
                    runner,
                    Self {
                        observer: Some(observer),
                    },
                ));
            }
            Ok((Runner::new(factory, config)?, Self { observer: None }))
        }
        #[cfg(not(feature = "diagnostics"))]
        {
            if trace || full {
                return Err("production timing does not support probes".into());
            }
            Ok((
                Runner::new(factory.with_quiet_execution()?, config)?,
                Self {},
            ))
        }
    }

    pub(super) fn clear(&self) {
        #[cfg(feature = "diagnostics")]
        if let Some(observer) = &self.observer {
            observer.clear();
        }
    }

    pub(super) fn observation(&self) -> Value {
        #[cfg(feature = "diagnostics")]
        if let Some(observer) = &self.observer {
            return txplane_experiment_driver::observed(observer);
        }
        Value::Null
    }
}

pub(super) fn run_next(
    runner: &mut Runner,
    mode: &str,
    tx_id: u64,
) -> Result<(TransactionReceipt, Value)> {
    let (receipt, counts) = if mode == "count-only" {
        #[cfg(feature = "diagnostics")]
        {
            txplane_chain::workload_probe::count_transaction(tx_id, || runner.run_next())
        }
        #[cfg(not(feature = "diagnostics"))]
        {
            let _ = tx_id;
            return Err("production timing does not support counters".into());
        }
    } else {
        (runner.run_next(), Value::Null)
    };
    Ok((receipt.ok_or("missing transaction receipt")?, counts))
}
