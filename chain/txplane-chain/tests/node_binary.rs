use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn fake_node_binary_runs_the_transaction_pipeline() {
    let output = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("demo")
        .output()
        .expect("run txplane-node");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("node output is UTF-8");
    assert!(stdout.contains("mode=fake-vm"));
    assert!(stdout.contains("transaction=1 status=committed"));
    assert!(stdout.contains("object=7 version=1 owner=contract:2"));
    assert!(stdout.contains("data_utf8=updated-by-fake-vm"));
}

#[test]
fn interactive_fake_node_stays_running_and_accepts_commands() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start interactive txplane-node");

    child
        .stdin
        .as_mut()
        .expect("node stdin")
        .write_all(
            b"bootstrap\n\
              snapshot initial\n\
              submit 2 42 2 10000 - - 696e746572616374697665\n\
              pending\n\
              run-next\n\
              object 7\n\
              restore initial\n\
              object 7\n\
              exit\n",
        )
        .expect("write node commands");

    let output = child.wait_with_output().expect("wait for node");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("node output is UTF-8");
    assert!(stdout.contains("txplane-node ready mode=fake-vm"));
    assert!(stdout.contains("pending=1"));
    assert!(stdout.contains("transaction=2 status=committed"));
    assert!(stdout.contains("data_utf8=interactive"));
    assert!(stdout.contains("ok restored=initial"));
    assert!(stdout.contains("data_utf8=genesis"));
}

#[test]
fn node_epoch_system_transactions_reject_users_and_restore_environment() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"bootstrap\nsnapshot initial\nadvance-epoch 42 900 2 18446744073709551615\nadvance-epoch 0 901 2 18446744073709551615\nepoch\nadvance-epoch 0 901 3 18446744073709551615\nrestore initial\nepoch\nexit\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("ok epoch-system transaction=901 epoch=2"),
        "{stdout}"
    );
    assert!(!stdout.contains("ok epoch-system transaction=900"));
    assert!(!stdout.contains("ok epoch-system transaction=901 epoch=3"));
    assert!(stdout.contains("epoch=2 timestamp_ms=18446744073709551615"));
    let restored = stdout.split("ok restored=initial").nth(1).unwrap();
    assert!(restored.contains("epoch=1 timestamp_ms="));
    assert_eq!(
        stdout.matches("invalid epoch system transaction").count(),
        2,
        "{stdout}"
    );
}

#[test]
fn retired_rv32_demo_commands_are_not_advertised_or_routable() {
    let help = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("--help")
        .output()
        .expect("run txplane-node help");
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).expect("help is UTF-8");
    assert!(!stdout.contains("demo-riscv32"));
    assert!(!stdout.contains("riscv32-vm-prelink"));

    let removed = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("demo-riscv32")
        .output()
        .expect("run retired command");
    assert!(!removed.status.success());
    assert!(String::from_utf8_lossy(&removed.stderr).contains("unknown command"));
}

#[test]
fn node_native_asset_commands_preserve_backing_and_restore_stakes() {
    let path = std::env::temp_dir().join(format!(
        "txplane-native-genesis-{}.json",
        std::process::id()
    ));
    std::fs::write(&path,r#"{"decimals":6,"symbol":[84,88],"name":[84,120],"description":[],"allocations":[[42,600],[43,400]],"storage_price_per_byte":1}"#).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_txplane-node"))
        .arg("run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let commands = format!(
        "register-artifact 1 kernel fake-v1 00\nregister-profile 1 fake 1 fake 1 - -\nactivate-profile 1\nnative-genesis 42 {0}\nnative-genesis 0 {0}\ncoin-to-gas 43 10 4 0 90\ncoin-to-gas 42 10 4 0 90\nsnapshot funded\nstake-coin 43 11 5 0\nnative-economy\ngas-to-coin 42 12 90 1 100\nadvance-epoch 0 13 2 18446744073709551615\nunstake-coin 43 14 400\nrestore funded\ngas-object 90\nnative-economy\nexit\n",
        path.display()
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(commands.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("ok native-genesis allocations=[4, 5]"),
        "{stdout}"
    );
    assert_eq!(
        stdout.matches("ok coin-to-gas amount=600").count(),
        1,
        "{stdout}"
    );
    assert!(stdout.contains("ok stake-coin amount=400"), "{stdout}");
    assert!(stdout.contains("ok gas-to-coin object="), "{stdout}");
    assert!(
        stdout.contains("ok epoch-system transaction=13 epoch=2"),
        "{stdout}"
    );
    assert!(stdout.contains("ok unstake-coin object="), "{stdout}");
    let restored = stdout.split("ok restored=funded").nth(1).unwrap();
    assert!(restored.contains("balance=600"), "{stdout}");
    assert!(restored.contains("stakes: {}"), "{stdout}");
}
