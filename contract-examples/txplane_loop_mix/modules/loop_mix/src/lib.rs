#![no_std]
#![no_main]

mod loop_mix {
    include!("algorithm.rs");

    #[txplane_runtime::entry(module = loop_mix)]
    pub fn run(rounds: u32) -> u32 {
        if rounds > 1_000_000 {
            txplane_runtime::fail(0x7301, b"loop count exceeds workload bound");
        }
        let result = mix(rounds);
        txplane_runtime::println!("loop_mix rounds={} result={}", rounds, result);
        result
    }

    txplane_runtime::txplane_domain_entry!(
        module = "loop_mix",
        entries { 0 => run(u32), }
    );
}
