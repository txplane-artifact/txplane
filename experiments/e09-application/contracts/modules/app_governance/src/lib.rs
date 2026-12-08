//! E09-GOVERNANCE covers locked voting assets, proposal snapshots, votes, quorum, queueing, timelocked execution,
//! cancellation and expiry. Two members share one active proposal. Governance updates bound parameters. Voting
//! power comes from assets that cannot be unlocked during the proposal.
#![no_std]
#![no_main]
mod app_governance {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };
    #[txplane_runtime::entry(module = app_governance)]
    pub fn run(value: u32) -> u32 {
        let (op, amount, option) = request(value);
        let who = if tx_context::sender() == account(42) {
            0
        } else if tx_context::sender() == account(43) {
            1
        } else {
            fail(1060, b"governance member");
        };
        let wallet = object_input(0);
        let state = object_input(1);
        let proposal = object_input(2);
        let mut w = words::<1>(wallet);
        let mut s = words::<4>(state); // parameter, next proposal, locked A/B
                                       // ID, proposer index, voting end, yes, no, voted mask, ETA, status, value, snapshot A/B
        let mut p = words::<11>(proposal);
        let now = tx_context::epoch();
        match op {
            1 => {
                if amount == 0 || amount > w[0] {
                    fail(1061, b"lock funding");
                }
                w[0] -= amount;
                s[2 + who] = add(s[2 + who], amount);
                event(1, amount, who as u64);
            }
            2 => {
                if p[7] == 1 || p[7] == 2 || amount == 0 || amount > s[2 + who] {
                    fail(1062, b"voting tokens locked");
                }
                s[2 + who] -= amount;
                w[0] = add(w[0], amount);
                event(2, amount, who as u64);
            }
            3 => {
                if s[2 + who] < 20 || p[7] == 1 || p[7] == 2 || amount == 0 {
                    fail(1063, b"proposal eligibility");
                }
                p = [
                    s[1],
                    who as u64,
                    add(now, 2),
                    0,
                    0,
                    0,
                    0,
                    1,
                    amount,
                    s[2],
                    s[3],
                ];
                s[1] = add(s[1], 1);
                event(3, p[0], p[2]);
            }
            4 => {
                if p[7] != 1
                    || now >= p[2]
                    || p[5] & (1 << who) != 0
                    || p[9 + who] == 0
                    || option > 1
                {
                    fail(1064, b"vote window or duplicate");
                }
                p[5] |= 1 << who;
                let side = if option == 1 { 3 } else { 4 };
                p[side] = add(p[side], p[9 + who]);
                event(4, p[0], p[9 + who]);
            }
            5 => {
                if p[7] != 1 || now < p[2] || add(p[3], p[4]) < 60 || p[3] <= p[4] {
                    fail(1065, b"vote not passed");
                }
                p[6] = add(now, 2);
                p[7] = 2;
                event(5, p[0], p[6]);
            }
            6 => {
                if p[7] != 2 || now < p[6] || now > add(p[6], 3) {
                    fail(1066, b"timelock execution window");
                }
                s[0] = p[8];
                p[7] = 3;
                store(state, &s);
                store(proposal, &p);
                event(6, p[0], s[0]);
                if s[0] > 1000 {
                    fail(1067, b"target parameter range");
                }
            }
            7 => {
                if p[1] != who as u64 || (p[7] != 1 && p[7] != 2) {
                    fail(1068, b"cancel authority or state");
                }
                p[7] = 4;
                event(7, p[0], 0);
            }
            8 => {
                if !((p[7] == 2 && now > add(p[6], 3))
                    || (p[7] == 1 && now >= p[2] && (add(p[3], p[4]) < 60 || p[3] <= p[4])))
                {
                    fail(1069, b"proposal not expired or defeated");
                }
                p[7] = 5;
                event(8, p[0], 0);
            }
            _ => fail(1069, b"governance operation"),
        }
        store(wallet, &w);
        store(state, &s);
        store(proposal, &p);
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_governance", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
