//! Three candidates compete for two seats. Each voter casts one approval per round. A tie for the last seat
//! triggers a runoff among the tied candidates only.
#![no_std]
#![no_main]
mod app_election {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    const CANDIDATES: u64 = 0b111; // Bit order: accounts 42, 43, 0.
    fn voter() -> usize {
        let sender = tx_context::sender();
        [42, 43, 0]
            .iter()
            .position(|&id| sender == account(id))
            .unwrap_or_else(|| fail(1110, b"unregistered voter"))
    }

    // Ballot layout: phase, deadline, secured seats, eligible candidates, three ballots.
    // A tie can recur. Preserve uncontested seats and grant each voter a fresh ballot.
    fn tally(round: &mut [u64; 7], committee: &mut [u64; 3], now: u64) {
        if round[0] == 0 || now < round[1] {
            fail(1113, b"tally window");
        }
        let votes = &round[4..];
        if votes.iter().filter(|&&mask| mask != 0).count() < 2 {
            round[1] = add(now, 2);
            round[4..].fill(0);
            event(5, round[2], round[3]);
            return;
        }
        let scores: [u64; 3] = core::array::from_fn(|i| {
            votes.iter().filter(|&&mask| mask & (1 << i) != 0).count() as u64
        });
        let (mut secured, mut eligible) = (round[2], round[3]);
        event(3, scores[0] | scores[1] << 8 | scores[2] << 16, eligible);
        while secured.count_ones() < 2 {
            let mut leaders = 0u64;
            let mut best = 0;
            for (i, &score) in scores.iter().enumerate() {
                let bit = 1 << i;
                if eligible & bit != 0 && score >= best {
                    if score > best {
                        leaders = 0;
                    }
                    best = score;
                    leaders |= bit;
                }
            }
            if leaders.count_ones() > 2 - secured.count_ones() {
                *round = [2, add(now, 2), secured, leaders, 0, 0, 0];
                event(5, secured, leaders);
                return;
            }
            secured |= leaders;
            eligible &= !leaders;
        }
        committee[0] = add(committee[0], 1);
        committee[1] = secured;
        *round = [0; 7];
        event(4, committee[0], secured);
    }

    #[txplane_runtime::entry(module = app_election)]
    pub fn run(value: u32) -> u32 {
        let (op, arg, _) = request(value);
        let who = voter();
        let roster = object_input(0);
        let ballot = object_input(1);
        let mut committee = words::<3>(roster); // term, active seats, governed parameter
        let mut round = words::<7>(ballot);
        let now = tx_context::epoch();
        let seated = committee[1] & (1 << who) != 0;
        match op {
            1 if seated && round[0] == 0 => {
                round = [1, add(now, 2), 0, CANDIDATES, 0, 0, 0];
                event(1, committee[0] + 1, round[1]);
            }
            2 => {
                if round[0] == 0
                    || now >= round[1]
                    || round[4 + who] != 0
                    || arg == 0
                    || arg & !round[3] != 0
                    || arg.count_ones() > 2 - round[2].count_ones()
                {
                    fail(1112, b"invalid or duplicate ballot");
                }
                round[4 + who] = arg;
                event(2, who as u64, arg);
            }
            3 => tally(&mut round, &mut committee, now),
            4 if seated => {
                committee[2] = arg;
                event(6, committee[0], arg);
            }
            _ => fail(1111, b"committee authority or active election"),
        }
        store(roster, &committee);
        store(ballot, &round);
        op
    }
    txplane_runtime::txplane_domain_entry!(module = "app_election", entries {
        0 => run { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
