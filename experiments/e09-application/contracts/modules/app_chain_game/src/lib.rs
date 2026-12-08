//! Each player object owns a sliding-tile board. Only orthogonal neighbors of the empty space can move.
#![no_std]
#![no_main]
mod app_chain_game {
    include!("../../../business.rs");
    use txplane_runtime::{
        entry_adapter::{self, object_input},
        tx_context,
    };

    // Row-major, one nibble per cell starting at the low end; zero is the blank.
    const SOLVED: u64 = 0x087654321;

    #[txplane_runtime::entry(module = app_chain_game)]
    pub fn play(cell: u32) -> u32 {
        let game = object_input(0);
        let [board, moves, won] = words(game);
        if won != 0 || cell >= 9 {
            fail(1220, b"game finished or cell outside board");
        }
        let blank = (0..9u32)
            .find(|&i| (board >> (4 * i)) & 15 == 0)
            .unwrap_or_else(|| fail(1221, b"missing blank"));
        if (cell / 3).abs_diff(blank / 3) + (cell % 3).abs_diff(blank % 3) != 1 {
            fail(1221, b"tile must be adjacent to the blank");
        }
        let tile = (board >> (4 * cell)) & 15;
        let next = board ^ (tile << (4 * cell)) ^ (tile << (4 * blank));
        let count = add(moves, 1);
        let finished = u64::from(next == SOLVED);
        store(game, &[next, count, finished]);
        if finished != 0 {
            let scoreboard = object_input(1);
            let [wins] = words(scoreboard);
            store(scoreboard, &[add(wins, 1)]);
        }
        event(1 + finished, tile, count);
        finished as u32
    }

    #[txplane_runtime::entry(module = app_chain_game)]
    pub fn transfer(recipient: u32) -> u32 {
        let to = account(recipient.into());
        if !matches!(recipient, 42 | 43) || tx_context::sender() == to {
            fail(1222, b"game recipient");
        }
        let game = object_input(0);
        let [_, moves, _] = words(game);
        game.transfer_to_address(&to.0);
        event(3, recipient.into(), moves);
        recipient
    }

    txplane_runtime::txplane_domain_entry!(module = "app_chain_game", entries {
        0 => play { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
        1 => transfer { with: entry_adapter::with_object_inputs_u32, parameters: (u32) },
    });
}
