//! Lightweight T5-VM-09 memory-path measurement entry.
//!
//! Run with:
//! `cargo run -p riscv32_vm --release --bin t5-memory-bench -- [pages] [iterations]`

use std::hint::black_box;
use std::time::{Duration, Instant};

use riscv32_vm::core::guest_memory::GuestMemory;
use riscv32_vm::core::memory_txn::MemoryTransaction;
use riscv32_vm::core::memory_view::{MEMORY_PAGE_SIZE, MemoryBackendConfig, MemoryViewTable};
use txplane_abi::suite::stable_v1::core::{PAGE_R, PAGE_U, PAGE_W};

fn per_page(duration: Duration, pages: u32, iterations: u32) -> f64 {
    duration.as_nanos() as f64 / f64::from(pages) / f64::from(iterations)
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let pages = args
        .next()
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(|error| format!("invalid page count: {error}"))?
        .unwrap_or(256);
    let iterations = args
        .next()
        .map(|value| value.parse::<u32>())
        .transpose()
        .map_err(|error| format!("invalid iteration count: {error}"))?
        .unwrap_or(100);
    if pages == 0 || iterations == 0 {
        return Err("pages and iterations must both be non-zero".to_owned());
    }
    let slot_span = pages
        .checked_mul(MEMORY_PAGE_SIZE)
        .ok_or_else(|| "slot span overflow".to_owned())?;
    let backend_pages = pages
        .checked_mul(2)
        .and_then(|value| value.checked_add(8))
        .ok_or_else(|| "backend page count overflow".to_owned())?;

    let mut table = MemoryViewTable::new();
    table.configure(MemoryBackendConfig {
        backend_page_count: backend_pages,
        alloc_base_page: pages + 1,
        alloc_limit_page: backend_pages,
        user_arena_base: 0,
        slot_span,
        max_slots: 2,
    });
    let first_view = table
        .create_slot_view(0)
        .map_err(|error| format!("{error:?}"))?;
    let second_view = table
        .create_slot_view(1)
        .map_err(|error| format!("{error:?}"))?;
    let span = table
        .adopt_backend_span(0, pages)
        .map_err(|error| format!("{error:?}"))?;
    table
        .bind_global(0, pages, span, 0, PAGE_R)
        .map_err(|error| format!("{error:?}"))?;
    table
        .set_view_perm(first_view, 0, pages, PAGE_U | PAGE_R)
        .map_err(|error| format!("{error:?}"))?;
    let response_backend_page = pages
        .checked_mul(2)
        .ok_or_else(|| "response backend overflow".to_owned())?;
    let response_virtual_address = slot_span
        .checked_mul(2)
        .ok_or_else(|| "response virtual address overflow".to_owned())?;
    let response_span = table
        .adopt_backend_span(response_backend_page, 1)
        .map_err(|error| format!("{error:?}"))?;
    table
        .bind_global(
            response_virtual_address,
            1,
            response_span,
            0,
            PAGE_R | PAGE_W,
        )
        .map_err(|error| format!("{error:?}"))?;
    table
        .mark_kernel_only(response_virtual_address, 1)
        .map_err(|error| format!("{error:?}"))?;

    let mut clear_total = Duration::ZERO;
    let mut set_total = Duration::ZERO;
    for _ in 0..iterations {
        let started = Instant::now();
        black_box(
            table
                .clear_view_perm(first_view, 0, pages)
                .map_err(|error| format!("{error:?}"))?,
        );
        clear_total += started.elapsed();
        let started = Instant::now();
        black_box(
            table
                .set_view_perm(first_view, 0, pages, PAGE_U | PAGE_R)
                .map_err(|error| format!("{error:?}"))?,
        );
        set_total += started.elapsed();
    }

    let mut memory = GuestMemory::new(backend_pages as usize * MEMORY_PAGE_SIZE as usize);
    let mut batch_total = Duration::ZERO;
    for _ in 0..iterations {
        let started = Instant::now();
        let mut transaction = MemoryTransaction::begin(&table);
        transaction
            .stage_kernel_output(response_virtual_address, &[0u8; 32])
            .map_err(|status| format!("response staging failed: {status}"))?;
        transaction.commit(&mut table, &mut memory)?;
        batch_total += started.elapsed();
    }

    let alias_base = slot_span;
    let mut direct_map_total = Duration::ZERO;
    for _ in 0..iterations {
        let started = Instant::now();
        table
            .bind_global(alias_base, pages, span, 0, PAGE_R)
            .map_err(|error| format!("{error:?}"))?;
        table
            .set_view_perm(second_view, alias_base, pages, PAGE_U | PAGE_R)
            .map_err(|error| format!("{error:?}"))?;
        direct_map_total += started.elapsed();
        table
            .clear_view_perm(second_view, alias_base, pages)
            .map_err(|error| format!("{error:?}"))?;
        table
            .unbind_global(alias_base, pages)
            .map_err(|error| format!("{error:?}"))?;
    }

    let source = vec![0xA5; slot_span as usize];
    memory.write_bytes(0, &source)?;
    let copy_destination = slot_span;
    let mut copy_total = Duration::ZERO;
    for _ in 0..iterations {
        let started = Instant::now();
        let bytes = memory.read_bytes(0, slot_span as usize)?;
        memory.write_bytes(copy_destination, black_box(&bytes))?;
        copy_total += started.elapsed();
    }

    println!("T5-VM-09 memory benchmark");
    println!("backend=software-page-map pages={pages} iterations={iterations}");
    println!(
        "clear_ns_per_page={:.2}",
        per_page(clear_total, pages, iterations)
    );
    println!(
        "set_ns_per_page={:.2}",
        per_page(set_total, pages, iterations)
    );
    println!(
        "empty_batch_fixed_ns={:.2}",
        batch_total.as_nanos() as f64 / f64::from(iterations)
    );
    println!(
        "direct_map_ns_per_page={:.2}",
        per_page(direct_map_total, pages, iterations)
    );
    println!(
        "copy_ns_per_page={:.2}",
        per_page(copy_total, pages, iterations)
    );
    println!("tlb_sync=not-applicable (software backend has no TLB)");
    Ok(())
}
