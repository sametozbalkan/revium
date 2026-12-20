#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_grid_axis(row: u32, column: u32) -> u32 {
    (row << 2).wrapping_add(column).wrapping_add(41)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_grid_mix(tile: u32, marks: u32) -> u32 {
    !(tile ^ marks).wrapping_mul(43)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_grid_choice(cell: u32, offset: u32) -> u32 {
    match cell.wrapping_add(offset) & 3 {
        0 => 13,
        1 => 53,
        2 => 37,
        _ => 89,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_grid_product_tile(base: u32, factor: u32) -> u32 {
    ((u64::from(base) * u64::from(factor)) >> 32) as u32
}
