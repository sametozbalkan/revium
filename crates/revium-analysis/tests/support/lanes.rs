//! Independent static compiler control for logical shifts and masking.
#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn channel(pixel: u32, other: u32) -> u32 {
    ((pixel >> 9) & 0x3ff) | (other << 10)
}
