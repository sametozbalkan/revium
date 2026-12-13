//! Rust compiler control for the owned R3 word expression.
#![forbid(unsafe_code)]

#[inline(never)]
pub fn preview_mix(a: u32, b: u32) -> u32 {
    a.wrapping_sub(b) ^ b
}
