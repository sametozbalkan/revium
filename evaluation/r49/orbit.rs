#![no_std]

#[unsafe(no_mangle)]
pub extern "C" fn orbit_drift(a: u32, b: u32) -> u32 {
    a.wrapping_mul(9)
        .wrapping_sub(b.wrapping_mul(4))
        .wrapping_add(0x29)
}

#[unsafe(no_mangle)]
pub extern "C" fn orbit_apogee(a: u32, b: u32) -> u32 {
    let p = (a & 0xFFFF).wrapping_add(b & 0xFFFF);
    let q = a.wrapping_shr(16).wrapping_add(b.wrapping_shr(16));
    if p >= q {
        p.wrapping_sub(q).wrapping_shl(4) ^ a
    } else {
        q.wrapping_sub(p).wrapping_mul(3).wrapping_add(b)
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn orbit_phase(a: u32, b: u32) -> u32 {
    let steps = (b & 7).wrapping_add(1);
    let mut x = a;
    let mut y = b ^ 0x4D2B;
    let mut i: u32 = 0;
    while i < steps {
        x = x.rotate_left(5).wrapping_add(y ^ i);
        y = y.wrapping_mul(3).wrapping_add(1);
        i = i.wrapping_add(1);
    }
    x
}

#[unsafe(no_mangle)]
pub extern "C" fn orbit_impulse(a: u32, b: u32) -> u32 {
    let prod = (a as u64).wrapping_mul(b as u64);
    let hi = prod.wrapping_shr(32) as u32;
    let lo = prod as u32;
    let s = (a ^ b) & 31;
    hi.wrapping_add(0x2B5D7F13).rotate_right(s) ^ lo
}
