//! Tests: one path a line on stdin, 1 = left out. Not installed.
use std::io::Read;
fn main() {
    let mut b = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut b);
    for l in b.split(|c| *c == 0) {
        println!("{}", u8::from(sectop_system::places::skipped(l)));
    }
}
