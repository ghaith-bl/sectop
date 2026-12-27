//! Tests: one look below a folder, the report on stdout. Not installed.
use std::path::PathBuf;
use std::time::Duration;
fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap_or_default());
    let mut buf = vec![0; 65536];
    let g = [
        ("root", sectop_system::scan::scan(sectop_system::places::ROOT, &root, &mut buf)),
        ("other", sectop_system::scan::scan(sectop_system::places::OTHER, &root, &mut buf)),
    ];
    println!("{}", sectop_system::report::json(Duration::ZERO, &g));
}
