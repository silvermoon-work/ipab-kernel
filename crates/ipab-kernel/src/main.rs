//! IPAB 1.0.0 Microkernel Daemon binary.

fn main() {
    println!(
        "ipab-kernel {} (ABI {})",
        env!("CARGO_PKG_VERSION"),
        ipab_protocol::ABI_VERSION
    );
}
