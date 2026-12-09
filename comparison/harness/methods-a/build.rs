// Builds the escrow guest with the local RISC Zero toolchain (no Docker), so
// its image id differs from the one Gateway pins for its Docker build.
fn main() {
    risc0_build::embed_methods();
}
