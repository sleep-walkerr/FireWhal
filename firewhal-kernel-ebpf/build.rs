// SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-only
// Copyright (c) 2025-2026 Paxton Walker

//! Ties the eBPF object to the installed `bpf-linker`: cargo does not know that
//! the linker is an input of this crate, so without this script a new linker
//! version would leave the old object in place.

fn main() {
    match which::which("bpf-linker") {
        Ok(linker) => println!("cargo:rerun-if-changed={}", linker.display()),
        Err(error) => panic!("bpf-linker is needed to build the eBPF programs: {error}"),
    }
}
