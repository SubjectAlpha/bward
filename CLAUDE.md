# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`bward` is a Rust binary crate (edition 2024), currently a fresh `cargo new` skeleton with no dependencies and a hello-world `main.rs`. There is no architecture to describe yet — update this file once real structure exists.

## Commands

- Build: `cargo build` (release: `cargo build --release`)
- Run: `cargo run`
- Test: `cargo test` — single test: `cargo test <name>` — single test with output: `cargo test <name> -- --nocapture`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Format: `cargo fmt` (check only: `cargo fmt --check`)

## Notes

- Edition 2024 requires a recent Rust toolchain (1.85+).
