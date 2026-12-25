//! Minimal one-shot privileged sidecar entrypoint for Krait.

use std::path::PathBuf;

use clap::Parser;
use krait_elevate::dispatch::run_file_exchange;
use krait_platform::native_platform;

#[derive(Debug, Parser)]
#[command(
    name = "krait-elevate",
    about = "Scoped one-shot elevation helper for Krait"
)]
struct Args {
    /// Path to the pre-created JSON request file.
    #[arg(long = "request-file")]
    request_file: PathBuf,

    /// Path to the JSON response file.
    #[arg(long = "response-file")]
    response_file: PathBuf,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let platform = native_platform();
    run_file_exchange(&args.request_file, &args.response_file, &platform)
}
