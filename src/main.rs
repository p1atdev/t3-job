use std::process::ExitCode;

use clap::Parser;
use t3_job::cli::{Cli, run};

fn main() -> ExitCode {
    // Enforce restrictive umask (077) for any newly created state/SQLite WAL/SHM files.
    // SAFETY: umask is always safe to call at single-threaded process startup.
    unsafe {
        libc::umask(0o077);
    }

    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from((code & 0xff) as u8),
        Err(err) => {
            eprintln!("t3-job: {err:#}");
            ExitCode::FAILURE
        }
    }
}
