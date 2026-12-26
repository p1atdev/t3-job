use std::process::ExitCode;

use clap::Parser;
use t3_job::cli::{Cli, run};

fn main() -> ExitCode {
    // Enforce restrictive umask (077) for any newly created state/SQLite WAL/SHM files.
    #[expect(
        unsafe_code,
        reason = "set restrictive process umask (077) at single-threaded startup"
    )]
    // SAFETY: umask is always safe to call at single-threaded process startup.
    unsafe {
        libc::umask(0o077);
    }

    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(u8::try_from(code & 0xff).unwrap_or(1)),
        Err(err) => {
            eprintln!("t3-job: {err:#}");
            ExitCode::FAILURE
        }
    }
}
