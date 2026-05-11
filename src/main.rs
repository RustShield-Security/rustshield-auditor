use std::process::ExitCode;

fn main() -> ExitCode {
    match rustshield_field_auditor::cli::run(std::env::args()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
