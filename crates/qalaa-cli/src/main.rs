use qalaa_cli::{CliError, Env, parse, run};
use std::process::ExitCode;
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match parse(&args) {
        Ok(cmd) => run(cmd, &Env::from_process(), Duration::from_secs(2)).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            if let CliError::DeploymentFailed {
                json: Some(out), ..
            } = &e
            {
                print!("{out}");
            }
            eprintln!("qalaa: {e}");
            if matches!(e, CliError::Usage(_)) {
                eprintln!("Try: qalaa --help");
            }
            ExitCode::from(e.exit_code())
        }
    }
}
