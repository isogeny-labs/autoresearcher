//! Native CLI entry point for `autoresearcher`.

use autoresearcher::adherence_cli::run_audit_cli;
use autoresearcher::parity::run_parity_cli;
use autoresearcher::runner_labels::run_runner_labels_cli;
use std::io::Write as _;
use std::process::ExitCode;

const USAGE: &str = "\
Usage: autoresearcher <command> [arguments...]

Commands:
  audit          Adherence and coverage audit engine (adherence-audit/v1)
  parity         Check repository checkout against docs/shared-code.lock.json
  runner-labels  Enforce self-hosted GitHub Actions workflow runner policy
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        let _ = std::io::stdout().write_all(USAGE.as_bytes());
        return ExitCode::SUCCESS;
    }

    let (code, stdout, stderr) = match args[0].as_str() {
        "audit" | "adherence-audit" => {
            let out = run_audit_cli(&args[1..]);
            (out.exit_code, out.stdout, out.stderr)
        }
        "parity" | "check-lab-parity" => {
            let out = run_parity_cli(&args[1..]);
            (out.exit_code, out.stdout, out.stderr)
        }
        "runner-labels" | "check-runner-labels" => {
            let out = run_runner_labels_cli(&args[1..]);
            (out.exit_code, out.stdout, out.stderr)
        }
        other => {
            let _ = writeln!(
                std::io::stderr(),
                "autoresearcher: unknown command '{other}'\n{USAGE}"
            );
            return ExitCode::from(2);
        }
    };

    if !stdout.is_empty() {
        let _ = std::io::stdout().write_all(stdout.as_bytes());
    }
    if !stderr.is_empty() {
        let _ = std::io::stderr().write_all(stderr.as_bytes());
    }
    ExitCode::from((code.clamp(0, 255)) as u8)
}
