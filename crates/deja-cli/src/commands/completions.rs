//! `deja completions <shell>` — print a shell completion script generated from the CLI definition.

use clap::CommandFactory;

use crate::CliDeps;
use crate::cli::{Cli, CompletionsArgs};
use crate::exit_codes::{EXIT_FAILURE, EXIT_OK};

pub fn run(args: &CompletionsArgs, deps: &CliDeps) -> u8 {
    let mut script = Vec::new();
    clap_complete::generate(args.shell, &mut Cli::command(), "deja", &mut script);
    // The output usually goes to a file that a shell loads later, so a cut-off script must not pass.
    match deps
        .output
        .try_write_stdout(&String::from_utf8_lossy(&script))
    {
        Ok(()) => EXIT_OK,
        Err(err) => {
            deps.output
                .writeln_stderr(&format!("error: could not write completions: {err}"));
            EXIT_FAILURE
        }
    }
}
