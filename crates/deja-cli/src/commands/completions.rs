//! `deja completions <shell>` — print a shell completion script generated from the CLI definition.

use clap::CommandFactory;

use crate::CliDeps;
use crate::cli::{Cli, CompletionsArgs};
use crate::exit_codes::EXIT_OK;

pub fn run(args: &CompletionsArgs, deps: &CliDeps) -> u8 {
    let mut script = Vec::new();
    clap_complete::generate(args.shell, &mut Cli::command(), "deja", &mut script);
    deps.output.write_stdout(&String::from_utf8_lossy(&script));
    EXIT_OK
}
