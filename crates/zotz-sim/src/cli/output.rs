//! The messages of the command line on their way to a terminal.

/// `eprintln!` for this module and the ones below it: a message can quote a file, and a file must not send sequences to
/// the terminal.
macro_rules! eprintln {
    ($($message:tt)*) => {
        ::std::eprintln!("{}", ::zotz_spec::text::for_terminal(&::std::format_args!($($message)*).to_string()))
    };
}
