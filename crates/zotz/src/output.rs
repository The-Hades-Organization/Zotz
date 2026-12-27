//! What the commands print. These macros take the place of the standard ones in the whole crate: ids, names and paths come
//! from files that someone else may have written, and must not send sequences to the terminal. Line breaks and tabs stay,
//! and a JSON document is still the same document (see `zotz_spec::text::for_terminal`).

macro_rules! println {
    ($($message:tt)*) => {
        ::std::println!("{}", ::zotz_spec::text::for_terminal(&::std::format_args!($($message)*).to_string()))
    };
}

macro_rules! print {
    ($($message:tt)*) => {
        ::std::print!("{}", ::zotz_spec::text::for_terminal(&::std::format_args!($($message)*).to_string()))
    };
}

macro_rules! eprintln {
    ($($message:tt)*) => {
        ::std::eprintln!("{}", ::zotz_spec::text::for_terminal(&::std::format_args!($($message)*).to_string()))
    };
}
