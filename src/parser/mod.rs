//! Internal parsing machinery: the [`Scanner`] cursor, shared grammar
//! helpers, and message-level parsing.

mod common;
mod message;
mod scanner;

pub(crate) use common::{
    escape_quoted, is_token_char, is_word_char, parse_complete, percent_decode, percent_encode,
    unescape_quoted,
};

pub(crate) use message::parse_message;
pub(crate) use scanner::Scanner;
