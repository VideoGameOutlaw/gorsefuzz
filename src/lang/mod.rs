//! The target language: parser, compiler to instrumented bytecode, and VM.

pub mod compiler;
pub mod parser;
pub mod vm;

#[cfg(test)]
mod tests;
