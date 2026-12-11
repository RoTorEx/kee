pub mod audit;
#[cfg(target_os = "macos")]
pub mod broker;
pub mod config;
#[cfg(target_os = "macos")]
pub mod gui_add;
#[cfg(target_os = "macos")]
pub mod gui_dialogs;
pub mod http_proxy;
pub mod input;
pub mod mappings;
pub mod read;
#[cfg(target_os = "macos")]
pub mod session;
pub mod transfer;
#[cfg(target_os = "macos")]
pub mod tui;
pub mod ui;
pub mod vault;

#[cfg(test)]
#[path = "../tests/native/cases.rs"]
mod native_tests;

#[cfg(test)]
#[path = "../tests/native/read_cases.rs"]
mod native_read_tests;
