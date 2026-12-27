#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    auto_mas_installer::application::main()
}
