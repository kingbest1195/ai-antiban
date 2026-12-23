// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = zastava_lib::tunnel::sidecar::run_tunnel_helper_cli(&args) {
        std::process::exit(code);
    }
    if let Some(code) = zastava_lib::tunnel::win_dns_journal::run_rollback_dns_journal_cli(&args) {
        std::process::exit(code);
    }
    if let Some(code) = zastava_lib::try_handle_early_cli_args(&args) {
        std::process::exit(code);
    }
    zastava_lib::run()
}
