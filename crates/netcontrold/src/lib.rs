pub mod cli;
pub mod discord;
pub mod drop_export;
pub mod dynamic_dns;
pub mod health;
pub mod host_system;
pub mod http;
pub mod identity;
pub mod local_control;
pub mod logs;
pub mod mqtt;
mod mqtt_flow;
mod mqtt_host;
mod mqtt_stats;
mod private_store;
pub mod processes;
pub mod provision;
pub mod provision_network;
pub mod sando;
pub mod ssh;
pub mod updates;
pub mod watchdog;

pub(crate) async fn wait_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}
