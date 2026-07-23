mod config;
mod fingerprint;
mod http_sender;
mod spoa;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let cfg = config::Config::from_cli()?;
    spoa::run(cfg).await
}
