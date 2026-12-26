use clap::Parser;
use ng_seed::SeedArgs;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = SeedArgs::parse();
    let node = args.start().await?;
    let result = async {
        if !args.no_relay {
            node.wait_for_relay().await;
        }
        println!(
            "label: {}\nnode: {}\nticket: {}",
            args.label,
            node.node_id(),
            node.ticket(None).await?.encode()?
        );
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::select! {r=tokio::signal::ctrl_c()=>r?,_=term.recv()=>{}}
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
        Ok::<_, ng_p2p::P2pError>(())
    }
    .await;
    node.shutdown().await?;
    result?;
    Ok(())
}
