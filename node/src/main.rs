use std::sync::Arc;
use std::time::Duration;

use cockatiel_node::config::Config;
use cockatiel_node::identity::{EpochStore, Identity};
use cockatiel_node::protocol::{SessionOutcome, run_session};
use cockatiel_node::runtime::{NodeCore, stop_all};
use cockatiel_node::tls_identity::TlsIdentity;
use tokio::sync::watch;

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}

async fn sleep_or_shutdown(duration: Duration, rx: &mut watch::Receiver<bool>) {
    let mut rx = rx.clone();
    tokio::select! {
        _ = tokio::time::sleep(duration) => {}
        _ = wait_shutdown(&mut rx) => {}
    }
}

fn spawn_signal_task(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = match signal(SignalKind::terminate()) {
                Ok(sig) => sig,
                Err(_) => return,
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .init();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let print_fingerprint = raw_args.iter().any(|a| a == "--fingerprint" || a == "print-fingerprint");
    let args: Vec<String> = raw_args
        .into_iter()
        .filter(|a| a != "--fingerprint" && a != "print-fingerprint")
        .collect();
    let config = match Config::load_from_args(args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("cockatiel-node: {e}");
            std::process::exit(2);
        }
    };

    if let Err(e) = std::fs::create_dir_all(&config.data_dir) {
        eprintln!(
            "cockatiel-node: create data dir {}: {e}",
            config.data_dir.display()
        );
        std::process::exit(1);
    }

    let identity = match Identity::load(
        &config.data_dir,
        config.node_id_override.as_deref(),
        &config.node_name,
    ) {
        Ok(identity) => identity,
        Err(e) => {
            eprintln!("cockatiel-node: initialize identity: {e}");
            std::process::exit(1);
        }
    };

    let tls_identity = match TlsIdentity::load_or_create(&config.data_dir, &identity.node_id) {
        Ok(tls) => tls,
        Err(e) => {
            eprintln!("cockatiel-node: initialize TLS identity: {e}");
            std::process::exit(1);
        }
    };
    if print_fingerprint {
        println!("sha256:{}", tls_identity.fingerprint_hex);
        return;
    }

    let epoch = EpochStore::load(config.engine_epoch_file.clone());
    let listen = config.listen;
    let outbound_enabled = config.outbound_enabled();
    tracing::info!(
        node_id = %identity.node_id,
        node_boot_id = %identity.node_boot_id,
        name = %identity.name,
        engine = %format!("wss://{}:{}", config.engine_ip, config.engine_port),
        listen = %listen.map(|a| a.to_string()).unwrap_or_else(|| "off".into()),
        outbound = outbound_enabled,
        data_dir = %config.data_dir.display(),
        tls_fingerprint = %format!("sha256:{}", tls_identity.fingerprint_hex),
        "starting cockatiel-node (paste tls_fingerprint into engine COCKATIEL_NODE_FINGERPRINTS)"
    );

    let core = Arc::new(NodeCore::new(config, identity, epoch));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    spawn_signal_task(shutdown_tx.clone());

    if let Some(addr) = listen {
        match core.listener.start(&core, addr).await {
            Ok(bound) => tracing::info!(%bound, "inbound node listener started"),
            Err(e) => {
                eprintln!("cockatiel-node: start listener: {e}");
                tracing::error!(error = %e, "start listener failed");
                std::process::exit(1);
            }
        }
    }

    if outbound_enabled {
        let mut backoff_ms: u64 = 500;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let mut watch_rx = shutdown_rx.clone();
            let outcome = tokio::select! {
                _ = wait_shutdown(&mut watch_rx) => None,
                res = run_session(core.clone(), shutdown_rx.clone()) => Some(res),
            };
            if *shutdown_rx.borrow() {
                break;
            }
            match outcome {
                None => continue,
                Some(Ok(SessionOutcome::Shutdown)) => break,
                Some(Ok(SessionOutcome::Disconnected)) => {
                    tracing::info!("node link disconnected; reconnecting");
                    backoff_ms = 500;
                    sleep_or_shutdown(Duration::from_millis(backoff_ms), &mut shutdown_rx).await;
                }
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "node link session failed; retrying");
                    sleep_or_shutdown(Duration::from_millis(backoff_ms), &mut shutdown_rx).await;
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(30_000);
                }
            }
        }
    } else {
        wait_shutdown(&mut shutdown_rx).await;
    }

    core.listener.stop().await;
    tracing::info!("stopping module processes");
    stop_all(&core, true, 2).await;
    tracing::info!("cockatiel-node exiting");
}
