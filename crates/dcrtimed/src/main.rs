// Copyright (c) 2026 The dcrtime-rs developers
// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! `dcrtimed` binary entrypoint.

use std::env;
use std::process::ExitCode;
use std::sync::Arc;

use dcrtimed::config::{Config, DEFAULT_LOG_FILENAME, LoadOutcome};
use dcrtimed::logging::{Logger, Subsystem};
use dcrtimed::server::DcrtimedServer;
use dcrtimed::subcommands::try_run_subcommand;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    if let Some(first) = args.first()
        && let Some(res) = try_run_subcommand(first, &args[1..])
    {
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("dcrtimed {first}: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let cfg = match Config::load(&args) {
        Ok(LoadOutcome::PrintAndExit(msg)) => {
            print!("{msg}");
            return ExitCode::SUCCESS;
        }
        Ok(LoadOutcome::Run(cfg)) => *cfg,
        Err(err) => {
            eprintln!("dcrtimed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("dcrtimed: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run_daemon(cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dcrtimed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_daemon(cfg: Config) -> Result<(), String> {
    let logger = Arc::new(Logger::new(true));
    logger.apply_debug_level(&cfg.debug_level)?;

    let log_file = cfg.log_dir.join(DEFAULT_LOG_FILENAME);
    if let Err(err) = logger.init_rotator(&log_file) {
        return Err(format!(
            "initialize log rotator at {}: {err}",
            log_file.display()
        ));
    }

    logger.info(
        Subsystem::Dcrt,
        &format!("dcrtimed version {}", dcrtimed::APP_VERSION),
    );

    let server = DcrtimedServer::start(cfg, Arc::clone(&logger), None).await?;
    wait_for_shutdown_signal().await;
    logger.info(Subsystem::Dcrt, "Interrupt signal received; shutting down");
    server.shutdown().await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                let _ = sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = ctrl_c => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
