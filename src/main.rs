use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use youju::addr::normalize_address;
use youju::config::{find_config, write_default_config, Config};
use youju::serve_forever;
use youju::store::Store;

#[derive(Parser, Debug)]
#[command(
    name = "youju",
    version,
    about = "Self-hosted POP3/SMTP mail server (邮局). No web interface."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run SMTP, submission, and POP3 listeners.
    Serve {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Write a default config file and initialize the data directory.
    Init {
        #[arg(short, long, default_value = "youju.toml")]
        config: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        #[arg(long, default_value = "localhost")]
        domain: String,
        #[arg(long)]
        force: bool,
    },
    /// Manage local mailbox accounts.
    User {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        command: UserCmd,
    },
    /// Load and validate a config file.
    CheckConfig {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum UserCmd {
    /// Create a mailbox user.
    Add {
        address: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Change a user's password.
    Passwd {
        address: String,
        #[arg(long)]
        password: Option<String>,
    },
    /// Delete a user account. Mail files are left on disk.
    Delete { address: String },
    /// List mailbox users.
    List,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config } => {
            let path = find_config(config.as_deref())?;
            let cfg = Config::load(&path)
                .with_context(|| format!("failed to load {}", path.display()))?;
            serve_forever(cfg).await?;
        }
        Commands::Init {
            config,
            data_dir,
            domain,
            force,
        } => {
            if config.exists() && !force {
                bail!(
                    "{} already exists; pass --force to overwrite",
                    config.display()
                );
            }
            let cfg = write_default_config(&config, &data_dir, &domain)?;
            let store = Store::open(&cfg)?;
            println!("wrote {}", config.display());
            println!("data directory {}", store.data_dir().display());
            println!(
                "create a user with: youju user --config {} add alice@{}",
                config.display(),
                domain
            );
        }
        Commands::User { config, command } => {
            let path = find_config(config.as_deref())?;
            let cfg = Config::load(&path)?;
            let store = Store::open(&cfg)?;
            match command {
                UserCmd::Add { address, password } => {
                    let address = qualify(&address, cfg.default_domain())?;
                    let password = read_password(password, true)?;
                    let created = store.add_user(&address, &password)?;
                    println!("created {created}");
                }
                UserCmd::Passwd { address, password } => {
                    let address = qualify(&address, cfg.default_domain())?;
                    let password = read_password(password, true)?;
                    let updated = store.set_password(&address, &password)?;
                    println!("updated password for {updated}");
                }
                UserCmd::Delete { address } => {
                    let address = qualify(&address, cfg.default_domain())?;
                    let deleted = store.delete_user(&address)?;
                    println!("deleted {deleted}");
                }
                UserCmd::List => {
                    for user in store.list_users()? {
                        println!("{user}");
                    }
                }
            }
        }
        Commands::CheckConfig { config } => {
            let path = find_config(config.as_deref())?;
            let cfg = Config::load(&path)?;
            println!("config {} is valid", path.display());
            println!("bind {}", cfg.bind);
            println!(
                "ports smtp={} submission={} pop3={}",
                cfg.smtp_port, cfg.submission_port, cfg.pop3_port
            );
            println!("domains {}", cfg.domains.join(", "));
            println!(
                "tls {}",
                if cfg.tls_enabled() {
                    "enabled"
                } else {
                    "disabled"
                }
            );
        }
    }
    Ok(())
}

fn qualify(address: &str, default_domain: &str) -> anyhow::Result<String> {
    if address.contains('@') {
        Ok(normalize_address(address)?)
    } else {
        Ok(normalize_address(&format!("{address}@{default_domain}"))?)
    }
}

fn read_password(explicit: Option<String>, confirm: bool) -> anyhow::Result<String> {
    if let Some(password) = explicit {
        if password.is_empty() {
            bail!("password must not be empty");
        }
        return Ok(password);
    }
    if let Ok(password) = std::env::var("YOUJU_PASSWORD") {
        if password.is_empty() {
            bail!("YOUJU_PASSWORD is empty");
        }
        return Ok(password);
    }
    let password = rpassword::prompt_password("Password: ")?;
    if password.is_empty() {
        bail!("password must not be empty");
    }
    if confirm {
        let again = rpassword::prompt_password("Confirm password: ")?;
        if again != password {
            bail!("passwords do not match");
        }
    }
    let _ = io::stdout().flush();
    Ok(password)
}
