use clap::{Parser, ValueEnum};
use extrablock::config::{resolve_app_dir, DnsMode, OutputFormat, DEFAULT_CONFIG_NAME};
use extrablock::error::CombinerError;
use extrablock::fetch::check_sources_reachability;
use extrablock::private_links::{fill_config, load_secrets, redact_files};
use extrablock::{combine_blocklists, CombineOptions};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliDnsMode {
    Auto,
    Udp,
    Doh,
}

impl From<CliDnsMode> for DnsMode {
    fn from(m: CliDnsMode) -> Self {
        match m {
            CliDnsMode::Auto => DnsMode::Auto,
            CliDnsMode::Udp => DnsMode::Udp,
            CliDnsMode::Doh => DnsMode::Doh,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOutputFormat {
    Domains,
    Hosts,
    Adblock,
}

impl From<CliOutputFormat> for OutputFormat {
    fn from(f: CliOutputFormat) -> Self {
        match f {
            CliOutputFormat::Domains => OutputFormat::Domains,
            CliOutputFormat::Hosts => OutputFormat::Hosts,
            CliOutputFormat::Adblock => OutputFormat::Adblock,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliLogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

impl CliLogLevel {
    fn as_str(self) -> &'static str {
        match self {
            CliLogLevel::Debug => "DEBUG",
            CliLogLevel::Info => "INFO",
            CliLogLevel::Warning => "WARNING",
            CliLogLevel::Error => "ERROR",
        }
    }
}

/// Combine multiple DNS/Adblock blocklists, deduplicate, and prune dead domains.
#[derive(Debug, Parser)]
#[command(name = "extrablock", version, about)]
struct Cli {
    /// Path to config.json
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,

    /// Skip live DNS resolution checks
    #[arg(long = "no-dns")]
    no_dns: bool,

    /// DNS transport mode
    #[arg(long = "dns-mode", value_enum)]
    dns_mode: Option<CliDnsMode>,

    /// Output format override
    #[arg(short = 'f', long = "format", value_enum)]
    format: Option<CliOutputFormat>,

    /// Abort if any source fails to download
    #[arg(long = "strict")]
    strict: bool,

    /// Check all configured blocklist URLs for reachability and exit
    #[arg(long = "check-sources", conflicts_with = "prune_dead_sources")]
    check_sources: bool,

    /// Remove unreachable blocklist URLs from config.json and exit
    #[arg(long = "prune-dead-sources", conflicts_with = "check_sources")]
    prune_dead_sources: bool,

    /// Fill ${SECRET_NAME} placeholders in config.json from SECRETS_JSON or env vars and exit
    #[arg(long = "fill-secrets", conflicts_with_all = ["check_sources", "prune_dead_sources", "redact"])]
    fill_secrets: bool,

    /// Replace secret values/URL variants in the given file(s) with *** and exit
    #[arg(long = "redact", num_args = 1.., conflicts_with_all = ["check_sources", "prune_dead_sources", "fill_secrets"])]
    redact: Option<Vec<PathBuf>>,

    /// Override logging verbosity
    #[arg(long = "log-level", value_enum)]
    log_level: Option<CliLogLevel>,

    /// Top-domains file (.txt/.csv/.gz/.zip) or URL, or 'cisco'
    #[arg(long = "top-domains")]
    top_domains: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let app_dir = resolve_app_dir();
    let config_path = cli
        .config
        .unwrap_or_else(|| app_dir.join(DEFAULT_CONFIG_NAME));

    let interrupt_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&interrupt_flag);
    let _ = ctrlc::set_handler(move || {
        flag_clone.store(true, Ordering::SeqCst);
    });

    if cli.fill_secrets {
        let secrets = load_secrets();
        return match fill_config(&config_path, &secrets) {
            Ok(missing) => {
                for name in &missing {
                    println!("::warning::Secret {name} is not set, so the list that uses it was skipped this run.");
                }
                println!(
                    "Filled private links in {}; {} secret(s) missing.",
                    config_path.display(),
                    missing.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("[ERROR] {err}");
                ExitCode::from(1)
            }
        };
    }

    if let Some(files) = cli.redact {
        let secrets = load_secrets();
        let changed = redact_files(&files, &secrets);
        println!("Removed private links from {changed} file(s).");
        return ExitCode::SUCCESS;
    }

    if cli.check_sources || cli.prune_dead_sources {
        return match check_sources_reachability(&config_path, cli.prune_dead_sources) {
            Ok((_alive, dead)) => {
                if interrupt_flag.load(Ordering::Relaxed) {
                    ExitCode::from(130)
                } else if dead > 0 && !cli.prune_dead_sources {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                if interrupt_flag.load(Ordering::Relaxed) {
                    ExitCode::from(130)
                } else {
                    eprintln!("[ERROR] {err}");
                    ExitCode::from(1)
                }
            }
        };
    }

    let opts = CombineOptions {
        no_dns: cli.no_dns,
        dns_mode: cli.dns_mode.map(Into::into),
        output_format: cli.format.map(Into::into),
        strict: cli.strict,
        log_level: cli.log_level.map(|l| l.as_str().to_string()),
        top_domains_file: cli.top_domains,
    };

    match combine_blocklists(&config_path, &opts, Some(interrupt_flag)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CombinerError::Interrupted) => {
            eprintln!("\nInterrupted by user.");
            ExitCode::from(130)
        }
        Err(err) => {
            eprintln!("\n[ERROR] {err}");
            ExitCode::from(1)
        }
    }
}
