pub mod app;
pub mod auth;
pub mod config;
pub mod deploy_binding;
pub mod describe;
pub mod descriptor;
pub mod domains;
pub mod init;
pub mod interactive;
pub mod key;
pub mod org;
pub mod ownership;
pub mod partner;
pub mod prepare;
pub mod template;
pub mod unlock_agent;
pub mod unlock_status;
pub mod update;
pub mod verify;

use std::time::Duration;

use clap::{Parser, Subcommand};

pub(crate) fn counted_progress(label: &str, completed: usize, total: usize) -> String {
    format!("{label}: {completed}/{total}")
}

pub(crate) fn timed_progress(label: &str, elapsed: Duration, timeout: Duration) -> String {
    format!(
        "[{} / {}] {label}",
        format_duration(elapsed),
        format_duration(timeout)
    )
}

pub(crate) fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

#[derive(Parser)]
#[command(
    name = "enclava",
    version = update::VERSION,
    about = "Deploy confidential apps in hardware-encrypted enclaves"
)]
pub struct Cli {
    /// Never prompt: take deterministic defaults or fail with the flag that
    /// replaces the prompt (also honored as env ENCLAVA_NO_INPUT: any value
    /// except a falsey one — empty, 0, f, false, n, no, off — disables prompts)
    #[arg(
        long,
        global = true,
        env = "ENCLAVA_NO_INPUT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    pub no_input: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create an account
    Signup(auth::SignupArgs),
    /// Authenticate with the platform
    Login(auth::LoginArgs),
    /// Show authenticated user and active organization
    Whoami(auth::WhoamiArgs),
    /// Clear the saved platform session
    Logout,
    /// Generate enclava.toml for manual deployment
    Init(init::InitArgs),
    /// Prepare this repository for Enclava deployment
    Prepare(prepare::PrepareArgs),
    /// Create a new app from enclava.toml
    Create(app::CreateArgs),
    /// Deploy or update an app
    Deploy(app::DeployArgs),
    /// Show live app status
    Status(app::StatusArgs),
    /// Stream app logs
    Logs(app::LogsArgs),
    /// Manage hosted log encryption keys
    #[command(subcommand)]
    LogKey(app::LogKeyCommand),
    /// Manage app configuration secrets
    #[command(subcommand)]
    Config(config::ConfigCommand),
    /// Manage hosted templates
    #[command(subcommand)]
    Template(template::TemplateCommand),
    /// Manage custom domains
    #[command(subcommand)]
    Domains(domains::DomainsCommand),
    /// First-time ownership claim (password mode)
    Claim(ownership::ClaimArgs),
    /// Unlock storage on restart (password mode)
    Unlock(ownership::UnlockArgs),
    /// Keep password-mode apps unlocked: re-unlock on restart from a local password file
    UnlockAgent(unlock_agent::UnlockAgentArgs),
    /// Show which apps are locked and whether this machine can verify it
    UnlockStatus(unlock_status::UnlockStatusArgs),
    /// Recover with BIP39 mnemonic (password mode)
    Recover(ownership::RecoverArgs),
    /// Change unlock password (password mode)
    ChangePassword(ownership::ChangePasswordArgs),
    /// Re-export the one-time recovery mnemonic over the attested ownership channel (password mode)
    ExportMnemonic(ownership::ExportMnemonicArgs),
    /// Manage auto-unlock
    #[command(subcommand)]
    AutoUnlock(ownership::AutoUnlockCommand),
    /// Rollback to a previous deployment
    Rollback(app::RollbackArgs),
    /// Destroy an app with confirmation
    Destroy(app::DestroyArgs),
    /// Manage the per-app cosign Fulcio signer identity
    #[command(subcommand)]
    Signer(app::SignerCommand),
    /// Manage the app's pinned TEE chip (cap#379)
    #[command(subcommand)]
    TeeChipPin(app::TeeChipPinCommand),
    /// Manage organizations
    #[command(subcommand)]
    Org(org::OrgCommand),
    /// Manage local recovery and deployment keys
    #[command(subcommand)]
    Key(key::KeyCommand),
    /// Sign, claim and unlock for a backend that holds an organization's keys (no login session)
    #[command(subcommand)]
    Partner(partner::PartnerCommand),
    /// Inspect a deployment descriptor (debug; phase 7 groundwork)
    #[command(subcommand)]
    Descriptor(descriptor::DescriptorCommand),
    /// Independently verify a live target or saved proof bundle
    Verify(verify::VerifyArgs),
    /// Observe what a live target or saved proof bundle contains (no appraisal)
    Describe(describe::DescribeArgs),
    /// Check for a newer CLI release and install it
    Update(update::UpdateArgs),
}

pub async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    interactive::set_no_input(cli.no_input);
    match cli.command {
        Command::Signup(args) => auth::signup(args).await,
        Command::Login(args) => auth::login(args).await,
        Command::Whoami(args) => auth::whoami(args).await,
        Command::Logout => auth::logout().await,
        Command::Init(args) => init::init(args).await,
        Command::Prepare(args) => prepare::prepare(args).await,
        Command::Create(args) => app::create(args).await,
        Command::Deploy(args) => app::deploy(args).await,
        Command::Status(args) => app::status(args).await,
        Command::TeeChipPin(cmd) => app::tee_chip_pin(cmd).await,
        Command::Logs(args) => app::logs(args).await,
        Command::LogKey(cmd) => app::log_key(cmd).await,
        Command::Config(cmd) => config::run(cmd).await,
        Command::Template(cmd) => template::run(cmd).await,
        Command::Domains(cmd) => domains::run(cmd).await,
        Command::Claim(args) => ownership::claim(args).await,
        Command::Unlock(args) => ownership::unlock(args).await,
        Command::UnlockAgent(args) => unlock_agent::run(args).await,
        Command::UnlockStatus(args) => unlock_status::run(args).await,
        Command::Recover(args) => ownership::recover(args).await,
        Command::ChangePassword(args) => ownership::change_password(args).await,
        Command::ExportMnemonic(args) => ownership::export_mnemonic(args).await,
        Command::AutoUnlock(cmd) => ownership::auto_unlock(cmd).await,
        Command::Rollback(args) => app::rollback(args).await,
        Command::Destroy(args) => app::destroy(args).await,
        Command::Signer(cmd) => app::signer(cmd).await,
        Command::Org(cmd) => org::run(cmd).await,
        Command::Key(cmd) => key::run(cmd).await,
        Command::Partner(cmd) => partner::run(cmd).await,
        Command::Descriptor(cmd) => descriptor::run(cmd).await,
        Command::Verify(args) => verify::run(args).await,
        Command::Describe(args) => describe::run(args).await,
        Command::Update(args) => update::run(args).await,
    }
}

/// Serializes tests that mutate process-global state (environment variables
/// or the working directory). The `commands` tree compiles only into the
/// `enclava` binary, so its tests run in their own process and share this
/// one lock; the library's tests use `enclava_cli::env_lock` in theirs.
#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_input_is_a_global_flag() {
        for argv in [
            vec!["enclava", "--no-input", "status"],
            vec!["enclava", "status", "--no-input"],
        ] {
            let label = argv.join(" ");
            let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(cli.no_input, "{label}");
        }
        let cli = Cli::try_parse_from(["enclava", "status"]).expect("default parses");
        assert!(!cli.no_input);
    }

    #[test]
    fn credential_flags_require_their_method() {
        assert!(
            Cli::try_parse_from(["enclava", "login", "--email-address", "a@example.com"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "enclava",
                "login",
                "--email",
                "--email-address",
                "a@example.com",
                "--password-file",
                "/tmp/p",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["enclava", "login", "--nostr", "--npub", "npub1x"]).is_ok());
        assert!(
            Cli::try_parse_from(["enclava", "login", "--nostr", "--nsec-file", "/tmp/n"]).is_ok()
        );
        assert!(Cli::try_parse_from(["enclava", "signup", "--npub", "npub1x"]).is_err());
        assert!(Cli::try_parse_from(["enclava", "signup", "--nostr", "--npub", "npub1x"]).is_ok());
        assert!(Cli::try_parse_from(["enclava", "login", "--replace-session"]).is_ok());
        assert!(Cli::try_parse_from(["enclava", "status", "--json"]).is_ok());
    }

    #[test]
    fn json_flags_parse_on_data_commands() {
        for argv in [
            vec!["enclava", "whoami", "--json"],
            vec!["enclava", "config", "get", "--json"],
            vec!["enclava", "log-key", "list", "--json"],
            vec!["enclava", "template", "list", "--json"],
            vec!["enclava", "domains", "list", "--json"],
            vec!["enclava", "key", "status", "--json"],
        ] {
            let label = argv.join(" ");
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{label}: {e}"));
        }
    }

    #[test]
    fn provider_flags_are_mutually_exclusive() {
        for argv in [
            vec!["enclava", "signup", "--email", "--nostr"],
            vec!["enclava", "login", "--email", "--nostr"],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "contradictory providers must fail at parse: {}",
                argv.join(" ")
            );
        }
    }

    #[test]
    fn deployment_progress_formats_counts_and_deadlines() {
        assert_eq!(
            counted_progress("Platform config", 7, 13),
            "Platform config: 7/13"
        );
        assert_eq!(
            timed_progress(
                "TEE boot: Pod Running",
                Duration::from_secs(134),
                Duration::from_secs(900),
            ),
            "[02:14 / 15:00] TEE boot: Pod Running"
        );
    }
}
