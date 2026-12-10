use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use alloy_primitives::{Address, B256};
use alloy_signer::SignerSync;
use alloy_signer_local::LocalSigner;
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use console::Term;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Password, Select};
use directories::BaseDirs;
use hex;
use indicatif::{ProgressBar, ProgressStyle};
use rand::Rng;
use solana_sdk::{
    pubkey::Pubkey,
    signature::{read_keypair_file, Keypair, Signer},
};
use solana_system_interface::instruction::transfer;
use swig_sdk::{
    authority::{ed25519::CreateEd25519SessionAuthority, AuthorityType},
    swig::SwigWithRoles,
    types::UpdateAuthorityData,
    ClientRole, Permission, RecurringConfig, SwigError, SwigWallet,
};

const TOKEN_2022_PROGRAM_ID: Pubkey =
    Pubkey::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

mod commands;
mod config;
mod interactive;

use commands::run_command_mode;
use config::SwigConfig;
use interactive::run_interactive_mode;

const LOGO: &str = r#"
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@@@@@@@@P!.       :!P@@@@@@@@@@@@@@@@@@B5YYPB@@@@@@@BGGG#@@@@@@@@@@GG#@@@#GGB@@@@@@@BP5JYPG@@@@@@@@@
@@@@@#^   ~YGGPY7:    ~@@@@@@@@@@@@@@?        ?@@@P      Y@@@@@@@B    5@@?  :@@@@P~.        :Y@@@@@@
@@@@7    .@@@@@@@@@B^   Y@@@@@@@@@@@5   P@@B\ 7#@J P@    B@#  !@@7   .@@?   :@@@^   ?G#@#BY: ^G@@@@@
@@@?        ..:7P@@@@P   P@@@@@@@@@@#.   7PB@@@@#  @?  :#@P     G@@G: .@@?  :@@~  .#@@@@@@@@@@@@@@@@
@@@               7@@@~  .@@@@@@@@@@@@5^     ^P@@PB@. ?@@!   7#. @@@@  @@?  :@@.  7@@@@G     :.?@@@@
@@@                 ~~   .@@@@@@@@@@@B@@@#G7   Y@@@Y G@G.  .G@:  G@@@ 5@@?  :@@~  .#@@@#???7   J@@@@
@@@7                     5@@@@@@@@@#:  Y#@@B   ?@@@  P7   7@@^   .YJ J@@@?  :@@@^   ?B#@@#P:  !@@@@@
@@@@!                   J@@@@@@@@@@@B~       .7@@@@7    :B@@@:      G@@@@?  :@@@@5^         ^P@@@@@@
@@@@@G:               ^#@@@@@@@@@@@@@@@G   .:@@@@@@@B  B@@@@@@    #@@@@@@?  :@@@@@@@G.....G#@@@@@@@@
@@@@@@@#J^.       .~5@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
"#;

#[derive(Parser, Debug)]
#[command(
    name = "swig",
    about = "SWIG CLI - A command-line interface for the SWIG wallet",
    version
)]
pub struct SwigCli {
    #[arg(short = 'c', long, help = "Path to Solana config file")]
    pub config: Option<String>,

    #[arg(short = 'k', long, help = "Path to keypair file")]
    pub keypair: Option<String>,

    #[arg(short = 'u', long, help = "RPC URL")]
    pub rpc_url: Option<String>,

    #[arg(short = 'i', long, help = "Use interactive mode")]
    pub interactive: bool,

    #[arg(short = 's', long, help = "Save current authority settings as default")]
    pub save_config: bool,

    /// Ed25519 keypair file for an active session when using a session role.
    #[arg(long, global = true)]
    pub session_keypair: Option<PathBuf>,

    /// Maximum age in slots for a newly created root session role.
    #[arg(long, global = true, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..))]
    pub session_max_slots: u64,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Create a new SWIG wallet
    Create {
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(short, long = "swig-id")]
        id: Option<String>,
    },
    /// Add a new authority to a wallet
    AddAuthority {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        // New authority
        #[arg(short, long)]
        new_authority: Option<String>,
        #[arg(long)]
        new_authority_type: Option<String>,
        /// Maximum session duration in slots for a new session authority.
        #[arg(long)]
        max_session_slots: Option<u64>,
        /// Permission JSON objects; repeat the flag or pass several values
        #[arg(short, long, value_parser, num_args = 1..)]
        permissions: Vec<String>,
    },
    /// Remove an authority from a wallet
    RemoveAuthority {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        /// Authority to remove: a base58 pubkey for Ed25519 roles, or a hex
        /// public key for Secp256k1/Secp256r1 roles
        #[arg(short, long)]
        remove_authority: Option<String>,
        /// Type of the authority to remove (default Ed25519)
        #[arg(long)]
        remove_authority_type: Option<String>,
    },
    /// Update an existing authority in a wallet
    UpdateAuthority {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        // Authority to update
        #[arg(long)]
        authority_to_update_id: u32,
        // Update operation
        #[arg(short, long)]
        operation: String,
        // New permissions (for ReplaceAll and AddActions operations)
        #[arg(short, long, value_parser, num_args = 0..)]
        permissions: Vec<String>,
        // Action types to remove (for RemoveActionsByType operation)
        #[arg(long, value_parser, num_args = 0.., value_delimiter = ',')]
        action_types: Vec<String>,
        // Indices to remove (for RemoveActionsByIndex operation)
        #[arg(long, value_parser, num_args = 0.., value_delimiter = ',')]
        indices: Vec<u16>,
    },
    /// View wallet details
    View {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
    },
    /// Check wallet balance
    Balance {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
    },
    /// Get role id
    GetRoleId {
        // Signing authority
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        #[arg(long)]
        authority_to_fetch: String,
        #[arg(long)]
        authority_type_to_fetch: String,
    },
    /// Create a sub-account for the wallet
    CreateSubAccount {
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
    },
    /// Transfer from a sub-account
    TransferFromSubAccount {
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        #[arg(short, long)]
        recipient: String,
        #[arg(long)]
        amount: u64,
    },
    /// Toggle a sub-account
    ToggleSubAccount {
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        #[arg(short, long)]
        enabled: bool,
        #[arg(short, long)]
        sub_account_role_id: u32,
    },
    /// Withdraw from a sub-account to the SWIG wallet
    WithdrawFromSubAccount {
        #[arg(short, long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(short, long = "swig-id")]
        id: String,
        #[arg(short, long)]
        sub_account: String,
        #[arg(long)]
        amount: u64,
    },
    /// Hold part of the wallet's SOL or token balance until an expiry slot.
    /// Other roles cannot spend the held funds; this role can, which captures
    /// the hold
    AddAuthorizationLock {
        #[arg(long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(long = "swig-id")]
        id: String,
        /// Amount to reserve, in lamports or token base units
        #[arg(long)]
        amount: u64,
        /// Token mint to lock; omit to lock native SOL
        #[arg(long)]
        mint: Option<String>,
        /// Absolute slot at which the lock expires
        #[arg(
            long,
            conflicts_with = "duration_slots",
            required_unless_present = "duration_slots"
        )]
        expiry_slot: Option<u64>,
        /// Number of slots from now until the lock expires
        #[arg(long)]
        duration_slots: Option<u64>,
    },
    /// Release an authorization lock, or prune an expired or fully captured one
    RemoveAuthorizationLock {
        #[arg(long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "fee-payer-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the fee payer signing key")]
        fee_payer: Option<String>,
        #[arg(long = "swig-id")]
        id: String,
        #[arg(long)]
        lock_id: u32,
    },
    /// List the wallet's authorization locks
    ListAuthorizationLocks {
        #[arg(long)]
        authority_type: Option<String>,
        #[arg(long)]
        authority: Option<String>,
        #[arg(long = "authority-key-file", value_name = "PATH", value_parser = read_signing_key, help = "File containing the authority signing key")]
        authority_kp: Option<String>,
        #[arg(long = "swig-id")]
        id: String,
        /// Include expired and fully captured locks that have not been pruned
        /// yet
        #[arg(long)]
        all: bool,
    },
    /// Generate keypairs for different authority types
    Generate {
        #[arg(short, long)]
        authority_type: String,
        #[arg(short, long)]
        output_format: Option<String>,
    },
}

/// Read an encoded key from a file. Standard Solana byte-array keyfiles are
/// accepted alongside the base58 and hex encodings used by the CLI.
fn read_signing_key(path: &str) -> Result<String, String> {
    let contents = fs::read_to_string(path).map_err(|_| "cannot read signing key file")?;
    let encoded = contents.trim();
    if encoded.starts_with('[') {
        let bytes: Vec<u8> = serde_json::from_str(encoded).map_err(|_| "invalid keypair file")?;
        let key = Keypair::try_from(bytes.as_slice()).map_err(|_| "invalid keypair file")?;
        return Ok(key.to_base58_string());
    }
    if encoded.is_empty() {
        return Err("signing key file is empty".into());
    }
    Ok(encoded.to_owned())
}

pub struct SwigCliContext {
    pub payer: Keypair,
    pub session_signer: Option<Keypair>,
    pub session_max_slots: u64,
    pub config_dir: PathBuf,
    pub rpc_url: String,
    pub authority: Option<Keypair>,
    pub wallet: Option<Box<SwigWallet<'static>>>,
    pub swig_id: Option<String>,
    pub config: SwigConfig,
}

fn main() -> Result<()> {
    let cli = SwigCli::parse();
    let mut ctx = setup(&cli)?;

    if cli.interactive {
        // Print the logo
        println!("{}", LOGO.bright_cyan());
        run_interactive_mode(&mut ctx)
    } else if let Some(ref cmd) = cli.command {
        run_command_mode(&mut ctx, cmd.clone())
    } else {
        println!("Please specify either --interactive or a command");
        Ok(())
    }
}

fn setup(cli: &SwigCli) -> Result<SwigCliContext> {
    let config_dir = ensure_config_dir()?;

    // Load config
    let mut config = SwigConfig::load(&config_dir)?;

    // Update config from CLI args if provided
    if let Some(ref cmd) = cli.command {
        match cmd {
            Command::Create {
                authority_type,
                authority,
                authority_kp,
                fee_payer,
                ..
            } => {
                config.update_from_cli_args(
                    authority_type.clone(),
                    authority.clone(),
                    authority_kp.clone(),
                    fee_payer.clone(),
                    cli.rpc_url.clone(),
                );
            },
            _ => {},
        }
    }

    // Save config if requested
    if cli.save_config {
        config.save(&config_dir)?;
    }

    // Default values
    let default_rpc_url = "http://localhost:8899".to_string();
    let default_keypair_path = dirs::home_dir()
        .map(|mut p| {
            p.push(".config");
            p.push("solana");
            p.push("id.json");
            p.to_string_lossy().to_string()
        })
        .unwrap_or_else(|| "./.config/solana/id.json".to_string());

    let (rpc_url, keypair_path) = match (&cli.rpc_url, &cli.keypair, &cli.config) {
        (Some(rpc), Some(kp), None) => (rpc.clone(), kp.clone()),
        (Some(rpc), None, None) => (rpc.clone(), default_keypair_path),
        (None, Some(kp), None) => (
            config.rpc_url.clone().unwrap_or(default_rpc_url),
            kp.clone(),
        ),
        (None, None, None) => (
            config.rpc_url.clone().unwrap_or(default_rpc_url),
            default_keypair_path,
        ),
        _ => {
            return Err(anyhow!(
                "Please provide either:\n1. --rpc-url and/or --keypair\n2. --config \
                 <path-to-solana-config>"
            ));
        },
    };

    let payer = read_keypair_file(&keypair_path)
        .map_err(|e| anyhow!("Failed to read keypair file: {}", e))?;

    let session_signer = cli
        .session_keypair
        .as_ref()
        .map(|path| {
            read_keypair_file(path).map_err(|_| anyhow!("Could not read session keypair file"))
        })
        .transpose()?;
    Ok(SwigCliContext {
        session_signer,
        session_max_slots: cli.session_max_slots,
        payer,
        config_dir,
        rpc_url,
        authority: None,
        wallet: None,
        swig_id: None,
        config,
    })
}

fn ensure_config_dir() -> Result<PathBuf> {
    let dirs = BaseDirs::new().ok_or_else(|| anyhow!("Cannot locate your user data directory"))?;
    let path = dirs.data_dir().join("swig-cli");
    fs::create_dir_all(&path)?;
    #[cfg(unix)]
    config::private_path(&path, true)?;
    Ok(path)
}

/// Helper functions for getting inputs from interactive mode
fn get_authority_type() -> Result<AuthorityType> {
    let authority_types = vec![
        "Ed25519 (Recommended for standard usage)",
        "Secp256k1 (For Ethereum/Bitcoin compatibility)",
        "Secp256r1 (For passkey/WebAuthn support)",
        "Ed25519Session (For temporary session-based auth)",
        "Secp256k1Session (For temporary session-based auth with Ethereum/Bitcoin)",
        "Secp256r1Session (For temporary session-based auth with passkey/WebAuthn)",
    ];

    let authority_type_idx = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose authority type")
        .items(&authority_types)
        .default(0)
        .interact()?;

    let authority_type = match authority_type_idx {
        0 => AuthorityType::Ed25519,
        1 => AuthorityType::Secp256k1,
        2 => AuthorityType::Secp256r1,
        3 => AuthorityType::Ed25519Session,
        4 => AuthorityType::Secp256k1Session,
        5 => AuthorityType::Secp256r1Session,
        _ => unreachable!(),
    };

    Ok(authority_type)
}

/// Helper function to get permissions interactively from the user
fn get_permissions_interactive() -> Result<Vec<Permission>> {
    let permission_types = vec![
        "All (Full access to all operations)",
        "Manage Authority (Add/remove authorities)",
        "All But Manage Authority (All permissions except authority management)",
        "Token (Token-specific permissions)",
        "SOL (SOL transfer permissions)",
        "Token Destination (Token transfer permissions to specific destinations)",
        "SOL Destination (SOL transfer permissions to specific destinations)",
        "Program (Program interaction permissions)",
        "Program All (Unrestricted program access)",
        "Program Scope (Token program scope permissions)",
        "Program Curated (Curated program permissions)",
        "Sub Account (Sub-account management)",
        "Stake (Stake management permissions)",
        "Stake All (All stake management permissions)",
    ];

    let mut permissions = Vec::new();

    loop {
        let permission_type_idx = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Choose permission type")
            .items(&permission_types)
            .default(0)
            .interact()?;

        let permission = match permission_type_idx {
            0 => Permission::All,
            1 => Permission::ManageAuthority,
            2 => Permission::AllButManageAuthority,
            3 => {
                // Get token mint address
                let mint_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter token mint address")
                    .interact_text()?;
                let mint = Pubkey::from_str(&mint_str)?;

                // Get amount
                let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter token amount limit")
                    .interact_text()?;

                // Check if recurring
                let is_recurring = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Make this a recurring limit?")
                    .default(false)
                    .interact()?;

                let recurring = if is_recurring {
                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;
                    Some(RecurringConfig::new(window))
                } else {
                    None
                };

                Permission::Token {
                    mint,
                    amount,
                    recurring,
                }
            },
            4 => {
                // Get SOL amount
                let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter SOL amount limit (in lamports)")
                    .interact_text()?;

                // Check if recurring
                let is_recurring = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Make this a recurring limit?")
                    .default(false)
                    .interact()?;

                let recurring = if is_recurring {
                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;
                    Some(RecurringConfig::new(window))
                } else {
                    None
                };

                Permission::Sol { amount, recurring }
            },
            5 => {
                // Get token mint address
                let mint_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter token mint address")
                    .interact_text()?;
                let mint = Pubkey::from_str(&mint_str)?;

                // Get destination address
                let destination_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter destination token account address")
                    .interact_text()?;
                let destination = Pubkey::from_str(&destination_str)?;

                // Get amount
                let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter token amount limit")
                    .interact_text()?;

                // Check if recurring
                let is_recurring = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Make this a recurring limit?")
                    .default(false)
                    .interact()?;

                let recurring = if is_recurring {
                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;
                    Some(RecurringConfig::new(window))
                } else {
                    None
                };

                Permission::TokenDestination {
                    mint,
                    destination,
                    amount,
                    recurring,
                }
            },
            6 => {
                // Get SOL destination
                let destination_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter destination address")
                    .interact_text()?;
                let destination = Pubkey::from_str(&destination_str)?;

                // Get SOL amount
                let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter SOL amount limit (in lamports)")
                    .interact_text()?;

                // Check if recurring
                let is_recurring = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Make this a recurring limit?")
                    .default(false)
                    .interact()?;

                let recurring = if is_recurring {
                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;
                    Some(RecurringConfig::new(window))
                } else {
                    None
                };

                Permission::SolDestination {
                    destination,
                    amount,
                    recurring,
                }
            },
            7 => {
                // Get program ID
                let program_id_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter program ID")
                    .interact_text()?;
                let program_id = Pubkey::from_str(&program_id_str)?;

                Permission::Program { program_id }
            },
            8 => Permission::ProgramAll,
            9 => {
                // Program Scope for Token Programs
                let token_programs = vec!["SPL Token", "Token2022"];
                let program_idx = Select::with_theme(&ColorfulTheme::default())
                    .with_prompt("Choose token program")
                    .items(&token_programs)
                    .default(0)
                    .interact()?;

                let program_id = match program_idx {
                    0 => spl_token::ID,
                    1 => crate::TOKEN_2022_PROGRAM_ID,
                    _ => unreachable!(),
                };

                // Get target account (ATA)
                let target_account_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter target token account address (ATA)")
                    .interact_text()?;
                let target_account = Pubkey::from_str(&target_account_str)?;

                // Check if recurring limit should be set
                let has_limit = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Set a recurring transfer limit?")
                    .default(false)
                    .interact()?;

                let (limit, window) = if has_limit {
                    let limit: u128 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter transfer limit amount")
                        .interact_text()?;

                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;

                    (Some(limit), Some(window))
                } else {
                    (None, None)
                };

                Permission::ProgramScope {
                    program_id,
                    target_account,
                    numeric_type: 2, // U64 for token amounts
                    limit,
                    window,
                    balance_field_start: Some(64), // Fixed for SPL token accounts
                    balance_field_end: Some(72),   // Fixed for SPL token accounts
                }
            },
            10 => Permission::ProgramCurated,
            11 => {
                // Get sub-account address
                let sub_account_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter sub-account address")
                    .interact_text()?;
                let sub_account = Pubkey::from_str(&sub_account_str)?;

                Permission::SubAccount {
                    sub_account: [0; 32],
                }
            },
            12 => {
                // Get the stake allowance
                let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter stake amount limit (in lamports)")
                    .interact_text()?;

                // Check if recurring
                let is_recurring = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Make this a recurring limit?")
                    .default(false)
                    .interact()?;

                let recurring = if is_recurring {
                    let window: u64 = Input::with_theme(&ColorfulTheme::default())
                        .with_prompt("Enter time window in slots")
                        .interact_text()?;
                    if window == 0 {
                        return Err(anyhow!(
                            "A recurring stake window must contain at least one slot"
                        ));
                    }
                    Some(RecurringConfig::new(window))
                } else {
                    None
                };

                Permission::Stake { amount, recurring }
            },
            13 => Permission::StakeAll,
            _ => unreachable!(),
        };

        permissions.push(permission);

        // Ask if user wants to add more permissions
        let add_more = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Add more permissions?")
            .default(false)
            .interact()?;

        if !add_more {
            break;
        }
    }

    Ok(permissions)
}

/// Decodes the `--remove-authority` value into the authority bytes a role is
/// stored and looked up by, as `add-authority` does for a new authority.
pub fn remove_authority_bytes(authority: &str, authority_type: Option<String>) -> Result<Vec<u8>> {
    let authority_type =
        commands::parse_authority_type(authority_type.unwrap_or_else(|| "Ed25519".into()))?;
    format_authority(authority, &authority_type)
}

fn encode_authority_grant(
    kind: AuthorityType,
    root: Vec<u8>,
    slots: Option<u64>,
) -> Result<Vec<u8>> {
    use swig_sdk::{
        authority::{
            ed25519::CreateEd25519SessionAuthority, secp256k1::CreateSecp256k1SessionAuthority,
            secp256r1::CreateSecp256r1SessionAuthority,
        },
        IntoBytes,
    };
    let session = matches!(
        kind,
        AuthorityType::Ed25519Session
            | AuthorityType::Secp256k1Session
            | AuthorityType::Secp256r1Session
    );
    if !session {
        anyhow::ensure!(
            slots.is_none(),
            "Maximum session duration applies only to session authorities"
        );
        return Ok(root);
    }
    let slots = slots
        .filter(|slots| *slots > 0)
        .ok_or_else(|| anyhow!("A positive maximum session duration in slots is required"))?;
    let invalid = || anyhow!("Invalid root key length for session authority");
    match kind {
        AuthorityType::Ed25519Session => Ok(CreateEd25519SessionAuthority::new(
            root.try_into().map_err(|_| invalid())?,
            [0; 32],
            slots,
        )
        .into_bytes()
        .map_err(|_| invalid())?
        .to_vec()),
        AuthorityType::Secp256k1Session => {
            let public = if root.len() == 33 && matches!(root[0], 2 | 3) {
                let mut padded = [0; 64];
                padded[..33].copy_from_slice(&root);
                padded
            } else {
                root.try_into().map_err(|_| invalid())?
            };
            Ok(CreateSecp256k1SessionAuthority::new(public, [0; 32], slots)
                .into_bytes()
                .map_err(|_| invalid())?
                .to_vec())
        },
        AuthorityType::Secp256r1Session => Ok(CreateSecp256r1SessionAuthority::new(
            root.try_into().map_err(|_| invalid())?,
            [0; 32],
            slots,
        )
        .into_bytes()
        .map_err(|_| invalid())?
        .to_vec()),
        _ => Err(invalid()),
    }
}

pub fn format_authority(authority: &str, authority_type: &AuthorityType) -> Result<Vec<u8>> {
    match authority_type {
        AuthorityType::Ed25519 | AuthorityType::Ed25519Session => {
            let authority = Pubkey::from_str(authority)?;
            Ok(authority.to_bytes().to_vec())
        },
        AuthorityType::Secp256k1 | AuthorityType::Secp256k1Session => {
            // For Secp256k1, the authority should be a hex string of the public key
            // Remove 0x prefix if present
            let clean_authority = authority.trim_start_matches("0x");

            // Parse as hex bytes
            let authority_bytes = hex::decode(clean_authority)
                .map_err(|_| anyhow!("Invalid hex string for Secp256k1 authority"))?;

            // For Secp256k1, we expect the uncompressed public key (65 bytes starting with
            // 0x04) or compressed public key (33 bytes starting with 0x02 or
            // 0x03)
            if authority_bytes.len() == 65 && authority_bytes[0] == 0x04 {
                // Uncompressed format - remove the 0x04 prefix
                Ok(authority_bytes[1..].to_vec())
            } else if authority_bytes.len() == 33
                && (authority_bytes[0] == 0x02 || authority_bytes[0] == 0x03)
            {
                let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1)?;
                let mut ctx = openssl::bn::BigNumContext::new()?;
                let point = openssl::ec::EcPoint::from_bytes(&group, &authority_bytes, &mut ctx)?;
                let key = point.to_bytes(
                    &group,
                    openssl::ec::PointConversionForm::UNCOMPRESSED,
                    &mut ctx,
                )?;
                Ok(key[1..].to_vec())
            } else if authority_bytes.len() == 64 {
                Ok(authority_bytes)
            } else {
                Err(anyhow!(
                    "Invalid Secp256k1 public key format - expected 33 bytes (compressed) or 65 \
                     bytes (uncompressed)"
                ))
            }
        },
        AuthorityType::Secp256r1 | AuthorityType::Secp256r1Session => {
            // For Secp256r1, the authority should be a hex string of the compressed public
            // key Remove 0x prefix if present
            let clean_authority = authority.trim_start_matches("0x");

            // Parse as hex bytes
            let authority_bytes = hex::decode(clean_authority)
                .map_err(|_| anyhow!("Invalid hex string for Secp256r1 authority"))?;

            // For Secp256r1, we expect the compressed public key (33 bytes)
            if authority_bytes.len() == 33 {
                Ok(authority_bytes)
            } else {
                Err(anyhow!(
                    "Invalid Secp256r1 public key format - expected 33 bytes"
                ))
            }
        },
        _ => Err(anyhow!("Unsupported authority type")),
    }
}

fn get_authorities(ctx: &mut SwigCliContext) -> Result<HashMap<String, Vec<u8>>> {
    let swig_pubkey = ctx.wallet.as_ref().unwrap().get_swig_account()?;

    let swig_account = ctx
        .wallet
        .as_ref()
        .unwrap()
        .rpc_client
        .get_account(&swig_pubkey)?;

    let swig_data = swig_account.data;

    let swig_with_roles = SwigWithRoles::from_bytes(&swig_data).unwrap();

    let mut authorities = HashMap::new();

    for i in 0..swig_with_roles.state.role_counter {
        let role = swig_with_roles
            .get_role(i)
            .map_err(|e| SwigError::AuthorityNotFound)?;

        if let Some(role) = role {
            match role.authority.authority_type() {
                AuthorityType::Ed25519 | AuthorityType::Ed25519Session => {
                    let authority = role.authority.identity().unwrap();
                    let authority = bs58::encode(authority).into_string();
                    let authority_pubkey = Pubkey::from_str(&authority)?;
                    authorities.insert(authority, authority_pubkey.to_bytes().to_vec());
                },
                AuthorityType::Secp256k1 | AuthorityType::Secp256k1Session => {
                    // let authority = role.authority.identity().unwrap();
                    // let authority_hex = hex::encode([&[0x4].as_slice(),
                    // authority].concat()); //get eth address
                    // from public key let mut hasher =
                    // solana_sdk::keccak::Hasher::default();
                    // hasher.hash(authority);
                    // let hash = hasher.result();
                    // let address = format!("0x{}",
                    // hex::encode(&hash.0[12..32]));
                    // let authority_pubkey =
                    // Secp256k1PublicKey::from_str(&address)?;
                    // authorities.insert(address, authority_pubkey);
                },
                AuthorityType::Secp256r1 | AuthorityType::Secp256r1Session => {
                    let authority = role.authority.identity().unwrap();
                    // For Secp256r1, encode as hex string
                    let authority_hex = hex::encode(authority);
                    authorities.insert(format!("0x{}", authority_hex), authority.to_vec());
                },
                _ => todo!(),
            }
        }
    }

    Ok(authorities)
}

#[cfg(test)]
mod tests {
    use solana_sdk::signature::{Keypair, Signer};

    use super::*;

    #[test]
    fn remove_authority_decodes_base58_pubkeys() {
        let key = Keypair::new().pubkey();
        let base58 = key.to_string();
        let bytes = remove_authority_bytes(&base58, None).unwrap();
        // The role is stored by its 32 decoded bytes, not the 44-character
        // string.
        assert_eq!(bytes, key.to_bytes().to_vec());
        assert_ne!(bytes, base58.as_bytes());
        assert_eq!(
            remove_authority_bytes(&base58, Some("Ed25519".into())).unwrap(),
            bytes
        );
        assert!(remove_authority_bytes("not-a-pubkey", None).is_err());
    }

    #[test]
    fn remove_authority_decodes_hex_secp256k1_keys() {
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(&[7u8; 64]);
        let hex_key = format!("0x{}", hex::encode(&uncompressed));
        assert_eq!(
            remove_authority_bytes(&hex_key, Some("Secp256k1".into())).unwrap(),
            vec![7u8; 64]
        );
    }
}

#[cfg(test)]
#[path = "../tests/unit/session_grants.rs"]
mod session_grants;

#[cfg(test)]
#[path = "../tests/unit/wide_scope_json.rs"]
mod wide_scope_json;

#[cfg(test)]
#[path = "../tests/unit/session_role_setup.rs"]
mod session_role_setup;

#[cfg(test)]
#[path = "../tests/unit/authority_identity.rs"]
mod authority_identity;

#[cfg(test)]
#[path = "../tests/unit/generated_session_key.rs"]
mod generated_session_key;

#[cfg(test)]
#[path = "../tests/unit/sub_account_json_tests.rs"]
mod sub_account_json_tests;

#[cfg(test)]
#[path = "../tests/unit/compressed_keys.rs"]
mod compressed_keys;

#[cfg(test)]
#[path = "../tests/unit/signing_key_options.rs"]
mod signing_key_options;
