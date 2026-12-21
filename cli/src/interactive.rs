use std::{collections::HashMap, str::FromStr};

use alloy_primitives::{Address, B256};
use alloy_signer::SignerSync;
use alloy_signer_local::LocalSigner;
use anyhow::{anyhow, Result};
use colored::*;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Password, Select};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
};
use solana_sdk::{pubkey::Pubkey, signature::Keypair, signer::Signer};
use solana_secp256r1_program;
use solana_system_interface::instruction::{self, transfer};
use swig_sdk::{
    authority::{
        ed25519::CreateEd25519SessionAuthority, secp256k1::CreateSecp256k1SessionAuthority,
        secp256r1::CreateSecp256r1SessionAuthority, AuthorityType,
    },
    client_role::{Secp256r1ClientRole, Secp256r1SessionClientRole},
    swig::SwigWithRoles,
    types::UpdateAuthorityData,
    ClientRole, Ed25519ClientRole, Permission, RecurringConfig, Secp256k1ClientRole,
    Secp256k1SessionClientRole, SwigError, SwigWallet,
};

use crate::{commands::print_authorization_locks, SwigCliContext};

pub fn run_interactive_mode(ctx: &mut SwigCliContext) -> Result<()> {
    println!(
        "\n{}",
        "Welcome to SWIG CLI Interactive Mode".bright_blue().bold()
    );

    loop {
        let mut actions = if ctx.wallet.is_none() {
            vec!["Create New Wallet", "Exit"]
        } else {
            vec![
                "Add Authority",
                "Remove Authority",
                "Update Authority",
                "View Wallet",
                "Transfer",
                "Switch Authority",
                "Sub Accounts",
                "Authorization Locks",
                "Exit",
            ]
        };

        let selection = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Choose an action")
            .items(&actions)
            .default(0)
            .interact()?;

        if ctx.wallet.is_none() {
            match selection {
                0 => create_wallet_interactive(ctx)?,
                1 => break,
                _ => unreachable!(),
            }
        } else {
            if matches!(selection, 0 | 1 | 2 | 4 | 6) {
                let wallet = ctx
                    .wallet
                    .as_ref()
                    .ok_or_else(|| anyhow!("Wallet unavailable"))?;
                crate::commands::require_session_signer(ctx, wallet.current_role.authority_type)?;
            }
            match selection {
                0 => add_authority_interactive(ctx)?,
                1 => remove_authority_interactive(ctx)?,
                2 => update_authority_interactive(ctx)?,
                3 => view_wallet_interactive(ctx)?,
                4 => transfer_interactive(ctx)?,
                5 => switch_authority_interactive(ctx)?,
                6 => sub_accounts_interactive(ctx)?,
                7 => authorization_locks_interactive(ctx)?,
                8 => break,
                _ => unreachable!(),
            }
        }
    }

    Ok(())
}

fn create_wallet_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Creating new SWIG wallet...".bright_blue().bold());

    let use_random_id = Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt("Use random SWIG ID?")
        .default(true)
        .interact()?;

    let swig_id = if use_random_id {
        None
    } else {
        Some(
            Input::<String>::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter SWIG ID")
                .interact_text()?,
        )
    }
    .map(|i| format!("{:0<32}", i).as_bytes()[..32].try_into().unwrap())
    .unwrap_or_else(rand::random);

    println!("SWIG ID: {}", bs58::encode(swig_id).into_string());

    let authority_type = get_authority_type()?;

    let key: String = Password::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter authority private key")
        .interact()?;
    let payer: String = Password::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter fee payer keypair (base58)")
        .interact()?;
    crate::commands::create_swig_instance(
        ctx,
        swig_id,
        authority_type,
        String::new(),
        key,
        Some(payer),
    )?;
    ctx.wallet
        .as_ref()
        .ok_or_else(|| anyhow!("Wallet unavailable"))?
        .display_swig()?;

    Ok(())
}

fn add_authority_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Adding new authority...".bright_blue().bold());

    if ctx.wallet.is_none() {
        return Err(anyhow!(
            "No wallet loaded. Please create or load a wallet first."
        ));
    }

    let authority_type = get_authority_type()?;

    let authority = Input::<String>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter authority public key")
        .interact_text()?;

    let authority = format_authority(&authority, &authority_type)?;

    // Validate Secp256r1 public key if applicable
    if matches!(
        authority_type,
        AuthorityType::Secp256r1 | AuthorityType::Secp256r1Session
    ) {
        if authority.len() == 33 {
            let pubkey_array: [u8; 33] = authority.clone().try_into().unwrap();
            if let Err(e) = validate_secp256r1_public_key(&pubkey_array) {
                println!("Warning: {}", e);
                println!("The public key might not be valid for Secp256r1 operations.");
            } else {
                println!("✓ Secp256r1 public key validation passed");
            }
        }
    }

    let max_slots = if matches!(
        authority_type,
        AuthorityType::Ed25519Session
            | AuthorityType::Secp256k1Session
            | AuthorityType::Secp256r1Session
    ) {
        Some(
            Input::<u64>::with_theme(&ColorfulTheme::default())
                .with_prompt("Maximum session duration in slots")
                .interact_text()?,
        )
    } else {
        None
    };
    let authority = crate::encode_authority_grant(authority_type, authority, max_slots)?;
    let permissions = get_permissions_interactive()?;

    let signature =
        ctx.wallet
            .as_mut()
            .unwrap()
            .add_authority(authority_type, &authority, permissions);

    if let Ok(signature) = signature {
        println!("\n{}", "Authority added successfully!".bright_green());
        println!("Signature: {}", signature);
    } else {
        println!("Authority: {:?}", authority);
        println!("Signature: {:?}", signature);
        println!("\n{}", "Failed to add authority".bright_red());
        println!("Error: {}", signature.err().unwrap());
    }

    Ok(())
}

fn remove_authority_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Removing authority...".bright_blue().bold());

    if ctx.wallet.is_none() {
        return Err(anyhow!(
            "No wallet loaded. Please create or load a wallet first."
        ));
    }

    let authorities = get_authorities(ctx)?;
    println!("\nAvailable authorities:");

    let authority_keys: Vec<String> = authorities.keys().cloned().collect();
    if authority_keys.is_empty() {
        return Err(anyhow!("No authorities found to remove"));
    }

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose authority to remove")
        .items(&authority_keys)
        .default(0)
        .interact()?;

    let authority = &authority_keys[selection];

    println!("Removing authority: {:?}", authority);

    ctx.wallet
        .as_mut()
        .unwrap()
        .remove_authority(authorities.get(authority).unwrap())?;

    println!("\n{}", "Authority removed successfully!".bright_green());
    Ok(())
}

fn update_authority_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Updating authority...".bright_blue().bold());

    if ctx.wallet.is_none() {
        return Err(anyhow!(
            "No wallet loaded. Please create or load a wallet first."
        ));
    }

    // Get the authority to update
    let authorities = get_authorities(ctx)?;
    println!("\nAvailable authorities:");

    let authority_keys: Vec<String> = authorities.keys().cloned().collect();
    if authority_keys.is_empty() {
        return Err(anyhow!("No authorities found to update"));
    }

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose authority to update")
        .items(&authority_keys)
        .default(0)
        .interact()?;

    let authority = &authority_keys[selection];
    let authority_bytes = authorities.get(authority).unwrap();

    // Get the role ID for the selected authority
    let role_id = ctx.wallet.as_ref().unwrap().get_role_id(authority_bytes)?;

    // Cannot update root authority (ID 0)
    if role_id == 0 {
        return Err(anyhow!("Cannot update root authority (ID 0)"));
    }

    println!("Updating authority: {:?} (Role ID: {})", authority, role_id);

    // Choose update operation
    let operations = vec![
        "Replace All (Replace all permissions with new ones)",
        "Add Actions (Add new permissions to existing ones)",
        "Remove Actions By Type (Remove permissions by type)",
        "Remove Actions By Index (Remove permissions by index)",
    ];

    let operation_selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose update operation")
        .items(&operations)
        .default(0)
        .interact()?;

    let update_data = match operation_selection {
        0 => {
            // Replace All
            let permissions = get_permissions_interactive()?;
            UpdateAuthorityData::ReplaceAll(permissions)
        },
        1 => {
            // Add Actions
            let permissions = get_permissions_interactive()?;
            UpdateAuthorityData::AddActions(permissions)
        },
        2 => {
            // Remove Actions By Type
            let permission_types = vec![
                "All",
                "Manage Authority",
                "SOL",
                "Token",
                "SOL Destination",
                "Token Destination",
                "Program",
                "Program All",
                "Program Scope",
                "Sub Account",
                "Stake",
                "Stake All",
                "All But Manage Authority",
                "Program Curated",
                "Manage Authorization Locks",
            ];

            let mut selected_types = Vec::new();
            loop {
                let type_selection = Select::with_theme(&ColorfulTheme::default())
                    .with_prompt("Choose permission type to remove")
                    .items(&permission_types)
                    .default(0)
                    .interact()?;

                let permission = match type_selection {
                    0 => Permission::All,
                    1 => Permission::ManageAuthority,
                    2 => Permission::Sol {
                        amount: 0,
                        recurring: None,
                    },
                    3 => Permission::Token {
                        mint: Pubkey::default(),
                        amount: 0,
                        recurring: None,
                    },
                    4 => Permission::SolDestination {
                        destination: Pubkey::default(),
                        amount: 0,
                        recurring: None,
                    },
                    5 => Permission::TokenDestination {
                        mint: Pubkey::default(),
                        destination: Pubkey::default(),
                        amount: 0,
                        recurring: None,
                    },
                    6 => Permission::Program {
                        program_id: Pubkey::default(),
                    },
                    7 => Permission::ProgramAll,
                    8 => Permission::ProgramScope {
                        program_id: Pubkey::default(),
                        target_account: Pubkey::default(),
                        numeric_type: 0,
                        limit: None,
                        window: None,
                        balance_field_start: None,
                        balance_field_end: None,
                    },
                    9 => Permission::SubAccount {
                        sub_account: [0; 32],
                    },
                    10 => Permission::Stake {
                        amount: 0,
                        recurring: None,
                    },
                    11 => Permission::StakeAll,
                    12 => Permission::AllButManageAuthority,
                    13 => Permission::ProgramCurated,
                    14 => Permission::ManageAuthorizationLocks {
                        max_duration_slots: 0,
                    },
                    _ => unreachable!(),
                };

                selected_types.push(permission);

                let add_more = Confirm::with_theme(&ColorfulTheme::default())
                    .with_prompt("Remove more permission types?")
                    .default(false)
                    .interact()?;

                if !add_more {
                    break;
                }
            }

            UpdateAuthorityData::RemoveActionsByType(selected_types)
        },
        3 => {
            // Remove Actions By Index
            let indices_input: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter indices to remove (comma-separated, e.g., 0,1,2)")
                .interact_text()?;

            let indices: Vec<u16> = indices_input
                .split(',')
                .map(|s| s.trim().parse::<u16>())
                .collect::<Result<Vec<u16>, _>>()
                .map_err(|_| anyhow!("Invalid indices format"))?;

            UpdateAuthorityData::RemoveActionsByIndex(indices)
        },
        _ => unreachable!(),
    };

    let signature = ctx
        .wallet
        .as_mut()
        .unwrap()
        .update_authority(role_id, update_data);

    if let Ok(signature) = signature {
        println!("\n{}", "Authority updated successfully!".bright_green());
        println!("Signature: {}", signature);
    } else {
        println!("\n{}", "Failed to update authority".bright_red());
        println!("Error: {}", signature.err().unwrap());
    }

    Ok(())
}

fn switch_authority_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Switching authority...".bright_blue().bold());

    let role_id = Input::<String>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter authority role ID")
        .interact_text()?;

    let authority_type = get_authority_type()?;
    crate::commands::require_session_signer(ctx, authority_type)?;
    let key: String = Password::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter authority private key")
        .interact()?;
    let (client_role, signer) = crate::commands::build_cli_role(ctx, authority_type, &key, None)?;
    let signer = signer.map(|key| &*Box::leak(Box::new(key)));
    ctx.wallet
        .as_mut()
        .ok_or_else(|| anyhow!("Wallet unavailable"))?
        .switch_authority(role_id.parse()?, client_role, signer)?;
    ctx.authority = signer.map(Keypair::insecure_clone);

    Ok(())
}

fn view_wallet_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Viewing wallet details...".bright_blue().bold());

    if ctx.wallet.is_none() {
        return Err(anyhow!("Wallet not found"));
    }

    ctx.wallet.as_ref().unwrap().display_swig()?;

    Ok(())
}

fn transfer_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Transferring...".bright_blue().bold());

    let recipient = Input::<String>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter recipient address")
        .interact_text()?;

    let amount = Input::<u64>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter amount")
        .interact_text()?;

    let transfer_instruction = transfer(
        &ctx.wallet.as_ref().unwrap().get_swig_wallet_address()?,
        &Pubkey::from_str(&recipient)?,
        amount,
    );

    let signature = ctx
        .wallet
        .as_mut()
        .unwrap()
        .sign_v2(vec![transfer_instruction], None)?;

    println!("Signature: {}", signature);

    Ok(())
}

pub fn get_authority_type() -> Result<AuthorityType> {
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

pub fn get_permissions_interactive() -> Result<Vec<Permission>> {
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
        "Manage Authorization Locks (Reserve funds within this role's own limits)",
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
            11 => Permission::SubAccount {
                sub_account: [0; 32],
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
            14 => {
                let max_duration_slots: u64 = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter maximum lock duration in slots")
                    .validate_with(|value: &u64| {
                        if *value == 0 {
                            Err("Duration must be greater than zero")
                        } else {
                            Ok(())
                        }
                    })
                    .interact_text()?;
                Permission::ManageAuthorizationLocks { max_duration_slots }
            },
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

pub fn sub_accounts_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Sub Accounts...".bright_blue().bold());

    let actions = vec![
        "Create sub-account",
        "Transfer from sub-account",
        "Toggle sub-account",
        "Withdraw from sub-account to Swig wallet",
        "Exit",
    ];

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose an action")
        .items(&actions)
        .default(0)
        .interact()?;

    match selection {
        0 => create_sub_account_interactive(ctx)?,
        1 => transfer_from_sub_account_interactive(ctx)?,
        2 => {
            let sub_account_role_id = Input::<u32>::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter sub-account role ID")
                .interact_text()?;
            toggle_sub_account_interactive(ctx, sub_account_role_id)?;
        },
        3 => withdraw_from_sub_account_interactive(ctx)?,
        _ => unreachable!(),
    }
    Ok(())
}

pub fn authorization_locks_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Authorization Locks...".bright_blue().bold());

    let actions = vec![
        "List active locks",
        "List all locks (including expired)",
        "Lock SOL",
        "Lock tokens",
        "Release or prune a lock",
        "Exit",
    ];

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Choose an action")
        .items(&actions)
        .default(0)
        .interact()?;

    if matches!(selection, 2 | 3 | 4) {
        let wallet = ctx
            .wallet
            .as_ref()
            .ok_or_else(|| anyhow!("Wallet unavailable"))?;
        crate::commands::require_session_signer(ctx, wallet.current_role.authority_type)?;
    }
    let wallet = ctx.wallet.as_mut().unwrap();
    match selection {
        0 => print_authorization_locks(wallet, false)?,
        1 => print_authorization_locks(wallet, true)?,
        2 | 3 => {
            let mint = if selection == 3 {
                let mint_str: String = Input::with_theme(&ColorfulTheme::default())
                    .with_prompt("Enter token mint address")
                    .interact_text()?;
                Some(Pubkey::from_str(&mint_str)?)
            } else {
                None
            };
            let amount: u64 = Input::with_theme(&ColorfulTheme::default())
                .with_prompt(if mint.is_some() {
                    "Enter amount to lock (token base units)"
                } else {
                    "Enter amount to lock (in lamports)"
                })
                .interact_text()?;
            let duration: u64 = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter lock duration in slots")
                .interact_text()?;
            let expiry_slot = wallet.get_current_slot()? + duration;
            let signature = match mint {
                Some(mint) => wallet.add_token_authorization_lock(&mint, amount, expiry_slot)?,
                None => wallet.add_sol_authorization_lock(amount, expiry_slot)?,
            };
            println!(
                "Authorization lock created, expiring at slot {}",
                expiry_slot
            );
            println!("Signature: {}", signature);
        },
        4 => {
            let lock_id: u32 = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Enter lock ID")
                .interact_text()?;
            let signature = wallet.remove_authorization_lock(lock_id)?;
            println!("Authorization lock {} removed", lock_id);
            println!("Signature: {}", signature);
        },
        5 => {},
        _ => unreachable!(),
    }
    Ok(())
}

fn create_sub_account_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!("\n{}", "Checking for sub-account...".bright_blue().bold());

    let sub_account = ctx.wallet.as_mut().unwrap().get_sub_account()?;
    if let Some(sub_account) = sub_account {
        println!("Sub-account already exists: {}", sub_account);
    } else {
        println!("Sub-account does not exist, creating...");
        let signature = ctx.wallet.as_mut().unwrap().create_sub_account()?;
        println!("Sub-account created: {}", signature);
    }

    Ok(())
}

fn transfer_from_sub_account_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!(
        "\n{}",
        "Transferring from sub-account...".bright_blue().bold()
    );
    let recipient = Input::<String>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter recipient address")
        .interact_text()?;
    let recipient = Pubkey::from_str(&recipient)?;
    let amount = Input::<u64>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter amount")
        .interact_text()?;
    let sub_account = ctx.wallet.as_mut().unwrap().get_sub_account()?;
    if let Some(sub_account) = sub_account {
        let transfer_ix =
            solana_system_interface::instruction::transfer(&sub_account, &recipient, amount);

        let signature = ctx
            .wallet
            .as_mut()
            .unwrap()
            .sign_with_sub_account(vec![transfer_ix], None)
            .unwrap();

        println!("Signature: {}", signature);
    } else {
        println!("Sub-account does not exist!");
    }

    Ok(())
}

pub fn withdraw_from_sub_account_interactive(ctx: &mut SwigCliContext) -> Result<()> {
    println!(
        "\n{}",
        "Withdrawing from sub-account...".bright_blue().bold()
    );

    let sub_account = Input::<String>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter Sub account address")
        .interact_text()?;
    let sub_account = Pubkey::from_str(&sub_account)?;

    let amount = Input::<u64>::with_theme(&ColorfulTheme::default())
        .with_prompt("Enter amount")
        .interact_text()?;

    ctx.wallet
        .as_mut()
        .unwrap()
        .withdraw_from_sub_account(sub_account, amount)?;

    Ok(())
}

fn toggle_sub_account_interactive(
    ctx: &mut SwigCliContext,
    sub_account_role_id: u32,
) -> Result<()> {
    println!("\n{}", "Toggling sub-account...".bright_blue().bold());

    let sub_account = ctx.wallet.as_mut().unwrap().get_sub_account()?;

    let current_role_id = ctx.wallet.as_ref().unwrap().get_current_role_id()?;

    if let Some(sub_account) = sub_account {
        ctx.wallet.as_mut().unwrap().toggle_sub_account(
            sub_account,
            current_role_id,
            sub_account_role_id,
            true,
        )?;
    }

    Ok(())
}

pub fn format_authority(authority: &str, authority_type: &AuthorityType) -> Result<Vec<u8>> {
    match authority_type {
        AuthorityType::Ed25519 | AuthorityType::Ed25519Session => {
            let authority = Pubkey::from_str(authority)?;
            Ok(authority.to_bytes().to_vec())
        },
        AuthorityType::Secp256k1 | AuthorityType::Secp256k1Session => {
            crate::format_authority(authority, authority_type)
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

pub fn get_authorities(ctx: &mut SwigCliContext) -> Result<HashMap<String, Vec<u8>>> {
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
                    let authority = role.authority.identity().unwrap();
                    // For Secp256k1, encode as hex string
                    let authority_hex = hex::encode(authority);
                    authorities.insert(format!("0x{}", authority_hex), authority.to_vec());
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

/// Validates if a Secp256r1 public key is a valid point on the curve
fn validate_secp256r1_public_key(public_key: &[u8; 33]) -> Result<(), anyhow::Error> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| anyhow!("Failed to create EC group: {}", e))?;

    let mut ctx =
        BigNumContext::new().map_err(|e| anyhow!("Failed to create BigNum context: {}", e))?;

    let point = EcPoint::from_bytes(&group, public_key, &mut ctx)
        .map_err(|e| anyhow!("Invalid Secp256r1 public key: {}", e))?;

    // Check if the point is at infinity
    if point.is_infinity(&group) {
        return Err(anyhow!("Secp256r1 public key is at infinity"));
    }

    Ok(())
}
