//! Instruction definitions for the Swig wallet program.
//!
//! This module defines all instructions that can be processed by the Swig
//! wallet program. Each instruction variant specifies its required accounts and
//! their properties (writable, signer, etc.). The instructions support wallet
//! creation, authority management, session management, and sub-account
//! operations.

use num_enum::{FromPrimitive, IntoPrimitive};
use pinocchio::{account_info::AccountInfo, program_error::ProgramError};
use shank::{ShankContext, ShankInstruction};

/// Instructions supported by the Swig wallet program.
///
/// Each variant represents a different operation that can be performed. The
/// accounts required for each instruction are specified using the `account`
/// attribute. The instruction data format is documented in the variant
/// description.
#[derive(Clone, Copy, Debug, ShankContext, ShankInstruction, FromPrimitive, IntoPrimitive)]
#[rustfmt::skip]
#[repr(u16)]
pub enum SwigInstruction {
    /// Creates a new Swig wallet.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account to create
    /// 2. `[writable, signer]` Payer account for rent
    /// 3. `[writable]` Swig wallet address account to create
    /// 4. `[writable]` System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="swig_wallet_address", desc="the swig wallet address account")]
    #[account(3, name="system_program", desc="the system program")]
    #[num_enum(default)]
    CreateV1 = 0,

    /// Adds a new authority to the wallet.
    ///
    /// Required accounts:
    /// 1. `[writable, signer]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. System program account
    #[account(0, writable, signer, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    AddAuthorityV1 = 1,

    /// Removes an authority from the wallet.
    ///
    /// Blocked while the role holds an active authorization lock. Once its
    /// locks are all inactive (expired or captured to zero), the removal also
    /// prunes them, refunding their rent with the role's.
    ///
    /// Required accounts:
    /// 1. `[writable, signer]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. System program account
    #[account(0, writable, signer, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    RemoveAuthorityV1 = 2,

    /// Updates an existing authority in the wallet.
    ///
    /// Required accounts:
    /// 1. `[writable, signer]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. System program account
    #[account(0, writable, signer, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    UpdateAuthorityV1 = 3,

    /// DEPRECATED: Signs and executes a transaction (V1 accounts only).
    ///
    /// This instruction is no longer supported. Use SignV2 instead.
    /// The discriminator value 4 is reserved to maintain backwards compatibility.
    #[doc(hidden)]
    #[account(0, name="deprecated", desc="deprecated instruction")]
    DeprecatedSignV1 = 4,

    /// Creates a new session for temporary authority.
    ///
    /// Required accounts:
    /// 1. `[writable, signer]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. System program account
    #[account(0, writable, signer, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    CreateSessionV1 = 5,

    /// Creates a new sub-account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. `[writable]` Sub-account to create
    /// 4. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="sub_account", desc="the sub account to be created")]
    #[account(3, name="system_program", desc="the system program")]
    CreateSubAccountV1 = 6,

    /// Withdraws funds from a sub-account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. `[writable]` Sub-account to withdraw from
    /// 4. `[writable]` Swig wallet address account (destination)
    /// 5. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="sub_account", desc="the sub account to withdraw from")]
    #[account(3, name="authority_context", desc="authority context: signer for Ed25519, sysvar for Secp256r1, or placeholder for Secp256k1")]
    #[account(4, writable, name="swig_wallet_address", desc="the swig wallet address (destination)")]
    #[account(5, name="system_program", desc="the system program")]
    WithdrawFromSubAccountV1 = 7,

    /// Signs and executes a transaction from a sub-account.
    ///
    /// Required accounts:
    /// 1. Swig wallet account
    /// 2. `[writable]` Sub-account
    /// 3. System program account
    #[account(0, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, name="sub_account", desc="the sub account")]
    #[account(2, name="system_program", desc="the system program")]
    SubAccountSignV1 = 9,

    /// Toggles the enabled state of a sub-account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[signer]` Payer account
    /// 3. `[writable]` Sub-account to toggle
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="sub_account", desc="the sub account to toggle enabled state")]
    ToggleSubAccountV1 = 10,

    /// Signs and executes a transaction (V2 accounts).
    ///
    /// The instruction data includes:
    /// - Instruction payload with offset and length
    /// - Authority payload with offset and length
    /// Additional accounts may be required for CPI calls.
    ///
    /// Active authorization locks held by other roles bound how far each
    /// writable locked account may fall. The signing role's own locks do not
    /// restrict it; its net outflow from a locked account captures (lowers)
    /// those locks, which SignV2 writes back to the Swig account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Swig wallet address account
    /// 3. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="swig_wallet_address", desc="the swig smart wallet address")]
    #[account(2, name="system_program", desc="the system program")]
    SignV2 = 11,

    /// Migrates a Swig account to support wallet address feature.
    ///
    /// This instruction updates the Swig account structure from the old format
    /// (with reserved_lamports) to the new format (with wallet_bump + padding)
    /// and creates the associated wallet address account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account to migrate
    /// 2. `[writable, signer]` Authority with ManageAuthority permission or hardcoded admin
    /// 3. `[writable, signer]` Payer account for rent
    /// 4. `[writable]` Swig wallet address account to create
    /// 5. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet to migrate")]
    #[account(1, writable, signer, name="authority", desc="authority with manage authority permission or admin")]
    #[account(2, writable, signer, name="payer", desc="the payer")]
    #[account(3, writable, name="swig_wallet_address", desc="the swig wallet address account to create")]
    #[account(4, name="system_program", desc="the system program")]
    MigrateToWalletAddressV1 = 12,

    /// Transfers assets from the swig account to the swig wallet address.
    ///
    /// This instruction transfers all assets (SOL and SPL tokens) held by the
    /// swig account to the swig wallet address account. This is useful after
    /// migration where assets need to be moved from the old swig account to
    /// the new wallet address structure.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account (source)
    /// 2. `[writable]` Swig wallet address account (destination)
    /// 3. `[writable, signer]` Payer account
    /// 4. System program account
    /// 5. Optional authority context: signer for Ed25519, instructions sysvar
    ///    for Secp256r1/ProgramExec, or program-ID sentinel for Secp256k1
    /// 6. Optional `(source, destination, token_program)` account triples
    ///
    /// Legacy Secp256k1 clients may omit account 5. Canonical builders always
    /// include it so the SPL migration tail begins at a stable index. Shank
    /// optional-account clients must use the program ID as the sentinel.
    #[account(0, writable, name="swig", desc="the swig smart wallet (source)")]
    #[account(1, writable, name="swig_wallet_address", desc="the swig wallet address (destination)")]
    #[account(2, writable, signer, name="payer", desc="the payer")]
    #[account(3, name="system_program", desc="the system program")]
    #[account(4, optional, name="authority_context", desc="authority context; use the program ID sentinel when omitted")]
    TransferAssetsV1 = 13,

    /// Closes a single token account owned by the swig wallet.
    ///
    /// The token account must have zero balance. Rent is returned to destination.
    /// This instruction handles both V1 (swig as authority) and V2 (swig_wallet_address
    /// as authority) token accounts automatically.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable]` Swig wallet address PDA
    /// 3. `[writable]` Destination for rent
    /// 4. `[writable]` Token account to close
    /// 5. Token program (SPL Token or Token-2022)
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, name="swig_wallet_address", desc="the swig wallet address PDA")]
    #[account(2, writable, name="destination", desc="rent destination")]
    // #[account(3, writable, name="token_account", desc="the token account to close")]
    #[account(3, name="token_program", desc="the token program")]
    CloseTokenAccountV1 = 14,

    /// Closes the swig account and returns all lamports to destination.
    ///
    /// This instruction should only be called after all token accounts
    /// and sub-accounts have been closed. It handles both V1 and V2 accounts:
    /// - Transfers all lamports from swig_wallet_address to destination (if any)
    /// - Transfers all lamports from swig to destination
    /// - Closes the swig account
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account to close
    /// 2. `[writable]` Swig wallet address PDA
    /// 3. `[writable]` Destination for all SOL and rent
    /// 4. System program
    #[account(0, writable, name="swig", desc="the swig smart wallet to close")]
    #[account(1, writable, name="swig_wallet_address", desc="the swig wallet address PDA")]
    #[account(2, writable, name="destination", desc="destination for SOL and rent")]
    #[account(3, name="system_program", desc="the system program")]
    CloseSwigV1 = 15,

    /// Replaces a role's signer while preserving its type and permissions.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    ///
    /// Additional authority-specific accounts follow the Swig account. An
    /// Ed25519 or session authority supplies its signer account. Secp256r1 and
    /// ProgramExec authorities supply the instructions sysvar. ProgramExec also
    /// supplies the Swig wallet address.
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    ReplaceAuthorityV1 = 16,

    /// Sets an immutable rent claimer for this swig wallet.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    SetRentClaimerV1 = 17,

    /// Creates a new V2 sub-account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account for rent
    /// 3. `[writable]` V2 sub-account state account to create
    /// 4. `[writable]` V2 sub-account asset account to create
    /// 5. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="sub_account_state", desc="the v2 sub account state account to create")]
    #[account(3, writable, name="sub_account", desc="the v2 sub account asset account to create")]
    #[account(4, name="system_program", desc="the system program")]
    CreateSubAccountV2 = 18,

    /// Toggles the enabled kill-switch on a V2 sub-account.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. `[writable]` V2 sub-account state account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, writable, name="sub_account_state", desc="the v2 sub account state account to toggle")]
    ToggleSubAccountV2 = 19,

    /// Signs and executes a transaction as a V2 sub-account asset account.
    ///
    /// Swig is writable because Secp authorities record their signature odometer
    /// in the swig account during authentication.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. V2 sub-account state account
    /// 3. `[writable]` V2 sub-account asset account (CPI signer)
    /// 4. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, name="sub_account_state", desc="the v2 sub account state account")]
    #[account(2, writable, name="sub_account", desc="the v2 sub account asset account")]
    #[account(3, name="system_program", desc="the system program")]
    SubAccountSignV2 = 20,

    /// Withdraws assets from a V2 sub-account to the swig wallet address.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer account
    /// 3. V2 sub-account state account
    /// 4. `[writable]` V2 sub-account asset account (source)
    /// 5. `[writable]` Swig wallet address account (destination)
    /// 6. `[name]` authority context (signer for Ed25519, sysvar for Secp256r1, placeholder for Secp256k1)
    /// 7. System program account
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="sub_account_state", desc="the v2 sub account state account")]
    #[account(3, writable, name="sub_account", desc="the v2 sub account asset account to withdraw from")]
    #[account(4, writable, name="swig_wallet_address", desc="the swig wallet address (destination)")]
    #[account(5, name="authority_context", desc="authority context: signer for Ed25519, sysvar for Secp256r1, or placeholder for Secp256k1")]
    #[account(6, name="system_program", desc="the system program")]
    WithdrawFromSubAccountV2 = 21,

    /// Closes a disabled V1 sub-account. Operational SOL returns to the Swig
    /// wallet address; rent returns to the configured rent claimer, or to the
    /// wallet when no claimer is configured. Token accounts and other positions
    /// controlled by the child PDA must be closed first.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer for legacy count-tail initialization
    /// 3. `[writable]` V1 sub-account asset PDA
    /// 4. `[writable]` Swig wallet address PDA
    /// 5. `[writable, optional]` Configured rent claimer. Use the program ID
    ///    placeholder when no claimer is configured.
    /// 6. System program
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="payer for legacy count initialization")]
    #[account(2, writable, name="sub_account", desc="the v1 sub account asset PDA")]
    #[account(3, writable, name="swig_wallet_address", desc="the swig wallet address destination")]
    #[account(4, writable, optional, name="rent_claimer_destination", desc="the configured rent claimer; omit when unset")]
    #[account(5, name="system_program", desc="the system program")]
    CloseSubAccountV1 = 22,

    /// Closes a disabled V2 sub-account state/asset PDA pair. Operational SOL
    /// returns to the Swig wallet address; each account's rent reserve returns
    /// to the configured rent claimer, or to the wallet when no claimer is
    /// configured. Token accounts and other positions controlled by the asset
    /// PDA must be closed first.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. `[writable, signer]` Payer for legacy count-tail initialization
    /// 3. `[writable]` V2 sub-account state PDA
    /// 4. `[writable]` V2 sub-account asset PDA
    /// 5. `[writable]` Swig wallet address PDA
    /// 6. `[writable, optional]` Configured rent claimer. Use the program ID
    ///    placeholder when no claimer is configured.
    /// 7. System program
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="payer for legacy count initialization")]
    #[account(2, writable, name="sub_account_state", desc="the v2 sub account state PDA")]
    #[account(3, writable, name="sub_account", desc="the v2 sub account asset PDA")]
    #[account(4, writable, name="swig_wallet_address", desc="the swig wallet address destination")]
    #[account(5, writable, optional, name="rent_claimer_destination", desc="the configured rent claimer; omit when unset")]
    #[account(6, name="system_program", desc="the system program")]
    CloseSubAccountV2 = 23,

    /// Activates a reserved wallet from its canonical binary package.
    /// Data is opcode:u16 LE followed by the 99/100-byte package.
    #[account(0, writable, name="swig", desc="the reserved config PDA")]
    #[account(1, writable, signer, name="payer", desc="the external rent payer")]
    #[account(2, writable, name="swig_wallet_address", desc="the deposit PDA")]
    #[account(3, name="system_program", desc="the system program")]
    CreateReservedV1 = 24,

    /// Reserves part of one wallet asset account until an expiry slot, like a
    /// card authorization hold.
    ///
    /// While active, every other role (`All` included) may spend only the
    /// account's balance minus the locks it does not hold. The creating role
    /// may spend the reserved funds; SignV2 captures its locks by the
    /// account's net outflow, and a lock captured to zero becomes inactive.
    /// A limited role may lock at most what its limits would let it spend;
    /// limits are charged when the funds are spent, not when they are locked.
    /// Only the creating role may release the lock before it expires.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. Swig wallet address PDA
    /// 3. `[writable, signer]` Payer for the lock's rent
    /// 4. System program account
    /// 5. Asset account: the swig wallet address for native SOL, or a token
    ///    account owned by it
    /// 6. Token mint (trailing; required for Token-2022 asset accounts)
    ///
    /// Authority accounts follow. The config and wallet address come first so
    /// ProgramExec authorities can bind to them.
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, name="swig_wallet_address", desc="the swig wallet address")]
    #[account(2, writable, signer, name="payer", desc="the payer")]
    #[account(3, name="system_program", desc="the system program")]
    #[account(4, name="asset_account", desc="the wallet address or token account to lock")]
    AddAuthorizationLockV1 = 25,

    /// Releases an authorization lock. The creating role may release its own
    /// lock at any time; once expired or fully captured, a role with All,
    /// AllButManageAuthority, ManageAuthority, or ManageAuthorizationLocks may
    /// remove it. Rent returns
    /// to the configured rent claimer, or to the payer when none is set.
    ///
    /// Required accounts:
    /// 1. `[writable]` Swig wallet account
    /// 2. Swig wallet address PDA
    /// 3. `[writable, signer]` Payer, and the refund destination without a
    ///    rent claimer
    /// 4. System program account
    /// 5. `[writable]` Configured rent claimer (trailing; required when one is set)
    ///
    /// Authority accounts follow. The config and wallet address come first so
    /// ProgramExec authorities can bind to them.
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, name="swig_wallet_address", desc="the swig wallet address")]
    #[account(2, writable, signer, name="payer", desc="the payer")]
    #[account(3, name="system_program", desc="the system program")]
    RemoveAuthorizationLockV1 = 26,

    /// Validates the next bounded batch of V2 children for a proposed rent
    /// recipient. Progress is not an active rent claim. Repeat with the same
    /// recipient to resume; a different recipient restarts validation.
    #[account(0, writable, name="swig", desc="the swig smart wallet")]
    #[account(1, writable, signer, name="payer", desc="the payer")]
    #[account(2, name="system_program", desc="the system program")]
    ValidateRentClaimerV1 = 27,
}
