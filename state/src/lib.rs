//! state is a crate that provides state management and authentication
//! functionality for the Swig wallet system. It includes account management,
//! role-based access control, and various authentication mechanisms.

//#![no_std]
use pinocchio::program_error::ProgramError;

pub mod action;
pub mod authority;
pub mod constants;
pub mod reservation;
pub mod role;
pub mod sub_account_v2;
pub mod swig;
pub mod tail;
pub mod transmute;
pub mod util;
pub use transmute::{IntoBytes, Transmutable, TransmutableMut};

/// Represents the type discriminator for different account types in the system.
#[repr(u8)]
#[derive(PartialEq, Debug, Copy, Clone)]
pub enum Discriminator {
    SwigConfigAccount = 1,
    SwigSubAccountV2 = 2,
    /// V2 state whose parent is a Swig config address, rather than a wallet ID.
    SwigSubAccountV2Address = 3,
    ClosedSwigAccount = 255,
}

impl TryFrom<u8> for Discriminator {
    type Error = ProgramError;

    fn try_from(discriminator: u8) -> Result<Self, Self::Error> {
        match discriminator {
            1 => Ok(Discriminator::SwigConfigAccount),
            2 => Ok(Discriminator::SwigSubAccountV2),
            3 => Ok(Discriminator::SwigSubAccountV2Address),
            255 => Ok(Discriminator::ClosedSwigAccount),
            _ => Err(ProgramError::InvalidAccountData),
        }
    }
}

/// Represents the possible states of a stake account in the system.
#[derive(PartialEq, Debug, Copy, Clone)]
pub enum StakeAccountState {
    /// Account has not been initialized
    Uninitialized,
    /// Account has been initialized but not yet staked
    Initialized,
    /// Account is actively staking
    Stake,
    /// Account is being used as a rewards pool
    RewardsPool,
}

/// Instruction-local SOL accounting for a classified token account.
#[derive(PartialEq, Debug, Copy, Clone)]
pub enum TokenLamports {
    Untracked,
    Wrapped { reserve: u64 },
    NonNative2022 { balance: u64, data_len: u32 },
}

/// Classifies different types of accounts within the system and their
/// associated data.
#[derive(PartialEq, Debug, Copy, Clone)]
pub enum AccountClassification {
    /// Runtime alias of an account already visited by the accounting pass.
    Duplicate,
    /// No specific classification
    None,
    /// A main Swig v2 account with its lamport balance
    ThisSwigV2 {
        /// The account's lamport balance
        lamports: u64,
    },
    /// A Swig wallet address account
    SwigWalletAddress,
    /// A Swig token account with its token balance
    SwigTokenAccount {
        /// Pre-CPI mint identity, retained when a token account is closed.
        mint: [u8; 32],
        /// Token amount, or actual lamports (including rent) for WSOL.
        balance: u64,
        /// Lamports observed independently of token units.
        lamports: TokenLamports,
        /// Amount spent from this account during this transaction
        spent: u64,
    },
    /// A Swig stake account with its state and balance
    SwigStakeAccount {
        /// The current state of the stake account
        state: StakeAccountState,
        /// The staked balance
        balance: u64,
        /// The account's lamport balance. Tracked separately from `balance`
        /// because an undelegated stake account can be drained by a withdrawal
        /// without its delegated stake amount ever changing.
        lamports: u64,
        /// Amount staked/unstaked during this transaction
        spent: u64,
    },
    /// A program scope account classified from the authenticated role
    ProgramScope {
        /// Balance in the program scope
        balance: u128,
        /// Amount spent from this program scope during this transaction
        spent: u128,
    },
    /// A Swig sub-account with its lamport balance
    SwigSubAccount {
        /// The sub-account's lamport balance
        lamports: u64,
    },
}

/// Error types related to state management operations.
pub enum SwigStateError {
    /// Account data is invalid or corrupted
    InvalidAccountData = 1000,
    /// Action data is invalid or malformed
    InvalidActionData,
    /// Authority data is invalid or malformed
    InvalidAuthorityData,
    /// Role data is invalid or malformed
    InvalidRoleData,
    /// Swig account data is invalid or malformed
    InvalidSwigData,
    /// Specified role could not be found
    RoleNotFound,
    /// Error loading permissions
    PermissionLoadError,
    /// Adding an authority requires at least one action
    InvalidAuthorityMustHaveAtLeastOneAction,
    /// Trailing region after the roles is neither empty nor a well-formed
    /// rent-claimer tail entry.
    InvalidRentClaimerLayout,
    /// A role may not hold two scoped V2 sub-account actions for the same
    /// `(permission type, subacc_id)`, nor two create markers.
    DuplicateV2SubAccountAction,
    /// A scoped V2 sub-account action must target an id below the wallet's
    /// current monotonic sub-account counter.
    SubAccountV2PermissionTargetDoesNotExist,
    /// A role may not hold the same non-repeatable permission type more than
    /// once.
    DuplicateNonRepeatableAction,
    /// Config seed prefix tail entry is malformed, duplicated, or unsupported.
    InvalidSeedPrefix,
    /// The authorization-lock tail entry is malformed.
    InvalidAuthorizationLockLayout,
    /// The wallet already stores the maximum number of authorization locks.
    AuthorizationLockLimitReached,
    /// A role may hold at most one destination-limit action of each type for
    /// the same `(destination, mint)` key. SignV2 charges a debit against
    /// exactly one matching limit, so a same-type duplicate is inert and only
    /// inflates the lock-reservation capacity.
    DuplicateDestinationLimit,
    /// A role may hold at most one general token limit of each type per mint.
    DuplicateTokenLimit,
}

/// Error types related to authentication operations.
pub enum SwigAuthenticateError {
    /// Invalid authority provided
    InvalidAuthority = 3000,
    /// Invalid authority payload format
    InvalidAuthorityPayload,
    /// Invalid data payload format
    InvalidDataPayload,
    /// Missing Ed25519 authority account
    InvalidAuthorityEd25519MissingAuthorityAccount,
    /// Authority does not support session-based authentication
    AuthorityDoesNotSupportSessionBasedAuth,
    /// Generic permission denied error
    PermissionDenied,
    /// Missing required permission
    PermissionDeniedMissingPermission,
    /// Token account permission check failed
    PermissionDeniedTokenAccountPermissionFailure,
    /// Token account has an active delegate or close authority
    PermissionDeniedTokenAccountDelegatePresent,
    /// Token account is not initialized
    PermissionDeniedTokenAccountNotInitialized,
    /// No permission to manage authority
    PermissionDeniedToManageAuthority,
    /// Insufficient balance for operation
    PermissionDeniedInsufficientBalance,
    /// Cannot remove root authority
    PermissionDeniedCannotRemoveRootAuthority,
    /// Cannot update root authority
    PermissionDeniedCannotUpdateRootAuthority,
    /// Session has expired
    PermissionDeniedSessionExpired,
    /// Invalid Secp256k1 signature
    PermissionDeniedSecp256k1InvalidSignature,
    /// Secp256k1 signature age is invalid
    PermissionDeniedSecp256k1InvalidSignatureAge,
    /// Secp256k1 signature has been reused
    PermissionDeniedSecp256k1SignatureReused,
    /// Invalid Secp256k1 hash
    PermissionDeniedSecp256k1InvalidHash,
    /// Secp256r1 signature has been reused
    PermissionDeniedSecp256r1SignatureReused,
    /// Stake account is in an invalid state
    PermissionDeniedStakeAccountInvalidState,
    /// Cannot reuse session key
    InvalidSessionKeyCannotReuseSessionKey,
    /// Invalid session duration
    InvalidSessionDuration,
    /// Token account authority is not the Swig account
    PermissionDeniedTokenAccountAuthorityNotSwig,
    /// Invalid Secp256r1 instruction
    PermissionDeniedSecp256r1InvalidInstruction,
    /// Invalid Secp256r1 public key
    PermissionDeniedSecp256r1InvalidPubkey,
    /// Invalid Secp256r1 message hash
    PermissionDeniedSecp256r1InvalidMessageHash,
    /// Invalid Secp256r1 message
    PermissionDeniedSecp256r1InvalidMessage,
    /// Invalid Secp256r1 authentication kind
    PermissionDeniedSecp256r1InvalidAuthenticationKind,
    /// SOL destination limit exceeded
    PermissionDeniedSolDestinationLimitExceeded,
    /// SOL destination recurring limit exceeded
    PermissionDeniedSolDestinationRecurringLimitExceeded,
    /// Token destination limit exceeded
    PermissionDeniedTokenDestinationLimitExceeded,
    /// Token destination recurring limit exceeded
    PermissionDeniedRecurringTokenDestinationLimitExceeded,
    /// Program execution instruction is invalid
    PermissionDeniedProgramExecInvalidInstruction,
    /// Program execution program ID does not match
    PermissionDeniedProgramExecInvalidProgram,
    /// Program execution instruction data does not match prefix
    PermissionDeniedProgramExecInvalidInstructionData,
    /// Program execution missing required accounts
    PermissionDeniedProgramExecMissingAccounts,
    /// Program execution config account index mismatch
    PermissionDeniedProgramExecInvalidConfigAccount,
    /// Program execution wallet account index mismatch
    PermissionDeniedProgramExecInvalidWalletAccount,
    /// Program execution cannot be the Swig program
    PermissionDeniedProgramExecCannotBeSwig,
    /// Invalid Falcon-512 signature
    PermissionDeniedFalcon512InvalidSignature,
    /// Falcon-512 signature age is invalid
    PermissionDeniedFalcon512InvalidSignatureAge,
    /// Falcon-512 signature has been reused
    PermissionDeniedFalcon512SignatureReused,
    /// Invalid Winternitz signature
    PermissionDeniedWinternitzInvalidSignature,
    /// Winternitz signature age is invalid
    PermissionDeniedWinternitzInvalidSignatureAge,
    /// Invalid XMSS signature
    PermissionDeniedXmssInvalidSignature,
    /// XMSS signature age is invalid
    PermissionDeniedXmssInvalidSignatureAge,
    /// XMSS leaf has already been used
    PermissionDeniedXmssLeafReused,
    /// Invalid ML-DSA-44 signature
    PermissionDeniedMlDsa44InvalidSignature,
    /// ML-DSA-44 signature age is invalid
    PermissionDeniedMlDsa44InvalidSignatureAge,
    /// ML-DSA-44 signature has been reused
    PermissionDeniedMlDsa44SignatureReused,
}

impl From<SwigStateError> for ProgramError {
    fn from(e: SwigStateError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

impl From<SwigAuthenticateError> for ProgramError {
    fn from(e: SwigAuthenticateError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
