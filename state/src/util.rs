//! Utility functions and macros for the state crate.
//!
//! This module provides helper utilities for common operations like reading
//! numeric fields from byte arrays in a safe and efficient manner.

/// Reads a fixed-width little-endian integer from a checked slice.
#[macro_export]
macro_rules! read_numeric_field {
    ($data:expr, $start:expr, $end:expr, $type:ty, $width:expr, $error:expr) => {{
        let field: [u8; $width] = $data
            .get($start..$end)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or($error)?;
        Ok(<$type>::from_le_bytes(field) as u128)
    }};
}
