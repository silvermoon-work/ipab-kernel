//! IPAB 1.0.0 wire types, error codes, and validation rules.

/// Fixed ABI version implemented by this workspace.
pub const ABI_VERSION: &str = "1.0.0";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_v1() {
        assert_eq!(ABI_VERSION, "1.0.0");
    }
}
