//! Compile-time type definitions for the macro.
//!
//! These types are independent of runtime types and used only for parsing and validation.
//! Generated code references runtime types via the SDK path.

/// Compile-time ability flags (independent of runtime).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacroAbilities {
    bits: u8,
}

impl MacroAbilities {
    /// KEY ability: object can be on-chain with global id.
    pub const KEY: u8 = 1 << 0; // 0x01
    /// STORE ability: value can be stored in objects.
    pub const STORE: u8 = 1 << 1; // 0x02
    /// COPY ability: copyable resource semantics.
    pub const COPY: u8 = 1 << 2; // 0x04
    /// DROP ability: droppable resource semantics.
    pub const DROP: u8 = 1 << 3; // 0x08

    /// Creates an empty ability set.
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Creates from bit flags for internal generator tests.
    #[cfg(test)]
    pub const fn new(bits: u8) -> Self {
        Self { bits }
    }

    /// Whether KEY is set.
    pub const fn has_key(self) -> bool {
        (self.bits & Self::KEY) != 0
    }

    /// Whether STORE is set.
    pub const fn has_store(self) -> bool {
        (self.bits & Self::STORE) != 0
    }

    /// Whether COPY is set.
    pub const fn has_copy(self) -> bool {
        (self.bits & Self::COPY) != 0
    }

    /// Whether DROP is set.
    pub const fn has_drop(self) -> bool {
        (self.bits & Self::DROP) != 0
    }

    /// Validates ability combination (KEY cannot coexist with COPY or DROP).
    pub const fn is_valid(self) -> bool {
        if self.has_key() && self.has_copy() {
            return false;
        }
        if self.has_key() && self.has_drop() {
            return false;
        }
        true
    }

    /// Parses abilities from ident strings (macro use).
    pub fn parse_from_idents(idents: &[&str]) -> Result<Self, &'static str> {
        let mut bits = 0u8;

        for ident in idents {
            match *ident {
                "key" => bits |= Self::KEY,
                "store" => bits |= Self::STORE,
                "copy" => bits |= Self::COPY,
                "drop" => bits |= Self::DROP,
                _ => return Err("unknown ability"),
            }
        }

        let abilities = Self { bits };
        if !abilities.is_valid() {
            return Err("invalid ability combination");
        }

        Ok(abilities)
    }

    /// Comma-separated ability names for tooling (e.g. rustdoc/ABI).
    /// Used by the macro to emit `#[doc = " txplane_abilities(key, store) "]` so
    /// tools can parse abilities from Item.attrs without seeing the original attribute.
    pub fn to_ability_doc_list(&self) -> String {
        let mut names = Vec::new();
        if self.has_key() {
            names.push("key");
        }
        if self.has_store() {
            names.push("store");
        }
        if self.has_copy() {
            names.push("copy");
        }
        if self.has_drop() {
            names.push("drop");
        }
        names.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ability_constants() {
        // Constants must match runtime
        assert_eq!(MacroAbilities::KEY, 1 << 0);
        assert_eq!(MacroAbilities::STORE, 1 << 1);
        assert_eq!(MacroAbilities::COPY, 1 << 2);
        assert_eq!(MacroAbilities::DROP, 1 << 3);
    }

    #[test]
    fn test_ability_parsing() {
        let abilities = MacroAbilities::parse_from_idents(&["key", "store"]).unwrap();
        assert!(abilities.has_key());
        assert!(abilities.has_store());
        assert!(!abilities.has_copy());
        assert!(!abilities.has_drop());
    }

    #[test]
    fn test_invalid_combinations() {
        // KEY and COPY cannot coexist
        let result = MacroAbilities::parse_from_idents(&["key", "copy"]);
        assert!(result.is_err());

        // KEY and DROP cannot coexist
        let result = MacroAbilities::parse_from_idents(&["key", "drop"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_valid_combinations() {
        // COPY and DROP can coexist
        let abilities = MacroAbilities::parse_from_idents(&["copy", "drop"]).unwrap();
        assert!(abilities.has_copy());
        assert!(abilities.has_drop());

        // KEY and STORE can coexist
        let abilities = MacroAbilities::parse_from_idents(&["key", "store"]).unwrap();
        assert!(abilities.has_key());
        assert!(abilities.has_store());
    }
}
