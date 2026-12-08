//! Versioned module-private configuration. No new Kernel ABI.
#![no_std]

pub const VERSION: u32 = 1;
pub const MAX_ANCESTORS: u32 = 64;
pub const CALLER_CONTRACT: u32 = 1;
pub const CALLER_ENTRY: u32 = 2;
pub const CALLER_DOMAIN: u32 = 4;

pub mod evidence;
pub mod profiles;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Length,
    Version,
    Value,
}

fn words<const N: usize>(bytes: &[u8]) -> Result<[u32; N], ConfigError> {
    if bytes.len() != N * 4 {
        return Err(ConfigError::Length);
    }
    let mut result = [0; N];
    for (word, chunk) in result.iter_mut().zip(bytes.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    if result[0] != VERSION {
        return Err(ConfigError::Version);
    }
    Ok(result)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Scope {
    Entry = 1,
    Contract = 2,
    Domain = 3,
}

impl Scope {
    pub fn decode(bytes: &[u8]) -> Result<Self, ConfigError> {
        match words::<2>(bytes)?[1] {
            1 => Ok(Self::Entry),
            2 => Ok(Self::Contract),
            3 => Ok(Self::Domain),
            _ => Err(ConfigError::Value),
        }
    }
    pub fn encode(self) -> [u8; 8] {
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&VERSION.to_le_bytes());
        bytes[4..].copy_from_slice(&(self as u32).to_le_bytes());
        bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topology {
    pub mask: u32,
    pub caller_contract: u32,
    pub caller_entry: u32,
    pub caller_domain: u32,
    pub ancestor_contract: u32,
    pub ancestor_entry: u32,
    pub max_depth: u32,
}

impl Topology {
    pub fn decode(bytes: &[u8]) -> Result<Self, ConfigError> {
        let w = words::<8>(bytes)?;
        let value = Self {
            mask: w[1],
            caller_contract: w[2],
            caller_entry: w[3],
            caller_domain: w[4],
            ancestor_contract: w[5],
            ancestor_entry: w[6],
            max_depth: w[7],
        };
        if value.mask == 0
            || value.mask & !7 != 0
            || (value.mask & CALLER_ENTRY != 0 && value.mask & CALLER_CONTRACT == 0)
            || value.max_depth == 0
            || value.max_depth > MAX_ANCESTORS + 1
            || [value.ancestor_contract, value.ancestor_entry].contains(&u32::MAX)
        {
            return Err(ConfigError::Value);
        }
        for (flag, field) in [
            (CALLER_CONTRACT, value.caller_contract),
            (CALLER_ENTRY, value.caller_entry),
            (CALLER_DOMAIN, value.caller_domain),
        ] {
            if (value.mask & flag == 0 && field != 0)
                || (value.mask & flag != 0 && field == u32::MAX)
            {
                return Err(ConfigError::Value);
            }
        }
        Ok(value)
    }
    pub fn encode(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.chunks_exact_mut(4).zip([
            VERSION,
            self.mask,
            self.caller_contract,
            self.caller_entry,
            self.caller_domain,
            self.ancestor_contract,
            self.ancestor_entry,
            self.max_depth,
        ]) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

/// External entry identity of a kernel-projected frame, not a user stack trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub contract: u32,
    pub entry: u32,
    pub domain: u32,
}

pub fn no_reentry(scope: Scope, target: Frame, ancestors: &[Frame]) -> bool {
    ancestors.len() <= MAX_ANCESTORS as usize
        && !ancestors.iter().any(|a| match scope {
            Scope::Entry => a.contract == target.contract && a.entry == target.entry,
            Scope::Contract => a.contract == target.contract,
            Scope::Domain => a.domain == target.domain,
        })
}

pub fn topology(
    config: Topology,
    caller_contract: u32,
    caller_domain: u32,
    ancestors: &[Frame],
) -> bool {
    if Topology::decode(&config.encode()).is_err()
        || ancestors.is_empty()
        || ancestors.len() > MAX_ANCESTORS as usize
        || ancestors.len() + 1 > config.max_depth as usize
    {
        return false;
    }
    let parent = ancestors[0];
    if parent.domain != caller_domain {
        return false;
    }
    if config.mask & CALLER_CONTRACT != 0 && caller_contract != config.caller_contract {
        return false;
    }
    // Entry checks bind the current frame's external entry and its owning member.
    // A same-domain internal member call does not create a new entry identity.
    if config.mask & CALLER_ENTRY != 0
        && (parent.contract != config.caller_contract || parent.entry != config.caller_entry)
    {
        return false;
    }
    if config.mask & CALLER_DOMAIN != 0 && caller_domain != config.caller_domain {
        return false;
    }
    ancestors
        .iter()
        .any(|a| a.contract == config.ancestor_contract && a.entry == config.ancestor_entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Frame = Frame {
        contract: 10,
        entry: 0,
        domain: 91,
    };
    const B: Frame = Frame {
        contract: 20,
        entry: 0,
        domain: 92,
    };
    const CFG: Topology = Topology {
        mask: 7,
        caller_contract: 20,
        caller_entry: 0,
        caller_domain: 92,
        ancestor_contract: 10,
        ancestor_entry: 0,
        max_depth: 3,
    };

    #[test]
    fn config_golden_and_fail_closed() {
        assert_eq!(Scope::Domain.encode(), [1, 0, 0, 0, 3, 0, 0, 0]);
        assert_eq!(
            CFG.encode(),
            [
                1, 0, 0, 0, 7, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 92, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0,
                0, 3, 0, 0, 0
            ]
        );
        for scope in [Scope::Entry, Scope::Contract, Scope::Domain] {
            assert_eq!(Scope::decode(&scope.encode()), Ok(scope));
        }
        for n in 0..32 {
            assert!(Topology::decode(&CFG.encode()[..n]).is_err());
        }
        assert!(Topology::decode(&[0; 36]).is_err());
        for (offset, value) in [(0, 2u32), (4, 8), (4, 2), (28, 0), (28, 66), (20, u32::MAX)] {
            let mut bytes = CFG.encode();
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(Topology::decode(&bytes).is_err());
        }
        assert!(Scope::decode(&[1, 0, 0, 0, 4, 0, 0, 0]).is_err());
    }

    #[test]
    fn nr_scope_matrix() {
        let read = Frame { entry: 2, ..A };
        let member = Frame {
            contract: 11,
            ..read
        };
        let c = Frame {
            domain: 93,
            contract: 30,
            ..read
        };
        assert!(!no_reentry(Scope::Entry, A, &[B, A])); // NR-E01
        assert!(no_reentry(Scope::Entry, read, &[B, A])); // NR-E02
        assert!(!no_reentry(Scope::Contract, read, &[B, A])); // NR-C01
        assert!(no_reentry(Scope::Contract, member, &[B, A])); // NR-C02
        assert!(!no_reentry(Scope::Domain, member, &[B, A])); // NR-D01
        assert!(no_reentry(Scope::Domain, c, &[B, A])); // NR-D02
        assert!(no_reentry(Scope::Domain, A, &[]));
        assert!(!no_reentry(Scope::Entry, c, &[B; 65]));
    }

    #[test]
    fn topology_single_variable_cases() {
        assert!(topology(CFG, 20, 92, &[B, A]));
        assert!(!topology(CFG, 20, 92, &[B])); // N01
        assert!(!topology(CFG, 21, 92, &[Frame { contract: 21, ..B }, A])); // N02a
        let domain_only = Topology {
            mask: 4,
            caller_contract: 0,
            caller_entry: 0,
            ..CFG
        };
        assert!(topology(domain_only, 20, 92, &[B, A]));
        assert!(!topology(
            domain_only,
            30,
            93,
            &[
                Frame {
                    domain: 93,
                    contract: 30,
                    ..B
                },
                A
            ]
        )); // N02b
        assert!(!topology(CFG, 20, 92, &[Frame { entry: 1, ..B }, A])); // N02c
        assert!(!topology(CFG, 20, 92, &[B, A, B, A])); // N10
        assert!(!topology(CFG, 20, 92, &[]));
        assert!(!topology(CFG, 20, 92, &[B, Frame { entry: 4, ..A }]));
    }
}
