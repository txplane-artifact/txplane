//! Entry binding expansion, independent of the deployment's numeric handles.
use crate::{Scope, Topology};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Base,
    DomainDenyAll,
    CallbackEntryDeny,
    ControlledCallback,
    ControlledGrantEffect,
    LiquidationControlled,
    ControlledDomainOnly,
}
impl Profile {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "base" => Self::Base,
            "domain-deny-all" => Self::DomainDenyAll,
            "callback-entry-deny" => Self::CallbackEntryDeny,
            "controlled-callback" => Self::ControlledCallback,
            "controlled-grant-effect" => Self::ControlledGrantEffect,
            "liquidation-controlled" => Self::LiquidationControlled,
            "controlled-domain-only" => Self::ControlledDomainOnly,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub no_reentry: Option<Scope>,
    pub topology: Option<Topology>,
    pub grant_shape_required: bool,
    pub effect_commitment_required: bool,
}

/// Returns the intended binding, not a claim that deployment installed it.
/// Entries 0..=4 are A's frozen business interface. Test-only adversarial
/// entries remain outside profile-wide binding expansion.
pub fn binding(profile: Profile, entry: u32, a: u32, b: u32, b_domain: u32) -> Option<Binding> {
    if entry > 4 || [a, b, b_domain].contains(&u32::MAX) || a == b {
        return None;
    }
    let nr = match profile {
        Profile::DomainDenyAll => true,
        Profile::CallbackEntryDeny => entry == 1,
        Profile::LiquidationControlled => matches!(entry, 0 | 3 | 4),
        _ => false,
    };
    let controlled = matches!(
        profile,
        Profile::ControlledCallback
            | Profile::ControlledGrantEffect
            | Profile::LiquidationControlled
            | Profile::ControlledDomainOnly
    );
    let domain_only = profile == Profile::ControlledDomainOnly;
    Some(Binding {
        no_reentry: if nr { Some(Scope::Domain) } else { None },
        topology: if controlled && entry == 1 {
            Some(Topology {
                mask: if domain_only { 4 } else { 7 },
                caller_contract: if domain_only { 0 } else { b },
                caller_entry: 0,
                caller_domain: b_domain,
                ancestor_contract: a,
                ancestor_entry: 0,
                max_depth: 3,
            })
        } else {
            None
        },
        grant_shape_required: profile == Profile::ControlledGrantEffect && entry == 1,
        effect_commitment_required: profile == Profile::ControlledGrantEffect && entry == 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_profiles_expand_exact_entry_sets() {
        for (name, nr, topology, grant, effect) in [
            ("base", 0, 0, 0, 0),
            ("domain-deny-all", 31, 0, 0, 0),
            ("callback-entry-deny", 2, 0, 0, 0),
            ("controlled-callback", 0, 2, 0, 0),
            ("controlled-grant-effect", 0, 2, 2, 1),
            ("liquidation-controlled", 25, 2, 0, 0),
            ("controlled-domain-only", 0, 2, 0, 0),
        ] {
            for entry in 0..5 {
                let b = binding(Profile::parse(name).unwrap(), entry, 10, 20, 92).unwrap();
                assert_eq!(
                    b.no_reentry.is_some(),
                    nr & (1 << entry) != 0,
                    "{name}/{entry}"
                );
                assert_eq!(b.topology.is_some(), topology & (1 << entry) != 0);
                assert_eq!(b.grant_shape_required, grant & (1 << entry) != 0);
                assert_eq!(b.effect_commitment_required, effect & (1 << entry) != 0);
                if let Some(t) = b.topology {
                    assert_eq!(Topology::decode(&t.encode()), Ok(t));
                }
            }
        }
        assert!(Profile::parse("single-entry").is_none());
        assert!(binding(Profile::Base, 5, 10, 20, 92).is_none());
        assert!(binding(Profile::Base, 0, 10, 10, 92).is_none());
    }
}
