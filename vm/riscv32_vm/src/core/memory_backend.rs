//! Node-local selection of the physical guest-memory implementation.
//!
//! The selector is deliberately absent from every guest ABI and execution
//! profile.  A requested backend must be the backend that is actually created;
//! callers may never silently substitute the software implementation.

use std::fmt;

/// Backend choices admitted by this compiled artifact.
///
/// `HostOnly` is a deployment policy, not a claim that all legacy software
/// containers have been removed.  In particular, HostBootstrap can still use
/// bounded byte containers before a Host mapping is published; HostActive
/// fetch/load/store may never select Software-MMU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryBackendBuildPolicy {
    SoftwareOnly,
    DualCapability,
    HostOnly,
}

impl MemoryBackendBuildPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareOnly => "software-mmu-only",
            Self::DualCapability => "dual-capability",
            Self::HostOnly => "host-mmu-only",
        }
    }
}

impl fmt::Display for MemoryBackendBuildPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Actual VM-local routing state, not the embedder's requested backend.
/// A missing window never authorizes a transition back to software memory.
#[cfg(all(feature = "host-mmu", target_os = "linux", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum MemoryBackendState {
    Software,
    HostBootstrap,
    HostActive,
    HostFaulted,
    HostReclaimed,
}

/// Physical memory implementation requested by the embedding host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryBackendKind {
    /// Existing `GuestMemory` plus software `MemoryView` translation.
    SoftwareMmu,
    /// Linux Host-MMU implementation from the staged convergence plan.
    HostMmu,
}

impl MemoryBackendKind {
    /// Opt-in process selection for runners and acceptance harnesses. The
    /// feature-selected `Default` and explicit constructors remain unchanged.
    /// Invalid/empty/non-Unicode settings are errors, never a software fallback.
    pub fn from_environment() -> Result<Self, String> {
        Self::resolve_environment()
    }

    /// Resolve the process environment through the compiled-artifact policy.
    /// Parsing alone never authorizes a backend in a fixed deployment artifact.
    pub fn resolve_environment() -> Result<Self, String> {
        Self::resolve_environment_value(std::env::var("TXPLANE_MEMORY_BACKEND"))
    }

    fn resolve_environment_value(
        value: Result<String, std::env::VarError>,
    ) -> Result<Self, String> {
        let requested = match value {
            Ok(value) => value.parse(),
            Err(std::env::VarError::NotPresent) => Ok(Self::compiled_default()),
            Err(error) => Err(format!("invalid TXPLANE_MEMORY_BACKEND: {error}")),
        }?;
        Self::resolve_requested(requested).map_err(|error| error.to_string())
    }

    /// Resolve an already parsed explicit request through the compiled policy.
    /// This is intentionally also used at factory construction as the final
    /// non-bypassable admission gate.
    pub fn resolve_requested(requested: Self) -> Result<Self, MemoryBackendUnavailable> {
        requested.ensure_available()?;
        Ok(requested)
    }

    #[must_use]
    pub const fn compiled_policy() -> MemoryBackendBuildPolicy {
        #[cfg(feature = "host-mmu-only")]
        {
            return MemoryBackendBuildPolicy::HostOnly;
        }
        #[cfg(all(not(feature = "host-mmu-only"), feature = "host-mmu"))]
        {
            return MemoryBackendBuildPolicy::DualCapability;
        }
        #[allow(unreachable_code)]
        MemoryBackendBuildPolicy::SoftwareOnly
    }

    /// Capability and selection are independent. Enabling Host in a dependency
    /// must not change the software baseline's behavior. An explicit Host
    /// request still fails closed on platform/initialization errors.
    pub const fn compiled_default() -> Self {
        match Self::compiled_policy() {
            MemoryBackendBuildPolicy::HostOnly => Self::HostMmu,
            MemoryBackendBuildPolicy::SoftwareOnly | MemoryBackendBuildPolicy::DualCapability => {
                Self::SoftwareMmu
            }
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareMmu => "software-mmu",
            Self::HostMmu => "host-mmu",
        }
    }

    /// Validate that the requested implementation is usable in this build.
    ///
    /// Runtime resource admission/publication is additionally required by the
    /// constructor and gate. A compiled feature alone is not an active backend.
    pub fn ensure_available(self) -> Result<(), MemoryBackendUnavailable> {
        if matches!(Self::compiled_policy(), MemoryBackendBuildPolicy::HostOnly)
            && self == Self::SoftwareMmu
        {
            return Err(MemoryBackendUnavailable {
                requested: self,
                reason: "the compiled host-mmu-only artifact rejects software-mmu".into(),
            });
        }
        match self {
            Self::SoftwareMmu => Ok(()),
            Self::HostMmu if !cfg!(all(target_os = "linux", target_arch = "x86_64")) => {
                Err(MemoryBackendUnavailable {
                    requested: self,
                    reason: "host-mmu requires Linux/x86-64".into(),
                })
            }
            Self::HostMmu if cfg!(feature = "host-mmu") => Ok(()),
            Self::HostMmu => Err(MemoryBackendUnavailable {
                requested: self,
                reason: "host-mmu was not compiled into this binary".into(),
            }),
        }
    }
}

impl Default for MemoryBackendKind {
    fn default() -> Self {
        Self::compiled_default()
    }
}

impl std::str::FromStr for MemoryBackendKind {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "software-mmu" => Ok(Self::SoftwareMmu),
            "host-mmu" => Ok(Self::HostMmu),
            _ => Err(format!(
                "invalid memory backend {value:?}; expected software-mmu or host-mmu"
            )),
        }
    }
}

impl fmt::Display for MemoryBackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Fail-closed backend selection error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryBackendUnavailable {
    pub requested: MemoryBackendKind,
    pub reason: String,
}

impl fmt::Display for MemoryBackendUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "requested memory backend {} is unavailable: {}",
            self.requested, self.reason
        )
    }
}

impl std::error::Error for MemoryBackendUnavailable {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_selection_is_exact_and_obeys_compiled_policy() {
        for (name, expected) in [
            ("software-mmu", MemoryBackendKind::SoftwareMmu),
            ("host-mmu", MemoryBackendKind::HostMmu),
        ] {
            let result = MemoryBackendKind::resolve_environment_value(Ok(name.into()));
            if expected.ensure_available().is_ok() {
                assert_eq!(result, Ok(expected));
            } else {
                assert!(result.is_err());
            }
        }
        assert_eq!(
            MemoryBackendKind::resolve_environment_value(Err(std::env::VarError::NotPresent)),
            Ok(MemoryBackendKind::compiled_default())
        );
    }

    #[test]
    fn malformed_environment_selection_never_falls_back() {
        for value in ["", "auto", "host", "software", " host-mmu"] {
            assert!(MemoryBackendKind::resolve_environment_value(Ok(value.into())).is_err());
        }
        assert!(
            MemoryBackendKind::resolve_environment_value(Err(std::env::VarError::NotUnicode(
                "invalid".into()
            )))
            .is_err()
        );
    }

    #[cfg(feature = "software-mmu-only")]
    #[test]
    fn software_only_rejects_host_requests_at_admission() {
        assert_eq!(
            MemoryBackendKind::compiled_policy(),
            MemoryBackendBuildPolicy::SoftwareOnly
        );
        assert_eq!(
            MemoryBackendKind::compiled_default(),
            MemoryBackendKind::SoftwareMmu
        );
        assert!(MemoryBackendKind::resolve_requested(MemoryBackendKind::HostMmu).is_err());
        assert!(MemoryBackendKind::resolve_environment_value(Ok("host-mmu".into())).is_err());
    }

    #[test]
    fn compiled_default_and_policy_are_reported_exactly() {
        assert_eq!(
            MemoryBackendKind::default(),
            MemoryBackendKind::compiled_default()
        );
        assert_eq!(MemoryBackendKind::SoftwareMmu.as_str(), "software-mmu");
        if cfg!(feature = "host-mmu-only") {
            assert_eq!(
                MemoryBackendKind::compiled_policy(),
                MemoryBackendBuildPolicy::HostOnly
            );
            assert!(MemoryBackendKind::SoftwareMmu.ensure_available().is_err());
        } else {
            assert_eq!(MemoryBackendKind::SoftwareMmu.ensure_available(), Ok(()));
        }
    }

    #[test]
    fn host_backend_requires_feature_and_platform_without_fallback() {
        let result = MemoryBackendKind::HostMmu.ensure_available();
        if cfg!(all(
            feature = "host-mmu",
            target_os = "linux",
            target_arch = "x86_64"
        )) {
            assert_eq!(result, Ok(()));
            assert_eq!(
                MemoryBackendKind::default(),
                if cfg!(feature = "host-mmu-only") {
                    MemoryBackendKind::HostMmu
                } else {
                    MemoryBackendKind::SoftwareMmu
                }
            );
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.requested, MemoryBackendKind::HostMmu);
            assert!(error.to_string().contains("host-mmu"));
        }
    }
}
