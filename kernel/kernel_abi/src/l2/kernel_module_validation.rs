//! Kernel-side validation layered on the shared Kernel Module V4 records.
//!
//! This module owns no wire types or numeric encodings. In particular,
//! `GRANT_POLICY_RECEIVER_FRAME=0` and `GRANT_POLICY_RECEIVER_DOMAIN=1` always
//! come from shared `txplane_abi`.

use txplane_abi::suite::stable_v1::{
    entry_abi::GRANT_RIGHTS_MASK,
    kernel_module::{
        GRANT_POLICY_PARENT_CONSUME, GRANT_POLICY_PARENT_KEEP, GRANT_POLICY_PARENT_NONE, GRANT_POLICY_PARENT_SUSPEND,
        GRANT_POLICY_RECEIVER_DOMAIN, GRANT_POLICY_RECEIVER_FRAME, GrantMappingInputV1, GrantMappingOutputV1,
        GrantPolicyInputV1, GrantPolicyOutputV1, INVALID_GRANT_ID, KernelModuleDescriptorV1,
        POLICY_SOURCE_CARRIES_OWNERSHIP, POLICY_SOURCE_EXISTING_GRANT, POLICY_SOURCE_ROOT_ARGUMENT,
    },
};

use crate::domain_identity::INVALID_DOMAIN_ID;

const POLICY_SOURCE_FLAGS_MASK: u32 = POLICY_SOURCE_CARRIES_OWNERSHIP;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelModuleDescriptorError {
    InvalidDescriptor,
    InvalidDigestRef,
    InvalidEntryOffset,
}

/// Adds Profile bounds to the shared record's intrinsic validation.
pub const fn validate_kernel_module_descriptor(
    descriptor: KernelModuleDescriptorV1,
    digest_count: u32,
    kernel_span: u32,
) -> Result<(), KernelModuleDescriptorError> {
    if !descriptor.well_formed() {
        return Err(KernelModuleDescriptorError::InvalidDescriptor);
    }
    if descriptor.code_digest_ref == 0 || descriptor.code_digest_ref > digest_count {
        return Err(KernelModuleDescriptorError::InvalidDigestRef);
    }
    if descriptor.entry_offset >= kernel_span {
        return Err(KernelModuleDescriptorError::InvalidEntryOffset);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantPolicyInputError {
    InvalidSourceKind,
    InvalidSourceGrant,
    InvalidSourceRights,
    InvalidSourceFlags,
    InvalidRequestedRights,
    InvalidCallerDomain,
    InvalidConfigShape,
}

const fn rights_are_valid(rights: u32) -> bool {
    rights != 0 && rights & !GRANT_RIGHTS_MASK == 0
}

/// Validates Kernel-built facts while retaining shared wire encodings.
pub const fn validate_grant_policy_input(input: GrantPolicyInputV1) -> Result<(), GrantPolicyInputError> {
    if !matches!(
        input.source_kind,
        POLICY_SOURCE_EXISTING_GRANT | POLICY_SOURCE_ROOT_ARGUMENT
    ) {
        return Err(GrantPolicyInputError::InvalidSourceKind);
    }
    if !rights_are_valid(input.source_rights) {
        return Err(GrantPolicyInputError::InvalidSourceRights);
    }
    if input.source_flags & !POLICY_SOURCE_FLAGS_MASK != 0 {
        return Err(GrantPolicyInputError::InvalidSourceFlags);
    }
    if !rights_are_valid(input.requested_rights) {
        return Err(GrantPolicyInputError::InvalidRequestedRights);
    }
    match input.source_kind {
        POLICY_SOURCE_EXISTING_GRANT => {
            if input.source_grant_id == INVALID_GRANT_ID {
                return Err(GrantPolicyInputError::InvalidSourceGrant);
            }
            if input.caller_domain_id == INVALID_DOMAIN_ID {
                return Err(GrantPolicyInputError::InvalidCallerDomain);
            }
        }
        POLICY_SOURCE_ROOT_ARGUMENT => {
            if input.source_grant_id != INVALID_GRANT_ID {
                return Err(GrantPolicyInputError::InvalidSourceGrant);
            }
            if input.caller_domain_id != INVALID_DOMAIN_ID {
                return Err(GrantPolicyInputError::InvalidCallerDomain);
            }
        }
        _ => return Err(GrantPolicyInputError::InvalidSourceKind),
    }
    if (input.config_ptr == 0) != (input.config_len == 0) {
        return Err(GrantPolicyInputError::InvalidConfigShape);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantPolicyOutputError {
    InvalidChildRights,
    RightsEscalation,
    InvalidReceiverScope,
    InvalidParentAction,
    RootReceiverMismatch,
}

/// Applies the Kernel safety lower bound after a module returns shared V4 wire.
pub const fn validate_grant_policy_output(
    input: GrantPolicyInputV1,
    output: GrantPolicyOutputV1,
) -> Result<(), GrantPolicyOutputError> {
    if !rights_are_valid(output.child_rights) {
        return Err(GrantPolicyOutputError::InvalidChildRights);
    }
    if output.child_rights & !input.source_rights != 0 || output.child_rights & !input.requested_rights != 0 {
        return Err(GrantPolicyOutputError::RightsEscalation);
    }
    if !matches!(
        output.receiver_scope,
        GRANT_POLICY_RECEIVER_FRAME | GRANT_POLICY_RECEIVER_DOMAIN
    ) {
        return Err(GrantPolicyOutputError::InvalidReceiverScope);
    }
    if !matches!(
        output.parent_action,
        GRANT_POLICY_PARENT_NONE | GRANT_POLICY_PARENT_KEEP | GRANT_POLICY_PARENT_SUSPEND | GRANT_POLICY_PARENT_CONSUME
    ) {
        return Err(GrantPolicyOutputError::InvalidParentAction);
    }
    if input.source_kind == POLICY_SOURCE_ROOT_ARGUMENT {
        if output.parent_action != GRANT_POLICY_PARENT_NONE {
            return Err(GrantPolicyOutputError::InvalidParentAction);
        }
        let expected_scope = if input.source_flags & POLICY_SOURCE_CARRIES_OWNERSHIP != 0 {
            GRANT_POLICY_RECEIVER_DOMAIN
        } else {
            GRANT_POLICY_RECEIVER_FRAME
        };
        if output.receiver_scope != expected_scope {
            return Err(GrantPolicyOutputError::RootReceiverMismatch);
        }
    } else if output.parent_action == GRANT_POLICY_PARENT_NONE {
        return Err(GrantPolicyOutputError::InvalidParentAction);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantMappingInputError {
    InvalidRights,
    InvalidObjectType,
    InvalidIdentityShape,
    InvalidConfigShape,
}

/// Mapping inputs are Kernel-built facts.  The paired pointer/length checks
/// prevent a POLICY from being invoked with a dangling half-record.
pub const fn validate_grant_mapping_input(input: GrantMappingInputV1) -> Result<(), GrantMappingInputError> {
    if !rights_are_valid(input.rights) {
        return Err(GrantMappingInputError::InvalidRights);
    }
    if input.object_type_id == 0 {
        return Err(GrantMappingInputError::InvalidObjectType);
    }
    if (input.target_identity_ptr == 0) != (input.target_identity_len == 0) {
        return Err(GrantMappingInputError::InvalidIdentityShape);
    }
    if (input.config_ptr == 0) != (input.config_len == 0) {
        return Err(GrantMappingInputError::InvalidConfigShape);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantMappingOutputError {
    InvalidRights,
    RightsEscalation,
}

/// Enforce the L/M separation at the sole module boundary: M is a non-empty
/// read-capable subset of the previously approved logical L.
pub const fn validate_grant_mapping_output(
    input: GrantMappingInputV1,
    output: GrantMappingOutputV1,
) -> Result<(), GrantMappingOutputError> {
    if !rights_are_valid(output.mapping_rights) {
        return Err(GrantMappingOutputError::InvalidRights);
    }
    if output.mapping_rights & !input.rights != 0 {
        return Err(GrantMappingOutputError::RightsEscalation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use txplane_abi::suite::stable_v1::entry_abi::{GRANT_READ, GRANT_WRITE};

    use super::*;

    #[test]
    fn receiver_scope_values_are_owned_by_shared_v4() {
        assert_eq!(GRANT_POLICY_RECEIVER_FRAME, 0);
        assert_eq!(GRANT_POLICY_RECEIVER_DOMAIN, 1);
    }

    #[test]
    fn root_receiver_validation_uses_shared_values() {
        let input = GrantPolicyInputV1 {
            source_kind: POLICY_SOURCE_ROOT_ARGUMENT,
            source_grant_id: INVALID_GRANT_ID,
            source_rights: GRANT_READ,
            requested_rights: GRANT_READ,
            caller_domain_id: INVALID_DOMAIN_ID,
            ..GrantPolicyInputV1::default()
        };
        assert_eq!(validate_grant_policy_input(input), Ok(()));
        assert_eq!(
            validate_grant_policy_output(
                input,
                GrantPolicyOutputV1 {
                    child_rights: GRANT_READ,
                    receiver_scope: GRANT_POLICY_RECEIVER_FRAME,
                    parent_action: GRANT_POLICY_PARENT_NONE,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_grant_policy_output(
                input,
                GrantPolicyOutputV1 {
                    child_rights: GRANT_READ,
                    receiver_scope: 2,
                    parent_action: GRANT_POLICY_PARENT_NONE,
                },
            ),
            Err(GrantPolicyOutputError::InvalidReceiverScope)
        );
    }

    #[test]
    fn mapping_policy_cannot_escalate_or_use_half_records() {
        let input = GrantMappingInputV1 {
            rights: GRANT_READ,
            object_type_id: 7,
            target_identity_ptr: 0x1000,
            target_identity_len: 16,
            config_ptr: 0x2000,
            config_len: 8,
        };
        assert_eq!(validate_grant_mapping_input(input), Ok(()));
        assert_eq!(
            validate_grant_mapping_output(
                input,
                GrantMappingOutputV1 {
                    mapping_rights: GRANT_READ,
                },
            ),
            Ok(())
        );
        assert_eq!(
            validate_grant_mapping_output(
                input,
                GrantMappingOutputV1 {
                    mapping_rights: GRANT_READ | GRANT_WRITE,
                },
            ),
            Err(GrantMappingOutputError::RightsEscalation)
        );
        assert_eq!(
            validate_grant_mapping_input(GrantMappingInputV1 {
                target_identity_ptr: 0,
                target_identity_len: 1,
                ..input
            }),
            Err(GrantMappingInputError::InvalidIdentityShape)
        );
    }
}
