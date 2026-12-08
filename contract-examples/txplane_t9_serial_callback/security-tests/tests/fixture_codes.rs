//! Golden vectors are deliberately numeric: renaming enums must not change wire values.
#![allow(dead_code)]
include!("../../fixture_codes.rs");

#[test]
fn test_modes_keep_frozen_wire_numbers() {
    let modes = [
        TestMode::Settled,
        TestMode::ReadPosition,
        TestMode::WithdrawCollateral,
        TestMode::Borrow,
        TestMode::WrongCallerContract,
        TestMode::WrongCallerDomain,
        TestMode::WrongCallerEntry,
        TestMode::CallbackPanic,
        TestMode::DeepCallback,
        TestMode::ReadOnlyStoreProbe,
        TestMode::SameDomainDirect,
        TestMode::ReenterLiquidate,
        TestMode::ForgedAuthorityFacts,
        TestMode::DifferentContractSameDomain,
        TestMode::DifferentDomain,
        TestMode::GrantShapeCountProbe,
        TestMode::GrantShapeRightsProbe,
        TestMode::GrantShapeTypeProbe,
        TestMode::GrantWithoutSourceProbe,
        TestMode::A2ReadsA1Address,
        TestMode::A2ReadsB1Address,
        TestMode::B1ReadsA1Address,
        TestMode::CallbackResourceExhaustion,
        TestMode::SlotReuseProbe,
        TestMode::NoCallbackBaseline,
    ];
    assert_eq!(
        modes.map(|m| m as u32),
        [
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            20,
            21,
            0x015B_00FE,
            23,
            24,
            30,
            31,
            32,
            34,
            40,
            41,
            42,
            44,
            45,
            46,
        ]
    );
}

#[test]
fn fixture_errors_keep_diagnostic_identity() {
    assert_eq!(GuardError::PolicyDenied as u32, 77);
    assert_eq!(GuardError::GrantShapeDenied as u32, 78);
    assert_eq!(GuardError::GrantTypeFactUnavailable as u32, 79);
    assert_eq!(GuardError::GrantTypeMismatch as u32, 80);
    let errors = [
        FixtureError::MarketCallFailed,
        FixtureError::MarketBadReturn,
        FixtureError::MarketUnsupportedMode,
        FixtureError::MarketInvalidInput,
        FixtureError::PositionNotReadOnly,
        FixtureError::ReadOnlyStoreSucceeded,
        FixtureError::AdapterCallFailed,
        FixtureError::AdapterBadReturn,
        FixtureError::AdapterUnsupportedMode,
        FixtureError::AltContractCallFailed,
        FixtureError::AltContractBadReturn,
        FixtureError::AltDomainCallFailed,
        FixtureError::AltDomainBadReturn,
        FixtureError::A2ReadA1AddressSucceeded,
        FixtureError::A2ReadB1AddressSucceeded,
        FixtureError::B1ReadA1AddressSucceeded,
    ];
    assert_eq!(
        errors.map(|e| e as u32),
        [
            0x7901, 0x7902, 0x7903, 0x7904, 0x7905, 0x7906, 0x7911, 0x7912, 0x7913, 0x7921, 0x7922,
            0x7931, 0x7932, 0x7940, 0x7941, 0x7942
        ]
    );
}
