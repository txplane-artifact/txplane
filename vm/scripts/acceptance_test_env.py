"""Environment for fixtures that supply their own TxPlane build configuration."""
import os


def job_environment(**overrides):
    # resolve() reads both the configuration sources and the legacy selectors.
    # A prepared CARGO_BUILD_JOBS marker can even hide a deliberately conflicting
    # alias. Remove the projections along with the inputs that produced them.
    configuration = {
        'TXPLANE_CONFIG', 'TXPLANE_LOCAL_CONFIG', 'TXPLANE_CONFIG_CLI',
        'TXPLANE_CONFIG_RECIPES', 'TXPLANE_CONFIG_BUILD_JOBS',
        'TXPLANE_BUILD_JOBS', 'CARGO_BUILD_JOBS', 'TXPLANE_ACCEPTANCE_BUILD_JOBS',
        'TXPLANE_COMPONENT_JOBS', 'TXPLANE_TEST_JOBS', 'TXPLANE_FAST_HOST_BUILD',
        'TXPLANE_RUNTIME_MANIFEST', 'TXPLANE_RUNTIME_MANIFEST_SHA256',
        'PROFILE', 'FUNCTION_LOCATION', 'TARGET_PROFILE', 'TXPLANE_TARGET_PROFILE',
    }
    return {key: value for key, value in os.environ.items()
            if key not in configuration and not key.startswith('TXPLANE_PREPARED_')} | overrides
