PROJECT_NAME = entryprobe

# gen_contract_meta reads the stripped ET_DYN module to resolve entry RVAs.
# Build entryprobe.so first so a clean build does not run meta against a missing file.
MODULE_ABI_PREREQS = strip

include ../../module_artifacts.mk
