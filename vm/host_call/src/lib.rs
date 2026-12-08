pub mod compute;
pub mod context;
// No effect family here. Staging candidate effects is the ledger's, and it reaches the
// interpreter through `ledger_interface` rather than as a host service: only the chain
// knows what a material means, and only the interpreter can resolve a guest address.
pub mod memory;
