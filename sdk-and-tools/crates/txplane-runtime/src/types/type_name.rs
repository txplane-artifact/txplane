use crate::address;
use crate::ascii;
use crate::bcs::{self, BcsDeserializable, BcsSerializable};
use crate::vector::{Vec, VectorExt};
// use crate::panic;

/// ASCII Character codes
pub const ASCII_COLON: u8 = 58;
const ASCII_V: u8 = 118;
const ASCII_E: u8 = 101;
const ASCII_C: u8 = 99;
const ASCII_T: u8 = 116;
const ASCII_O: u8 = 111;
const ASCII_R: u8 = 114;

/// The type is not from a package/module. It is a primitive type.
//const ENON_MODULE_TYPE: u64 = 0;

#[derive(PartialEq, Eq, Clone, Default)]
pub struct TypeName {
    /// underlying string representing the type (movestd/ ascii String)
    name: ascii::String,
}

pub fn get<T>() -> TypeName {
    let type_name = generate_canonical_type_name::<T>();
    TypeName {
        name: ascii::from_bytes(type_name),
    }
}

pub fn get_with_original_ids<T>() -> TypeName {
    let type_name = generate_canonical_type_name::<T>();
    TypeName {
        name: ascii::from_bytes(type_name),
    }
}

impl TypeName {
    /// Returns true iff the TypeName represents a primitive type, i.e. one of
    /// u8, u16, u32, u64, u128, bool.
    pub fn is_primitive(&self) -> bool {
        // obtain bytes slice
        let bytes = self.name.as_bytes().as_slice();

        // quick equality checks for fixed primitive names
        if bytes == b"bool"
            || bytes == b"u8"
            || bytes == b"u16"
            || bytes == b"u32"
            || bytes == b"u64"
            || bytes == b"u128"
            || bytes == b"address"
        {
            return true;
        }

        // check "vector..." prefix (need at least "vector" length = 6)
        if bytes.len() >= 6
            && bytes[0] == ASCII_V
            && bytes[1] == ASCII_E
            && bytes[2] == ASCII_C
            && bytes[3] == ASCII_T
            && bytes[4] == ASCII_O
            && bytes[5] == ASCII_R
        {
            return true;
        }

        false
    }

    pub fn borrow_string(&self) -> &ascii::String {
        &self.name
    }

    pub fn get_address(&self) -> ascii::String {
        if self.is_primitive() {
            panic!("ENON_MODULE_TYPE");
        }

        // Base16 (string) representation of an address has 2 symbols per byte.
        let len = address::length() * 2;
        let str_bytes = self.name.as_bytes();
        let mut addr_bytes = Vec::new();
        let mut i = 0;

        // Read `len` bytes from the type name and push them to addr_bytes.
        while i < len {
            addr_bytes.push(str_bytes[i as usize]);
            i += 1;
        }

        ascii::string(addr_bytes)
    }

    pub fn get_module(&self) -> ascii::String {
        if self.is_primitive() {
            panic!("ENON_MODULE_TYPE");
        }

        // Starts after address and a double colon: `<addr as HEX>::`
        let mut i = address::length() * 2 + 2;
        let str_bytes = self.name.as_bytes();
        let mut module_name = Vec::new();
        let colon = ASCII_COLON;
        loop {
            let char = str_bytes[i as usize];
            if char != colon {
                module_name.push_back(char);
                i += 1;
            } else {
                break;
            }
        }

        ascii::string(module_name)
    }

    /// Convert into inner string (take ownership)
    pub fn into_string(self) -> ascii::String {
        self.name
    }
}

// ============================================================================
// typename format IMPLEMENTATIONS
// ============================================================================
/// Map package_name to the configured address format (returns a byte slice)
fn map_package(pkg: &str) -> (&[u8], bool) {
    match pkg {
        "txplane_runtime" | "txplane-runtime" => (
            b"0x0000000000000000000000000000000000000000000000000000000000000001",
            true,
        ),
        _ => (
            b"0x0000000000000000000000000000000000000000000000000000000000000000",
            false,
        ), // default mapping
    }
}

/// Check for special prefix/suffix matches; if any, return the preset format
fn check_special_patterns(input: &str) -> Option<Vec<u8>> {
    if input.ends_with("bool") {
        return Some(b"bool".to_vec());
    }

    if input.ends_with("u8") {
        return Some(b"u8".to_vec());
    }

    if input.ends_with("u16") {
        return Some(b"u16".to_vec());
    }

    if input.ends_with("u32") {
        return Some(b"u32".to_vec());
    }

    if input.ends_with("u64") {
        return Some(b"u64".to_vec());
    }

    if input.ends_with("u128") {
        return Some(b"u128".to_vec());
    }

    if input.starts_with("txplane_runtime") && input.ends_with("Address") {
        return Some(b"AccountAddress".to_vec());
    }

    // if input.ends_with("Vec") {
    if input.ends_with("Vec") {
        return Some(b"vector".to_vec());
    }

    None
}

/// Core logic for transforming a type string; returns `Vec<u8>`
/// Logic: 1. Split into definition (without generics) and generic parts
///      2. Special-match the main definition; otherwise assemble the triple
///      3. Recursively transform_type_str on generics
///      4. Concatenate definition and generic results
fn transform_type_str(input: &str) -> Vec<u8> {
    let input = input.trim();
    if input.is_empty() {
        return Vec::new();
    }

    // First pass: split definition vs generics
    let mut path_parts = Vec::new();
    let mut last_pos = 0;
    let mut depth = 0;
    let mut generics_start = None;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    // Parse structure: extract path parts and type name
    let mut type_name_start = 0;
    while i < chars.len() {
        let c = chars[i];

        match c {
            ':' if i + 1 < chars.len() && chars[i + 1] == ':' && depth == 0 => {
                // Saw ::; save current token to path_parts
                path_parts.push(&input[last_pos..i]);
                i += 1; // skip second ':'
                last_pos = i + 1;
                type_name_start = last_pos; // update type-name start
            }
            '<' if depth == 0 => {
                // Top-level < starts generic args
                type_name_start = last_pos;
                generics_start = Some(i + 1);
                depth = 1;
            }
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }

    // Extract definition (without generics)
    let definition = if generics_start.is_some() {
        // Has generics; definition is before <
        &input[..generics_start.unwrap() - 1]
    } else {
        // No generics; entire input is the definition
        input
    };

    // Extract generics
    let generics = if let Some(start) = generics_start {
        let inner_content = &input[start..i];
        let generics_list = split_generics(inner_content);
        Some(generics_list)
    } else {
        None
    };

    // Step 2: process main definition
    let definition_result = if path_parts.is_empty() {
        // No path parts; only a type name
        // Try special match first
        if let Some(special_format) = check_special_patterns(definition) {
            special_format
        } else {
            // Not special; return original definition
            definition.as_bytes().to_vec()
        }
    } else {
        // Has path: special-match first; otherwise assemble the triple

        // Extract type name (last token of the definition)
        let type_name = if generics_start.is_some() {
            &input[type_name_start..generics_start.unwrap() - 1]
        } else {
            &input[type_name_start..]
        };

        // Build full path for special matching
        let mut full_path = Vec::new();
        for (idx, part) in path_parts.iter().enumerate() {
            if idx > 0 {
                full_path.extend_from_slice(b"::");
            }
            full_path.extend_from_slice(part.as_bytes());
        }
        if !path_parts.is_empty() {
            full_path.extend_from_slice(b"::");
        }
        full_path.extend_from_slice(type_name.as_bytes());
        let full_path_str = core::str::from_utf8(&full_path).unwrap_or("");

        // Special match first
        if let Some(special_format) = check_special_patterns(full_path_str) {
            special_format
        } else {
            // Not special; assemble the triple
            let raw_package = path_parts[0];
            let (part1, is_valid) = map_package(raw_package);

            // Second segment: join middle path with underscores
            let middle_parts = if is_valid {
                &path_parts[1..]
            } else {
                &path_parts[0..]
            };
            let mut part2 = Vec::new();
            for (idx, part) in middle_parts.iter().enumerate() {
                if idx > 0 {
                    part2.extend_from_slice(b"_");
                }
                part2.extend_from_slice(part.as_bytes());
            }

            // Assemble the triple
            let mut result = Vec::new();
            result.extend_from_slice(part1);
            result.extend_from_slice(b"::");
            if !part2.is_empty() {
                result.extend_from_slice(&part2);
                result.extend_from_slice(b"::");
            }
            result.extend_from_slice(type_name.as_bytes());
            result
        }
    };

    // Step 3: recursively process generics
    let mut result = definition_result;

    if let Some(ref generics_list) = generics {
        // Has generics: append generic parts
        result.extend_from_slice(b"<");
        for (idx, generic_arg) in generics_list.iter().enumerate() {
            if idx > 0 {
                result.extend_from_slice(b",");
            }
            // Recursively process each generic arg
            let processed = transform_type_str(generic_arg);
            result.extend_from_slice(&processed);
        }
        result.extend_from_slice(b">");
    }

    result
}

/// Helper: correctly split multiple generic args, e.g. `A<T>`, B -> `["A<T>", "B"]`
fn split_generics(inner: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut last_pos = 0;
    let mut depth = 0;
    let chars: Vec<char> = inner.chars().collect();

    for i in 0..chars.len() {
        match chars[i] {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => {
                result.push(inner[last_pos..i].trim());
                last_pos = i + 1;
            }
            _ => {}
        }
    }
    result.push(inner[last_pos..].trim());
    result
}

/// Public entry; returns `Vec<u8>` for no_std
pub fn generate_canonical_type_name<T>() -> Vec<u8> {
    let full_name = core::any::type_name::<T>();
    transform_type_str(full_name)
}


// ============================================================================
// BCS IMPLEMENTATIONS
// ============================================================================

/// Serialize a TypeName to BCS format
pub fn serialize_type_name(value: &TypeName) -> Vec<u8> {
    // TypeName is serialized as its underlying ASCII String
    value.name.to_bcs_bytes()
}

/// Deserialize a TypeName from BCS format
pub fn deserialize_type_name(bytes: &[u8]) -> bcs::BcsResult<TypeName> {
    <TypeName as bcs::BcsDeserializable>::from_bcs_bytes(bytes)
}

impl BcsSerializable for TypeName {
    fn write_bcs<W: bcs::BcsWriter + ?Sized>(&self, writer: &mut W) -> bcs::BcsResult<()> {
        self.name.write_bcs(writer)
    }
}

impl BcsDeserializable for TypeName {
    fn read_bcs(reader: &mut bcs::BcsReader<'_>) -> bcs::BcsResult<Self> {
        // Deserialize as ASCII String and wrap in TypeName
        let name = ascii::String::read_bcs(reader)?;
        Ok(TypeName { name })
    }
}
