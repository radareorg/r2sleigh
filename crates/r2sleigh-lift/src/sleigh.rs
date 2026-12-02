//! Sleigh specification metadata extraction.
//!
//! This module provides utilities for extracting architecture metadata from
//! loaded Sleigh specifications using `libsla`.

use libsla::{AddressSpace, AddressSpaceId, GhidraSleigh, GhidraSpecification};
use r2il::{
    ArchSpec, Endianness, RegisterBitSlice, RegisterProjection, RegisterProjectionDisposition,
    RegisterProjectionRefusal, RegisterStorage, SpaceId,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

use crate::LiftError;
use crate::context::LiftContext;

pub(crate) struct ExtractedSleighArchitecture {
    pub arch: ArchSpec,
    pub space_map: SpaceMap,
}

/// Sleigh's address spaces and the r2il space each maps to: a handful, read per varnode, so a
/// scan of a short list replaces a hash of each id.
#[derive(Debug, Clone, Default)]
pub(crate) struct SpaceMap(Vec<(AddressSpaceId, SpaceId)>);

impl SpaceMap {
    pub(crate) fn get(&self, id: &AddressSpaceId) -> Option<&SpaceId> {
        self.0
            .iter()
            .find(|(key, _)| key == id)
            .map(|(_, space)| space)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl std::ops::Index<&AddressSpaceId> for SpaceMap {
    type Output = SpaceId;

    fn index(&self, id: &AddressSpaceId) -> &SpaceId {
        self.get(id).expect("a mapped address space")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegisterGeometryDeclaration {
    storage: RegisterStorage,
    /// `None` means byte significance was not supplied exactly.
    big_endian: Option<bool>,
}

fn register_declaration_endianness(
    declarations: &[RegisterGeometryDeclaration],
) -> Result<bool, RegisterProjectionRefusal> {
    let mut byte_order = None;
    let mut missing = false;
    for declaration in declarations {
        let Some(declared_order) = declaration.big_endian else {
            missing = true;
            continue;
        };
        match byte_order {
            Some(existing) if existing != declared_order => {
                return Err(RegisterProjectionRefusal::ConflictingDeclarations);
            }
            Some(_) => {}
            None => byte_order = Some(declared_order),
        }
    }
    if missing {
        Err(RegisterProjectionRefusal::MissingRegisterEndianness)
    } else {
        byte_order.ok_or(RegisterProjectionRefusal::MissingRegisterEndianness)
    }
}

#[derive(Debug, Clone, Copy)]
struct ValidRegisterGeometry {
    storage: RegisterStorage,
    end: u64,
    big_endian: Result<bool, RegisterProjectionRefusal>,
}

fn component_endianness(
    component: &[ValidRegisterGeometry],
) -> Result<bool, RegisterProjectionRefusal> {
    let mut byte_order = None;
    let mut missing = false;
    for geometry in component {
        match geometry.big_endian {
            Err(RegisterProjectionRefusal::ConflictingDeclarations) => {
                return Err(RegisterProjectionRefusal::ConflictingDeclarations);
            }
            Err(_) => missing = true,
            Ok(order) => match byte_order {
                Some(existing) if existing != order => {
                    return Err(RegisterProjectionRefusal::ConflictingDeclarations);
                }
                Some(_) => {}
                None => byte_order = Some(order),
            },
        }
    }
    if missing {
        Err(RegisterProjectionRefusal::MissingRegisterEndianness)
    } else {
        byte_order.ok_or(RegisterProjectionRefusal::MissingRegisterEndianness)
    }
}

fn component_has_partial_overlap(component: &[ValidRegisterGeometry]) -> bool {
    let mut containing_ends = Vec::<u64>::new();
    for geometry in component {
        while containing_ends
            .last()
            .is_some_and(|end| *end <= geometry.storage.offset)
        {
            containing_ends.pop();
        }
        if containing_ends
            .last()
            .is_some_and(|parent_end| geometry.end > *parent_end)
        {
            return true;
        }
        containing_ends.push(geometry.end);
    }
    false
}

/// Derive name-free register carrier geometry from exact Sleigh byte ranges.
///
/// The input may contain aliases with different display names. It is reduced
/// to one entry per unique storage before any containment decision is made, so
/// neither declaration order nor `RegisterDef::parent` strings can influence
/// the result. Construction is `O(n log n)`: one ordered aggregation and one
/// sorted interval sweep, with no repeated per-register family scan.
fn derive_register_projections(
    declarations: impl IntoIterator<Item = RegisterGeometryDeclaration>,
) -> Vec<RegisterProjection> {
    let mut declarations_by_storage =
        BTreeMap::<RegisterStorage, Vec<RegisterGeometryDeclaration>>::new();
    for declaration in declarations {
        declarations_by_storage
            .entry(declaration.storage)
            .or_default()
            .push(declaration);
    }

    let mut dispositions = BTreeMap::<RegisterStorage, RegisterProjectionDisposition>::new();
    let mut valid = Vec::new();
    for (&storage, declarations) in &declarations_by_storage {
        let Some(end) = storage.checked_end() else {
            dispositions.insert(
                storage,
                RegisterProjectionDisposition::Refused {
                    reason: RegisterProjectionRefusal::InvalidStorageRange,
                },
            );
            continue;
        };
        valid.push(ValidRegisterGeometry {
            storage,
            end,
            big_endian: register_declaration_endianness(declarations),
        });
    }

    // Equal starts put the widest interval first. That makes a valid laminar
    // component's unique maximal carrier its first entry and allows a stack to
    // detect crossings in one pass.
    valid.sort_by(|left, right| {
        left.storage
            .offset
            .cmp(&right.storage.offset)
            .then_with(|| right.end.cmp(&left.end))
            .then_with(|| left.storage.cmp(&right.storage))
    });

    let mut component_start = 0;
    while component_start < valid.len() {
        let mut component_end = valid[component_start].end;
        let mut component_limit = component_start + 1;
        while component_limit < valid.len() && valid[component_limit].storage.offset < component_end
        {
            component_end = component_end.max(valid[component_limit].end);
            component_limit += 1;
        }
        let component = &valid[component_start..component_limit];
        let byte_order = component_endianness(component);
        let refusal = if component_has_partial_overlap(component) {
            Some(RegisterProjectionRefusal::PartialOverlap)
        } else if !component[1..]
            .iter()
            .all(|geometry| component[0].storage.contains(geometry.storage))
        {
            Some(RegisterProjectionRefusal::AmbiguousContainingCarrier)
        } else {
            byte_order.err()
        };

        for geometry in component {
            let disposition = if let Some(reason) = refusal {
                RegisterProjectionDisposition::Refused { reason }
            } else {
                let carrier = component[0];
                let big_endian =
                    byte_order.expect("component refusal already covers missing byte significance");
                let byte_offset = if big_endian {
                    carrier.end - geometry.end
                } else {
                    geometry.storage.offset - carrier.storage.offset
                };
                RegisterProjectionDisposition::Bound {
                    carrier: carrier.storage,
                    slice: RegisterBitSlice {
                        lsb_bit_offset: byte_offset * 8,
                        size_bits: u64::from(geometry.storage.size) * 8,
                    },
                }
            };
            dispositions.insert(geometry.storage, disposition);
        }
        component_start = component_limit;
    }

    declarations_by_storage
        .into_keys()
        .map(|written| RegisterProjection {
            written,
            disposition: dispositions
                .remove(&written)
                .expect("every aggregated register storage has exactly one disposition"),
        })
        .collect()
}

/// User operations that enter the supervisor, whose kernel-written result no specification states.
const SUPERVISOR_CALLS: &[&str] = &[
    // AArch64 `svc`, `hvc`, `smc`.
    "CallSupervisor",
    "CallHyperVisor",
    "CallSecureMonitor",
    // ARM `svc`/`swi`, `hvc`, `smc`.
    "software_interrupt",
    "software_hvc",
    "software_smc",
    // x86 `syscall` and `sysenter`; `int n` is already a call through the vector it reads.
    "syscall",
    "sysenter",
];

/// The system-call instructions among them: AArch64 and ARM `svc`, x86 `syscall` and `sysenter`.
const SYSTEM_CALLS: &[&str] = &[
    "CallSupervisor",
    "software_interrupt",
    "syscall",
    "sysenter",
];

/// The `CallOther` indices of the operations `names` lists that this language declares.
fn user_ops_named(user_ops: &[String], names: &[&str]) -> Vec<u32> {
    user_ops
        .iter()
        .enumerate()
        .filter(|(_, name)| names.contains(&name.as_str()))
        .filter_map(|(index, _)| u32::try_from(index).ok())
        .collect()
}

fn validate_extracted_register_geometry(arch: ArchSpec) -> Result<ArchSpec, LiftError> {
    r2il::validate_register_geometry(&arch).map_err(|error| {
        LiftError::Parse(format!(
            "Sleigh register geometry failed canonical r2il validation: {error}"
        ))
    })?;
    Ok(arch)
}

pub(crate) fn extract_address_space_map(
    ctx: &mut LiftContext,
    spaces: &[AddressSpace],
    default_space: AddressSpaceId,
) -> Result<SpaceMap, LiftError> {
    let mut saw_default_space = false;
    let mut source_ids = FxHashSet::default();
    let mut target_ids = FxHashSet::default();
    let mut space_map = SpaceMap::default();

    for space in spaces {
        if !source_ids.insert(space.id) {
            return Err(LiftError::Parse(format!(
                "Sleigh address space '{}' repeats source id {}",
                space.name, space.id
            )));
        }
        u64::try_from(space.id.raw_id()).map_err(|_| {
            LiftError::Parse(format!(
                "Sleigh address space '{}' id cannot be encoded by P-code: {}",
                space.name, space.id
            ))
        })?;
        let is_default = space.id == default_space;
        let address_size = u32::try_from(space.address_size).map_err(|_| {
            LiftError::Parse(format!(
                "Sleigh address size for space '{}' does not fit u32: {}",
                space.name, space.address_size
            ))
        })?;
        let word_size = u32::try_from(space.word_size).map_err(|_| {
            LiftError::Parse(format!(
                "Sleigh word size for space '{}' does not fit u32: {}",
                space.name, space.word_size
            ))
        })?;
        if address_size == 0 || word_size == 0 {
            return Err(LiftError::Parse(format!(
                "Sleigh space '{}' has invalid layout: address_size={} word_size={}",
                space.name, address_size, word_size
            )));
        }
        let space_endianness = if space.big_endian {
            Endianness::Big
        } else {
            Endianness::Little
        };
        let space_id = ctx.add_space_with_layout(
            &space.name,
            address_size,
            word_size,
            is_default,
            Some(space_endianness),
        );
        if !target_ids.insert(space_id) {
            return Err(LiftError::Parse(format!(
                "Sleigh address space '{}' aliases already-mapped r2il space {space_id}",
                space.name
            )));
        }
        space_map.0.push((space.id, space_id));

        if is_default {
            if saw_default_space {
                return Err(LiftError::Parse(
                    "Sleigh returned the default code space more than once".to_string(),
                ));
            }
            saw_default_space = true;
            ctx.set_addr_size(address_size);
            ctx.set_instruction_endianness(space_endianness);
            ctx.set_memory_endianness(space_endianness);
        }
    }
    if !saw_default_space {
        return Err(LiftError::Parse(
            "Sleigh default code space is absent from its address-space inventory".to_string(),
        ));
    }

    Ok(space_map)
}

pub(crate) fn extract_architecture(
    sleigh: &GhidraSpecification,
    arch_name: &str,
) -> Result<ExtractedSleighArchitecture, LiftError> {
    let mut ctx = LiftContext::new(arch_name);
    let spaces = sleigh.address_spaces();
    let space_map = extract_address_space_map(&mut ctx, &spaces, sleigh.default_code_space().id)?;

    if ctx.get_space("unique").is_none() {
        ctx.add_space("unique", 4, false);
    }

    let register_endianness_by_source_space = spaces
        .iter()
        .map(|space| (space.id, space.big_endian))
        .collect::<FxHashMap<_, _>>();
    let mut register_geometry = Vec::new();
    for (varnode, name) in sleigh.register_name_map() {
        let size = u32::try_from(varnode.size).map_err(|_| {
            LiftError::Parse(format!(
                "Sleigh register '{name}' size does not fit u32: {}",
                varnode.size
            ))
        })?;
        ctx.add_register(&name, varnode.address.offset, size);
        register_geometry.push(RegisterGeometryDeclaration {
            storage: RegisterStorage {
                offset: varnode.address.offset,
                size,
            },
            big_endian: space_map
                .get(&varnode.address.address_space.id)
                .filter(|target| **target == SpaceId::Register)
                .and_then(|_| {
                    register_endianness_by_source_space
                        .get(&varnode.address.address_space.id)
                        .copied()
                }),
        });
    }
    ctx.arch.register_projections = derive_register_projections(register_geometry);
    // The language's user-defined operations, in the order it declares them.
    // A CALLOTHER names one by index, and the index means nothing without this.
    ctx.arch.user_ops = sleigh.user_op_names();
    ctx.arch.supervisor_calls = user_ops_named(&ctx.arch.user_ops, SUPERVISOR_CALLS);
    ctx.arch.system_calls = user_ops_named(&ctx.arch.user_ops, SYSTEM_CALLS);
    // Where an instruction can begin: an undecodable word is stepped over by this, not a byte.
    ctx.arch.alignment = sleigh.instruction_alignment();

    let arch = validate_extracted_register_geometry(ctx.finish())?;

    Ok(ExtractedSleighArchitecture { arch, space_map })
}

/// Extract architecture metadata from a loaded Sleigh specification.
///
/// This function extracts:
/// - Endianness
/// - Address spaces (RAM, Register, Unique, etc.)
/// - Register definitions
///
/// # Arguments
///
/// * `sleigh` - A reference to a loaded `GhidraSpecification`
/// * `arch_name` - Name to use for the architecture
///
/// # Returns
///
/// An `ArchSpec` containing the extracted metadata, or an error when the
/// Sleigh address-space layout cannot be represented exactly.
///
/// # Example
///
/// ```rust,ignore
/// use libsla::GhidraSleigh;
/// use r2sleigh_lift::sleigh::extract_arch_spec;
///
/// let sleigh = GhidraSleigh::builder()
///     .processor_spec(sleigh_config::processor_x86::PSPEC_X86_64)?
///     .specification(sleigh_config::processor_x86::SLA_X86_64)?;
///
/// let spec = extract_arch_spec(&sleigh, "x86-64")?;
/// println!("Registers: {}", spec.registers.len());
/// ```
pub fn extract_arch_spec(
    sleigh: &GhidraSpecification,
    arch_name: &str,
) -> Result<ArchSpec, LiftError> {
    extract_architecture(sleigh, arch_name).map(|extracted| extracted.arch)
}

/// Build an ArchSpec from pre-compiled SLA data.
///
/// This is the primary way to create an ArchSpec for use with r2sleigh.
/// It uses pre-compiled `.sla` files from the `sleigh-config` crate.
///
/// # Arguments
///
/// * `sla_data` - Compiled SLA specification bytes
/// * `pspec_data` - Processor specification bytes
/// * `arch_name` - Name for the architecture
///
/// # Returns
///
/// An `ArchSpec` on success, or an error if loading fails.
///
/// # Example
///
/// ```rust,ignore
/// use r2sleigh_lift::sleigh::build_arch_spec;
///
/// let spec = build_arch_spec(
///     sleigh_config::processor_x86::SLA_X86_64,
///     sleigh_config::processor_x86::PSPEC_X86_64,
///     "x86-64"
/// )?;
/// ```
pub fn build_arch_spec(
    sla_data: &[u8],
    pspec_data: &str,
    arch_name: &str,
) -> Result<ArchSpec, LiftError> {
    let sleigh = GhidraSleigh::builder()
        .processor_spec(pspec_data)
        .map_err(|e| LiftError::Parse(format!("Failed to load processor spec: {}", e)))?
        .specification(sla_data)
        .map_err(|e| LiftError::Parse(format!("Failed to load SLA data: {}", e)))?;

    let mut arch = extract_arch_spec(&sleigh, arch_name)?;
    apply_processor_spec(&mut arch, pspec_data);
    Ok(arch)
}

/// What the processor specification states over what the compiled specification declares.
pub(crate) fn apply_processor_spec(arch: &mut ArchSpec, pspec_data: &str) {
    arch.program_counter = processor_spec_program_counter(pspec_data);
    arch.tracked_entry_values = processor_spec_tracked_values(pspec_data);
    let hidden: FxHashSet<String> = processor_spec_hidden_registers(pspec_data)
        .into_iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    for register in &mut arch.registers {
        register.hidden = hidden.contains(&register.name.to_ascii_lowercase());
    }
}

/// The names `<register_data>` marks `hidden="true"`; a specification that does not parse marks none.
pub(crate) fn processor_spec_hidden_registers(pspec_data: &str) -> Vec<String> {
    let Ok(document) = roxmltree::Document::parse(pspec_data) else {
        return Vec::new();
    };
    document
        .descendants()
        .filter(|node| {
            node.has_tag_name("register")
                && node.attribute("hidden") == Some("true")
                && node
                    .parent_element()
                    .is_some_and(|parent| parent.has_tag_name("register_data"))
        })
        .filter_map(|node| node.attribute("name").map(str::to_owned))
        .collect()
}

/// The register the processor specification names as the program counter.
///
/// Read from the specification text rather than inferred from a register's
/// spelling, because the specification is where the fact lives. The element is
/// `<programcounter register="NAME"/>` and appears at most once; anything else
/// is treated as the specification not saying, which is the honest answer.
pub(crate) fn processor_spec_program_counter(pspec_data: &str) -> Option<String> {
    let element = pspec_data.split("<programcounter").nth(1)?;
    let element = element.split('>').next()?;
    let attribute = element.split("register").nth(1)?;
    let mut quoted = attribute.split('"');
    quoted.next()?;
    let name = quoted.next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// The `<set name val/>` values of `<tracked_set space="ram">`; one that does not parse is left out.
pub(crate) fn processor_spec_tracked_values(pspec_data: &str) -> Vec<r2il::TrackedRegisterValue> {
    fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
        let after = element.split(&format!("{name}=\"")).nth(1)?;
        after.split('"').next().map(str::trim)
    }
    pspec_data
        .split("<tracked_set")
        .skip(1)
        .filter_map(|set| {
            let (open, body) = set.split_once('>')?;
            let body = body.split("</tracked_set>").next()?;
            (attribute(open, "space") == Some("ram")).then_some(body)
        })
        .flat_map(|body| body.split("<set").skip(1))
        .filter_map(|element| {
            let register = attribute(element, "name")?;
            let value = attribute(element, "val")?;
            let value = match value.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok()?,
                None => value.parse().ok()?,
            };
            (!register.is_empty()).then(|| r2il::TrackedRegisterValue {
                register: register.to_string(),
                value,
            })
        })
        .collect()
}

/// Metadata about a parsed Sleigh specification.
///
/// This struct provides information about a loaded Sleigh specification
/// that can be useful for debugging and diagnostics.
pub struct SleighInfo {
    /// The architecture specification
    pub spec: ArchSpec,
    /// Number of address spaces defined
    pub space_count: usize,
    /// Number of registers defined
    pub register_count: usize,
}

/// Get detailed information about a loaded Sleigh specification.
pub fn get_sleigh_info(
    sleigh: &GhidraSpecification,
    arch_name: &str,
) -> Result<SleighInfo, LiftError> {
    let spec = extract_arch_spec(sleigh, arch_name)?;
    let register_count = spec.registers.len();
    let space_count = spec.spaces.len();

    Ok(SleighInfo {
        spec,
        space_count,
        register_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_data_marks_the_hidden_registers() {
        let pspec = r#"<processor_spec><register_data>
            <register name="bit64" hidden="true"/>
            <register name="ST0" group="FPU"/>
            <register name="xmmTmp1" hidden="true"/>
        </register_data></processor_spec>"#;
        assert_eq!(processor_spec_hidden_registers(pspec), ["bit64", "xmmTmp1"]);
        assert!(processor_spec_hidden_registers("<unclosed").is_empty());
    }

    #[test]
    fn a_tracked_set_states_what_a_register_holds_on_entry() {
        let pspec = r#"<context_data>
            <context_set space="ram"><set name="longMode" val="1"/></context_set>
            <tracked_set space="ram"><set name="DF" val="0"/><set name="X" val="0x10"/></tracked_set>
            <tracked_set space="other"><set name="Y" val="1"/></tracked_set>
        </context_data>"#;
        let tracked = processor_spec_tracked_values(pspec)
            .into_iter()
            .map(|value| (value.register, value.value))
            .collect::<Vec<_>>();
        // Context variables and other spaces are not function-entry values.
        assert_eq!(tracked, [("DF".to_string(), 0), ("X".to_string(), 0x10)]);
    }

    fn declaration(
        offset: u64,
        size: u32,
        big_endian: Option<bool>,
    ) -> RegisterGeometryDeclaration {
        RegisterGeometryDeclaration {
            storage: RegisterStorage { offset, size },
            big_endian,
        }
    }

    fn expected_bound(
        written: RegisterStorage,
        carrier: RegisterStorage,
        lsb_bit_offset: u64,
    ) -> RegisterProjection {
        RegisterProjection {
            written,
            disposition: RegisterProjectionDisposition::Bound {
                carrier,
                slice: RegisterBitSlice {
                    lsb_bit_offset,
                    size_bits: u64::from(written.size) * 8,
                },
            },
        }
    }

    fn assert_named_projection(
        arch: &ArchSpec,
        written_name: &str,
        carrier_name: &str,
        lsb_bit_offset: u64,
    ) {
        let written = arch
            .get_register(written_name)
            .unwrap_or_else(|| panic!("missing embedded register {written_name}"))
            .storage();
        let carrier = arch
            .get_register(carrier_name)
            .unwrap_or_else(|| panic!("missing embedded register {carrier_name}"))
            .storage();
        assert_eq!(
            arch.register_projection(written),
            Some(&expected_bound(written, carrier, lsb_bit_offset)),
            "projection for {written_name}"
        );
    }

    #[test]
    fn invalid_extracted_register_range_is_reported_by_canonical_validator() {
        let mut arch = ArchSpec::new("invalid-register-range");
        arch.add_register(r2il::RegisterDef::new("overflow", u64::MAX, 2));

        let error = validate_extracted_register_geometry(arch)
            .expect_err("an overflowing extracted register range must be rejected");
        let LiftError::Parse(message) = error else {
            panic!("canonical geometry validation must surface as a parse error");
        };
        assert!(message.contains("canonical r2il validation"));
        assert!(message.contains("arch.registers.range.overflow"));
    }

    #[test]
    fn geometry_is_order_independent_and_refuses_unprovable_layouts() {
        let declarations = vec![
            declaration(0, 8, Some(false)),
            declaration(0, 4, Some(false)),
            declaration(1, 1, Some(false)),
            declaration(0, 4, Some(false)),
        ];
        let expected = vec![
            expected_bound(
                RegisterStorage { offset: 0, size: 4 },
                RegisterStorage { offset: 0, size: 8 },
                0,
            ),
            expected_bound(
                RegisterStorage { offset: 0, size: 8 },
                RegisterStorage { offset: 0, size: 8 },
                0,
            ),
            expected_bound(
                RegisterStorage { offset: 1, size: 1 },
                RegisterStorage { offset: 0, size: 8 },
                8,
            ),
        ];
        assert_eq!(derive_register_projections(declarations.clone()), expected);
        assert_eq!(
            derive_register_projections(declarations.into_iter().rev()),
            expected
        );

        let big_endian = derive_register_projections([
            declaration(0, 8, Some(true)),
            declaration(0, 4, Some(true)),
        ]);
        assert_eq!(
            big_endian[0],
            expected_bound(
                RegisterStorage { offset: 0, size: 4 },
                RegisterStorage { offset: 0, size: 8 },
                32,
            )
        );

        let partial = derive_register_projections([
            declaration(0, 8, Some(false)),
            declaration(4, 8, Some(false)),
        ]);
        assert!(partial.iter().all(|projection| {
            projection.disposition
                == RegisterProjectionDisposition::Refused {
                    reason: RegisterProjectionRefusal::PartialOverlap,
                }
        }));

        let non_laminar_component = derive_register_projections([
            declaration(0, 8, Some(false)),
            declaration(4, 8, Some(false)),
            declaration(0, 2, Some(false)),
            declaration(4, 2, Some(false)),
        ]);
        assert!(non_laminar_component.iter().all(|projection| {
            projection.disposition
                == RegisterProjectionDisposition::Refused {
                    reason: RegisterProjectionRefusal::PartialOverlap,
                }
        }));

        for (declarations, reason) in [
            (
                vec![declaration(0, 0, Some(false))],
                RegisterProjectionRefusal::InvalidStorageRange,
            ),
            (
                vec![declaration(0, 8, None)],
                RegisterProjectionRefusal::MissingRegisterEndianness,
            ),
            (
                vec![
                    declaration(0, 8, Some(false)),
                    declaration(0, 8, Some(true)),
                ],
                RegisterProjectionRefusal::ConflictingDeclarations,
            ),
        ] {
            assert_eq!(
                derive_register_projections(declarations)[0].disposition,
                RegisterProjectionDisposition::Refused { reason }
            );
        }

        let mixed_with_missing = vec![
            declaration(0, 8, None),
            declaration(0, 8, Some(false)),
            declaration(0, 8, Some(true)),
        ];
        let mixed_disposition = RegisterProjectionDisposition::Refused {
            reason: RegisterProjectionRefusal::ConflictingDeclarations,
        };
        assert_eq!(
            derive_register_projections(mixed_with_missing.clone())[0].disposition,
            mixed_disposition
        );
        assert_eq!(
            derive_register_projections(mixed_with_missing.into_iter().rev())[0].disposition,
            mixed_disposition
        );
    }

    #[test]
    fn extracted_geometry_answers_observed_unnamed_vector_lanes() {
        let q0 = RegisterStorage {
            offset: 0x5000,
            size: 16,
        };
        let s0 = RegisterStorage {
            offset: 0x5000,
            size: 4,
        };
        let q4 = RegisterStorage {
            offset: 0x5040,
            size: 16,
        };
        let b4 = RegisterStorage {
            offset: 0x5040,
            size: 1,
        };
        let mut arch = ArchSpec::new("aarch64-vector-lanes");
        for (name, storage) in [("q0", q0), ("s0", s0), ("q4", q4), ("b4", b4)] {
            arch.add_register(r2il::RegisterDef::new(name, storage.offset, storage.size));
        }
        arch.register_projections = derive_register_projections([
            declaration(q0.offset, q0.size, Some(false)),
            declaration(s0.offset, s0.size, Some(false)),
            declaration(q4.offset, q4.size, Some(false)),
            declaration(b4.offset, b4.size, Some(false)),
        ]);
        let query = r2il::RegisterProjectionQuery::from_arch(&arch)
            .expect("extracted geometry validates")
            .expect("extracted geometry is available");

        for (written, carrier, bit_offset) in [
            (
                RegisterStorage {
                    offset: 0x5004,
                    size: 4,
                },
                q0,
                32,
            ),
            (
                RegisterStorage {
                    offset: 0x5041,
                    size: 1,
                },
                q4,
                8,
            ),
        ] {
            assert_eq!(
                query.project(written),
                expected_bound(written, carrier, bit_offset)
            );
        }
    }

    #[cfg(feature = "x86")]
    #[test]
    fn embedded_x86_64_geometry_is_exact_and_trust_independent() {
        let arbitrary = build_arch_spec(
            sleigh_config::processor_x86::SLA_X86_64,
            sleigh_config::processor_x86::PSPEC_X86_64,
            "caller-label-is-not-policy",
        )
        .expect("analysis-only x86-64 specification");
        let trusted = crate::disasm::Disassembler::from_trusted_profile(
            crate::disasm::TrustedSleighProfile::X86_64,
        )
        .expect("trusted x86-64 specification");
        let mut bytes = [0_u8; 16];
        bytes[..2].copy_from_slice(&[0x31, 0xc0]);
        let trusted_block = trusted
            .lift_genuine_block(&bytes, 0x1000, 2)
            .expect("trusted xor eax, eax lift");
        let arch = &arbitrary;
        let trusted_arch = trusted_block.authority().arch_spec();

        r2il::validate_archspec(arch).expect("complete analysis-only x86-64 ArchSpec");
        r2il::validate_archspec(trusted_arch).expect("complete trusted x86-64 ArchSpec");

        assert_eq!(arch.register_projections, trusted_arch.register_projections);
        assert_named_projection(arch, "RAX", "RAX", 0);
        assert_named_projection(arch, "EAX", "RAX", 0);
        assert_named_projection(arch, "AX", "RAX", 0);
        assert_named_projection(arch, "AL", "RAX", 0);
        assert_named_projection(arch, "AH", "RAX", 8);

        let xmm0 = arch.get_register("XMM0").expect("embedded XMM0").storage();
        assert!(matches!(
            arch.register_projection(xmm0).map(|entry| entry.disposition),
            Some(RegisterProjectionDisposition::Bound { carrier, slice })
                if carrier.contains(xmm0)
                    && slice.size_bits == u64::from(xmm0.size) * 8
        ));

        // Sleigh extraction never supplies parent strings. Geometry remains a
        // separate source-owned table and therefore cannot depend on them.
        assert!(
            arch.registers
                .iter()
                .all(|register| register.parent.is_none())
        );
        let mut changed_display_metadata = arch.clone();
        for register in &mut changed_display_metadata.registers {
            register.parent = Some("deliberately-irrelevant".to_string());
        }
        assert_eq!(
            changed_display_metadata.register_projections,
            arch.register_projections
        );
    }

    #[cfg(feature = "arm")]
    #[test]
    fn embedded_aarch64_geometry_projects_w0_into_x0() {
        let trusted = crate::disasm::Disassembler::from_trusted_profile(
            crate::disasm::TrustedSleighProfile::Aarch64Le,
        )
        .expect("trusted AArch64 specification");
        let mut bytes = [0_u8; 16];
        bytes[..4].copy_from_slice(&[0xe0, 0x03, 0x01, 0x2a]);
        let trusted_block = trusted
            .lift_genuine_block(&bytes, 0x1000, 4)
            .expect("trusted mov w0, w1 lift");
        let arch = trusted_block.authority().arch_spec();

        r2il::validate_archspec(arch).expect("complete trusted AArch64 ArchSpec");

        assert_named_projection(arch, "x0", "x0", 0);
        assert_named_projection(arch, "w0", "x0", 0);
        assert!(
            arch.registers
                .iter()
                .all(|register| register.parent.is_none())
        );
    }
}
