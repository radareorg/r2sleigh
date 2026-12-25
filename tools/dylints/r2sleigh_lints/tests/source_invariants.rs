//! Ownership invariants that are stated over the workspace's source text.
//!
//! The lints in `src/lib.rs` check expressions as rustc sees them. What they
//! cannot see is the shape of a crate's surface: that a field stays private,
//! that a deleted repair stays deleted, that one owner stays the only one.
//! Those are checked here, by reading the source.
//!
//! These tests once read one file each and cut a function out of it between
//! two markers: its own name and the name of whatever followed it. Every
//! module split and every rename broke one; 34 of 41 had stopped checking
//! anything by the time they were revived, and a test that panics with
//! "missing marker" says nothing about the invariant it was written for. So
//! every reading here is by crate or by item (see `source`):
//!
//! - a retired seam is banned from the whole crate that owned it, so moving
//!   it to another file does not bring it back unnoticed;
//! - a live seam is named by the item that declares it; if that is renamed
//!   the test fails saying so, and the fix is to restate the invariant against
//!   the new name, not to delete the test.

mod source;

use source::{View, file, production, whole, workspace_root};

/// The workspace's crates, by directory name.
fn workspace_crates() -> std::collections::BTreeSet<String> {
    std::fs::read_dir(workspace_root().join("crates"))
        .expect("the crates directory")
        .map(|entry| entry.expect("a crate").file_name())
        .map(|name| name.into_string().expect("a UTF-8 crate name"))
        .collect()
}

/// Every lint source, by its workspace path, with what `#[cfg(test)]` guards removed.
fn lint_sources() -> Vec<(String, source::Source)> {
    let directory = "tools/dylints/r2sleigh_lints/src";
    let names = std::fs::read_dir(workspace_root().join(directory))
        .expect("the lint sources")
        .map(|entry| entry.expect("a lint source").file_name())
        .map(|name| name.into_string().expect("a UTF-8 file name"))
        .filter(|name| name.ends_with(".rs"))
        .collect::<std::collections::BTreeSet<_>>();
    names
        .into_iter()
        .map(|name| {
            let relative = format!("{directory}/{name}");
            let stripped = source::strip_cfg_test(&file(&relative));
            (relative, source::Source::new(stripped))
        })
        .collect()
}

/// A lint scoped to a path that no longer exists can never fire (ROADMAP D30, audit T3):
/// every `"crates/…"` path a lint names is a file, or a directory when it ends in `/`.
#[test]
fn every_lint_path_filter_names_a_live_path() {
    let lints = lint_sources();
    let paths = lints
        .iter()
        .flat_map(|(_, lints)| lints.view().literals_starting_with("crates/"))
        .collect::<Vec<_>>();
    assert!(
        paths.len() > 10,
        "the lints' path filters were not found: {paths:?}"
    );
    let dead = paths
        .into_iter()
        .filter(|path| {
            let on_disk = workspace_root().join(path);
            if path.ends_with('/') {
                !on_disk.is_dir()
            } else {
                !on_disk.is_file()
            }
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        dead.is_empty(),
        "lint path filters name paths that do not exist: {dead:#?}"
    );
}

/// Name-shaped literals in the lints that are not names of workspace items, and what each is.
const NOT_NAMES: [(&str, &str); 6] = [
    ("afcfj", "a radare2 command no internal seam sends"),
    ("afvj", "a radare2 command no internal seam sends"),
    ("tsj", "a radare2 command no internal seam sends"),
    ("for", "a `for` loop, as `STANDING_SCANS` names one"),
    (
        "Facts",
        "a suffix: a type whose name ends in it states facts",
    ),
    ("printed", "a reason an item may read a symbol name (D460)"),
];

/// Std methods `SCAN_IN_LOOP` matches by name on a receiver whose type it resolved, and which no
/// workspace crate happens to declare: std's vocabulary, which no workspace change retires.
const STD_METHODS: [&str; 4] = ["from_elem", "rposition", "to_owned", "to_vec"];

/// The crates whose items the lints name by def path: a workspace library, or std's.
fn path_roots() -> std::collections::BTreeSet<String> {
    let mut roots = workspace_crates()
        .into_iter()
        .filter(|krate| {
            workspace_root()
                .join("crates")
                .join(krate)
                .join("src/lib.rs")
                .is_file()
        })
        .map(|krate| krate.replace('-', "_"))
        .collect::<std::collections::BTreeSet<_>>();
    roots.extend(["core", "alloc", "std", "str"].map(String::from));
    roots
}

/// The crate a def-path literal (`"r2ssa::graph::InstId"`) is rooted at; `None` for a format
/// string or a message.
fn def_path_root(literal: &str) -> Option<&str> {
    let (root, _) = literal.split_once("::")?;
    (root.starts_with(|c: char| c.is_ascii_alphabetic()) && !literal.contains([' ', '{']))
        .then_some(root)
}

/// The names in a lint literal (`".x("`, `"x"`), or `None` for a message, a storage prefix, a
/// def path (rustc resolves those) or a name pattern such as `"should_"`.
fn named_words(literal: &str) -> Option<&str> {
    let name = literal.strip_prefix('.').unwrap_or(literal);
    let name = name.trim_end_matches(['(', ')']);
    let is_word = name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    (is_word && !name.ends_with('_')).then_some(name)
}

/// Every identifier production code declares, not merely uses: an item (`fn`, `struct`, ...), a
/// field, a binding (`name:`, `let`, `for`, a closure's), or an enum variant.
fn declared(source: source::View<'_>) -> std::collections::BTreeSet<&str> {
    const ITEMS: [&str; 12] = [
        "fn ", "struct ", "enum ", "trait ", "type ", "mod ", "const ", "static ", "union ",
        "let ", "let mut ", "for ",
    ];
    fn word(rest: &str) -> &str {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        &rest[..end]
    }
    let code = source.code();
    let mut names = std::collections::BTreeSet::new();
    for keyword in ITEMS {
        for (at, _) in code.match_indices(keyword) {
            let boundary = code[..at].ends_with(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            if boundary || at == 0 {
                names.insert(word(&code[at + keyword.len()..]));
            }
        }
    }
    for (at, _) in code.match_indices('|') {
        let name = word(&code[at + 1..]);
        if code[at + 1 + name.len()..].starts_with(['|', ':', ',']) {
            names.insert(name);
        }
    }
    for line in code.lines() {
        let line = line.trim_start();
        let line = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        let name = word(line);
        let rest = line[name.len()..].trim_start();
        let field = rest.starts_with(':') && !rest.starts_with("::");
        let variant = name.starts_with(|c: char| c.is_ascii_uppercase())
            && (rest.starts_with(',') || rest.starts_with('{') || rest.starts_with('('));
        if !name.is_empty() && (field || variant) {
            names.insert(name);
        }
    }
    names.remove("");
    names
}

/// A lint names live code (D699; doc/rewrite_quality_gates.md, "Lints"): a def path's root is a
/// crate the run compiles (rustc resolves the rest), and a bare name is declared or a std item's.
#[test]
fn every_lint_name_predicate_names_live_code() {
    let crates = workspace_crates();
    let sources = crates
        .iter()
        .map(|krate| production(&format!("crates/{krate}/src")))
        .collect::<Vec<_>>();
    let live = sources
        .iter()
        .flat_map(|source| declared(source.view()))
        .collect::<std::collections::BTreeSet<_>>();
    let lints = lint_sources();
    let named = &lints
        .iter()
        .find(|(relative, _)| relative.ends_with("/named.rs"))
        .expect("the lints' table of named items")
        .1;
    let diagnostic = named
        .view()
        .item("pub const DIAGNOSTIC_ITEMS")
        .string_literals();
    let roots = path_roots();
    let exempt: [&'static str; NOT_NAMES.len()] = NOT_NAMES.map(|(word, _)| word);
    let mut dead = std::collections::BTreeSet::<String>::new();
    let mut needed = std::collections::BTreeSet::<&str>::new();
    let mut readers = std::collections::BTreeSet::<String>::new();
    let (mut paths, mut words) = (0usize, 0usize);
    for (relative, lints) in &lints {
        let read = ["span_to_snippet", "read_to_string"]
            .into_iter()
            .filter(|reader| lints.view().contains(reader));
        readers.extend(read.map(|reader| format!("{relative}: {reader}")));
    }
    let literals = (lints.iter()).flat_map(|(relative, lints)| {
        (lints.view().string_literals().into_iter()).map(move |literal| (relative, literal))
    });
    for (relative, literal) in literals {
        if let Some(root) = def_path_root(literal) {
            paths += 1;
            if !roots.contains(root) {
                dead.insert(format!(
                    "{relative}: {literal:?} (no crate the run compiles)"
                ));
            }
            continue;
        }
        let Some(word) = named_words(literal) else {
            continue;
        };
        words += 1;
        if let Some(word) = exempt
            .iter()
            .chain(&STD_METHODS)
            .find(|known| **known == word)
        {
            needed.insert(*word);
        } else if !live.contains(word) && !diagnostic.contains(&word) {
            dead.insert(format!("{relative}: {literal:?}"));
        }
    }
    assert!(
        paths > 100 && words > 50,
        "only {paths} paths and {words} names were found to check"
    );
    assert!(
        dead.is_empty(),
        "lint predicates name what no crate's code declares; restate each against live code or delete it: {dead:#?}"
    );
    assert!(
        readers.is_empty(),
        "predicates read source text; match what rustc resolved: {readers:#?}"
    );
    for word in NOT_NAMES.map(|(word, _)| word).iter().chain(&STD_METHODS) {
        assert!(
            needed.contains(word),
            "{word:?} is exempt, but no lint needs it"
        );
    }
}

/// Fails listing every retired pattern that has come back, where, and why it
/// was retired. A pattern is found in code and in string literals, never in
/// comments: a retired refusal text is as much a seam as a retired function.
fn assert_retired(crate_name: &str, production: View<'_>, retired: &[(&str, &str)]) {
    let returned = retired
        .iter()
        .flat_map(|(pattern, reason)| {
            production
                .lines_with_text(pattern)
                .into_iter()
                .map(move |line| format!("  {pattern:?} ({reason}):\n    {line}"))
        })
        .collect::<Vec<_>>();
    assert!(
        returned.is_empty(),
        "{crate_name} brought back seams that were retired:\n{}",
        returned.join("\n")
    );
}

/// A refusal has one carrier, the response's listing, and one owner, `r2engine`; no route or
/// refusal seam beside it, nor a cache standing in for a new analysis, may come back.
#[test]
fn r2engine_retired_route_cache_and_mutation_seams_stay_deleted() {
    const ROUTE: &str = "a route beside the refusal it states is a second owner of it";
    const SEAL: &str = "facts are sealed once, by finalize_for_decompile, and not edited after";
    const EVIDENCE: &str =
        "prepared evidence is derived by its r2types owner, not set by the engine";
    const CACHE: &str = "an analysis is request-local; no cache stands in for a new one";
    const DETACHED: &str = "no detached report or plan is promoted to authority";
    const QUERY: &str =
        "a computed fact is a query the database invalidates, not a table kept by hand";
    let engine = production("crates/r2engine/src");
    assert_retired(
        "r2engine",
        engine.view(),
        &[
            ("EngineSemanticRoutePlan", ROUTE),
            ("fn decompile_route_kind(", ROUTE),
            ("fn decompile_route_facts_from_decision(", ROUTE),
            ("fn to_decompiler_route(", ROUTE),
            ("r2dec::SemanticRoutePlan", ROUTE),
            (
                "summary-only decompile route lacks certified native FunctionFacts render proof",
                "refusal text is sealed into the route, never synthesized while rendering",
            ),
            (
                "(empty output)",
                "an empty rendering is reported, not papered over",
            ),
            (
                "decompile_empty_output_fallback_comment",
                "an empty rendering is reported",
            ),
            ("decompiler_input_from_prepared_facts", SEAL),
            (".stamp_decompile_route(", SEAL),
            (".into_source_owned_facts(", SEAL),
            ("response_function_facts.set_", SEAL),
            (".set_decompile_route(", SEAL),
            (".set_callee_resolution(", EVIDENCE),
            (".set_callsites(", EVIDENCE),
            (".set_call_results(", EVIDENCE),
            (".set_call_render(", EVIDENCE),
            (".set_control(", EVIDENCE),
            (".set_render(", EVIDENCE),
            (".set_semantics(", EVIDENCE),
            (".apply_decompile_type_override(", EVIDENCE),
            (".attach_prepared_decompile_evidence(", EVIDENCE),
            (".populate_certified_", EVIDENCE),
            ("mod cache;", CACHE),
            ("SessionCache", CACHE),
            ("struct AnalysisCache", CACHE),
            ("EngineSessionCacheMetrics", CACHE),
            ("AnalysisReuse", CACHE),
            ("fn cached_artifacts", CACHE),
            ("fn insert_artifacts", CACHE),
            ("fn cache_plan", CACHE),
            ("fn cache_profile", CACHE),
            ("RenderCacheKey", CACHE),
            ("fn cached_render", CACHE),
            ("fn insert_render", CACHE),
            ("precomputed_semantic_artifact", DETACHED),
            ("InterprocScopeFacts", DETACHED),
            ("build_interproc_summary_set_with_scope_facts", DETACHED),
            ("PreparedInterprocSummarySet::from_report", DETACHED),
            ("fn build_engine_analysis_from_parts(", DETACHED),
            (
                "EngineTypeAnalysisResponse",
                "the type-request route was deleted; types are read from the one sealed analysis",
            ),
            ("EngineBoundedCfgTypePlan", DETACHED),
            ("semantic_fallback_type_plan", DETACHED),
            ("type_facts_with_summary_projection", DETACHED),
            ("decompile_route_from_facts", ROUTE),
            ("summary_decompile_function_facts_with_route", ROUTE),
            ("named_worker_summary_route", ROUTE),
            ("suppress_unrenderable_summary", ROUTE),
            ("suppress_unrenderable_standard_summary_artifact", ROUTE),
            ("fn should_skip_runtime_type_inference", ROUTE),
            ("semantic_fallback_comment", ROUTE),
            ("decompile_callsite_argument_facts", EVIDENCE),
            ("decompile_call_result_facts", EVIDENCE),
            ("decompile_control_facts", EVIDENCE),
            ("decompile_render_facts", EVIDENCE),
            ("EngineSummaryDecompileRequest", DETACHED),
            ("fn decompile_summary", DETACHED),
            ("render_engine_summary_decompile_request", DETACHED),
            ("struct EngineArtifacts", DETACHED),
            ("VariableRecovery", DETACHED),
            ("enum CacheDecision", CACHE),
            ("struct Memo<", QUERY),
            ("mod memo;", QUERY),
            ("PerRevision", QUERY),
            ("struct Recording", QUERY),
            ("fn memo_stats", QUERY),
            ("fn ensure_current", QUERY),
            ("struct Revision", QUERY),
            ("Mutex<Returns>", QUERY),
            ("Mutex<Pointers>", QUERY),
        ],
    );
}

/// A decompile consumes its type analysis once: `finalize_for_decompile`
/// takes the analysis by value and seals the facts every tier reads.
#[test]
fn r2engine_seals_source_owned_facts_exactly_once() {
    let engine = production("crates/r2engine/src");
    let seals = engine.view().lines_with(".finalize_for_decompile(");
    assert_eq!(
        seals.len(),
        1,
        "r2engine must seal source-owned facts at exactly one site; found {seals:#?}"
    );
    let types = production("crates/r2types/src");
    let finalize = types
        .view()
        .item("pub fn finalize_for_decompile(")
        .parameters();
    assert!(
        finalize.contains("self") && !finalize.contains("&self") && !finalize.contains("&mut self"),
        "finalize_for_decompile must consume its TypeAnalysis: {finalize}"
    );
}

/// The response hands back the sealed facts, and the route inside them is the
/// only route: no parallel decision rides beside it.
#[test]
fn r2engine_decompile_response_carries_function_facts_not_a_route_decision() {
    let engine = production("crates/r2engine/src");
    let response = engine.view().item("pub struct EngineDecompileResponse ");
    assert!(
        response.contains("pub function_facts: std::sync::Arc<FunctionFacts>"),
        "EngineDecompileResponse must carry the sealed FunctionFacts:\n{response}"
    );
    for forbidden in [
        "EngineRouteDecision",
        "EngineSemanticRoutePlan",
        "DecompileRouteFacts",
    ] {
        assert!(
            !response.contains(forbidden),
            "EngineDecompileResponse must not carry a route beside FunctionFacts ({forbidden}):\n{response}"
        );
    }
}

/// The request that drives a decompile is the engine's own. Outside callers
/// build it from a trusted artifact through the input's constructors, and
/// cannot set its fields.
#[test]
fn r2engine_raw_decompile_requests_stay_private() {
    let engine = production("crates/r2engine/src");
    let engine = engine.view();
    for raw in [
        "pub struct EngineFunctionDecompileRequest ",
        "pub struct EngineFunctionDecompileRequest{",
        "pub struct EngineDecompileRequest<",
        "pub struct EngineDecompileRequest ",
    ] {
        let public = engine.lines_with(raw);
        assert!(
            public.is_empty(),
            "the raw request must not be public: {public:?}"
        );
    }
    let input = engine.item("pub struct EngineFunctionDecompileRequestInput ");
    assert!(
        input.public_fields().is_empty(),
        "EngineFunctionDecompileRequestInput fields must stay private: {:?}",
        input.public_fields()
    );
}

/// A route, refusal comment, callee resolution or type facts beside a decompile request would be a
/// second owner of what `FunctionFacts` states (D699).
#[test]
fn r2engine_decompile_request_reads_function_facts_only() {
    let engine = production("crates/r2engine/src");
    let engine = engine.view();
    let request = engine.item("struct EngineDecompileRequest<");
    for side_channel in [
        "fallback_comment",
        "callee_resolution",
        "route",
        "type_facts",
        "FunctionTypeFacts",
    ] {
        assert!(
            !request.contains(side_channel),
            "EngineDecompileRequest must not carry {side_channel} beside its sealed analysis:\n{request}"
        );
    }
}

/// The plugin-era route contract decided nothing: every function took one route, and its request
/// carried a lift the trusted artifact already owns. It was deleted (D778) and stays deleted.
#[test]
fn the_plugin_era_route_contract_stays_deleted() {
    const ROUTE: &str = "a route that answers the same for every function decides nothing";
    const INPUT: &str = "the trusted artifact owns the lift; a request carries no second copy";
    let engine = production("crates/r2engine/src");
    assert_retired(
        "r2engine",
        engine.view(),
        &[
            ("EnginePlan", ROUTE),
            ("EngineRequestKind", ROUTE),
            ("EngineRouteDecision", ROUTE),
            ("EngineTypedRouteDecision", ROUTE),
            ("EngineRequestPlan", ROUTE),
            ("EngineDiagnostics", ROUTE),
            ("fn decompile_route_decision(", ROUTE),
            ("fn semantic_route_plan(", ROUTE),
            ("fn select_engine_plan(", ROUTE),
            ("DecompileRouteKind", ROUTE),
            ("EngineFunctionInput", INPUT),
            ("fn decompile_function_from_input(", INPUT),
            ("fn lifted_block_count(", INPUT),
        ],
    );
    let types = production("crates/r2types/src");
    assert_retired(
        "r2types",
        types.view(),
        &[
            ("DecompileRouteFacts", ROUTE),
            ("DecompileRouteKind", ROUTE),
            ("DecompileFinalization", ROUTE),
            ("IncompatibleDecompileRoute", ROUTE),
            ("fn stamp_route(", ROUTE),
            ("FunctionInputQualityFacts", INPUT),
        ],
    );
}

/// Every `Result<_, String>` in `view`, by its line: the error a result's last argument names.
fn string_errors(view: View<'_>) -> Vec<String> {
    let (code, text) = (view.code(), view.text());
    let mut found = Vec::new();
    for (at, opened) in code.match_indices("Result<") {
        let named = code[..at].chars().next_back();
        if named.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') {
            continue;
        }
        let arguments = &code[at + opened.len()..];
        let (mut depth, mut last, mut end) = (1usize, 0usize, None);
        let mut previous = ' ';
        for (index, c) in arguments.char_indices() {
            match c {
                '<' | '(' | '[' => depth += 1,
                // `->` in a closure type closes nothing.
                '>' if previous == '-' => {}
                '>' | ')' | ']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(index);
                        break;
                    }
                }
                ',' if depth == 1 => last = index + 1,
                _ => {}
            }
            previous = c;
        }
        let Some(end) = end else { continue };
        let error = arguments[last..end].trim().trim_end_matches(',').trim();
        if last > 0 && matches!(error, "String" | "std::string::String") {
            let start = text[..at].rfind('\n').map_or(0, |newline| newline + 1);
            let stop = text[at..]
                .find('\n')
                .map_or(text.len(), |newline| at + newline);
            found.push(text[start..stop].trim().to_owned());
        }
    }
    found
}

/// The engine boundary is typed (D777): no production result in r2engine carries a `String`
/// error, and no typed cycle is flattened into text; r2s spells the typed refusal.
#[test]
fn no_engine_result_carries_a_string_error() {
    let engine = production("crates/r2engine/src");
    let stringly = string_errors(engine.view());
    assert!(
        stringly.is_empty(),
        "r2engine answers a String error where a typed refusal belongs (D777):\n{stringly:#?}"
    );
    let flattened = engine.view().lines_with_text("{cycle:?}");
    assert!(
        flattened.is_empty(),
        "a query cycle is a typed refusal, never its Debug text:\n{flattened:#?}"
    );
    // The finder finds: each spelling of a String error is caught, and nothing else is.
    let probe = source::Source::new(
        [
            "fn a() -> Result<(), String> {}",
            "fn b() -> Result<Vec<u8>, std::string::String> {}",
            "fn c(f: impl FnOnce() -> Result<T, String>) {}",
            "fn d() -> Result<String, Refusal> {}",
            "fn e() -> io::Result<String> {}",
            "fn f() -> Result<Result<u8, String>, Refusal> {}",
        ]
        .join("\n"),
    );
    let caught = string_errors(probe.view());
    let named = caught.iter().map(|line| &line[..4]).collect::<Vec<_>>();
    assert_eq!(named, ["fn a", "fn b", "fn c", "fn f"], "{caught:#?}");
}

/// Rendered C comes only from sealed facts, so text a test reads back is what native facts
/// justify; no test blesses a `summary_*` local (AGENTS.md, "Tests must not train the engine").
#[test]
fn rendered_c_comes_from_sealed_facts_and_no_test_blesses_a_summary_local() {
    let dec = production("crates/r2dec/src");
    let render = dec.view().item("pub fn render(").parameters();
    assert!(
        render.contains("input: &RenderInput<'_>"),
        "r2dec renders a sealed RenderInput only:\n{render}"
    );
    let input = dec.view().item("impl<'a> RenderInput<'a> {");
    let new = input.item("pub fn new(").parameters();
    assert!(
        new.contains("&'a SourceOwnedFunctionFacts"),
        "a RenderInput is built from sealed facts only:\n{new}"
    );
    const ORACLE: &str = ".contains(\"summary_";
    let mut blessed = Vec::new();
    for krate in workspace_crates() {
        let source = whole(&format!("crates/{krate}"));
        for line in source.view().lines_with_text(ORACLE) {
            let at = line.find(ORACLE).expect("the line holds the oracle");
            if !before_receiver(&line[..at]).ends_with('!') {
                blessed.push(format!("{krate}: {line}"));
            }
        }
    }
    assert!(
        blessed.is_empty(),
        "a test blesses a summary local; reject the fake output instead: {blessed:#?}"
    );
}

/// `text` without the receiver expression it ends in: a path, field and call chain, `(..)` balanced.
fn before_receiver(text: &str) -> &str {
    let mut depth = 0usize;
    for (at, c) in text.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' if depth > 0 => depth -= 1,
            _ if depth > 0 || c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '&') => {}
            _ => return &text[..at + c.len_utf8()],
        }
    }
    ""
}

/// A type is read from the `SourceTypeGraph`, never back from its spelling (D347): the spelling
/// parser is a `#[cfg(test)]` fixture, and no crate's production code names it.
#[test]
fn the_type_spelling_parser_stays_a_test_fixture() {
    let convert = file("crates/r2types/src/convert.rs");
    let header = "pub(crate) fn parse_c_type_like(";
    let at = convert
        .view()
        .find(header)
        .unwrap_or_else(|| panic!("{header} was renamed; restate D347 against its new name"));
    assert!(
        convert
            .view()
            .attributes_above(at)
            .contains(&"#[cfg(test)]".to_string()),
        "parse_c_type_like must stay #[cfg(test)]"
    );
    for krate in workspace_crates() {
        let source = production(&format!("crates/{krate}/src"));
        let named = source.view().lines_with("parse_c_type_like");
        assert!(
            named.is_empty(),
            "{krate} names the test-only spelling parser in production: {named:?}"
        );
    }
}

/// Route selection is engine policy. Its helpers stay crate-private: nothing
/// outside `r2engine` may choose a decompile route.
#[test]
fn r2engine_route_policy_helpers_stay_crate_private() {
    let engine = production("crates/r2engine/src");
    let engine = engine.view();
    let exported = engine
        .items("pub use ")
        .into_iter()
        .flat_map(|export| {
            export
                .text()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect::<std::collections::BTreeSet<_>>();
    for helper in [
        "plan_decompile_request",
        "semantic_route_plan",
        "semantic_route_plan_from_context",
        "semantic_route_from_artifact_plan",
        "semantic_route_reason",
        "decompile_route_decision",
        "detached_semantic_route_plan",
        "detached_semantic_linearization_reason",
        "decompile_probe_decision",
        "decompile_probe_decision_for_identity",
        "should_skip_runtime_type_inference",
    ] {
        let public = engine.lines_with(&format!("pub fn {helper}("));
        assert!(
            public.is_empty(),
            "route helper {helper} must stay crate-private: {public:?}"
        );
        assert!(
            !exported.contains(helper),
            "route helper {helper} must not be re-exported"
        );
    }
}

/// The source-owned owners hold their state privately. A sealed report that
/// any caller can write into is not sealed, and a decompile input whose facts
/// can be swapped is not the input that was checked.
#[test]
fn sealed_owners_have_no_public_fields() {
    let types = production("crates/r2types/src");
    let engine = production("crates/r2engine/src");
    let dec = production("crates/r2dec/src");
    for (source, header) in [
        (types.view(), "pub struct FunctionFacts "),
        (types.view(), "pub struct SourceOwnedFunctionFacts "),
        (types.view(), "pub struct TypeAnalysis "),
        (engine.view(), "pub struct EngineAnalysisArtifact "),
        (dec.view(), "pub struct RenderInput<"),
    ] {
        let owner = source.item(header);
        assert!(
            owner.public_fields().is_empty(),
            "{} must keep its state private; public fields: {:?}",
            header.trim(),
            owner.public_fields()
        );
    }
    let types = types.view();
    let sealed_at = types
        .find("pub struct SourceOwnedFunctionFacts ")
        .expect("the sealed owner is declared");
    let attributes = types.attributes_above(sealed_at);
    assert!(
        attributes.iter().any(|line| line.starts_with("#[derive("))
            && !attributes.iter().any(|line| line.contains("Serialize")),
        "SourceOwnedFunctionFacts is sealed from a body; it must not be (de)serialized: {attributes:?}"
    );
}

/// A sealed owner has no mutators, and the facts that are derived from an
/// exact prepared artifact are attached only by their `r2types` owner.
#[test]
fn sealed_owners_expose_no_mutators() {
    let types = production("crates/r2types/src");
    let types = types.view();
    let offending = |header: &str, forbidden: &[&str]| {
        types
            .items(header)
            .into_iter()
            .flat_map(|block| {
                forbidden
                    .iter()
                    .flat_map(move |pattern| block.lines_with(pattern))
            })
            .collect::<Vec<_>>()
    };
    let sealed = offending(
        "impl SourceOwnedFunctionFacts ",
        &[
            "pub fn seal(",
            "pub fn seal_with_callee_signatures(",
            "_mut(",
            "pub fn into_parts(",
            "pub fn set_",
            "pub fn replace_",
            "pub fn with_",
            "pub fn canonicalize",
        ],
    );
    assert!(
        sealed.is_empty(),
        "SourceOwnedFunctionFacts must stay immutable: {sealed:#?}"
    );
    for unsealing in [
        "DerefMut for SourceOwnedFunctionFacts",
        "AsMut<FunctionFacts> for SourceOwnedFunctionFacts",
    ] {
        assert!(
            !types.contains(unsealing),
            "impl {unsealing} would unseal the owner"
        );
    }
    let analysis = offending(
        "impl TypeAnalysis ",
        &[
            "pub fn function_facts_mut(",
            "pub fn plan_mut(",
            "pub fn set_",
            "pub fn apply_",
        ],
    );
    assert!(
        analysis.is_empty(),
        "TypeAnalysis must not expose post-analysis mutation: {analysis:#?}"
    );
    let report = offending(
        "impl FunctionFacts ",
        &[
            "pub fn from_prepared(",
            "pub fn attach_prepared_decompile_evidence(",
            "pub fn populate_certified_",
            "pub fn populate_member_access_render_facts_from_field_certificates(",
            "pub fn populate_array_access_render_facts_from_scalar_candidates(",
            "pub fn set_render(",
            "pub fn with_render(",
            "pub fn set_decompile_route(",
            "pub fn merge_proof_coverage",
        ],
    );
    assert!(
        report.is_empty(),
        "source-derived FunctionFacts evidence is attached by r2types alone: {report:#?}"
    );
    // One builder makes a TypeAnalysis. The detached builders it replaced are
    // gone from the surface; what survives of them is internal to r2types.
    let exported = types
        .items("pub use ")
        .into_iter()
        .map(|export| export.text().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    for detached in [
        "build_type_analysis",
        "build_type_analysis_with_semantics",
        "build_semantic_type_fallback_plan",
        "signature_projection_for_semantic_artifact",
        "field_access_certificates_from_struct_artifacts",
    ] {
        let public = types.lines_with(&format!("pub fn {detached}("));
        assert!(
            public.is_empty(),
            "{detached} must not be public: {public:?}"
        );
        let reexported = exported
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == detached);
        assert!(!reexported, "{detached} must not be exported");
    }
}

/// Every rendering r2dec produces starts from the sealed `RenderInput`: no
/// public entry takes raw SSA and renders it, and no render context projected
/// from the sealed facts is public.
#[test]
fn r2dec_renders_only_from_sealed_input() {
    let dec = production("crates/r2dec/src");
    let dec = dec.view();
    let entry = dec.item("pub fn render(").parameters();
    assert!(
        entry.contains("RenderInput"),
        "r2dec's rendering entry must take the sealed RenderInput:\n{entry}"
    );
    for raw in ["SSAFunction", "SsaArtifact", "TrustedSsaArtifact"] {
        let taking_raw = dec
            .items("pub fn ")
            .into_iter()
            .map(View::parameters)
            .filter(|entry| {
                entry.contains(&format!("&{raw}")) || entry.contains(&format!("::{raw}"))
            })
            .map(|entry| entry.text().to_string())
            .collect::<Vec<_>>();
        assert!(
            taking_raw.is_empty(),
            "no public r2dec entry may take raw SSA ({raw}): {taking_raw:#?}"
        );
    }
    for forbidden in [
        "pub struct DecompilerContext",
        "pub fn context_projection",
        "pub context: DecompilerContext",
    ] {
        assert!(
            !dec.contains(forbidden),
            "{forbidden}: the render context is private to r2dec"
        );
    }
}

/// The renderer's input carries the sealed `SourceOwnedFunctionFacts` as its
/// one authority. The facts it reads (callee resolution, callsites, call
/// results, control, render) are read through it, not carried beside it, and
/// no raw name map (addresses to function, string or symbol spellings) reaches
/// rendering: a name says how to print a thing, not what it is.
#[test]
fn r2dec_render_inputs_carry_function_facts_as_the_only_authority() {
    let dec = production("crates/r2dec/src");
    let dec = dec.view();
    let header = "pub struct RenderInput<";
    let inputs = dec.item(header);
    assert!(
        inputs.contains("facts: &'a SourceOwnedFunctionFacts"),
        "{header} must carry the sealed SourceOwnedFunctionFacts:\n{inputs}"
    );
    for side_channel in [
        "callee_facts:",
        "callee_resolution:",
        "callsite_facts:",
        "call_result_facts:",
        "call_render_facts:",
        "control_facts:",
        "render_facts:",
        "semantic_artifact:",
        "summary_view:",
        "function_names:",
        "symbols:",
        "strings:",
    ] {
        assert!(
            !inputs.contains(side_channel),
            "{header} must not carry {side_channel} beside the sealed facts:\n{inputs}"
        );
    }
}

/// C is generated from an AST only through the sealed pipeline. The code
/// generator, the folding context and the structurer are internal: a public
/// one is a way to print C that nothing proved.
#[test]
fn r2dec_raw_render_pipeline_is_not_public_api() {
    let lib = file("crates/r2dec/src/lib.rs");
    let lib = lib.view();
    let dec = production("crates/r2dec/src");
    for forbidden in [
        "pub mod codegen;",
        "pub mod fold;",
        "pub use structure::",
        "pub use fold::FoldingContext",
    ] {
        assert!(
            !lib.contains(forbidden),
            "r2dec must not expose {forbidden}"
        );
    }
    let codegen_exports = lib.lines_with("pub use codegen::");
    assert!(
        codegen_exports
            .iter()
            .all(|line| line == "pub use codegen::CodeGenConfig;"),
        "only the code generator's configuration is public: {codegen_exports:?}"
    );
    for forbidden in [
        "pub struct CodeGenerator",
        "pub struct FoldingContext",
        "pub use context::FoldingContext",
        "pub struct ControlFlowStructurer",
        "pub struct ControlRenderProof",
        "pub enum ControlRenderProofKind",
    ] {
        assert!(
            !dec.view().contains(forbidden),
            "{forbidden}: raw rendering state stays internal"
        );
    }
    // `structure` is a public module path, and must stay an empty one.
    let structure = production("crates/r2dec/src/structure");
    for public in [
        "pub fn ",
        "pub struct ",
        "pub enum ",
        "pub use ",
        "pub type ",
        "pub trait ",
        "pub mod ",
        "pub const ",
    ] {
        let found = structure.view().lines_with(public);
        assert!(
            found.is_empty(),
            "r2dec::structure must expose nothing: {found:?}"
        );
    }
}

/// The repairs a renderer once made to hide a missing fact were deleted when
/// the fact moved upstream. Each stays deleted from the whole crate: a name
/// that comes back in another module is the same repair.
#[test]
fn r2dec_retired_renderer_repairs_stay_deleted() {
    const RAW_NAMES: &str = "rendering reads no raw address-to-name map; names come from facts";
    const FINAL_AST: &str = "the final AST is not rewritten after its proofs are recorded";
    const CARRIERS: &str = "no C local is synthesized for a raw carrier";
    const OWNERS: &str = "a call result's owner is a canonical fact, not a renderer guess";
    const AGGREGATE: &str = "member and array syntax need per-access proof, not proof counters";
    const STANDARD: &str = "generic Standard rendering does not repair headers, calls or returns";
    const LOCAL: &str = "no local fallback stands in for a missing prepared fact";
    const SUMMARY: &str = "a summary route renders no executable C";
    const ARGS: &str =
        "a call argument renders from its certificate, not a name or a callee's policy";
    let dec = production("crates/r2dec/src");
    assert_retired(
        "r2dec",
        dec.view(),
        &[
            ("lookup_function", RAW_NAMES),
            ("lookup_string", RAW_NAMES),
            ("lookup_symbol", RAW_NAMES),
            ("parse_address_from_var_name", RAW_NAMES),
            ("type_inference.set_function_names", RAW_NAMES),
            ("fn normalize_final_stmt_calls", FINAL_AST),
            ("fn normalize_final_stmt_expr", FINAL_AST),
            ("normalize_final_return_expr_candidate", FINAL_AST),
            ("certified_raw_carrier_definition", CARRIERS),
            ("materialize_certified_raw_carrier_locals", CARRIERS),
            ("fn collect_raw_carrier_assignment_names", CARRIERS),
            ("fn collect_raw_carrier_read_names", CARRIERS),
            ("fn rewrite_certified_raw_carrier_", CARRIERS),
            ("fn certified_raw_carrier_type", CARRIERS),
            ("fallback_owned_call_result_register_name_for_alias", OWNERS),
            ("fallback_owned_call_result_return_name_for_alias", OWNERS),
            ("fallback_owned_call_result_return_name_for_source", OWNERS),
            (
                "fallback_owned_call_result_stack_local_name_for_source",
                OWNERS,
            ),
            ("call_result_aliases_map", OWNERS),
            ("direct_call_result_aliases_set", OWNERS),
            ("source_call_allows_return_register_owner", OWNERS),
            ("call_result_candidate_names_have_observable_use", OWNERS),
            ("stable_owned_call_result_name_for_source", OWNERS),
            ("find_ssa_name_for_rendered_alias", OWNERS),
            ("rendered_visible_name_for_ssa_name", OWNERS),
            ("is_return_register_name", OWNERS),
            ("is_register_like_base_name", OWNERS),
            (
                "fallback_owned_call_result_register_name_from_matching_",
                OWNERS,
            ),
            ("derive_stable_owned_call_result_name_for_", OWNERS),
            ("stable_owned_call_result_expr_for_", OWNERS),
            ("should_preserve_owned_call_result_visible_name", OWNERS),
            ("recovered_owned_call_result_definition_rhs", OWNERS),
            ("semantic_stack_owner_name_for_alias", OWNERS),
            ("prepared_result_owner_name_for_source", OWNERS),
            ("source_call_for_visible_owner_name", OWNERS),
            ("materializable_call_result_expr_for_call_expr", OWNERS),
            ("should_materialize_call_result_at_source", OWNERS),
            ("raw_call_exprs_match_for_source_owner_definition", OWNERS),
            ("call_result_exprs_map", OWNERS),
            ("fallback_stack_local", OWNERS),
            ("preferred_stack_alias_name", OWNERS),
            ("fn array_accesses_are_certified", AGGREGATE),
            ("fn field_accesses_are_certified", AGGREGATE),
            ("array_index_certificates", AGGREGATE),
            ("certified_array_indexes", AGGREGATE),
            ("certified_array_field_names", AGGREGATE),
            ("fn proved_member_access_counts", AGGREGATE),
            ("member_access_for_op_any_direction", AGGREGATE),
            ("array_access_for_op_any_direction", AGGREGATE),
            ("fallback_aggregate_field_name", AGGREGATE),
            ("typedef_name_looks_aggregate", AGGREGATE),
            ("fn params_from_authorized_signature", STANDARD),
            ("fn signature_has_complete_render_param_types", STANDARD),
            (
                "fn certified_standard_output_residual_reason_with_effect_proofs",
                STANDARD,
            ),
            ("fn prune_duplicate_tail_call_statements", STANDARD),
            ("fn certified_unique_scalar_stack_return_expr", STANDARD),
            ("fn duplicate_pruning_source_for_call_expr", STANDARD),
            ("fn merge_params_with_external_signature", STANDARD),
            ("fn infer_call_authoritative_arg", STANDARD),
            ("fn infer_stack_call_authoritative_args", STANDARD),
            ("lookup_definition", LOCAL),
            ("best_visible_definition", LOCAL),
            ("definition_for_name", LOCAL),
            ("resolve_stack_var", LOCAL),
            ("stack_var_for_addr_var", LOCAL),
            ("stable_stack_values", LOCAL),
            ("local_store_owner_expr_for_offset", LOCAL),
            ("stack_slot_provenance_for_name", LOCAL),
            ("stack_offset_for_visible_storage_name", LOCAL),
            ("render_memory_access_from_visible_expr", LOCAL),
            ("render_semantic_value_by_name", LOCAL),
            ("render_exact_member_from_raw_subscript", LOCAL),
            ("semantic_deref_candidate_for_name", LOCAL),
            ("local_post_call_source_for_ssa_name", LOCAL),
            ("call_result_source_for_ssa_name", LOCAL),
            ("local_branch_condition_expr", LOCAL),
            ("symbolic_actionable_compiled_condition", LOCAL),
            ("symbolic_actionable_memory_condition_expr", LOCAL),
            ("symbolic_branch_condition_expr", LOCAL),
            ("resolve_predicate_operand", LOCAL),
            ("prepared_predicate_view", LOCAL),
            ("switch_selector_roots_map", LOCAL),
            ("refine_switch_selector_expr", LOCAL),
            ("infer_switch_selector_var", LOCAL),
            ("estimate_switch_case_bias", LOCAL),
            ("switch_case_display_bias", LOCAL),
            ("guarded_dense_zero_based_switch_bias", LOCAL),
            ("filter_switch_case_outliers", LOCAL),
            ("extract_condition_from_block", LOCAL),
            ("get_branch_condition_with_predicate", LOCAL),
            ("resolve_switch_expr_for_block_with_selector", LOCAL),
            ("resolve_switch_expr_from_control_facts", LOCAL),
            ("switch_selector_expr_for_block", LOCAL),
            ("prepared_predicates", LOCAL),
            ("render_stack_slot_for_name", LOCAL),
            ("stack_slot_provenance_for_var", LOCAL),
            ("stack_offsets_for_visible_storage_name", LOCAL),
            ("direct_definition_expr", LOCAL),
            ("certified_source_for_rendered_call_expr", LOCAL),
            ("source_proof_for_call_expr", LOCAL),
            ("source_matches_for_call_expr", LOCAL),
            ("rendered_call_sources_for_expr", LOCAL),
            ("collect_duplicate_pruning_call_sources_for_expr", LOCAL),
            ("prune_duplicate_call_statements_by_source", LOCAL),
            ("choose_more_specific_runtime_type", LOCAL),
            ("semanticize_visible_expr", LOCAL),
            ("prepared_call_args_for_site", LOCAL),
            ("render_authoritative_source_call_arg", LOCAL),
            ("fn render_semantic_worker_summary", SUMMARY),
            ("fn render_vm_semantic_summary", SUMMARY),
            ("fn render_semantic_worker_linearization", SUMMARY),
            ("structure_semantic_worker_islands", SUMMARY),
            ("semantic_worker_structured_body", SUMMARY),
            ("is_imported_call_target", ARGS),
            ("is_modeled_call_target", ARGS),
            ("imported_or_modeled_call_target_for_optional_site", ARGS),
            ("source_var_name", ARGS),
            ("certified_call_args_for_site", ARGS),
            ("call_arg_binding_has_render_authority", ARGS),
            ("callee_name_is_import_like", ARGS),
            ("prepared_constish_target_addr", ARGS),
            ("prepared_call_target_var", ARGS),
            ("prepared_direct_call_target", ARGS),
            ("lookup_callee_identity_for_site", ARGS),
            ("known_function_signatures", ARGS),
        ],
    );
}

/// A role signature is projected from evidence (AGENTS.md, Non-Negotiable 6); the helpers that
/// read one from a callee's name were deleted and stay deleted.
#[test]
fn r2types_retired_name_signature_hints_stay_deleted() {
    const NAMED: &str = "a name is a hint; a role signature comes from evidence";
    let types = production("crates/r2types/src");
    assert_retired(
        "r2types",
        types.view(),
        &[
            ("signature_hint_for_name_candidates", NAMED),
            ("signature_hint_for_role_name", NAMED),
            ("type_projection_for_name_candidates", NAMED),
        ],
    );
}

/// The instruction-level `dec` export has no function, so no facts, so no C:
/// it may not depend on the renderer at all. What it prints instead is held by
/// `dec_c_like_residualizes_without_function_facts` in r2sleigh-cli.
#[test]
fn the_instruction_export_does_not_depend_on_the_renderer() {
    let manifest = file("crates/r2sleigh-cli/Cargo.toml");
    let export = production("crates/r2sleigh-cli/src");
    for forbidden in [
        "r2dec",
        "CodeGenerator",
        "CodeGenConfig",
        "lower_ssa_ops_to_stmts",
        "CStmt",
        "DecompilerInput",
        "DecompilerContext",
        "Decompiler::",
    ] {
        assert!(
            !manifest.view().text().contains(forbidden),
            "the r2sleigh-cli manifest names {forbidden}"
        );
        assert!(
            !export.view().contains(forbidden),
            "r2sleigh-cli source uses {forbidden}"
        );
    }
}

/// The confident-default class (D835) falls only by a port: an `allow` or `expect` of either lint,
/// or of `warnings`, would drop a site from `STANDING`'s count or the warning ratchet unported.
#[test]
fn no_crate_silences_the_confident_default_class() {
    const SILENCED: [&str; 3] = ["wildcard_over_op", "wildcard_over_one_op", "warnings"];
    let mut silenced = Vec::new();
    for krate in workspace_crates() {
        let source = whole(&format!("crates/{krate}"));
        let code = source.view().code();
        for level in ["allow(", "expect("] {
            for (at, _) in code.match_indices(level) {
                let rest = &code[at + level.len()..];
                let list = &rest[..rest.find(')').unwrap_or(rest.len())];
                let named = list
                    .split(',')
                    .map(str::trim)
                    .filter(|name| SILENCED.contains(name));
                silenced.extend(named.map(|name| format!("{krate}: {level}{name})")));
            }
        }
    }
    assert!(
        silenced.is_empty(),
        "port the site, never silence it: {silenced:#?}"
    );
}
