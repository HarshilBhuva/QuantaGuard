use crate::finding::{Confidence, Finding, Language};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Parser};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyFamily {
    Rsa,
    Ec,
    Dh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HelperReturnSummary {
    Family(KeyFamily),
    Parameter(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParameterOperation {
    Encrypt,
    Sign,
    Derive,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ParameterUse {
    parameter_index: usize,
    operation: ParameterOperation,
}

struct FunctionSummaries {
    return_families: HashMap<String, HelperReturnSummary>,
    parameter_uses: HashMap<String, Vec<ParameterUse>>,
    out_parameters: HashMap<String, Vec<OutParameterUse>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OutParameterUse {
    parameter_index: usize,
    family: KeyFamily,
}

#[derive(Clone, Copy)]
struct ContextBinding {
    offset: usize,
    family: Option<KeyFamily>,
}

#[derive(Clone)]
struct FunctionPointerBinding {
    offset: usize,
    target: Option<String>,
}

#[derive(Clone)]
struct CContext {
    rsa: bool,
    ecdh: bool,
    ecdsa: bool,
    evp_contexts: HashMap<String, Vec<ContextBinding>>,
    function_pointers: HashMap<String, Vec<FunctionPointerBinding>>,
}

impl CContext {
    fn from_source(file: &str, source: &str) -> Self {
        let normalized = compact(source).to_ascii_lowercase();
        let path = file.to_ascii_lowercase();
        Self {
            rsa: path.contains("rsa")
                || normalized.contains("evp_pkey_rsa")
                || normalized.contains("rsa_generate")
                || normalized.contains("rsa_public_encrypt"),
            ecdh: path.contains("ecdh")
                || normalized.contains("ecdh_compute_key")
                || (normalized.contains("evp_pkey_derive")
                    && (normalized.contains("evp_pkey_ec")
                        || normalized.contains("\"ec\"")
                        || normalized.contains("ecdh"))),
            ecdsa: normalized.contains("ecdsa_sign")
                || normalized.contains("ecdsa_verify")
                || normalized.contains("ecdsa_do_sign")
                || normalized.contains("ecdsa_do_verify")
                || (normalized.contains("evp_pkey_ec")
                    && (normalized.contains("evpdigestsign")
                        || normalized.contains("evpdigestverify")
                        || normalized.contains("evp_pkey_sign")
                        || normalized.contains("evp_pkey_verify"))),
            evp_contexts: HashMap::new(),
            function_pointers: HashMap::new(),
        }
    }
}

struct ContextResolver<'a> {
    source: &'a str,
    contexts: &'a HashMap<String, Vec<ContextBinding>>,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
    function_summaries: &'a HashMap<String, HelperReturnSummary>,
}

impl ContextResolver<'_> {
    fn family_for_value(&self, value: Node<'_>, byte_offset: usize) -> Option<KeyFamily> {
        match value.kind() {
            "identifier" => {
                let name = node_text(value, self.source).trim().to_ascii_lowercase();
                context_family_at(self.contexts, &name, byte_offset).or_else(|| {
                    match self.function_summaries.get(&name).copied()? {
                        HelperReturnSummary::Family(family) => Some(family),
                        HelperReturnSummary::Parameter(_) => None,
                    }
                })
            }
            "call_expression" => {
                if let Some(family) = family_from_initializer(
                    &compact(node_text(value, self.source)).to_ascii_lowercase(),
                    self.rsa_context,
                    self.ecdh_context,
                    self.ecdsa_context,
                ) {
                    return Some(family);
                }
                let function = value.child_by_field_name("function")?;
                let helper = compact(node_text(function, self.source)).to_ascii_lowercase();
                let summary = self.function_summaries.get(&helper).copied()?;
                self.resolve_helper_summary(summary, value, byte_offset)
            }
            _ => family_from_initializer(
                &compact(node_text(value, self.source)).to_ascii_lowercase(),
                self.rsa_context,
                self.ecdh_context,
                self.ecdsa_context,
            ),
        }
    }

    fn resolve_helper_summary(
        &self,
        summary: HelperReturnSummary,
        call: Node<'_>,
        byte_offset: usize,
    ) -> Option<KeyFamily> {
        match summary {
            HelperReturnSummary::Family(family) => Some(family),
            HelperReturnSummary::Parameter(index) => {
                let arguments = call.child_by_field_name("arguments")?;
                let argument = arguments.named_child(index)?;
                let expression = compact(node_text(argument, self.source)).to_ascii_lowercase();
                family_from_argument(&expression).or_else(|| {
                    if argument.kind() == "identifier" {
                        context_family_at(self.contexts, &expression, byte_offset)
                    } else {
                        None
                    }
                })
            }
        }
    }
}

fn insert_context_binding(
    contexts: &mut HashMap<String, Vec<ContextBinding>>,
    variable: String,
    offset: usize,
    family: Option<KeyFamily>,
) {
    contexts
        .entry(variable)
        .or_default()
        .push(ContextBinding { offset, family });
}

fn has_context_binding_at(
    contexts: &HashMap<String, Vec<ContextBinding>>,
    variable: &str,
    byte_offset: usize,
) -> bool {
    contexts
        .get(variable)
        .is_some_and(|bindings| bindings.iter().any(|binding| binding.offset <= byte_offset))
}

fn context_family_at(
    contexts: &HashMap<String, Vec<ContextBinding>>,
    variable: &str,
    byte_offset: usize,
) -> Option<KeyFamily> {
    contexts
        .get(variable)?
        .iter()
        .filter(|binding| binding.offset <= byte_offset)
        .max_by_key(|binding| binding.offset)?
        .family
}

pub fn scan_file(file: &str, source: &str) -> anyhow::Result<Vec<Finding>> {
    scan_file_with_project_summaries(
        file,
        source,
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
    )
}

/// Scan a set of C translation units with summaries from uniquely classified
/// helper definitions. Conflicting helper names are excluded rather than guessed.
pub(crate) fn scan_files(files: &[(String, String)]) -> anyhow::Result<Vec<Vec<Finding>>> {
    let mut project_summaries: HashMap<String, Option<HelperReturnSummary>> = HashMap::new();

    loop {
        let known_summaries = project_summaries
            .iter()
            .filter_map(|(name, summary)| summary.map(|summary| (name.clone(), summary)))
            .collect::<HashMap<_, _>>();
        let mut changed = false;

        for (_, source) in files {
            let tree = parse_c(source)?;
            for (name, family) in
                collect_function_summaries(tree.root_node(), source, &known_summaries)
            {
                match project_summaries.get(&name).copied() {
                    Some(Some(existing)) if existing != family => {
                        project_summaries.insert(name, None);
                        changed = true;
                    }
                    Some(Some(_)) | Some(None) => {}
                    None => {
                        project_summaries.insert(name, Some(family));
                        changed = true;
                    }
                }
            }
        }

        if !changed {
            break;
        }
    }

    let project_summaries = project_summaries
        .into_iter()
        .filter_map(|(name, family)| family.map(|family| (name, family)))
        .collect::<HashMap<_, _>>();
    let mut project_parameter_summaries: HashMap<String, Option<Vec<ParameterUse>>> =
        HashMap::new();

    for (_, source) in files {
        let tree = parse_c(source)?;
        for (name, uses) in collect_parameter_summaries(tree.root_node(), source) {
            match project_parameter_summaries.get(&name) {
                Some(Some(existing)) if *existing != uses => {
                    project_parameter_summaries.insert(name, None);
                }
                Some(Some(_)) | Some(None) => {}
                None => {
                    project_parameter_summaries.insert(name, Some(uses));
                }
            }
        }
    }

    let project_parameter_summaries = project_parameter_summaries
        .into_iter()
        .filter_map(|(name, uses)| uses.map(|uses| (name, uses)))
        .collect::<HashMap<_, _>>();
    let mut project_out_parameter_summaries: HashMap<String, Option<Vec<OutParameterUse>>> =
        HashMap::new();

    for (file, source) in files {
        let tree = parse_c(source)?;
        for (name, uses) in collect_out_parameter_summaries(
            tree.root_node(),
            source,
            &project_summaries,
            file,
        ) {
            match project_out_parameter_summaries.get(&name) {
                Some(Some(existing)) if *existing != uses => {
                    project_out_parameter_summaries.insert(name, None);
                }
                Some(Some(_)) | Some(None) => {}
                None => {
                    project_out_parameter_summaries.insert(name, Some(uses));
                }
            }
        }
    }

    let project_out_parameter_summaries = project_out_parameter_summaries
        .into_iter()
        .filter_map(|(name, uses)| uses.map(|uses| (name, uses)))
        .collect::<HashMap<_, _>>();

    files
        .iter()
        .map(|(file, source)| {
            scan_file_with_project_summaries(
                file,
                source,
                &project_summaries,
                &project_parameter_summaries,
                &project_out_parameter_summaries,
            )
        })
        .collect()
}

fn parse_c(source: &str) -> anyhow::Result<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_c::language())
        .map_err(|error| anyhow::anyhow!("failed to load C grammar: {error}"))?;

    parser
        .parse(source, None)
        .ok_or_else(|| anyhow::anyhow!("tree-sitter did not return a C syntax tree"))
}

fn scan_file_with_project_summaries(
    file: &str,
    source: &str,
    project_summaries: &HashMap<String, HelperReturnSummary>,
    project_parameter_summaries: &HashMap<String, Vec<ParameterUse>>,
    project_out_parameter_summaries: &HashMap<String, Vec<OutParameterUse>>,
) -> anyhow::Result<Vec<Finding>> {
    let tree = parse_c(source)?;
    let context = CContext::from_source(file, source);
    let mut return_summaries = project_summaries.clone();
    // Resolve same-file helper chains, with local definitions taking precedence.
    loop {
        let local_summaries =
            collect_function_summaries(tree.root_node(), source, &return_summaries);
        let mut changed = false;
        for (name, family) in local_summaries {
            if return_summaries.get(&name).copied() != Some(family) {
                return_summaries.insert(name, family);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut parameter_summaries = project_parameter_summaries.clone();
    parameter_summaries.extend(collect_parameter_summaries(tree.root_node(), source));
    let mut out_parameter_summaries = project_out_parameter_summaries.clone();
    out_parameter_summaries.extend(collect_out_parameter_summaries(
        tree.root_node(),
        source,
        &return_summaries,
        file,
    ));
    let function_summaries = FunctionSummaries {
        return_families: return_summaries,
        parameter_uses: parameter_summaries,
        out_parameters: out_parameter_summaries,
    };
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    visit_node(
        tree.root_node(),
        file,
        source,
        &context,
        &function_summaries,
        &mut findings,
        &mut seen,
    );

    Ok(findings)
}

fn visit_node(
    node: Node<'_>,
    file: &str,
    source: &str,
    context: &CContext,
    function_summaries: &FunctionSummaries,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let mut local_context = if node.kind() == "function_definition" {
        CContext::from_source(file, node_text(node, source))
    } else {
        context.clone()
    };

    if node.kind() == "function_definition" {
        let rsa_context = local_context.rsa;
        let ecdh_context = local_context.ecdh;
        let ecdsa_context = local_context.ecdsa;
        collect_evp_contexts(
            node,
            source,
            &mut local_context.evp_contexts,
            rsa_context,
            ecdh_context,
            ecdsa_context,
            function_summaries,
        );
        collect_function_pointers(node, source, &mut local_context.function_pointers);
    }

    if node.kind() == "call_expression" {
        if let Some(function) = node.child_by_field_name("function") {
            let original_function_name = compact(node_text(function, source)).to_ascii_lowercase();
            let function_name = if function.kind() == "identifier" {
                function_pointer_target_at(
                    &local_context.function_pointers,
                    &original_function_name,
                    node.start_byte(),
                )
                .unwrap_or(original_function_name)
            } else {
                original_function_name
            };
            let call_text = node_text(node, source).trim();
            let normalized_call = compact(call_text).to_ascii_lowercase();
            let first_argument = node
                .child_by_field_name("arguments")
                .and_then(|arguments| arguments.named_child(0))
                .map(|argument| compact(node_text(argument, source)).to_ascii_lowercase())
                .unwrap_or_default();

            if let Some((primitive, confidence)) = classify_call(
                &function_name,
                &normalized_call,
                &first_argument,
                &local_context,
                node.start_byte(),
            ) {
                push_finding(file, node, call_text, primitive, confidence, findings, seen);
            }

            if let Some(uses) = function_summaries.parameter_uses.get(&function_name) {
                if let Some(arguments) = node.child_by_field_name("arguments") {
                    for parameter_use in uses {
                        let family = arguments
                            .named_child(parameter_use.parameter_index)
                            .and_then(|argument| {
                                context_family_for_argument(
                                    argument,
                                    source,
                                    &local_context,
                                    &function_summaries.return_families,
                                    node.start_byte(),
                                )
                            });
                        if let Some(primitive) =
                            classify_parameter_operation(parameter_use.operation, family)
                        {
                            push_finding(
                                file,
                                node,
                                call_text,
                                primitive,
                                Confidence::Medium,
                                findings,
                                seen,
                            );
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            visit_node(
                child,
                file,
                source,
                &local_context,
                function_summaries,
                findings,
                seen,
            );
        }
    }
}

fn push_finding(
    file: &str,
    node: Node<'_>,
    snippet: &str,
    primitive: &'static str,
    confidence: Confidence,
    findings: &mut Vec<Finding>,
    seen: &mut HashSet<(usize, String)>,
) {
    let line = node.start_position().row + 1;
    let key = (line, primitive.to_string());
    if seen.insert(key) {
        findings.push(Finding {
            file: file.to_string(),
            line,
            language: Language::C,
            primitive: primitive.to_string(),
            snippet: snippet.to_string(),
            confidence,
            detector: "c-openssl".to_string(),
        });
    }
}

fn context_family_for_argument(
    argument: Node<'_>,
    source: &str,
    context: &CContext,
    function_summaries: &HashMap<String, HelperReturnSummary>,
    byte_offset: usize,
) -> Option<KeyFamily> {
    ContextResolver {
        source,
        contexts: &context.evp_contexts,
        rsa_context: context.rsa,
        ecdh_context: context.ecdh,
        ecdsa_context: context.ecdsa,
        function_summaries,
    }
    .family_for_value(argument, byte_offset)
}

fn classify_parameter_operation(
    operation: ParameterOperation,
    family: Option<KeyFamily>,
) -> Option<&'static str> {
    match (operation, family) {
        (ParameterOperation::Encrypt, Some(KeyFamily::Rsa)) => Some("RSA"),
        (ParameterOperation::Sign, Some(KeyFamily::Rsa)) => Some("RSA-SIGN"),
        (ParameterOperation::Sign, Some(KeyFamily::Ec)) => Some("ECDSA"),
        (ParameterOperation::Derive, Some(KeyFamily::Ec)) => Some("ECDH"),
        _ => None,
    }
}

fn collect_out_parameter_summaries(
    root: Node<'_>,
    source: &str,
    return_summaries: &HashMap<String, HelperReturnSummary>,
    file: &str,
) -> HashMap<String, Vec<OutParameterUse>> {
    let mut summaries = HashMap::new();
    collect_out_parameter_summaries_recursive(
        root,
        source,
        return_summaries,
        file,
        &mut summaries,
    );
    summaries
}

fn collect_out_parameter_summaries_recursive(
    node: Node<'_>,
    source: &str,
    return_summaries: &HashMap<String, HelperReturnSummary>,
    file: &str,
    summaries: &mut HashMap<String, Option<Vec<OutParameterUse>>>,
) {
    if node.kind() == "function_definition" {
        if let (Some(declarator), Some(body)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("body"),
        ) {
            if let Some(function_declarator) = find_node_kind(declarator, "function_declarator") {
                if let Some(name_node) = function_declarator.child_by_field_name("declarator") {
                    if let Some(name) = find_identifier(name_node, source) {
                        if let Some(parameters) =
                            find_node_kind(function_declarator, "parameter_list")
                        {
                            let context = CContext::from_source(file, node_text(node, source));
                            let mut parameter_families: HashMap<usize, Option<KeyFamily>> =
                                HashMap::new();
                            let mut parameter_index = 0;
                            for index in 0..parameters.named_child_count() {
                                if let Some(parameter) = parameters.named_child(index) {
                                    if parameter.kind() == "parameter_declaration" {
                                        let parameter_type =
                                            compact(node_text(parameter, source)).to_ascii_lowercase();
                                        if parameter_type.contains("evp_pkey_ctx")
                                            && parameter_type.contains("**")
                                        {
                                            if let Some(parameter_declarator) =
                                                parameter.child_by_field_name("declarator")
                                            {
                                                if let Some(parameter_name) =
                                                    find_identifier(parameter_declarator, source)
                                                {
                                                    collect_out_parameter_writes(
                                                        body,
                                                        source,
                                                        &parameter_name,
                                                        parameter_index,
                                                        &context,
                                                        return_summaries,
                                                        false,
                                                        &mut parameter_families,
                                                    );
                                                }
                                            }
                                        }
                                        parameter_index += 1;
                                    }
                                }
                            }

                            let uses = parameter_families
                                .into_iter()
                                .filter_map(|(parameter_index, family)| {
                                    family.map(|family| OutParameterUse {
                                        parameter_index,
                                        family,
                                    })
                                })
                                .collect::<Vec<_>>();
                            if !uses.is_empty() {
                                match summaries.get(&name) {
                                    Some(Some(existing)) if *existing != uses => {
                                        summaries.insert(name, None);
                                    }
                                    Some(Some(_)) | Some(None) => {}
                                    None => {
                                        summaries.insert(name, Some(uses));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_out_parameter_summaries_recursive(
                child,
                source,
                return_summaries,
                file,
                summaries,
            );
        }
    }
}

fn collect_out_parameter_writes(
    node: Node<'_>,
    source: &str,
    parameter_name: &str,
    parameter_index: usize,
    context: &CContext,
    return_summaries: &HashMap<String, HelperReturnSummary>,
    conditional: bool,
    parameter_families: &mut HashMap<usize, Option<KeyFamily>>,
) {
    let conditional = conditional
        || matches!(
            node.kind(),
            "if_statement"
                | "switch_statement"
                | "for_statement"
                | "while_statement"
                | "do_statement"
                | "conditional_expression"
        );

    if node.kind() == "assignment_expression" {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if compact(node_text(left, source)).to_ascii_lowercase()
                == format!("*{parameter_name}")
            {
                let family = if conditional {
                    None
                } else {
                    out_parameter_value_family(right, source, context, return_summaries)
                };
                match parameter_families.get(&parameter_index).copied() {
                    Some(existing) if existing != family => {
                        parameter_families.insert(parameter_index, None);
                    }
                    Some(_) => {}
                    None => {
                        parameter_families.insert(parameter_index, family);
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_out_parameter_writes(
                child,
                source,
                parameter_name,
                parameter_index,
                context,
                return_summaries,
                conditional,
                parameter_families,
            );
        }
    }
}

fn out_parameter_value_family(
    value: Node<'_>,
    source: &str,
    context: &CContext,
    return_summaries: &HashMap<String, HelperReturnSummary>,
) -> Option<KeyFamily> {
    let expression = compact(node_text(value, source)).to_ascii_lowercase();
    family_from_initializer(&expression, context.rsa, context.ecdh, context.ecdsa).or_else(|| {
        let function = value.child_by_field_name("function")?;
        let helper = compact(node_text(function, source)).to_ascii_lowercase();
        match return_summaries.get(&helper).copied()? {
            HelperReturnSummary::Family(family) => Some(family),
            HelperReturnSummary::Parameter(index) => {
                let arguments = value.child_by_field_name("arguments")?;
                let argument = arguments.named_child(index)?;
                family_from_argument(&compact(node_text(argument, source)).to_ascii_lowercase())
            }
        }
    })
}

fn collect_parameter_summaries(root: Node<'_>, source: &str) -> HashMap<String, Vec<ParameterUse>> {
    let mut summaries = HashMap::new();
    collect_parameter_summaries_recursive(root, source, &mut summaries);
    summaries
}

fn collect_parameter_summaries_recursive(
    node: Node<'_>,
    source: &str,
    summaries: &mut HashMap<String, Vec<ParameterUse>>,
) {
    if node.kind() == "function_definition" {
        if let (Some(declarator), Some(body)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("body"),
        ) {
            if let Some(function_declarator) = find_node_kind(declarator, "function_declarator") {
                if let Some(name_node) = function_declarator.child_by_field_name("declarator") {
                    if let Some(name) = find_identifier(name_node, source) {
                        if let Some(parameters) =
                            find_node_kind(function_declarator, "parameter_list")
                        {
                            let mut uses = Vec::new();
                            let mut parameter_index = 0;
                            for index in 0..parameters.named_child_count() {
                                if let Some(parameter) = parameters.named_child(index) {
                                    if parameter.kind() == "parameter_declaration" {
                                        let parameter_type =
                                            node_text(parameter, source).to_ascii_lowercase();
                                        if parameter_type.contains("evp_pkey_ctx") {
                                            if let Some(parameter_declarator) =
                                                parameter.child_by_field_name("declarator")
                                            {
                                                if let Some(parameter_name) =
                                                    find_identifier(parameter_declarator, source)
                                                {
                                                    collect_parameter_operations(
                                                        body,
                                                        source,
                                                        &parameter_name,
                                                        parameter_index,
                                                        &mut uses,
                                                    );
                                                }
                                            }
                                        }
                                        parameter_index += 1;
                                    }
                                }
                            }
                            uses.sort_by_key(|item| item.parameter_index);
                            uses.dedup();
                            if !uses.is_empty() {
                                summaries.insert(name, uses);
                            }
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_parameter_summaries_recursive(child, source, summaries);
        }
    }
}

fn collect_parameter_operations(
    node: Node<'_>,
    source: &str,
    parameter_name: &str,
    parameter_index: usize,
    uses: &mut Vec<ParameterUse>,
) {
    let mut aliases = HashSet::from([parameter_name.to_string()]);
    let mut context_variables = aliases.clone();
    collect_parameter_operations_recursive(
        node,
        source,
        parameter_index,
        &mut aliases,
        &mut context_variables,
        uses,
    );
}

fn collect_parameter_operations_recursive(
    node: Node<'_>,
    source: &str,
    parameter_index: usize,
    aliases: &mut HashSet<String>,
    context_variables: &mut HashSet<String>,
    uses: &mut Vec<ParameterUse>,
) {
    if node.kind() == "if_statement" {
        if let Some(condition) = node.child_by_field_name("condition") {
            collect_parameter_operations_recursive(
                condition,
                source,
                parameter_index,
                aliases,
                context_variables,
                uses,
            );
        }

        let base_aliases = aliases.clone();
        let base_context_variables = context_variables.clone();
        let mut branch_aliases = Vec::new();
        let mut branch_contexts = Vec::new();

        if let Some(consequence) = node.child_by_field_name("consequence") {
            let mut consequent_aliases = base_aliases.clone();
            let mut consequent_contexts = base_context_variables.clone();
            collect_parameter_operations_recursive(
                consequence,
                source,
                parameter_index,
                &mut consequent_aliases,
                &mut consequent_contexts,
                uses,
            );
            branch_aliases.push(consequent_aliases);
            branch_contexts.push(consequent_contexts);
        }

        if let Some(alternative) = node.child_by_field_name("alternative") {
            let mut alternative_aliases = base_aliases.clone();
            let mut alternative_contexts = base_context_variables.clone();
            collect_parameter_operations_recursive(
                alternative,
                source,
                parameter_index,
                &mut alternative_aliases,
                &mut alternative_contexts,
                uses,
            );
            branch_aliases.push(alternative_aliases);
            branch_contexts.push(alternative_contexts);
        } else {
            branch_aliases.push(base_aliases);
            branch_contexts.push(base_context_variables);
        }

        if !branch_aliases.is_empty() {
            *aliases = intersect_states(&branch_aliases);
            *context_variables = intersect_states(&branch_contexts);
        }
        return;
    }

    if matches!(
        node.kind(),
        "while_statement" | "for_statement" | "do_statement"
    ) {
        let base_aliases = aliases.clone();
        let base_context_variables = context_variables.clone();
        let body = node.child_by_field_name("body");

        for index in 0..node.child_count() {
            if let Some(child) = node.child(index) {
                let is_not_body = match body {
                    Some(body) => body.id() != child.id(),
                    None => true,
                };
                if is_not_body {
                    let mut condition_aliases = base_aliases.clone();
                    let mut condition_contexts = base_context_variables.clone();
                    collect_parameter_operations_recursive(
                        child,
                        source,
                        parameter_index,
                        &mut condition_aliases,
                        &mut condition_contexts,
                        uses,
                    );
                }
            }
        }

        let mut body_aliases = base_aliases.clone();
        let mut body_contexts = base_context_variables.clone();
        if let Some(body) = body {
            collect_parameter_operations_recursive(
                body,
                source,
                parameter_index,
                &mut body_aliases,
                &mut body_contexts,
                uses,
            );
        }
        *aliases = intersect_states(&[base_aliases, body_aliases]);
        *context_variables = intersect_states(&[base_context_variables, body_contexts]);
        return;
    }

    if node.kind() == "switch_statement" {
        let base_aliases = aliases.clone();
        let base_context_variables = context_variables.clone();
        let body = node.child_by_field_name("body");
        let mut branch_aliases = Vec::new();
        let mut branch_contexts = Vec::new();
        let mut has_default = false;

        if let Some(body) = body {
            for index in 0..body.named_child_count() {
                if let Some(case_node) = body.named_child(index) {
                    if case_node.kind() == "case_statement" {
                        has_default |= node_text(case_node, source)
                            .trim_start()
                            .starts_with("default");
                        let mut case_aliases = base_aliases.clone();
                        let mut case_contexts = base_context_variables.clone();
                        collect_parameter_operations_recursive(
                            case_node,
                            source,
                            parameter_index,
                            &mut case_aliases,
                            &mut case_contexts,
                            uses,
                        );
                        branch_aliases.push(case_aliases);
                        branch_contexts.push(case_contexts);
                    }
                }
            }

            if branch_aliases.is_empty() {
                let mut scan_aliases = base_aliases.clone();
                let mut scan_contexts = base_context_variables.clone();
                collect_parameter_operations_recursive(
                    body,
                    source,
                    parameter_index,
                    &mut scan_aliases,
                    &mut scan_contexts,
                    uses,
                );
            }
        }

        if !has_default {
            branch_aliases.push(base_aliases);
            branch_contexts.push(base_context_variables);
        }
        if !branch_aliases.is_empty() {
            *aliases = intersect_states(&branch_aliases);
            *context_variables = intersect_states(&branch_contexts);
        }
        return;
    }
    if node.kind() == "declaration"
        && node_text(node, source)
            .to_ascii_lowercase()
            .contains("evp_pkey_ctx")
    {
        for index in 0..node.named_child_count() {
            if let Some(child) = node.named_child(index) {
                if child.kind().contains("declarator") {
                    if let Some(variable) = find_identifier(child, source) {
                        context_variables.insert(variable);
                    }
                }
            }
        }
    }

    if node.kind() == "call_expression" {
        if let (Some(function), Some(arguments)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let helper = compact(node_text(function, source)).to_ascii_lowercase();
            if let Some(uses) = function_summaries.out_parameters.get(&helper) {
                for out_use in uses {
                    if let Some(argument) = arguments.named_child(out_use.parameter_index) {
                        let expression =
                            compact(node_text(argument, source)).to_ascii_lowercase();
                        if let Some(variable) = expression.strip_prefix('&') {
                            if !variable.is_empty()
                                && variable
                                    .chars()
                                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
                            {
                                insert_context_binding(
                                    contexts,
                                    variable.to_string(),
                                    node.end_byte(),
                                    Some(out_use.family),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    if node.kind() == "init_declarator" {
        if let (Some(declarator), Some(value)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ) {
            if let Some(variable) = find_identifier(declarator, source) {
                let declaration = node
                    .parent()
                    .map(|parent| node_text(parent, source))
                    .unwrap_or_else(|| node_text(node, source))
                    .to_ascii_lowercase();
                if declaration.contains("evp_pkey_ctx") {
                    context_variables.insert(variable.clone());
                    let aliases_parameter = is_alias_expression(value, source, aliases);
                    if aliases_parameter {
                        aliases.insert(variable);
                    } else {
                        aliases.remove(&variable);
                    }
                }
            }
        }
    }

    if node.kind() == "assignment_expression" {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if left.kind() == "identifier" {
                if let Some(variable) = find_identifier(left, source) {
                    if context_variables.contains(&variable) {
                        let aliases_parameter = is_alias_expression(right, source, aliases);
                        if aliases_parameter {
                            aliases.insert(variable);
                        } else {
                            aliases.remove(&variable);
                        }
                    }
                }
            }
        }
    }

    if node.kind() == "call_expression" {
        if let (Some(function), Some(arguments)) = (
            node.child_by_field_name("function"),
            node.child_by_field_name("arguments"),
        ) {
            let function_name = compact(node_text(function, source)).to_ascii_lowercase();
            let first_argument = arguments
                .named_child(0)
                .map(|argument| compact(node_text(argument, source)).to_ascii_lowercase())
                .unwrap_or_default();
            if aliases.contains(&first_argument) {
                if let Some(operation) = parameter_operation_for_call(&function_name) {
                    let use_summary = ParameterUse {
                        parameter_index,
                        operation,
                    };
                    if !uses.contains(&use_summary) {
                        uses.push(use_summary);
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_parameter_operations_recursive(
                child,
                source,
                parameter_index,
                aliases,
                context_variables,
                uses,
            );
        }
    }
}

fn is_alias_expression(expression: Node<'_>, source: &str, aliases: &HashSet<String>) -> bool {
    match expression.kind() {
        "identifier" => {
            aliases.contains(&node_text(expression, source).trim().to_ascii_lowercase())
        }
        "parenthesized_expression" => expression
            .named_child(0)
            .is_some_and(|child| is_alias_expression(child, source, aliases)),
        "conditional_expression" => {
            let consequence = expression.child_by_field_name("consequence");
            let alternative = expression.child_by_field_name("alternative");
            matches!((consequence, alternative), (Some(left), Some(right))
                if is_alias_expression(left, source, aliases)
                    && is_alias_expression(right, source, aliases))
        }
        _ => false,
    }
}

fn intersect_states(states: &[HashSet<String>]) -> HashSet<String> {
    let Some(first) = states.first() else {
        return HashSet::new();
    };
    first
        .iter()
        .filter(|value| states.iter().all(|state| state.contains(*value)))
        .cloned()
        .collect()
}

fn parameter_operation_for_call(function: &str) -> Option<ParameterOperation> {
    if matches!(
        function,
        "evp_pkey_encrypt_init"
            | "evp_pkey_encrypt_init_ex"
            | "evp_pkey_encrypt"
            | "evp_pkey_decrypt_init"
            | "evp_pkey_decrypt_init_ex"
            | "evp_pkey_decrypt"
            | "evp_pkey_keygen_init"
            | "evp_pkey_generate"
    ) {
        return Some(ParameterOperation::Encrypt);
    }

    if matches!(
        function,
        "evp_pkey_sign_init"
            | "evp_pkey_sign"
            | "evp_pkey_verify_init"
            | "evp_pkey_verify"
            | "evp_digestsigninit"
            | "evp_digestverifyinit"
    ) {
        return Some(ParameterOperation::Sign);
    }

    if matches!(
        function,
        "evp_pkey_derive_init" | "evp_pkey_derive_set_peer" | "evp_pkey_derive"
    ) {
        return Some(ParameterOperation::Derive);
    }

    None
}

fn changed_context_variables(
    base: &HashMap<String, Vec<ContextBinding>>,
    branch: &HashMap<String, Vec<ContextBinding>>,
    start: usize,
    end: usize,
) -> HashSet<String> {
    branch
        .iter()
        .filter_map(|(variable, bindings)| {
            let base_len = base.get(variable).map_or(0, Vec::len);
            bindings
                .iter()
                .skip(base_len)
                .any(|binding| binding.offset >= start && binding.offset <= end)
                .then(|| variable.clone())
        })
        .collect()
}

fn append_context_events(
    destination: &mut HashMap<String, Vec<ContextBinding>>,
    source: &HashMap<String, Vec<ContextBinding>>,
    start: usize,
    end: usize,
) {
    for (variable, bindings) in source {
        for binding in bindings
            .iter()
            .filter(|binding| binding.offset >= start && binding.offset <= end)
        {
            insert_context_binding(
                destination,
                variable.clone(),
                binding.offset,
                binding.family,
            );
        }
    }
}

fn collect_function_pointers(
    node: Node<'_>,
    source: &str,
    bindings: &mut HashMap<String, Vec<FunctionPointerBinding>>,
) {
    if node.kind() == "init_declarator" {
        if let (Some(declarator), Some(value)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ) {
            if find_node_kind(declarator, "function_declarator").is_some() {
                if let Some(variable) = find_identifier(declarator, source) {
                    let target = function_pointer_value(value, source, bindings, node.start_byte());
                    insert_function_pointer_binding(bindings, variable, node.end_byte(), target);
                }
            }
        }
    }

    if node.kind() == "assignment_expression" {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if left.kind() == "identifier" {
                if let Some(variable) = find_identifier(left, source) {
                    if bindings.contains_key(&variable) {
                        let target =
                            function_pointer_value(right, source, bindings, node.start_byte());
                        insert_function_pointer_binding(
                            bindings,
                            variable,
                            node.end_byte(),
                            target,
                        );
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_function_pointers(child, source, bindings);
        }
    }
}

fn function_pointer_value(
    value: Node<'_>,
    source: &str,
    bindings: &HashMap<String, Vec<FunctionPointerBinding>>,
    byte_offset: usize,
) -> Option<String> {
    if value.kind() != "identifier" {
        return None;
    }

    let name = node_text(value, source).trim().to_ascii_lowercase();
    function_pointer_target_at(bindings, &name, byte_offset).or(Some(name))
}

fn insert_function_pointer_binding(
    bindings: &mut HashMap<String, Vec<FunctionPointerBinding>>,
    variable: String,
    offset: usize,
    target: Option<String>,
) {
    bindings
        .entry(variable)
        .or_default()
        .push(FunctionPointerBinding { offset, target });
}

fn function_pointer_target_at(
    bindings: &HashMap<String, Vec<FunctionPointerBinding>>,
    variable: &str,
    byte_offset: usize,
) -> Option<String> {
    bindings
        .get(variable)?
        .iter()
        .filter(|binding| binding.offset <= byte_offset)
        .max_by_key(|binding| binding.offset)?
        .target
        .clone()
}

fn collect_evp_contexts(
    node: Node<'_>,
    source: &str,
    contexts: &mut HashMap<String, Vec<ContextBinding>>,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
    function_summaries: &FunctionSummaries,
) {
    if node.kind() == "if_statement" {
        if let Some(condition) = node.child_by_field_name("condition") {
            collect_evp_contexts(
                condition,
                source,
                contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
        }

        let base_contexts = contexts.clone();
        let consequence = node.child_by_field_name("consequence");
        let alternative = node.child_by_field_name("alternative");
        let mut then_contexts = base_contexts.clone();
        if let Some(consequence) = consequence {
            collect_evp_contexts(
                consequence,
                source,
                &mut then_contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
        }

        let then_start = consequence
            .map(|branch| branch.start_byte())
            .unwrap_or(node.start_byte());
        let then_end = consequence
            .map(|branch| branch.end_byte())
            .unwrap_or(node.start_byte());
        let then_changed =
            changed_context_variables(&base_contexts, &then_contexts, then_start, then_end);
        append_context_events(contexts, &then_contexts, then_start, then_end);

        let mut changed = then_changed.clone();
        let mut else_contexts = base_contexts.clone();
        if let Some(alternative) = alternative {
            let alternative_start = alternative.start_byte();
            for variable in &then_changed {
                insert_context_binding(contexts, variable.clone(), alternative_start, None);
            }
            collect_evp_contexts(
                alternative,
                source,
                &mut else_contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
            let else_changed = changed_context_variables(
                &base_contexts,
                &else_contexts,
                alternative_start,
                alternative.end_byte(),
            );
            changed.extend(else_changed);
            append_context_events(
                contexts,
                &else_contexts,
                alternative_start,
                alternative.end_byte(),
            );
        }

        for variable in changed {
            let then_family = consequence
                .map(|branch| context_family_at(&then_contexts, &variable, branch.end_byte()))
                .unwrap_or_else(|| context_family_at(&base_contexts, &variable, node.start_byte()));
            let else_family = alternative
                .map(|branch| context_family_at(&else_contexts, &variable, branch.end_byte()))
                .unwrap_or_else(|| context_family_at(&base_contexts, &variable, node.start_byte()));
            let merged = (then_family == else_family)
                .then_some(then_family)
                .flatten();
            insert_context_binding(contexts, variable, node.end_byte(), merged);
        }
        return;
    }

    if matches!(
        node.kind(),
        "for_statement" | "while_statement" | "do_statement"
    ) {
        let base_contexts = contexts.clone();
        let mut loop_contexts = base_contexts.clone();
        for index in 0..node.child_count() {
            if let Some(child) = node.child(index) {
                collect_evp_contexts(
                    child,
                    source,
                    &mut loop_contexts,
                    rsa_context,
                    ecdh_context,
                    ecdsa_context,
                    function_summaries,
                );
            }
        }

        let changed = changed_context_variables(
            &base_contexts,
            &loop_contexts,
            node.start_byte(),
            node.end_byte(),
        );
        append_context_events(contexts, &loop_contexts, node.start_byte(), node.end_byte());
        // A loop may execute zero or multiple times. Do not carry a body-only
        // assignment beyond the loop unless a later analysis proves it stable.
        for variable in changed {
            insert_context_binding(contexts, variable, node.end_byte(), None);
        }
        return;
    }

    if node.kind() == "init_declarator" {
        if let (Some(declarator), Some(value)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("value"),
        ) {
            if let Some(variable) = find_identifier(declarator, source) {
                let family = ContextResolver {
                    source,
                    contexts,
                    rsa_context,
                    ecdh_context,
                    ecdsa_context,
                    function_summaries: &function_summaries.return_families,
                }
                .family_for_value(value, node.start_byte());
                insert_context_binding(contexts, variable, node.end_byte(), family);
            }
        }
    }

    if node.kind() == "assignment_expression" {
        if let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if left.kind() == "identifier" {
                if let Some(variable) = find_identifier(left, source) {
                    let family = ContextResolver {
                        source,
                        contexts,
                        rsa_context,
                        ecdh_context,
                        ecdsa_context,
                        function_summaries: &function_summaries.return_families,
                    }
                    .family_for_value(right, node.start_byte());
                    insert_context_binding(contexts, variable, node.end_byte(), family);
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_evp_contexts(
                child,
                source,
                contexts,
                rsa_context,
                ecdh_context,
                ecdsa_context,
                function_summaries,
            );
        }
    }
}

fn collect_function_summaries(
    root: Node<'_>,
    source: &str,
    known_summaries: &HashMap<String, HelperReturnSummary>,
) -> HashMap<String, HelperReturnSummary> {
    let mut summaries = HashMap::new();
    collect_function_summaries_recursive(root, source, known_summaries, &mut summaries);
    summaries
}

fn collect_function_summaries_recursive(
    node: Node<'_>,
    source: &str,
    known_summaries: &HashMap<String, HelperReturnSummary>,
    summaries: &mut HashMap<String, HelperReturnSummary>,
) {
    if node.kind() == "function_definition" {
        if let (Some(declarator), Some(body)) = (
            node.child_by_field_name("declarator"),
            node.child_by_field_name("body"),
        ) {
            if let Some(function_declarator) = find_node_kind(declarator, "function_declarator") {
                if let Some(name_node) = function_declarator.child_by_field_name("declarator") {
                    if let Some(name) = find_identifier(name_node, source) {
                        let context = CContext::from_source("", node_text(node, source));
                        let parameter_indices = parameter_indices(function_declarator, source);
                        if let Some(summary) = returned_context_family(
                            body,
                            source,
                            &context,
                            known_summaries,
                            &parameter_indices,
                        ) {
                            summaries.insert(name, summary);
                        }
                    }
                }
            }
        }
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            collect_function_summaries_recursive(child, source, known_summaries, summaries);
        }
    }
}

fn returned_context_family(
    node: Node<'_>,
    source: &str,
    context: &CContext,
    known_summaries: &HashMap<String, HelperReturnSummary>,
    parameter_indices: &HashMap<String, usize>,
) -> Option<HelperReturnSummary> {
    if node.kind() == "return_statement" {
        let expression = compact(node_text(node, source)).to_ascii_lowercase();
        if let Some(family) =
            family_from_initializer(&expression, context.rsa, context.ecdh, context.ecdsa)
        {
            return Some(HelperReturnSummary::Family(family));
        }

        if let Some(call) = find_node_kind(node, "call_expression") {
            let function = call.child_by_field_name("function")?;
            let helper = compact(node_text(function, source)).to_ascii_lowercase();
            if let Some(summary) = known_summaries.get(&helper).copied() {
                return match summary {
                    HelperReturnSummary::Family(family) => {
                        Some(HelperReturnSummary::Family(family))
                    }
                    HelperReturnSummary::Parameter(index) => {
                        let arguments = call.child_by_field_name("arguments")?;
                        let argument = arguments.named_child(index)?;
                        let expression = compact(node_text(argument, source)).to_ascii_lowercase();
                        if let Some(family) = family_from_argument(&expression) {
                            Some(HelperReturnSummary::Family(family))
                        } else {
                            parameter_indices
                                .get(&expression)
                                .copied()
                                .map(HelperReturnSummary::Parameter)
                        }
                    }
                };
            }
            return constructor_return_summary(call, source, parameter_indices);
        }
        return None;
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(summary) =
                returned_context_family(child, source, context, known_summaries, parameter_indices)
            {
                return Some(summary);
            }
        }
    }

    None
}

fn parameter_indices(function_declarator: Node<'_>, source: &str) -> HashMap<String, usize> {
    let mut indices = HashMap::new();
    if let Some(parameters) = function_declarator.child_by_field_name("parameters") {
        for index in 0..parameters.named_child_count() {
            if let Some(parameter) = parameters.named_child(index) {
                if let Some(name) = find_identifier(parameter, source) {
                    indices.insert(name, index);
                }
            }
        }
    }
    indices
}

fn family_from_argument(argument: &str) -> Option<KeyFamily> {
    let normalized = compact(argument).to_ascii_lowercase();
    if normalized.contains("evp_pkey_rsa") || normalized.contains("\"rsa\"") {
        return Some(KeyFamily::Rsa);
    }
    if normalized.contains("evp_pkey_ec") || normalized.contains("\"ec\"") {
        return Some(KeyFamily::Ec);
    }
    if normalized.contains("evp_pkey_dh") || normalized.contains("\"dh\"") {
        return Some(KeyFamily::Dh);
    }
    None
}

fn constructor_return_summary(
    call: Node<'_>,
    source: &str,
    parameter_indices: &HashMap<String, usize>,
) -> Option<HelperReturnSummary> {
    let function = call.child_by_field_name("function")?;
    let name = compact(node_text(function, source)).to_ascii_lowercase();
    let argument_index = match name.as_str() {
        "evp_pkey_ctx_new_id" => 0,
        "evp_pkey_ctx_new_from_name" => 1,
        _ => return None,
    };
    let arguments = call.child_by_field_name("arguments")?;
    let argument = arguments.named_child(argument_index)?;
    let expression = compact(node_text(argument, source)).to_ascii_lowercase();
    if let Some(family) = family_from_argument(&expression) {
        return Some(HelperReturnSummary::Family(family));
    }
    parameter_indices
        .get(&expression)
        .copied()
        .map(HelperReturnSummary::Parameter)
}

fn find_node_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    if node.kind() == kind {
        return Some(node);
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(found) = find_node_kind(child, kind) {
                return Some(found);
            }
        }
    }

    None
}

fn family_from_initializer(
    initializer: &str,
    rsa_context: bool,
    ecdh_context: bool,
    ecdsa_context: bool,
) -> Option<KeyFamily> {
    if !initializer.contains("evp_pkey_ctx_new") {
        return None;
    }

    if initializer.contains("evp_pkey_rsa") || initializer.contains("\"rsa\"") {
        return Some(KeyFamily::Rsa);
    }
    if initializer.contains("evp_pkey_ec") || initializer.contains("\"ec\"") {
        return Some(KeyFamily::Ec);
    }
    if initializer.contains("evp_pkey_dh") || initializer.contains("\"dh\"") {
        return Some(KeyFamily::Dh);
    }

    if initializer.contains("evp_pkey_ctx_new_from_pkey") {
        match (rsa_context, ecdh_context || ecdsa_context) {
            (true, false) => return Some(KeyFamily::Rsa),
            (false, true) => return Some(KeyFamily::Ec),
            _ => {}
        }
    }

    None
}

fn find_identifier(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "identifier" {
        return Some(node_text(node, source).to_ascii_lowercase());
    }

    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            if let Some(identifier) = find_identifier(child, source) {
                return Some(identifier);
            }
        }
    }

    None
}

fn classify_call(
    function: &str,
    call: &str,
    first_argument: &str,
    context: &CContext,
    byte_offset: usize,
) -> Option<(&'static str, Confidence)> {
    // Low-level RSA key creation, key generation, and encryption/decryption.
    if matches!(
        function,
        "rsa_new"
            | "rsa_generate_key_ex"
            | "rsa_generate_key"
            | "rsa_public_encrypt"
            | "rsa_private_decrypt"
            | "rsa_private_encrypt"
            | "rsa_public_decrypt"
    ) {
        return Some(("RSA", Confidence::High));
    }

    // Low-level RSA signature operations.
    if matches!(
        function,
        "rsa_sign" | "rsa_verify" | "rsa_sign_asn1_octet_string" | "rsa_verify_asn1_octet_string"
    ) {
        return Some(("RSA-SIGN", Confidence::High));
    }

    if function == "ecdh_compute_key" {
        return Some(("ECDH", Confidence::High));
    }
    if matches!(
        function,
        "ecdsa_sign" | "ecdsa_verify" | "ecdsa_do_sign" | "ecdsa_do_verify"
    ) {
        return Some(("ECDSA", Confidence::High));
    }

    let family = context_family_at(&context.evp_contexts, first_argument, byte_offset);
    let has_context_binding =
        has_context_binding_at(&context.evp_contexts, first_argument, byte_offset);

    // EVP key-context constructors establish the family for later operations;
    // creating the context alone is not reported as a cryptographic operation.
    if function == "evp_pkey_ctx_new_id"
        || function == "evp_pkey_ctx_new_from_name"
        || function == "evp_pkey_ctx_new_from_pkey"
    {
        return None;
    }

    if matches!(
        function,
        "evp_pkey_encrypt_init"
            | "evp_pkey_encrypt_init_ex"
            | "evp_pkey_encrypt"
            | "evp_pkey_decrypt_init"
            | "evp_pkey_decrypt_init_ex"
            | "evp_pkey_decrypt"
            | "evp_pkey_keygen_init"
            | "evp_pkey_generate"
    ) {
        return (family == Some(KeyFamily::Rsa)).then_some(("RSA", Confidence::Medium));
    }

    if matches!(
        function,
        "evp_pkey_sign_init"
            | "evp_pkey_sign"
            | "evp_pkey_verify_init"
            | "evp_pkey_verify"
            | "evp_digestsigninit"
            | "evp_digestverifyinit"
    ) {
        return match family {
            Some(KeyFamily::Rsa) => Some(("RSA-SIGN", Confidence::Medium)),
            Some(KeyFamily::Ec) => Some(("ECDSA", Confidence::Medium)),
            _ => None,
        };
    }

    if matches!(
        function,
        "evp_pkey_derive_init" | "evp_pkey_derive_set_peer" | "evp_pkey_derive"
    ) {
        return match family {
            Some(KeyFamily::Ec) => Some(("ECDH", Confidence::Medium)),
            Some(KeyFamily::Dh) => None,
            _ if !has_context_binding && context.ecdh => Some(("ECDH", Confidence::Medium)),
            _ => None,
        };
    }

    // Legacy EC key creation is ambiguous by itself. Use the operation family
    // in the same function to avoid treating every EC key as an ECDH key.
    if matches!(function, "ec_key_new_by_curve_name" | "ec_key_generate_key") {
        if context.ecdh {
            return Some(("ECDH", Confidence::Medium));
        }
        if context.ecdsa {
            return Some(("ECDSA", Confidence::Medium));
        }
    }

    // Keep the full call available to the detector for future API variants
    // without assigning a primitive based on an untyped function name.
    let _ = call;
    None
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::scan_file;
    use crate::finding::{Confidence, Language};

    #[test]
    fn detects_legacy_openssl_rsa_ecdh_and_ecdsa_calls() {
        let source = r#"
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/ecdh.h>

void crypto_operations(void) {
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 2048, exponent, NULL);
    RSA_public_encrypt(input_len, input, output, rsa, RSA_PKCS1_OAEP_PADDING);
    RSA_private_decrypt(output_len, output, plaintext, rsa, RSA_PKCS1_OAEP_PADDING);
    RSA_sign(NID_sha256, digest, digest_len, signature, &signature_len, rsa);
    RSA_verify(NID_sha256, digest, digest_len, signature, signature_len, rsa);

    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(ec);
    ECDH_compute_key(secret, secret_len, peer_public, ec, NULL);
    ECDSA_sign(0, digest, digest_len, signature, &signature_len, ec);
    ECDSA_verify(0, digest, digest_len, signature, signature_len, ec);
}
"#;

        let findings = scan_file("openssl_usage.c", source).unwrap();
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA" && finding.confidence == Confidence::High));
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA-SIGN"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDSA"));
        assert!(findings
            .iter()
            .all(|finding| finding.language == Language::C));
    }

    #[test]
    fn merges_if_else_contexts_only_when_both_paths_agree() {
        let source = r#"
void caller(int condition) {
    EVP_PKEY_CTX *ctx;
    if (condition) {
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    } else {
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    }
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("if_else_merge.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn invalidates_context_after_conflicting_if_else_paths() {
        let source = r#"
void caller(int condition) {
    EVP_PKEY_CTX *ctx;
    if (condition) {
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    } else {
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    }
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_derive_init(ctx);
}
"#;

        let findings = scan_file("if_else_conflict.c", source).unwrap();
        assert!(!findings
            .iter()
            .any(|finding| finding.primitive == "RSA" || finding.primitive == "ECDH"));
    }

    #[test]
    fn invalidates_context_after_one_sided_if_assignment() {
        let source = r#"
void caller(int condition) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (condition) {
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    }
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("if_without_else.c", source).unwrap();
        assert!(!findings.iter().any(|finding| finding.primitive == "RSA"));
    }

    #[test]
    fn invalidates_loop_body_only_context_after_loop() {
        let source = r#"
void caller(int condition) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    while (condition) {
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_derive_init(ctx);
    }
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("loop_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "ECDH")
                .count(),
            1
        );
        assert!(!findings.iter().any(|finding| finding.primitive == "RSA"));
    }

    #[test]
    fn resolves_openssl_calls_through_local_function_pointers() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    int (*encrypt_fn)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *, size_t) =
        EVP_PKEY_encrypt;
    int (*encrypt_alias)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *, size_t) =
        encrypt_fn;
    encrypt_alias(ctx, output, &output_len, input, input_len);
}
"#;

        let findings = scan_file("function_pointer.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn invalidates_function_pointer_target_after_unknown_reassignment() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    int (*encrypt_fn)(EVP_PKEY_CTX *, unsigned char *, size_t *, const unsigned char *, size_t) =
        EVP_PKEY_encrypt;
    encrypt_fn = get_encrypt_callback();
    encrypt_fn(ctx, output, &output_len, input, input_len);
}
"#;

        let findings = scan_file("function_pointer_reassigned.c", source).unwrap();
        assert!(!findings.iter().any(|finding| finding.primitive == "RSA"));
    }

    #[test]
    fn tracks_evp_contexts_initialized_by_assignment() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx;
    EVP_PKEY_CTX *alias;
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    alias = ctx;
    EVP_PKEY_encrypt_init(alias);
}
"#;

        let findings = scan_file("assignment_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
    }

    #[test]
    fn tracks_evp_context_family_across_reassignment_in_source_order() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ctx);
}
"#;

        let findings = scan_file("reassigned_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "ECDH")
                .count(),
            1
        );
    }

    #[test]
    fn invalidates_evp_context_family_after_unknown_reassignment() {
        let source = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_encrypt_init(ctx);
    ctx = get_unclassified_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("unknown_reassignment.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn classifies_evp_operations_by_context_variable_family() {
        let source = r#"
void evp_operations(void) {
    EVP_PKEY_CTX *rsa_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_CTX *rsa_alias = rsa_ctx;
    EVP_PKEY_encrypt_init(rsa_ctx);
    EVP_PKEY_encrypt(rsa_ctx, output, &output_len, input, input_len);
    EVP_PKEY_sign_init(rsa_alias);
    EVP_PKEY_sign(rsa_alias, signature, &signature_len, digest, digest_len);

    EVP_PKEY_CTX *ec_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ec_ctx);
    EVP_PKEY_derive_set_peer(ec_ctx, peer);
    EVP_PKEY_derive(ec_ctx, secret, &secret_len);

    EVP_PKEY_CTX *ec_sig_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_sign_init(ec_sig_ctx);
    EVP_PKEY_sign(ec_sig_ctx, signature, &signature_len, digest, digest_len);

    EVP_PKEY_CTX *dh_ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    EVP_PKEY_derive_init(dh_ctx);
    EVP_PKEY_derive(dh_ctx, dh_secret, &dh_secret_len);
}
"#;

        let findings = scan_file("evp_crypto.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "RSA"));
        assert!(findings
            .iter()
            .any(|finding| finding.primitive == "RSA-SIGN"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(findings.iter().any(|finding| finding.primitive == "ECDSA"));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("dh_ctx")));
        assert!(findings.iter().all(|finding| {
            !finding.snippet.contains("EVP_PKEY_CTX_new_id")
                && !finding.snippet.contains("EVP_PKEY_CTX_new_from_name")
        }));
    }

    #[test]
    fn resolves_context_family_through_same_file_helper_parameter() {
        let source = r#"
void encrypt_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}

void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    encrypt_with_context(ctx);
}
"#;

        let findings = scan_file("parameter_helper.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
        assert!(findings
            .iter()
            .any(|finding| finding.snippet.contains("encrypt_with_context")));
    }

    #[test]
    fn joins_parameter_aliases_across_if_branches_conservatively() {
        let source = r#"
void encrypt_when_both_branches_alias(EVP_PKEY_CTX *ctx, int flag) {
    EVP_PKEY_CTX *alias;
    if (flag) {
        alias = ctx;
    } else {
        alias = ctx;
    }
    EVP_PKEY_encrypt_init(alias);
}

void encrypt_when_one_branch_aliases(EVP_PKEY_CTX *ctx, int flag) {
    EVP_PKEY_CTX *alias;
    if (flag) {
        alias = ctx;
    }
    EVP_PKEY_encrypt_init(alias);
}

void encrypt_when_all_switch_paths_alias(EVP_PKEY_CTX *ctx, int mode) {
    EVP_PKEY_CTX *alias;
    switch (mode) {
    case 1:
        alias = ctx;
        break;
    default:
        alias = ctx;
        break;
    }
    EVP_PKEY_encrypt_init(alias);
}

void encrypt_with_ternary_alias(EVP_PKEY_CTX *ctx, int flag) {
    EVP_PKEY_CTX *alias = flag ? ctx : ctx;
    EVP_PKEY_encrypt_init(alias);
}

void encrypt_with_ambiguous_ternary(EVP_PKEY_CTX *ctx, int flag) {
    EVP_PKEY_CTX *alias = flag ? ctx : NULL;
    EVP_PKEY_encrypt_init(alias);
}

void encrypt_after_loop_reassignment(EVP_PKEY_CTX *ctx, int flag) {
    EVP_PKEY_CTX *alias = ctx;
    while (flag) {
        alias = NULL;
    }
    EVP_PKEY_encrypt_init(alias);
}

void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    encrypt_when_both_branches_alias(ctx, 1);
    encrypt_when_one_branch_aliases(ctx, 1);
    encrypt_when_all_switch_paths_alias(ctx, 1);
    encrypt_with_ternary_alias(ctx, 1);
    encrypt_with_ambiguous_ternary(ctx, 1);
    encrypt_after_loop_reassignment(ctx, 1);
}
"#;

        let findings = scan_file("branch_aliases.c", source).unwrap();
        let rsa_findings = findings
            .iter()
            .filter(|finding| finding.primitive == "RSA")
            .collect::<Vec<_>>();
        assert_eq!(rsa_findings.len(), 3);
        assert!(rsa_findings
            .iter()
            .any(|finding| finding.snippet.contains("encrypt_when_both_branches_alias")));
        assert!(rsa_findings.iter().any(|finding| finding
            .snippet
            .contains("encrypt_when_all_switch_paths_alias")));
        assert!(rsa_findings
            .iter()
            .any(|finding| finding.snippet.contains("encrypt_with_ternary_alias")));
    }

    #[test]
    fn resolves_context_family_through_local_parameter_aliases() {
        let source = r#"
void encrypt_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_CTX *alias = ctx;
    EVP_PKEY_CTX *assigned;
    assigned = alias;
    EVP_PKEY_encrypt_init(assigned);
}

void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    encrypt_with_context(ctx);
}
"#;

        let findings = scan_file("parameter_alias.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_context_family_through_cross_file_helper_parameter() {
        let helper = r#"
void sign_with_context(EVP_PKEY_CTX *ctx) {
    EVP_PKEY_sign_init(ctx);
    EVP_PKEY_sign(ctx, signature, &signature_len, digest, digest_len);
}
"#;
        let caller = r#"
void caller(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    sign_with_context(ctx);
}
"#;
        let files = vec![
            ("sign_helper.c".to_string(), helper.to_string()),
            ("caller.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[1]
                .iter()
                .filter(|finding| finding.primitive == "ECDSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_evp_context_family_returned_by_local_helper() {
        let source = r#"
EVP_PKEY_CTX *make_rsa_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}

void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_rsa_context();
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}
"#;

        let findings = scan_file("helper_context.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
        assert!(findings
            .iter()
            .all(|finding| !finding.snippet.contains("make_rsa_context")));
    }

    #[test]
    fn resolves_evp_context_family_from_helper_in_another_file() {
        let helper = r#"
EVP_PKEY_CTX *make_rsa_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_rsa_context();
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_encrypt(ctx, output, &output_len, input, input_len);
}
"#;
        let files = vec![
            ("crypto_helpers.c".to_string(), helper.to_string()),
            ("consumer.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[1]
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            2
        );
    }

    #[test]
    fn resolves_chained_local_evp_context_helpers() {
        let source = r#"
EVP_PKEY_CTX *make_base_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}

EVP_PKEY_CTX *make_wrapped_context(void) {
    return make_base_context();
}

void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_wrapped_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;

        let findings = scan_file("chained_helpers.c", source).unwrap();
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_chained_evp_context_helpers_across_files() {
        let base_helper = r#"
EVP_PKEY_CTX *make_base_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let wrapper = r#"
EVP_PKEY_CTX *make_wrapped_context(void) {
    return make_base_context();
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_wrapped_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;
        let files = vec![
            ("base.c".to_string(), base_helper.to_string()),
            ("wrapper.c".to_string(), wrapper.to_string()),
            ("caller.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert_eq!(
            findings[2]
                .iter()
                .filter(|finding| finding.primitive == "RSA")
                .count(),
            1
        );
    }

    #[test]
    fn resolves_parameterized_local_evp_context_helpers() {
        let source = r#"
EVP_PKEY_CTX *make_context(int key_type) {
    return EVP_PKEY_CTX_new_id(key_type, NULL);
}

EVP_PKEY_CTX *make_wrapped_context(int key_type) {
    return make_context(key_type);
}

EVP_PKEY_CTX *make_named_context(const char *algorithm) {
    return EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
}

void perform_operation(void) {
    EVP_PKEY_CTX *rsa_ctx = make_wrapped_context(EVP_PKEY_RSA);
    EVP_PKEY_encrypt_init(rsa_ctx);
    EVP_PKEY_CTX *ec_ctx = make_context(EVP_PKEY_EC);
    EVP_PKEY_derive_init(ec_ctx);
    EVP_PKEY_CTX *named_ec_ctx = make_named_context("EC");
    EVP_PKEY_derive_init(named_ec_ctx);
    EVP_PKEY_CTX *dh_ctx = make_context(EVP_PKEY_DH);
    EVP_PKEY_derive_init(dh_ctx);
}
"#;

        let findings = scan_file("parameterized_helper.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "RSA"));
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.primitive == "ECDH")
                .count(),
            2
        );
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("dh_ctx")));
    }

    #[test]
    fn resolves_parameterized_evp_context_helper_across_files() {
        let helper = r#"
EVP_PKEY_CTX *make_context(int key_type) {
    return EVP_PKEY_CTX_new_id(key_type, NULL);
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *rsa_ctx = make_context(EVP_PKEY_RSA);
    EVP_PKEY_encrypt_init(rsa_ctx);
}
"#;
        let files = vec![
            ("crypto_helpers.c".to_string(), helper.to_string()),
            ("consumer.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert!(findings[1].iter().any(|finding| finding.primitive == "RSA"));
    }

    #[test]
    fn rejects_conflicting_cross_file_helper_summaries() {
        let rsa_helper = r#"
EVP_PKEY_CTX *make_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
}
"#;
        let ec_helper = r#"
EVP_PKEY_CTX *make_context(void) {
    return EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
}
"#;
        let caller = r#"
void perform_operation(void) {
    EVP_PKEY_CTX *ctx = make_context();
    EVP_PKEY_encrypt_init(ctx);
}
"#;
        let files = vec![
            ("rsa_helpers.c".to_string(), rsa_helper.to_string()),
            ("ec_helpers.c".to_string(), ec_helper.to_string()),
            ("consumer.c".to_string(), caller.to_string()),
        ];

        let findings = super::scan_files(&files).unwrap();
        assert!(!findings[2].iter().any(|finding| finding.primitive == "RSA"));
    }

    #[test]
    fn does_not_leak_evp_key_family_context_between_functions() {
        let source = r#"
void exchange(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY_derive_init(ctx);
}

void unrelated(void) {
    EVP_PKEY_CTX_new_from_pkey(libctx, pkey, NULL);
}
"#;

        let findings = scan_file("mixed.c", source).unwrap();
        assert!(findings.iter().any(|finding| finding.primitive == "ECDH"));
        assert!(!findings
            .iter()
            .any(|finding| finding.snippet.contains("EVP_PKEY_CTX_new_from_pkey")));
    }

    #[test]
    fn ignores_unrelated_function_names() {
        let source = r#"
void unrelated(void) {
    key_sign();
    key_verify();
    socket_encrypt();
    peer_exchange();
}
"#;

        assert!(scan_file("unrelated.c", source).unwrap().is_empty());
    }
}
