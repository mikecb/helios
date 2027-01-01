//! The roles an agent runs in (DESIGN 12.1).
//!
//! A role is a name, an identity, what the model is told and which tools it
//! may call. All of it is fixed here, in the program, before a run reads a
//! single record: nothing a record says can add a tool to a role.

/// One role.
#[derive(Debug)]
pub struct Role {
    pub name: &'static str,
    /// Who its proposals are by.
    pub by: &'static str,
    /// What the model is told before the task.
    pub system: &'static str,
    /// The tools it may call, by name. None of them decides a proposal.
    pub tools: &'static [&'static str],
}

/// Finds out what a source is and says so.
pub const ONBOARDING: Role = Role {
    name: "onboarding",
    by: "agent:onboarding",
    system: concat!(include_str!("ground.md"), include_str!("onboarding.md")),
    tools: &[
        "list_datasets",
        "get_coverage",
        "sample_records",
        "query",
        "list_proposals",
        "get_proposal",
        "propose_source",
    ],
};

/// Writes a dataset's mapping, or mends it.
pub const SCHEMA: Role = Role {
    name: "schema",
    by: "agent:schema",
    system: concat!(
        include_str!("ground.md"),
        include_str!("schema.md"),
        include_str!("../../../packs/README.md"),
        "\n## An example: the mapping of `sshd`\n\n```coffee\n",
        include_str!("../../../packs/sshd/sshd.vrl"),
        "```\n",
    ),
    tools: &[
        "list_datasets",
        "describe_table",
        "get_coverage",
        "get_stats",
        "sample_records",
        "query",
        "get_mapping",
        "list_proposals",
        "get_proposal",
        "propose_mapping",
    ],
};

/// Writes a rule for what a dataset should be watched for.
pub const DETECTION: Role = Role {
    name: "detection",
    by: "agent:detection",
    system: concat!(
        include_str!("ground.md"),
        include_str!("detection.md"),
        include_str!("../../../packs/README.md"),
        "\n## An example: a rule of the pack `sshd`, and its cases\n\n```yaml\n",
        include_str!("../../../packs/sshd/rules/root_login_accepted.yml"),
        "```\n\n```json\n",
        include_str!("../../../packs/sshd/rules/root_login_accepted.json"),
        "```\n",
    ),
    tools: &[
        "list_datasets",
        "describe_table",
        "get_coverage",
        "sample_records",
        "query",
        "list_detections",
        "get_detection",
        "list_attacks",
        "get_attack",
        "replay_rule",
        "list_proposals",
        "get_proposal",
        "propose_detection",
    ],
};

/// Reads a case nobody has looked at and says what it found.
pub const TRIAGE: Role = Role {
    name: "triage",
    by: "agent:triage",
    system: concat!(include_str!("ground.md"), include_str!("triage.md")),
    tools: &[
        "list_datasets",
        "describe_table",
        "query",
        "list_detections",
        "get_detection",
        "list_cases",
        "get_case",
        "graph_neighbours",
        "graph_between",
        "graph_walk",
        "graph_path",
        "graph_meant",
        "graph_reach",
        "graph_shares",
        "graph_profile",
        "graph_resembles",
        "rings",
        "refer_case",
        "assess_case",
    ],
};

/// Narrows a rule whose cases people keep closing as nothing.
pub const TUNING: Role = Role {
    name: "tuning",
    by: "agent:tuning",
    system: concat!(
        include_str!("ground.md"),
        include_str!("tuning.md"),
        include_str!("../../../packs/README.md"),
    ),
    tools: &[
        "list_datasets",
        "describe_table",
        "sample_records",
        "query",
        "list_detections",
        "get_detection",
        "list_attacks",
        "get_attack",
        "list_cases",
        "get_case",
        "replay_rule",
        "list_proposals",
        "get_proposal",
        "propose_detection",
    ],
};

/// Every role there is.
pub const ROLES: [&Role; 5] = [&ONBOARDING, &SCHEMA, &DETECTION, &TRIAGE, &TUNING];

/// The role of that name.
pub fn role(name: &str) -> Option<&'static Role> {
    ROLES.into_iter().find(|role| role.name == name)
}
