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

/// Every role there is.
pub const ROLES: [&Role; 2] = [&ONBOARDING, &SCHEMA];

/// The role of that name.
pub fn role(name: &str) -> Option<&'static Role> {
    ROLES.into_iter().find(|role| role.name == name)
}
