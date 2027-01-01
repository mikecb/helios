# METADATA
# title: A login was made, or tried, to a decoy host or as a decoy account
# description: >
#   A decoy is a host nobody has a reason to log in to, or an account
#   nobody has a reason to use: whoever tries is looking for what there is,
#   and has found something put there to be found. A try that failed counts
#   as one that worked does. Which hosts and accounts are decoys is what
#   the deployment says of itself, as `decoys` in the file given to
#   `--pattern-data`; where it names none, this finds nothing.
# custom:
#   helios:
#     select: {predicate: authenticated_to, object: host}
#     severity: high
#     techniques: [T1021.004, T1078]
package helios.patterns.sshd.decoy_login

decoys contains decoy if some decoy in data.deployment.decoys

signal contains found if {
	input.edge.object in decoys
	found := {"reason": sprintf(
		"%s made a login to the decoy %s, which %s",
		[input.edge.subject, input.edge.object, how],
	)}
}

signal contains found if {
	input.edge.subject in decoys
	found := {"reason": sprintf(
		"the decoy %s was used to log in to %s, which %s",
		[input.edge.subject, input.edge.object, how],
	)}
}

how := "worked" if input.edge.outcome == "succeeded"

how := "did not work" if input.edge.outcome != "succeeded"
