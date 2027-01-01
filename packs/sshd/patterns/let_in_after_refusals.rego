# METADATA
# title: An address is let in after being refused at several other hosts
# description: >
#   An address that is refused at host after host and then let in to one is
#   going from door to door, which nothing that looks at one host's log can
#   see: at each host it is a failure or two. The refusals are the ones in
#   the hour before the login, at hosts other than the one that let it in;
#   many refusals at the one host are `guessed_then_in`'s to find.
# custom:
#   helios:
#     select: {predicate: authenticated_to, subject: address, object: host, outcome: succeeded}
#     needs:
#       refused: {ask: neighbours, of: subject, direction: out, predicate: authenticated_to, outcome: [failed, denied], within: 1h}
#     severity: high
#     techniques: [T1110, T1021.004]
package helios.patterns.sshd.let_in_after_refusals

# How many other hosts must have refused it.
enough := 3

elsewhere contains refusal.entity if {
	some refusal in input.answers.refused.neighbours
	refusal.entity != input.edge.object
}

signal contains found if {
	count(elsewhere) >= enough
	found := {
		"reason": sprintf(
			"%s was let in to %s within an hour of being refused at %d other hosts",
			[input.edge.subject, input.edge.object, count(elsewhere)],
		),
		"refused_at": sort([host | some host in elsewhere]),
	}
}
