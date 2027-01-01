# METADATA
# title: The accounts of a ring drew on the API together, none of them for most of it
# description: >
#   Accounts that share what few accounts share (a payment method, an
#   address), each asking the API for a modest amount, and between them
#   asking in twenty hours of the day or more with no one account doing
#   more than half. No request says it and no account does: each is within
#   its limits, and it is the accounts taken together that draw like one
#   large customer who did not want to be counted as one (DESIGN 1). A
#   company's teams on one card look the same but for the hours: people
#   stop at night. Asked once a day of every ring that stands, over thirty
#   days; the hours are by the clock in UTC, and the numbers are a first
#   guess that nothing real has been put to.
# custom:
#   helios:
#     about: ring
#     over: 30d
#     every: 1d
#     severity: high
#     techniques: [T1585, T1090]
package helios.patterns.ai_api.ring_draws_together

asked(member) := sum([did.count |
	some did in member.profile.did
	did.predicate == "read"
	did.to == "service"
])

busy contains member if {
	some member in input.ring.members
	member.kind == "user"
	member.profile.active_days >= 3
	asked(member) >= 20
}

hours(member) := {hour | some hour, count in member.profile.hours; count > 0}

together contains hour if {
	some member in busy
	some hour in hours(member)
}

total := sum([asked(member) | some member in busy])

most := max([asked(member) | some member in busy])

signal contains found if {
	count(input.ring.marks) > 0
	count(busy) >= 3
	most * 2 <= total
	count(together) >= 20
	found := {"reason": sprintf(
		"%v accounts of %s, which share %s, asked the API %v times between them over %v days, in %v hours of the day, and none of them more than %v times",
		[count(busy), input.ring.name, concat(", ", input.ring.marks), total, input.over / 86400, count(together), most],
	)}
}
