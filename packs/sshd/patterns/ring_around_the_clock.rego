# METADATA
# title: The accounts of a ring are used around the clock between them
# description: >
#   Accounts that come from one place few others do, each keeping a
#   working day, and between them covering eighteen hours of the clock or
#   more: one machine that several people take turns at, or several
#   accounts worked in shifts from one place. No one login says it and no
#   one account does: it is what a month of them adds up to. An account
#   that alone is busy around the clock is a program, and is not this.
#   Asked once a day of every ring that stands, over thirty days; the
#   hours are by the clock in UTC.
# custom:
#   helios:
#     about: ring
#     over: 30d
#     every: 1d
#     severity: medium
#     techniques: [T1078]
package helios.patterns.sshd.ring_around_the_clock

busy contains member if {
	some member in input.ring.members
	member.profile.active_days >= 7
}

hours(member) := {hour | some hour, count in member.profile.hours; count > 0}

together contains hour if {
	some member in busy
	some hour in hours(member)
}

programs contains member.entity if {
	some member in busy
	count(hours(member)) >= 18
}

signal contains found if {
	count(input.ring.marks) > 0
	count(busy) >= 2
	count(programs) == 0
	count(together) >= 18
	found := {"reason": sprintf(
		"%v accounts of %s, which share %s, were used in %v hours of the day between them over %v days, and none of them in 18",
		[count(busy), input.ring.name, concat(", ", input.ring.marks), count(together), input.over / 86400],
	)}
}
