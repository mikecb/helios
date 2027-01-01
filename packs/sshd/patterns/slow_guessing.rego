# METADATA
# title: An address was refused a few times a day, on many days
# description: >
#   Guessing kept slow enough that no hour of it looks like guessing: a few
#   refusals a day, day after day. No rule that counts within minutes sees
#   it, and no baseline does, since it is what the address has always done.
#   Asked once a day of every address that did anything in thirty days:
#   one that was active on seven days or more, was refused ten times or
#   more and nine times in ten, and never did more than twenty things in
#   a day.
# custom:
#   helios:
#     about: address
#     over: 30d
#     every: 1d
#     severity: medium
#     techniques: [T1110]
package helios.patterns.sshd.slow_guessing

most := max([day.count | some day in input.profile.days])

signal contains found if {
	input.profile.active_days >= 7
	input.profile.refused >= 10
	input.profile.refused * 10 >= input.profile.events * 9
	most <= 20
	found := {"reason": sprintf(
		"%s was refused %v times on %v days of the last %v, and never did more than %v things in a day",
		[input.entity, input.profile.refused, input.profile.active_days, input.over / 86400, most],
	)}
}
