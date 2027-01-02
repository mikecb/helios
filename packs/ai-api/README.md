# ai-api

What an AI model's API logs of its own use, read for abuse of it: keys that
have got out, accounts opened to get round limits, and a model drawn out
through many accounts that each stay within theirs (DESIGN 1, 7.2).

No two providers write this log alike, and none publishes its own. So the
records read here are in a shape of this pack's making, and a gateway's own
log is to be sent in it, or `requests.vrl` changed to read what the gateway
writes. Nothing here was captured from a real API: the first records from
one are the test that counts.

## The records

One JSON object to a line, with `timestamp` (RFC 3339) and `type`.

A request, `"type": "request"`:

| Field | What it is |
|---|---|
| `request_id` | The gateway's name for the request |
| `account_id`, `organization_id` | Who asked |
| `key_id` | The key presented: its name, never the key |
| `client_ip`, `user_agent` | From where, and with what (the caller's own word for it) |
| `method`, `path`, `operation` | What was called |
| `model` | The model asked for |
| `status` | The HTTP status answered with |
| `error` | Why not, where it was not answered: `refused` (by policy), `rate_limited`, `key_revoked`, `unauthorized`, `forbidden`, or anything else for a failure |
| `input_tokens`, `output_tokens` | How much went in and came out |
| `latency_ms` | How long it took |

What was asked and what was answered are not among them, and are not to be
sent: everything this pack finds, it finds from who asked, how much, when and
from where (DESIGN 14).

Something done to an account, with `account_id` and `client_ip`:
`account.created`, `account.suspended`, `account.closed`; `key.created` and
`key.revoked` with `key_id`; `payment_method.added` and
`payment_method.removed` with `payment_fingerprint`, which is the payment
processor's fingerprint of the card: the same for one card on any account,
and nothing its number could be had from.

## What they become

| Record | Event |
|---|---|
| A request | API Activity (6003), with the model in `ai_model` and the counts in `message_context`. `status_code` is `answered`, `refused` or `failed` |
| An account made, suspended or closed | Account Change (3001) |
| A key or a payment method made or taken away | Entity Management (3004), with the key or the fingerprint as `entity.uid` |
| Anything else | A Base Event with the record kept |

## What is made of them

| | | |
|---|---|---|
| Derivation | `key_from_many_addresses` | One key answered for five addresses or more in an hour |
| Derivation | `payment_on_several_accounts` | One card put on three accounts or more in a day |
| Derivation | `refused_again_and_again` | Twenty refusals by policy or more for one account in an hour |
| Derivation | `requests_departed` | An account's requests an hour far from what is usual for that account; published for Horae |
| Derivation | `account_hour` | Each account's usage by the hour, as an event |
| Edges | `account_from_address`, `account_paid_with` | What an account used: these are what accounts share, and what rings are made of |
| Edges | `account_called_model` | What an account asked of each model, and how it went |
| Rules | four | One on each of the first three derivations, and `revoked_key_used` |
| Pattern | `ring_draws_together` | Accounts that share a card or an address and between them ask around the clock, none of them for most of it |
| Model | `client_unlike_its_own` | An account used by a client far from any it has used: what its requests say they were sent by, weighed against what that account's said before |
| Model | `order_of_requests` | An account whose last few requests followed each other as almost no account's do, by what was asked of which model, how it went, how much came back and how long after the last |

## What it does not catch

`attacks/distillation_with_nothing_shared.json` is a campaign run through
accounts that each have their own card and their own address. No rule or
pattern above says anything of it, and the pack's test says so each time it
runs.

The model does, on a month of requests that was made up to try it on
(`helios bench --ai-api`): each of the campaign's accounts asks for a long
answer every four hours round the clock, and no made-up account's requests
come like that. Its baseline, which weighs each request by itself, says
nothing of them, since plenty of accounts ask for long answers. The figures
are in the README at the root, under *Measured so far*, with what they are
worth: the month was invented by whoever wrote the model, a real customer
with a job on a timer would be said of the same way until a month of it had
been learned, and beside the planted accounts it named a handful of ordinary
ones. Nothing here weighs the accounts against each other by what they ask
and when, which is what would tell a campaign from four customers with
timers (DESIGN 7.2).

`client_unlike_its_own` is for a key that has got out and is used by
somebody else's program. `key_from_many_addresses` sees that only when the
key is passed around; this sees one taker at one address, so long as their
program does not say it is the account's own. The planted
`attacks/published_key.json` cannot show it, and the pack's test does not run
models over planted attacks: the file is an hour of one account, and a model
says nothing until it has weeks of what is usual. On a made-up month with
twelve keys taken it named eleven or twelve of them, and as many as nine
accounts that had only gone over to a new version of something. The scores
tell those apart where the names do not (the README at the root, *Measured
so far*).

Every number here (five addresses, three accounts, twenty refusals, twenty
hours) is a first guess. `helios rule measure` and `helios rule try` say what
each would have cost on your own events before anything is turned on.
