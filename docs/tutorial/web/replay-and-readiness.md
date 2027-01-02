# Replay and readiness in the web panel

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [Web panel tutorial](README.md)

Two pages help you to block without refusing real visitors. `Ready to block?` tells which rules can start. `Try a change` shows what a change would have done to recorded requests. The same topic for the [CLI](../cli/replay-and-readiness.md) and the [TUI](../tui/replay-and-readiness.md).

## Ready to block?

Choose Protection, Ready to block?. The page explains the three steps: record first, check for mistakes, and start to block.

There are two groups:

| Group | Meaning |
|---|---|
| Applications that only record | No rule blocks here, whatever the rule itself is set to. `Open its protection mode` goes to the application |
| Rules that only record | What they find still reaches your applications |

Each card has a state:

| State | Meaning |
|---|---|
| Safe to start | Enough days and requests, and no possible mistakes |
| Check the mistakes first | It may have found real visitors. `Check now` opens [Blocked by mistake?](false-positives-and-exceptions.md) |
| Still collecting | Two bars show how many days and requests there are, and how many are needed. By default these are 7 days and 1000 requests |

| Button | What it does |
|---|---|
| `See who would be blocked` | Tries it on recorded requests |
| `Start to block` | Shows the change, and applies it after you confirm. Before the state is `Safe to start`, real visitors could be turned away |
| `Ask the Advisor` | [A second opinion](ai-advisor-and-chat.md), when the AI Advisor is on |

`Nothing is waiting` means that every rule that is on already blocks.

Example: from recording to blocking.

1. The card of `shop` says `Safe to start`.
2. Choose `See who would be blocked`, and look at the examples. Are they all attacks?
3. Choose `Start to block`, read the change, and choose `Apply`.
4. Look at the [events](events.md) more often for a few days.

## Try a change

Choose Protection, Try a change. This needs the role Operator. Nothing reaches your applications, and no visitor notices.

1. Choose what you want to try:

   | Choice | Meaning |
   |---|---|
   | Block with everything | As if all rules that only record would block |
   | Block with one rule | As if one rule that is off or only records would block. Choose it under Rule |
   | Use another configuration | For a whole configuration file in YAML. Paste it, or choose `Read from file` |

2. Choose on which requests: `From the last` 1 hour, 24 hours, 7 days, or 30 days, and the Application.
3. Choose `Show the effect`. A bar shows the progress. `Cancel` stops it.
4. Read the result.
5. For one rule, choose `Start to block` or `Only record`. For another configuration, choose `Review and use it`. Nothing has changed before that.

## Read the result

| Line | Meaning |
|---|---|
| Would be blocked | These got through before |
| Would get through | These were blocked before |
| No difference | Handled as before |
| Newest examples | Some of the requests that change. `See the request` opens the event |
| Rule, Matches now, Matches after the change | How often each rule matched |

If the examples are real visitors, blocking them would be a mistake. Make an [exception](false-positives-and-exceptions.md) first, or change the rule.

`How sure is this?` tells how many recorded requests were tried. Every request that matched a rule is recorded, but only a part of the others, 10% by default. The real numbers can be higher. You can [record more](data-and-privacy.md) for some time before a big change.

---

Previous: [Live traffic](live-traffic.md) · Next: [AI Advisor and AI chat in the web panel](ai-advisor-and-chat.md)
