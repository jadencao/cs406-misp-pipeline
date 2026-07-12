# MISP Event Fields Reference

Fields used in `scripts/create_first_event.py`, explained for anyone new to MISP.

## `event.info`
Free-text title of the event. This is the first thing anyone sees in the event
list, so it should say what happened, not just a category - e.g. our phishing
event title names the target (OSU students) and the vector (fake MS login).

## `event.threat_level_id`
How severe MISP considers this event. Values: `1=High 2=Medium 3=Low 4=Undefined`.
This is a subjective analyst judgment call, not calculated automatically:
it drives dashboard sorting and can gate automated response playbooks downstream.

## `event.analysis`
Where the event is in the investigation lifecycle: `0=Initial 1=Ongoing 2=Complete`.
Distinct from threat_level - this tracks *your* progress, not the threat's severity.
Update this as you add more indicators or close out the investigation.

## `event.distribution`
Who can see this event. `0=Your org only`, `1=This community only`,
`2=Connected communities`, `3=All communities`, `4=Sharing group`.
This is the sharing/TLP control at the event level - separate from per-attribute TLP tags.

## Attribute-level fields (per indicator)
- `type` - MISP's controlled vocabulary for indicator type (`ip-dst`, `domain`, `url`, `email-src`)
- `category` - which kill-chain bucket it belongs to (Network activity, Payload delivery, etc.)
- `to_ids` - whether this should trigger IDS/detection rule generation. We set
  `True` only on the C2 IP and lookalike domain, `False` on the URL/email since
  those are context, not directly actionable signatures.
