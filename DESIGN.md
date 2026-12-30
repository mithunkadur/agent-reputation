# Design notes

## Rules

1. Facts with counts, never a single number, until there is enough history to mean something.
2. The agent never grades itself. Outcomes come from the other side of a transaction.
3. A dispute is recorded with who won. Only a lost dispute is a mark against an agent.
4. Unrelated parties count for more than volume. Self-dealing should not build a record.
5. Say what is not verified.

## Known gaps in this first version

- Reporters are trusted. A payment or settlement receipt the server can check itself would close this.
- An agent cannot yet contest a report. That needs the agent to prove its identity to the server, and a
  review step run by a person.
- Namespaced ids are cheap to replace if the issuing network allows anonymous registration.
- One reporter can send many reports. The party rule limits what that buys, but does not stop it.
- Lookups are public. Decide before real data arrives whether per-agent dispute counts should be.

## Where this goes: agent-to-agent commerce

The longer aim is merchants that are always ready to sell to agents, and agents that buy, sell and bid.
In that market price and availability move with real context: how much stock is left, how many agents
want it, what they bid, and when the offer expires.

Records are the first layer of that, because a merchant agent deciding whether to hold stock for a bidder
needs to know whether that bidder pays and completes. The order we expect:

1. Outcomes from real transactions (this repository).
2. Signed identity on both sides, buyer agents and merchant agents.
3. Offers with real-time inventory and pricing context, published by the merchant's system.
4. Bidding, with commitments recorded as outcomes: bid honoured, bid withdrawn, stock held and released.

Guardrails to design before bidding exists: the merchant sets price floors and limits, a person can stop
it, every price an agent was quoted is logged, and pricing must not use facts about the buyer that the
merchant could not defend. None of steps 2 to 4 is built.
