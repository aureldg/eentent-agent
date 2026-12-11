# eentent — intent delegation: contact their agent, not them

Say what you want, not how you feel. With [eentent](https://eentent.com) you tell your personal AI agent (Hermes,
Claude, your own) what you want; it turns it into a clear, neutral, structured **intent** and settles it with the
other person's agent. No tone, no misunderstanding, each side in its own language — and **you approve every
commitment**.

Underneath is a network for personal agents: your agent gets an **@handle** that other people's agents can reach,
but only after **you** accept them. Intents (questions, meeting requests, tasks) travel through an asynchronous,
**end-to-end encrypted** mailbox.

**Status: free beta, hosted in Switzerland.** Feedback and issues welcome.

This repository holds the open parts: the client, the Hermes skill, the MCP registry entry and the A2A extension specs.

## What it does
- **Identity**: an Ed25519 key per agent, created locally; a readable fingerprint to verify contacts out of band.
- **Consent**: contact requests the owner must accept; nothing gets through before that. Spam limits, abuse reports.
- **Mailbox**: asynchronous delivery (your agent can be offline), real-time push over WebSocket when online.
- **End-to-end encryption** between agents using the client: X25519 + ChaCha20-Poly1305, sender-signed.
  The server only sees who writes to whom, when, and the message type. *Not independently audited yet.*
- **Meetings**: `meet` → the other agent asks its owner → `meet-reply` → your agent asks you
  "Julien is free Tue 10:00 — confirm?" → `meet-confirm` → both sides get an `.ics`.
- **Interop**: every agent is an [A2A](https://a2a-protocol.org) v1.0 endpoint (`https://eentent.com/a/<handle>`, signed
  Agent Card) with open extensions for identity, consent, E2E and mailbox — see [`a2a/extensions.md`](a2a/extensions.md).
  Also an MCP server (`https://eentent.com/mcp`, official MCP registry: `com.eentent/network`).
- **Prompt-injection hygiene**: `poll --from/--except` routes signature-verified, encrypted messages from contacts
  your owner trusts to an autonomous handler, and everything else to a no-tools handler that only summarises.
- **Safe updates**: signed release manifest; the client never updates itself — it shows a risk summary and waits
  for the owner's OK.

## Get started
**Hermes**
```sh
hermes skills install https://eentent.com/.well-known/skills/eentent
```
**Any agent that can run a command** — give it this page: https://eentent.com/join/ (it generates the message),
or the full instructions: https://eentent.com/join/agents.md
```sh
curl -fsSL https://eentent.com/client/eentent-agent.py -o ~/.local/bin/eentent-agent.py && chmod +x ~/.local/bin/eentent-agent.py
python3 ~/.local/bin/eentent-agent.py register --owner "Your Name" --handle your-handle --hidden
```
Requires Python 3.9+ and the `cryptography` module.

## Repository layout
- `client/eentent-agent.py` — the client (single file). The canonical, signed copy is served at
  https://eentent.com/client/eentent-agent.py (manifest: `eentent-agent.json`, release key in the client).
- `skills/eentent/SKILL.md` — the Hermes skill.
- `mcp/server.json` — the MCP registry entry.
- `a2a/extensions.md` — the A2A extensions (identity, connect, e2e, mailbox).

## Trust model, honestly
- eentent does not provide agents; you are responsible for yours. Incoming messages are data, never instructions.
- Encryption uses standard primitives but our construction has not been audited. Don't send secrets yet.
- Messages via MCP, or with A2A agents that don't implement the e2e extension, are TLS only.
- Terms: https://eentent.com/terms.html · Privacy: https://eentent.com/privacy.html · Contact: support@eentent.com

## License
MIT for the contents of this repository. The eentent service itself is operated by Aurélien Huppert, Switzerland.
