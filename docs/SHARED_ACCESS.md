# Shared MCP access contract

`accept` is a recipient client for an owner-operated MCP service. It does not install
local governance or constrain Claude's other tools. Only accept invitations from
owners whose tools and tool descriptions you trust.

## Transport and trust

An invitation is `https://HOST[:PORT]/#CODE`. Routes live at the origin; path prefixes,
embedded credentials and query strings are rejected. TLS certificate verification
is enabled and HTTP redirects are not followed during pairing or grant retrieval.
The invitation code is sent only in the pairing request body, never in a query string.

The owner key is trusted on first use through that HTTPS origin. The client verifies
the grant signature, holder and expiry before completing pairing and on every
operation. The key is pinned for subsequent grants. Owner-key rotation requires a
new invitation; it is never silently accepted.

`--allow-insecure-http` records an explicit exception for the accepted server.
Use it only for local development or a trusted private network. A network attacker
can substitute the initial owner key and read or modify tool traffic over HTTP;
proof of possession does not secure the transport.

## HTTP routes

- `POST /tenuo/pair`: JSON `{code, public_key, person, agent}`. The public key is a
  base64-encoded Ed25519 key. Success is HTTP 202. The owner consumes the invitation
  and records the holder before replying. Other statuses are refusals.
- `GET /tenuo/warrant?holder=BASE64`: HTTP 202 with `{"status":"pending"}`;
  HTTP 404 with `{"status":"unknown"}`; HTTP 410 with status `declined` or `ended`;
  or HTTP 200 with `{status:"approved", issuer, warrant, name?}`. `issuer` is the
  base64 Ed25519 public key; `warrant` is a single root-issued Tenuo warrant for the
  submitted holder. Delegated warrant stacks are outside this contract.
- `/mcp`: MCP Streamable HTTP with Tenuo's `_meta.tenuo` warrant and fresh proof of
  possession on each tool call, as implemented by Tenuo 0.3.8.

Responses with unexpected status codes or malformed grants fail closed. The client
fetches the current grant on every list/call operation; network failure never falls
back to a previous grant. Expired or inactive access exposes no tools and denies calls.
Tool additions may require a new Claude session because clients cache discovery.

## Owner responsibilities

The owner server must verify the warrant chain and proof of possession before every
tool execution, enforce argument constraints, and reject revoked/superseded warrants.
Client-side filtering is only a convenience: a caller can skip it. Ending or narrowing
access must invalidate old grants at the server, including requests racing an update.
Use durable pairing/revocation storage, atomic single-use invitation consumption,
invitation expiry, authenticated owner approval, and ingestion abuse controls.
The Hermes experiment demonstrates the protocol; its deployment hardening is a
separate requirement, not supplied by this client.

## Local lifecycle

Keys and pairing metadata are owner-only under `~/.tenuo/shared`. Recovery metadata
is saved before submitting an invitation. After a lost response or interruption,
rerunning the same link checks the existing holder first rather than consuming the
code again. The origin is part of the pending identity. Private keys are never sent.

`shared add NAME --scope user|local|project` records the exact Claude registration,
configuration location and working directory. Only one managed registration is
allowed per accepted access. `shared remove NAME` removes only that unchanged entry;
it preserves the key if removal fails or the entry has been replaced. Entries added
manually, including those from older clients, must be removed manually. Deleting a
local key does not revoke the owner's grant or terminate an already running proxy;
end access at the owner and restart Claude to terminate active use.

The proxy forwards tool content and error state. It does not advertise structured
output schemas, resources, prompts, task extensions or interactive elicitation.
