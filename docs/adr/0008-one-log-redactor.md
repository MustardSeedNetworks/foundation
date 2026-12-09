# ADR 0008 — One log redactor and one base slog handler

**Status:** Accepted
**Date:** 2026-12-08

## Context

Every product logs request-derived values, error causes and configuration, and
each kept its own way of keeping secrets out of the log:

- **seed** and **stem** carried the same design in `internal/logging`
  (`redact.go`, `handler.go`) with heavy drift. stem had replaced seed's "any
  13-19 digit run is a card" rule with a Luhn check and a timestamp exemption;
  seed still redacted one log timestamp in ten. Both replaced `password=x`
  with a bare `[REDACTED]`, losing which field was removed, and both ate the
  word after "basic", so "basic connectivity test" lost a word. Neither
  resolved a `slog.LogValuer` before redacting it.
- **niac-go** had no handler-level redaction. Its `internal/support`
  `ScrubText` removed known secret values (an SNMP community) in every form an
  error quotes them, plus a small set of credential shapes, and was hardened
  after a security review: encoded forms, short secrets only as whole tokens,
  longest form first.
- **trellis** logged through a bare `slog.TextHandler`.

Owner rule (msn-owner-decisions §24, foundation first): a mechanism two or more
products need lives once in foundation; the policy stays in the product.

## Decision

`pkg/redact` holds the mechanism:

- `String` removes credential shapes from free text: bearer and basic
  credentials, the password in a URL (`scheme://user:pass@host`, up to the
  last `@` so a password holding `@` goes whole), a value
  assigned to a credential name in any of the forms logs use (`k=v`, `k: v`,
  `"k": "v"`, quoted values), PEM private keys of every
  type (to the end of the text when cut short), MSN1 licence keys, PHC
  password hashes, JWTs, AWS, GitHub and GitLab
  tokens, US SSNs, email addresses and Luhn-valid card numbers (also when
  printed in card groups joined by dots, slashes, repeated spaces or Unicode
  dashes). The name stays: `password=[REDACTED]`.
- `Cause` is `String` plus a credential named in prose (`community public
  refused`). It is for error text, and is the scrubber a product hands
  `apierr.Resolver`. Ordinary messages do not get it, or "token refresh failed"
  would lose a word.
- `Values` removes secret values the product knows, verbatim, Go-quoted,
  JSON-escaped and URL-escaped, in one longest-first pass; a secret shorter
  than four bytes only as a whole token.
- `Key` is the one credential matcher, for attribute, map and header keys and
  for the name of every `name=value` pair `String` finds. The key is split at
  punctuation and camelCase; unambiguous words (password, secret, token, pwd,
  apikey, ...) match anywhere in it, so `passwords`, `dbPasswordHash` and
  `sessionid` do; short ambiguous ones (pin, otp, auth) only as a whole word,
  so `userPin` does and `spinner`, `author` and `oauth_provider` do not.
  In free text only the last dot-separated part of a name is judged, and a
  name that ends a path is a file name, so `auth.example.com:8443` and
  `/etc/niac/tokens.json: no such file` keep their text.
- `Value`, `Map` and `Headers` cover structured data and fail closed: maps,
  `url.Values` and slices are walked recursively (to a depth bound), a
  `*url.URL` loses its password, bytes and named string types are rendered and
  passed through `String`, `json.RawMessage` is decoded, a struct is rendered through encoding/json and
  walked so a field naming a secret is replaced, and a value that cannot be
  rendered is replaced whole. Only a bool, duration or time under a sensitive
  key is kept; a number can be a PIN. A value whose `Error`, `String` or
  `MarshalJSON` panics is replaced, so a log call never panics, and integers
  in a rendered struct keep their exact value.
- `Handler` applies all of it to every slog record, resolving `LogValuer`s
  first, and replaces every attribute under a group whose name is a sensitive
  key. Every function is idempotent, because a cause scrubbed for one line is
  often logged again through the handler.

A product whose old redaction named more fields than the shared vocabulary
does makes a `redact.New(redact.Options{Names, ValueKeyNames})` redactor
with those names and uses its methods and `NewHandler`, so no adoption
redacts less than the copy it replaces. `Names` apply everywhere;
`ValueKeyNames` only to keys inside a logged map or struct, which is how
seed and stem keep redacting every map field containing "key" without
hiding the config and cache keys they log as attributes. The package-level
functions are a redactor with no extra names.

`pkg/logsetup` builds the base handler: `ParseLevel` and `ParseFormat` (an
unknown value is an error, not a silent "info"), and `NewHandler`, a text or
JSON handler wrapped in `redact.Handler`. It returns the handler and never
installs it.

What stays in each product: which secret values it knows (niac's
`support.Secrets(cfg)`), its stream, audit and SSE tees (inside the redactor),
log rotation, environment variable names and field renames.

## Consequences

- One redaction contract and one test table, carrying every case seed, stem
  and niac had. A change to what is redacted is made once and released.
- niac and trellis gain handler-level redaction. An attribute whose key names
  a secret (`session`, `auth`, `token`, ...) now logs as `[REDACTED]`, so a
  product logs a non-secret under a key that does not name one.
- A name that contains a credential word is now redacted where the old copies
  kept it (`password_hash`, `token_count`). A client ID is not a credential (it
  is a public identifier), so `client_id=` is no longer redacted in free text.
- seed stops redacting Luhn-invalid digit runs and the word after "basic";
  seed and stem keep the credential's name and the scheme word
  (`Bearer [REDACTED]`). Map keys are matched by the same rule as attribute
  keys, so a map key that merely contains "key" (`key_id`) is no longer
  redacted.
- A struct logged with `slog.Any` is now rendered as a JSON object rather than
  passed to the sink as it is, and a number under a sensitive key
  (`tokenCount`) is replaced, so a product logs a count under a key that does
  not name a secret.
