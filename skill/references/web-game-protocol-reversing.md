# Reversing a Web Game's Wire Protocol from its Bundle

Applies to browser games whose client is a minified/obfuscated ES-module bundle (H5, WebGL
or canvas). The deliverable is usually a protocol spec plus a reimplementation that can talk
to the live server — not a decompiled listing.

## 1. Crawl the whole module graph, then deobfuscate BEFORE grepping

The entry (`src/main.js`, `portal-main.js`) only imports the rest. Fetch every import
recursively (`import ... from './chunk-XXXX.js'`, `import('...')`) and keep the relative
paths as local filenames.

Strings in a `javascript-obfuscator` bundle live in a per-chunk string array and are fetched
by index (`b(0x2a04)`), so grepping the raw bundle for `/api/login`, `WebSocket` or
`Heartbeat` returns nothing. Deobfuscate every chunk first, into a parallel tree, then grep
the tree. Use this skill's `scripts/deob_js_stringarray.py` (Python stdlib plus Node syntax check). It recognizes only the documented unrotated base64 shape; unsupported chunks are copied unchanged. Read recognition counts and inspect remaining chunks separately.

The custom base64 alphabet is **permuted** (`abcdefghijklmnopqrstuvwxyzABC...` instead of the
standard `ABC...abc...`), so an off-the-shelf base64 decode yields garbage. The array
function and decode offset differ per chunk — decode each file with its own parameters,
never a table extracted from `main`.

After substitution, chunk boundaries still matter: a symbol you saw in one chunk
(`b1()`, `aj()`) is an import alias — read that chunk's `import{a as b1}from'./chunk-X.js'`
and go look at `chunk-X`.

## 2. Locate the protocol layer

Grep the deobfuscated tree for the pieces, in this order:

| What | Look for |
|---|---|
| Opcode tables | a tiny chunk with `Object.freeze({'Hello':1,'Walk':0x274d,...})` and a second table for server→client |
| Framing | the socket class: `new WebSocket`, `binaryType='arraybuffer'`, `onmessage` pushing into a queue |
| Parse loop | a `pump()`-style function reading the length prefix, then the opcode, then dispatching |
| Writer/reader | classes with `['u8']/['u16']/['i16']/['i32']/['f64']/['str']` and a `bad`/`left` overrun guard |
| Per-op handlers | `socket.on(S2C['EntityWalk'], r => {...})` — the reader calls give the payload layout in order |
| Outbound builders | `socket.send(C2S['Walk'], w => w.i16(x).i16(y)...)` — the writer calls give the layout |

Minified class names are per-module, so never chase the name from `main`; search the whole
tree for a distinctive method (`['begin'](`, `getUint16`, `['bytes'](){`).

## 3. Endianness: DataView defaults to BIG-endian

`DataView.setUint16(pos, v)` / `getUint16(pos)` with no third argument are **big-endian**.
A bundle that omits `littleEndian` is BE on the wire, whatever the platform. Do not assume
network-LE because "games are LE" — read whether the call passes `true`.

Getting this wrong is silent until it hits a real server: every field parses, nothing matches.
So verify with the live endpoint (next section) instead of reasoning about it.

## 4. A bounded framing probe (when live probing is in scope): send the first packet to the real server

Check `typeof WebSocket` on the selected Node runtime before using this example; older builds may require a flag or library:

```js
const ws = new WebSocket('wss://host/ws');
ws.binaryType = 'arraybuffer';
ws.onopen = () => ws.send(Buffer.from(hex, 'hex'));
ws.onmessage = e => { const b = Buffer.from(e.data); /* walk the length prefix */ };
```

Send the handshake packet (login/hello) with a junk token and read the reply:

- **length / format error** (`sai độ dài`, "bad packet", immediate close) → framing wrong:
  endianness, header size, or string prefix is off.
- **auth / session error** (`hết hạn`, "invalid token", `Kick`) → framing and the handshake
  layout reached at least an authentication-related handler. This supports framing compatibility but does not prove every field is correct.

The message text changing between two attempts is the discriminator — a server that fails to
parse usually closes without a structured body. Errors are often localised Vietnamese/Chinese
text; decode as UTF-8 rather than guessing from hex.

## 4b. The same oracle applies to the HTTP auth chain

A `401` from the login endpoint is not evidence that the account is dead. Prove the request
shape first: re-send the same call with one required field removed (or empty). A well-built
API answers `400` with a validation message (`Dữ liệu gửi lên không hợp lệ`, "invalid data")
while the correct-shaped call answers `401` with a credential message. Different error class
= evidence about validation ordering, not proof that credentials are wrong. Identical errors may come from a gateway or a shared error handler; inspect the client contract and captured response before bisecting further.

Do this before telling the user their credentials are wrong, and say which of the two you
proved. Check for client-side transformation too (password hashing, `?o=`/`dt` flags read from
`location.search`, a `hints` fingerprint object) by reading the API client function rather than
assuming the form posts a bare body — absence of those strings alone does not prove plaintext transmission: aliases, imports and dynamic code may hide a transform. Trace the actual request builder.

When the account lives in a separate identity service (a `…/register?utm_source=` URL in the
bundle), the portal endpoint only proxies it; an unmigrated account fails identically to a
wrong password and you cannot distinguish the two from responses alone. Report the ambiguity
and let the user try the web login once.

A `200 {"ok":true}` can still be missing the field the client code names. Legacy example: one portal answered
`{ok, account, session, expiresIn:300}` while the bundle's own variable is called `token`, so
`resp["token"]` raises `KeyError` on a perfectly good login. Inspect the live response's keys without logging secret values
before writing the accessor, then accept both (`resp.get("token") or resp.get("session")`).
A short `expiresIn` (300 s) also means the entire login → ticket → WS handshake has to run in
one continuous pass — never cache the session between attempts, and re-login instead of
reusing a stale one.

## 4c. A correct handshake does not mean correct parsers

Framing plus the first packet can be right while every other per-op layout is wrong, and a
wrong layout almost never throws: `u8`/`str` reads happily return something, and an optional
tail read from the wrong offset yields `''` or a plausible number. Guessed layouts therefore
look like working code.

- Write each parser from its handler source (`socket.on(S2C[...], r => {...})`), field by
  field, and keep the source's conditional reads: optional trailing fields are read only when
  `left > 0` (`[u8 gm]`, `[u8 tint]`, `[u8 autoRelog]`, optional `i16 x,y` on death).
- A layout missing a leading field shifts everything after it — a notice packet usually starts
  with `u8 type` before the text, and without it the text decodes as empty.
- Confirm every parser against one captured live session: notices must print real game text,
  entity counts must match what the client shows on screen. This is where the wrong layouts
  surface, and it is cheaper than re-deriving them from the source later.
- Enum values are not trustworthy by position either: an exported constant group ordered
  `1,2,3` does not prove kind 1 is an NPC. Label them from live entities by name, level and HP
  (here kind 1 = other players, kind 3 = monsters), then encode that mapping as named
  constants instead of bare numbers at the call sites.

## 5. Cross-verify every codec against the game's own function

Reimplement the codec in Python, then run the *original* minified function in Node with a
byte-collecting writer and diff hex output across several sizes (1,2,3,5,6 steps — odd and
even to exercise nibble packing). Byte-identical output at every size is the proof; a
passing round-trip inside your own implementation only proves self-consistency.

Use the same endianness in the harness writer as the real one, or the diff fails for the
wrong reason.

## 6. Check these before building a client on top

- **Anti-cheat telemetry:** search for a log packet sent next to stack inspection
  (`ClientLog`-style opcode, string concat of stack origins, checks that `send`/`flush` are
  still the originals). If present, monkey-patching the socket object inside the page is
  reported; an external client avoids it.
- **Client-side rate limits:** a `Map` of opcode → minimum interval that makes `sendNow`
  return false and rewind the buffer. Exceeding it drops packets silently — mirror the
  budgets or the client will appear to do nothing.
- **Heartbeat:** interval comes from a constant near the socket class (`0x4e20` = 20 s);
  servers close idle sockets.
- **Multi-packet frames:** one WS frame can carry several packets; loop until the frame is
  exhausted instead of parsing once.
- **Auth chain:** the game token is usually minted by a per-server HTTP API from a portal
  ticket (portal `/login` → `/ticket` → `{server.http}/api/login {ticket}`). Map that chain
  too, or the WS client has nothing to send in the handshake. The server list endpoint
  (`/servers`) is normally public and already carries each server's `http` and `ws` URLs, so
  no guessing about hostnames.

## 6b. Wiring the reimplementation (Python)

`websockets` kwarg names move between releases — this host's 13.1 build rejects
`additional_headers` and wants `origin=` / `user_agent_header=`. Read
`inspect.signature(websockets.connect)` once instead of guessing. A legacy endpoint accepted a bare Node connection; other endpoints can enforce Origin. Preserve required headers from the observed contract.

If the observed protocol requires an application Heartbeat, reproduce it. Disable transport pings only when evidence shows they interfere; the two keep-alive mechanisms can coexist. Structure the client as one read loop plus
two tasks — heartbeat and the decision loop — and tear both down in `finally`; treat the
`Kick`/close packet as the stop signal rather than an exception.

Test the runtime without credentials by pointing it at the live endpoint with a junk token: a
clean `connect → Hello → Kick(reason) → exit 0` run proves connect, framing, dispatch, teardown
and logging in one shot. Unit-test the decision loop offline by seeding a fake entity store and
a stub socket that records sends, then decode the recorded bytes back with your own parser.

## 6c. Acting on a live account

Separate reading from acting, and gate the send path from the first line of code. Three modes,
in this order:

1. `--dry --limit N` — handshake and bounded capture, then exit. Proves connect, framing,
   dispatch, teardown, and every parser against real traffic.
2. `--shadow` — the decision loop runs on real state, and every action packet (`Walk`,
   `Attack`, `Stop`, `Transport`) is logged and dropped instead of sent. Proves target
   selection, path building and cadence without touching the character.
3. Live sends, only after the shadowed decisions read correctly on screen.

A live character carries death, durability and PK consequences the user did not agree to spend
on a test, so never start attacking to "see if it works".

Implementation trap: with a per-packet dry counter inside the frame loop, break out of the
*inner* op loop as well — one frame carrying 30 packets otherwise logs "limit reached" 30
times and never exits.

## 7. Report shape

Ship: a `PROTOCOL.md` spec (framing, opcode tables, per-op payload layouts, throttle and
anti-cheat notes), a reference module implementing writer/reader + builders/parsers, and a
login-chain module. State explicitly which claims were proven live (server reply, byte-diff)
and which remain static-only.
