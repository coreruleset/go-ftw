# 3. HTTP/2 support: an abuse-capable client built on x/net framing primitives

Date: 2026-12-22

## Status

Proposed

## Context

[#556](https://github.com/coreruleset/go-ftw/issues/556) asks whether go-ftw can send HTTP/2
requests. More and more CRS tests concern HTTP/2 behaviour, and a WAF that only sees HTTP/1.1
during regression tests can still be wrong about requests that arrive over HTTP/2. The issue sets
three constraints:

- do not write an HTTP/2 client from scratch;
- `Content-Length` handling differs in HTTP/2 (the header is optional);
- the HTTP/2 front end downgrading to HTTP/1.1 towards the backend is out of scope.

In a comment, a contributor argues that request smuggling and desync bugs in proxies and parsers
make protocol-level HTTP/2 testing worth having. The comment cites a CVE count and specific CVE IDs;
this ADR does not rely on those numbers. A concrete case that has been checked is
[coreruleset#4863](https://github.com/coreruleset/coreruleset/issues/4863): host-dependent CRS rules
break on nginx over HTTP/3 because `Host` is normalised into `:authority`. HTTP/2 has the same
`Host`/`:authority` split. A maintainer asked for an ADR before any implementation, and this is it.

### How go-ftw sends requests today

go-ftw does not use `net/http` to send requests, and that is what makes it useful.
`ftwhttp.BuildRequest` (`ftwhttp/request.go`) writes the request line, headers and body as bytes,
exactly as the test describes them. `Connection.Request` (`ftwhttp/connection.go`) writes those
bytes to a plain `net.Conn` or `tls.Conn`. `encoded_request` bypasses even that: base64-decoded
bytes go out unchanged. The response is read with `http.ReadResponse`, and the raw bytes are kept
in `Response.RAW`, which `response_contains` searches (`runner/run.go`, `checkResult`). Each stage
opens a new connection. Outside cloud mode, every stage is bracketed by HTTP/1.1 log-marker
requests (`buildMarkerRequest`, `Version: "HTTP/1.1"` hard-coded).

HTTP/2 support therefore has to keep the property tests depend on: **the test author decides
what goes on the wire, including things a conforming client would refuse to send.**

### What "abuse" means for HTTP/2

The capabilities below are what an abuse-capable HTTP/2 client needs. They are the yardstick for
the options that follow.

| Layer      | Examples a test may need to send                                                                                                                                                                                                                                                                                                                         |
|------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Fields     | upper-case field names; CR, LF, NUL, `:` or whitespace in names or values; connection-specific headers (`Connection`, `Transfer-Encoding: chunked`, `Keep-Alive`, `Upgrade`, `TE` other than `trailers`); `Content-Length` that disagrees with the DATA length, or appears twice; `:authority` and `Host` that disagree; `cookie` split into several fields |
| Pseudo     | missing, duplicated or unknown (`:foo`) pseudo-headers; pseudo-headers after regular fields or in trailers; `:path` without a leading `/`, with spaces or a fragment; `:method` containing spaces; `:protocol` outside CONNECT                                                                                                                         |
| HPACK      | the same payload as a Huffman-coded and as a plain literal (the WAF has to decode both); never-indexed and without-indexing literals; dynamic-table references; table-size updates; invalid Huffman padding                                                                                                                                       |
| Framing    | a header block split across CONTINUATION frames; padded HEADERS or DATA; a body split into many small DATA frames; END_STREAM on trailers; RST_STREAM mid-body; frames on unexpected streams                                                                                                                                                        |
| Connection | TLS with ALPN `h2`; cleartext h2c with prior knowledge; h2c through `Upgrade: h2c` from HTTP/1.1 (deprecated by RFC 9113, but deployed and a known smuggling vector)                                                                                                                                                                              |

Load and denial-of-service patterns (rapid reset, CONTINUATION floods, many concurrent streams)
are not on the list. They test a server's resource handling, not whether WAF rules fire, and are
out of scope for go-ftw.

### Constraints

1. **Malformed input must be expressible.** A client that validates or normalises before
   sending cannot support the table above.
2. **HTTP/1.1 behaviour does not change.** HTTP/2 is opt-in, and no existing test changes its
   meaning.
3. **`version` cannot select the protocol.** `version` is written verbatim into the HTTP/1.1
   request line, and CRS uses it for abuse already. `920430.yaml` sends `version: "HTTP/2"`,
   `"HTTP/0.9"`, `""`, `"TEST"` and `HTTP/4.0` as HTTP/1.1 requests. Making `"HTTP/2"` switch
   protocols would silently change those tests.
4. **The Go upstream has moved.** `golang.org/x/net/http2/README.md` (v0.64.0) says: "As of Go
   1.27, the source of truth has moved to the standard library package
   net/http/internal/http2 … Only critical bug fixes and security fixes will be backported to
   x/net." `http2/transport.go` now carries `//go:build !(go1.27 && !http2legacy)`. On Go ≥ 1.27,
   x/net's `http2.Transport` is a wrapper around `net/http`. `go.mod` pins toolchain go1.26.12,
   while a developer on Go 1.27 runs the wrapper, so the same code takes different transport paths
   depending on the toolchain. `http2/frame.go` and `http2/hpack` have no build constraints and
   remain exported and compiled on every Go version.
5. **The test schema lives in another module.** Any new test field is a change to
   `github.com/coreruleset/ftw-tests-schema/v3` (currently v3.0.1), which needs its own release
   before go-ftw can use it.

### Non-goals

- What a proxy does after it receives HTTP/2, including the downgrade to HTTP/1.1 (excluded by the
  issue). go-ftw controls the client side; WAF logs show the result.
- HTTP/3. HTTP/3 runs over QUIC with QPACK and needs a different stack. It gets its own ADR if
  wanted; coreruleset#4863 is the motivating case.
- Concurrency, multiplexing and load (see the
  [benchmark mode ADR](0001-benchmark-mode.md)).

## Options

Cost figures are rough estimates for one developer who knows go-ftw and has worked with HTTP/2.
They cover production code and tests, not CRS-side test writing. LoC counts for upstream code were
measured in `golang.org/x/net@v0.64.0`.

### Option A: use the stock Go HTTP/2 transport

Enable HTTP/2 through `net/http` (`Transport.Protocols`, plus `SetUnencryptedHTTP2` for h2c,
Go ≥ 1.24) or `x/net/http2.Transport`, as an opt-in per test or per run.

- **Can express:** well-formed requests only. `internal/httpcommon/request.go` returns an error
  for any name or value that fails `httpguts.ValidHeaderFieldName`/`ValidHeaderFieldValue`, and
  for an invalid `:path`. It silently drops `Connection`, `Proxy-Connection`,
  `Transfer-Encoding`, `Upgrade` and `Keep-Alive`. It replaces `Host` with `:authority`,
  computes `Content-Length` from the body, generates the pseudo-headers itself and lowercases
  names. It keeps at most one `User-Agent`. Unless disabled, `net/http` also adds
  `accept-encoding: gzip` and a default `user-agent`. None of the rows in the abuse table can be
  sent, and HPACK and framing choices are not exposed.
- **Pros:** smallest change; a mature, maintained implementation; correct flow control, SETTINGS
  and GOAWAY handling come for free. It is enough to check that a rule behaves the same when a
  well-formed request arrives over HTTP/2, the issue commenter's first goal.
- **Cons:**
  - Fails constraint 1 completely.
  - Normalisation changes what the WAF sees compared with the test definition, without telling
    the test author.
  - Behaviour depends on the Go toolchain (constraint 4).
  - Adding abuse support later means a second HTTP/2 stack alongside this one.
  - Two response paths: `net/http` returns a parsed `*http.Response` and no raw bytes, so
    `Response.RAW` has to be synthesised anyway.
- **Cost:** ~300–500 LoC plus tests, about 1 week including schema plumbing. Low ongoing cost
  until abuse is needed; then Option B's full cost comes on top.

### Option B: own minimal client on `x/net/http2.Framer` and `hpack` (recommended)

Write a small, single-stream HTTP/2 client in go-ftw on two exported low-level x/net building
blocks:

- `http2.Framer` writes and reads frames. `Framer.AllowIllegalWrites` exists to "permit the
  Framer's Write methods to write frames that do not conform to the HTTP/2 spec".
  `WriteRawFrame` sends any frame type, flags, stream ID and payload. `WriteHeaders` accepts an
  arbitrary `BlockFragment`, padding and the END_STREAM/END_HEADERS flags. `WriteContinuation`
  splits blocks however the caller likes.
- `hpack.Encoder.WriteField` does no validation of names or values. `hpack.Decoder` decodes
  responses.

The stock encoder chooses Huffman coding by itself (`appendHpackString` uses it whenever it is
shorter), indexes every field that fits the dynamic table unless it is `Sensitive`, and offers no
per-field choice of "literal without indexing". Forcing those choices needs a small HPACK emitter
in go-ftw (~200–300 LoC). It builds on the exported `AppendHuffmanString` and
`HuffmanEncodeLength` and on RFC 7541's integer and literal encodings. HPACK and Huffman are not
reimplemented.

The client is responsible for:

- the connection preface and SETTINGS;
- ACKing the server's SETTINGS and PING;
- sending WINDOW_UPDATE so large response bodies arrive;
- respecting the server's send window, unless a test overrides it;
- collecting HEADERS, CONTINUATION, DATA and trailers for its stream into a response;
- reporting RST_STREAM and GOAWAY as errors.

go-ftw needs one request per connection (or two after an h2c upgrade), so there is no connection
pool, stream multiplexing or priority scheduling. That is where most of a general-purpose
transport's complexity lives.

- **Can express:** every row of the abuse table.
- **Pros:**
  - Meets all constraints.
  - One HTTP/2 stack serves both well-formed and abusive tests. Well-formed is just the default
    of the request builder, the same split as `autocomplete_headers` for HTTP/1.1.
  - Same toolchain behaviour on Go 1.26 and 1.27, because frame.go and hpack carry no build
    constraints.
  - Small dependency surface; x/net is already a direct dependency.
  - Proven approach: the HTTP/2 conformance tester h2spec (`spec/connection.go`) and the smuggling
    scanner http2smugl (`http2.go`) both build on `http2.Framer`.
- **Cons:**
  - go-ftw owns ~1.5–2.5k LoC of protocol code: connection state handling, flow control and
    error mapping.
  - Bugs in that code can look like WAF behaviour, so it needs good unit tests against a fake
    server that records frames.
  - x/net now gets only critical and security fixes (constraint 4), so Framer and hpack are
    frozen rather than maintained. Fallback if they are ever deprecated or removed: vendor them
    (BSD-3-Clause; `frame.go` 1,887 lines, `hpack` 1,788 lines without tests). That is bounded
    work with no upstream to follow.
- **Cost:**
  - Phase 1: ALPN and prior-knowledge connections, well-formed defaults, field-level abuse
    through an ordered field list, response mapping, a run-level switch, and markers. ~1,200–1,800
    LoC plus a similar amount of tests, 2–3 weeks.
  - Phase 2: HPACK emitter, framing controls, h2c upgrade, raw frames (Option E). ~500–800 LoC,
    1–2 weeks.
  - Ongoing: low. Changes come from go-ftw's own needs, not from upstream churn.

### Option C: fork the Go HTTP/2 transport and strip its validation

Copy x/net's client transport into go-ftw, remove the checks in `httpcommon`, and add hooks for
abuse.

- **Can express:** field-level abuse once validation is removed. Framing and HPACK control still
  need new hooks. The transport has a connection pool, a multiplexing read loop, a write scheduler
  and its own HPACK encoder use, so those hooks are invasive.
- **Pros:** full protocol machinery from day one; behaviour starts identical to a real-world Go
  client.
- **Cons:**
  - Large copy: `transport.go` (3,084 lines), `transport_common.go` (516), `internal/httpcommon`
    (~800), plus flow control, pipes, buffers, write scheduling and error types.
  - The copy comes from the legacy line. New development happens in
    `net/http/internal/http2`, which cannot be imported. Forking the standard library version
    instead ties go-ftw to a specific Go release and its other internal packages.
  - Security fixes have to be ported by hand, and license notices kept.
  - Frame-level abuse still needs Option B's work, now inside code go-ftw did not write.
  - Pays the most for the least control.
- **Cost:** 2–4 weeks to fork, strip and add hooks, plus Option B-sized work for framing control.
  High ongoing cost: every upstream security release needs a review and possibly a backport.

### Option D: write HTTP/2 from scratch, including framing and HPACK

- **Can express:** everything.
- **Pros:** no external dependency for the protocol.
- **Cons:**
  - Reimplements the HPACK static and dynamic tables, the Huffman code (RFC 7541 Appendix B) and
    the frame codec. Option B gets all of that, already tested, from x/net.
  - No capability gain over B, because `AllowIllegalWrites` already lifts the restrictions that
    matter.
  - Higher risk of decoding responses wrongly.
  - The issue rules it out explicitly.
- **Cost:** 6–10 weeks; ongoing ownership of all protocol code.

### Option E: raw-frame escape hatch only

Extend `encoded_request` to HTTP/2: base64 bytes written to an h2 connection unchanged, with go-ftw
only reading and decoding the response.

- **Can express:** everything, byte by byte.
- **Pros:** tiny (~200–400 LoC, a few days); mirrors the existing HTTP/1.1 escape hatch.
- **Cons:**
  - Test authors have to hand-assemble frame headers and HPACK blocks, Huffman included.
  - Such tests cannot be reviewed in CRS pull requests and are easy to get wrong.
  - Not usable as the main interface.
- **Cost:** included in Option B, phase 2. Not viable alone.

### Option F: drive an external tool (curl, nghttp2, h2spec)

- **Pros:** no protocol code in go-ftw.
- **Cons:**
  - curl and nghttp2 validate and normalise like Option A.
  - h2spec runs fixed conformance cases and does not take arbitrary requests.
  - Adds runtime dependencies to what ships as a single static binary.
  - Integration with log markers, round-trip timing, `expect_error` and response checks becomes
    process and output parsing.
- **Cost:** low to start, high friction afterwards. Rejected.

### Summary

| Option                  | Abuse coverage                            | Initial cost              | Ongoing cost                                 | Toolchain-independent      |
|-------------------------|-------------------------------------------|---------------------------|----------------------------------------------|----------------------------|
| A: stock transport      | none                                      | ~1 week                   | low (B on top later)                         | no                         |
| **B: Framer + hpack**   | **full**                                  | **3–5 weeks, 2 phases**   | **low**                                      | **yes**                    |
| C: fork transport       | field-level; framing needs B-like work    | 2–4 weeks + B-sized work  | high (manual security backports)             | yes, but frozen on legacy  |
| D: from scratch         | full                                      | 6–10 weeks                | high                                         | yes                        |
| E: raw frames only      | full, unusable for authors                | days                      | low                                          | yes                        |
| F: external tool        | none to fixed cases                       | low                       | high friction, runtime deps                  | n/a                        |

## Decision

Proposed: implement **Option B**, with **Option E** as its lowest layer, in two phases. Keep
HTTP/1.1 as the default and leave the HTTP/1.1 code path untouched.

### Design outline

The details below are proposals to settle in implementation PRs, not part of the decision itself.

- **Package.** A new package (e.g. `ftwhttp/h2`) that owns the HTTP/2 connection. `ftwhttp.Client`
  chooses between the existing `Connection` and the HTTP/2 one per stage. Both return the same
  `ftwhttp.Response`, so the runner and checks barely change.
- **Selecting HTTP/2.** A new optional `Input` field in ftw-tests-schema, separate from `version`
  (constraint 3). It selects the protocol (`HTTP/1.1` default, `HTTP/2`) and the h2 connection
  mode: ALPN for `https`, prior knowledge or upgrade for `http`. Field names are left to the
  schema PR; the change is additive (a v3 minor release).
- **Run-level switch.** A CLI and config option (e.g. `--http-version 2`) runs every test that
  does not pin a protocol over HTTP/2. Running the existing CRS suite unchanged over HTTP/2 is the
  cheapest large win: it checks that rules behave the same, the issue commenter's first goal,
  without writing new tests. Tests that use `encoded_request` keep HTTP/1.1 unless they ask for h2.
- **Request model.** HTTP/2 requests are an ordered list of fields in which pseudo-headers are
  ordinary entries (names starting with `:`), plus body and trailers. The existing ordered
  `headers` list can carry pseudo-headers as they are, so most tests need no new syntax.
  - `autocomplete_headers: true`:
    - generate the missing `:method`, `:scheme`, `:path` and `:authority` from `method`, `uri`,
      `protocol` and the `Host` header;
    - lowercase names;
    - do not add `Connection: close`, which is illegal in HTTP/2;
    - add `Content-Length` under the same conditions as HTTP/1.1, so CRS's `Content-Length` rules
      keep their meaning;
    - see the open questions for `Host`.
  - `autocomplete_headers: false`: send exactly the listed fields in the listed order, with no
    pseudo-headers added.
  - Phase 2 adds optional per-request controls: HPACK encoding (Huffman auto/always/never;
    indexing auto/never-indexed/without-indexing), the header-block split size for CONTINUATION,
    the DATA chunk size, padding, and where END_STREAM is set.
- **Raw mode (Option E).** Under HTTP/2, `encoded_request` is written unchanged after the TLS or
  TCP connection is set up. The test supplies the preface and SETTINGS itself. While reading, the
  client still ACKs SETTINGS and PING so that servers do not time out.
- **Response mapping.**
  - `Response.Parsed` is an `http.Response` with `ProtoMajor: 2` and the status from `:status`.
  - `Response.RAW` is a synthesised text rendering (`HTTP/2 <status>`, `name: value` lines, a
    blank line, the body), so `response_contains` works unchanged.
  - RST_STREAM or GOAWAY before a complete response becomes an error that names the HTTP/2 error
    code, so `expect_error` works.
- **Log markers.** Marker requests use the same protocol and mode as the stage they bracket,
  because an h2c-only endpoint rejects HTTP/1.1.
- **TLS.** `dial` gains `NextProtos: ["h2"]` for HTTP/2 stages. A server that does not select `h2`
  produces a clear error rather than a silent fallback to HTTP/1.1.
- **Testing go-ftw itself.**
  - Unit tests run against an in-process fake server built on `http2.Framer`. It records the
    frames it receives, so tests can assert on bytes and on frame sequences, and it can reply
    with RST_STREAM or GOAWAY on demand.
  - Integration tests use `net/http` servers with HTTP/2 over TLS and with unencrypted HTTP/2
    enabled.
  - Verifying WAF rules over HTTP/2 also needs an HTTP/2-capable front end (Apache `mod_http2` or
    nginx) in the CRS test environment. That is CRS-side work, outside this ADR.

### Phasing

1. **Phase 1:**
   - prior-knowledge h2c and TLS with ALPN connections;
   - well-formed defaults;
   - field-level abuse through the ordered field list;
   - response mapping;
   - the run-level switch and protocol-aware markers;
   - the schema release.
2. **Phase 2:**
   - the HPACK emitter and framing controls;
   - h2c upgrade from HTTP/1.1;
   - `encoded_request` over HTTP/2.

Phase 1 is useful on its own: it covers the "same rules, different protocol" case and most
field-level smuggling primitives.

## Consequences

**Positive:**

- go-ftw can test WAF behaviour over HTTP/2, both for well-formed traffic and at the protocol
  level, on the same terms as HTTP/1.1: the test decides what goes on the wire.
- The existing CRS suite can run over HTTP/2 without new tests.
- Behaviour does not depend on the Go toolchain version.

**Negative:**

- go-ftw takes on its own HTTP/2 client code (estimated 1.5–2.5k LoC plus tests).
- A bug there can be mistaken for a WAF bug, so the fake-server unit tests are a requirement,
  not an optional extra.
- Test authors need to learn which fields mean what under HTTP/2. The documentation has to cover
  pseudo-headers and how `autocomplete_headers` differs between the protocols.

**Neutral:**

- One more schema release.
- `Response.RAW` for HTTP/2 is a rendering, not the bytes on the wire, which are binary frames.
  The documentation needs to say so.
- The Framer and hpack APIs are frozen upstream. Vendoring them is the documented fallback.

## Open questions

- With `autocomplete_headers: true`, should a `Host` header be turned into `:authority` and then
  removed, kept alongside it, or kept only when it differs? Clients behave differently here, and
  coreruleset#4863 shows that rules depend on it. A reasonable default is to derive `:authority`
  from `Host` and drop `Host`, with `autocomplete_headers: false` for tests that need both.
- If the server does not select `h2` through ALPN, should the stage fail, or should it fall back to
  HTTP/1.1 behind a flag?
- Should the run-level switch skip tests whose `version` is not `HTTP/1.1`, such as `920430`?
  Those tests are about the HTTP/1.1 request line and have no HTTP/2 equivalent.
- Should go-ftw provide a test-side way to express raw frames other than base64? For example, a
  small YAML list of `{type, flags, stream, payload}` would sit between the structured request and
  `encoded_request`.
