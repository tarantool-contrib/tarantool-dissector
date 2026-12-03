# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Wireshark 5.x support, verified: the test suite passes on Wireshark 5.0.0
  built with Lua 5.5, for both install forms, with no changes to the dissector.
  CI gains a Wireshark 5.x leg, which installs the latest Wireshark release from
  Homebrew, and every leg now fails if its tshark is not of the Wireshark
  version series the leg is named after.
- A CI leg for the latest Wireshark 4.x, 4.6 from the Wireshark developers'
  stable PPA, built with Lua 5.4. Until now CI tested 4.x on noble's 4.2 only.
- A README section on the Wireshark 5 features that work with the dissector's
  fields: the Distribution dialog, packet tagging (with a ready `tagrules.jsonc`
  for slow, failed and unanswered requests), per-packet process information and
  the Lua debugger.

## [0.1.1] - 2026-07-31

### Added

- Request/response linking, for both protocol generations. A request carries a
  generated `tnt.response_in` pointing at the frame that answered it, a response
  a `tnt.request_in` pointing back, so a click jumps between the two.
- `tnt.reply_time`, the elapsed time between a request and its reply, filterable
  like any other field (`tnt.reply_time > 0.01`).
- A "No reply seen for this request" expert warning on a request the capture
  never answers.

  Pairing is scoped to a connection and direction and keyed by sync; same-key
  PDUs pair in order, which is what legacy 1.5 needs, since its clients leave
  `req_id` at 0. A `CHUNK` push links back without closing the request. Relayed
  replication rows and `watch`/`unwatch`/`event`, which are never answered, take
  no part in it. Because a request learns its reply only once the capture has
  been read past it, the forward link and the warning appear in the GUI and under
  `tshark -2`; a response links back immediately, one pass or two.

## [0.1.0] - 2026-07-24

### Added

- First release: a Lua dissector for Tarantool's IProto binary protocol,
  detecting the wire format per PDU so one capture decodes both generations —
  modern MsgPack IProto (1.6 – 3.x) and the legacy ≤ 1.5 binary protocol.
- Two interchangeable install forms that decode identically: the self-contained
  `tarantool.dissector.lua` attached to the release, and the modular `src/` tree
  run through the `tarantool.lua` loader.
- Modern decoding: DML, `call`/`eval`, SQL (`execute`, `prepare`), interactive
  transactions over streams, `auth`/`id`/`ping`, event watchers, replication and
  Raft, `insert_arrow`, and the structured `MP_ERROR` stack rendered as named
  frames.
- Legacy decoding: the full ≤ 1.5 request/response set, with direction taken from
  the configured server ports and typeless fields rendered as string, integer or
  blob.
- MsgPack extension types decoded to real values (`decimal`, `uuid`, `datetime`,
  `interval`); opaque ones shown as a labelled blob. Unsigned 64-bit values stay
  exact and `box.NULL` keeps arrays dense.
- Display filter fields: `tnt.type`, `tnt.request`, `tnt.sync`,
  `tnt.schema_version`, `tnt.stream_id`, `tnt.response`.
- Preferences: an enable/disable toggle and a TCP port range, so a whole cluster
  can be decoded without `Decode As`.
- TCP reassembly of PDUs split across segments, and several pipelined PDUs in one
  segment.

[Unreleased]: https://github.com/bigbes/tarantool-dissector/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/bigbes/tarantool-dissector/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/bigbes/tarantool-dissector/releases/tag/v0.1.0
