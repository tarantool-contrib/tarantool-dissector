-- Shared dissector core: the Proto, header fields, port/enabled preferences,
-- greeting, the main-loop factory and registration. The modern/legacy decoders
-- and the entry point build on this.
--
-- The Proto is created by M.init(slug, desc), which the entry point calls (with
-- name "tarantool") BEFORE requiring the decoder modules -- they capture
-- M.proto/M.pf at load time. The parameter is kept generic so alternate entry
-- points could register the core under a different name.

local M = {}

-- Set by M.init; the closures below capture these names as upvalues, so they
-- see the values init assigns.
local proto
local pf
local ef_no_reply

-- Request reassembly: returns nil so the caller stops and TCP redelivers more.
local function need_more(pinfo, offset, more)
	if pinfo.can_desegment > 0 then
		pinfo.desegment_offset = offset
		pinfo.desegment_len = more
	end
	return nil
end
M.need_more = need_more

local GREETING_SIZE = 128
local GREETING_SALT_OFFSET = 64
local GREETING_SALT_SIZE = 44

local function dissect_greeting(tvb, pinfo, tree, offset)
	local available = tvb:len() - offset
	if available < GREETING_SIZE then
		return need_more(pinfo, offset, GREETING_SIZE - available)
	end
	pinfo.cols.info:append("Greeting ")
	local subtree = tree:add(proto, tvb(offset, GREETING_SIZE), "Tarantool greeting")
	subtree:add(tvb(offset, GREETING_SALT_OFFSET), "Server version: " .. tvb(offset, GREETING_SALT_OFFSET):string())
	subtree:add(
		tvb(offset + GREETING_SALT_OFFSET, GREETING_SALT_SIZE),
		"Salt: " .. tvb(offset + GREETING_SALT_OFFSET, GREETING_SALT_SIZE):string()
	)
	subtree:add(
		tvb(
			offset + GREETING_SALT_OFFSET + GREETING_SALT_SIZE,
			GREETING_SIZE - GREETING_SALT_OFFSET - GREETING_SALT_SIZE
		),
		"Reserved"
	)
	return GREETING_SIZE
end
M.dissect_greeting = dissect_greeting

-- `dispatch_pdu` decodes one non-greeting PDU (returns bytes consumed, nil for
-- reassembly, or false for "not ours"); which one is wired in distinguishes the
-- modern-only, legacy-only and combined builds.
function M.make_dissector(dispatch_pdu)
	return function(tvb, pinfo, tree)
		pinfo.cols.protocol = "Tarantool"
		pinfo.cols.info:clear()
		local n = tvb:len()
		local offset = 0
		while offset < n do
			local consumed
			if n - offset >= 9 and tvb(offset, 9):string() == "Tarantool" then
				consumed = dissect_greeting(tvb, pinfo, tree, offset)
			else
				consumed = dispatch_pdu(tvb, pinfo, tree, offset)
			end
			if consumed == nil then
				return -- reassembly requested
			elseif not consumed then
				break
			end -- not decodable as our protocol
			offset = offset + consumed
		end
		return offset
	end
end

-- Request/response linking.
--
-- Each request gets a generated tnt.response_in pointing at the frame that
-- answered it, each response a tnt.request_in pointing back, and both carry the
-- elapsed time as tnt.reply_time. Pairing is per TCP conversation *and* per
-- direction, keyed by the sync (legacy: req_id); PDUs sharing a key pair FIFO,
-- which is what the legacy protocol needs (1.5 clients leave req_id at 0) and is
-- also correct for a modern client that reuses a sync once its reply arrived.
--
-- Links are built while frames are dissected in capture order and only read back
-- on any later dissection of the same frame (Wireshark's second pass, or a GUI
-- click) -- state is never mutated when pinfo.visited is set, so a re-dissection
-- cannot mispair against leftovers of the first pass. A request therefore learns
-- its response only once the capture has been walked past it: tnt.response_in and
-- the "no reply" expert appear under `tshark -2` and in the GUI, while a response
-- links back to its request immediately.

-- Resolve a field extractor, or nil if the field (or the Field API itself, when
-- the module is loaded outside Wireshark) is unavailable.
local function field(name)
	local ok, f = pcall(function()
		return Field.new(name)
	end)
	if ok then
		return f
	end
	return nil
end

local f_frame_time = field("frame.time_epoch")

local links = {} -- [PDU key] = { peer = frame number, delta = NSTime }
local pending = {} -- [conversation][sync] = queue of requests awaiting a reply

-- Conversation key, normalised to the request direction so a request and the
-- response answering it agree on it. Built from pinfo alone (addresses and
-- ports), never from a field extractor: tshark's first pass dissects without a
-- tree, so tcp.stream is unreadable there and the key would not survive into the
-- second pass.
local function conversation(pinfo, is_response)
	if is_response then
		return string.format("%s:%d>%s:%d", tostring(pinfo.dst), pinfo.dst_port, tostring(pinfo.src), pinfo.src_port)
	end
	return string.format("%s:%d>%s:%d", tostring(pinfo.src), pinfo.src_port, tostring(pinfo.dst), pinfo.dst_port)
end

-- Capture timestamp as an NSTime. frame.time_epoch keeps full nanosecond
-- precision when a tree is being built; pinfo.abs_ts is a float and loses
-- sub-microsecond digits at a present-day epoch, so it is only the fallback --
-- taken for a whole pass at a time, so the two ends of a pair are always read
-- the same way.
local function frame_time(pinfo)
	local fi = f_frame_time and f_frame_time()
	if fi ~= nil then
		return fi.value
	end
	local ts = pinfo.abs_ts
	local secs = math.floor(ts)
	local nsecs = math.floor((ts - secs) * 1e9 + 0.5)
	if nsecs > 999999999 then
		nsecs = 999999999
	end
	return NSTime(secs, nsecs)
end

-- Record one PDU in the pairing state and return its link entry, or nil when the
-- PDU takes no part in pairing (no sync on the wire -- relayed replication rows
-- -- or an unmatched response). `sync` is the PDU's sync/req_id as a string, so
-- the caller controls how a 64-bit value is rendered; `is_final` is false for a
-- non-final response chunk, which leaves the request open for the ones after it.
function M.track_pdu(pinfo, offset, is_response, sync, is_final)
	if sync == nil then
		return nil
	end
	local conv = conversation(pinfo, is_response)
	-- The PDU's identity, stable across the passes that re-dissect a frame. The
	-- offset alone would not do: a frame that both completes a reassembled PDU and
	-- carries the next one dissects both at offset 0, in separate tvbs.
	local key = string.format("%d|%d|%s|%s", pinfo.number, offset, sync, conv)
	local entry = links[key]
	if entry ~= nil or pinfo.visited then
		return entry -- already dissected: read the pairing, never rebuild it
	end

	if is_response then
		local by_sync = pending[conv]
		local queue = by_sync and by_sync[sync]
		local request = queue and queue[1]
		if request == nil then
			return nil -- reply to a request from before the capture started
		end
		local delta = frame_time(pinfo) - request.ts
		entry = { peer = request.frame, delta = delta }
		request.entry.peer = pinfo.number
		request.entry.delta = delta
		if is_final then
			table.remove(queue, 1)
		end
		links[key] = entry
		return entry
	end

	entry = {}
	links[key] = entry
	local by_sync = pending[conv]
	if by_sync == nil then
		by_sync = {}
		pending[conv] = by_sync
	end
	local queue = by_sync[sync]
	if queue == nil then
		queue = {}
		by_sync[sync] = queue
	end
	queue[#queue + 1] = { frame = pinfo.number, ts = frame_time(pinfo), entry = entry }
	return entry
end

-- Render the generated link fields of one PDU onto `subtree`, anchored at the
-- header bytes `range`. A request still unanswered after the whole capture was
-- walked gets the "no reply" expert instead.
function M.add_link(subtree, range, pinfo, entry, is_response)
	if entry == nil then
		return
	end
	if entry.peer ~= nil then
		subtree:add(is_response and pf.req_in or pf.resp_in, range, entry.peer):set_generated()
		if entry.delta ~= nil then
			subtree:add(pf.reply_time, range, entry.delta):set_generated()
		end
	elseif not is_response and pinfo.visited then
		subtree:add_tvb_expert_info(ef_no_reply, range)
	end
end

local tcp_port_table = DissectorTable.get("tcp.port")
local registered_ports
local server_ports = {}

-- Parse a Wireshark port range ("3301,3311-3313") into a lookup set, so the
-- legacy decoder can tell a server-side port from a client port for direction.
local function parse_ports(spec)
	local set = {}
	for part in tostring(spec):gmatch("[^,]+") do
		local a, b = part:match("^%s*(%d+)%s*%-%s*(%d+)%s*$")
		if a then
			for p = tonumber(a), tonumber(b) do
				set[p] = true
			end
		else
			local n = part:match("^%s*(%d+)%s*$")
			if n then
				set[tonumber(n)] = true
			end
		end
	end
	return set
end

-- True if `port` is one of the configured Tarantool server ports.
function M.is_server_port(port)
	return server_ports[port] == true
end

-- Sync the tcp.port registration with the current `enabled`/`ports` preferences.
-- `ports` is a range (e.g. "3301,3311-3313"); drop the previously registered
-- range and add the current one -- Wireshark expands the range and binds each
-- port. Idempotent: safe to call on every prefs change.
function M.register()
	if registered_ports ~= nil then
		tcp_port_table:remove(registered_ports, proto)
		registered_ports = nil
	end
	server_ports = {}
	if not proto.prefs.enabled then
		return
	end
	tcp_port_table:add(proto.prefs.ports, proto)
	registered_ports = proto.prefs.ports
	server_ports = parse_ports(proto.prefs.ports)
end

-- Create the protocol under `slug` (display name `desc`), register its header
-- fields and preferences, and wire prefs_changed. `default_port` seeds the
-- "TCP ports" range preference (3301 for modern; legacy <=1.5 used 33013) -- a
-- distinct default keeps co-loaded builds off the same port, since Wireshark's
-- tcp.port table binds one dissector per port. The user can widen it to a range
-- (e.g. "3301,3311-3313") to decode a whole cluster. Call once, before
-- requiring the decoder modules.
function M.init(slug, desc, default_port)
	proto = Proto(slug, desc)
	M.proto = proto

	-- Header fields, also usable as display filters (e.g. `tnt.type == 0x01`).
	pf = {
		type = ProtoField.uint16("tnt.type", "Request type", base.HEX),
		request = ProtoField.string("tnt.request", "Request name"),
		sync = ProtoField.uint64("tnt.sync", "Sync", base.DEC),
		schema = ProtoField.uint64("tnt.schema_version", "Schema version", base.DEC),
		stream = ProtoField.uint64("tnt.stream_id", "Stream id", base.DEC),
		is_resp = ProtoField.bool("tnt.response", "Is response"),
		-- Generated (not on the wire): see the request/response linking above.
		resp_in = ProtoField.framenum("tnt.response_in", "Response in frame", base.NONE, frametype.RESPONSE),
		req_in = ProtoField.framenum("tnt.request_in", "Request in frame", base.NONE, frametype.REQUEST),
		reply_time = ProtoField.relative_time("tnt.reply_time", "Reply time"),
	}
	M.pf = pf
	proto.fields = {
		pf.type,
		pf.request,
		pf.sync,
		pf.schema,
		pf.stream,
		pf.is_resp,
		pf.resp_in,
		pf.req_in,
		pf.reply_time,
	}

	ef_no_reply = ProtoExpert.new(
		"tnt.no_reply.expert",
		"No reply seen for this request",
		expert.group.SEQUENCE,
		expert.severity.WARN
	)
	proto.experts = { ef_no_reply }

	-- Called by Wireshark when a capture file is loaded: drop the previous file's
	-- pairing state so frame numbers from it can never leak into the new one.
	function proto.init()
		links = {}
		pending = {}
	end

	proto.prefs.enabled = Pref.bool("Dissector enabled", true, "Whether the Tarantool dissector is enabled")
	proto.prefs.ports = Pref.range(
		"TCP ports",
		tostring(default_port or 3301),
		"Ports to decode as Tarantool, e.g. 3301,3311-3313",
		65535
	)

	function proto.prefs_changed()
		M.register()
	end

	return M
end

return M
