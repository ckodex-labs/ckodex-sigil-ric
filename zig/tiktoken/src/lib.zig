const std = @import("std");
const builtin = @import("builtin");
const unicode_props = @import("unicode_props.zig");

const tiktoken_allocator: std.mem.Allocator = if (builtin.target.cpu.arch.isWasm())
    std.heap.page_allocator
else
    std.heap.smp_allocator;

pub const EncodingFamily = enum {
    gpt2_like,
    cl100k_like,
    o200k_like,
};

pub const TokenSpan = extern struct {
    token_id: u32,
    start: usize,
    end: usize,
};

pub const TokenBuffer = extern struct {
    items: ?[*]TokenSpan,
    len: usize,
};

pub const ByteBuffer = extern struct {
    items: ?[*]u8,
    len: usize,
};

const Range = struct {
    start: usize,
    end: usize,
};

const TokenSegment = struct {
    start: usize,
    end: usize,
};

const ErrorCode = enum(c_int) {
    ok = 0,
    unknown_encoding = 1,
    invalid_utf8 = 2,
    token_not_found = 3,
    alloc_failed = 4,
    invalid_input = 5,
};

fn code(err: ErrorCode) c_int {
    return @intFromEnum(err);
}

fn isLetter(cp: u21) bool {
    return unicode_props.isLetter(cp);
}

fn isNumber(cp: u21) bool {
    return unicode_props.isNumber(cp);
}

fn isMark(cp: u21) bool {
    return unicode_props.isMark(cp);
}

fn isWhitespace(cp: u21) bool {
    return unicode_props.isWhitespace(cp);
}

fn isUpper(cp: u21) bool {
    return unicode_props.isUpper(cp);
}

fn isLower(cp: u21) bool {
    return unicode_props.isLower(cp);
}

fn isTitle(cp: u21) bool {
    return unicode_props.isTitle(cp);
}

fn isModifierLetter(cp: u21) bool {
    return unicode_props.isModifierLetter(cp);
}

fn isOtherLetter(cp: u21) bool {
    return unicode_props.isOtherLetter(cp);
}

fn isAlphaLike(cp: u21) bool {
    return isLetter(cp) or isMark(cp);
}

fn decodeCodepoint(text: []const u8, idx: usize) !struct { cp: u21, len: usize } {
    const first = text[idx];
    const len = try std.unicode.utf8ByteSequenceLength(first);
    if (idx + len > text.len) return error.InvalidUtf8;
    const cp = try std.unicode.utf8Decode(text[idx .. idx + len]);
    return .{ .cp = cp, .len = len };
}

fn familyForEncoding(name: []const u8) ?struct { family: EncodingFamily, asset: []const u8 } {
    if (std.mem.eql(u8, name, "gpt2")) return .{ .family = .gpt2_like, .asset = @embedFile("assets/r50k_base.tiktoken") };
    if (std.mem.eql(u8, name, "r50k_base")) return .{ .family = .gpt2_like, .asset = @embedFile("assets/r50k_base.tiktoken") };
    if (std.mem.eql(u8, name, "p50k_base")) return .{ .family = .gpt2_like, .asset = @embedFile("assets/p50k_base.tiktoken") };
    if (std.mem.eql(u8, name, "p50k_edit")) return .{ .family = .gpt2_like, .asset = @embedFile("assets/p50k_base.tiktoken") };
    if (std.mem.eql(u8, name, "cl100k_base")) return .{ .family = .cl100k_like, .asset = @embedFile("assets/cl100k_base.tiktoken") };
    if (std.mem.eql(u8, name, "o200k_base")) return .{ .family = .o200k_like, .asset = @embedFile("assets/o200k_base.tiktoken") };
    if (std.mem.eql(u8, name, "o200k_harmony")) return .{ .family = .o200k_like, .asset = @embedFile("assets/o200k_base.tiktoken") };
    return null;
}

fn specialTokensForEncoding(allocator: std.mem.Allocator, name: []const u8) ![]const SpecialToken {
    var list = std.array_list.Managed(SpecialToken).init(allocator);
    errdefer list.deinit();

    const add = struct {
        fn add(target: *std.array_list.Managed(SpecialToken), gpa: std.mem.Allocator, token: []const u8, id: u32) !void {
            _ = gpa;
            try target.append(.{ .name = token, .id = id });
        }
    }.add;

    if (std.mem.eql(u8, name, "gpt2") or std.mem.eql(u8, name, "r50k_base") or std.mem.eql(u8, name, "p50k_base")) {
        try add(&list, allocator, "<|endoftext|>", 50256);
    } else if (std.mem.eql(u8, name, "p50k_edit")) {
        try add(&list, allocator, "<|endoftext|>", 50256);
        try add(&list, allocator, "<|fim_prefix|>", 50281);
        try add(&list, allocator, "<|fim_middle|>", 50282);
        try add(&list, allocator, "<|fim_suffix|>", 50283);
    } else if (std.mem.eql(u8, name, "cl100k_base")) {
        try add(&list, allocator, "<|endoftext|>", 100257);
        try add(&list, allocator, "<|fim_prefix|>", 100258);
        try add(&list, allocator, "<|fim_middle|>", 100259);
        try add(&list, allocator, "<|fim_suffix|>", 100260);
        try add(&list, allocator, "<|endofprompt|>", 100276);
    } else if (std.mem.eql(u8, name, "o200k_base")) {
        try add(&list, allocator, "<|endoftext|>", 199999);
        try add(&list, allocator, "<|endofprompt|>", 200018);
    } else if (std.mem.eql(u8, name, "o200k_harmony")) {
        try add(&list, allocator, "<|startoftext|>", 199998);
        try add(&list, allocator, "<|endoftext|>", 199999);
        try add(&list, allocator, "<|reserved_200000|>", 200000);
        try add(&list, allocator, "<|reserved_200001|>", 200001);
        try add(&list, allocator, "<|return|>", 200002);
        try add(&list, allocator, "<|constrain|>", 200003);
        try add(&list, allocator, "<|reserved_200004|>", 200004);
        try add(&list, allocator, "<|channel|>", 200005);
        try add(&list, allocator, "<|start|>", 200006);
        try add(&list, allocator, "<|end|>", 200007);
        try add(&list, allocator, "<|message|>", 200008);
        try add(&list, allocator, "<|reserved_200009|>", 200009);
        try add(&list, allocator, "<|reserved_200010|>", 200010);
        try add(&list, allocator, "<|reserved_200011|>", 200011);
        try add(&list, allocator, "<|call|>", 200012);
        var id: u32 = 200013;
        while (id < 201088) : (id += 1) {
            var buf: [32]u8 = undefined;
            const token = try std.fmt.bufPrint(&buf, "<|reserved_{d}|>", .{id});
            try add(&list, allocator, try allocator.dupe(u8, token), id);
        }
    } else {
        return error.UnknownEncoding;
    }

    return list.toOwnedSlice();
}

const SpecialToken = struct {
    name: []const u8,
    id: u32,
};

pub const Tokenizer = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    family: EncodingFamily,
    mergeable_ranks: std.StringHashMapUnmanaged(u32),
    reverse_mergeable: std.AutoHashMapUnmanaged(u32, []const u8),
    special_tokens: std.StringHashMapUnmanaged(u32),
    reverse_special: std.AutoHashMapUnmanaged(u32, []const u8),

    pub fn init(allocator: std.mem.Allocator, name: []const u8) !Tokenizer {
        const spec = familyForEncoding(name) orelse return error.UnknownEncoding;
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();

        var tokenizer = Tokenizer{
            .allocator = allocator,
            .arena = arena,
            .family = spec.family,
            .mergeable_ranks = .{},
            .reverse_mergeable = .{},
            .special_tokens = .{},
            .reverse_special = .{},
        };

        try tokenizer.loadRanks(spec.asset);
        try tokenizer.loadSpecialTokens(name);
        return tokenizer;
    }

    pub fn deinit(self: *Tokenizer) void {
        self.mergeable_ranks.deinit(self.arena.allocator());
        self.reverse_mergeable.deinit(self.arena.allocator());
        self.special_tokens.deinit(self.arena.allocator());
        self.reverse_special.deinit(self.arena.allocator());
        self.arena.deinit();
    }

    fn alloc(self: *Tokenizer) std.mem.Allocator {
        return self.arena.allocator();
    }

    fn loadRanks(self: *Tokenizer, file: []const u8) !void {
        var it = std.mem.splitScalar(u8, file, '\n');
        while (it.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0) continue;
            var parts = std.mem.splitScalar(u8, line, ' ');
            const b64 = parts.next() orelse return error.InvalidInput;
            const rank_str = parts.next() orelse return error.InvalidInput;
            if (parts.next() != null) return error.InvalidInput;

            const decoded_len = try std.base64.standard.Decoder.calcSizeForSlice(b64);
            const bytes = try self.alloc().alloc(u8, decoded_len);
            _ = try std.base64.standard.Decoder.decode(bytes, b64);
            const token = try self.alloc().dupe(u8, bytes);
            const rank = try std.fmt.parseInt(u32, rank_str, 10);

            try self.mergeable_ranks.put(self.alloc(), token, rank);
            try self.reverse_mergeable.put(self.alloc(), rank, token);
        }
    }

    fn loadSpecialTokens(self: *Tokenizer, name: []const u8) !void {
        const specials = try specialTokensForEncoding(self.alloc(), name);
        for (specials) |item| {
            try self.special_tokens.put(self.alloc(), item.name, item.id);
            try self.reverse_special.put(self.alloc(), item.id, item.name);
        }
    }

    fn tokenIdForBytes(self: *Tokenizer, bytes: []const u8) !u32 {
        if (self.special_tokens.get(bytes)) |id| return id;
        if (self.mergeable_ranks.get(bytes)) |id| return id;
        return error.TokenNotFound;
    }

    fn rankForBytes(self: *Tokenizer, bytes: []const u8) ?u32 {
        return self.mergeable_ranks.get(bytes);
    }

    fn bytesForId(self: *Tokenizer, id: u32) ?[]const u8 {
        if (self.reverse_special.get(id)) |bytes| return bytes;
        if (self.reverse_mergeable.get(id)) |bytes| return bytes;
        return null;
    }

    pub fn isSpecialToken(self: *Tokenizer, bytes: []const u8) bool {
        return self.special_tokens.contains(bytes);
    }

    pub fn specialTokenId(self: *Tokenizer, bytes: []const u8) ?u32 {
        return self.special_tokens.get(bytes);
    }

    fn appendPiece(
        self: *Tokenizer,
        out: *std.array_list.Managed(TokenSpan),
        temp_allocator: std.mem.Allocator,
        text: []const u8,
        base_offset: usize,
        start: usize,
        end: usize,
    ) !void {
        const piece = text[start..end];
        if (piece.len == 0) return;

        const piece_base = std.math.add(usize, base_offset, start) catch return error.InvalidInput;

        if (self.rankForBytes(piece)) |direct_id| {
            const span_end = std.math.add(usize, piece_base, piece.len) catch return error.InvalidInput;
            try out.append(.{
                .token_id = direct_id,
                .start = piece_base,
                .end = span_end,
            });
            return;
        }

        if (piece.len == 1) {
            const token_id = try self.tokenIdForBytes(piece);
            const span_end = std.math.add(usize, piece_base, 1) catch return error.InvalidInput;
            try out.append(.{
                .token_id = token_id,
                .start = piece_base,
                .end = span_end,
            });
            return;
        }

        const NONE: usize = std.math.maxInt(usize);
        const Node = struct {
            start: usize,
            end: usize,
            prev: usize,
            next: usize,
            alive: bool,
        };
        const MergeCand = struct {
            rank: u32,
            left: usize,
            right: usize,
            left_end: usize,
            right_end: usize,
        };
        const HeapOps = struct {
            fn less(a: MergeCand, b: MergeCand) bool {
                return a.rank < b.rank or (a.rank == b.rank and a.left < b.left);
            }

            fn push(heap: *std.array_list.Managed(MergeCand), cand: MergeCand) !void {
                try heap.append(cand);
                var idx = heap.items.len - 1;
                while (idx > 0) {
                    const parent = (idx - 1) / 2;
                    if (!less(heap.items[idx], heap.items[parent])) break;
                    const tmp = heap.items[parent];
                    heap.items[parent] = heap.items[idx];
                    heap.items[idx] = tmp;
                    idx = parent;
                }
            }

            fn pop(heap: *std.array_list.Managed(MergeCand)) ?MergeCand {
                if (heap.items.len == 0) return null;
                const top = heap.items[0];
                const last = heap.pop().?;
                if (heap.items.len > 0) {
                    heap.items[0] = last;
                    var idx: usize = 0;
                    const len = heap.items.len;
                    while (true) {
                        const l = idx * 2 + 1;
                        if (l >= len) break;
                        const r = l + 1;
                        const best = if (r < len and less(heap.items[r], heap.items[l])) r else l;
                        if (!less(heap.items[best], heap.items[idx])) break;
                        const tmp = heap.items[idx];
                        heap.items[idx] = heap.items[best];
                        heap.items[best] = tmp;
                        idx = best;
                    }
                }
                return top;
            }
        };

        const nodes = try temp_allocator.alloc(Node, piece.len);
        defer temp_allocator.free(nodes);
        for (0..piece.len) |idx| {
            nodes[idx] = .{
                .start = idx,
                .end = idx + 1,
                .prev = if (idx == 0) NONE else idx - 1,
                .next = if (idx + 1 < piece.len) idx + 1 else NONE,
                .alive = true,
            };
        }

        var heap = std.array_list.Managed(MergeCand).init(temp_allocator);
        defer heap.deinit();
        try heap.ensureTotalCapacity(piece.len);

        var i: usize = 0;
        while (i + 1 < piece.len) : (i += 1) {
            if (self.rankForBytes(piece[nodes[i].start..nodes[i + 1].end])) |rank| {
                try HeapOps.push(&heap, .{
                    .rank = rank,
                    .left = i,
                    .right = i + 1,
                    .left_end = nodes[i].end,
                    .right_end = nodes[i + 1].end,
                });
            }
        }

        while (HeapOps.pop(&heap)) |cand| {
            if (!nodes[cand.left].alive or !nodes[cand.right].alive) continue;
            if (nodes[cand.left].next != cand.right) continue;
            if (nodes[cand.left].end != cand.left_end or nodes[cand.right].end != cand.right_end) continue;

            const after = nodes[cand.right].next;
            nodes[cand.left].end = nodes[cand.right].end;
            nodes[cand.left].next = after;
            nodes[cand.right].alive = false;
            if (after != NONE) {
                nodes[after].prev = cand.left;
            }

            const prev_idx = nodes[cand.left].prev;
            if (prev_idx != NONE) {
                if (self.rankForBytes(piece[nodes[prev_idx].start..nodes[cand.left].end])) |rank| {
                    try HeapOps.push(&heap, .{
                        .rank = rank,
                        .left = prev_idx,
                        .right = cand.left,
                        .left_end = nodes[prev_idx].end,
                        .right_end = nodes[cand.left].end,
                    });
                }
            }
            if (after != NONE) {
                if (self.rankForBytes(piece[nodes[cand.left].start..nodes[after].end])) |rank| {
                    try HeapOps.push(&heap, .{
                        .rank = rank,
                        .left = cand.left,
                        .right = after,
                        .left_end = nodes[cand.left].end,
                        .right_end = nodes[after].end,
                    });
                }
            }
        }

        var cur: usize = 0;
        while (cur != NONE) : (cur = nodes[cur].next) {
            const node = nodes[cur];
            const token_bytes = piece[node.start..node.end];
            const token_id = try self.tokenIdForBytes(token_bytes);
            const span_start = std.math.add(usize, piece_base, node.start) catch return error.InvalidInput;
            const span_end = std.math.add(usize, piece_base, node.end) catch return error.InvalidInput;
            try out.append(.{
                .token_id = token_id,
                .start = span_start,
                .end = span_end,
            });
        }
    }

    const WhitespaceScan = struct {
        end: usize,
        prev_end: usize,
        last_nl_end: ?usize,
    };

    fn scanWhitespace(text: []const u8, start: usize) !WhitespaceScan {
        var idx = start;
        var prev_end = start;
        var last_nl_end: ?usize = null;
        while (idx < text.len) {
            const decoded = try decodeCodepoint(text, idx);
            if (!isWhitespace(decoded.cp)) break;
            prev_end = idx;
            idx += decoded.len;
            if (decoded.cp == '\r' or decoded.cp == '\n') {
                last_nl_end = idx;
            }
        }
        return .{
            .end = idx,
            .prev_end = prev_end,
            .last_nl_end = last_nl_end,
        };
    }

    fn consumeContractionExact(text: []const u8, start: usize) ?usize {
        if (start >= text.len or text[start] != '\'') return null;
        const rest = text[start + 1 ..];
        const matches = [_][]const u8{ "s", "t", "m", "d", "ll", "ve", "re" };
        inline for (matches) |suffix| {
            if (rest.len >= suffix.len and std.mem.eql(u8, rest[0..suffix.len], suffix)) {
                return start + 1 + suffix.len;
            }
        }
        return null;
    }

    fn consumeClassRun(text: []const u8, start: usize, comptime class_fn: fn (u21) bool) !usize {
        var idx = start;
        while (idx < text.len) {
            const decoded = try decodeCodepoint(text, idx);
            if (!class_fn(decoded.cp)) break;
            idx += decoded.len;
        }
        return idx;
    }

    fn consumeOtherRun(text: []const u8, start: usize) !usize {
        var idx = start;
        while (idx < text.len) {
            const decoded = try decodeCodepoint(text, idx);
            if (isWhitespace(decoded.cp) or isLetter(decoded.cp) or isNumber(decoded.cp)) break;
            idx += decoded.len;
        }
        return idx;
    }

    fn consumeDigitsLimited(text: []const u8, start: usize, limit: usize) !usize {
        var idx = start;
        var count: usize = 0;
        while (idx < text.len and count < limit) : (count += 1) {
            const decoded = try decodeCodepoint(text, idx);
            if (!isNumber(decoded.cp)) break;
            idx += decoded.len;
        }
        return idx;
    }

    fn appendPiecesForFamily(
        self: *Tokenizer,
        out: *std.array_list.Managed(TokenSpan),
        temp_allocator: std.mem.Allocator,
        text: []const u8,
        base_offset: usize,
    ) !void {
        var idx: usize = 0;
        while (idx < text.len) {
            const next = switch (self.family) {
                .gpt2_like => try self.gpt2Chunk(text, idx),
                .cl100k_like => try self.cl100kChunk(text, idx),
                .o200k_like => try self.o200kChunk(text, idx),
            };
            std.debug.assert(next > idx);
            try self.appendPiece(out, temp_allocator, text, base_offset, idx, next);
            idx = next;
        }
    }

    const WhitespaceNewlineMode = enum { none, after_eof, before_eof };

    fn finishWhitespaceChunk(text: []const u8, start: usize, nl_mode: WhitespaceNewlineMode) !usize {
        const ws = try scanWhitespace(text, start);
        if (nl_mode == .before_eof) {
            if (ws.last_nl_end) |nl_end| return nl_end;
        }
        if (ws.end == text.len) return ws.end;
        if (nl_mode == .after_eof) {
            if (ws.last_nl_end) |nl_end| return nl_end;
        }
        if (ws.prev_end > start) return ws.prev_end;
        return ws.end;
    }

    fn gpt2Chunk(self: *Tokenizer, text: []const u8, start: usize) !usize {
        _ = self;
        if (consumeContractionExact(text, start)) |end| return end;

        const decoded = try decodeCodepoint(text, start);
        const cp = decoded.cp;
        const first = decoded.len;

        if (isLetter(cp)) return consumeClassRun(text, start, isLetter);
        if (isNumber(cp)) return consumeClassRun(text, start, isNumber);

        if (cp == ' ' and start + first < text.len) {
            const next = try decodeCodepoint(text, start + first);
            if (isLetter(next.cp)) return consumeClassRun(text, start + first, isLetter);
            if (isNumber(next.cp)) return consumeClassRun(text, start + first, isNumber);
            if (!isWhitespace(next.cp)) return consumeOtherRun(text, start + first);
        }

        if (!isWhitespace(cp)) return consumeOtherRun(text, start);

        return finishWhitespaceChunk(text, start, .none);
    }

    fn cl100kChunk(self: *Tokenizer, text: []const u8, start: usize) !usize {
        _ = self;
        if (consumeContractionSuffix(text, start)) |end| return end;

        const decoded = try decodeCodepoint(text, start);
        const cp = decoded.cp;
        const first = decoded.len;

        if (isLetter(cp)) return consumeClassRun(text, start, isLetter);
        if (cp != '\r' and cp != '\n' and !isNumber(cp) and start + first < text.len) {
            const next = try decodeCodepoint(text, start + first);
            if (isLetter(next.cp)) return consumeClassRun(text, start + first, isLetter);
        }

        if (isNumber(cp)) return consumeDigitsLimited(text, start, 3);

        if (cp == ' ' and start + first < text.len) {
            const next = try decodeCodepoint(text, start + first);
            if (!isWhitespace(next.cp) and !isLetter(next.cp) and !isNumber(next.cp)) {
                const chunk_end = try consumeOtherRun(text, start + first);
                return consumeTrailingNewlines(text, chunk_end);
            }
        }
        if (!isWhitespace(cp)) {
            const chunk_end = try consumeOtherRun(text, start);
            return consumeTrailingNewlines(text, chunk_end);
        }

        return finishWhitespaceChunk(text, start, .after_eof);
    }

    fn isO200kPrefix(cp: u21) bool {
        return cp != '\r' and cp != '\n' and !isLetter(cp) and !isNumber(cp);
    }

    fn isO200kUpper(cp: u21) bool {
        return isUpper(cp) or isTitle(cp) or isModifierLetter(cp) or isOtherLetter(cp) or isMark(cp);
    }

    fn isO200kLower(cp: u21) bool {
        return isLower(cp) or isModifierLetter(cp) or isOtherLetter(cp) or isMark(cp);
    }

    fn tryO200kWordAlt1(text: []const u8, start: usize, use_prefix: bool) !?usize {
        var pos = start;
        if (use_prefix) {
            const d = try decodeCodepoint(text, pos);
            if (!isO200kPrefix(d.cp)) return null;
            pos += d.len;
        }
        var u_end = pos;
        var last_lower_end: ?usize = null;
        while (u_end < text.len) {
            const d = try decodeCodepoint(text, u_end);
            if (!isO200kUpper(d.cp)) break;
            u_end += d.len;
            if (isO200kLower(d.cp)) {
                last_lower_end = u_end;
            }
        }
        const l_end = try consumeClassRun(text, u_end, isO200kLower);
        const body_end = if (l_end > u_end)
            l_end
        else if (last_lower_end) |le|
            le
        else
            return null;
        return consumeContractionSuffix(text, body_end) orelse body_end;
    }

    fn tryO200kWordAlt2(text: []const u8, start: usize, use_prefix: bool) !?usize {
        var pos = start;
        if (use_prefix) {
            const d = try decodeCodepoint(text, pos);
            if (!isO200kPrefix(d.cp)) return null;
            pos += d.len;
        }
        const u_end = try consumeClassRun(text, pos, isO200kUpper);
        if (u_end == pos) return null;
        const l_end = try consumeClassRun(text, u_end, isO200kLower);
        return consumeContractionSuffix(text, l_end) orelse l_end;
    }

    fn o200kChunk(self: *Tokenizer, text: []const u8, start: usize) !usize {
        _ = self;
        if (try tryO200kWordAlt1(text, start, true)) |end| return end;
        if (try tryO200kWordAlt1(text, start, false)) |end| return end;
        if (try tryO200kWordAlt2(text, start, true)) |end| return end;
        if (try tryO200kWordAlt2(text, start, false)) |end| return end;

        const decoded = try decodeCodepoint(text, start);
        const cp = decoded.cp;
        const first = decoded.len;

        if (isNumber(cp)) return consumeDigitsLimited(text, start, 3);

        if (cp == ' ' and start + first < text.len) {
            const next = try decodeCodepoint(text, start + first);
            if (!isWhitespace(next.cp) and !isLetter(next.cp) and !isNumber(next.cp)) {
                const chunk_end = try consumeOtherRun(text, start + first);
                return consumeTrailingNewlinesOrSlash(text, chunk_end);
            }
        }
        if (!isWhitespace(cp)) {
            const chunk_end = try consumeOtherRun(text, start);
            return consumeTrailingNewlinesOrSlash(text, chunk_end);
        }

        return finishWhitespaceChunk(text, start, .before_eof);
    }

    fn consumeTrailingNewlines(text: []const u8, start: usize) !usize {
        var idx = start;
        while (idx < text.len) {
            const decoded = try decodeCodepoint(text, idx);
            if (decoded.cp != '\n' and decoded.cp != '\r') break;
            idx += decoded.len;
        }
        return idx;
    }

    fn consumeTrailingNewlinesOrSlash(text: []const u8, start: usize) !usize {
        var idx = start;
        while (idx < text.len) {
            const decoded = try decodeCodepoint(text, idx);
            if (decoded.cp != '\n' and decoded.cp != '\r' and decoded.cp != '/') break;
            idx += decoded.len;
        }
        return idx;
    }

    fn consumeContractionSuffix(text: []const u8, start: usize) ?usize {
        if (start >= text.len or text[start] != '\'') return null;
        const rest = text[start + 1 ..];
        const matches = [_][]const u8{ "s", "t", "re", "ve", "m", "ll", "d" };
        inline for (matches) |suffix| {
            if (rest.len >= suffix.len and std.ascii.eqlIgnoreCase(rest[0..suffix.len], suffix)) {
                return start + 1 + suffix.len;
            }
        }
        return null;
    }

    pub fn encodeOrdinaryAlloc(self: *Tokenizer, allocator: std.mem.Allocator, text: []const u8) ![]TokenSpan {
        _ = std.unicode.Utf8View.init(text) catch return error.InvalidUtf8;
        var spans = std.array_list.Managed(TokenSpan).init(allocator);
        defer spans.deinit();
        try self.appendPiecesForFamily(&spans, allocator, text, 0);
        return allocator.dupe(TokenSpan, spans.items);
    }

    pub fn encodePieceAlloc(self: *Tokenizer, allocator: std.mem.Allocator, piece: []const u8, base_offset: usize) ![]TokenSpan {
        _ = std.unicode.Utf8View.init(piece) catch return error.InvalidUtf8;
        var spans = std.array_list.Managed(TokenSpan).init(allocator);
        defer spans.deinit();
        try self.appendPiece(&spans, allocator, piece, base_offset, 0, piece.len);
        return allocator.dupe(TokenSpan, spans.items);
    }

    pub fn encodeSingleToken(self: *Tokenizer, bytes: []const u8) !u32 {
        return try self.tokenIdForBytes(bytes);
    }

    pub fn decodeBytesAlloc(self: *Tokenizer, allocator: std.mem.Allocator, ids: []const u32) ![]u8 {
        var total: usize = 0;
        for (ids) |id| {
            const bytes = self.bytesForId(id) orelse return error.TokenNotFound;
            total = std.math.add(usize, total, bytes.len) catch return error.OutOfMemory;
        }

        const out = try allocator.alloc(u8, total);
        var cursor: usize = 0;
        for (ids) |id| {
            const bytes = self.bytesForId(id) orelse return error.TokenNotFound;
            @memcpy(out[cursor .. cursor + bytes.len], bytes);
            cursor += bytes.len;
        }
        return out;
    }

    pub fn specialIdForName(self: *Tokenizer, name: []const u8) ?u32 {
        return self.special_tokens.get(name);
    }
};

fn sliceFromPtr(comptime T: type, ptr: ?[*]const T, len: usize) ?[]const T {
    if (len == 0) return &[_]T{};
    const p = ptr orelse return null;
    return p[0..len];
}

pub export fn zig_tiktoken_alloc(len: usize) ?[*]u8 {
    if (len == 0) return null;
    const buf = tiktoken_allocator.alloc(u8, len) catch return null;
    return buf.ptr;
}

pub export fn zig_tiktoken_free(ptr: ?[*]u8, len: usize) void {
    if (len == 0) return;
    const p = ptr orelse return;
    tiktoken_allocator.free(p[0..len]);
}

pub export fn zig_tiktoken_open(name_ptr: ?[*]const u8, name_len: usize, out_handle: ?*?*Tokenizer) c_int {
    const out = out_handle orelse return code(.invalid_input);
    const name = sliceFromPtr(u8, name_ptr, name_len) orelse return code(.invalid_input);
    const handle = tiktoken_allocator.create(Tokenizer) catch return code(.alloc_failed);
    handle.* = Tokenizer.init(tiktoken_allocator, name) catch |err| {
        tiktoken_allocator.destroy(handle);
        return switch (err) {
            error.UnknownEncoding => code(.unknown_encoding),
            error.OutOfMemory => code(.alloc_failed),
            else => code(.invalid_input),
        };
    };
    out.* = handle;
    return code(.ok);
}

pub export fn zig_tiktoken_close(handle: ?*Tokenizer) void {
    if (handle) |ptr| {
        ptr.deinit();
        tiktoken_allocator.destroy(ptr);
    }
}

pub export fn zig_tiktoken_encode_ordinary(handle: ?*Tokenizer, text_ptr: ?[*]const u8, text_len: usize, out: ?*TokenBuffer) c_int {
    const out_buf = out orelse return code(.invalid_input);
    const tokenizer = handle orelse return code(.invalid_input);
    const text = sliceFromPtr(u8, text_ptr, text_len) orelse return code(.invalid_input);
    const spans = tokenizer.encodeOrdinaryAlloc(tiktoken_allocator, text) catch |err| {
        return switch (err) {
            error.InvalidUtf8 => code(.invalid_utf8),
            error.TokenNotFound => code(.token_not_found),
            error.OutOfMemory => code(.alloc_failed),
            else => code(.invalid_input),
        };
    };
    if (spans.len == 0) {
        tiktoken_allocator.free(spans);
        out_buf.items = null;
        out_buf.len = 0;
    } else {
        out_buf.items = spans.ptr;
        out_buf.len = spans.len;
    }
    return code(.ok);
}

pub export fn zig_tiktoken_encode_piece(handle: ?*Tokenizer, text_ptr: ?[*]const u8, text_len: usize, out: ?*TokenBuffer) c_int {
    const out_buf = out orelse return code(.invalid_input);
    const tokenizer = handle orelse return code(.invalid_input);
    const text = sliceFromPtr(u8, text_ptr, text_len) orelse return code(.invalid_input);
    const spans = tokenizer.encodePieceAlloc(tiktoken_allocator, text, 0) catch |err| {
        return switch (err) {
            error.InvalidUtf8 => code(.invalid_utf8),
            error.TokenNotFound => code(.token_not_found),
            error.OutOfMemory => code(.alloc_failed),
            else => code(.invalid_input),
        };
    };
    if (spans.len == 0) {
        tiktoken_allocator.free(spans);
        out_buf.items = null;
        out_buf.len = 0;
    } else {
        out_buf.items = spans.ptr;
        out_buf.len = spans.len;
    }
    return code(.ok);
}

pub export fn zig_tiktoken_free_tokens(handle: ?*Tokenizer, buffer: ?*TokenBuffer) void {
    _ = handle;
    const buf = buffer orelse return;
    if (buf.items) |items| {
        if (buf.len > 0) {
            tiktoken_allocator.free(items[0..buf.len]);
        }
        buf.items = null;
        buf.len = 0;
    }
}

pub export fn zig_tiktoken_encode_single_token(handle: ?*Tokenizer, text_ptr: ?[*]const u8, text_len: usize, out_id: ?*u32) c_int {
    const out = out_id orelse return code(.invalid_input);
    const tokenizer = handle orelse return code(.invalid_input);
    const text = sliceFromPtr(u8, text_ptr, text_len) orelse return code(.invalid_input);
    const id = tokenizer.encodeSingleToken(text) catch |err| {
        return switch (err) {
            error.TokenNotFound => code(.token_not_found),
        };
    };
    out.* = id;
    return code(.ok);
}

pub export fn zig_tiktoken_decode_bytes(handle: ?*Tokenizer, ids_ptr: ?[*]const u32, ids_len: usize, out: ?*ByteBuffer) c_int {
    const out_buf = out orelse return code(.invalid_input);
    const tokenizer = handle orelse return code(.invalid_input);
    const ids = sliceFromPtr(u32, ids_ptr, ids_len) orelse return code(.invalid_input);
    const bytes = tokenizer.decodeBytesAlloc(tiktoken_allocator, ids) catch |err| {
        return switch (err) {
            error.TokenNotFound => code(.token_not_found),
            error.OutOfMemory => code(.alloc_failed),
        };
    };
    if (bytes.len == 0) {
        tiktoken_allocator.free(bytes);
        out_buf.items = null;
        out_buf.len = 0;
    } else {
        out_buf.items = bytes.ptr;
        out_buf.len = bytes.len;
    }
    return code(.ok);
}

pub export fn zig_tiktoken_free_bytes(handle: ?*Tokenizer, buffer: ?*ByteBuffer) void {
    _ = handle;
    const buf = buffer orelse return;
    if (buf.items) |items| {
        if (buf.len > 0) {
            tiktoken_allocator.free(items[0..buf.len]);
        }
        buf.items = null;
        buf.len = 0;
    }
}

pub export fn zig_tiktoken_special_token_id(handle: ?*Tokenizer, name_ptr: ?[*]const u8, name_len: usize, out_id: ?*u32) c_int {
    const out = out_id orelse return code(.invalid_input);
    const tokenizer = handle orelse return code(.invalid_input);
    const name = sliceFromPtr(u8, name_ptr, name_len) orelse return code(.invalid_input);
    if (tokenizer.specialIdForName(name)) |id| {
        out.* = id;
        return code(.ok);
    }
    return code(.token_not_found);
}

test "basic gpt2 tokenization" {
    var tokenizer = try Tokenizer.init(std.testing.allocator, "gpt2");
    defer tokenizer.deinit();
    const spans = try tokenizer.encodeOrdinaryAlloc(std.testing.allocator, "hello world");
    defer std.testing.allocator.free(spans);
    try std.testing.expect(spans.len > 0);
}

test "c abi null pointers and empty slices do not trap" {
    var handle: ?*Tokenizer = null;
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_open(null, 4, &handle));
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_open(null, 0, null));
    try std.testing.expectEqual(code(.unknown_encoding), zig_tiktoken_open(null, 0, &handle));
    try std.testing.expectEqual(code(.ok), zig_tiktoken_open("cl100k_base", 11, &handle));
    defer zig_tiktoken_close(handle);

    var tok_buf = TokenBuffer{ .items = null, .len = 0 };
    try std.testing.expectEqual(code(.ok), zig_tiktoken_encode_ordinary(handle, null, 0, &tok_buf));
    try std.testing.expectEqual(@as(usize, 0), tok_buf.len);
    zig_tiktoken_free_tokens(handle, &tok_buf);
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_encode_ordinary(handle, null, 5, &tok_buf));
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_encode_ordinary(handle, null, 0, null));

    try std.testing.expectEqual(code(.ok), zig_tiktoken_encode_piece(handle, null, 0, &tok_buf));
    zig_tiktoken_free_tokens(handle, &tok_buf);
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_encode_piece(handle, null, 1, &tok_buf));

    var id: u32 = 0;
    try std.testing.expectEqual(code(.token_not_found), zig_tiktoken_encode_single_token(handle, null, 0, &id));
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_encode_single_token(handle, null, 2, &id));
    try std.testing.expectEqual(code(.token_not_found), zig_tiktoken_special_token_id(handle, null, 0, &id));
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_special_token_id(handle, null, 2, &id));

    var byte_buf = ByteBuffer{ .items = null, .len = 0 };
    try std.testing.expectEqual(code(.ok), zig_tiktoken_decode_bytes(handle, null, 0, &byte_buf));
    zig_tiktoken_free_bytes(handle, &byte_buf);
    try std.testing.expectEqual(code(.invalid_input), zig_tiktoken_decode_bytes(handle, null, 1, &byte_buf));
    zig_tiktoken_free_tokens(handle, null);
    zig_tiktoken_free_bytes(handle, null);
}

test "large single piece bpe merges in sublinear heap passes" {
    var tokenizer = try Tokenizer.init(std.testing.allocator, "cl100k_base");
    defer tokenizer.deinit();
    const big = try std.testing.allocator.alloc(u8, 16_384);
    defer std.testing.allocator.free(big);
    @memset(big, 'a');
    const spans = try tokenizer.encodePieceAlloc(std.testing.allocator, big, 0);
    defer std.testing.allocator.free(spans);
    try std.testing.expect(spans.len > 0);
    const total_decoded = spans[spans.len - 1].end;
    try std.testing.expectEqual(big.len, total_decoded);
}

test "wasm safe alloc and free handles zero, null, and roundtrip" {
    try std.testing.expectEqual(@as(?[*]u8, null), zig_tiktoken_alloc(0));
    zig_tiktoken_free(null, 0);
    zig_tiktoken_free(null, 32);

    const ptr64 = zig_tiktoken_alloc(64) orelse return error.OutOfMemory;
    const slice64 = ptr64[0..64];
    @memset(slice64, 0xA5);
    try std.testing.expectEqual(@as(u8, 0xA5), slice64[0]);
    try std.testing.expectEqual(@as(u8, 0xA5), slice64[63]);
    // Zero length free is a safe no-op; actual free releases the buffer.
    zig_tiktoken_free(ptr64, 0);
    zig_tiktoken_free(ptr64, 64);

    const ptr1024 = zig_tiktoken_alloc(1024) orelse return error.OutOfMemory;
    const slice1024 = ptr1024[0..1024];
    for (slice1024, 0..) |*byte, idx| {
        byte.* = @truncate(idx *% 31 +% 7);
    }
    for (slice1024, 0..) |byte, idx| {
        try std.testing.expectEqual(@as(u8, @truncate(idx *% 31 +% 7)), byte);
    }
    zig_tiktoken_free(ptr1024, 1024);
}

test "malformed and truncated utf8 returns InvalidUtf8 across all families" {
    const encodings = [_][]const u8{ "gpt2", "cl100k_base", "o200k_base" };
    const bad_inputs = [_][]const u8{
        "\xff",
        "\xc3",
        "\xe2\x82",
        "\xf0\x9f\x98",
        "\xc0\xaf",
        "\xe0\x80\xaf",
        "\xf0\x80\x80\xaf",
        "valid prefix \xff valid suffix",
    };

    for (encodings) |enc| {
        var tokenizer = try Tokenizer.init(std.testing.allocator, enc);
        defer tokenizer.deinit();

        var handle: ?*Tokenizer = null;
        try std.testing.expectEqual(code(.ok), zig_tiktoken_open(enc.ptr, enc.len, &handle));
        defer zig_tiktoken_close(handle);

        for (bad_inputs) |bad| {
            try std.testing.expectError(
                error.InvalidUtf8,
                tokenizer.encodeOrdinaryAlloc(std.testing.allocator, bad),
            );
            try std.testing.expectError(
                error.InvalidUtf8,
                tokenizer.encodePieceAlloc(std.testing.allocator, bad, 0),
            );

            var tok_buf = TokenBuffer{ .items = null, .len = 0 };
            try std.testing.expectEqual(
                code(.invalid_utf8),
                zig_tiktoken_encode_ordinary(handle, bad.ptr, bad.len, &tok_buf),
            );
            try std.testing.expectEqual(@as(?[*]TokenSpan, null), tok_buf.items);
            try std.testing.expectEqual(@as(usize, 0), tok_buf.len);
            try std.testing.expectEqual(
                code(.invalid_utf8),
                zig_tiktoken_encode_piece(handle, bad.ptr, bad.len, &tok_buf),
            );
            try std.testing.expectEqual(@as(?[*]TokenSpan, null), tok_buf.items);
            try std.testing.expectEqual(@as(usize, 0), tok_buf.len);
        }
    }
}

test "unknown encoding and empty or single ascii across families" {
    const unknown = "unknown_encoding_name";
    var bad_handle: ?*Tokenizer = null;
    try std.testing.expectEqual(
        code(.unknown_encoding),
        zig_tiktoken_open(unknown.ptr, unknown.len, &bad_handle),
    );
    try std.testing.expectEqual(@as(?*Tokenizer, null), bad_handle);
    try std.testing.expectError(
        error.UnknownEncoding,
        Tokenizer.init(std.testing.allocator, unknown),
    );

    const encodings = [_][]const u8{ "gpt2", "cl100k_base", "o200k_base" };
    for (encodings) |enc| {
        var handle: ?*Tokenizer = null;
        try std.testing.expectEqual(code(.ok), zig_tiktoken_open(enc.ptr, enc.len, &handle));
        defer zig_tiktoken_close(handle);

        var empty_buf = TokenBuffer{ .items = null, .len = 0 };
        try std.testing.expectEqual(code(.ok), zig_tiktoken_encode_ordinary(handle, "", 0, &empty_buf));
        try std.testing.expectEqual(@as(usize, 0), empty_buf.len);
        zig_tiktoken_free_tokens(handle, &empty_buf);

        var single_buf = TokenBuffer{ .items = null, .len = 0 };
        try std.testing.expectEqual(code(.ok), zig_tiktoken_encode_ordinary(handle, "a", 1, &single_buf));
        defer zig_tiktoken_free_tokens(handle, &single_buf);
        try std.testing.expectEqual(@as(usize, 1), single_buf.len);
        try std.testing.expectEqual(@as(usize, 0), single_buf.items.?[0].start);
        try std.testing.expectEqual(@as(usize, 1), single_buf.items.?[0].end);
    }
}

test "large repeated tokenizable input roundtrips across families" {
    const chunk = "the quick brown fox jumps over 12345 lazy dogs!\n";
    const repeats: usize = 200; // 200 * 48 = 9,600 bytes (> 8 KiB)
    const large = try std.testing.allocator.alloc(u8, chunk.len * repeats);
    defer std.testing.allocator.free(large);
    for (0..repeats) |i| {
        @memcpy(large[i * chunk.len .. (i + 1) * chunk.len], chunk);
    }

    const encodings = [_][]const u8{ "gpt2", "cl100k_base", "o200k_base" };
    for (encodings) |enc| {
        var handle: ?*Tokenizer = null;
        try std.testing.expectEqual(code(.ok), zig_tiktoken_open(enc.ptr, enc.len, &handle));
        defer zig_tiktoken_close(handle);

        var large_buf = TokenBuffer{ .items = null, .len = 0 };
        try std.testing.expectEqual(
            code(.ok),
            zig_tiktoken_encode_ordinary(handle, large.ptr, large.len, &large_buf),
        );
        defer zig_tiktoken_free_tokens(handle, &large_buf);
        try std.testing.expect(large_buf.len > 0);
        const spans = large_buf.items.?[0..large_buf.len];
        try std.testing.expectEqual(@as(usize, 0), spans[0].start);
        try std.testing.expectEqual(large.len, spans[spans.len - 1].end);

        const ids = try std.testing.allocator.alloc(u32, spans.len);
        defer std.testing.allocator.free(ids);
        for (spans, 0..) |span, idx| {
            ids[idx] = span.token_id;
        }
        var decoded = ByteBuffer{ .items = null, .len = 0 };
        try std.testing.expectEqual(
            code(.ok),
            zig_tiktoken_decode_bytes(handle, ids.ptr, ids.len, &decoded),
        );
        defer zig_tiktoken_free_bytes(handle, &decoded);
        try std.testing.expectEqualSlices(u8, large, decoded.items.?[0..decoded.len]);
    }
}

test "o200k_harmony special token lookup" {
    const enc = "o200k_harmony";
    var tokenizer = try Tokenizer.init(std.testing.allocator, enc);
    defer tokenizer.deinit();

    try std.testing.expectEqual(@as(?u32, 199998), tokenizer.specialIdForName("<|startoftext|>"));
    try std.testing.expectEqual(@as(?u32, 200013), tokenizer.specialIdForName("<|reserved_200013|>"));
    try std.testing.expectEqual(@as(?u32, 201087), tokenizer.specialIdForName("<|reserved_201087|>"));
    try std.testing.expectEqual(@as(?u32, null), tokenizer.specialIdForName("<|reserved_201088|>"));

    var handle: ?*Tokenizer = null;
    try std.testing.expectEqual(code(.ok), zig_tiktoken_open(enc.ptr, enc.len, &handle));
    defer zig_tiktoken_close(handle);

    const cases = [_]struct { name: []const u8, id: u32 }{
        .{ .name = "<|startoftext|>", .id = 199998 },
        .{ .name = "<|reserved_200013|>", .id = 200013 },
        .{ .name = "<|reserved_201087|>", .id = 201087 },
    };
    for (cases) |c| {
        var out_id: u32 = 0;
        try std.testing.expectEqual(
            code(.ok),
            zig_tiktoken_special_token_id(handle, c.name.ptr, c.name.len, &out_id),
        );
        try std.testing.expectEqual(c.id, out_id);
    }

    var missing_id: u32 = 0;
    const oob = "<|reserved_201088|>";
    try std.testing.expectEqual(
        code(.token_not_found),
        zig_tiktoken_special_token_id(handle, oob.ptr, oob.len, &missing_id),
    );
}
