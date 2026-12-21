const std = @import("std");
const builtin = @import("builtin");
const common = @import("common.zig");
const http_util = @import("../../http_util.zig");

const ENDPOINT = "https://api.context.dev/v1/search";
const MAX_QUERY_CHARS: usize = 500;
const MAX_RESULTS: usize = 10;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const SearchError = common.ProviderSearchError || error{OutOfMemory};

pub fn execute(
    allocator: std.mem.Allocator,
    query: []const u8,
    count: usize,
    timeout_secs: u64,
) SearchError!common.ToolResult {
    // Keep unit tests offline; test request encoding and response handling separately.
    if (builtin.is_test) return error.RequestFailed;

    const timeout_str = try common.timeoutToString(allocator, timeout_secs);
    defer allocator.free(timeout_str);

    const limit = std.math.clamp(count, 1, MAX_RESULTS);
    const body_json = try requestBody(allocator, query, limit);
    defer allocator.free(body_json);

    const response = http_util.curlRequestWithStatusAndHeaders(allocator, .{
        .method = .POST,
        .url = ENDPOINT,
        .body = body_json,
        .content_type = "application/json",
        .headers = &.{"Accept: application/json"},
        .max_time = timeout_str,
        .max_response_bytes = MAX_RESPONSE_BYTES,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.RequestFailed,
    };
    defer allocator.free(response.headers);
    defer allocator.free(response.body);

    return formatResponse(allocator, response.status_code, response.body, query, limit);
}

fn requestBody(allocator: std.mem.Allocator, query: []const u8, limit: usize) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .query = boundedQuery(query),
        .limit = limit,
    }, .{});
}

fn formatResponse(
    allocator: std.mem.Allocator,
    status_code: u16,
    json_body: []const u8,
    query: []const u8,
    limit: usize,
) SearchError!common.ToolResult {
    if (status_code == 429) return error.RateLimited;
    if (status_code < 200 or status_code >= 300) return error.RequestFailed;

    var parsed = try common.parseJsonObject(allocator, json_body);
    defer parsed.deinit();

    const results_arr = try common.requireArrayField(parsed.object, "results");
    var entries: [MAX_RESULTS]common.ResultEntry = undefined;
    var len: usize = 0;
    for (results_arr) |item| {
        if (len >= @min(limit, MAX_RESULTS)) break;
        if (item != .object) continue;
        const obj = item.object;
        const url = common.extractString(obj, "url") orelse continue;
        if (!isWebUrl(url)) continue;
        entries[len] = .{
            .url = url,
            .title = common.extractString(obj, "title") orelse url,
            .description = common.extractString(obj, "description") orelse "",
        };
        len += 1;
    }

    if (len == 0) return common.noWebResults(allocator);
    return common.formatResultEntries(allocator, query, entries[0..len]);
}

fn isWebUrl(url: []const u8) bool {
    for (url) |byte| {
        if (std.ascii.isControl(byte) or std.ascii.isWhitespace(byte)) return false;
    }
    const uri = std.Uri.parse(url) catch return false;
    return (std.ascii.eqlIgnoreCase(uri.scheme, "https") or std.ascii.eqlIgnoreCase(uri.scheme, "http")) and
        uri.host != null and uri.user == null and uri.password == null;
}

fn boundedQuery(query: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, query, " \t\n\r");
    var chars: usize = 0;
    var index: usize = 0;
    while (index < trimmed.len and chars < MAX_QUERY_CHARS) {
        const width = std.unicode.utf8ByteSequenceLength(trimmed[index]) catch 1;
        if (index + width > trimmed.len) break;
        index += width;
        chars += 1;
    }
    return trimmed[0..index];
}

const testing = std.testing;

test "contextdev formatResponse parses results" {
    const json =
        \\{"results":[
        \\  {"title":"Zig Language","url":"https://ziglang.org","description":"Zig is a systems language.","published_at":null},
        \\  {"title":"Zig GitHub","url":"https://github.com/ziglang/zig","description":"Source code."}
        \\]}
    ;
    const result = try formatResponse(testing.allocator, 200, json, "zig programming", 2);
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expect(std.mem.indexOf(u8, result.output, "Results for: zig programming") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "1. Zig Language") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "https://ziglang.org\n   Zig is a systems language.") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "2. Zig GitHub") != null);
}

test "contextdev formatResponse empty results" {
    const result = try formatResponse(testing.allocator, 200, "{\"results\":[]}", "nothing", 5);
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expectEqualStrings("No web results found.", result.output);
}

test "contextdev skips invalid URLs before enforcing the result limit" {
    const json =
        \\{"results":[
        \\  null, {"title":"No URL"}, {"url":"javascript:test"},
        \\  {"url":"https://user@example.com"}, {"url":"https://example.com/\nnewline"},
        \\  {"url":"https://example.com/first","title":null,"description":null},
        \\  {"url":"https://example.com/extra"}
        \\]}
    ;
    const result = try formatResponse(testing.allocator, 200, json, "zig", 1);
    defer testing.allocator.free(result.output);
    try testing.expectEqualStrings("Results for: zig\n\n1. https://example.com/first\n   https://example.com/first\n\n", result.output);
}

test "contextdev rejects rate limits, redirects and malformed success responses" {
    try testing.expectError(error.RateLimited, formatResponse(testing.allocator, 429, "", "q", 5));
    try testing.expectError(error.RequestFailed, formatResponse(testing.allocator, 307, "{\"results\":[]}", "q", 5));
    try testing.expectError(error.InvalidResponse, formatResponse(testing.allocator, 200, "not json", "q", 5));
    try testing.expectError(error.InvalidResponse, formatResponse(testing.allocator, 200, "{}", "q", 5));
}

test "contextdev request includes only a trimmed unicode-safe query and result limit" {
    const query = "検" ** MAX_QUERY_CHARS;
    const body = try requestBody(testing.allocator, "  " ++ query ++ "more  ", 2);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("{\"query\":\"" ++ query ++ "\",\"limit\":2}", body);
}
