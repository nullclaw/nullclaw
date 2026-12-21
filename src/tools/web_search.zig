//! Web Search Tool — internet search across multiple providers.
//!
//! Supported providers:
//!   - searxng
//!   - duckduckgo (ddg)
//!   - brave
//!   - firecrawl
//!   - tavily
//!   - perplexity
//!   - exa
//!   - jina
//!   - contextdev (context.dev, context-dev, context_dev)
//!
//! Provider selection:
//! 1) `provider = "auto"` (default): tries a built-in chain.
//! 2) Explicit provider via config (`http_request.search_provider`) or tool arg (`provider`).
//! 3) Optional fallback chain (`http_request.search_fallback_providers`).

const std = @import("std");
const root = @import("root.zig");
const platform = @import("../platform.zig");
const search_providers = @import("web_search_providers/root.zig");
const search_common = search_providers.common;
const Tool = root.Tool;
const ToolResult = root.ToolResult;
const JsonObjectMap = root.JsonObjectMap;

/// Maximum number of search results.
const MAX_RESULTS: usize = 10;
/// Default number of search results.
const DEFAULT_COUNT: usize = 5;
/// Default request timeout for backend HTTP calls.
const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Upper bound for provider chain size (primary + fallbacks + auto expansions).
const MAX_PROVIDER_CHAIN: usize = 16;
const WEB_SEARCH_SETUP_HINT =
    "web_search is not configured with a reliable provider. Configure http_request.search_base_url for SearXNG or set one of BRAVE_API_KEY, FIRECRAWL_API_KEY, TAVILY_API_KEY, PERPLEXITY_API_KEY, EXA_API_KEY, JINA_API_KEY, or WEB_SEARCH_API_KEY. DuckDuckGo is best-effort only.";

const SearchProvider = enum {
    auto,
    searxng,
    duckduckgo,
    brave,
    firecrawl,
    tavily,
    perplexity,
    exa,
    jina,
    contextdev,
};

const ProviderSearchError = search_common.ProviderSearchError;

const FailureEntry = struct {
    provider: SearchProvider,
    err: ProviderSearchError,
};

/// Web search tool supporting multiple providers.
pub const WebSearchTool = struct {
    /// Optional SearXNG base URL (HTTPS anywhere, or local/private HTTP).
    searxng_base_url: ?[]const u8 = null,
    /// Primary provider ("auto" by default).
    provider: []const u8 = "auto",
    /// Fallback providers tried in order when primary fails.
    fallback_providers: []const []const u8 = &.{},
    timeout_secs: u64 = DEFAULT_TIMEOUT_SECS,

    pub const tool_name = "web_search";
    pub const tool_description = "Search the internet for real-time information, recipes, news, or technical documentation that might not be in your local knowledge base. Use this whenever the user asks for information from the web or the internet.";
    pub const tool_params =
        \\{"type":"object","properties":{"query":{"type":"string","minLength":1,"description":"Search query"},"count":{"type":"integer","minimum":1,"maximum":10,"default":5,"description":"Number of results (1-10)"},"provider":{"type":"string","description":"Optional provider override (auto,searxng,duckduckgo,ddg,brave,firecrawl,tavily,perplexity,exa,jina,contextdev)"}},"required":["query"]}
    ;

    const vtable = root.ToolVTable(@This());

    pub fn tool(self: *WebSearchTool) Tool {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    pub fn execute(self: *WebSearchTool, allocator: std.mem.Allocator, args: JsonObjectMap) !ToolResult {
        const query = root.getString(args, "query") orelse
            return ToolResult.fail("Missing required 'query' parameter");

        if (std.mem.trim(u8, query, " \t\n\r").len == 0)
            return ToolResult.fail("'query' must not be empty");

        const count = parseCount(args);
        const provider_raw = root.getString(args, "provider") orelse self.provider;

        var chain_buf: [MAX_PROVIDER_CHAIN]SearchProvider = undefined;
        const chain = buildProviderChain(self, provider_raw, &chain_buf) catch |err| switch (err) {
            error.InvalidProvider => return ToolResult.fail("Invalid web_search provider. Supported: auto, searxng, duckduckgo(ddg), brave, firecrawl, tavily, perplexity, exa, jina, contextdev."),
            else => return err,
        };

        var failures: std.ArrayList(FailureEntry) = .empty;
        defer failures.deinit(allocator);

        for (chain) |provider| {
            const result = executeWithProvider(self, allocator, provider, query, count) catch |err| switch (err) {
                error.OutOfMemory => return err,
                error.InvalidSearchBaseUrl => return ToolResult.fail("Invalid http_request.search_base_url; expected https://host[/search] or local http://host[:port][/search]"),
                error.InvalidProvider,
                error.MissingApiKey,
                error.ProviderUnavailable,
                error.RateLimited,
                error.RequestFailed,
                error.InvalidResponse,
                => {
                    try failures.append(allocator, .{
                        .provider = provider,
                        .err = @errorCast(err),
                    });
                    continue;
                },
            };
            if (result.success) {
                return wrapSuccessfulProviderResult(allocator, result);
            }
            return result;
        }

        if (failures.items.len == 0) {
            return ToolResult.fail("web_search has no providers configured.");
        }

        const msg = try buildSearchFailureMessage(allocator, self, failures.items);
        return ToolResult{ .success = false, .output = "", .error_msg = msg };
    }
};

fn parseProvider(raw: []const u8) ?SearchProvider {
    const trimmed = std.mem.trim(u8, raw, " \t\n\r");
    if (std.ascii.eqlIgnoreCase(trimmed, "auto")) return .auto;
    if (std.ascii.eqlIgnoreCase(trimmed, "searxng")) return .searxng;
    if (std.ascii.eqlIgnoreCase(trimmed, "duckduckgo") or std.ascii.eqlIgnoreCase(trimmed, "ddg")) return .duckduckgo;
    if (std.ascii.eqlIgnoreCase(trimmed, "brave")) return .brave;
    if (std.ascii.eqlIgnoreCase(trimmed, "firecrawl")) return .firecrawl;
    if (std.ascii.eqlIgnoreCase(trimmed, "tavily")) return .tavily;
    if (std.ascii.eqlIgnoreCase(trimmed, "perplexity")) return .perplexity;
    if (std.ascii.eqlIgnoreCase(trimmed, "exa")) return .exa;
    if (std.ascii.eqlIgnoreCase(trimmed, "jina")) return .jina;
    if (std.ascii.eqlIgnoreCase(trimmed, "contextdev") or
        std.ascii.eqlIgnoreCase(trimmed, "context.dev") or
        std.ascii.eqlIgnoreCase(trimmed, "context-dev") or
        std.ascii.eqlIgnoreCase(trimmed, "context_dev")) return .contextdev;
    return null;
}

fn providerName(provider: SearchProvider) []const u8 {
    return switch (provider) {
        .auto => "auto",
        .searxng => "searxng",
        .duckduckgo => "duckduckgo",
        .brave => "brave",
        .firecrawl => "firecrawl",
        .tavily => "tavily",
        .perplexity => "perplexity",
        .exa => "exa",
        .jina => "jina",
        .contextdev => "contextdev",
    };
}

fn appendProviderUnique(chain: []SearchProvider, len: *usize, provider: SearchProvider) void {
    for (chain[0..len.*]) |existing| {
        if (existing == provider) return;
    }
    if (len.* < chain.len) {
        chain[len.*] = provider;
        len.* += 1;
    }
}

fn hasConfiguredSearxngBaseUrl(base_url: ?[]const u8) bool {
    const trimmed = std.mem.trim(u8, base_url orelse return false, " \t\n\r");
    return trimmed.len > 0;
}

fn shouldIncludeSetupHint(self: *WebSearchTool, failures: []const FailureEntry) bool {
    if (hasConfiguredSearxngBaseUrl(self.searxng_base_url)) return false;

    var saw_reliable_provider_gap = false;
    for (failures) |failure| {
        if (failure.err == error.MissingApiKey) {
            saw_reliable_provider_gap = true;
            continue;
        }

        if (failure.provider == .duckduckgo) {
            saw_reliable_provider_gap = true;
            continue;
        }

        if (failure.provider == .searxng and failure.err == error.ProviderUnavailable) {
            saw_reliable_provider_gap = true;
            continue;
        }

        return false;
    }
    return saw_reliable_provider_gap;
}

fn buildSearchFailureSummary(allocator: std.mem.Allocator, failures: []const FailureEntry) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    for (failures, 0..) |failure, i| {
        if (i > 0) try buf.appendSlice(allocator, " | ");
        try buf.print(allocator, "{s}:{s}", .{ providerName(failure.provider), @errorName(failure.err) });
    }

    return buf.toOwnedSlice(allocator);
}

fn buildSearchFailureMessage(
    allocator: std.mem.Allocator,
    self: *WebSearchTool,
    failures: []const FailureEntry,
) ![]u8 {
    const summary = try buildSearchFailureSummary(allocator, failures);
    defer allocator.free(summary);

    if (shouldIncludeSetupHint(self, failures)) {
        return std.fmt.allocPrint(allocator, "{s} Last attempts: {s}", .{ WEB_SEARCH_SETUP_HINT, summary });
    }

    return std.fmt.allocPrint(allocator, "All web_search providers failed: {s}", .{summary});
}

fn buildProviderChain(
    self: *WebSearchTool,
    primary_raw: []const u8,
    chain_buf: *[MAX_PROVIDER_CHAIN]SearchProvider,
) ProviderSearchError![]const SearchProvider {
    var len: usize = 0;

    const primary = parseProvider(primary_raw) orelse return error.InvalidProvider;
    if (primary == .auto) {
        if (self.searxng_base_url) |base_url| {
            if (std.mem.trim(u8, base_url, " \t\n\r").len > 0) {
                appendProviderUnique(chain_buf, &len, .searxng);
            }
        }
        appendProviderUnique(chain_buf, &len, .brave);
        appendProviderUnique(chain_buf, &len, .firecrawl);
        appendProviderUnique(chain_buf, &len, .tavily);
        appendProviderUnique(chain_buf, &len, .perplexity);
        appendProviderUnique(chain_buf, &len, .exa);
        appendProviderUnique(chain_buf, &len, .jina);
        appendProviderUnique(chain_buf, &len, .duckduckgo);
    } else {
        appendProviderUnique(chain_buf, &len, primary);
    }

    for (self.fallback_providers) |raw| {
        const fallback = parseProvider(raw) orelse return error.InvalidProvider;
        if (fallback == .auto) return error.InvalidProvider;
        appendProviderUnique(chain_buf, &len, fallback);
    }

    return chain_buf[0..len];
}

fn executeWithProvider(
    self: *WebSearchTool,
    allocator: std.mem.Allocator,
    provider: SearchProvider,
    query: []const u8,
    count: usize,
) (ProviderSearchError || error{OutOfMemory})!ToolResult {
    switch (provider) {
        .auto => return error.InvalidProvider,
        .searxng => {
            const base_url = self.searxng_base_url orelse return error.ProviderUnavailable;
            const trimmed = std.mem.trim(u8, base_url, " \t\n\r");
            if (trimmed.len == 0) return error.ProviderUnavailable;
            return search_providers.searxng.execute(allocator, query, count, trimmed, self.timeout_secs);
        },
        .duckduckgo => return search_providers.duckduckgo.execute(allocator, query, count, self.timeout_secs),
        .brave => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{"BRAVE_API_KEY"}) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.brave.execute(allocator, query, count, api_key, self.timeout_secs);
        },
        .firecrawl => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{ "FIRECRAWL_API_KEY", "WEB_SEARCH_API_KEY" }) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.firecrawl.execute(allocator, query, count, api_key, self.timeout_secs);
        },
        .tavily => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{ "TAVILY_API_KEY", "WEB_SEARCH_API_KEY" }) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.tavily.execute(allocator, query, count, api_key, self.timeout_secs);
        },
        .perplexity => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{ "PERPLEXITY_API_KEY", "WEB_SEARCH_API_KEY" }) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.perplexity.execute(allocator, query, count, api_key, self.timeout_secs);
        },
        .exa => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{ "EXA_API_KEY", "WEB_SEARCH_API_KEY" }) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.exa.execute(allocator, query, count, api_key, self.timeout_secs);
        },
        .jina => {
            const api_key = tryApiKeyFromEnvOrNull(allocator, &.{ "JINA_API_KEY", "WEB_SEARCH_API_KEY" }) orelse return error.MissingApiKey;
            defer allocator.free(api_key);
            return search_providers.jina.execute(allocator, query, api_key, self.timeout_secs);
        },
        .contextdev => return search_providers.contextdev.execute(allocator, query, count, self.timeout_secs),
    }
}

fn wrapSuccessfulProviderResult(allocator: std.mem.Allocator, result: ToolResult) !ToolResult {
    std.debug.assert(result.success);
    defer allocator.free(result.output);

    const security = @import("../security/root.zig");
    return ToolResult{
        .success = true,
        .output = try security.wrapExternalContent(allocator, result.output, .web_search),
    };
}

fn tryApiKeyFromEnvOrNull(allocator: std.mem.Allocator, names: []const []const u8) ?[]const u8 {
    for (names) |name| {
        const key = platform.getEnvOrNull(allocator, name) orelse continue;
        if (std.mem.trim(u8, key, " \t\n\r").len == 0) {
            allocator.free(key);
            continue;
        }
        return key;
    }
    return null;
}

fn parseCount(args: JsonObjectMap) usize {
    const val_i64 = root.getInt(args, "count") orelse return DEFAULT_COUNT;
    if (val_i64 < 1) return 1;
    const val: usize = if (val_i64 > @as(i64, @intCast(MAX_RESULTS))) MAX_RESULTS else @intCast(val_i64);
    return val;
}

pub fn urlEncode(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return search_common.urlEncode(allocator, input);
}

fn urlEncodePath(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    return search_common.urlEncodePath(allocator, input);
}

fn buildSearxngSearchUrl(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    encoded_query: []const u8,
    count: usize,
) ![]u8 {
    return search_common.buildSearxngSearchUrl(allocator, base_url, encoded_query, count);
}

pub fn formatBraveResults(allocator: std.mem.Allocator, json_body: []const u8, query: []const u8) !ToolResult {
    return search_providers.brave.formatResults(allocator, json_body, query);
}

pub fn formatSearxngResults(allocator: std.mem.Allocator, json_body: []const u8, query: []const u8) !ToolResult {
    return search_providers.searxng.formatResults(allocator, json_body, query);
}

// ══════════════════════════════════════════════════════════════════
// Tests
// ══════════════════════════════════════════════════════════════════

const testing = std.testing;
const search_api_key_env_vars = [_][]const u8{
    "BRAVE_API_KEY",
    "FIRECRAWL_API_KEY",
    "TAVILY_API_KEY",
    "PERPLEXITY_API_KEY",
    "EXA_API_KEY",
    "JINA_API_KEY",
    "WEB_SEARCH_API_KEY",
};

test "WebSearchTool name and description" {
    var wst = WebSearchTool{};
    const t = wst.tool();
    try testing.expectEqualStrings("web_search", t.name());
    try testing.expect(t.description().len > 0);
    try testing.expect(t.parametersJson()[0] == '{');
}

test "WebSearchTool missing query fails" {
    var wst = WebSearchTool{};
    const parsed = try root.parseTestArgs("{\"count\":5}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    try testing.expect(!result.success);
    try testing.expectEqualStrings("Missing required 'query' parameter", result.error_msg.?);
}

test "WebSearchTool empty query fails" {
    var wst = WebSearchTool{};
    const parsed = try root.parseTestArgs("{\"query\":\"  \"}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    try testing.expect(!result.success);
    try testing.expectEqualStrings("'query' must not be empty", result.error_msg.?);
}

test "WebSearchTool without working provider chain returns aggregate error" {
    // Regression: process-level web search API keys must not make this aggregate-failure test hit real providers.
    var env_guard = try platform.TestEnvGuard.captureAndClear(testing.allocator, &search_api_key_env_vars);
    defer env_guard.deinit();

    var wst = WebSearchTool{};
    const parsed = try root.parseTestArgs("{\"query\":\"zig programming\"}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    defer if (result.error_msg) |e| testing.allocator.free(e);
    try testing.expect(!result.success);
    try testing.expect(std.mem.indexOf(u8, result.error_msg.?, "web_search is not configured with a reliable provider") != null);
    try testing.expect(std.mem.indexOf(u8, result.error_msg.?, "BRAVE_API_KEY") != null);
}

test "WebSearchTool invalid searxng URL reports config error" {
    var wst = WebSearchTool{ .searxng_base_url = "https://searx.example.com?bad=1", .provider = "searxng" };
    const parsed = try root.parseTestArgs("{\"query\":\"zig\"}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    try testing.expect(!result.success);
    try testing.expect(std.mem.indexOf(u8, result.error_msg.?, "Invalid http_request.search_base_url") != null);
}

test "buildSearchFailureMessage keeps aggregate error when searxng is configured" {
    var wst = WebSearchTool{ .searxng_base_url = "https://searx.example.com" };
    const failures = [_]FailureEntry{
        .{ .provider = .searxng, .err = error.RequestFailed },
        .{ .provider = .brave, .err = error.MissingApiKey },
    };

    const msg = try buildSearchFailureMessage(testing.allocator, &wst, &failures);
    defer testing.allocator.free(msg);

    try testing.expect(std.mem.indexOf(u8, msg, "All web_search providers failed") != null);
}

test "shouldIncludeSetupHint tolerates duckduckgo best-effort failure" {
    var wst = WebSearchTool{};
    const failures = [_]FailureEntry{
        .{ .provider = .brave, .err = error.MissingApiKey },
        .{ .provider = .duckduckgo, .err = error.RequestFailed },
    };

    try testing.expect(shouldIncludeSetupHint(&wst, &failures));
}

test "shouldIncludeSetupHint treats missing searxng base URL as setup gap" {
    var wst = WebSearchTool{};
    const failures = [_]FailureEntry{
        .{ .provider = .searxng, .err = error.ProviderUnavailable },
    };

    try testing.expect(shouldIncludeSetupHint(&wst, &failures));
}

test "WebSearchTool explicit searxng without base URL returns setup guidance" {
    // Regression: issue #812 should point explicit searxng users to search_base_url setup.
    var wst = WebSearchTool{ .provider = "searxng" };
    const parsed = try root.parseTestArgs("{\"query\":\"zig\"}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    defer if (result.error_msg) |e| testing.allocator.free(e);

    try testing.expect(!result.success);
    try testing.expect(std.mem.indexOf(u8, result.error_msg.?, "http_request.search_base_url") != null);
}

test "WebSearchTool explicit duckduckgo returns setup guidance when it fails" {
    // Regression: issue #812 should explain that duckduckgo alone is best-effort only.
    var wst = WebSearchTool{ .provider = "duckduckgo" };
    const parsed = try root.parseTestArgs("{\"query\":\"zig\"}");
    defer parsed.deinit();
    const result = try wst.execute(testing.allocator, parsed.value.object);
    defer if (result.error_msg) |e| testing.allocator.free(e);

    try testing.expect(!result.success);
    try testing.expect(std.mem.indexOf(u8, result.error_msg.?, "DuckDuckGo is best-effort only") != null);
}

test "parseProvider accepts aliases" {
    try testing.expectEqual(SearchProvider.duckduckgo, parseProvider("ddg").?);
    try testing.expectEqual(SearchProvider.duckduckgo, parseProvider("duckduckgo").?);
    try testing.expectEqual(SearchProvider.brave, parseProvider("BRAVE").?);
    try testing.expectEqual(SearchProvider.contextdev, parseProvider("contextdev").?);
    try testing.expectEqual(SearchProvider.contextdev, parseProvider("Context.dev").?);
    try testing.expectEqual(SearchProvider.contextdev, parseProvider("context-dev").?);
    try testing.expectEqual(SearchProvider.contextdev, parseProvider("context_dev").?);
    try testing.expect(parseProvider("google") == null);
}

test "buildProviderChain auto does not select contextdev" {
    var wst = WebSearchTool{ .provider = "auto" };
    var chain_buf: [MAX_PROVIDER_CHAIN]SearchProvider = undefined;
    const chain = try buildProviderChain(&wst, "auto", &chain_buf);
    for (chain) |provider| {
        try testing.expect(provider != .contextdev);
    }
}

test "buildProviderChain selects contextdev only when requested" {
    var wst = WebSearchTool{ .provider = "context.dev" };
    var chain_buf: [MAX_PROVIDER_CHAIN]SearchProvider = undefined;
    const chain = try buildProviderChain(&wst, "context.dev", &chain_buf);
    try testing.expectEqual(@as(usize, 1), chain.len);
    try testing.expectEqual(SearchProvider.contextdev, chain[0]);
}

test "buildProviderChain auto includes searxng when configured" {
    const fallbacks = [_][]const u8{"duckduckgo"};
    var wst = WebSearchTool{
        .searxng_base_url = "https://searx.example.com",
        .provider = "auto",
        .fallback_providers = &fallbacks,
    };

    var chain_buf: [MAX_PROVIDER_CHAIN]SearchProvider = undefined;
    const chain = try buildProviderChain(&wst, "auto", &chain_buf);
    try testing.expect(chain.len > 0);
    try testing.expectEqual(SearchProvider.searxng, chain[0]);
}

test "buildProviderChain rejects invalid fallback provider" {
    const fallbacks = [_][]const u8{"unknown"};
    var wst = WebSearchTool{ .fallback_providers = &fallbacks };
    var chain_buf: [MAX_PROVIDER_CHAIN]SearchProvider = undefined;
    try testing.expectError(error.InvalidProvider, buildProviderChain(&wst, "auto", &chain_buf));
}

test "wrapSuccessfulProviderResult wraps web search output" {
    const output = try testing.allocator.dupe(u8, "raw result");
    const wrapped = try wrapSuccessfulProviderResult(testing.allocator, .{ .success = true, .output = output });
    defer testing.allocator.free(wrapped.output);

    try testing.expect(wrapped.success);
    try testing.expect(std.mem.indexOf(u8, wrapped.output, "<<<UNTRUSTED_EXTERNAL_CONTENT id=\"") != null);
    try testing.expect(std.mem.indexOf(u8, wrapped.output, "Source: Web Search") != null);
    try testing.expect(std.mem.indexOf(u8, wrapped.output, "raw result") != null);
}

test "parseCount defaults to 5" {
    const p1 = try root.parseTestArgs("{}");
    defer p1.deinit();
    try testing.expectEqual(@as(usize, DEFAULT_COUNT), parseCount(p1.value.object));
    const p2 = try root.parseTestArgs("{\"query\":\"test\"}");
    defer p2.deinit();
    try testing.expectEqual(@as(usize, DEFAULT_COUNT), parseCount(p2.value.object));
}

test "parseCount clamps to range" {
    const p1 = try root.parseTestArgs("{\"count\":0}");
    defer p1.deinit();
    try testing.expectEqual(@as(usize, 1), parseCount(p1.value.object));
    const p2 = try root.parseTestArgs("{\"count\":100}");
    defer p2.deinit();
    try testing.expectEqual(@as(usize, MAX_RESULTS), parseCount(p2.value.object));
    const p3 = try root.parseTestArgs("{\"count\":3}");
    defer p3.deinit();
    try testing.expectEqual(@as(usize, 3), parseCount(p3.value.object));
}

test "urlEncode basic" {
    const encoded = try urlEncode(testing.allocator, "hello world");
    defer testing.allocator.free(encoded);
    try testing.expectEqualStrings("hello+world", encoded);
}

test "urlEncode special chars" {
    const encoded = try urlEncode(testing.allocator, "a&b=c");
    defer testing.allocator.free(encoded);
    try testing.expectEqualStrings("a%26b%3Dc", encoded);
}

test "urlEncode passthrough" {
    const encoded = try urlEncode(testing.allocator, "simple-test_123.txt~");
    defer testing.allocator.free(encoded);
    try testing.expectEqualStrings("simple-test_123.txt~", encoded);
}

test "urlEncodePath encodes spaces as percent" {
    const encoded = try urlEncodePath(testing.allocator, "hello world");
    defer testing.allocator.free(encoded);
    try testing.expectEqualStrings("hello%20world", encoded);
}

test "buildSearxngSearchUrl normalizes base URLs" {
    const encoded_query = "zig+lang";

    const from_root = try buildSearxngSearchUrl(testing.allocator, "https://searx.example.com/", encoded_query, 3);
    defer testing.allocator.free(from_root);
    try testing.expect(std.mem.indexOf(u8, from_root, "https://searx.example.com/search?") != null);

    const from_search = try buildSearxngSearchUrl(testing.allocator, "https://searx.example.com/search", encoded_query, 3);
    defer testing.allocator.free(from_search);
    try testing.expect(std.mem.indexOf(u8, from_search, "https://searx.example.com/search?") != null);

    const from_local_http = try buildSearxngSearchUrl(testing.allocator, "http://localhost:8888/", encoded_query, 3);
    defer testing.allocator.free(from_local_http);
    try testing.expect(std.mem.indexOf(u8, from_local_http, "http://localhost:8888/search?") != null);
}

test "buildSearxngSearchUrl rejects query and fragment" {
    try testing.expectError(
        error.InvalidSearchBaseUrl,
        buildSearxngSearchUrl(testing.allocator, "https://searx.example.com?x=1", "zig", 3),
    );
    try testing.expectError(
        error.InvalidSearchBaseUrl,
        buildSearxngSearchUrl(testing.allocator, "https://searx.example.com#frag", "zig", 3),
    );
    try testing.expectError(
        error.InvalidSearchBaseUrl,
        buildSearxngSearchUrl(testing.allocator, "https://searx.example.com/custom", "zig", 3),
    );
    try testing.expectError(
        error.InvalidSearchBaseUrl,
        buildSearxngSearchUrl(testing.allocator, "http://searx.example.com", "zig", 3),
    );
}

test "formatBraveResults parses valid JSON" {
    const json =
        \\{"web":{"results":[
        \\  {"title":"Zig Language","url":"https://ziglang.org","description":"Zig is a systems language."},
        \\  {"title":"Zig GitHub","url":"https://github.com/ziglang/zig","description":"Source code."}
        \\]}}
    ;
    const result = try formatBraveResults(testing.allocator, json, "zig programming");
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expect(std.mem.indexOf(u8, result.output, "Results for: zig programming") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "1. Zig Language") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "https://ziglang.org") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "2. Zig GitHub") != null);
}

test "formatSearxngResults parses valid JSON" {
    const json =
        \\{"results":[
        \\  {"title":"SearXNG","url":"https://docs.searxng.org","content":"Privacy-respecting metasearch."},
        \\  {"title":"Zig","url":"https://ziglang.org","content":"General-purpose programming language."}
        \\]}
    ;
    const result = try formatSearxngResults(testing.allocator, json, "zig privacy search");
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expect(std.mem.indexOf(u8, result.output, "Results for: zig privacy search") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "1. SearXNG") != null);
    try testing.expect(std.mem.indexOf(u8, result.output, "https://docs.searxng.org") != null);
}

test "formatBraveResults empty results" {
    const json = "{\"web\":{\"results\":[]}}";
    const result = try formatBraveResults(testing.allocator, json, "nothing");
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expectEqualStrings("No web results found.", result.output);
}

test "formatSearxngResults empty results" {
    const json = "{\"results\":[]}";
    const result = try formatSearxngResults(testing.allocator, json, "nothing");
    defer testing.allocator.free(result.output);
    try testing.expect(result.success);
    try testing.expectEqualStrings("No web results found.", result.output);
}

test "formatBraveResults invalid JSON" {
    const result = try formatBraveResults(testing.allocator, "not json", "q");
    try testing.expect(!result.success);
}

test "formatSearxngResults invalid JSON" {
    const result = try formatSearxngResults(testing.allocator, "not json", "q");
    try testing.expect(!result.success);
}

test {
    _ = search_providers;
}
