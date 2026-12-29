package dev.provenhuman.guardkit;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses authoritative {@code X-Guard-*} headers emitted by {@code guardkit-proxy} into a
 * sanitized {@link GuardContext}, or falls back to lightweight local header scoring when
 * proxy headers are untrusted or absent.
 */
public final class GuardHeaderParser {

    private static final int MAX_HEADER_LEN = 256;

    private static final List<String> BOT_UA_PATTERNS = List.of(
            "headless",
            "phantomjs",
            "curl/",
            "python-requests",
            "go-http",
            "libwww",
            "bot",
            "httpie",
            "wget/",
            "sqlmap",
            "nikto",
            "nuclei",
            "ffuf",
            "feroxbuster",
            "gobuster",
            "dirsearch",
            "wpscan",
            "wapiti",
            "dirb",
            "acunetix",
            "zgrab",
            "httpx"
    );

    private GuardHeaderParser() {
    }

    /**
     * Multi-value header lookup interface to avoid coupling to Servlet or Spring APIs.
     */
    @FunctionalInterface
    public interface HeaderLookup {
        List<String> getValues(String headerName);
    }

    public static HeaderLookup fromSingleMap(Map<String, String> headers) {
        return name -> {
            if (headers == null || name == null) {
                return List.of();
            }
            for (Map.Entry<String, String> e : headers.entrySet()) {
                if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null) {
                    return List.of(e.getValue());
                }
            }
            return List.of();
        };
    }

    public static HeaderLookup fromMultiMap(Map<String, List<String>> headers) {
        return name -> {
            if (headers == null || name == null) {
                return List.of();
            }
            List<String> out = new ArrayList<>();
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null) {
                    for (String v : e.getValue()) {
                        if (v != null) {
                            out.add(v);
                        }
                    }
                }
            }
            return out;
        };
    }

    /**
     * Evaluates origin token verification and constructs a {@link GuardContext}.
     *
     * <p>Security invariant: if {@code config.originToken()} is configured and the request's
     * {@code X-Guard-Origin-Token} does NOT match, {@code X-Guard-*} headers are NEVER trusted
     * (the parser falls back to {@code Source.LOCAL} with {@code originVerified=false}).
     */
    public static GuardContext parse(HeaderLookup lookup, String method, GuardConfig config) {
        boolean originVerified = false;
        boolean canTrustProxyHeaders = config.trustProxyHeaders();

        if (config.originToken() != null) {
            originVerified = GuardOriginVerifier.verifyAll(
                    config.originToken(),
                    lookup.getValues(GuardHeaders.ORIGIN_TOKEN));
            if (!originVerified) {
                canTrustProxyHeaders = false;
            }
        }

        if (canTrustProxyHeaders) {
            String rawAction = singleSanitized(lookup, GuardHeaders.ACTION);
            String rawScore = singleSanitized(lookup, GuardHeaders.SCORE);
            if (rawAction != null && rawScore != null) {
                Integer parsedScore = parseStrictScore(rawScore);
                if (parsedScore != null) {
                    int score = parsedScore;
                    String tlsRaw = singleSanitized(lookup, GuardHeaders.TLS_BROWSER);
                    Boolean tlsBrowser = tlsRaw == null ? null : Boolean.valueOf("true".equalsIgnoreCase(tlsRaw));
                    String shadowRaw = singleSanitized(lookup, GuardHeaders.SHADOW);
                    boolean shadow = "true".equalsIgnoreCase(shadowRaw);
                    List<String> unknowns = parseCsv(singleSanitized(lookup, GuardHeaders.UNKNOWNS));

                    return GuardContext.builder()
                            .score(score)
                            .action(rawAction)
                            .ja4(singleSanitized(lookup, GuardHeaders.JA4))
                            .ja4h(singleSanitized(lookup, GuardHeaders.JA4H))
                            .h2fp(singleSanitized(lookup, GuardHeaders.H2FP))
                            .tlsBrowser(tlsBrowser)
                            .proto(singleSanitized(lookup, GuardHeaders.PROTO))
                            .agent(singleSanitized(lookup, GuardHeaders.AGENT))
                            .payment(singleSanitized(lookup, GuardHeaders.PAYMENT))
                            .paymentStatus(singleSanitized(lookup, GuardHeaders.PAYMENT_STATUS))
                            .paymentMethod(singleSanitized(lookup, GuardHeaders.PAYMENT_METHOD))
                            .purpose(singleSanitized(lookup, GuardHeaders.PURPOSE))
                            .mcpTool(singleSanitized(lookup, GuardHeaders.MCP_TOOL))
                            .unknowns(unknowns)
                            .shadow(shadow)
                            .traceparent(singleSanitized(lookup, GuardHeaders.TRACEPARENT))
                            .requestId(singleSanitized(lookup, GuardHeaders.REQUEST_ID))
                            .source(GuardContext.Source.PROXY)
                            .originVerified(originVerified)
                            .build();
                }
            }
        }

        return inspectLocal(lookup, method, originVerified);
    }

    /**
     * Lightweight standalone fallback scorer mirroring {@code guardkit-core} HTTP-only defaults.
     * Note: local mode cannot observe pre-handshake TLS/JA4, JS beacons, or session timing.
     */
    public static GuardContext inspectLocal(HeaderLookup lookup, String method, boolean originVerified) {
        int score = 0;
        String ua = firstSanitized(lookup, "User-Agent");
        String uaLower = ua == null ? "" : ua.toLowerCase(Locale.ROOT);
        for (String pat : BOT_UA_PATTERNS) {
            if (uaLower.contains(pat)) {
                score += 25;
                break;
            }
        }
        if (firstSanitized(lookup, "Accept-Language") == null) {
            score += 15;
        }
        boolean hasSecFetch = firstSanitized(lookup, "Sec-Fetch-Mode") != null
                || firstSanitized(lookup, "Sec-Fetch-Site") != null
                || firstSanitized(lookup, "Sec-Fetch-Dest") != null;
        if (!hasSecFetch && "GET".equalsIgnoreCase(method)) {
            score += 20;
        }
        score = Math.min(100, score);

        String action;
        if (score >= 90) {
            action = "block";
        } else if (score >= 75) {
            action = "trap";
        } else if (score >= 60) {
            action = "challenge";
        } else if (score >= 40) {
            action = "tarpit";
        } else if (score >= 20) {
            action = "warn";
        } else {
            action = "allow";
        }

        return GuardContext.builder()
                .score(score)
                .action(action)
                .unknowns(List.of("tls_unterminated", "js_unobserved", "timing_insufficient"))
                .traceparent(singleSanitized(lookup, GuardHeaders.TRACEPARENT))
                .requestId(singleSanitized(lookup, GuardHeaders.REQUEST_ID))
                .source(GuardContext.Source.LOCAL)
                .originVerified(originVerified)
                .build();
    }

    private static String singleSanitized(HeaderLookup lookup, String headerName) {
        List<String> values = lookup.getValues(headerName);
        if (values == null || values.size() != 1) {
            return null;
        }
        return sanitize(values.get(0));
    }

    private static String firstSanitized(HeaderLookup lookup, String headerName) {
        List<String> values = lookup.getValues(headerName);
        if (values == null || values.isEmpty()) {
            return null;
        }
        return sanitize(values.get(0));
    }

    /**
     * Strips control characters (including CR/LF to prevent log injection) and clamps length.
     */
    static String sanitize(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        int limit = Math.min(trimmed.length(), MAX_HEADER_LEN);
        StringBuilder sb = new StringBuilder(limit);
        for (int i = 0; i < limit; i++) {
            char c = trimmed.charAt(i);
            if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
            }
        }
        String out = sb.toString().trim();
        return out.isEmpty() ? null : out;
    }

    private static Integer parseStrictScore(String raw) {
        try {
            int v = Integer.parseInt(raw);
            return Math.max(0, Math.min(100, v));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static List<String> parseCsv(String raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        String[] parts = raw.split(",");
        List<String> out = new ArrayList<>(parts.length);
        for (String p : parts) {
            String t = p.trim();
            if (!t.isEmpty() && out.size() < 32) {
                out.add(t);
            }
        }
        return out;
    }
}
