package dev.provenhuman.guardkit;

/**
 * Canonical HTTP header names emitted by {@code guardkit-proxy} toward trusted upstream applications.
 *
 * <p>{@code guardkit-proxy} strips any client-supplied copies of these headers before injecting
 * authoritative values. Upstream applications MUST still authenticate the proxy hop via
 * {@link #ORIGIN_TOKEN} ({@code proxy.origin_token}) and bind exclusively to loopback or an isolated
 * internal network so direct bypass requests cannot forge {@code X-Guard-*} headers.
 */
public final class GuardHeaders {

    public static final String ORIGIN_TOKEN = "X-Guard-Origin-Token";
    public static final String ACTION = "X-Guard-Action";
    public static final String SCORE = "X-Guard-Score";
    public static final String JA4 = "X-Guard-JA4";
    public static final String JA4H = "X-Guard-JA4H";
    public static final String H2FP = "X-Guard-H2FP";
    public static final String TLS_BROWSER = "X-Guard-TLS-Browser";
    public static final String PROTO = "X-Guard-Proto";
    public static final String AGENT = "X-Guard-Agent";
    public static final String PAYMENT = "X-Guard-Payment";
    public static final String PAYMENT_STATUS = "X-Guard-Payment-Status";
    public static final String PAYMENT_METHOD = "X-Guard-Payment-Method";
    public static final String PURPOSE = "X-Guard-Purpose";
    public static final String UNKNOWNS = "X-Guard-Unknowns";
    public static final String SHADOW = "X-Guard-Shadow";
    public static final String MCP_TOOL = "X-Guard-Mcp-Tool";
    public static final String TRACEPARENT = "traceparent";
    public static final String REQUEST_ID = "X-Request-Id";

    private GuardHeaders() {
    }
}
