package dev.provenhuman.guardkit;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable security context produced from authoritative {@code guardkit-proxy} headers
 * (or lightweight local fallback scoring when proxy trust is explicitly disabled).
 */
public final class GuardContext {

    public enum Source {
        PROXY,
        LOCAL
    }

    private final int score;
    private final String action;
    private final String ja4;
    private final Boolean tlsBrowser;
    private final String proto;
    private final String agent;
    private final String payment;
    private final String purpose;
    private final String mcpTool;
    private final List<String> unknowns;
    private final boolean shadow;
    private final String traceparent;
    private final String requestId;
    private final Source source;
    private final boolean originVerified;

    private GuardContext(Builder b) {
        this.score = Math.max(0, Math.min(100, b.score));
        this.action = b.action == null || b.action.isBlank()
                ? "allow"
                : b.action.trim().toLowerCase(Locale.ROOT);
        this.ja4 = b.ja4;
        this.tlsBrowser = b.tlsBrowser;
        this.proto = b.proto;
        this.agent = b.agent;
        this.payment = b.payment;
        this.purpose = b.purpose;
        this.mcpTool = b.mcpTool;
        this.unknowns = b.unknowns == null
                ? List.of()
                : Collections.unmodifiableList(List.copyOf(b.unknowns));
        this.shadow = b.shadow;
        this.traceparent = b.traceparent;
        this.requestId = b.requestId;
        this.source = Objects.requireNonNull(b.source, "source");
        this.originVerified = b.originVerified;
    }

    public static Builder builder() {
        return new Builder();
    }

    public int score() {
        return score;
    }

    public String action() {
        return action;
    }

    public Optional<String> ja4() {
        return Optional.ofNullable(ja4);
    }

    public Optional<Boolean> tlsBrowser() {
        return Optional.ofNullable(tlsBrowser);
    }

    public Optional<String> proto() {
        return Optional.ofNullable(proto);
    }

    public Optional<String> agent() {
        return Optional.ofNullable(agent);
    }

    public Optional<String> payment() {
        return Optional.ofNullable(payment);
    }

    public Optional<String> purpose() {
        return Optional.ofNullable(purpose);
    }

    public Optional<String> mcpTool() {
        return Optional.ofNullable(mcpTool);
    }

    public List<String> unknowns() {
        return unknowns;
    }

    public boolean isShadow() {
        return shadow;
    }

    public Optional<String> traceparent() {
        return Optional.ofNullable(traceparent);
    }

    public Optional<String> requestId() {
        return Optional.ofNullable(requestId);
    }

    public Source source() {
        return source;
    }

    public boolean isOriginVerified() {
        return originVerified;
    }

    /**
     * Returns {@code true} if the proxy cryptographically verified the caller via Ed25519 mandate
     * ({@code verified:<id>}) or RFC 9421 Web Bot Auth ({@code web-bot-auth:<operator>}).
     */
    public boolean isVerifiedAgent() {
        return verifiedAgentIdentity().isPresent();
    }

    /**
     * Extracts the mandate ID or RFC 9421 Web Bot Auth operator name when {@link #isVerifiedAgent()} is true.
     */
    public Optional<String> verifiedAgentIdentity() {
        if (source != Source.PROXY || agent == null) {
            return Optional.empty();
        }
        if (agent.startsWith("verified:") && agent.length() > "verified:".length()) {
            return Optional.of(agent.substring("verified:".length()));
        }
        if (agent.startsWith("web-bot-auth:") && agent.length() > "web-bot-auth:".length()) {
            return Optional.of(agent.substring("web-bot-auth:".length()));
        }
        return Optional.empty();
    }

    /**
     * Returns {@code true} if the proxy verified an HTTP 402 / x402 payment or prepaid credit settlement.
     */
    public boolean isPaid() {
        return payer().isPresent();
    }

    /**
     * Extracts the settled payer identifier from {@code X-Guard-Payment: paid:<payer>}.
     */
    public Optional<String> payer() {
        if (source != Source.PROXY || payment == null) {
            return Optional.empty();
        }
        if (payment.startsWith("paid:") && payment.length() > "paid:".length()) {
            return Optional.of(payment.substring("paid:".length()));
        }
        return Optional.empty();
    }

    public boolean hasUnknown(String code) {
        return code != null && unknowns.contains(code);
    }

    /**
     * Returns a sanitized map suitable for populating SLF4J / Log4j2 MDC without CRLF log injection.
     */
    public Map<String, String> toMdcMap() {
        Map<String, String> mdc = new LinkedHashMap<>();
        mdc.put("guard.action", action);
        mdc.put("guard.score", Integer.toString(score));
        mdc.put("guard.source", source.name().toLowerCase(Locale.ROOT));
        mdc.put("guard.shadow", Boolean.toString(shadow));
        if (ja4 != null) {
            mdc.put("guard.ja4", ja4);
        }
        if (proto != null) {
            mdc.put("guard.proto", proto);
        }
        if (agent != null) {
            mdc.put("guard.agent", agent);
        }
        if (payment != null) {
            mdc.put("guard.payment", payment);
        }
        if (purpose != null) {
            mdc.put("guard.purpose", purpose);
        }
        if (mcpTool != null) {
            mdc.put("guard.mcp_tool", mcpTool);
        }
        if (requestId != null) {
            mdc.put("guard.request_id", requestId);
        }
        return Collections.unmodifiableMap(mdc);
    }

    @Override
    public String toString() {
        return "GuardContext{"
                + "score=" + score
                + ", action='" + action + '\''
                + ", ja4='" + ja4 + '\''
                + ", tlsBrowser=" + tlsBrowser
                + ", proto='" + proto + '\''
                + ", agent='" + agent + '\''
                + ", payment='" + payment + '\''
                + ", purpose='" + purpose + '\''
                + ", mcpTool='" + mcpTool + '\''
                + ", shadow=" + shadow
                + ", source=" + source
                + ", originVerified=" + originVerified
                + '}';
    }

    public static final class Builder {
        private int score;
        private String action = "allow";
        private String ja4;
        private Boolean tlsBrowser;
        private String proto;
        private String agent;
        private String payment;
        private String purpose;
        private String mcpTool;
        private List<String> unknowns = List.of();
        private boolean shadow;
        private String traceparent;
        private String requestId;
        private Source source = Source.PROXY;
        private boolean originVerified;

        public Builder score(int score) {
            this.score = score;
            return this;
        }

        public Builder action(String action) {
            this.action = action;
            return this;
        }

        public Builder ja4(String ja4) {
            this.ja4 = ja4;
            return this;
        }

        public Builder tlsBrowser(Boolean tlsBrowser) {
            this.tlsBrowser = tlsBrowser;
            return this;
        }

        public Builder proto(String proto) {
            this.proto = proto;
            return this;
        }

        public Builder agent(String agent) {
            this.agent = agent;
            return this;
        }

        public Builder payment(String payment) {
            this.payment = payment;
            return this;
        }

        public Builder purpose(String purpose) {
            this.purpose = purpose;
            return this;
        }

        public Builder mcpTool(String mcpTool) {
            this.mcpTool = mcpTool;
            return this;
        }

        public Builder unknowns(List<String> unknowns) {
            this.unknowns = unknowns;
            return this;
        }

        public Builder shadow(boolean shadow) {
            this.shadow = shadow;
            return this;
        }

        public Builder traceparent(String traceparent) {
            this.traceparent = traceparent;
            return this;
        }

        public Builder requestId(String requestId) {
            this.requestId = requestId;
            return this;
        }

        public Builder source(Source source) {
            this.source = source;
            return this;
        }

        public Builder originVerified(boolean originVerified) {
            this.originVerified = originVerified;
            return this;
        }

        public GuardContext build() {
            return new GuardContext(this);
        }
    }
}
