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

    public enum PaymentStatus {
        REQUIRED,
        AUTHORIZED,
        RESERVED,
        EXECUTING,
        SETTLING,
        SETTLED,
        PENDING,
        REJECTED
    }

    private final int score;
    private final String action;
    private final String ja4;
    private final String ja4h;
    private final String h2fp;
    private final Boolean tlsBrowser;
    private final String proto;
    private final String agent;
    private final String payment;
    private final PaymentStatus paymentStatus;
    private final String paymentMethod;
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
        this.ja4h = b.ja4h;
        this.h2fp = b.h2fp;
        this.tlsBrowser = b.tlsBrowser;
        this.proto = b.proto;
        this.agent = b.agent;
        this.payment = b.payment;
        this.paymentStatus = parsePaymentStatus(b.paymentStatus, b.payment, b.source);
        this.paymentMethod = b.paymentMethod;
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

    public Optional<String> ja4h() {
        return Optional.ofNullable(ja4h);
    }

    public Optional<String> h2fp() {
        return Optional.ofNullable(h2fp);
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

    public Optional<PaymentStatus> paymentStatus() {
        return Optional.ofNullable(paymentStatus);
    }

    public Optional<String> paymentMethod() {
        return Optional.ofNullable(paymentMethod);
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
     * Returns {@code true} ONLY when the proxy confirmed a completed settlement
     * ({@code X-Guard-Payment: paid:<payer>} or {@code settled:<payer>} with status {@code SETTLED}).
     * Pre-settlement {@code authorized:<payer>} / {@code reserved:<payer>} headers do NOT return true here.
     */
    public boolean isPaid() {
        return payer().isPresent();
    }

    /**
     * Returns {@code true} when a payment is already settled OR pre-authorized/reserved for
     * deferred settlement after tool execution (e.g. MCP {@code tools/call}).
     */
    public boolean isPaymentAuthorizedOrSettled() {
        if (source != Source.PROXY) {
            return false;
        }
        return paymentStatus == PaymentStatus.SETTLED
                || paymentStatus == PaymentStatus.AUTHORIZED
                || paymentStatus == PaymentStatus.RESERVED;
    }

    /**
     * Extracts the confirmed settled payer identifier from {@code X-Guard-Payment: paid:<payer>}
     * or {@code settled:<payer>}. Returns empty for pre-settlement {@code authorized:} / {@code reserved:}.
     */
    public Optional<String> payer() {
        if (source != Source.PROXY || payment == null) {
            return Optional.empty();
        }
        if (paymentStatus != null && paymentStatus != PaymentStatus.SETTLED) {
            return Optional.empty();
        }
        if (payment.startsWith("paid:") && payment.length() > "paid:".length()) {
            return Optional.of(payment.substring("paid:".length()));
        }
        if (payment.startsWith("settled:") && payment.length() > "settled:".length()) {
            return Optional.of(payment.substring("settled:".length()));
        }
        return Optional.empty();
    }

    private static PaymentStatus parsePaymentStatus(String rawStatus, String rawPayment, Source src) {
        if (src != Source.PROXY) {
            return null;
        }
        if (rawStatus != null && !rawStatus.isBlank()) {
            switch (rawStatus.trim().toLowerCase(Locale.ROOT)) {
                case "required": return PaymentStatus.REQUIRED;
                case "authorized": return PaymentStatus.AUTHORIZED;
                case "reserved": return PaymentStatus.RESERVED;
                case "executing": return PaymentStatus.EXECUTING;
                case "settling": return PaymentStatus.SETTLING;
                case "settled": return PaymentStatus.SETTLED;
                case "pending": return PaymentStatus.PENDING;
                case "rejected": return PaymentStatus.REJECTED;
                default: break;
            }
        }
        if (rawPayment != null) {
            if (rawPayment.startsWith("paid:") || rawPayment.startsWith("settled:")) {
                return PaymentStatus.SETTLED;
            }
            if (rawPayment.startsWith("authorized:")) {
                return PaymentStatus.AUTHORIZED;
            }
            if (rawPayment.startsWith("reserved:")) {
                return PaymentStatus.RESERVED;
            }
        }
        return null;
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
        private String ja4h;
        private String h2fp;
        private Boolean tlsBrowser;
        private String proto;
        private String agent;
        private String payment;
        private String paymentStatus;
        private String paymentMethod;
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

        public Builder ja4h(String ja4h) {
            this.ja4h = ja4h;
            return this;
        }

        public Builder h2fp(String h2fp) {
            this.h2fp = h2fp;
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

        public Builder paymentStatus(String paymentStatus) {
            this.paymentStatus = paymentStatus;
            return this;
        }

        public Builder paymentMethod(String paymentMethod) {
            this.paymentMethod = paymentMethod;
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
