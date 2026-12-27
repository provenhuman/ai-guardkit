package dev.provenhuman.guardkit;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Evaluates perimeter trust and endpoint-level annotations against a {@link GuardContext}.
 */
public final class GuardPolicy {

    public static final class Decision {
        private final boolean allowed;
        private final int statusCode;
        private final String reason;

        private Decision(boolean allowed, int statusCode, String reason) {
            this.allowed = allowed;
            this.statusCode = statusCode;
            this.reason = reason;
        }

        public static Decision allow() {
            return new Decision(true, 200, "ok");
        }

        public static Decision deny(int statusCode, String reason) {
            return new Decision(false, statusCode, reason);
        }

        public boolean isAllowed() {
            return allowed;
        }

        public int statusCode() {
            return statusCode;
        }

        public String reason() {
            return reason;
        }
    }

    private GuardPolicy() {
    }

    /**
     * Evaluates filter-level origin authentication and {@code blockActions}.
     */
    public static Decision evaluateFilter(GuardContext ctx, String rawPath, GuardConfig config) {
        boolean bypassAllowed = !GuardPathNormalizer.hasSuspiciousPathSyntax(rawPath)
                && config.isOriginBypassPath(rawPath);
        if (config.requireOriginToken()) {
            if (bypassAllowed && !ctx.isOriginVerified()) {
                // Allow local/kubelet health probes without triggering local fallback blockActions.
                return Decision.allow();
            }
            if (!ctx.isOriginVerified()) {
                return Decision.deny(403, "origin_token_invalid");
            }
        }
        if (ctx.isShadow() && config.respectShadowMode()) {
            return Decision.allow();
        }
        if (config.blockActions().contains(ctx.action())) {
            return Decision.deny(403, "guardkit_action_" + ctx.action());
        }
        return Decision.allow();
    }

    /**
     * Evaluates {@link RequireHuman} on a controller or handler method.
     */
    public static Decision evaluateRequireHuman(GuardContext ctx, RequireHuman rule, GuardConfig config) {
        if (ctx == null) {
            return Decision.deny(403, "missing_guard_context");
        }
        if (config.requireOriginToken() && !ctx.isOriginVerified()) {
            return Decision.deny(403, "origin_token_invalid");
        }
        if (ctx.isShadow() && config.respectShadowMode()) {
            return Decision.allow();
        }
        if (ctx.source() != GuardContext.Source.PROXY) {
            return Decision.deny(403, "untrusted_guard_source");
        }
        if (!"allow".equals(ctx.action()) && !"allow_with_notice".equals(ctx.action())) {
            return Decision.deny(403, "human_action_required");
        }
        if (ctx.score() > rule.maxScore()) {
            return Decision.deny(403, "human_score_exceeded");
        }
        if (ctx.isVerifiedAgent() || ctx.purpose().isPresent()) {
            return Decision.deny(403, "automated_agent_not_allowed");
        }
        if (rule.requireTlsBrowser() && !Boolean.TRUE.equals(ctx.tlsBrowser().orElse(null))) {
            return Decision.deny(403, "browser_tls_required");
        }
        if (rule.requireVerifiedSession() && ctx.hasUnknown("session_unverified")) {
            return Decision.deny(403, "verified_session_required");
        }
        return Decision.allow();
    }

    /**
     * Evaluates {@link RequireVerifiedAgent} on a controller or handler method.
     */
    public static Decision evaluateRequireVerifiedAgent(
            GuardContext ctx,
            RequireVerifiedAgent rule,
            GuardConfig config) {
        if (ctx == null) {
            return Decision.deny(403, "missing_guard_context");
        }
        if (config.requireOriginToken() && !ctx.isOriginVerified()) {
            return Decision.deny(403, "origin_token_invalid");
        }
        if (ctx.isShadow() && config.respectShadowMode()) {
            return Decision.allow();
        }
        if (!ctx.isVerifiedAgent()) {
            return Decision.deny(403, "verified_agent_required");
        }
        String[] allowed = rule.allowedIdentities();
        if (allowed != null && allowed.length > 0) {
            Set<String> allowSet = Arrays.stream(allowed)
                    .filter(s -> s != null && !s.isBlank())
                    .map(String::trim)
                    .collect(Collectors.toSet());
            String id = ctx.verifiedAgentIdentity().orElse("");
            String raw = ctx.agent().orElse("");
            if (!allowSet.contains(id) && !allowSet.contains(raw)) {
                return Decision.deny(403, "agent_identity_not_allowed");
            }
        }
        return Decision.allow();
    }

    /**
     * Evaluates {@link RequirePaidX402} on a controller or handler method.
     */
    public static Decision evaluateRequirePaidX402(
            GuardContext ctx,
            RequirePaidX402 rule,
            GuardConfig config) {
        if (ctx == null) {
            return Decision.deny(402, "missing_guard_context");
        }
        if (config.requireOriginToken() && !ctx.isOriginVerified()) {
            return Decision.deny(403, "origin_token_invalid");
        }
        if (ctx.isShadow() && config.respectShadowMode()) {
            return Decision.allow();
        }
        if (!ctx.isPaid()) {
            return Decision.deny(rule.statusCode(), "payment_required");
        }
        return Decision.allow();
    }
}
