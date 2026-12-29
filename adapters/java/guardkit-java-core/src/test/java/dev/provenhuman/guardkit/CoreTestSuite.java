package dev.provenhuman.guardkit;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Zero-dependency test suite for {@code guardkit-java-core}.
 * Executed both by {@link GuardKitCoreTest} (JUnit 5 / Maven) and directly via {@code main()}
 * using only JDK 17+.
 */
public final class CoreTestSuite {

    private CoreTestSuite() {
    }

    public static void main(String[] args) {
        runAll();
        System.out.println("ALL guardkit-java-core TESTS PASSED (12/12)");
    }

    public static void runAll() {
        testOriginTokenConstantTimeAndDuplicateRejection();
        testFailClosedWhenOriginTokenMissingFromConfig();
        testProxyHeaderParsingAndForgedHeaderRejectionOnInvalidToken();
        testPathNormalizationAndSpringMatrixParameterBypassPrevention();
        testCrlfLogInjectionSanitizationInMdc();
        testVerifiedAgentMandateAndWebBotAuth();
        testPaidX402AndRequirePaidPolicy();
        testRequireHumanPolicyStrictChecks();
        testShadowModeRespectsObserveOnlyContract();
        testLocalFallbackScoring();
        testContextHolderScopedCleanup();
        testMalformedScoreFallsBackFailClosedAndHealthBypassIgnoresLocalBlock();
    }

    public static void testOriginTokenConstantTimeAndDuplicateRejection() {
        check(GuardOriginVerifier.verify("tok-secret-123", "tok-secret-123"), "exact token must match");
        check(!GuardOriginVerifier.verify("tok-secret-123", "tok-secret-124"), "mismatched token must fail");
        check(!GuardOriginVerifier.verify("tok-secret-123", "tok-secret-123 "), "trailing space must fail");
        check(!GuardOriginVerifier.verify("tok-secret-123", ""), "empty token must fail");
        check(!GuardOriginVerifier.verify("", ""), "blank expected token must fail");
        check(GuardOriginVerifier.verifyAll("tok-secret-123", List.of("tok-secret-123")), "single valid value must match");
        check(!GuardOriginVerifier.verifyAll("tok-secret-123", List.of("tok-secret-123", "tok-secret-123")),
                "duplicate X-Guard-Origin-Token headers must be rejected fail-closed");
        check(!GuardOriginVerifier.verifyAll("tok-secret-123", List.of("wrong", "tok-secret-123")),
                "smuggled duplicate header must be rejected");
    }

    public static void testFailClosedWhenOriginTokenMissingFromConfig() {
        boolean threw = false;
        try {
            GuardConfig.builder().requireOriginToken(true).build();
        } catch (IllegalStateException expected) {
            threw = true;
        }
        check(threw, "requireOriginToken=true without originToken must fail fast at startup");

        GuardConfig devCfg = GuardConfig.builder().requireOriginToken(false).build();
        check(!devCfg.requireOriginToken(), "dev config with requireOriginToken=false should build");
    }

    public static void testProxyHeaderParsingAndForgedHeaderRejectionOnInvalidToken() {
        GuardConfig cfg = GuardConfig.builder()
                .originToken("prod-origin-secret-999")
                .requireOriginToken(true)
                .build();

        Map<String, String> validHeaders = new LinkedHashMap<>();
        validHeaders.put("X-Guard-Origin-Token", "prod-origin-secret-999");
        validHeaders.put("X-Guard-Action", "allow");
        validHeaders.put("X-Guard-Score", "12");
        validHeaders.put("X-Guard-JA4", "t13d1516h2_8daaf6152771_b186095e22b6");
        validHeaders.put("X-Guard-JA4H", "ge11nn05enus_70f8fe92f623_000000000000_000000000000");
        validHeaders.put("X-Guard-H2FP", "h2_fbd1beaae90a");
        validHeaders.put("X-Guard-TLS-Browser", "true");
        validHeaders.put("X-Guard-Proto", "h2");
        validHeaders.put("X-Guard-Mcp-Tool", "search_docs");
        validHeaders.put("X-Guard-Unknowns", "js_unobserved, timing_insufficient");
        validHeaders.put("X-Request-Id", "req-abc-123");

        GuardContext ctx = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(validHeaders), "GET", cfg);
        check(ctx.isOriginVerified(), "valid origin token must mark originVerified");
        check(ctx.source() == GuardContext.Source.PROXY, "valid origin token must trust proxy headers");
        check(ctx.score() == 12, "score must parse");
        check("allow".equals(ctx.action()), "action must parse");
        check("t13d1516h2_8daaf6152771_b186095e22b6".equals(ctx.ja4().orElse(null)), "ja4 must parse");
        check("ge11nn05enus_70f8fe92f623_000000000000_000000000000".equals(ctx.ja4h().orElse(null)), "ja4h must parse");
        check("h2_fbd1beaae90a".equals(ctx.h2fp().orElse(null)), "h2fp must parse");
        check(Boolean.TRUE.equals(ctx.tlsBrowser().orElse(null)), "tlsBrowser must parse");
        check("h2".equals(ctx.proto().orElse(null)), "proto must parse");
        check("search_docs".equals(ctx.mcpTool().orElse(null)), "mcpTool must parse");
        check(ctx.hasUnknown("js_unobserved") && ctx.hasUnknown("timing_insufficient"), "unknowns must parse");
        check(GuardPolicy.evaluateFilter(ctx, "/api/articles", cfg).isAllowed(), "valid request must pass filter");

        // Attacker bypasses proxy directly and forges X-Guard-Agent + X-Guard-Action
        Map<String, String> forged = new LinkedHashMap<>();
        forged.put("X-Guard-Origin-Token", "wrong-token");
        forged.put("X-Guard-Action", "allow");
        forged.put("X-Guard-Score", "0");
        forged.put("X-Guard-Agent", "verified:super-admin");
        forged.put("X-Guard-Payment", "paid:0xattacker");
        forged.put("User-Agent", "curl/8.5");

        GuardContext untrusted = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(forged), "GET", cfg);
        check(!untrusted.isOriginVerified(), "wrong token must not verify origin");
        check(untrusted.source() == GuardContext.Source.LOCAL, "wrong token must fall back to LOCAL");
        check(!untrusted.isVerifiedAgent(), "forged X-Guard-Agent must be ignored");
        check(!untrusted.isPaid(), "forged X-Guard-Payment must be ignored");

        GuardPolicy.Decision decision = GuardPolicy.evaluateFilter(untrusted, "/api/articles", cfg);
        check(!decision.isAllowed() && decision.statusCode() == 403, "invalid origin token must be rejected 403");
    }

    public static void testPathNormalizationAndSpringMatrixParameterBypassPrevention() {
        GuardConfig cfg = GuardConfig.builder()
                .originToken("prod-origin-secret")
                .requireOriginToken(true)
                .build();

        check("/actuator/health".equals(GuardPathNormalizer.normalize("/actuator//health")), "double slash normalize");
        check("/api/admin".equals(GuardPathNormalizer.normalize("/actuator/health/../../api/admin")), "dotdot normalize");
        check("/api/admin".equals(GuardPathNormalizer.normalize("/actuator/health/%2e%2e/%2e%2e/api/admin")),
                "encoded traversal normalize");
        check("/api/admin".equals(GuardPathNormalizer.normalize("/actuator/health/%252e%252e/%252e%252e/api/admin")),
                "double-encoded traversal normalize");

        GuardContext unverified = GuardContext.builder()
                .source(GuardContext.Source.LOCAL)
                .originVerified(false)
                .action("allow")
                .build();

        // Legitimate kubelet health probe passes bypass
        check(GuardPolicy.evaluateFilter(unverified, "/actuator/health", cfg).isAllowed(),
                "exact health bypass must be allowed");
        check(GuardPolicy.evaluateFilter(unverified, "/healthz", cfg).isAllowed(),
                "/healthz bypass must be allowed");

        // Traversal and Spring/Tomcat matrix parameter bypass attempts MUST FAIL 403
        check(!GuardPolicy.evaluateFilter(unverified, "/actuator/health/../../api/secret", cfg).isAllowed(),
                "traversal out of health bypass must be denied");
        check(!GuardPolicy.evaluateFilter(unverified, "/actuator/health;jsessionid=123", cfg).isAllowed(),
                "semicolon matrix parameter on bypass path must be denied");
        check(!GuardPolicy.evaluateFilter(unverified, "/actuator/health%3bfoo", cfg).isAllowed(),
                "encoded semicolon on bypass path must be denied");
        check(!GuardPolicy.evaluateFilter(unverified, "/actuator/health%00", cfg).isAllowed(),
                "encoded null byte on bypass path must be denied");
    }

    public static void testCrlfLogInjectionSanitizationInMdc() {
        GuardConfig cfg = GuardConfig.builder()
                .originToken("tok")
                .requireOriginToken(true)
                .build();

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Guard-Origin-Token", "tok");
        headers.put("X-Guard-Action", "allow\r\nFAKE_LOG=injected");
        headers.put("X-Guard-Score", "10");
        headers.put("X-Guard-JA4", "t13d1516h2_abc\nforged");

        GuardContext ctx = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(headers), "GET", cfg);
        Map<String, String> mdc = ctx.toMdcMap();
        for (String v : mdc.values()) {
            check(!v.contains("\r") && !v.contains("\n"), "MDC values must never contain CR or LF: " + v);
        }
    }

    public static void testVerifiedAgentMandateAndWebBotAuth() {
        GuardConfig cfg = GuardConfig.builder().requireOriginToken(false).build();

        GuardContext mandateCtx = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .agent("verified:m-partner-42")
                .build();
        check(mandateCtx.isVerifiedAgent(), "verified: mandate must be recognized");
        check("m-partner-42".equals(mandateCtx.verifiedAgentIdentity().orElse(null)), "mandate id extracted");

        GuardContext wbaCtx = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .agent("web-bot-auth:openai")
                .build();
        check(wbaCtx.isVerifiedAgent(), "web-bot-auth: operator must be recognized");
        check("openai".equals(wbaCtx.verifiedAgentIdentity().orElse(null)), "wba operator extracted");

        RequireVerifiedAgent anyRule = getAnnotation("anyAgentEndpoint", RequireVerifiedAgent.class);
        RequireVerifiedAgent scopedRule = getAnnotation("scopedAgentEndpoint", RequireVerifiedAgent.class);

        check(GuardPolicy.evaluateRequireVerifiedAgent(mandateCtx, anyRule, cfg).isAllowed(),
                "any verified agent allowed");
        check(GuardPolicy.evaluateRequireVerifiedAgent(wbaCtx, scopedRule, cfg).isAllowed(),
                "allowed WBA operator passes scoped rule");
        check(!GuardPolicy.evaluateRequireVerifiedAgent(mandateCtx, scopedRule, cfg).isAllowed(),
                "unlisted mandate blocked by scoped rule");
    }

    public static void testPaidX402AndRequirePaidPolicy() {
        GuardConfig cfg = GuardConfig.builder().requireOriginToken(false).build();
        RequirePaidX402 paidRule = getAnnotation("paidEndpoint", RequirePaidX402.class);

        GuardContext unpaid = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .build();
        GuardPolicy.Decision d1 = GuardPolicy.evaluateRequirePaidX402(unpaid, paidRule, cfg);
        check(!d1.isAllowed() && d1.statusCode() == 402, "unpaid request must receive 402");

        GuardContext paid = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .payment("paid:0xabc123")
                .paymentStatus("settled")
                .paymentMethod("x402_facilitator")
                .build();
        check(paid.isPaid() && "0xabc123".equals(paid.payer().orElse(null)), "payer must parse");
        check(paid.paymentStatus().orElse(null) == GuardContext.PaymentStatus.SETTLED, "settled status must parse");
        check("x402_facilitator".equals(paid.paymentMethod().orElse(null)), "payment method must parse");
        check(GuardPolicy.evaluateRequirePaidX402(paid, paidRule, cfg).isAllowed(), "paid request must pass");

        // Pre-settlement authorized/reserved headers must NOT satisfy RequirePaidX402 (settled-only!)
        GuardContext authorized = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .payment("authorized:0xabc123")
                .paymentStatus("authorized")
                .paymentMethod("x402_facilitator")
                .build();
        check(!authorized.isPaid() && authorized.payer().isEmpty(), "authorized pre-settlement must not count as paid");
        check(authorized.isPaymentAuthorizedOrSettled(), "authorized must satisfy isPaymentAuthorizedOrSettled");
        check(authorized.paymentStatus().orElse(null) == GuardContext.PaymentStatus.AUTHORIZED, "authorized status");
        check(!GuardPolicy.evaluateRequirePaidX402(authorized, paidRule, cfg).isAllowed(),
                "RequirePaidX402 must reject pre-settlement authorized header");

        GuardContext reserved = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .payment("reserved:ck:sess1")
                .paymentStatus("reserved")
                .paymentMethod("prepaid_credits")
                .build();
        check(!reserved.isPaid(), "reserved prepaid credit must not count as settled paid");
        check(reserved.isPaymentAuthorizedOrSettled(), "reserved must satisfy isPaymentAuthorizedOrSettled");
    }

    public static void testRequireHumanPolicyStrictChecks() {
        GuardConfig cfg = GuardConfig.builder().requireOriginToken(false).build();
        RequireHuman humanRule = getAnnotation("humanEndpoint", RequireHuman.class);

        GuardContext realHuman = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .score(5)
                .tlsBrowser(true)
                .build();
        check(GuardPolicy.evaluateRequireHuman(realHuman, humanRule, cfg).isAllowed(), "browser human allowed");

        GuardContext nonBrowserTls = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .score(5)
                .tlsBrowser(false)
                .build();
        check(!GuardPolicy.evaluateRequireHuman(nonBrowserTls, humanRule, cfg).isAllowed(),
                "non-browser TLS denied by RequireHuman");

        GuardContext aiCrawler = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .score(5)
                .tlsBrowser(true)
                .purpose("ai-input")
                .build();
        check(!GuardPolicy.evaluateRequireHuman(aiCrawler, humanRule, cfg).isAllowed(),
                "AI purpose crawler denied by RequireHuman");

        GuardContext localOnly = GuardContext.builder()
                .source(GuardContext.Source.LOCAL)
                .action("allow")
                .score(0)
                .build();
        check(!GuardPolicy.evaluateRequireHuman(localOnly, humanRule, cfg).isAllowed(),
                "LOCAL source must never satisfy RequireHuman");

        // Missing session cookie (session_unverified) must NOT be penalized by default
        GuardContext unverifiedSession = GuardContext.builder()
                .source(GuardContext.Source.PROXY)
                .action("allow")
                .score(0)
                .tlsBrowser(true)
                .unknowns(List.of("session_unverified", "js_unobserved", "timing_insufficient"))
                .build();
        check(GuardPolicy.evaluateRequireHuman(unverifiedSession, humanRule, cfg).isAllowed(),
                "default RequireHuman allows low-risk request with session_unverified");

        // Opt-in requireVerifiedSession=true rejects session_unverified explicitly
        RequireHuman strictSessionRule = getAnnotation("strictSessionHumanEndpoint", RequireHuman.class);
        GuardPolicy.Decision dUnver = GuardPolicy.evaluateRequireHuman(unverifiedSession, strictSessionRule, cfg);
        check(!dUnver.isAllowed() && "verified_session_required".equals(dUnver.reason()),
                "requireVerifiedSession=true must reject session_unverified");
        check(GuardPolicy.evaluateRequireHuman(realHuman, strictSessionRule, cfg).isAllowed(),
                "requireVerifiedSession=true allows verified session without session_unverified");
    }

    public static void testShadowModeRespectsObserveOnlyContract() {
        GuardConfig cfg = GuardConfig.builder()
                .originToken("tok")
                .requireOriginToken(true)
                .respectShadowMode(true)
                .build();

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Guard-Origin-Token", "tok");
        headers.put("X-Guard-Action", "block");
        headers.put("X-Guard-Score", "95");
        headers.put("X-Guard-Shadow", "true");

        GuardContext ctx = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(headers), "GET", cfg);
        check(ctx.isShadow(), "shadow flag parsed");
        check(GuardPolicy.evaluateFilter(ctx, "/articles", cfg).isAllowed(),
                "shadow mode must not block on action=block");

        RequireHuman humanRule = getAnnotation("humanEndpoint", RequireHuman.class);
        check(GuardPolicy.evaluateRequireHuman(ctx, humanRule, cfg).isAllowed(),
                "shadow mode must not block RequireHuman");
    }

    public static void testLocalFallbackScoring() {
        GuardConfig cfg = GuardConfig.builder()
                .requireOriginToken(false)
                .trustProxyHeaders(false)
                .build();

        Map<String, String> curlHeaders = Map.of("User-Agent", "curl/8.5.0");
        GuardContext bot = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(curlHeaders), "GET", cfg);
        check(bot.source() == GuardContext.Source.LOCAL, "local source");
        check(bot.score() == 60 && "challenge".equals(bot.action()),
                "curl without Accept-Language/Sec-Fetch should score 60 (challenge), got " + bot.score());

        Map<String, String> browserHeaders = Map.of(
                "User-Agent", "Mozilla/5.0 Chrome/131.0",
                "Accept-Language", "en-US,en;q=0.9",
                "Sec-Fetch-Mode", "navigate"
        );
        GuardContext human = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(browserHeaders), "GET", cfg);
        check(human.score() == 0 && "allow".equals(human.action()), "browser local score should be 0/allow");
    }

    @SuppressWarnings("try")
    public static void testContextHolderScopedCleanup() {
        GuardContext outer = GuardContext.builder().action("allow").score(0).build();
        GuardContext inner = GuardContext.builder().action("warn").score(25).build();

        check(GuardContextHolder.current().isEmpty(), "holder starts empty");
        try (GuardContextHolder.Scope s1 = GuardContextHolder.openScope(outer)) {
            check(GuardContextHolder.current().orElseThrow() == outer, "outer active");
            try (GuardContextHolder.Scope s2 = GuardContextHolder.openScope(inner)) {
                check(GuardContextHolder.current().orElseThrow() == inner, "inner active");
            }
            check(GuardContextHolder.current().orElseThrow() == outer, "outer restored after inner close");
        }
        check(GuardContextHolder.current().isEmpty(), "holder cleared after outer close");
    }

    public static void testMalformedScoreFallsBackFailClosedAndHealthBypassIgnoresLocalBlock() {
        GuardConfig cfg = GuardConfig.builder()
                .originToken("prod-tok")
                .requireOriginToken(true)
                .blockActions(List.of("block", "challenge", "tarpit"))
                .build();

        // Malformed non-numeric X-Guard-Score must fall back to LOCAL rather than silently defaulting to 0
        Map<String, String> malformed = new LinkedHashMap<>();
        malformed.put("X-Guard-Origin-Token", "prod-tok");
        malformed.put("X-Guard-Action", "allow");
        malformed.put("X-Guard-Score", "not-a-number");
        malformed.put("User-Agent", "curl/8.5");
        GuardContext malformedCtx = GuardHeaderParser.parse(GuardHeaderParser.fromSingleMap(malformed), "GET", cfg);
        check(malformedCtx.source() == GuardContext.Source.LOCAL,
                "malformed X-Guard-Score must fall back to LOCAL");

        // Health probe via curl without origin token must still pass bypass path even with strict blockActions
        GuardContext curlHealth = GuardHeaderParser.parse(
                GuardHeaderParser.fromSingleMap(Map.of("User-Agent", "curl/8.5")), "GET", cfg);
        check("challenge".equals(curlHealth.action()), "curl health locally scores challenge");
        check(GuardPolicy.evaluateFilter(curlHealth, "/actuator/health", cfg).isAllowed(),
                "legitimate health probe must pass bypass path");
        // Yet calling @RequireHuman on that unverified context MUST still deny 403
        RequireHuman humanRule = getAnnotation("humanEndpoint", RequireHuman.class);
        check(!GuardPolicy.evaluateRequireHuman(curlHealth, humanRule, cfg).isAllowed(),
                "unverified health bypass context must never satisfy @RequireHuman");
    }

    private static <A extends java.lang.annotation.Annotation> A getAnnotation(String method, Class<A> type) {
        try {
            A ann = PolicyFixtures.class.getDeclaredMethod(method).getAnnotation(type);
            if (ann == null) {
                throw new AssertionError("Missing annotation " + type.getSimpleName() + " on " + method);
            }
            return ann;
        } catch (NoSuchMethodException e) {
            throw new AssertionError(e);
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    private static final class PolicyFixtures {
        @RequireVerifiedAgent
        void anyAgentEndpoint() {
        }

        @RequireVerifiedAgent(allowedIdentities = {"openai", "partner-bot"})
        void scopedAgentEndpoint() {
        }

        @RequirePaidX402
        void paidEndpoint() {
        }

        @RequireHuman(maxScore = 35, requireTlsBrowser = true)
        void humanEndpoint() {
        }

        @RequireHuman(maxScore = 35, requireTlsBrowser = true, requireVerifiedSession = true)
        void strictSessionHumanEndpoint() {
        }
    }
}
