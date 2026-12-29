package dev.provenhuman.guardkit.spring;

import dev.provenhuman.guardkit.GuardContext;
import dev.provenhuman.guardkit.GuardContextHolder;
import dev.provenhuman.guardkit.GuardHeaders;
import dev.provenhuman.guardkit.RequireHuman;
import dev.provenhuman.guardkit.RequirePaidX402;
import dev.provenhuman.guardkit.RequireVerifiedAgent;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootVersion;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(
        classes = GuardKitSpringBoot4Test.TestApp.class,
        properties = {
                "guardkit.origin-token=test-origin-secret-xyz",
                "guardkit.require-origin-token=true"
        }
)
@AutoConfigureMockMvc
class GuardKitSpringBoot4Test {

    private static final String ORIGIN_TOKEN = "test-origin-secret-xyz";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void usesSpringBoot4Runtime() {
        String version = SpringBootVersion.getVersion();
        assertTrue(version != null && version.startsWith("4."), "Expected Spring Boot 4.x, got: " + version);
    }

    @Test
    void rejectsDirectBypassWithoutOriginToken() throws Exception {
        mockMvc.perform(get("/api/whoami")
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "verified:forged"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("origin_token_invalid"));
    }

    @Test
    void allowsConfiguredHealthBypassAndRejectsTraversal() throws Exception {
        mockMvc.perform(get("/healthz"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/healthz;jsessionid=123"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("origin_token_invalid"));
    }

    @Test
    void injectsGuardContextAndCleansUpMdcAndThreadLocal() throws Exception {
        mockMvc.perform(get("/api/whoami")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "7")
                        .header(GuardHeaders.JA4, "t13d1516h2_8daaf6152771_b186095e22b6")
                        .header(GuardHeaders.JA4H, "ge11cn20enus_60ca1bd65281_000000000000_000000000000")
                        .header(GuardHeaders.H2FP, "h2_fbd1beaae90a")
                        .header(GuardHeaders.TLS_BROWSER, "true")
                        .header(GuardHeaders.PROTO, "h2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action").value("allow"))
                .andExpect(jsonPath("$.score").value(7))
                .andExpect(jsonPath("$.ja4").value("t13d1516h2_8daaf6152771_b186095e22b6"))
                .andExpect(jsonPath("$.ja4h").value("ge11cn20enus_60ca1bd65281_000000000000_000000000000"))
                .andExpect(jsonPath("$.h2fp").value("h2_fbd1beaae90a"))
                .andExpect(jsonPath("$.mdcAction").value("allow"));

        assertNull(MDC.get("guard.action"), "MDC must be cleaned up after request");
        assertTrue(GuardContextHolder.current().isEmpty(), "ThreadLocal must be cleared after request");
    }

    @Test
    void enforcesRequireHumanAnnotation() throws Exception {
        mockMvc.perform(get("/api/human-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "10")
                        .header(GuardHeaders.TLS_BROWSER, "true"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/human-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "10")
                        .header(GuardHeaders.TLS_BROWSER, "false"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("browser_tls_required"));
    }

    @Test
    void enforcesRequireVerifiedAgentAnnotation() throws Exception {
        mockMvc.perform(get("/api/agent-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "web-bot-auth:openai"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agent").value("openai"));

        mockMvc.perform(get("/api/agent-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "web-bot-auth:other-bot"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("agent_identity_not_allowed"));
    }

    @Test
    void enforcesRequirePaidX402Annotation() throws Exception {
        mockMvc.perform(get("/api/paid-feed")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0"))
                .andExpect(status().isPaymentRequired())
                .andExpect(jsonPath("$.error").value("payment_required"));

        mockMvc.perform(get("/api/paid-feed")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.PAYMENT, "paid:0xabc999"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.payer").value("0xabc999"));
    }

    @Test
    void respectsShadowMode() throws Exception {
        mockMvc.perform(get("/api/human-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "block")
                        .header(GuardHeaders.SCORE, "95")
                        .header(GuardHeaders.SHADOW, "true"))
                .andExpect(status().isOk());
    }

    @Test
    void restoresPreviousMdcOnNestedCompletionAndException() throws Exception {
        MDC.put("guard.action", "outer-action");
        MDC.put("unrelated.key", "keep-me");
        try {
            mockMvc.perform(get("/api/whoami")
                            .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                            .header(GuardHeaders.ACTION, "allow")
                            .header(GuardHeaders.SCORE, "7"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.mdcAction").value("allow"));

            assertEquals("outer-action", MDC.get("guard.action"));
            assertEquals("keep-me", MDC.get("unrelated.key"));

            // Also verify restoration when downstream chain throws an exception
            var cfg = dev.provenhuman.guardkit.GuardConfig.builder()
                    .originToken(ORIGIN_TOKEN)
                    .build();
            var req = new org.springframework.mock.web.MockHttpServletRequest("GET", "/boom");
            req.addHeader(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN);
            req.addHeader(GuardHeaders.ACTION, "warn");
            req.addHeader(GuardHeaders.SCORE, "25");
            var res = new org.springframework.mock.web.MockHttpServletResponse();
            assertThrows(RuntimeException.class, () ->
                    new GuardKitServletFilter(cfg).doFilter(req, res, (r, s) -> {
                        assertEquals("warn", MDC.get("guard.action"));
                        throw new RuntimeException("boom");
                    }));
            assertEquals("outer-action", MDC.get("guard.action"));
            assertEquals("keep-me", MDC.get("unrelated.key"));
        } finally {
            MDC.remove("guard.action");
            MDC.remove("unrelated.key");
        }
        assertNull(MDC.get("guard.action"));
        assertNull(MDC.get("unrelated.key"));
    }

    @SpringBootApplication
    static class TestApp {
        @RestController
        static class DemoController {
            @GetMapping("/healthz")
            Map<String, String> healthz() {
                return Map.of("status", "ok");
            }

            @GetMapping("/api/whoami")
            Map<String, Object> whoami(GuardContext ctx) {
                return Map.of(
                        "action", ctx.action(),
                        "score", ctx.score(),
                        "ja4", ctx.ja4().orElse(""),
                        "ja4h", ctx.ja4h().orElse(""),
                        "h2fp", ctx.h2fp().orElse(""),
                        "mdcAction", String.valueOf(MDC.get("guard.action"))
                );
            }

            @RequireHuman
            @GetMapping("/api/human-only")
            Map<String, String> humanOnly(GuardContext ctx) {
                return Map.of("ok", "human", "action", ctx.action());
            }

            @RequireVerifiedAgent(allowedIdentities = {"openai"})
            @GetMapping("/api/agent-only")
            Map<String, String> agentOnly(GuardContext ctx) {
                return Map.of("agent", ctx.verifiedAgentIdentity().orElse(""));
            }

            @RequirePaidX402
            @GetMapping("/api/paid-feed")
            Map<String, String> paidFeed(GuardContext ctx) {
                return Map.of("payer", ctx.payer().orElse(""));
            }
        }
    }
}
