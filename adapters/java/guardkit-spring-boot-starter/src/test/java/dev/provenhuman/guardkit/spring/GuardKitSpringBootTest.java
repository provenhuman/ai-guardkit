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
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Map;

import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(
        classes = GuardKitSpringBootTest.TestApp.class,
        properties = {
                "guardkit.origin-token=test-origin-secret-xyz",
                "guardkit.require-origin-token=true"
        }
)
@AutoConfigureMockMvc
class GuardKitSpringBootTest {

    private static final String ORIGIN_TOKEN = "test-origin-secret-xyz";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void usesSpringBoot3Runtime() {
        String version = org.springframework.boot.SpringBootVersion.getVersion();
        assertTrue(version != null && version.startsWith("3."), "Expected Spring Boot 3.x, got: " + version);
    }

    @Test
    void rejectsDirectBypassWithoutOriginToken() throws Exception {
        mockMvc.perform(get("/api/whoami")
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "verified:forged"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error", is("origin_token_invalid")));
    }

    @Test
    void allowsConfiguredHealthBypassAndRejectsTraversal() throws Exception {
        mockMvc.perform(get("/healthz"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/healthz;jsessionid=123"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error", is("origin_token_invalid")));
    }

    @Test
    void injectsGuardContextAndCleansUpMdcAndThreadLocal() throws Exception {
        mockMvc.perform(get("/api/whoami")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "7")
                        .header(GuardHeaders.JA4, "t13d1516h2_8daaf6152771_b186095e22b6")
                        .header(GuardHeaders.TLS_BROWSER, "true")
                        .header(GuardHeaders.PROTO, "h2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.action", is("allow")))
                .andExpect(jsonPath("$.score", is(7)))
                .andExpect(jsonPath("$.ja4", is("t13d1516h2_8daaf6152771_b186095e22b6")))
                .andExpect(jsonPath("$.mdcAction", is("allow")));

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
                .andExpect(jsonPath("$.error", is("browser_tls_required")));
    }

    @Test
    void enforcesRequireVerifiedAgentAnnotation() throws Exception {
        mockMvc.perform(get("/api/agent-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "web-bot-auth:openai"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agent", is("openai")));

        mockMvc.perform(get("/api/agent-only")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.AGENT, "web-bot-auth:other-bot"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error", is("agent_identity_not_allowed")));
    }

    @Test
    void enforcesRequirePaidX402Annotation() throws Exception {
        mockMvc.perform(get("/api/paid-feed")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0"))
                .andExpect(status().isPaymentRequired())
                .andExpect(jsonPath("$.error", is("payment_required")));

        mockMvc.perform(get("/api/paid-feed")
                        .header(GuardHeaders.ORIGIN_TOKEN, ORIGIN_TOKEN)
                        .header(GuardHeaders.ACTION, "allow")
                        .header(GuardHeaders.SCORE, "0")
                        .header(GuardHeaders.PAYMENT, "paid:0xabc999"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.payer", is("0xabc999")));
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
                    .andExpect(jsonPath("$.mdcAction", is("allow")));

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
