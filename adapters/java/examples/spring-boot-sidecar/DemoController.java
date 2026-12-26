package com.example.demo;

import dev.provenhuman.guardkit.GuardContext;
import dev.provenhuman.guardkit.RequireHuman;
import dev.provenhuman.guardkit.RequirePaidX402;
import dev.provenhuman.guardkit.RequireVerifiedAgent;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class DemoController {

    /**
     * Accessible to human browser traffic verified by GuardKit TLS/JA4 + scoring.
     */
    @RequireHuman(maxScore = 35, requireTlsBrowser = true)
    @GetMapping("/articles/featured")
    public Map<String, Object> featuredArticle(GuardContext guard) {
        return Map.of(
                "title", "Human-Only Editorial Content",
                "ja4", guard.ja4().orElse("unknown"),
                "proto", guard.proto().orElse("unknown")
        );
    }

    /**
     * Accessible only to cryptographically verified AI agents (Ed25519 mandate or RFC 9421 WBA).
     */
    @RequireVerifiedAgent(allowedIdentities = {"partner-agent", "openai"})
    @GetMapping("/agent/catalog")
    public Map<String, Object> partnerCatalog(GuardContext guard) {
        return Map.of(
                "operator", guard.verifiedAgentIdentity().orElseThrow(),
                "items", new String[]{"dataset-v1", "schema-v2"}
        );
    }

    /**
     * Accessible only after GuardKit settles an HTTP 402 / x402 payment or prepaid credit pack.
     */
    @RequirePaidX402
    @GetMapping("/rag/premium-feed")
    public Map<String, Object> paidFeed(GuardContext guard) {
        return Map.of(
                "payer", guard.payer().orElseThrow(),
                "status", "settled"
        );
    }
}
