package dev.provenhuman.guardkit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Restricts a controller or endpoint to AI agents cryptographically verified by
 * {@code guardkit-proxy} via Ed25519 mandates ({@code verified:<id>}) or
 * RFC 9421 Web Bot Auth ({@code web-bot-auth:<operator>}).
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequireVerifiedAgent {

    /**
     * Optional allowlist of specific mandate IDs, WBA operators, or full {@code X-Guard-Agent}
     * values (e.g. {@code {"openai", "m-analytics"}}). Empty means any verified agent.
     */
    String[] allowedIdentities() default {};
}
