package dev.provenhuman.guardkit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Restricts a controller or endpoint to low-risk human browser requests verified by
 * {@code guardkit-proxy} (rejects unverified bots, AI purpose crawlers, and high-score sessions).
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequireHuman {

    /**
     * Maximum permitted GuardKit risk score (0..100). Defaults to 39 (below tarpit threshold).
     */
    int maxScore() default 39;

    /**
     * Whether a browser-classified TLS/JA4 fingerprint ({@code X-Guard-TLS-Browser: true}) is required.
     * Set {@code false} if TLS is terminated upstream of GuardKit (HTTP-only mode).
     */
    boolean requireTlsBrowser() default true;
}
