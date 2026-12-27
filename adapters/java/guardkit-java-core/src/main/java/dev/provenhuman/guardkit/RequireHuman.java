package dev.provenhuman.guardkit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Enforces a low-risk browser policy on a controller or endpoint using authoritative verdicts
 * from {@code guardkit-proxy} (rejects verified automated agents, declared AI purpose crawlers,
 * non-browser TLS when {@link #requireTlsBrowser()} is {@code true}, and requests exceeding
 * {@link #maxScore()}).
 *
 * <p><strong>Scope &amp; limits:</strong> this annotation is a <em>risk-threshold policy</em>,
 * not a cryptographic proof of personhood. A proxy verdict of {@code allow} with {@code score=0}
 * means no risk signals fired across the channels observed for that request. Callers should inspect
 * {@code X-Guard-Unknowns} via {@link GuardContext#unknowns()} when interpreting low-score traffic:
 * <ul>
 *   <li>{@code session_unverified} — no signed {@code guard_sid} cookie was present (attribution
 *       is network-only; per-visitor behavioral history is intentionally not pooled across IP).</li>
 *   <li>{@code js_unobserved} — no client JS telemetry beacon was observed for the session.</li>
 *   <li>{@code timing_insufficient} — fewer than 6 timing samples were observed for jitter analysis.</li>
 *   <li>{@code tls_unterminated} — TLS was terminated upstream of GuardKit (no Layer-0 JA4).</li>
 * </ul>
 * By default, missing telemetry does not raise the risk score or fail this check; set
 * {@link #requireVerifiedSession()} to {@code true} only on endpoints that explicitly require a
 * signed session cookie rather than an unverified first-hit pass.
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

    /**
     * Whether to reject requests carrying {@code session_unverified} in {@code X-Guard-Unknowns}
     * (no signed {@code guard_sid} session cookie). Defaults to {@code false} so first-visit or
     * cookie-less browsers are not automatically penalized for unobserved session history.
     */
    boolean requireVerifiedSession() default false;
}
