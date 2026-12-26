package dev.provenhuman.guardkit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Restricts a controller or endpoint to requests settled via HTTP 402 / x402 v2 or
 * GuardKit prepaid credit packs ({@code X-Guard-Payment: paid:<payer>}).
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequirePaidX402 {

    /**
     * HTTP status returned when payment proof is absent. Defaults to 402 Payment Required.
     */
    int statusCode() default 402;
}
