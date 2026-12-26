package dev.provenhuman.guardkit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Constant-time verifier for {@code X-Guard-Origin-Token} ({@code proxy.origin_token}).
 *
 * <p>Rejects missing, empty, mismatched, or duplicate token headers to eliminate header
 * ambiguity between proxies and servlet containers.
 */
public final class GuardOriginVerifier {

    private GuardOriginVerifier() {
    }

    /**
     * Verifies a single header value against the expected origin token in constant time.
     */
    public static boolean verify(String expectedToken, String providedToken) {
        if (expectedToken == null || expectedToken.isEmpty() || providedToken == null || providedToken.isEmpty()) {
            return false;
        }
        byte[] expected = expectedToken.getBytes(StandardCharsets.UTF_8);
        byte[] provided = providedToken.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, provided);
    }

    /**
     * Verifies all values of {@code X-Guard-Origin-Token} from an HTTP request.
     * Multiple header occurrences are rejected fail-closed.
     */
    public static boolean verifyAll(String expectedToken, List<String> providedValues) {
        if (providedValues == null || providedValues.size() != 1) {
            return false;
        }
        return verify(expectedToken, providedValues.get(0));
    }
}
