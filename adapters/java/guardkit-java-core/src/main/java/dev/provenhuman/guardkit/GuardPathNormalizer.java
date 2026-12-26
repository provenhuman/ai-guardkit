package dev.provenhuman.guardkit;

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Strict URL path normalizer mirroring {@code guardkit_core::obs::normalize_path} plus
 * servlet-specific hardening against Tomcat/Spring path parameters ({@code ;...}) and null bytes.
 */
public final class GuardPathNormalizer {

    private GuardPathNormalizer() {
    }

    /**
     * Returns {@code true} if the raw path contains servlet matrix parameters ({@code ;}),
     * control characters, or encoded null bytes that could cause parser differentials in
     * Spring/Tomcat.
     */
    public static boolean hasSuspiciousPathSyntax(String rawPath) {
        if (rawPath == null) {
            return true;
        }
        int q = rawPath.indexOf('?');
        String pathOnly = q >= 0 ? rawPath.substring(0, q) : rawPath;
        for (int i = 0; i < pathOnly.length(); i++) {
            char c = pathOnly.charAt(i);
            if (c == ';' || c < 0x20 || c == 0x7F) {
                return true;
            }
            if (c == '%' && i + 2 < pathOnly.length()) {
                int hi = hexVal(pathOnly.charAt(i + 1));
                int lo = hexVal(pathOnly.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    int b = (hi << 4) | lo;
                    if (b == 0x00 || b == ';' || b < 0x20 || b == 0x7F) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Decodes percent-encoded ASCII bytes, converts backslashes to forward slashes,
     * collapses duplicate slashes, and resolves {@code .} and {@code ..} segments.
     */
    public static String normalize(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return "/";
        }
        int q = rawPath.indexOf('?');
        String pathOnly = q >= 0 ? rawPath.substring(0, q) : rawPath;

        // Decode up to two rounds to neutralize double-encoded traversal (%252e%252e).
        String decoded = percentDecodeAscii(percentDecodeAscii(pathOnly));
        String unified = decoded.replace('\\', '/');

        Deque<String> stack = new ArrayDeque<>();
        int start = 0;
        int len = unified.length();
        while (start <= len) {
            int slash = unified.indexOf('/', start);
            String seg = slash < 0 ? unified.substring(start) : unified.substring(start, slash);
            if (!seg.isEmpty() && !seg.equals(".")) {
                if (seg.equals("..")) {
                    if (!stack.isEmpty()) {
                        stack.removeLast();
                    }
                } else {
                    stack.addLast(seg);
                }
            }
            if (slash < 0) {
                break;
            }
            start = slash + 1;
        }

        if (stack.isEmpty()) {
            return "/";
        }
        StringBuilder sb = new StringBuilder();
        for (String seg : stack) {
            sb.append('/').append(seg);
        }
        return sb.toString();
    }

    private static String percentDecodeAscii(String input) {
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '%' && i + 2 < input.length()) {
                int hi = hexVal(input.charAt(i + 1));
                int lo = hexVal(input.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    int b = (hi << 4) | lo;
                    if (b >= 0x20 && b <= 0x7E) {
                        sb.append((char) b);
                        i += 2;
                        continue;
                    }
                }
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }
}
