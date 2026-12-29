package dev.provenhuman.guardkit.spring;

import dev.provenhuman.guardkit.GuardConfig;
import dev.provenhuman.guardkit.GuardContext;
import dev.provenhuman.guardkit.GuardContextHolder;
import dev.provenhuman.guardkit.GuardHeaderParser;
import dev.provenhuman.guardkit.GuardPolicy;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Jakarta Servlet filter enforcing {@code X-Guard-Origin-Token} authentication, attaching a
 * sanitized {@link GuardContext} to the request and {@link GuardContextHolder}, populating
 * SLF4J {@link MDC}, and rejecting blocked actions.
 */
public class GuardKitServletFilter extends OncePerRequestFilter {

    public static final String REQUEST_ATTRIBUTE = GuardContext.class.getName();

    private final GuardConfig config;

    public GuardKitServletFilter(GuardConfig config) {
        this.config = config;
    }

    @Override
    @SuppressWarnings("try")
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        GuardHeaderParser.HeaderLookup lookup = name -> {
            Enumeration<String> vals = request.getHeaders(name);
            if (vals == null) {
                return List.of();
            }
            List<String> list = new ArrayList<>();
            while (vals.hasMoreElements()) {
                String v = vals.nextElement();
                if (v != null) {
                    list.add(v);
                }
            }
            return list;
        };

        String rawPath = request.getRequestURI();
        GuardContext ctx = GuardHeaderParser.parse(lookup, request.getMethod(), config);
        request.setAttribute(REQUEST_ATTRIBUTE, ctx);

        GuardPolicy.Decision decision = GuardPolicy.evaluateFilter(ctx, rawPath, config);
        if (!decision.isAllowed()) {
            writeDenyResponse(response, decision.statusCode(), decision.reason());
            return;
        }

        Map<String, String> previousMdc = Map.of();
        if (config.populateMdc()) {
            Map<String, String> mdc = ctx.toMdcMap();
            previousMdc = new LinkedHashMap<>(mdc.size());
            for (Map.Entry<String, String> e : mdc.entrySet()) {
                previousMdc.put(e.getKey(), MDC.get(e.getKey()));
                MDC.put(e.getKey(), e.getValue());
            }
        }

        try (GuardContextHolder.Scope ignored = GuardContextHolder.openScope(ctx)) {
            filterChain.doFilter(request, response);
        } finally {
            for (Map.Entry<String, String> prev : previousMdc.entrySet()) {
                if (prev.getValue() == null) {
                    MDC.remove(prev.getKey());
                } else {
                    MDC.put(prev.getKey(), prev.getValue());
                }
            }
        }
    }

    static void writeDenyResponse(HttpServletResponse response, int status, String reason) throws IOException {
        response.setStatus(status);
        response.setHeader("Cache-Control", "no-store");
        response.setContentType("application/json;charset=UTF-8");
        String body = "{\"error\":\"" + escapeJson(reason) + "\"}";
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    private static String escapeJson(String s) {
        if (s == null || s.isEmpty()) {
            return "forbidden";
        }
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                sb.append("\\\\");
            } else if (c == '"') {
                sb.append("\\\"");
            } else if (c >= 0x20 && c != 0x7F) {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "forbidden" : sb.toString();
    }
}
