package dev.provenhuman.guardkit;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Immutable configuration for the GuardKit Java companion.
 */
public final class GuardConfig {

    public static final Set<String> DEFAULT_BLOCK_ACTIONS = Set.of("block");
    public static final Set<String> DEFAULT_ORIGIN_BYPASS_PATHS = Set.of(
            "/actuator/health",
            "/actuator/health/liveness",
            "/actuator/health/readiness",
            "/healthz"
    );

    private final String originToken;
    private final boolean requireOriginToken;
    private final boolean trustProxyHeaders;
    private final boolean respectShadowMode;
    private final boolean populateMdc;
    private final Set<String> blockActions;
    private final Set<String> originBypassPaths;

    private GuardConfig(Builder b) {
        String trimmed = b.originToken == null ? null : b.originToken.trim();
        this.originToken = (trimmed == null || trimmed.isEmpty()) ? null : trimmed;
        this.requireOriginToken = b.requireOriginToken;
        this.trustProxyHeaders = b.trustProxyHeaders;
        this.respectShadowMode = b.respectShadowMode;
        this.populateMdc = b.populateMdc;
        this.blockActions = normalizeLowerSet(b.blockActions);
        this.originBypassPaths = normalizePathSet(b.originBypassPaths);

        if (this.requireOriginToken && this.originToken == null) {
            throw new IllegalStateException(
                    "GuardConfig: requireOriginToken=true but originToken is blank. "
                            + "Set guardkit.origin-token (matching proxy.origin_token) or disable requireOriginToken for local dev.");
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public String originToken() {
        return originToken;
    }

    public boolean requireOriginToken() {
        return requireOriginToken;
    }

    public boolean trustProxyHeaders() {
        return trustProxyHeaders;
    }

    public boolean respectShadowMode() {
        return respectShadowMode;
    }

    public boolean populateMdc() {
        return populateMdc;
    }

    public Set<String> blockActions() {
        return blockActions;
    }

    public Set<String> originBypassPaths() {
        return originBypassPaths;
    }

    /**
     * Returns {@code true} if the normalized request path is explicitly exempt from
     * {@code X-Guard-Origin-Token} verification (e.g. Kubernetes loopback health probes).
     */
    public boolean isOriginBypassPath(String rawPath) {
        if (originBypassPaths.isEmpty() || rawPath == null || rawPath.isEmpty()) {
            return false;
        }
        String norm = GuardPathNormalizer.normalize(rawPath);
        return originBypassPaths.contains(norm);
    }

    private static Set<String> normalizeLowerSet(Collection<String> items) {
        if (items == null || items.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : items) {
            if (item != null && !item.isBlank()) {
                out.add(item.trim().toLowerCase(Locale.ROOT));
            }
        }
        return Collections.unmodifiableSet(out);
    }

    private static Set<String> normalizePathSet(Collection<String> items) {
        if (items == null || items.isEmpty()) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (String item : items) {
            if (item != null && !item.isBlank()) {
                out.add(GuardPathNormalizer.normalize(item.trim()));
            }
        }
        return Collections.unmodifiableSet(out);
    }

    public static final class Builder {
        private String originToken;
        private boolean requireOriginToken = true;
        private boolean trustProxyHeaders = true;
        private boolean respectShadowMode = true;
        private boolean populateMdc = true;
        private Collection<String> blockActions = DEFAULT_BLOCK_ACTIONS;
        private Collection<String> originBypassPaths = DEFAULT_ORIGIN_BYPASS_PATHS;

        public Builder originToken(String originToken) {
            this.originToken = originToken;
            return this;
        }

        public Builder requireOriginToken(boolean requireOriginToken) {
            this.requireOriginToken = requireOriginToken;
            return this;
        }

        public Builder trustProxyHeaders(boolean trustProxyHeaders) {
            this.trustProxyHeaders = trustProxyHeaders;
            return this;
        }

        public Builder respectShadowMode(boolean respectShadowMode) {
            this.respectShadowMode = respectShadowMode;
            return this;
        }

        public Builder populateMdc(boolean populateMdc) {
            this.populateMdc = populateMdc;
            return this;
        }

        public Builder blockActions(Collection<String> blockActions) {
            this.blockActions = blockActions;
            return this;
        }

        public Builder originBypassPaths(Collection<String> originBypassPaths) {
            this.originBypassPaths = originBypassPaths;
            return this;
        }

        public GuardConfig build() {
            return new GuardConfig(this);
        }
    }
}
