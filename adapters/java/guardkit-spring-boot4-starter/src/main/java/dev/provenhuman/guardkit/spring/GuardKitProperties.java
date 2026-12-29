package dev.provenhuman.guardkit.spring;

import dev.provenhuman.guardkit.GuardConfig;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * Spring Boot 4 externalized properties under {@code guardkit.*}.
 */
@ConfigurationProperties(prefix = "guardkit")
public class GuardKitProperties {

    /**
     * Enable or disable the GuardKit Spring Boot filter and MVC interceptor.
     */
    private boolean enabled = true;

    /**
     * Shared secret matching {@code proxy.origin_token} in GuardKit's {@code guard.json}.
     * Supply via environment variable {@code GUARDKIT_ORIGIN_TOKEN} in production.
     */
    private String originToken;

    /**
     * Fail-closed requirement for {@code X-Guard-Origin-Token}. Enabled by default to prevent
     * direct origin bypass and header spoofing.
     */
    private boolean requireOriginToken = true;

    /**
     * Trust {@code X-Guard-*} headers emitted by {@code guardkit-proxy}.
     */
    private boolean trustProxyHeaders = true;

    /**
     * Observe-only behavior when {@code X-Guard-Shadow: true} is received.
     */
    private boolean respectShadowMode = true;

    /**
     * Populate SLF4J MDC keys ({@code guard.action}, {@code guard.ja4}, {@code guard.agent}, etc.)
     * for the lifetime of each HTTP request and clean them up in a {@code finally} block.
     */
    private boolean populateMdc = true;

    /**
     * GuardKit actions that trigger an immediate 403 Forbidden response at the servlet filter layer.
     */
    private List<String> blockActions = new ArrayList<>(GuardConfig.DEFAULT_BLOCK_ACTIONS);

    /**
     * Exact normalized paths exempt from {@code X-Guard-Origin-Token} (e.g. Kubernetes loopback health probes).
     */
    private List<String> originBypassPaths = new ArrayList<>(GuardConfig.DEFAULT_ORIGIN_BYPASS_PATHS);

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getOriginToken() {
        return originToken;
    }

    public void setOriginToken(String originToken) {
        this.originToken = originToken;
    }

    public boolean isRequireOriginToken() {
        return requireOriginToken;
    }

    public void setRequireOriginToken(boolean requireOriginToken) {
        this.requireOriginToken = requireOriginToken;
    }

    public boolean isTrustProxyHeaders() {
        return trustProxyHeaders;
    }

    public void setTrustProxyHeaders(boolean trustProxyHeaders) {
        this.trustProxyHeaders = trustProxyHeaders;
    }

    public boolean isRespectShadowMode() {
        return respectShadowMode;
    }

    public void setRespectShadowMode(boolean respectShadowMode) {
        this.respectShadowMode = respectShadowMode;
    }

    public boolean isPopulateMdc() {
        return populateMdc;
    }

    public void setPopulateMdc(boolean populateMdc) {
        this.populateMdc = populateMdc;
    }

    public List<String> getBlockActions() {
        return blockActions;
    }

    public void setBlockActions(List<String> blockActions) {
        this.blockActions = blockActions == null ? new ArrayList<>() : new ArrayList<>(blockActions);
    }

    public List<String> getOriginBypassPaths() {
        return originBypassPaths;
    }

    public void setOriginBypassPaths(List<String> originBypassPaths) {
        this.originBypassPaths = originBypassPaths == null ? new ArrayList<>() : new ArrayList<>(originBypassPaths);
    }

    public GuardConfig toGuardConfig() {
        return GuardConfig.builder()
                .originToken(originToken)
                .requireOriginToken(requireOriginToken)
                .trustProxyHeaders(trustProxyHeaders)
                .respectShadowMode(respectShadowMode)
                .populateMdc(populateMdc)
                .blockActions(blockActions)
                .originBypassPaths(originBypassPaths)
                .build();
    }
}
