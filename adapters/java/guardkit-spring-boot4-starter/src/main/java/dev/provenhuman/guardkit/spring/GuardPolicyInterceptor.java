package dev.provenhuman.guardkit.spring;

import dev.provenhuman.guardkit.GuardConfig;
import dev.provenhuman.guardkit.GuardContext;
import dev.provenhuman.guardkit.GuardPolicy;
import dev.provenhuman.guardkit.RequireHuman;
import dev.provenhuman.guardkit.RequirePaidX402;
import dev.provenhuman.guardkit.RequireVerifiedAgent;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.lang.annotation.Annotation;

/**
 * Spring MVC interceptor enforcing {@link RequireHuman}, {@link RequireVerifiedAgent}, and
 * {@link RequirePaidX402} declared on controller classes or handler methods.
 */
public class GuardPolicyInterceptor implements HandlerInterceptor {

    private final GuardConfig config;

    public GuardPolicyInterceptor(GuardConfig config) {
        this.config = config;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws Exception {
        if (!(handler instanceof HandlerMethod hm)) {
            return true;
        }

        GuardContext ctx = (GuardContext) request.getAttribute(GuardKitServletFilter.REQUEST_ATTRIBUTE);

        RequireHuman requireHuman = findAnnotation(hm, RequireHuman.class);
        if (requireHuman != null) {
            GuardPolicy.Decision d = GuardPolicy.evaluateRequireHuman(ctx, requireHuman, config);
            if (!d.isAllowed()) {
                GuardKitServletFilter.writeDenyResponse(response, d.statusCode(), d.reason());
                return false;
            }
        }

        RequireVerifiedAgent requireAgent = findAnnotation(hm, RequireVerifiedAgent.class);
        if (requireAgent != null) {
            GuardPolicy.Decision d = GuardPolicy.evaluateRequireVerifiedAgent(ctx, requireAgent, config);
            if (!d.isAllowed()) {
                GuardKitServletFilter.writeDenyResponse(response, d.statusCode(), d.reason());
                return false;
            }
        }

        RequirePaidX402 requirePaid = findAnnotation(hm, RequirePaidX402.class);
        if (requirePaid != null) {
            GuardPolicy.Decision d = GuardPolicy.evaluateRequirePaidX402(ctx, requirePaid, config);
            if (!d.isAllowed()) {
                GuardKitServletFilter.writeDenyResponse(response, d.statusCode(), d.reason());
                return false;
            }
        }

        return true;
    }

    private static <A extends Annotation> A findAnnotation(HandlerMethod hm, Class<A> type) {
        A methodAnn = AnnotatedElementUtils.findMergedAnnotation(hm.getMethod(), type);
        if (methodAnn != null) {
            return methodAnn;
        }
        return AnnotatedElementUtils.findMergedAnnotation(hm.getBeanType(), type);
    }
}
