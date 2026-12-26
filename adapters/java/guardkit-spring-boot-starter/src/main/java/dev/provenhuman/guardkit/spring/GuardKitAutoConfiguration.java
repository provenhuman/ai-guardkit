package dev.provenhuman.guardkit.spring;

import dev.provenhuman.guardkit.GuardConfig;
import jakarta.servlet.Filter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * Spring Boot 3 auto-configuration registering {@link GuardKitServletFilter},
 * {@link GuardPolicyInterceptor}, and {@link GuardContextArgumentResolver}.
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(Filter.class)
@ConditionalOnProperty(prefix = "guardkit", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(GuardKitProperties.class)
public class GuardKitAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public GuardConfig guardConfig(GuardKitProperties properties) {
        return properties.toGuardConfig();
    }

    @Bean
    @ConditionalOnMissingBean(name = "guardKitFilterRegistration")
    public FilterRegistrationBean<GuardKitServletFilter> guardKitFilterRegistration(GuardConfig guardConfig) {
        FilterRegistrationBean<GuardKitServletFilter> reg = new FilterRegistrationBean<>();
        reg.setFilter(new GuardKitServletFilter(guardConfig));
        reg.addUrlPatterns("/*");
        reg.setName("guardKitServletFilter");
        // Run early (before application security filters) while allowing container encoding filters.
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        return reg;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(WebMvcConfigurer.class)
    static class GuardKitWebMvcConfiguration {

        @Bean
        @ConditionalOnMissingBean
        public GuardPolicyInterceptor guardPolicyInterceptor(GuardConfig guardConfig) {
            return new GuardPolicyInterceptor(guardConfig);
        }

        @Bean
        @ConditionalOnMissingBean
        public GuardContextArgumentResolver guardContextArgumentResolver() {
            return new GuardContextArgumentResolver();
        }

        @Bean
        public WebMvcConfigurer guardKitWebMvcConfigurer(
                GuardPolicyInterceptor interceptor,
                GuardContextArgumentResolver resolver) {
            return new WebMvcConfigurer() {
                @Override
                public void addInterceptors(InterceptorRegistry registry) {
                    registry.addInterceptor(interceptor);
                }

                @Override
                public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                    resolvers.add(resolver);
                }
            };
        }
    }
}
