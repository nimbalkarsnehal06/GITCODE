package com.fpo.app.keycloaksecurity.config;

import com.fpo.app.keycloaksecurity.aspect.SecurityAspect;
import com.fpo.app.keycloaksecurity.filter.SecurityContextFilter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.EnableAspectJAutoProxy;

@AutoConfiguration
@EnableAspectJAutoProxy
@EnableConfigurationProperties(KeycloakSecurityProperties.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "fpo.security", name = "enabled", havingValue = "true", matchIfMissing = true)
@ComponentScan(basePackages = "com.fpo.app.keycloaksecurity")
public class KeycloakSecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public SecurityAspect securityAspect() {
        return new SecurityAspect();
    }

    /*@Bean
    @ConditionalOnMissingBean
    public SecurityContextFilter securityContextFilter() {
        return new SecurityContextFilter();
    }*/

    @Bean
    @ConditionalOnMissingBean
    public SecurityExceptionHandler securityExceptionHandler() {
        return new SecurityExceptionHandler();
    }
}
