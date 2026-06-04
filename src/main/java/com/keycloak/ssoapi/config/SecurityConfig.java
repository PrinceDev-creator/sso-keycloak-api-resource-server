package com.keycloak.ssoapi.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;

import java.util.*;
import java.util.stream.Collectors;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http){
        return http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/actuator/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth -> oauth
                        .jwt(jwtConfigurer -> jwtConfigurer.jwtAuthenticationConverter(jwtConverter()))
                )
                .build();
    }

    @Bean
    public Converter<Jwt,? extends AbstractAuthenticationToken> jwtConverter() {
        return jwt -> {
            var authorities = new HashSet<GrantedAuthority>();
            var realmAccess = jwt.getClaim("realm_access");
            if(realmAccess instanceof Map<?,?>){
                var rolesObj = ((Map<?, ?>) realmAccess).get("roles");
                if(rolesObj instanceof Collection<?> roles){
                  authorities.addAll(roles.stream()
                          .map(role -> new SimpleGrantedAuthority("ROLE_" + role.toString()))
                          .collect(Collectors.toSet())
                  );
                }
            }

            var name = jwt.getClaim("preferred_username").toString();
            return new JwtAuthenticationToken(jwt, authorities, Objects.nonNull(name) ? name: jwt.getSubject());
        };
    }
}
