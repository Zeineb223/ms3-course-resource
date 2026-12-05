package tn.esprit.peerlearn.ms3courseresource.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Collection;
import java.util.Map;
import java.util.List;
import java.util.ArrayList;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    @Profile("!integration")
    public SecurityFilterChain localSecurity(HttpSecurity http)
            throws Exception {

        return http
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth ->
                        auth.anyRequest().permitAll())
                .build();
    }

    @Bean
    @Profile("integration")
    public SecurityFilterChain integrationSecurity(HttpSecurity http)
            throws Exception {

        return http
                .csrf(csrf -> csrf.disable())

                .sessionManagement(session ->
                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS))

                .authorizeHttpRequests(auth -> auth

                        .requestMatchers(
                                "/swagger-ui/**",
                                "/v3/api-docs/**",
                                "/actuator/health"
                        ).permitAll()

                        .requestMatchers(
                                HttpMethod.GET, "/api/**"
                        ).hasAnyRole("STUDENT", "TEACHER", "ADMIN")

                        .requestMatchers(
                                HttpMethod.POST, "/api/**"
                        ).hasAnyRole("TEACHER", "ADMIN")

                        .requestMatchers(
                                HttpMethod.PUT, "/api/**"
                        ).hasAnyRole("TEACHER", "ADMIN")

                        .requestMatchers(
                                HttpMethod.DELETE, "/api/**"
                        ).hasRole("ADMIN")

                        .anyRequest().authenticated()
                )

                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(jwt ->
                                jwt.jwtAuthenticationConverter(
                                        jwtAuthenticationConverter())))

                .build();
    }

    @Bean
    public JwtAuthenticationConverter jwtAuthenticationConverter() {

        JwtAuthenticationConverter converter =
                new JwtAuthenticationConverter();

        converter.setJwtGrantedAuthoritiesConverter(jwt -> {

            List<GrantedAuthority> authorities = new ArrayList<>();

            Map<String, Object> realmAccess =
                    jwt.getClaimAsMap("realm_access");

            if (realmAccess == null) {
                return authorities;
            }

            Object roles = realmAccess.get("roles");

            if (roles instanceof Collection<?> roleList) {

                for (Object role : roleList) {

                    authorities.add(
                            new SimpleGrantedAuthority(
                                    "ROLE_" + role.toString()
                            )
                    );
                }
            }

            return authorities;
        });

        return converter;
    }
}
