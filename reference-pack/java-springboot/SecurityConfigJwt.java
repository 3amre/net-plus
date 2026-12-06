package com.netpulse.master.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * SecurityConfigJwt.java — Spring Security 6 Stateless JWT Configuration
 * ============================================================================
 * Study & Interview Notes (mirrors server.py's HMAC-SHA256 auth flow):
 * 1. `SessionCreationPolicy.STATELESS`: Disables HTTP JSESSIONID cookies. Every
 *    API request carries its own `Authorization: Bearer <jwt>` token, allowing
 *    horizontal scaling behind an Nginx or Kubernetes load balancer.
 * 2. CSRF disabled ONLY because the API uses Bearer headers (not cookies).
 *    Browsers never auto-attach `Authorization` headers on cross-site requests.
 * 3. `OncePerRequestFilter`: Runs once per HTTP request before controller dispatch,
 *    verifies the HMAC/RSA signature + `exp` claim, and populates SecurityContext.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfigJwt {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, JwtAuthFilter jwtFilter)
            throws Exception {
        return http
            // Stateless REST APIs using Bearer tokens do not rely on session cookies.
            .csrf(csrf -> csrf.disable())
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                // Public health, login, and read-only dashboard endpoints
                .requestMatchers("/api/health", "/api/login").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/devices/**", "/api/alerts/**", "/api/reference-files").permitAll()
                // Mutating endpoints require authenticated ADMIN role
                .requestMatchers(HttpMethod.POST, "/api/devices/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.DELETE, "/api/devices/**").hasRole("ADMIN")
                .anyRequest().authenticated()
            )
            // Execute our JWT validation filter before Spring's username/password filter.
            .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        // Adaptive BCrypt hashing (work factor 12) for stored user passwords.
        return new BCryptPasswordEncoder(12);
    }

    /**
     * Conceptual JWT Filter: parses `Bearer <token>`, verifies HMAC-SHA256
     * signature + expiration, and sets `SecurityContextHolder` authentication.
     */
    public static class JwtAuthFilter extends OncePerRequestFilter {

        private final JwtTokenService tokenService;

        public JwtAuthFilter(JwtTokenService tokenService) {
            this.tokenService = tokenService;
        }

        @Override
        protected void doFilterInternal(
                HttpServletRequest request,
                HttpServletResponse response,
                FilterChain filterChain)
                throws ServletException, IOException {

            String header = request.getHeader("Authorization");
            if (header != null && header.startsWith("Bearer ")) {
                String token = header.substring(7).trim();
                if (tokenService.isValid(token)) {
                    String username = tokenService.extractUsername(token);
                    String role = tokenService.extractRole(token); // e.g., "ROLE_ADMIN"
                    var auth = new UsernamePasswordAuthenticationToken(
                        username,
                        null,
                        List.of(new SimpleGrantedAuthority(role))
                    );
                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            }
            filterChain.doFilter(request, response);
        }
    }

    public interface JwtTokenService {
        boolean isValid(String token);
        String extractUsername(String token);
        String extractRole(String token);
    }
}
