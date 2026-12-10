/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Unlike {@link AdminControllerTest} (standalone MockMvc, no security filters), these tests load
 * the full application context and apply the real Spring Security filter chain, so the access
 * rules in {@code WebSecurityConfig} and the {@code @PreAuthorize} annotations are exercised.
 *
 * <p>Each test documents the control it verifies and how to remove it to see the test fail.
 */
@SpringBootTest(classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminResetPasswordNegativeTest {

  private static final String VICTIM = "victim-user";
  private static final String VICTIM_PASSWORD = "OriginalPassword1";
  private static final String RESET_URL = "/service/admin/users/{username}/reset-password";

  @Autowired private WebApplicationContext wac;
  @Autowired private UserRepository userRepository;
  @MockitoSpyBean private UserService userService;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
    userRepository.save(new WebGoatUser(VICTIM, VICTIM_PASSWORD, WebGoatUser.ROLE_USER));
  }

  private String storedPassword(String username) {
    return userRepository.findByUsername(username).getPassword();
  }

  /**
   * Control: {@code anyRequest().authenticated()} / {@code /service/admin/**} rule in
   * WebSecurityConfig together with {@code AjaxAuthenticationEntryPoint}.
   *
   * <p>To see it fail: add {@code "/service/admin/**"} to the {@code permitAll()} list.
   */
  @Test
  @DisplayName("Autenticación: sin sesión se rechaza (401 en AJAX, 302 a /login) y no se cambia la contraseña")
  void anonymousRequest_isRejected() throws Exception {
    mockMvc
        .perform(post(RESET_URL, VICTIM).header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    mockMvc
        .perform(post(RESET_URL, VICTIM))
        .andExpect(status().isFound())
        .andExpect(redirectedUrl("/login"));

    verify(userService, never()).resetPassword(anyString(), anyString());
    assertThat(storedPassword(VICTIM)).isEqualTo(VICTIM_PASSWORD);
  }

  /**
   * Control: {@code .requestMatchers("/service/admin/**").hasAuthority("WEBGOAT_ADMIN")} in
   * WebSecurityConfig plus {@code @PreAuthorize("hasAuthority('WEBGOAT_ADMIN')")} on the method
   * (defense in depth: both must be removed for the test to fail).
   */
  @Test
  @WithMockUser(username = "regular", authorities = WebGoatUser.ROLE_USER)
  @DisplayName("Autorización: un usuario normal (WEBGOAT_USER) recibe 403 y no puede resetear contraseñas ajenas")
  void regularUser_isForbidden() throws Exception {
    mockMvc.perform(post(RESET_URL, VICTIM)).andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(anyString(), anyString());
    assertThat(storedPassword(VICTIM)).isEqualTo(VICTIM_PASSWORD);
  }

  /**
   * Control: {@code UserService.resetPassword} only accepts usernames of existing accounts and
   * throws {@code UsernameNotFoundException} otherwise.
   *
   * <p>To see it fail: remove the {@code if (existing == null)} check; the endpoint then answers
   * 200 and silently creates an account named after the attacker-supplied value.
   */
  @Test
  @WithMockUser(username = "admin", authorities = WebGoatUser.ROLE_ADMIN)
  @DisplayName("Validación de entradas: un username inexistente o malicioso devuelve 404 y no crea cuentas")
  void unknownOrMaliciousUsername_isRejected() throws Exception {
    for (String payload : new String[] {"ghost", "admin' OR '1'='1", "<script>alert(1)</script>"}) {
      mockMvc.perform(post(RESET_URL, payload)).andExpect(status().isNotFound());

      assertThat(userRepository.findByUsername(payload))
          .as("no account may be created for '%s'", payload)
          .isNull();
    }
  }

  /**
   * Control: the {@code try/catch} in {@code AdminController.resetPassword}, which turns any
   * failure into an empty 404 instead of propagating the exception.
   *
   * <p>To see it fail: remove the try/catch; the exception (with its internal message) then
   * escapes the controller.
   */
  @Test
  @WithMockUser(username = "admin", authorities = WebGoatUser.ROLE_ADMIN)
  @DisplayName("Manejo de errores: un fallo interno devuelve un error controlado sin filtrar detalles")
  void internalFailure_doesNotLeakDetails() throws Exception {
    doThrow(new IllegalStateException("JDBC failure at jdbc:hsqldb:mem:test user=SA"))
        .when(userService)
        .resetPassword(eq(VICTIM), anyString());

    mockMvc
        .perform(post(RESET_URL, VICTIM))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("jdbc"))))
        .andExpect(content().string(not(containsString("Exception"))))
        .andExpect(content().string(not(containsString("temporaryPassword"))));
  }

  /** Positive control: proves the rejections above come from the controls, not from the setup. */
  @Test
  @WithMockUser(username = "admin", authorities = WebGoatUser.ROLE_ADMIN)
  @DisplayName("Control positivo: un administrador sí puede resetear la contraseña")
  void admin_canResetPassword() throws Exception {
    mockMvc.perform(post(RESET_URL, VICTIM)).andExpect(status().isOk());

    assertThat(storedPassword(VICTIM)).isNotEqualTo(VICTIM_PASSWORD);
  }
}
