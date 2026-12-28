/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(classes = WebGoat.class)
@AutoConfigureMockMvc
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminUserDetailNegativeTest {

  private static final String ENDPOINT = "/service/admin/users/{username}";

  @Autowired private MockMvc mockMvc;

  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;
  @MockitoBean private UserService userService;

  @Test
  void peticionSinSesionEsRechazada() throws Exception {
    mockMvc.perform(get(ENDPOINT, "webgoat-user")).andExpect(status().is3xxRedirection());
  }

  @Test
  @WithMockUser(username = "webgoat-user", authorities = "WEBGOAT_USER")
  void usuarioSinRolAdminNoConsultaDetalle() throws Exception {
    mockMvc.perform(get(ENDPOINT, "webgoat-admin")).andExpect(status().isForbidden());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "admin'--",
        "ab",
        "usuario con espacios",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      })
  @WithMockUser(username = "webgoat-admin", authorities = "WEBGOAT_ADMIN")
  void usuarioInvalidoEsRechazado(String username) throws Exception {
    mockMvc.perform(get(ENDPOINT, username)).andExpect(status().isBadRequest());
  }

  @Test
  @WithMockUser(username = "webgoat-admin", authorities = "WEBGOAT_ADMIN")
  void errorInternoNoExponeDetalles() throws Exception {
    when(userService.getAllUsers()).thenThrow(new IllegalStateException("fallo en BD"));

    mockMvc
        .perform(get(ENDPOINT, "webgoat-user"))
        .andExpect(status().isInternalServerError())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))))
        .andExpect(content().string(not(containsString("Exception"))))
        .andExpect(content().string(containsString("No se pudo completar la solicitud")));
  }
}
