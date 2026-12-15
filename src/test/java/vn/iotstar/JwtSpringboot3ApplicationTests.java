package vn.iotstar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtSpringboot3ApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private UserRepository userRepository;

    @BeforeEach
    void cleanDatabase() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    private JsonNode signupAndLogin(String email, String password, String fullName) throws Exception {
        RegisterUserModel register = new RegisterUserModel(email, password, fullName, null);
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(register)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.password").doesNotExist());

        LoginUserModel login = new LoginUserModel(email, password);
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(login)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andReturn();

        return objectMapper.readTree(loginResult.getResponse().getContentAsString());
    }

    @Test
    @DisplayName("1. Signup, Login with Nimbus JWT, and access protected /users/me")
    void shouldAuthenticateAndAccessProtectedEndpoint() throws Exception {
        JsonNode loginJson = signupAndLogin("trungnh@hcmute.edu.vn", "123456", "Nguyễn Hữu Trung");
        String accessToken = loginJson.get("token").asText();

        assertThat(tokenRepository.count()).isEqualTo(1);

        // Unauthenticated request should fail
        mockMvc.perform(get("/users/me"))
                .andExpect(status().isForbidden());

        // Authenticated request with Bearer token
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("trungnh@hcmute.edu.vn"))
                .andExpect(jsonPath("$.fullName").value("Nguyễn Hữu Trung"));

        // Refresh token must NOT be accepted as an access Bearer token
        String refreshToken = loginJson.get("refreshToken").asText();
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + refreshToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("2. Malformed or invalid JWT returns 401 Unauthorized")
    void shouldRejectInvalidJwtWith401() throws Exception {
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer invalid.jwt.token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT signature or format is invalid"));
    }

    @Test
    @DisplayName("3. Refresh Token rotates token pair and revokes old token in DB")
    void shouldRotateTokensOnRefreshAndRejectReusedRefreshToken() throws Exception {
        JsonNode loginJson = signupAndLogin("student@hcmute.edu.vn", "123456", "Sinh Viên Xuất Sắc");
        String oldAccessToken = loginJson.get("token").asText();
        String oldRefreshToken = loginJson.get("refreshToken").asText();

        // Refresh token
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(oldRefreshToken))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode refreshJson = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String newAccessToken = refreshJson.get("token").asText();
        assertThat(newAccessToken).isNotEqualTo(oldAccessToken);

        // Old access token must now be rejected (revoked in DB)
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + oldAccessToken))
                .andExpect(status().isUnauthorized());

        // New access token must work
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + newAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("student@hcmute.edu.vn"));

        // Reusing old refresh token must fail with 401
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshTokenRequest(oldRefreshToken))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("4. Logout revokes token in DB and blocks subsequent requests")
    void shouldRevokeTokenOnLogout() throws Exception {
        JsonNode loginJson = signupAndLogin("logout@hcmute.edu.vn", "123456", "Logout Test");
        String accessToken = loginJson.get("token").asText();

        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logged out and token revoked successfully"));

        // Token must now be rejected
        mockMvc.perform(get("/users/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.description").value("The JWT token has been revoked"));
    }

    @Test
    @DisplayName("5. Revoke all tokens invalidates all active sessions for user")
    void shouldRevokeAllUserTokens() throws Exception {
        JsonNode session1 = signupAndLogin("multi@hcmute.edu.vn", "123456", "Multi Session");
        String token1 = session1.get("token").asText();

        // Second login for same user
        MvcResult login2 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginUserModel("multi@hcmute.edu.vn", "123456"))))
                .andExpect(status().isOk())
                .andReturn();
        String token2 = objectMapper.readTree(login2.getResponse().getContentAsString()).get("token").asText();

        // Check /users/tokens returns 2 tokens
        mockMvc.perform(get("/users/tokens")
                        .header("Authorization", "Bearer " + token2))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));

        // Revoke all
        mockMvc.perform(post("/auth/revoke-all")
                        .header("Authorization", "Bearer " + token2))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Revoked 2 active token(s)"));

        // Both tokens must be rejected
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + token1))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + token2))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("6. Revoke single token by tokenId and prevent cross-user revocation")
    void shouldRevokeSingleTokenByIdAndPreventCrossUserRevoke() throws Exception {
        JsonNode userA = signupAndLogin("usera@hcmute.edu.vn", "123456", "User A");
        JsonNode userB = signupAndLogin("userb@hcmute.edu.vn", "123456", "User B");

        String tokenA = userA.get("token").asText();
        String tokenB = userB.get("token").asText();

        MvcResult tokensRes = mockMvc.perform(get("/users/tokens")
                        .header("Authorization", "Bearer " + tokenA))
                .andExpect(status().isOk())
                .andReturn();
        Long tokenAId = objectMapper.readTree(tokensRes.getResponse().getContentAsString()).get(0).get("id").asLong();

        // User B must not be able to revoke User A's token
        mockMvc.perform(post("/auth/revoke")
                        .header("Authorization", "Bearer " + tokenB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RevokeTokenRequest(tokenAId, null, null))))
                .andExpect(status().isForbidden());

        // User A revokes own token by ID
        mockMvc.perform(post("/auth/revoke")
                        .header("Authorization", "Bearer " + tokenA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RevokeTokenRequest(tokenAId, null, null))))
                .andExpect(status().isOk());

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + tokenA))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("7. Duplicate email returns 409 Conflict and wrong password returns 401")
    void shouldHandleDuplicateEmailAndBadCredentials() throws Exception {
        signupAndLogin("dup@hcmute.edu.vn", "123456", "Original User");

        RegisterUserModel duplicate = new RegisterUserModel("dup@hcmute.edu.vn", "123456", "Duplicate User", null);
        mockMvc.perform(post("/auth/signup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(duplicate)))
                .andExpect(status().isConflict());

        LoginUserModel badPass = new LoginUserModel("dup@hcmute.edu.vn", "wrongpass");
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badPass)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("8. Thymeleaf views, static assets, and OpenAPI docs return 200 OK")
    void shouldRenderWebViewsAndStaticAssets() throws Exception {
        mockMvc.perform(get("/login")).andExpect(status().isOk());
        mockMvc.perform(get("/user/profile")).andExpect(status().isOk());
        mockMvc.perform(get("/js/mainjs.js")).andExpect(status().isOk());
        mockMvc.perform(get("/images/default-avatar.svg")).andExpect(status().isOk());
        mockMvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
    }
}
