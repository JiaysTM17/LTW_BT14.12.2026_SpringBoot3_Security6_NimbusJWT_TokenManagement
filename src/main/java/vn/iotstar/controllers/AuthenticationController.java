package vn.iotstar.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.MessageResponse;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.services.AuthenticationService;
import vn.iotstar.services.TokenService;

@Tag(name = "Authentication & Token Management", description = "Đăng ký, đăng nhập, làm mới token (Refresh) và thu hồi token (Revoke/Logout)")
@RequestMapping("/auth")
@RestController
public class AuthenticationController {

    private final AuthenticationService authenticationService;
    private final TokenService tokenService;

    public AuthenticationController(
            AuthenticationService authenticationService,
            TokenService tokenService
    ) {
        this.authenticationService = authenticationService;
        this.tokenService = tokenService;
    }

    @Operation(summary = "Đăng ký tài khoản mới")
    @PostMapping("/signup")
    public ResponseEntity<User> register(@Valid @RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @Operation(summary = "Đăng nhập và cấp cặp Access Token + Refresh Token (Nimbus JWT)")
    @PostMapping("/login")
    public ResponseEntity<LoginResponse> authenticate(@Valid @RequestBody LoginUserModel loginUser) {
        LoginResponse loginResponse = authenticationService.authenticate(loginUser);
        return ResponseEntity.ok(loginResponse);
    }

    @Operation(summary = "Làm mới token (Refresh Token Rotation)")
    @PostMapping("/refresh")
    public ResponseEntity<LoginResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request) {
        LoginResponse response = authenticationService.refreshToken(request.getRefreshToken());
        return ResponseEntity.ok(response);
    }

    @Operation(summary = "Đăng xuất và thu hồi Access Token hiện tại", security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/logout")
    public ResponseEntity<MessageResponse> logout(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new InvalidTokenException("Missing Bearer token in Authorization header");
        }
        String jwt = authHeader.substring(7);
        tokenService.revokeToken(jwt);
        return ResponseEntity.ok(new MessageResponse("Logged out and token revoked successfully"));
    }

    @Operation(summary = "Thu hồi một token cụ thể trong Database", security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/revoke")
    public ResponseEntity<MessageResponse> revokeToken(@RequestBody RevokeTokenRequest request) {
        User currentUser = getCurrentUser();
        tokenService.revokeByRequest(currentUser, request);
        return ResponseEntity.ok(new MessageResponse("Token revoked successfully"));
    }

    @Operation(summary = "Thu hồi toàn bộ token đang hoạt động của user", security = @SecurityRequirement(name = "bearerAuth"))
    @PostMapping("/revoke-all")
    public ResponseEntity<MessageResponse> revokeAllTokens() {
        User currentUser = getCurrentUser();
        int count = tokenService.revokeAllUserTokens(currentUser);
        return ResponseEntity.ok(new MessageResponse("Revoked " + count + " active token(s)"));
    }

    private User getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return (User) authentication.getPrincipal();
    }
}
