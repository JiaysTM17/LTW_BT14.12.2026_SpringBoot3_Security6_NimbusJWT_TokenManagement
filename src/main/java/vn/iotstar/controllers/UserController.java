package vn.iotstar.controllers;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.services.TokenService;
import vn.iotstar.services.UserService;

import java.util.List;

@Tag(name = "Users & Sessions", description = "Thông tin người dùng và danh sách phiên token trong Database")
@SecurityRequirement(name = "bearerAuth")
@RequestMapping("/users")
@RestController
public class UserController {

    private final UserService userService;
    private final TokenService tokenService;

    public UserController(UserService userService, TokenService tokenService) {
        this.userService = userService;
        this.tokenService = tokenService;
    }

    @Operation(summary = "Lấy thông tin người dùng hiện tại từ JWT")
    @GetMapping("/me")
    public ResponseEntity<User> authenticatedUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        return ResponseEntity.ok(currentUser);
    }

    @Operation(summary = "Lấy danh sách tất cả người dùng")
    @GetMapping("/")
    public ResponseEntity<List<User>> allUsers() {
        List<User> users = userService.allUsers();
        return ResponseEntity.ok(users);
    }

    @Operation(summary = "Lấy danh sách các phiên token của người dùng hiện tại trong Database")
    @GetMapping("/tokens")
    public ResponseEntity<List<TokenInfoResponse>> userTokens() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User currentUser = (User) authentication.getPrincipal();
        return ResponseEntity.ok(tokenService.getUserTokens(currentUser));
    }
}
