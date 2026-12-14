package vn.iotstar.services;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.EmailAlreadyExistsException;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.exceptions.TokenExpiredException;
import vn.iotstar.exceptions.TokenRevokedException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.TokenRepository;
import vn.iotstar.repository.UserRepository;

import java.time.Instant;

@Service
public class AuthenticationService {

    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final TokenService tokenService;

    public AuthenticationService(
            UserRepository userRepository,
            TokenRepository tokenRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            TokenService tokenService
    ) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.tokenService = tokenService;
    }

    @Transactional
    public User signup(RegisterUserModel input) {
        if (userRepository.existsByEmail(input.getEmail())) {
            throw new EmailAlreadyExistsException("Email is already registered: " + input.getEmail());
        }

        String avatar = (input.getImages() != null && !input.getImages().isBlank())
                ? input.getImages()
                : "/images/default-avatar.svg";

        User user = User.builder()
                .fullName(input.getFullName())
                .email(input.getEmail())
                .images(avatar)
                .password(passwordEncoder.encode(input.getPassword()))
                .build();

        return userRepository.save(user);
    }

    @Transactional
    public LoginResponse authenticate(LoginUserModel input) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        input.getEmail(),
                        input.getPassword()
                )
        );

        User user = userRepository.findByEmail(input.getEmail())
                .orElseThrow(() -> new IllegalStateException("Authenticated user not found"));

        return issueTokenPair(user);
    }

    /**
     * Validates the refresh token in both Nimbus JWT signature/claims and the database,
     * revokes the old token pair (token rotation), and issues a fresh access + refresh token pair.
     */
    @Transactional
    public LoginResponse refreshToken(String refreshToken) {
        Token storedToken = tokenRepository.findByRefreshToken(refreshToken)
                .orElseThrow(() -> new InvalidTokenException("Refresh token not found in database"));

        if (storedToken.isRevoked()) {
            throw new TokenRevokedException("Refresh token has been revoked");
        }

        if (storedToken.getRefreshExpiresAt().isBefore(Instant.now())) {
            storedToken.setExpired(true);
            tokenRepository.save(storedToken);
            throw new TokenExpiredException("Refresh token has expired");
        }

        User user = storedToken.getUser();
        if (!jwtService.isRefreshTokenValid(refreshToken, user)) {
            throw new InvalidTokenException("Refresh token is invalid");
        }

        // Token rotation: revoke old token pair before issuing a new one
        storedToken.setRevoked(true);
        storedToken.setExpired(true);
        storedToken.setRevokedAt(Instant.now());
        tokenRepository.save(storedToken);

        return issueTokenPair(user);
    }

    private LoginResponse issueTokenPair(User user) {
        String accessToken = jwtService.generateToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);
        String jti = jwtService.extractJti(accessToken);

        Instant now = Instant.now();
        Instant accessExp = now.plusMillis(jwtService.getExpirationTime());
        Instant refreshExp = now.plusMillis(jwtService.getRefreshExpirationTime());

        tokenService.saveUserToken(user, accessToken, refreshToken, jti, accessExp, refreshExp);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtService.getExpirationTime())
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .build();
    }
}
