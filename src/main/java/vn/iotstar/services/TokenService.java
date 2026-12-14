package vn.iotstar.services;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.models.TokenInfoResponse;
import vn.iotstar.repository.TokenRepository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class TokenService {

    private final TokenRepository tokenRepository;

    public TokenService(TokenRepository tokenRepository) {
        this.tokenRepository = tokenRepository;
    }

    @Transactional
    public Token saveUserToken(
            User user,
            String accessToken,
            String refreshToken,
            String jti,
            Instant expiresAt,
            Instant refreshExpiresAt
    ) {
        Token token = Token.builder()
                .user(user)
                .jti(jti)
                .token(accessToken)
                .refreshToken(refreshToken)
                .tokenType(TokenType.BEARER)
                .revoked(false)
                .expired(false)
                .expiresAt(expiresAt)
                .refreshExpiresAt(refreshExpiresAt)
                .build();
        return tokenRepository.save(token);
    }

    public boolean isTokenActiveInDatabase(String accessToken) {
        return tokenRepository.findByToken(accessToken)
                .map(Token::isActive)
                .orElse(false);
    }

    @Transactional
    public void revokeToken(String accessToken) {
        Token storedToken = tokenRepository.findByToken(accessToken)
                .orElseThrow(() -> new InvalidTokenException("Token not found in database"));
        markRevoked(storedToken);
        tokenRepository.save(storedToken);
    }

    @Transactional
    public void revokeByRequest(User currentUser, RevokeTokenRequest request) {
        Optional<Token> target = Optional.empty();

        if (request != null) {
            if (request.getTokenId() != null) {
                target = tokenRepository.findById(request.getTokenId());
            } else if (request.getToken() != null && !request.getToken().isBlank()) {
                target = tokenRepository.findByToken(request.getToken());
            } else if (request.getRefreshToken() != null && !request.getRefreshToken().isBlank()) {
                target = tokenRepository.findByRefreshToken(request.getRefreshToken());
            }
        }

        Token storedToken = target.orElseThrow(
                () -> new InvalidTokenException("No matching token found to revoke")
        );

        if (!storedToken.getUser().getId().equals(currentUser.getId())) {
            throw new AccessDeniedException("You are not authorized to revoke another user's token");
        }

        markRevoked(storedToken);
        tokenRepository.save(storedToken);
    }

    @Transactional
    public int revokeAllUserTokens(User user) {
        List<Token> validUserTokens = tokenRepository
                .findAllByUserIdAndRevokedFalseAndExpiredFalse(user.getId());
        if (validUserTokens.isEmpty()) {
            return 0;
        }
        Instant now = Instant.now();
        validUserTokens.forEach(token -> {
            token.setRevoked(true);
            token.setExpired(true);
            token.setRevokedAt(now);
        });
        tokenRepository.saveAll(validUserTokens);
        return validUserTokens.size();
    }

    public List<TokenInfoResponse> getUserTokens(User user) {
        return tokenRepository.findAllByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(t -> TokenInfoResponse.builder()
                        .id(t.getId())
                        .jti(t.getJti())
                        .tokenPreview(maskToken(t.getToken()))
                        .revoked(t.isRevoked())
                        .expired(t.isExpired() || t.getExpiresAt().isBefore(Instant.now()))
                        .active(t.isActive())
                        .expiresAt(t.getExpiresAt())
                        .refreshExpiresAt(t.getRefreshExpiresAt())
                        .createdAt(t.getCreatedAt())
                        .revokedAt(t.getRevokedAt())
                        .build())
                .toList();
    }

    private void markRevoked(Token token) {
        token.setRevoked(true);
        token.setExpired(true);
        token.setRevokedAt(Instant.now());
    }

    private String maskToken(String jwt) {
        if (jwt == null || jwt.length() <= 28) {
            return "***";
        }
        return jwt.substring(0, 18) + "..." + jwt.substring(jwt.length() - 10);
    }
}
