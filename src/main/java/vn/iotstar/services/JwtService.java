package vn.iotstar.services;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import vn.iotstar.exceptions.InvalidTokenException;
import vn.iotstar.exceptions.TokenExpiredException;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

/**
 * JWT Service implemented with Nimbus JOSE + JWT (RFC 7515 / RFC 7519),
 * replacing io.jsonwebtoken (jjwt).
 */
@Service
public class JwtService {

    @Value("${security.jwt.secret-key}")
    private String secretKey;

    @Value("${security.jwt.expiration-time}")
    private long jwtExpiration;

    @Value("${security.jwt.refresh-expiration-time}")
    private long refreshExpiration;

    @Value("${security.jwt.issuer:vn.iotstar.jwt}")
    private String issuer;

    public String extractUsername(String token) {
        return extractClaim(token, JWTClaimsSet::getSubject);
    }

    public String extractJti(String token) {
        return extractClaim(token, JWTClaimsSet::getJWTID);
    }

    public Date extractExpiration(String token) {
        return extractClaim(token, JWTClaimsSet::getExpirationTime);
    }

    public <T> T extractClaim(String token, Function<JWTClaimsSet, T> claimsResolver) {
        final JWTClaimsSet claims = parseAndVerifyClaims(token);
        return claimsResolver.apply(claims);
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>(extraClaims);
        claims.putIfAbsent("token_type", "access");
        return buildSignedToken(claims, userDetails, jwtExpiration);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("token_type", "refresh");
        return buildSignedToken(claims, userDetails, refreshExpiration);
    }

    public long getExpirationTime() {
        return jwtExpiration;
    }

    public long getRefreshExpirationTime() {
        return refreshExpiration;
    }

    private String buildSignedToken(
            Map<String, Object> extraClaims,
            UserDetails userDetails,
            long expirationMillis
    ) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMillis);

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .subject(userDetails.getUsername())
                .issuer(issuer)
                .issueTime(now)
                .expirationTime(expiryDate)
                .jwtID(UUID.randomUUID().toString());

        extraClaims.forEach(claimsBuilder::claim);

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                .type(JOSEObjectType.JWT)
                .build();

        SignedJWT signedJWT = new SignedJWT(header, claimsBuilder.build());
        try {
            JWSSigner signer = new MACSigner(getSecretKeyBytes());
            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT with Nimbus MACSigner", e);
        }
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        final JWTClaimsSet claims = parseAndVerifyClaims(token);
        final String username = claims.getSubject();
        final Object tokenType = claims.getClaim("token_type");
        return username != null
                && username.equals(userDetails.getUsername())
                && "access".equals(tokenType)
                && !isTokenExpired(claims);
    }

    public boolean isRefreshTokenValid(String refreshToken, UserDetails userDetails) {
        final JWTClaimsSet claims = parseAndVerifyClaims(refreshToken);
        final String username = claims.getSubject();
        final Object tokenType = claims.getClaim("token_type");
        return username != null
                && username.equals(userDetails.getUsername())
                && "refresh".equals(tokenType)
                && !isTokenExpired(claims);
    }

    private boolean isTokenExpired(JWTClaimsSet claims) {
        Date expiration = claims.getExpirationTime();
        return expiration == null || expiration.before(new Date());
    }

    /**
     * Parses a compact JWS string, verifies its HS256 signature using Nimbus MACVerifier,
     * and validates the expiration timestamp.
     */
    public JWTClaimsSet parseAndVerifyClaims(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(getSecretKeyBytes());

            if (!signedJWT.verify(verifier)) {
                throw new InvalidTokenException("The JWT signature is invalid");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
            if (isTokenExpired(claims)) {
                throw new TokenExpiredException("The JWT token has expired");
            }
            return claims;
        } catch (ParseException e) {
            throw new InvalidTokenException("Malformed JWT token", e);
        } catch (JOSEException e) {
            throw new InvalidTokenException("Failed to verify JWT signature", e);
        }
    }

    private byte[] getSecretKeyBytes() {
        try {
            byte[] decoded = Base64.getDecoder().decode(secretKey);
            if (decoded.length >= 32) {
                return decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall back to raw UTF-8 bytes if not Base64 encoded
        }
        return secretKey.getBytes(StandardCharsets.UTF_8);
    }
}
