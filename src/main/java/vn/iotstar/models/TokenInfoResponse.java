package vn.iotstar.models;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;

@AllArgsConstructor
@NoArgsConstructor
@Builder
@Data
public class TokenInfoResponse {
    private Long id;
    private String jti;
    private String tokenPreview;
    private boolean revoked;
    private boolean expired;
    private boolean active;
    private Instant expiresAt;
    private Instant refreshExpiresAt;
    private Instant createdAt;
    private Instant revokedAt;
}
