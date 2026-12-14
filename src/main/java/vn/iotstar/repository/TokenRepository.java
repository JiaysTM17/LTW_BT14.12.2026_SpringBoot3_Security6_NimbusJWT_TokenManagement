package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.Token;

import java.util.List;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Long> {

    Optional<Token> findByToken(String token);

    Optional<Token> findByRefreshToken(String refreshToken);

    Optional<Token> findByJti(String jti);

    List<Token> findAllByUserIdOrderByCreatedAtDesc(Integer userId);

    List<Token> findAllByUserIdAndRevokedFalseAndExpiredFalse(Integer userId);
}
