package vn.iotstar.configs;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Contact;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springframework.context.annotation.Configuration;

@Configuration
@OpenAPIDefinition(
        info = @Info(
                title = "JWT Spring Boot 3 + Nimbus JOSE & JWT API",
                version = "1.0.0",
                description = "REST API xác thực JWT bằng thư viện Nimbus JOSE + JWT và quản lý Refresh/Revoke Token trong Database (HCMUTE - WEBPR330479).",
                contact = @Contact(name = "LTW - HCMUTE")
        )
)
@SecurityScheme(
        name = "bearerAuth",
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT"
)
public class OpenApiConfig {
}
